"""Zero-IDA Claim Ledger (``pi.claim/1``) verifier and context-reset serializer.

Addresses both direct binary-investigation and downstream QA-review requirements:
1. Verifies every cited artifact's SHA-256, schema validity, and binary match
   offline without requiring an IDA Pro installation or license.
2. Replays ``single_process_retained`` vs ``fresh_process_per_input`` test
   vectors directly against the target ELF.
3. Enforces anti-overclaim discipline: any claim carrying non-empty
   ``unresolved_alternatives`` or ``does_not_discriminate`` hypotheses cannot be
   promoted to ``status: "witnessed"``.
4. Produces compact, deterministic continuation handoffs so context resets never
   turn unresolved hypotheses into established facts.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
import json
import os
from pathlib import Path
from typing import Any

from .. import contracts, schema_registry
from . import replay, store


def verify_claim_ledger(
    claim_source: Mapping[str, Any] | str | os.PathLike[str],
    *,
    binary_path: str | os.PathLike[str],
    root_dir: str | os.PathLike[str] | None = None,
    audit_path: str | os.PathLike[str] | None = None,
    use_sandbox: bool = False,
) -> dict[str, Any]:
    """Verify a ``pi.claim/1`` document offline (Zero-IDA) and attach ``verification``."""
    if isinstance(claim_source, (str, os.PathLike)):
        cpath = Path(claim_source).expanduser().resolve()
        doc: dict[str, Any] = json.loads(cpath.read_text(encoding="utf-8"))
        base_dir = Path(root_dir).expanduser().resolve() if root_dir else cpath.parent
    else:
        doc = copy.deepcopy(dict(claim_source))
        base_dir = Path(root_dir).expanduser().resolve() if root_dir else Path.cwd()

    # Validate structure before verification block is updated
    doc_for_check = copy.deepcopy(doc)
    doc_for_check.pop("verification", None)
    schema_errors = schema_registry.validate_artifact(doc_for_check, expected_kind="claim")
    if schema_errors:
        raise ValueError(f"invalid pi.claim/1 ledger: {'; '.join(schema_errors)}")

    exe = Path(binary_path).expanduser().resolve()
    actual_bin_sha = contracts.sha256_file(exe)
    audit_hashes = store.load_audit_hashes(audit_path)

    overclaim_errors: list[str] = []
    warnings: list[str] = list(doc.get("warnings") or [])
    artifacts_checked = 0
    unresolved_preserved = True

    if doc["prov"]["binary_sha256"] != actual_bin_sha:
        overclaim_errors.append(
            f"claim ledger binary_sha256 ({doc['prov']['binary_sha256'][:16]}…) "
            f"does not match target binary ({actual_bin_sha[:16]}…)"
        )

    for claim in doc["claims"]:
        cid = claim["id"]
        status = claim["status"]
        hyps = claim["hypotheses"]
        refs = claim["evidence_refs"]
        unresolved_alts = hyps.get("unresolved_alternatives") or []
        non_disc = hyps.get("does_not_discriminate") or []

        # Anti-overclaim rule 1: unresolved alternatives must remain 'unresolved' or 'inferred',
        # never promoted to 'witnessed' fact.
        if status == "witnessed" and unresolved_alts:
            unresolved_preserved = False
            overclaim_errors.append(
                f"{cid}: status is 'witnessed' despite unresolved_alternatives={unresolved_alts}"
            )
        if status == "witnessed" and non_disc and not hyps.get("discriminates"):
            unresolved_preserved = False
            overclaim_errors.append(
                f"{cid}: status is 'witnessed' on non-discriminating evidence {non_disc}"
            )
        if status == "witnessed" and not refs and not doc.get("replay_matrix"):
            overclaim_errors.append(f"{cid}: 'witnessed' claim cites zero artifacts and zero replays")

        for ref in refs:
            rel = Path(ref["artifact_path"])
            if rel.is_absolute():
                overclaim_errors.append(
                    f"{cid}: absolute artifact_path rejected for containment: {ref['artifact_path']}"
                )
                continue
            apath = (base_dir / rel).resolve()
            if base_dir not in apath.parents:
                overclaim_errors.append(
                    f"{cid}: artifact_path escapes root directory: {ref['artifact_path']}"
                )
                continue
            if not apath.is_file():
                overclaim_errors.append(f"{cid}: missing evidence artifact {ref['artifact_path']}")
                continue
            raw_bytes = apath.read_bytes()
            art_doc = json.loads(raw_bytes.decode("utf-8"))
            art_errs = schema_registry.validate_artifact(art_doc)
            if art_errs:
                overclaim_errors.append(
                    f"{cid}: corrupt evidence artifact {ref['artifact_path']}: {art_errs[0]}"
                )
                continue
            if art_doc["schema"] != ref["schema"]:
                overclaim_errors.append(
                    f"{cid}: schema mismatch for {ref['artifact_path']} "
                    f"({art_doc['schema']} != {ref['schema']})"
                )
            file_digest = store.artifact_file_digest(raw_bytes)
            out_sha = store.artifact_out_sha(art_doc)
            full_sha = contracts.sha256_file(apath)
            ref_sha = ref["artifact_sha256"]
            if ref_sha not in (file_digest, out_sha, full_sha) and not full_sha.startswith(ref_sha):
                overclaim_errors.append(
                    f"{cid}: digest mismatch on {ref['artifact_path']} "
                    f"(expected {ref_sha}, got file={file_digest} / canonical={out_sha})"
                )
            expected_prov: dict[str, Any] = {"binary_sha256": actual_bin_sha}
            if doc["prov"].get("idb_sha256"):
                expected_prov["idb_sha256"] = doc["prov"]["idb_sha256"]
            stale_reason = contracts.staleness(expected_prov, art_doc["prov"])
            if stale_reason is not None and status != "stale":
                overclaim_errors.append(
                    f"{cid}: cited artifact {ref['artifact_path']} is stale ({stale_reason})"
                )
            if audit_path is not None and out_sha not in audit_hashes:
                overclaim_errors.append(
                    f"{cid}: artifact {ref['artifact_path']} ({out_sha}) not present in supplied audit log"
                )
            artifacts_checked += 1

    replays_passed = 0
    replay_matrix = doc.get("replay_matrix") or []
    sandbox_backend = "none"
    for case in replay_matrix:
        outcome = replay.execute_replay_case(exe, case, use_sandbox=use_sandbox)
        if outcome.get("sandbox_backend") == "bwrap":
            sandbox_backend = "bwrap"
        if outcome["passed"]:
            replays_passed += 1
        else:
            overclaim_errors.append(
                f"replay {case['case_id']} ({case['mode']}) failed: "
                f"expected {outcome['expected_outputs_hex']}, got {outcome['observed_outputs_hex']}"
            )

    verified = (
        len(overclaim_errors) == 0
        and replays_passed == len(replay_matrix)
        and unresolved_preserved
    )
    doc["warnings"] = warnings
    doc["verification"] = {
        "verified": verified,
        "artifacts_checked": artifacts_checked,
        "replays_passed": replays_passed,
        "replays_total": len(replay_matrix),
        "unresolved_preserved": unresolved_preserved,
        "sandbox_backend": sandbox_backend,
        "overclaim_errors": overclaim_errors,
    }
    schema_registry.assert_valid_artifact(doc, expected_kind="claim")
    return doc


def render_continuation_handoff(claim_doc: Mapping[str, Any]) -> str:
    """Serialize a ``pi.claim/1`` ledger into a strict post-reset continuation prompt block.

    Used after context compaction or session reset so a resumed agent retains
    exact addresses, artifact digests, and explicit ``UNRESOLVED`` boundaries.
    """
    lines = [
        f"# TraceLedger Continuation State (`{claim_doc.get('claim_id', 'session')}`)",
        f"- Binary SHA-256: `{claim_doc['prov']['binary_sha256']}`",
        f"- Question: {claim_doc['question']}",
        "",
        "## Witnessed & Inferred Claims",
    ]
    unresolved_blocks: list[str] = []
    for c in claim_doc.get("claims", []):
        scope = c["scope"]
        refs = ", ".join(
            f"{r['schema']}@{r.get('ea', '-')} [{r['artifact_sha256'][:12]}]"
            for r in c.get("evidence_refs", [])
        ) or "replay-only"
        entry = (
            f"- [{c['id']}] ({c['status'].upper()} | retention={scope['state_retention']} | "
            f"lifetime={scope['object_lifetime']} | tested_only={scope['tested_inputs_only']}): "
            f"{c['statement']} — Evidence: {refs}"
        )
        if c["status"] == "unresolved" or c["hypotheses"].get("unresolved_alternatives"):
            alts = "; ".join(c["hypotheses"].get("unresolved_alternatives", []))
            nondisc = "; ".join(c["hypotheses"].get("does_not_discriminate", []))
            unresolved_blocks.append(
                f"{entry}\n  - UNRESOLVED ALTERNATIVES (DO NOT PROMOTE TO FACT): {alts or 'pending'}\n"
                f"  - Non-discriminating observations: {nondisc or 'none'}"
            )
        else:
            lines.append(entry)

    lines.append("")
    lines.append("## Unresolved Hypotheses (MUST REMAIN UNRESOLVED UNTIL NEW EVIDENCE)")
    if unresolved_blocks:
        lines.extend(unresolved_blocks)
    else:
        lines.append("- (none)")

    if claim_doc.get("replay_matrix"):
        lines.append("")
        lines.append("## Verified Replay Matrix")
        for r in claim_doc["replay_matrix"]:
            lines.append(
                f"- `{r['case_id']}` [{r['mode']}]: inputs={r['inputs_hex']} -> "
                f"outputs={r['expected_outputs_hex']} ({r['purpose']})"
            )
    return "\n".join(lines) + "\n"


def _ensure_within_root(base_dir: Path, target_rel: str | os.PathLike[str], label: str) -> Path:
    rel = Path(target_rel)
    if rel.is_absolute():
        raise ValueError(f"{label} must be relative to project root: {target_rel}")
    resolved = (base_dir / rel).resolve()
    if resolved != base_dir and base_dir not in resolved.parents:
        raise ValueError(f"{label} escapes project root: {target_rel}")
    return resolved


def draft_claim_ledger(
    *,
    binary_path: str | os.PathLike[str],
    question: str,
    claims_spec: Sequence[Mapping[str, Any]],
    replay_matrix: Sequence[Mapping[str, Any]] | None = None,
    claim_id: str | None = None,
    root_dir: str | os.PathLike[str] | None = None,
    audit_path: str | os.PathLike[str] | None = None,
    out_path: str | os.PathLike[str] | None = None,
    handoff_out: str | os.PathLike[str] | None = None,
    verify: bool = True,
    use_sandbox: bool = False,
    idb_name: str | None = None,
    idb_sha256: str | None = None,
) -> dict[str, Any]:
    """Deterministically assemble, validate, verify, and persist a ``pi.claim/1`` ledger.

    Eliminates manual JSON schema authoring by computing ``binary_sha256``,
    resolving cited ``.pi/artifacts/`` digests/schemas, enforcing path containment
    and anti-overclaim rules, running optional ``bwrap`` replays, and rendering
    ``continuation_handoff.md`` in one call.
    """
    exe = Path(binary_path).expanduser().resolve()
    if not exe.is_file():
        raise FileNotFoundError(f"target binary not found: {exe}")
    base_dir = Path(root_dir).expanduser().resolve() if root_dir else Path.cwd().resolve()
    bin_sha = contracts.sha256_file(exe)

    prov: dict[str, Any] = {
        "binary_sha256": bin_sha,
        "idb": idb_name or f"{bin_sha}.i64",
        "ir": "traceledger-1.0",
    }
    if idb_sha256:
        prov["idb_sha256"] = idb_sha256

    if not claims_spec:
        raise ValueError("claims_spec must contain at least one claim")

    built_claims: list[dict[str, Any]] = []
    quarantine_warnings: list[str] = []

    for idx, raw in enumerate(claims_spec, start=1):
        cid = str(raw.get("id") or f"CLM-{idx:02d}")
        stmt = contracts.scrub(str(raw.get("statement") or "").strip(), limit=2000)
        if not stmt:
            raise ValueError(f"{cid}: statement is required")
        status = str(raw.get("status") or "inferred")

        raw_scope = raw.get("scope") if isinstance(raw.get("scope"), Mapping) else {}
        scope: dict[str, Any] = {
            "state_retention": str(
                raw_scope.get("state_retention") or raw.get("state_retention") or "unknown"
            ),
            "object_lifetime": str(
                raw_scope.get("object_lifetime") or raw.get("object_lifetime") or "unknown_lifetime"
            ),
            "tested_inputs_only": bool(
                raw_scope["tested_inputs_only"]
                if "tested_inputs_only" in raw_scope
                else raw.get("tested_inputs_only", True)
            ),
        }
        scope_note = raw_scope.get("note") or raw.get("scope_note")
        if scope_note:
            scope["note"] = contracts.scrub(str(scope_note), limit=512)

        refs: list[dict[str, Any]] = []
        for ref in raw.get("evidence_refs") or ():
            if isinstance(ref, Mapping):
                refs.append(dict(ref))
        for rel_art in raw.get("evidence_paths") or ():
            apath = _ensure_within_root(base_dir, str(rel_art), f"{cid}.evidence_paths")
            if not apath.is_file():
                raise FileNotFoundError(f"{cid}: evidence artifact not found: {rel_art}")
            art_doc = json.loads(apath.read_text(encoding="utf-8"))
            schema_registry.assert_valid_artifact(art_doc)
            ref_entry: dict[str, Any] = {
                "artifact_path": str(Path(rel_art).as_posix()),
                "artifact_sha256": store.artifact_out_sha(art_doc),
                "schema": str(art_doc["schema"]),
            }
            ea_val = (art_doc.get("prov") or {}).get("ea")
            if isinstance(ea_val, str) and ea_val.startswith("0x"):
                ref_entry["ea"] = ea_val
            refs.append(ref_entry)

        raw_hyps = raw.get("hypotheses") if isinstance(raw.get("hypotheses"), Mapping) else {}

        def _str_list(key: str) -> list[str]:
            val = raw_hyps.get(key) if key in raw_hyps else raw.get(key)
            if not val:
                return []
            return [contracts.scrub(str(x), limit=512) for x in val]

        hyps = {
            "supported": _str_list("supported"),
            "unresolved_alternatives": _str_list("unresolved_alternatives"),
            "discriminates": _str_list("discriminates"),
            "does_not_discriminate": _str_list("does_not_discriminate"),
        }

        built_claims.append(
            {
                "id": cid,
                "statement": stmt,
                "status": status,
                "scope": scope,
                "evidence_refs": refs,
                "hypotheses": hyps,
            }
        )

    built_replays: list[dict[str, Any]] = []
    for idx, rc in enumerate(replay_matrix or (), start=1):
        case: dict[str, Any] = {
            "case_id": str(rc.get("case_id") or f"RPL-{idx:02d}"),
            "mode": str(rc.get("mode") or "fresh_process_per_input"),
            "inputs_hex": [str(x).strip().lower() for x in (rc.get("inputs_hex") or ())],
            "expected_outputs_hex": [
                str(x).strip().lower() for x in (rc.get("expected_outputs_hex") or ())
            ],
            "purpose": contracts.scrub(str(rc.get("purpose") or "behavioral replay check"), limit=512),
        }
        if "separates_hypotheses" in rc:
            case["separates_hypotheses"] = bool(rc["separates_hypotheses"])
        built_replays.append(case)

    doc: dict[str, Any] = contracts.envelope(
        contracts.SCHEMA_CLAIM,
        prov_block=prov,
        warnings=quarantine_warnings,
        claim_id=claim_id or f"TL-{bin_sha[:12].upper()}",
        question=contracts.scrub(question.strip(), limit=1024),
        claims=built_claims,
        replay_matrix=built_replays,
    )
    schema_registry.assert_valid_artifact(doc, expected_kind="claim")

    if verify:
        # Fail closed when an explicit audit_path is supplied with non-empty evidence refs.
        doc = verify_claim_ledger(
            doc,
            binary_path=exe,
            root_dir=base_dir,
            audit_path=audit_path,
            use_sandbox=use_sandbox,
        )

    if out_path is not None:
        out_p = _ensure_within_root(base_dir, out_path, "out_path")
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    if handoff_out is not None:
        ho_p = _ensure_within_root(base_dir, handoff_out, "handoff_out")
        ho_p.parent.mkdir(parents=True, exist_ok=True)
        ho_p.write_text(render_continuation_handoff(doc), encoding="utf-8")

    return doc
