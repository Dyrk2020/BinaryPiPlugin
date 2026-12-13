"""TraceLedger zero-IDA artifact store, staleness wiring, and audit-chain verifier."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .. import contracts, schema_registry


def artifact_out_sha(artifact: Mapping[str, Any]) -> str:
    """16-hex SHA-256 digest matching ``server._audit``'s ``out_sha`` field."""
    return contracts.sha256_json(artifact, prefix=16)


def artifact_file_digest(body_utf8: bytes | str) -> str:
    """16-hex SHA-256 digest of serialized artifact bytes (matches ``pi-ida.ts``)."""
    raw = body_utf8.encode("utf-8") if isinstance(body_utf8, str) else body_utf8
    return hashlib.sha256(raw).hexdigest()[:16]


def load_audit_hashes(audit_path: str | os.PathLike[str] | None) -> set[str]:
    """Return all ``out_sha`` values recorded in ``var/audit.jsonl``."""
    if audit_path is None:
        return set()
    p = Path(audit_path)
    if not p.is_file():
        return set()
    hashes: set[str] = set()
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and isinstance(rec.get("out_sha"), str):
                hashes.add(rec["out_sha"])
    return hashes


def persist_artifact(
    artifact: Mapping[str, Any],
    root_dir: str | os.PathLike[str],
    *,
    kind: str | None = None,
    rel_path: str | None = None,
) -> dict[str, Any]:
    """Validate, enforce root containment and size cap, and write an artifact to disk.

    Mirrors ``ida_emit_artifact`` in ``extensions/pi-ida.ts`` so Python CLI,
    governance pilots, and MCP tools enforce identical security boundaries.
    """
    resolved_kind = kind or contracts.SCHEMA_TO_KIND.get(str(artifact.get("schema", "")))
    if not resolved_kind:
        raise ValueError(f"unknown artifact kind for schema {artifact.get('schema')!r}")

    schema_registry.assert_valid_artifact(artifact, expected_kind=resolved_kind)

    body = json.dumps(artifact, indent=2, ensure_ascii=False)
    raw = body.encode("utf-8")
    if len(raw) > contracts.MAX_ARTIFACT_BYTES:
        raise ValueError(
            f"artifact rejected: {len(raw)}B exceeds {contracts.MAX_ARTIFACT_BYTES}B cap"
        )
    digest = artifact_file_digest(raw)
    root = Path(root_dir).expanduser().resolve()
    target = (root / (rel_path or f".pi/artifacts/{resolved_kind}/{digest}.json")).resolve()
    if target != root and root not in target.parents:
        raise ValueError(f"artifact rejected: path escapes the project root: {target}")

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}")
    try:
        tmp.write_bytes(raw)
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)

    return {
        "schema": str(artifact["schema"]),
        "kind": resolved_kind,
        "path": str(target),
        "digest": digest,
        "out_sha": artifact_out_sha(artifact),
        "bytes": len(raw),
    }


def _iter_artifact_files(target: str | os.PathLike[str] | Iterable[str | os.PathLike[str]]) -> list[Path]:
    if isinstance(target, (str, os.PathLike)):
        p = Path(target)
        if p.is_file():
            return [p]
        if p.is_dir():
            return sorted(f for f in p.rglob("*.json") if f.is_file())
        return []
    out: list[Path] = []
    for item in target:
        out.extend(_iter_artifact_files(item))
    return sorted(set(out))


def check_staleness(
    target: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
    *,
    reference_prov: Mapping[str, Any] | None = None,
    binary_path: str | os.PathLike[str] | None = None,
    idb_path: str | os.PathLike[str] | None = None,
    audit_path: str | os.PathLike[str] | None = None,
    use_live_session: bool = False,
) -> dict[str, Any]:
    """Check one or more stored artifacts for staleness and audit-log membership.

    Works completely offline (Zero-IDA) when given ``binary_path`` / ``idb_path`` /
    ``reference_prov``, or against the live IDA session (including per-function
    microcode ``func_epoch`` recomputation!) when ``use_live_session=True``.
    """
    warnings: list[str] = []
    ref: dict[str, Any] = dict(reference_prov) if reference_prov is not None else {}

    if use_live_session:
        from .. import session

        st = session.state()
        ref = session.prov_block()
        _ = st
    else:
        if binary_path is not None:
            bp = Path(binary_path).expanduser().resolve()
            ref["binary_sha256"] = contracts.sha256_file(bp)
            ref.setdefault("idb", str(idb_path or "<offline-no-ida>"))
            ref.setdefault("ir", contracts.IR_LEDGER)
        if idb_path is not None:
            ip = Path(idb_path).expanduser().resolve()
            if ip.is_file() and ip.suffix.lower() == ".i64":
                ref["idb_sha256"] = contracts.sha256_file(ip)
            ref["idb"] = str(ip)

    if "binary_sha256" not in ref:
        raise ValueError(
            "check_staleness requires reference_prov, binary_path, or use_live_session=True"
        )
    ref.setdefault("idb", "<offline-no-ida>")
    ref.setdefault("ir", contracts.IR_LEDGER)

    audit_hashes = load_audit_hashes(audit_path)
    files = _iter_artifact_files(target)
    if not files:
        warnings.append("no artifact JSON files found at target path")

    items: list[dict[str, Any]] = []
    fresh_count = 0
    stale_count = 0
    audit_verified_count = 0

    for fpath in files:
        try:
            doc = json.loads(fpath.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            stale_count += 1
            items.append(
                {
                    "path": str(fpath),
                    "artifact_schema": "invalid",
                    "ea": None,
                    "stale": True,
                    "reason": "invalid_artifact",
                    "audit_verified": False,
                }
            )
            continue

        if not schema_registry.is_artifact_envelope(doc):
            stale_count += 1
            items.append(
                {
                    "path": str(fpath),
                    "artifact_schema": str(doc.get("schema", "unknown")) if isinstance(doc, dict) else "invalid",
                    "ea": None,
                    "stale": True,
                    "reason": "invalid_artifact",
                    "audit_verified": False,
                }
            )
            continue

        art_prov = dict(doc["prov"])
        art_ea = art_prov.get("ea")
        effective_ref = dict(ref)
        if use_live_session and isinstance(art_ea, str):
            from .. import session

            effective_ref["ea"] = art_ea
            live_epoch = session.func_epoch(art_ea)
            if live_epoch is not None:
                effective_ref["func_epoch"] = live_epoch

        reason = contracts.staleness(effective_ref, art_prov)
        is_stale = reason is not None
        if is_stale:
            stale_count += 1
        else:
            fresh_count += 1

        out_sha = artifact_out_sha(doc)
        in_audit = bool(audit_hashes) and (out_sha in audit_hashes)
        if in_audit:
            audit_verified_count += 1

        items.append(
            {
                "path": str(fpath),
                "artifact_schema": str(doc["schema"]),
                "ea": art_ea if isinstance(art_ea, str) else None,
                "stale": is_stale,
                "reason": reason,
                "audit_verified": in_audit,
            }
        )

    prov_out = contracts.prov(
        str(ref["binary_sha256"]),
        str(ref["idb"]),
        ir=str(ref.get("ir", contracts.IR_LEDGER)),
        imagebase=ref.get("ida_imagebase"),
        pie=ref.get("pie"),
        idb_sha256=ref.get("idb_sha256"),
    )
    report = contracts.envelope(
        contracts.SCHEMA_STALENESS,
        prov_block=prov_out,
        checked_count=len(items),
        fresh_count=fresh_count,
        stale_count=stale_count,
        audit_verified_count=audit_verified_count,
        items=items,
        warnings=warnings,
    )
    return contracts.enforce_size(report)
