"""Unified ``traceledger`` / ``pi-ida`` CLI.

Supports both Zero-IDA downstream verification (for QA reviewers, paper artifact
evaluators, and CI pipelines without IDA Pro) and IDA-backed headless workflows.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from . import schema_registry
from .ledger import claims, sandbox, store


def _cmd_validate(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.artifact).read_text(encoding="utf-8"))
    schema_registry.assert_valid_artifact(doc, expected_kind=args.kind)
    print(
        json.dumps(
            {
                "valid": True,
                "schema": doc["schema"],
                "binary_sha256": doc["prov"]["binary_sha256"],
                "out_sha": store.artifact_out_sha(doc),
            },
            indent=2,
        )
    )
    return 0


def _cmd_staleness(args: argparse.Namespace) -> int:
    if args.live_ida:
        from . import session

        session.open_target(args.live_ida)
        try:
            report = store.check_staleness(
                args.target,
                audit_path=args.audit,
                use_live_session=True,
            )
        finally:
            session.close_target(save=False)
    else:
        if not args.binary:
            raise SystemExit("staleness requires --binary <elf> (Zero-IDA) or --live-ida <elf>")
        report = store.check_staleness(
            args.target,
            binary_path=args.binary,
            idb_path=args.idb,
            audit_path=args.audit,
            use_live_session=False,
        )
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 1 if report["stale_count"] > 0 else 0


def _cmd_verify(args: argparse.Namespace) -> int:
    verified_doc = claims.verify_claim_ledger(
        args.claim,
        binary_path=args.binary,
        root_dir=args.root,
        audit_path=args.audit,
        use_sandbox=args.sandbox,
    )
    if args.out:
        Path(args.out).write_text(json.dumps(verified_doc, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(verified_doc["verification"], indent=2))
    return 0 if verified_doc["verification"]["verified"] else 1


def _cmd_handoff(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.claim).read_text(encoding="utf-8"))
    text = claims.render_continuation_handoff(doc)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0


def _cmd_draft_claim(args: argparse.Namespace) -> int:
    spec = json.loads(Path(args.spec_json).read_text(encoding="utf-8"))
    doc = claims.draft_claim_ledger(
        binary_path=args.binary,
        question=spec["question"],
        claims_spec=spec["claims"],
        replay_matrix=spec.get("replay_matrix"),
        claim_id=spec.get("claim_id"),
        root_dir=args.root,
        audit_path=args.audit,
        out_path=args.out,
        handoff_out=args.handoff_out,
        verify=not args.no_verify,
        use_sandbox=args.sandbox,
    )
    print(json.dumps(doc.get("verification") or {"drafted": True, "claim_id": doc["claim_id"]}, indent=2))
    ver = doc.get("verification")
    return 0 if (ver is None or ver.get("verified")) else 1


def _cmd_cmp_run(args: argparse.Namespace) -> int:
    from .analysis import cmp_capture

    stdin_bytes = bytes.fromhex(args.stdin_hex) if args.stdin_hex else b""
    proc = cmp_capture.run_with_interposer(
        args.binary,
        args.target_args,
        stdin_bytes=stdin_bytes,
        log_path=args.log,
        append=args.append,
        insn_trace=bool(args.insn),
    )
    print(
        json.dumps(
            {
                "returncode": proc.returncode,
                "log": str(Path(args.log).resolve()),
                "mode": "LD_PRELOAD+ptrace_insn" if args.insn else "LD_PRELOAD",
                "stdout_hex": proc.stdout.hex(),
            },
            indent=2,
        )
    )
    return 0


def _cmd_batch(args: argparse.Namespace) -> int:
    from . import session
    from .analysis import batch_ops

    ops = json.loads(Path(args.ops_json).read_text(encoding="utf-8"))
    session.open_target(args.binary)
    try:
        out = batch_ops.execute_batch(
            ops,
            persist_root=args.persist_root,
            inline_artifacts=not args.no_inline,
        )
    finally:
        session.close_target(save=False)
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0 if out["failed_ops"] == 0 else 1


def _cmd_mutate(args: argparse.Namespace) -> int:
    from . import session
    from .ledger import transactions

    specs = json.loads(Path(args.mutations_json).read_text(encoding="utf-8"))
    session.open_target(args.binary)
    try:
        out = transactions.transact_mutations(
            specs,
            commit=bool(args.commit),
            claim_path=args.claim or "",
        )
    finally:
        session.close_target(save=bool(args.commit and out.get("status") == "committed"))
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0 if out["verification"]["all_gates_passed"] else 1


def _cmd_pilot(args: argparse.Namespace) -> int:
    report = sandbox.run_governance_pilot(args.work_dir)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["all_boundaries_enforced"] else 1


def _cmd_selftest(args: argparse.Namespace) -> int:
    from . import server

    res = server.run_selftest(args.binary, args.ea)
    print(json.dumps(res, indent=2))
    return 0


def _cmd_serve(_args: argparse.Namespace) -> int:
    from . import server

    server.main([])
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="traceledger",
        description="TraceLedger (pi-ida): Provenance-aware IDA MCP server & Zero-IDA evidence verifier.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_val = sub.add_parser("validate", help="validate any pi.*/1 artifact JSON offline (Zero-IDA)")
    p_val.add_argument("artifact", help="path to artifact JSON")
    p_val.add_argument("--kind", default=None, help="optional expected schema kind")
    p_val.set_defaults(func=_cmd_validate)

    p_stale = sub.add_parser("staleness", help="check artifact staleness offline or against live IDA")
    p_stale.add_argument("target", help="artifact JSON file or .pi/artifacts directory")
    p_stale.add_argument("--binary", default=None, help="target binary for Zero-IDA offline check")
    p_stale.add_argument("--idb", default=None, help="optional .i64 database for offline check")
    p_stale.add_argument("--live-ida", default=None, help="open binary in IDA to also verify func_epoch")
    p_stale.add_argument("--audit", default="var/audit.jsonl", help="audit.jsonl path")
    p_stale.add_argument("--out", default=None, help="optional output path for pi.staleness/1 report")
    p_stale.set_defaults(func=_cmd_staleness)

    p_ver = sub.add_parser("verify", help="verify a pi.claim/1 ledger and run its replay matrix (Zero-IDA)")
    p_ver.add_argument("claim", help="path to pi.claim/1 JSON file")
    p_ver.add_argument("--binary", required=True, help="path to target ELF binary")
    p_ver.add_argument("--root", default=None, help="project root resolving relative artifact paths")
    p_ver.add_argument("--audit", default=None, help="optional var/audit.jsonl path")
    p_ver.add_argument("--sandbox", action="store_true", help="execute replay matrix inside bwrap sandbox")
    p_ver.add_argument("--out", default=None, help="write updated pi.claim/1 with verification block")
    p_ver.set_defaults(func=_cmd_verify)

    p_ho = sub.add_parser("handoff", help="render post-reset continuation prompt preserving UNRESOLVED items")
    p_ho.add_argument("claim", help="path to pi.claim/1 JSON file")
    p_ho.add_argument("--out", default=None, help="optional markdown output path")
    p_ho.set_defaults(func=_cmd_handoff)

    p_draft = sub.add_parser("draft-claim", help="auto-assemble, verify, and emit pi.claim/1 + handoff (Zero-IDA)")
    p_draft.add_argument("spec_json", help="path to compact claim spec JSON ({question, claims, replay_matrix})")
    p_draft.add_argument("--binary", required=True, help="path to target ELF binary")
    p_draft.add_argument("--root", default=None, help="project root for relative paths")
    p_draft.add_argument("--audit", default=None, help="optional var/audit.jsonl path")
    p_draft.add_argument("--out", default="claim_ledger.json", help="output pi.claim/1 path")
    p_draft.add_argument("--handoff-out", default="continuation_handoff.md", help="output handoff markdown path")
    p_draft.add_argument("--sandbox", action="store_true", help="run replay matrix inside bwrap sandbox")
    p_draft.add_argument("--no-verify", action="store_true", help="skip verification replay")
    p_draft.set_defaults(func=_cmd_draft_claim)

    p_cmp = sub.add_parser("cmp-run", help="capture runtime compare operands (LD_PRELOAD or --insn ptrace)")
    p_cmp.add_argument("binary", help="target ELF executable")
    p_cmp.add_argument("target_args", nargs="*", help="arguments passed to target executable")
    p_cmp.add_argument("--log", default="var/cmp.jsonl", help="output JSONL compare log")
    p_cmp.add_argument("--stdin-hex", default="", help="optional hex-encoded stdin bytes")
    p_cmp.add_argument("--append", action="store_true", help="append to existing compare log")
    p_cmp.add_argument("--insn", action="store_true", help="enable ptrace instruction-level compare capture")
    p_cmp.set_defaults(func=_cmd_cmp_run)

    p_batch = sub.add_parser("batch", help="execute a JSON list of analysis ops in one session")
    p_batch.add_argument("binary", help="target ELF binary")
    p_batch.add_argument("ops_json", help="path to JSON array of {op, args} items")
    p_batch.add_argument("--persist-root", default=None, help="project root to persist sub-artifacts")
    p_batch.add_argument("--no-inline", action="store_true", help="omit inline sub-artifact bodies")
    p_batch.add_argument("--out", default=None, help="optional path to write pi.batch/1 report")
    p_batch.set_defaults(func=_cmd_batch)

    p_mut = sub.add_parser("mutate", help="speculatively test or commit IDB annotations/types")
    p_mut.add_argument("binary", help="target ELF binary")
    p_mut.add_argument("mutations_json", help="path to JSON array of mutation specs")
    p_mut.add_argument("--commit", action="store_true", help="commit if all Hex-Rays gates pass")
    p_mut.add_argument("--claim", default=None, help="optional pi.claim/1 ledger to verify post-mutation")
    p_mut.add_argument("--out", default=None, help="optional path to write pi.mutation/1 report")
    p_mut.set_defaults(func=_cmd_mutate)

    p_pilot = sub.add_parser("audit-pilot", help="run 8-gate OS sandbox, mutation boundary, staleness & injection pilot")
    p_pilot.add_argument("--work-dir", default=None, help="optional directory to retain pilot fixtures")
    p_pilot.add_argument("--out", default=None, help="optional path to write pi.pilot/1 JSON report")
    p_pilot.set_defaults(func=_cmd_pilot)

    p_self = sub.add_parser("selftest", help="run portable IDA 9.4 headless smoke test")
    p_self.add_argument("--binary", default=None)
    p_self.add_argument("--ea", default=None)
    p_self.set_defaults(func=_cmd_selftest)

    p_srv = sub.add_parser("serve", help="start the pi-ida FastMCP stdio server")
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
