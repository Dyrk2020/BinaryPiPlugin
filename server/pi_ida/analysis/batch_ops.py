"""Multi-operation pipeline batch executor (``pi.batch/1``).

Allows coding agents to execute up to 16 graph, taint, symbolic-constraint, solver,
struct, harness, runtime-compare, or staleness queries in a single MCP round-trip,
cutting multi-turn LLM round-trip overhead and optionally persisting every produced
sub-artifact directly to ``.pi/artifacts/<kind>/<out_sha>.json`` with 0% ACR.
"""
from __future__ import annotations

from collections.abc import Sequence
import json
from pathlib import Path
import time
from typing import Any

from .. import contracts, schema_registry
from ..ledger import store

MAX_BATCH_OPS = 16


def _summarize_sub_artifact(art: dict[str, Any]) -> dict[str, Any]:
    schema = str(art.get("schema") or "")
    summary: dict[str, Any] = {"warnings_count": len(art.get("warnings") or [])}
    if schema == contracts.SCHEMA_GRAPH:
        summary["kind"] = art.get("query", {}).get("kind")
        summary["count"] = art.get("count")
        ans = art.get("answer") or []
        summary["preview"] = ans[:8]
    elif schema == contracts.SCHEMA_SOLVE:
        summary["sat"] = art.get("sat")
        summary["witness_hex"] = art.get("witness")
    elif schema == contracts.SCHEMA_CONSTRAINT:
        summary["count"] = len(art.get("constraints") or [])
    elif schema == contracts.SCHEMA_TAINT:
        cl = art.get("closure") or {}
        summary["steps"] = len(cl.get("steps") or [])
        summary["unresolved"] = len(cl.get("unresolved") or [])
        summary["args"] = cl.get("args") or []
    elif schema == contracts.SCHEMA_STRUCT:
        summary["fields"] = len(art.get("fields") or [])
        summary["size_lower_bound"] = art.get("size_lower_bound")
    elif schema == contracts.SCHEMA_CMP:
        summary["runs_observed"] = art.get("runs_observed")
        summary["sites"] = len(art.get("pairs") or [])
    elif schema == contracts.SCHEMA_HARNESS:
        summary["mode"] = art.get("mode")
        summary["gates"] = len(art.get("gates") or [])
    elif schema == contracts.SCHEMA_STALENESS:
        summary["checked_count"] = art.get("checked_count")
        summary["stale_count"] = art.get("stale_count")
    return summary


def _dispatch_single(op: str, args: dict[str, Any]) -> dict[str, Any]:
    from .. import constr, graph, harness, micro, session
    from ..analysis import cmp_capture
    from ..struct import recover as recover_struct

    if op == "callers":
        return graph.callers(contracts.ea_int(args["ea"]))
    if op == "reach":
        return graph.reach(contracts.ea_int(args["ea"]), int(args.get("depth", 3)))
    if op == "xrefs":
        return graph.xrefs(contracts.ea_int(args["ea"]))
    if op == "depth":
        ea_raw = args.get("entry_ea") or args["ea"]
        return graph.depth(contracts.ea_int(ea_raw), int(args.get("d", args.get("depth", 1))))
    if op == "taint_closures":
        target_ea = contracts.ea_int(args["ea"])
        mba = micro.mba_for(target_ea)
        cl = micro.closure(mba, target_ea, int(args.get("max_depth", 64)))
        return contracts.envelope(
            contracts.SCHEMA_TAINT,
            prov_block=session.prov_block(ea=target_ea, maturity="MMAT_GLBOPT3"),
            sink=contracts.addr(target_ea),
            histogram=micro.histogram(mba),
            closure={
                "steps": cl["steps"],
                "unresolved": cl["unresolved"],
                "args": cl.get("args", []),
                "tier": cl["tier"],
                "confidence": cl["confidence"],
                "rank": cl["rank"],
            },
        )
    if op == "constraint_set":
        return constr.static_constraints(contracts.ea_int(args["ea"]))
    if op == "solve":
        return constr.solve(contracts.ea_int(args["ea"]))
    if op == "struct_layout":
        return recover_struct(None, contracts.ea_int(args["ea"]), int(args.get("max_depth", 12)))
    if op == "harness_spec":
        return harness.build_spec(
            contracts.ea_int(args["ea"]),
            args.get("mode"),
            int(args.get("max_len", 4096)),
        )
    if op == "cmp_pairs":
        return cmp_capture.aggregate_cmp_log(str(args.get("path") or ""))
    if op == "check_staleness":
        return store.check_staleness(
            str(args.get("path") or ".pi/artifacts"),
            use_live_session=True,
        )
    raise ValueError(f"unsupported batch op {op!r}")


def execute_batch(
    ops: Sequence[dict[str, Any]],
    *,
    persist_root: str | Path | None = None,
    inline_artifacts: bool = True,
) -> dict[str, Any]:
    """Run ``ops`` in sequence on the open IDA session and return ``pi.batch/1``."""
    from .. import session

    if not ops or len(ops) > MAX_BATCH_OPS:
        raise ValueError(f"batch requires 1..{MAX_BATCH_OPS} operations (got {len(ops)})")

    t_batch0 = time.monotonic()
    results: list[dict[str, Any]] = []
    succeeded = 0
    failed = 0
    warnings: list[str] = []

    for idx, spec in enumerate(ops):
        op_name = str(spec.get("op") or "")
        op_args = dict(spec.get("args") or {})
        t0 = time.monotonic()
        try:
            sub_art = contracts.enforce_size(_dispatch_single(op_name, op_args))
            out_sha = store.artifact_out_sha(sub_art)
            rec: dict[str, Any] = {
                "index": idx,
                "op": op_name,
                "ok": True,
                "ms": round((time.monotonic() - t0) * 1000.0, 2),
                "schema": str(sub_art["schema"]),
                "out_sha": out_sha,
                "summary": _summarize_sub_artifact(sub_art),
            }
            if persist_root is not None and spec.get("persist", True):
                saved = store.persist_artifact(sub_art, persist_root)
                rec["persisted_path"] = str(
                    Path(saved["path"]).relative_to(Path(persist_root).expanduser().resolve())
                )
            if inline_artifacts:
                rec["artifact"] = sub_art
            results.append(rec)
            succeeded += 1
        except Exception as exc:  # noqa: BLE001
            results.append(
                {
                    "index": idx,
                    "op": op_name or "unknown",
                    "ok": False,
                    "ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "error": contracts.scrub(str(exc), 240),
                }
            )
            failed += 1

    out = contracts.envelope(
        contracts.SCHEMA_BATCH,
        prov_block=session.prov_block(),
        total_ops=len(ops),
        succeeded_ops=succeeded,
        failed_ops=failed,
        total_ms=round((time.monotonic() - t_batch0) * 1000.0, 2),
        results=results,
        warnings=warnings,
    )

    # If inline sub-artifacts push batch above 64 KiB, strip inline `artifact` bodies cleanly
    if len(json.dumps(out, ensure_ascii=False).encode("utf-8")) > contracts.MAX_ARTIFACT_BYTES:
        for r in out["results"]:
            r.pop("artifact", None)
        out["warnings"].append(
            "inline sub-artifacts omitted to stay within 64 KiB cap; summaries and persisted_path retained"
        )

    schema_registry.assert_valid_artifact(out, expected_kind="batch")
    return out
