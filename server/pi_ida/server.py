"""MCP stdio server: single-threaded idalib host with provenance & audit logging."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

sys.path.insert(
    0, os.path.join(os.environ.get("IDADIR", "/opt/ida-pro-9.4"), "idalib", "python")
)

from mcp.server.fastmcp import FastMCP  # noqa: E402

from . import contracts  # noqa: E402

mcp = FastMCP("pi-ida")


def _audit_path() -> Path:
    return Path(os.environ.get("PI_IDA_AUDIT", "var/audit.jsonl"))


async def _run(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Execute ``fn`` on the main event-loop thread (required by idalib signal init)."""
    return fn(*args, **kwargs)


def _enforce_size(out: dict[str, Any]) -> dict[str, Any]:
    return contracts.enforce_size(out)


def _audit(tool: str, args: dict[str, Any], out: dict[str, Any], t0: float) -> None:
    rec = {
        "ts": round(time.time(), 3),
        "tool": tool,
        "args_sha": hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16],
        "schema": out.get("schema"),
        "out_sha": contracts.sha256_json(out, prefix=16),
        "bytes": len(json.dumps(out, ensure_ascii=False).encode("utf-8")),
        "ms": round((time.time() - t0) * 1000, 1),
        "prov": out.get("prov"),
    }
    apath = _audit_path()
    apath.parent.mkdir(parents=True, exist_ok=True)
    with apath.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


@mcp.tool()
async def ida_open(binary: str) -> dict[str, Any]:
    """Open a binary in IDA (headless idalib). Every other tool operates on this session."""
    t0 = time.time()
    from . import session

    st = await _run(session.open_target, binary)
    out = session.session_artifact(st)
    _audit("ida_open", {"binary": binary}, out, t0)
    return out


@mcp.tool()
async def ida_harness_spec(
    ea: str, mode: str | None = None, max_len: int = 4096
) -> dict[str, Any]:
    """Parameter map, init sequence, gate list and compiling LLVMFuzzerTestOneInput."""
    t0 = time.time()
    from . import harness

    out = await _run(harness.build_spec, contracts.ea_int(ea), mode, max_len)
    out = _enforce_size(out)
    _audit("ida_harness_spec", {"ea": ea, "mode": mode}, out, t0)
    return out


@mcp.tool()
async def ida_taint_closures(ea: str, max_depth: int = 64) -> dict[str, Any]:
    """Backward register/stack taint closure from a sink instruction (tier T0)."""
    t0 = time.time()
    from . import micro, session

    def work() -> dict[str, Any]:
        target_ea = contracts.ea_int(ea)
        mba = micro.mba_for(target_ea)
        cl = micro.closure(mba, target_ea, max_depth)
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

    out = _enforce_size(await _run(work))
    _audit("ida_taint_closures", {"ea": ea}, out, t0)
    return out


@mcp.tool()
async def ida_crash_normalize(casrep: str) -> dict[str, Any]:
    """CASR .casrep -> pi.crash/1, with fault PC and target-frame PC resolved separately."""
    t0 = time.time()
    from . import crash

    out = _enforce_size(await _run(crash.normalize, casrep))
    _audit("ida_crash_normalize", {"casrep": casrep}, out, t0)
    return out


@mcp.tool()
async def ida_constraint_set(ea: str) -> dict[str, Any]:
    """Static boundary constraints for a function as z3-checked SMT-LIB2 (tier T0)."""
    t0 = time.time()
    from . import constr

    out = _enforce_size(await _run(constr.static_constraints, contracts.ea_int(ea)))
    _audit("ida_constraint_set", {"ea": ea}, out, t0)
    return out


@mcp.tool()
async def ida_solve(ea: str) -> dict[str, Any]:
    """Solve the gate comparison at an address into the input bytes that take it (tier T0)."""
    t0 = time.time()
    from . import constr

    out = _enforce_size(await _run(constr.solve, contracts.ea_int(ea)))
    _audit("ida_solve", {"ea": ea}, out, t0)
    return out


@mcp.tool()
async def ida_callers(ea: str) -> dict[str, Any]:
    """Functions owning a call site to ``ea``, direct or IDA-resolved indirect (``pi.graph/1``)."""
    t0 = time.time()
    from . import graph

    out = _enforce_size(await _run(graph.callers, contracts.ea_int(ea)))
    _audit("ida_callers", {"ea": ea}, out, t0)
    return out


@mcp.tool()
async def ida_xrefs(ea: str) -> dict[str, Any]:
    """Functions holding a data reference (dr_R/dr_W/dr_O) to the global at ``ea``."""
    t0 = time.time()
    from . import graph

    out = _enforce_size(await _run(graph.xrefs, contracts.ea_int(ea)))
    _audit("ida_xrefs", {"ea": ea}, out, t0)
    return out


@mcp.tool()
async def ida_reach(ea: str, depth: int = 3) -> dict[str, Any]:
    """Functions that reach ``ea`` within ``depth`` call hops (sink excluded)."""
    t0 = time.time()
    from . import graph

    out = _enforce_size(await _run(graph.reach, contracts.ea_int(ea), depth))
    _audit("ida_reach", {"ea": ea, "depth": depth}, out, t0)
    return out


@mcp.tool()
async def ida_depth(entry_ea: str, d: int) -> dict[str, Any]:
    """Number of functions at shortest call-graph distance exactly ``d`` from ``entry_ea``."""
    t0 = time.time()
    from . import graph

    out = _enforce_size(await _run(graph.depth, contracts.ea_int(entry_ea), d))
    _audit("ida_depth", {"entry_ea": entry_ea, "d": d}, out, t0)
    return out


@mcp.tool()
async def ida_cmp_pairs(path: str = "") -> dict[str, Any]:
    """Aggregate runtime compare operands captured by the LD_PRELOAD interposer (``pi.cmp/1``)."""
    t0 = time.time()
    from .analysis import cmp_capture

    out = await _run(cmp_capture.aggregate_cmp_log, path)
    _audit("ida_cmp_pairs", {"path": path or os.environ.get("PI_CMP_LOG", "var/cmp.jsonl")}, out, t0)
    return out


@mcp.tool()
async def ida_struct_layout(ea: str, max_depth: int = 12) -> dict[str, Any]:
    """Recover the composite struct/ABI layout a function works on (``pi.struct/1``)."""
    t0 = time.time()
    from .struct import recover as recover_struct

    out = _enforce_size(await _run(recover_struct, None, contracts.ea_int(ea), max_depth))
    _audit("ida_struct_layout", {"ea": ea, "max_depth": max_depth}, out, t0)
    return out


@mcp.tool()
async def ida_diff_match(a: str, b: str, limit: int = 40) -> dict[str, Any]:
    """Match functions across two builds and rank diverged pairs (``pi.match/1``).

    Automatically preserves and restores any currently open IDA session.
    """
    t0 = time.time()
    from .analysis import binary_diff

    out = await _run(binary_diff.diff_match, a, b, limit)
    _audit("ida_diff_match", {"a": a, "b": b, "limit": limit}, out, t0)
    return out


@mcp.tool()
async def ida_check_staleness(path: str = ".pi/artifacts") -> dict[str, Any]:
    """Check stored artifacts against the live IDA session's binary, IDB, and func_epoch."""
    t0 = time.time()
    from .ledger import store

    out = await _run(
        store.check_staleness,
        path,
        audit_path=_audit_path(),
        use_live_session=True,
    )
    _audit("ida_check_staleness", {"path": path}, out, t0)
    return out


@mcp.tool()
async def ida_verify_claim(
    claim_path: str,
    binary: str = "",
    use_sandbox: bool = False,
) -> dict[str, Any]:
    """Verify a ``pi.claim/1`` ledger and execute its deterministic replay matrix."""
    t0 = time.time()
    from . import session
    from .ledger import claims

    def work() -> dict[str, Any]:
        target_bin = binary or session.state()["path"]
        return claims.verify_claim_ledger(
            claim_path,
            binary_path=target_bin,
            root_dir=Path.cwd(),
            audit_path=_audit_path(),
            use_sandbox=use_sandbox,
        )

    out = _enforce_size(await _run(work))
    _audit("ida_verify_claim", {"claim_path": claim_path, "binary": binary, "use_sandbox": use_sandbox}, out, t0)
    return out


@mcp.tool()
async def ida_draft_claim(
    question: str,
    claims_spec: list[dict[str, Any]],
    replay_matrix: list[dict[str, Any]] | None = None,
    binary: str = "",
    claim_id: str = "",
    out_path: str = "claim_ledger.json",
    handoff_out: str = "continuation_handoff.md",
    verify: bool = True,
    use_sandbox: bool = False,
) -> dict[str, Any]:
    """Assemble, validate, verify, and persist a ``pi.claim/1`` ledger + handoff in one call."""
    t0 = time.time()
    from . import session
    from .ledger import claims

    def work() -> dict[str, Any]:
        target_bin = binary
        idb_name: str | None = None
        idb_sha: str | None = None
        if not target_bin:
            st = session.state()
            target_bin = st["path"]
            idb_name = Path(st["idb"]).name
            idb_sha = st.get("idb_sha256")
        return claims.draft_claim_ledger(
            binary_path=target_bin,
            question=question,
            claims_spec=claims_spec,
            replay_matrix=replay_matrix,
            claim_id=claim_id or None,
            root_dir=Path.cwd(),
            audit_path=_audit_path(),
            out_path=out_path or None,
            handoff_out=handoff_out or None,
            verify=verify,
            use_sandbox=use_sandbox,
            idb_name=idb_name,
            idb_sha256=idb_sha,
        )

    out = _enforce_size(await _run(work))
    _audit(
        "ida_draft_claim",
        {"claim_id": claim_id, "out_path": out_path, "n_claims": len(claims_spec)},
        out,
        t0,
    )
    return out


@mcp.tool()
async def ida_batch(
    ops: list[dict[str, Any]],
    persist_root: str = "",
    inline_artifacts: bool = True,
) -> dict[str, Any]:
    """Execute up to 16 analysis operations in one MCP round-trip (``pi.batch/1``)."""
    t0 = time.time()
    from .analysis import batch_ops

    out = await _run(
        batch_ops.execute_batch,
        ops,
        persist_root=persist_root or None,
        inline_artifacts=inline_artifacts,
    )
    _audit("ida_batch", {"ops_count": len(ops), "persist_root": persist_root}, out, t0)
    return out


@mcp.tool()
async def ida_insn_cmp_run(
    args_list: list[str] | None = None,
    stdin_hex: str = "",
    log_path: str = "",
    append: bool = False,
) -> dict[str, Any]:
    """Run the open target under hybrid ptrace instruction + LD_PRELOAD compare tracer (``pi.cmp/1``).

    Captures both dynamic libc comparisons and compiler-inlined -O2 register/SSE comparisons.
    """
    t0 = time.time()
    from . import session
    from .analysis import cmp_capture

    def work() -> dict[str, Any]:
        st = session.state()
        target_log = log_path or os.environ.get("PI_CMP_LOG", "var/cmp.jsonl")
        stdin_b = bytes.fromhex(stdin_hex) if stdin_hex else b""
        cmp_capture.run_with_interposer(
            st["path"],
            args_list or (),
            stdin_bytes=stdin_b,
            log_path=target_log,
            append=append,
            insn_trace=True,
        )
        return cmp_capture.aggregate_cmp_log(target_log, session_state=st)

    out = _enforce_size(await _run(work))
    _audit("ida_insn_cmp_run", {"args_list": args_list or [], "append": append}, out, t0)
    return out


@mcp.tool()
async def ida_transact_mutations(
    mutations: list[dict[str, Any]],
    commit: bool = False,
    claim_path: str = "",
) -> dict[str, Any]:
    """Speculatively test or commit IDB renames/prototypes/comments with rollback safety (``pi.mutation/1``)."""
    t0 = time.time()
    from .ledger import transactions

    out = _enforce_size(
        await _run(
            transactions.transact_mutations,
            mutations,
            commit=commit,
            claim_path=claim_path,
        )
    )
    _audit("ida_transact_mutations", {"count": len(mutations), "commit": commit}, out, t0)
    return out


def run_selftest(binary: str | None = None, ea_hex: str | None = None) -> dict[str, Any]:
    """Portable smoke test building its own throwaway ELF when ``binary`` is omitted."""
    from . import graph, harness, schema_registry, session

    tmp_dir: Path | None = None
    try:
        if binary is None:
            tmp_dir = Path(tempfile.mkdtemp(prefix="pi-ida-selftest-"))
            src = tmp_dir / "smoke.c"
            src.write_text(
                "#include <stddef.h>\n"
                "__attribute__((noinline)) int check_gate(const unsigned char *p, size_t n) {\n"
                "  if (n >= 4 && p[0] == 0x54 && p[1] == 0x4c) return 1;\n"
                "  return 0;\n"
                "}\n"
                "int main(void) { unsigned char b[4] = {0}; return check_gate(b, 4); }\n",
                encoding="utf-8",
            )
            elf = tmp_dir / "smoke.elf"
            subprocess.run(["cc", "-O2", "-fno-pie", "-no-pie", "-o", str(elf), str(src)], check=True)
            nm_out = subprocess.run(
                ["nm", "--defined-only", str(elf)], check=True, capture_output=True, text=True
            ).stdout
            sym_ea = next(
                int(line.split()[0], 16)
                for line in nm_out.splitlines()
                if len(line.split()) == 3 and line.split()[2] == "check_gate"
            )
            target_bin = str(elf)
            target_ea = sym_ea
        else:
            target_bin = binary
            target_ea = contracts.ea_int(ea_hex) if ea_hex else 0x4BE0

        st = session.open_target(target_bin)
        sess_art = session.session_artifact(st)
        schema_registry.assert_valid_artifact(sess_art, "session")
        callers_art = graph.callers(target_ea)
        schema_registry.assert_valid_artifact(callers_art, "graph")
        spec = harness.build_spec(target_ea)
        schema_registry.assert_valid_artifact(spec, "harness")
        return {
            "status": "ok",
            "binary_sha256": st["sha256"],
            "ea": contracts.addr(target_ea),
            "callers_count": callers_art["count"],
            "harness_mode": spec.get("harness_mode"),
        }
    finally:
        session.close_target(save=False)
        if tmp_dir is not None:
            import shutil

            shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="python -m pi_ida.server")
    ap.add_argument("--selftest", action="store_true", help="run portable headless IDA smoke test")
    ap.add_argument("--binary", default=None, help="optional binary path for --selftest")
    ap.add_argument("--ea", default=None, help="optional hex EA for --selftest")
    a = ap.parse_args(argv)
    if a.selftest:
        res = run_selftest(a.binary, a.ea)
        print(json.dumps(res, indent=2))
        return
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
