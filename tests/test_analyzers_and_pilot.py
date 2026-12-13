"""Headless IDA 9.4 integration tests across graph, taint, symbolic, struct, crash, and pilot."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

_TEST_CACHE = Path(tempfile.mkdtemp(prefix="pi-ida-integ-"))
os.environ.setdefault("PI_IDA_IDB_DIR", str(_TEST_CACHE / "idbs"))
os.environ.setdefault("PI_IDA_LOCK_DIR", str(_TEST_CACHE / "locks"))

from pi_ida import (  # noqa: E402
    constr,
    contracts,
    crash,
    graph,
    harness,
    micro,
    schema_registry,
    session,
    struct,
)
from pi_ida.ledger import sandbox  # noqa: E402


def teardown_module(module) -> None:  # noqa: ARG001
    session.close_target(save=False)
    shutil.rmtree(_TEST_CACHE, ignore_errors=True)


INTEG_C = r"""
#include <stddef.h>
#include <stdint.h>

static uint64_t g_magic = 0x54524143454c4447ULL;

__attribute__((noinline))
int sink_store(uint64_t x, size_t n) {
    if (n >= 8 && (x ^ 0x1122334455667788ULL) == 0x54524143454c4447ULL) {
        g_magic = x;
        return 1;
    }
    return 0;
}

__attribute__((noinline))
int entry_gate(const uint8_t *buf, size_t len) {
    if (len < 8) return -1;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)buf[i]) << (i * 8);
    }
    return sink_store(v, len) + 1;
}

__attribute__((noinline, used))
int main(int argc, char **argv) {
    const uint8_t *sample = (argc > 1) ? (const uint8_t *)argv[1] : (const uint8_t *)"00000000";
    return entry_gate(sample, (size_t)(argc + 8));
}
"""


@pytest.fixture(scope="module")
def integ_elf(tmp_path_factory) -> dict[str, object]:
    d = tmp_path_factory.mktemp("integ-bin")
    src = d / "integ.c"
    elf = d / "integ.elf"
    src.write_text(INTEG_C.lstrip(), encoding="utf-8")
    subprocess.run(
        ["cc", "-O2", "-fno-ipa-cp", "-fno-inline", "-fno-pie", "-no-pie", "-o", str(elf), str(src)],
        check=True,
    )
    nm_out = subprocess.run(
        ["nm", "--defined-only", str(elf)], check=True, capture_output=True, text=True
    ).stdout
    syms = {
        parts[2]: int(parts[0], 16)
        for line in nm_out.splitlines()
        if len(parts := line.split()) == 3
    }
    # Build struct fixture shared object (matching fixtures_struct.c header)
    struct_src = REPO / "tests" / "fixtures_struct.c"
    struct_unstripped = d / "fixtures_struct.full.so"
    struct_elf = d / "fixtures_struct.so"
    subprocess.run(
        ["clang", "-O2", "-fPIC", "-shared", "-o", str(struct_unstripped), str(struct_src)],
        check=True,
    )
    nm_struct = subprocess.run(
        ["nm", "--defined-only", str(struct_unstripped)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    struct_syms = {
        parts[2]: int(parts[0], 16)
        for line in nm_struct.splitlines()
        if len(parts := line.split()) == 3
    }
    subprocess.run(["strip", "--strip-all", "-o", str(struct_elf), str(struct_unstripped)], check=True)
    return {"elf": elf, "syms": syms, "struct_elf": struct_elf, "struct_syms": struct_syms}


def test_graph_taint_constraints_solve_and_harness_schemas(integ_elf):
    elf = integ_elf["elf"]
    syms = integ_elf["syms"]
    session.close_target(save=False)
    st = session.open_target(elf)
    try:
        sess_art = session.session_artifact(st)
        schema_registry.assert_valid_artifact(sess_art, "session")

        # Graph queries
        c_art = graph.callers(syms["sink_store"])
        schema_registry.assert_valid_artifact(c_art, "graph")
        assert hex(syms["entry_gate"]) in c_art["answer"]

        r_art = graph.reach(syms["sink_store"], depth=2)
        schema_registry.assert_valid_artifact(r_art, "graph")
        assert hex(syms["main"]) in r_art["answer"]

        d_art = graph.depth(syms["main"], 2)
        schema_registry.assert_valid_artifact(d_art, "graph")
        assert d_art["count"] >= 1

        # Taint closure at the gate branch / store inside sink_store
        def _taint_for_sink_branch(fn_ea: int) -> tuple[dict, dict]:
            hx = session.hexrays()
            mba_local = micro.mba_for(fn_ea)
            branch_ea = None
            for _bidx, ins in micro.iter_insns(mba_local):
                if ins.opcode in (hx.m_jz, hx.m_jnz, hx.m_jb, hx.m_jae, hx.m_stx):
                    branch_ea = int(ins.ea)
                    break
            s_ea = branch_ea if branch_ea is not None else micro.default_sink(mba_local)
            cl_local = micro.closure(mba_local, s_ea)
            art_local = contracts.envelope(
                contracts.SCHEMA_TAINT,
                prov_block=session.prov_block(ea=fn_ea, maturity="MMAT_GLBOPT3"),
                sink=contracts.addr(s_ea),
                histogram=micro.histogram(mba_local),
                closure=cl_local,
            )
            return art_local, cl_local

        t_sink_art, cl_sink = _taint_for_sink_branch(syms["sink_store"])
        schema_registry.assert_valid_artifact(t_sink_art, "taint")
        sink_args = {a["arg"] for a in cl_sink["args"]}
        assert {"arg0", "arg1"} & sink_args, cl_sink

        # Static constraints + solve non-gate safety check
        cs_art = constr.static_constraints(syms["sink_store"])
        schema_registry.assert_valid_artifact(cs_art, "constraints")
        assert cs_art["constraints"]

        sv_art = constr.solve(syms["main"])
        schema_registry.assert_valid_artifact(sv_art, "solve")

        # Harness spec
        h_art = harness.build_spec(syms["entry_gate"])
        schema_registry.assert_valid_artifact(h_art, "harness")
        assert "LLVMFuzzerTestOneInput" in h_art.get("code", "")

        # Crash report normalization with synthetic untrusted casrep
        casrep_file = Path(elf).parent / "sample.casrep"
        casrep_file.write_text(
            json.dumps(
                {
                    "Date": "2026-11-17T00:00:00Z",
                    "ExecutablePath": str(elf),
                    "CrashSeverity": {
                        "Type": "NOT_EXPLOITABLE",
                        "ShortDescription": "SegFaultOnPc",
                        "Description": "Fault\x1b[31mInjected",
                    },
                    "Crashline": "",
                    "Stacktrace": [f"#0 {hex(syms['sink_store'])} in sink_store ()"],
                    "Registers": {"rip": hex(syms["sink_store"]), "rdi": "0x0"},
                    "ProcMaps": [f"0x400000-0x405000 r-xp 00000000 00:00 0 {elf}"],
                }
            ),
            encoding="utf-8",
        )
        cr_art = crash.normalize(str(casrep_file))
        schema_registry.assert_valid_artifact(cr_art, "crash")
        assert "\x1b" not in cr_art["severity"]["description"]
    finally:
        session.close_target(save=False)


def test_struct_layout_recovery_on_fixture(integ_elf):
    struct_elf = integ_elf["struct_elf"]
    syms = integ_elf["struct_syms"]
    session.close_target(save=False)
    art = struct.recover(struct_elf, syms["pi_entry"])
    schema_registry.assert_valid_artifact(art, "struct")
    kinds_by_off = {f["offset"]: f["kind"] for f in art["fields"]}
    assert kinds_by_off.get(0x18) == "callback"
    assert kinds_by_off.get(0x10) == "buffer"
    assert len(art["fields"]) == 7

    neg = struct.recover(struct_elf, syms["pi_unrelated"])
    schema_registry.assert_valid_artifact(neg, "struct")
    assert neg["fields"] == []


def test_governance_pilot_enforces_all_boundaries():
    report = sandbox.run_governance_pilot()
    schema_registry.assert_valid_artifact(report, "pilot")
    assert report["all_boundaries_enforced"] is True, report["checks"]
    assert report["cost_ledger"]["unexpected_failures"] == 0
