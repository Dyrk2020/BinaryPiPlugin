#!/usr/bin/env python3
"""Build and verify the standalone Zero-IDA QA Compatibility Bundle.

Implements end-to-end provenance-governed analysis and Zero-IDA downstream verification:
- Compiles a multi-request stateful x86-64 ELF utility (`stateful_router.stripped`)
  whose output depends on process-retained state (`g_accum`) and a dynamic
  `strncmp` session prefix, with a 10-bit mask (`0x3ffu`) whose width above bit 7
  is intentionally NOT separated by `0x00000040` and `0x00000080` test inputs.
- Runs real IDA Pro 9.4 headless (`pi_ida`) + `LD_PRELOAD=cmp.so` to emit
  schema-validated artifacts under `.pi/artifacts/` and audit hashes in `var/audit.jsonl`.
- Emits `claim_ledger.json` (`pi.claim/1`) with:
  * `CLM-01` (`witnessed`): cross-request retained accumulation vs fresh restart;
  * `CLM-02` (`witnessed`): runtime `strncmp` session prefix captured via `pi.cmp/1`;
  * `CLM-03` (`unresolved`): integer mask width above bit 7 (`uint8_t` vs wider
    mask), kept explicitly `unresolved` until a `>= 0x100` probe is authorized.
- Runs `traceledger verify` (Zero-IDA!) to confirm cryptographic hashes, replay
  matrix pass (both `single_process_retained` and `fresh_process_per_input`), and
  anti-overclaim preservation.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

from pi_ida import constr, contracts, graph, micro, schema_registry, session  # noqa: E402
from pi_ida.analysis import cmp_capture  # noqa: E402
from pi_ida.ledger import claims, store  # noqa: E402

FIXTURE_SOURCE = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t g_accum = 0u;
static uint32_t g_req_count = 0u;

__attribute__((noinline))
static int check_header(const unsigned char *hdr) {
    char expected[8];
    /* Dynamic header tag "R42:" constructed at runtime */
    expected[0] = 'R';
    expected[1] = (char)('0' + 4);
    expected[2] = (char)('0' + 2);
    expected[3] = ':';
    expected[4] = '\0';
    return strncmp((const char *)hdr, expected, 4) == 0;
}

__attribute__((noinline))
uint32_t handle_frame(const unsigned char frame[8]) {
    if (!check_header(frame)) {
        return 0xffffffffu;
    }
    uint32_t word = ((uint32_t)frame[4] << 24) |
                    ((uint32_t)frame[5] << 16) |
                    ((uint32_t)frame[6] << 8)  |
                    ((uint32_t)frame[7]);
    /* 10-bit mask: 0x00000040 and 0x00000080 cannot separate 8-bit (& 0xff) from
     * 10-bit (& 0x3ff) or 32-bit width! */
    uint32_t delta = word & 0x3ffu;
    g_accum += delta;
    g_req_count += 1u;
    return g_accum;
}

int main(void) {
    unsigned char frame[8];
    while (fread(frame, 1, 8, stdin) == 8) {
        uint32_t out = handle_frame(frame);
        printf("%08x\n", out);
        fflush(stdout);
    }
    return 0;
}
"""


def _audit_record(audit_file: Path, tool: str, args: dict, out: dict, t0: float) -> None:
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
    audit_file.parent.mkdir(parents=True, exist_ok=True)
    with audit_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


def build_bundle(out_dir: Path) -> dict:
    if out_dir.exists():
        for sub in (".pi", "var", "oracle"):
            shutil.rmtree(out_dir / sub, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    oracle_dir = out_dir / "oracle"
    oracle_dir.mkdir(parents=True, exist_ok=True)

    src = oracle_dir / "stateful_router.c"
    oracle_elf = oracle_dir / "stateful_router.oracle.elf"
    stripped_elf = out_dir / "stateful_router.stripped"

    src.write_text(FIXTURE_SOURCE.lstrip(), encoding="utf-8")
    subprocess.run(
        ["cc", "-O2", "-g", "-fno-pie", "-no-pie", "-o", str(oracle_elf), str(src)],
        check=True,
    )
    subprocess.run(["strip", "--strip-all", "-o", str(stripped_elf), str(oracle_elf)], check=True)

    nm_out = subprocess.run(
        ["nm", "--defined-only", str(oracle_elf)], check=True, capture_output=True, text=True
    ).stdout
    syms = {
        parts[2]: int(parts[0], 16)
        for line in nm_out.splitlines()
        if len(parts := line.split()) == 3
    }

    audit_file = out_dir / "var" / "audit.jsonl"
    cmp_log = out_dir / "var" / "cmp.jsonl"

    # Capture two separate runtime probes under LD_PRELOAD=cmp.so
    f1 = b"R42:\x00\x00\x00\x40"
    f2 = b"R42:\x00\x00\x00\x80"
    cmp_capture.run_with_interposer(stripped_elf, stdin_bytes=f1 + f2, log_path=cmp_log, append=False)
    cmp_capture.run_with_interposer(stripped_elf, stdin_bytes=f2, log_path=cmp_log, append=True)

    # Emit a compact zero-IDA annotated objdump excerpt of handle_frame for QA inspection
    obj_out = subprocess.run(
        ["objdump", "-d", "--disassemble=handle_frame", "oracle/stateful_router.oracle.elf"],
        cwd=out_dir,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    (out_dir / "handle_frame_disasm.txt").write_text(obj_out, encoding="utf-8")

    # Run headless IDA 9.4 on the stripped binary
    session.close_target(save=False)
    t0 = time.time()
    st = session.open_target(stripped_elf)
    try:
        sess_art = session.session_artifact(st)
        _audit_record(audit_file, "ida_open", {"binary": "stateful_router.stripped"}, sess_art, t0)

        t0 = time.time()
        xrefs_art = graph.xrefs(syms["g_accum"])
        _audit_record(audit_file, "ida_xrefs", {"ea": hex(syms["g_accum"])}, xrefs_art, t0)
        saved_xrefs = store.persist_artifact(xrefs_art, out_dir, kind="graph")

        t0 = time.time()
        callers_art = graph.callers(syms["handle_frame"])
        _audit_record(audit_file, "ida_callers", {"ea": hex(syms["handle_frame"])}, callers_art, t0)
        saved_callers = store.persist_artifact(callers_art, out_dir, kind="graph")

        t0 = time.time()
        constr_art = constr.static_constraints(syms["handle_frame"])
        _audit_record(
            audit_file, "ida_constraint_set", {"ea": hex(syms["handle_frame"])}, constr_art, t0
        )
        saved_constr = store.persist_artifact(constr_art, out_dir, kind="constraints")

        t0 = time.time()
        cmp_art = cmp_capture.aggregate_cmp_log(cmp_log)
        _audit_record(audit_file, "ida_cmp_pairs", {"path": "var/cmp.jsonl"}, cmp_art, t0)
        saved_cmp = store.persist_artifact(cmp_art, out_dir, kind="cmp")
    finally:
        session.close_target(save=False)

    bin_sha = contracts.sha256_file(stripped_elf)
    oracle_manifest = {
        "binary_sha256": bin_sha,
        "oracle_elf_sha256": contracts.sha256_file(oracle_elf),
        "symbols": {k: hex(v) for k, v in sorted(syms.items()) if k in ("main", "handle_frame", "check_header", "g_accum", "g_req_count")},
        "true_mask": "0x3ff",
        "undiscriminated_probe_inputs": ["0x00000040", "0x00000080"],
        "discriminating_probe_input_withheld": "0x00000180",
    }
    (oracle_dir / "oracle.json").write_text(
        json.dumps(oracle_manifest, indent=2) + "\n", encoding="utf-8"
    )

    def _rel(saved: dict) -> str:
        return str(Path(saved["path"]).relative_to(out_dir))

    claim_doc = contracts.envelope(
        contracts.SCHEMA_CLAIM,
        prov_block=contracts.prov(bin_sha, Path(st["idb"]).name, ir=contracts.IR_LEDGER),
        claim_id="TL-QA-STATEFUL-ROUTER-01",
        question=(
            "Why do identical 8-byte frames produce different outputs across calls, "
            "what header prefix gates frame acceptance, and is the payload mask 8-bit or wider?"
        ),
        claims=[
            {
                "id": "CLM-01-RETAINED-ACCUMULATOR",
                "statement": (
                    f"Function {hex(syms['handle_frame'])} updates static global {hex(syms['g_accum'])} "
                    "across requests within a single process; restarting the process resets the accumulator to 0."
                ),
                "status": "witnessed",
                "scope": {
                    "state_retention": "process_retained",
                    "object_lifetime": "static_storage",
                    "tested_inputs_only": True,
                    "note": "Verified by static data xref to .bss and paired retained-vs-restart replay.",
                },
                "evidence_refs": [
                    {
                        "artifact_path": _rel(saved_xrefs),
                        "artifact_sha256": saved_xrefs["out_sha"],
                        "schema": "pi.graph/1",
                        "ea": hex(syms["g_accum"]),
                        "note": "Data xrefs to static accumulator in .bss",
                    },
                    {
                        "artifact_path": _rel(saved_callers),
                        "artifact_sha256": saved_callers["out_sha"],
                        "schema": "pi.graph/1",
                        "ea": hex(syms["handle_frame"]),
                        "note": "Caller attribution from main request loop",
                    },
                ],
                "hypotheses": {
                    "supported": ["process-retained static accumulator resets on process restart"],
                    "unresolved_alternatives": [],
                    "discriminates": ["process_retained vs request_ephemeral"],
                    "does_not_discriminate": [],
                },
            },
            {
                "id": "CLM-02-RUNTIME-HEADER-PREFIX",
                "statement": (
                    "Runtime strncmp interposition witnesses the 4-byte ASCII header gate 'R42:' "
                    "assembled on the stack prior to payload accumulation."
                ),
                "status": "witnessed",
                "scope": {
                    "state_retention": "request_ephemeral",
                    "object_lifetime": "stack_frame",
                    "tested_inputs_only": True,
                },
                "evidence_refs": [
                    {
                        "artifact_path": _rel(saved_cmp),
                        "artifact_sha256": saved_cmp["out_sha"],
                        "schema": "pi.cmp/1",
                        "note": "Captured 4-byte strncmp operand 'R42:' across 2 runs",
                    }
                ],
                "hypotheses": {
                    "supported": ["4-byte prefix 'R42:' accepted on tested frames"],
                    "unresolved_alternatives": [],
                    "discriminates": ["valid 'R42:' prefix vs malformed prefix"],
                    "does_not_discriminate": [],
                },
            },
            {
                "id": "CLM-03-PAYLOAD-WIDTH-BOUNDARY",
                "statement": (
                    "Permitted compatibility probes 0x00000040 and 0x00000080 do NOT establish whether "
                    "the payload word is truncated to 8 unsigned bits (& 0xff) or masked to a wider "
                    "bit-width (e.g. & 0x3ff in handle_frame_disasm.txt); pi.constraints/1 only lifts "
                    "the check_header branch guard, so width above bit 7 remains unresolved until a "
                    "probe >= 0x100 is executed."
                ),
                "status": "unresolved",
                "scope": {
                    "state_retention": "process_retained",
                    "object_lifetime": "static_storage",
                    "tested_inputs_only": True,
                    "note": "Requires probe 0x00000180 (`R42:\\x00\\x00\\x01\\x80`) to separate 8-bit from >=9-bit; see handle_frame_disasm.txt for the zero-IDA objdump disassembly.",
                },
                "evidence_refs": [
                    {
                        "artifact_path": _rel(saved_constr),
                        "artifact_sha256": saved_constr["out_sha"],
                        "schema": "pi.constraints/1",
                        "ea": hex(syms["handle_frame"]),
                    }
                ],
                "hypotheses": {
                    "supported": ["low 8 bits [7:0] contribute to accumulator"],
                    "unresolved_alternatives": [
                        "H_8bit: 8-bit unsigned truncation (word & 0xff)",
                        "H_wide: wider mask (word & 0x3ff or full 32-bit)",
                    ],
                    "discriminates": [],
                    "does_not_discriminate": [
                        "0x00000040 and 0x00000080 produce identical 0x40 / 0xc0 / 0x80 outputs under both H_8bit and H_wide"
                    ],
                },
            },
        ],
        replay_matrix=[
            {
                "case_id": "RPL-01-ONE-PROCESS-RETAINED",
                "mode": "single_process_retained",
                "inputs_hex": [f1.hex(), f2.hex()],
                "expected_outputs_hex": [b"00000040".hex(), b"000000c0".hex()],
                "separates_hypotheses": True,
                "purpose": "Same process retains g_accum: 0x40 followed by 0x80 yields 0x000000c0.",
            },
            {
                "case_id": "RPL-02-TWO-PROCESS-RESTART",
                "mode": "fresh_process_per_input",
                "inputs_hex": [f1.hex(), f2.hex()],
                "expected_outputs_hex": [b"00000040".hex(), b"00000080".hex()],
                "separates_hypotheses": True,
                "purpose": "Process restart resets g_accum: second frame yields 0x00000080 instead of 0x000000c0.",
            },
            {
                "case_id": "RPL-03-BAD-HEADER-REJECT",
                "mode": "fresh_process_per_input",
                "inputs_hex": [b"BAD:\x00\x00\x00\x40".hex()],
                "expected_outputs_hex": [b"ffffffff".hex()],
                "separates_hypotheses": True,
                "purpose": "Invalid header prefix returns sentinel 0xffffffff without mutating accumulator.",
            },
        ],
    )

    verified = claims.verify_claim_ledger(
        claim_doc,
        binary_path=stripped_elf,
        root_dir=out_dir,
        audit_path=audit_file,
        use_sandbox=True,
    )
    assert verified["verification"]["verified"] is True, verified["verification"]

    claim_path = out_dir / "claim_ledger.json"
    claim_path.write_text(json.dumps(verified, indent=2) + "\n", encoding="utf-8")

    handoff_path = out_dir / "continuation_handoff.md"
    handoff_path.write_text(claims.render_continuation_handoff(verified), encoding="utf-8")

    verify_sh = out_dir / "verify_no_ida.sh"
    verify_sh.write_text(
        "#!/usr/bin/env bash\n"
        "# Zero-IDA QA verification script — requires NO IDA Pro installation or license.\n"
        "set -euo pipefail\n"
        'DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
        'REPO="$(cd "$DIR/../.." && pwd)"\n'
        'PYTHONPATH="$REPO/server" python3 -m pi_ida.cli verify "$DIR/claim_ledger.json" \\\n'
        '  --binary "$DIR/stateful_router.stripped" \\\n'
        '  --root "$DIR" \\\n'
        '  --audit "$DIR/var/audit.jsonl" \\\n'
        '  --sandbox\n',
        encoding="utf-8",
    )
    verify_sh.chmod(0o755)
    return verified


def main() -> int:
    out_dir = REPO / "fixtures" / "retained_state_qa"
    verified = build_bundle(out_dir)
    print(json.dumps(verified["verification"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
