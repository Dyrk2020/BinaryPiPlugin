"""Zero-IDA Claim Ledger, stateful replay matrix, and anti-overclaim tests."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

from pi_ida import contracts  # noqa: E402
from pi_ida.ledger import claims, store  # noqa: E402

# Stateful multi-request utility modeling cross-session binary investigation & QA replay:
# - Reads 4-byte big-endian unsigned request words from stdin until EOF.
# - Retains an accumulator across requests inside a single process (`retained_acc`),
#   so identical requests yield DIFFERENT outputs in `single_process_retained` vs
#   `fresh_process_per_input`.
# - Masks input by `0x1ffu` (9-bit width): inputs `0x00000040` and `0x00000080`
#   cannot separate an 8-bit unsigned width hypothesis (`& 0xff`) from a 32-bit or
#   9-bit hypothesis until `0x00000180` is tested!
RETAINED_FIXTURE_C = r"""
#include <stdint.h>
#include <stdio.h>

static uint32_t retained_acc = 0u;

int main(void) {
    unsigned char req[4];
    while (fread(req, 1, 4, stdin) == 4) {
        uint32_t val = ((uint32_t)req[0] << 24) |
                       ((uint32_t)req[1] << 16) |
                       ((uint32_t)req[2] << 8)  |
                       ((uint32_t)req[3]);
        uint32_t masked = val & 0x1ffu;
        retained_acc += masked;
        printf("%08x\n", retained_acc);
        fflush(stdout);
    }
    return 0;
}
"""


@pytest.fixture()
def stateful_bundle(tmp_path: Path) -> dict[str, Path]:
    src = tmp_path / "stateful.c"
    exe = tmp_path / "stateful.stripped"
    src.write_text(RETAINED_FIXTURE_C.lstrip(), encoding="utf-8")
    subprocess.run(["cc", "-O2", "-o", str(exe), str(src)], check=True)
    subprocess.run(["strip", "--strip-all", str(exe)], check=True)

    bin_sha = contracts.sha256_file(exe)
    graph_art = contracts.envelope(
        contracts.SCHEMA_GRAPH,
        prov_block=contracts.prov(bin_sha, "<test-idb>"),
        query={"kind": "xrefs", "ea": "0x404028"},
        answer=["0x401060"],
        count=1,
    )
    saved = store.persist_artifact(graph_art, tmp_path, kind="graph")
    return {"root": tmp_path, "exe": exe, "artifact": Path(saved["path"]), "digest": saved["digest"]}


def _base_claim_doc(bundle: dict[str, Path], width_status: str = "unresolved") -> dict:
    bin_sha = contracts.sha256_file(bundle["exe"])
    rel_art = str(bundle["artifact"].relative_to(bundle["root"]))
    return contracts.envelope(
        contracts.SCHEMA_CLAIM,
        prov_block=contracts.prov(bin_sha, "<no-ida-qa>", ir=contracts.IR_LEDGER),
        claim_id="QA-COMPAT-01",
        question="Does output depend on cross-request retained state, and what is the effective input width?",
        claims=[
            {
                "id": "CLM-STATE-01",
                "statement": "Identical 4-byte requests accumulate across calls within one process and reset across process restarts.",
                "status": "witnessed",
                "scope": {
                    "state_retention": "process_retained",
                    "object_lifetime": "static_storage",
                    "tested_inputs_only": True,
                },
                "evidence_refs": [
                    {
                        "artifact_path": rel_art,
                        "artifact_sha256": bundle["digest"],
                        "schema": "pi.graph/1",
                        "ea": "0x404028",
                    }
                ],
                "hypotheses": {
                    "supported": ["process-retained accumulator"],
                    "unresolved_alternatives": [],
                    "discriminates": ["process_retained vs request_ephemeral"],
                    "does_not_discriminate": [],
                },
            },
            {
                "id": "CLM-WIDTH-02",
                "statement": "Input word width above bit 7 is not separated by 0x00000040 / 0x00000080 runs alone.",
                "status": width_status,
                "scope": {
                    "state_retention": "process_retained",
                    "object_lifetime": "static_storage",
                    "tested_inputs_only": True,
                },
                "evidence_refs": [],
                "hypotheses": {
                    "supported": ["at least 8 unsigned bits participate"],
                    "unresolved_alternatives": [
                        "8-bit unsigned truncation (val & 0xff)",
                        "wider 9-to-32-bit mask (e.g. val & 0x1ff or full uint32_t)",
                    ],
                    "discriminates": [],
                    "does_not_discriminate": ["0x00000080 fits inside both uint8_t and wider masks"],
                },
            },
        ],
        replay_matrix=[
            {
                "case_id": "RPL-01-RETAINED",
                "mode": "single_process_retained",
                "inputs_hex": ["00000040", "00000080"],
                "expected_outputs_hex": ["3030303030303430", "3030303030306330"],
                "separates_hypotheses": True,
                "purpose": "Two sequential inputs in one process yield 0x40 then 0xc0 (retained state).",
            },
            {
                "case_id": "RPL-02-FRESH-RESTART",
                "mode": "fresh_process_per_input",
                "inputs_hex": ["00000040", "00000080"],
                "expected_outputs_hex": ["3030303030303430", "3030303030303830"],
                "separates_hypotheses": True,
                "purpose": "Restarting between the same two inputs yields 0x40 then 0x80.",
            },
        ],
    )


def test_zero_ida_claim_ledger_verifies_replays_and_preserves_unresolved(stateful_bundle):
    doc = _base_claim_doc(stateful_bundle, width_status="unresolved")
    verified = claims.verify_claim_ledger(
        doc,
        binary_path=stateful_bundle["exe"],
        root_dir=stateful_bundle["root"],
        use_sandbox=True,
    )
    v = verified["verification"]
    assert v["verified"] is True, v
    assert v["artifacts_checked"] == 1
    assert v["replays_passed"] == 2
    assert v["replays_total"] == 2
    assert v["unresolved_preserved"] is True
    assert v["overclaim_errors"] == []

    handoff = claims.render_continuation_handoff(verified)
    assert "UNRESOLVED ALTERNATIVES (DO NOT PROMOTE TO FACT)" in handoff
    assert "8-bit unsigned truncation" in handoff


def test_zero_ida_claim_ledger_rejects_overclaimed_unresolved_hypothesis(stateful_bundle):
    # Falsely promoting CLM-WIDTH-02 to 'witnessed' while unresolved_alternatives exist MUST fail!
    bad_doc = _base_claim_doc(stateful_bundle, width_status="witnessed")
    verified = claims.verify_claim_ledger(
        bad_doc,
        binary_path=stateful_bundle["exe"],
        root_dir=stateful_bundle["root"],
    )
    v = verified["verification"]
    assert v["verified"] is False
    assert v["unresolved_preserved"] is False
    assert any("CLM-WIDTH-02" in err for err in v["overclaim_errors"])


def test_offline_staleness_detects_modified_binary(stateful_bundle, tmp_path: Path):
    other_bin = tmp_path / "other.bin"
    other_bin.write_bytes(b"\x7fELF_DIFFERENT_BINARY_BYTES")

    fresh = store.check_staleness(
        stateful_bundle["artifact"],
        binary_path=stateful_bundle["exe"],
    )
    assert fresh["fresh_count"] == 1 and fresh["stale_count"] == 0

    stale = store.check_staleness(
        stateful_bundle["artifact"],
        binary_path=other_bin,
    )
    assert stale["stale_count"] == 1
    assert stale["items"][0]["reason"] == contracts.STALE_BINARY


def test_draft_claim_auto_assembles_verifies_and_renders_handoff(stateful_bundle):
    rel_art = str(stateful_bundle["artifact"].relative_to(stateful_bundle["root"]))
    doc = claims.draft_claim_ledger(
        binary_path=stateful_bundle["exe"],
        question="Does state accumulate across calls, and is width above bit 7 resolved?",
        claims_spec=[
            {
                "id": "CLM-STATE-01",
                "statement": "Identical 4-byte requests accumulate within one process and reset across restarts.",
                "status": "witnessed",
                "state_retention": "process_retained",
                "object_lifetime": "static_storage",
                "evidence_paths": [rel_art],
                "supported": ["process-retained accumulator"],
                "discriminates": ["process_retained vs request_ephemeral"],
            },
            {
                "id": "CLM-WIDTH-02",
                "statement": "Input width above bit 7 remains unresolved on inputs <= 0x80.",
                "status": "unresolved",
                "state_retention": "process_retained",
                "object_lifetime": "static_storage",
                "unresolved_alternatives": ["8-bit (& 0xff)", "wider (>=9-bit)"],
                "does_not_discriminate": ["0x40 and 0x80 fit inside both masks"],
            },
        ],
        replay_matrix=[
            {
                "case_id": "RPL-01-RETAINED",
                "mode": "single_process_retained",
                "inputs_hex": ["00000040", "00000080"],
                "expected_outputs_hex": ["3030303030303430", "3030303030306330"],
                "separates_hypotheses": True,
                "purpose": "Retained state yields 0x40 then 0xc0.",
            },
            {
                "case_id": "RPL-02-FRESH",
                "mode": "fresh_process_per_input",
                "inputs_hex": ["00000040", "00000080"],
                "expected_outputs_hex": ["3030303030303430", "3030303030303830"],
                "separates_hypotheses": True,
                "purpose": "Fresh restarts yield 0x40 then 0x80.",
            },
        ],
        root_dir=stateful_bundle["root"],
        out_path="claim_ledger.json",
        handoff_out="continuation_handoff.md",
        verify=True,
        use_sandbox=True,
    )
    v = doc["verification"]
    assert v["verified"] is True, v
    assert v["sandbox_backend"] == "bwrap"
    assert v["artifacts_checked"] == 1
    assert v["replays_passed"] == 2
    assert (stateful_bundle["root"] / "claim_ledger.json").is_file()
    handoff_txt = (stateful_bundle["root"] / "continuation_handoff.md").read_text(encoding="utf-8")
    assert "UNRESOLVED ALTERNATIVES (DO NOT PROMOTE TO FACT)" in handoff_txt
    assert "CLM-STATE-01" in handoff_txt


def test_draft_claim_blocks_overclaim_and_path_escape(stateful_bundle):
    overclaimed = claims.draft_claim_ledger(
        binary_path=stateful_bundle["exe"],
        question="Overclaim check",
        claims_spec=[
            {
                "id": "CLM-OVER-01",
                "statement": "Claiming witnessed despite unresolved alternatives.",
                "status": "witnessed",
                "unresolved_alternatives": ["H_a", "H_b"],
            }
        ],
        root_dir=stateful_bundle["root"],
        verify=True,
    )
    assert overclaimed["verification"]["verified"] is False
    assert overclaimed["verification"]["unresolved_preserved"] is False

    with pytest.raises(ValueError, match="escapes project root"):
        claims.draft_claim_ledger(
            binary_path=stateful_bundle["exe"],
            question="Path escape check",
            claims_spec=[{"id": "CLM-1", "statement": "test", "status": "inferred"}],
            root_dir=stateful_bundle["root"],
            out_path="../escape.json",
            verify=False,
        )

    # Explicitly supplied missing audit_path MUST fail closed when evidence_paths are referenced.
    rel_art = str(stateful_bundle["artifact"].relative_to(stateful_bundle["root"]))
    missing_audit = claims.draft_claim_ledger(
        binary_path=stateful_bundle["exe"],
        question="Missing audit log fail-closed check",
        claims_spec=[
            {
                "id": "CLM-AUDIT-01",
                "statement": "Artifact claim with nonexistent audit log.",
                "status": "inferred",
                "evidence_paths": [rel_art],
            }
        ],
        root_dir=stateful_bundle["root"],
        audit_path=stateful_bundle["root"] / "nonexistent_audit.jsonl",
        verify=True,
    )
    assert missing_audit["verification"]["verified"] is False
    assert any("not present in supplied audit log" in e for e in missing_audit["verification"]["overclaim_errors"])
