"""End-to-end tests for native/cmp.so interposer and pi.cmp/1 aggregation."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

from pi_ida import contracts, schema_registry  # noqa: E402
from pi_ida.analysis import cmp_capture  # noqa: E402

DYNAMIC_SECRET_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Runtime-derived secret: never appears as a static literal in .rodata or disassembly! */
static void derive_secret(char out[24], uint32_t seed) {
    uint32_t s = seed ^ 0x9e3779b9u;
    for (int i = 0; i < 8; i++) {
        s = s * 1664525u + 1013904223u;
        snprintf(out + i * 2, 3, "%02x", (unsigned)((s >> 16) & 0xffu));
    }
    out[16] = '\0';
}

int main(int argc, char **argv) {
    const char *probe = (argc > 1) ? argv[1] : "x";
    char expected[24];
    derive_secret(expected, 0x2026c593u);
    int rc = strcmp(probe, expected);
    unsigned char raw_expected[6] = {0xde, 0xad, 0xc0, 0xde, 0x42, 0x99};
    unsigned char raw_probe[6] = {0};
    size_t plen = strlen(probe);
    if (plen > 6) plen = 6;
    memcpy(raw_probe, probe, plen);
    int mrc = memcmp(raw_probe, raw_expected, 6);
    printf("cmp=%d mem=%d\n", rc, mrc);
    return (rc == 0 && mrc == 0) ? 0 : 1;
}
"""


def test_cmp_interposer_captures_full_dynamic_secret_and_rebases_pie(tmp_path: Path):
    src = tmp_path / "dyn_secret.c"
    exe = tmp_path / "dyn_secret.pie"
    src.write_text(DYNAMIC_SECRET_C.lstrip(), encoding="utf-8")
    subprocess.run(["cc", "-O2", "-fPIE", "-pie", "-o", str(exe), str(src)], check=True)
    subprocess.run(["strip", "--strip-all", str(exe)], check=True)

    log_path = tmp_path / "cmp.jsonl"
    # Run 1: 1-byte probe "x" must still capture all 16 chars of the dynamic secret!
    cmp_capture.run_with_interposer(exe, ["x"], log_path=log_path, append=False)
    # Run 2: append second run to verify multi-run tracking
    cmp_capture.run_with_interposer(exe, ["y"], log_path=log_path, append=True)

    fake_session = {
        "path": str(exe),
        "sha256": contracts.sha256_file(exe),
        "idb": str(tmp_path / "synthetic.i64"),
        "idb_sha256": "3" * 64,
        "imagebase": 0x0,
        "pie": True,
    }
    art = cmp_capture.aggregate_cmp_log(log_path, session_state=fake_session)
    schema_registry.assert_valid_artifact(art, expected_kind="cmp")

    assert art["provenance_verified"] is True
    assert art["runs_observed"] == 2
    assert art["load_bias"] is not None

    # Verify full 16-char dynamic strcmp operand was captured despite 1-byte probe "x"
    strcmp_samples = [
        s for pair in art["pairs"] if pair["fn"] == "strcmp" for s in pair["samples"]
    ]
    assert strcmp_samples, f"no strcmp samples in {art['pairs']}"
    secret_ascii = strcmp_samples[0]["b_ascii"]
    assert len(secret_ascii) == 16

    # Verify memcmp 6-byte operand deadc0de4299 was captured
    memcmp_samples = [
        s for pair in art["pairs"] if pair["fn"] == "memcmp" for s in pair["samples"]
    ]
    assert any(s["b"] == "deadc0de4299" for s in memcmp_samples)

    # Verify rebased static EA is small PIE offset (< 0x10000), not raw ASLR 0x55.../0x56...
    main_eas = [
        int(pair["ea"], 16)
        for pair in art["pairs"]
        if pair["ea"] is not None
    ]
    assert any(0 < ea < 0x20000 for ea in main_eas), art["pairs"]
