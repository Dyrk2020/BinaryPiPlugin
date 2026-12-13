"""Fixture builder and end-to-end tests for :mod:`pi_ida.diff`.

The fixture is one C source and its patched twin: the patch adds a bounds check
to ``lookup`` (``if (idx < 0 || idx >= 32) return -7;``) and touches nothing
else.  Both are compiled ``-O2`` with ``-no-pie`` (so the ELF symbol values are
the addresses IDA uses) and ``strip``-ed, and the symbol addresses are read from
the unstripped copies -- same code, same layout, only the symbol table differs.

The tests drive the real CLI for ``extract``/``match`` and call
``constraint_diff`` in-process:

* positive control: the patched function is the rank-1 (most diverged) pair,
  every other matched pair scores exactly 1.0;
* negative control: matching a document against itself yields no divergence
  (all scores 1.0, nothing unmatched), and ``constraint_diff`` reports nothing
  for an unchanged function;
* the added bounds check shows up as a constraint that exists only in the
  patched build.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "server"))

# The database cache is private to this test module: built once per run, and
# never left in the user's ~/.cache.  session.py reads the directories when it
# is imported, so this has to happen before the pi_ida import below; an outer
# harness that already chose a cache keeps its choice.
_CACHE = Path(tempfile.mkdtemp(prefix="pi-diff-test-"))
os.environ.setdefault("PI_IDA_IDB_DIR", str(_CACHE / "idbs"))
os.environ.setdefault("PI_IDA_LOCK_DIR", str(_CACHE / "locks"))

from pi_ida import diff  # noqa: E402

# ``@CHECK@`` is the only difference between the two builds: the vulnerable
# version reads ``buf[idx]`` unchecked, the patched one bounds it first.
SOURCE = r"""
#include <stdio.h>

#define N 64

static unsigned char table[N];

__attribute__((noinline))
int mix(int x, int seed)
{
    unsigned v = (unsigned)x * 2654435761u + (unsigned)seed;
    v ^= v >> 15;
    v *= 2246822519u;
    v ^= v >> 13;
    return (int)(v & 0xffffu);
}

__attribute__((noinline))
int checksum(const unsigned char *p, int n)
{
    int acc = 0;
    for (int i = 0; i < n; i++)
        acc += (int)p[i] * (i + 3);
    return acc;
}

__attribute__((noinline))
int dispatch(int op, int a, int b)
{
    switch (op & 3) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    default: return (a ^ b) + 11;
    }
}

__attribute__((noinline))
int lookup(const unsigned char *buf, int idx)
{
@CHECK@    unsigned v = (unsigned)buf[idx] * 7u + 1u;
    v ^= (unsigned)idx << 8;
    if (v > 0x0fff)
        v = 0x0abc;
    return (int)v;
}

int main(void)
{
    for (int i = 0; i < N; i++)
        table[i] = (unsigned char)(mix(i, 0x5a5a) & 0xff);
    int total = checksum(table, N);
    int pick = lookup(table, total & 0x3f);
    int result = dispatch(pick, total, 3);
    printf("%d %d %d\n", total, pick, result);
    return 0;
}
"""

CHECK = "    if (idx < 0 || idx >= 32)\n        return -7;\n"

SOURCES = {
    "vuln": SOURCE.replace("@CHECK@", ""),
    "patched": SOURCE.replace("@CHECK@", CHECK),
}

#: Functions the tests address by symbol.
SYMBOLS = ("lookup", "checksum", "mix", "dispatch", "main")


def symbol_ea(elf: Path, name: str) -> int:
    """Link-time address of ``name`` in an unstripped ELF (``nm`` order-free)."""
    out = subprocess.run(
        ["nm", "--defined-only", str(elf)], check=True, capture_output=True, text=True
    ).stdout
    for line in out.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] == name:
            return int(fields[0], 16)
    raise AssertionError(f"symbol {name!r} not found in {elf}")


def build_fixture(root: Path) -> dict[str, dict]:
    """Compile the vulnerable/patched pair and return the built paths and EAs.

    Each side comes back as ``{"source", "elf", "binary", "ea": {name: ea}}``,
    where ``binary`` is the stripped ELF the diff runs on and ``elf`` is the
    unstripped copy the symbol addresses were read from.
    """
    root.mkdir(parents=True, exist_ok=True)
    cc = os.environ.get("CC", "cc")
    built: dict[str, dict] = {}
    for side, source in SOURCES.items():
        src = root / f"{side}.c"
        src.write_text(source.lstrip(), encoding="utf-8")
        elf = root / f"{side}.elf"
        binary = root / f"{side}.stripped"
        subprocess.run(
            [cc, "-O2", "-fno-pie", "-no-pie", "-o", str(elf), str(src)],
            check=True, capture_output=True, text=True,
        )
        subprocess.run(["strip", "-o", str(binary), str(elf)], check=True,
                       capture_output=True, text=True)
        built[side] = {
            "source": src,
            "elf": elf,
            "binary": binary,
            "ea": {name: symbol_ea(elf, name) for name in SYMBOLS},
        }
    assert built["vuln"]["ea"]["lookup"] != 0
    assert built["patched"]["ea"]["lookup"] != 0
    return built


def teardown_module(module) -> None:  # noqa: ARG001 - pytest hook signature
    shutil.rmtree(_CACHE, ignore_errors=True)


def _cli(*argv, check: bool = True) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO / "server")
    return subprocess.run(
        [sys.executable, "-m", "pi_ida.diff", *map(str, argv)],
        cwd=str(REPO), env=env, check=check, capture_output=True, text=True,
    )


@pytest.fixture(scope="module")
def built(tmp_path_factory) -> dict[str, dict]:
    return build_fixture(tmp_path_factory.mktemp("diff-fixture"))


@pytest.fixture(scope="module")
def fingerprints(built, tmp_path_factory) -> dict[str, Path]:
    """Fingerprint documents produced by the real CLI, once per run."""
    out_dir = tmp_path_factory.mktemp("diff-docs")
    docs = {side: out_dir / f"{side}.json" for side in built}
    for side, path in docs.items():
        result = _cli("extract", built[side]["binary"], path)
        summary = json.loads(result.stdout)
        assert summary["count"] > 0
        assert Path(summary["out"]) == path
    return docs


def test_extract_reports_the_patched_function(built, fingerprints):
    doc = json.loads(fingerprints["vuln"].read_text(encoding="utf-8"))
    assert doc["schema"] == diff.SCHEMA_FINGERPRINT
    assert doc["count"] == len(doc["functions"])
    required = {"ea", "name", "in_degree", "out_degree", "bbl_count", "insn_count",
                "consts", "opcodes", "callers", "callees"}
    assert all(required <= set(item) for item in doc["functions"])
    entries = {int(item["ea"], 16): item for item in doc["functions"]}
    lookup = entries[built["vuln"]["ea"]["lookup"]]
    assert lookup["in_degree"] == 1 and lookup["out_degree"] == 0
    assert lookup["callers"] == [hex(built["vuln"]["ea"]["main"])]
    assert lookup["bbl_count"] == 1 and lookup["insn_count"] > 0
    assert "0x1000" in lookup["consts"] and "0x1f" not in lookup["consts"]

    patched = json.loads(fingerprints["patched"].read_text(encoding="utf-8"))
    patched_lookup = {int(item["ea"], 16): item for item in patched["functions"]}[
        built["patched"]["ea"]["lookup"]
    ]
    # the added bounds check: one more block, the 31 bound and the -7 return
    assert patched_lookup["bbl_count"] > lookup["bbl_count"]
    assert "0x1f" in patched_lookup["consts"]
    assert "0xfffffffffffffff9" in patched_lookup["consts"]


def test_patched_function_is_the_rank_one_pair(built, fingerprints):
    result = json.loads(_cli("match", fingerprints["vuln"], fingerprints["patched"]).stdout)
    assert result["schema"] == diff.SCHEMA_MATCH
    true_a = built["vuln"]["ea"]["lookup"]
    true_b = built["patched"]["ea"]["lookup"]
    ranks = [
        rank for rank, pair in enumerate(result["pairs"], start=1)
        if int(pair["ea_a"], 16) == true_a
    ]
    assert ranks == [1], f"patched function matched at ranks {ranks}: {result['pairs'][:3]}"
    assert int(result["pairs"][0]["ea_b"], 16) == true_b
    assert result["pairs"][0]["score"] < 1.0
    # Nothing else changed, so every other matched pair is an exact structural
    # match: that is what makes rank 1 meaningful instead of an artefact.
    assert all(pair["score"] == 1.0 for pair in result["pairs"][1:])
    # every function of both builds found a partner, including the identical
    # libc import stubs (resolved inside their best-score group)
    assert result["unmatched_a"] == [] and result["unmatched_b"] == []


def test_identical_binaries_show_no_divergence(fingerprints):
    """Negative control: with nothing changed there is no rank-1 change at all."""
    result = diff.match(fingerprints["vuln"], fingerprints["vuln"])
    assert result["pairs"]
    assert all(pair["score"] == 1.0 for pair in result["pairs"])
    assert result["unmatched_a"] == [] and result["unmatched_b"] == []


def test_added_bounds_check_differs_only_in_the_patched_constraints(built):
    vuln, patched = built["vuln"], built["patched"]
    result = diff.constraint_diff(
        vuln["binary"], vuln["ea"]["lookup"], patched["binary"], patched["ea"]["lookup"]
    )
    assert result["only_b"], "the added bounds check must lift a new constraint"
    added = "\n".join(item["smt2"] for item in result["only_b"])
    # z3 renders the bound as a hex literal in the per-site snippet ...
    assert "#x0000001f" in added, added
    # ... and the new predicate is one-sided: nothing on the vulnerable side has it
    assert all("#x0000001f" not in item["smt2"] for item in result["only_a"])
    # the pre-existing ``v > 0x0fff`` comparison is lifted on both builds (the
    # compiler picked a different signed form, hence it still differs textually)
    assert "(_ bv4096 32)" in result["smtlib_a"]
    assert "(_ bv4096 32)" in result["smtlib_b"]
    assert result["smtlib_a"] != result["smtlib_b"]
    assert result["smtlib_a"].startswith("(set-logic QF_BV)")


def test_unchanged_function_has_no_constraint_difference(built):
    """Negative control for the constraint diff: same code, same constraints."""
    vuln, patched = built["vuln"], built["patched"]
    result = diff.constraint_diff(
        vuln["binary"], vuln["ea"]["checksum"], patched["binary"], patched["ea"]["checksum"]
    )
    assert result["only_a"] == [] and result["only_b"] == []
    assert diff._normalize_smt2(result["smtlib_a"]) == diff._normalize_smt2(result["smtlib_b"])
