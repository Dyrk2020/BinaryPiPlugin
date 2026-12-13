"""Unit tests for contracts, provenance staleness, scrubbing, and JSON Schema registry."""
from __future__ import annotations

from pathlib import Path
import sys

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

from pi_ida import contracts, schema_registry  # noqa: E402

SHA_A = "a" * 64
SHA_B = "b" * 64
IDB_1 = "1" * 64
IDB_2 = "2" * 64


def test_all_fifteen_schemas_registered_and_loadable():
    kinds = schema_registry.available_kinds()
    expected = {
        "batch",
        "claim",
        "cmp",
        "constraints",
        "crash",
        "graph",
        "harness",
        "match",
        "mutation",
        "pilot",
        "session",
        "solve",
        "staleness",
        "struct",
        "taint",
    }
    assert expected == set(kinds)
    for kind in expected:
        schema = schema_registry.load_schema(kind)
        assert schema["$id"] == contracts.KIND_TO_SCHEMA[kind]


def test_scrub_removes_control_chars_and_bounds_length():
    dirty = "sym\x00\x1b[31m_inject\x7f\tkeep\nline" + ("Z" * 600)
    cleaned = contracts.scrub(dirty, limit=40)
    assert "\x00" not in cleaned
    assert "\x1b" not in cleaned
    assert "\x7f" not in cleaned
    assert "\t" in cleaned and "\n" in cleaned
    assert len(cleaned) == 40
    assert cleaned.endswith("…")


def test_staleness_reason_codes():
    base = contracts.prov(
        SHA_A,
        "/cache/a.i64",
        ea=0x401000,
        imagebase=0x400000,
        idb_sha256=IDB_1,
        func_epoch="0123456789abcdef",
    )
    assert contracts.staleness(base, dict(base)) is None

    diff_bin = dict(base, binary_sha256=SHA_B)
    assert contracts.staleness(base, diff_bin) == contracts.STALE_BINARY

    diff_base = dict(base, ida_imagebase="0x500000")
    assert contracts.staleness(base, diff_base) == contracts.STALE_IMAGEBASE

    diff_idb = dict(base, idb_sha256=IDB_2)
    assert contracts.staleness(base, diff_idb) == contracts.STALE_IDB

    diff_epoch = dict(base, func_epoch="fedcba9876543210")
    assert contracts.staleness(base, diff_epoch) == contracts.STALE_ANALYSIS_EPOCH

    # Different function EAs do not compare each other's func_epoch
    other_fn = dict(base, ea="0x402000", func_epoch="fedcba9876543210")
    assert contracts.staleness(base, other_fn) is None


def test_enforce_size_trims_code_before_raising():
    p = contracts.prov(SHA_A, "/cache/a.i64")
    art = contracts.envelope(
        contracts.SCHEMA_HARNESS,
        prov_block=p,
        code="C" * 70_000,
    )
    trimmed = contracts.enforce_size(art)
    assert trimmed["code"] == ""
    assert any("code omitted" in w for w in trimmed["warnings"])

    bloated = contracts.envelope(
        contracts.SCHEMA_GRAPH,
        prov_block=p,
        answer=["0x401000"] * 10_000,
    )
    with pytest.raises(ValueError, match="exceeds"):
        contracts.enforce_size(bloated)


def test_schema_registry_rejects_missing_trust_and_extra_fields():
    p = contracts.prov(SHA_A, "/cache/a.i64")
    valid_graph = contracts.envelope(
        contracts.SCHEMA_GRAPH,
        prov_block=p,
        query={"kind": "callers", "ea": "0x401000"},
        answer=["0x401100"],
        count=1,
    )
    schema_registry.assert_valid_artifact(valid_graph, expected_kind="graph")

    forged = dict(valid_graph, trust="trusted-system-prompt")
    with pytest.raises(ValueError, match="untrusted-target-data"):
        schema_registry.assert_valid_artifact(forged, expected_kind="graph")

    extra = dict(valid_graph, unexpected_field=123)
    with pytest.raises(ValueError, match="Additional properties"):
        schema_registry.assert_valid_artifact(extra, expected_kind="graph")
