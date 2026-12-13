"""Differential analysis of two binaries: fingerprints, structural matching, constraint diff.

Upgrades over initial prototype:
1. ``extract``, ``constraint_diff``, and ``diff_match`` preserve any active IDA
   session via :func:`pi_ida.session.preserve_session` instead of destroying it.
2. ``match`` returns a full schema-governed ``pi.match/1`` artifact envelope
   with dual-binary provenance (``prov.binary_sha256`` + ``prov.peer_binary_sha256``),
   ``trust``, and ``warnings``.
"""
from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

from .. import constr, contracts, session

__all__ = [
    "SCHEMA_FINGERPRINT",
    "SCHEMA_MATCH",
    "extract",
    "match",
    "diff_match",
    "similarity",
    "constraint_diff",
    "main",
]

SCHEMA_FINGERPRINT = contracts.SCHEMA_FINGERPRINT
SCHEMA_MATCH = contracts.SCHEMA_MATCH
MATCH_ORDER = "ascending_score"

WEIGHT_DEGREE = 0.30
WEIGHT_BLOCKS = 0.20
WEIGHT_CONSTS = 0.20
WEIGHT_OPCODES = 0.30

BLOCK_RATIO = 2
_MASK64 = (1 << 64) - 1
_CONSTRAINT_VAR = re.compile(r"\bm[0-9a-f]+_[lr](?:_[0-9]+)?\b")
_ZERO_SHA = "0" * 64


def _call_xref_types() -> tuple[int, ...]:
    import ida_xref

    return (ida_xref.fl_CN, ida_xref.fl_CF)


def _decodes(site: int) -> bool:
    import ida_ua

    return bool(ida_ua.decode_insn(ida_ua.insn_t(), site))


def _owning_function(site: int) -> int | None:
    import ida_funcs
    import idaapi

    start = int(ida_funcs.get_func_start(site))
    return None if start == idaapi.BADADDR else start


def _function_items(node: int) -> Iterable[int]:
    import idautils

    for start, end in idautils.Chunks(node):
        yield from idautils.Heads(start, end)


def _inbound_callers(node: int, fset: set[int]) -> set[int]:
    import idautils

    call_types = _call_xref_types()
    out: set[int] = set()
    for xref in idautils.XrefsTo(node, 0):
        if xref.type not in call_types:
            continue
        caller = _owning_function(int(xref.frm))
        if caller is None or caller == node or caller not in fset:
            continue
        if not _decodes(int(xref.frm)):
            continue
        out.add(caller)
    return out


def _outbound_callees(node: int, fset: set[int]) -> set[int]:
    import idautils

    call_types = _call_xref_types()
    out: set[int] = set()
    for item in _function_items(node):
        sites = [x for x in idautils.XrefsFrom(item, 0) if x.type in call_types]
        if not sites:
            continue
        if not _decodes(int(item)):
            continue
        for xref in sites:
            callee = int(xref.to)
            if callee == node or callee not in fset:
                continue
            out.add(callee)
    return out


def _block_count(start: int) -> int:
    import ida_funcs
    import idaapi

    func = ida_funcs.get_func(start)
    if func is None:
        return 0
    try:
        return sum(1 for _ in idaapi.FlowChart(func))
    except Exception:  # noqa: BLE001
        return 0


def _body_stats(start: int) -> tuple[int, Counter[int], Counter[str]]:
    import ida_ua

    insn = ida_ua.insn_t()
    insns = 0
    consts: Counter[int] = Counter()
    opcodes: Counter[str] = Counter()
    for item in _function_items(start):
        if not ida_ua.decode_insn(insn, item):
            continue
        mnemonic = ida_ua.print_insn_mnem(item)
        if not mnemonic:
            continue
        insns += 1
        opcodes[mnemonic] += 1
        for op in insn.ops:
            if op.type == ida_ua.o_void:
                break
            if op.type == ida_ua.o_imm:
                consts[int(op.value) & _MASK64] += 1
    return insns, consts, opcodes


def _fingerprint(start: int, fset: set[int]) -> dict[str, Any]:
    import ida_funcs

    callers = _inbound_callers(start, fset)
    callees = _outbound_callees(start, fset)
    insns, consts, opcodes = _body_stats(start)
    name = ida_funcs.get_func_name(start) or ""
    return {
        "ea": contracts.addr(start),
        "name": contracts.scrub(name or ""),
        "in_degree": len(callers),
        "out_degree": len(callees),
        "bbl_count": _block_count(start),
        "insn_count": insns,
        "consts": [contracts.addr(value) for value in sorted(consts.elements())],
        "opcodes": [[mnem, int(opcodes[mnem])] for mnem in sorted(opcodes)],
        "callers": [contracts.addr(ea) for ea in sorted(callers)],
        "callees": [contracts.addr(ea) for ea in sorted(callees)],
    }


def _fingerprints() -> list[dict[str, Any]]:
    import idautils

    fset = {int(ea) for ea in idautils.Functions()}
    return [_fingerprint(start, fset) for start in sorted(fset)]


def extract(binary: str | os.PathLike[str]) -> dict[str, Any]:
    """Fingerprint every function of ``binary``, restoring any active IDA session."""
    with session.preserve_session():
        session.open_target(binary)
        try:
            functions = _fingerprints()
            prov = session.prov_block()
        finally:
            session.close_target()
    return contracts.envelope(
        SCHEMA_FINGERPRINT,
        prov_block=prov,
        count=len(functions),
        functions=functions,
    )


def _const_value(item: Any) -> int:
    return int(item, 16) if isinstance(item, str) else int(item)


def _prepare(fp: Mapping[str, Any]) -> dict[str, Any]:
    callers = fp.get("callers") or ()
    callees = fp.get("callees") or ()
    consts: Counter[int] = Counter()
    for item in fp.get("consts") or ():
        consts[_const_value(item)] += 1
    opcodes: Counter[str] = Counter()
    for entry in fp.get("opcodes") or ():
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            continue
        name, count = entry
        opcodes[str(name)] += int(count)
    return {
        "in_degree": int(fp.get("in_degree", len(callers))),
        "out_degree": int(fp.get("out_degree", len(callees))),
        "bbl_count": int(fp.get("bbl_count", 0)),
        "consts": consts,
        "opcodes": opcodes,
    }


def _jaccard(left: Counter[Any], right: Counter[Any]) -> float:
    if not left and not right:
        return 1.0
    union = sum((left | right).values())
    return sum((left & right).values()) / union if union else 1.0


def _degree_similarity(a: Mapping[str, Any], b: Mapping[str, Any]) -> float:
    in_a, in_b = a["in_degree"], b["in_degree"]
    out_a, out_b = a["out_degree"], b["out_degree"]
    total = in_a + in_b + out_a + out_b
    if total == 0:
        return 1.0
    return 1.0 - (abs(in_a - in_b) + abs(out_a - out_b)) / total


def _block_similarity(a: int, b: int) -> float:
    if a == b:
        return 1.0
    high = max(a, b)
    return min(a, b) / high if high else 1.0


def _score(a: Mapping[str, Any], b: Mapping[str, Any]) -> float:
    parts = (
        (WEIGHT_DEGREE, _degree_similarity(a, b)),
        (WEIGHT_BLOCKS, _block_similarity(a["bbl_count"], b["bbl_count"])),
        (WEIGHT_CONSTS, _jaccard(a["consts"], b["consts"])),
        (WEIGHT_OPCODES, _jaccard(a["opcodes"], b["opcodes"])),
    )
    total = sum(weight * value for weight, value in parts)
    return round(min(1.0, max(0.0, total)), 6)


def similarity(a: Mapping[str, Any], b: Mapping[str, Any]) -> float:
    return _score(_prepare(a), _prepare(b))


def _load_document(source: Mapping[str, Any] | str | os.PathLike[str]) -> Mapping[str, Any]:
    if isinstance(source, (str, os.PathLike)):
        with open(source, "r", encoding="utf-8") as fh:
            loaded = json.load(fh)
        if not isinstance(loaded, Mapping):
            raise ValueError(f"{source}: fingerprint document is not a JSON object")
        return loaded
    if not isinstance(source, Mapping):
        raise ValueError("fingerprint document is not a JSON object")
    return source


def _functions_of(doc: Mapping[str, Any]) -> dict[int, Mapping[str, Any]]:
    items = doc.get("functions")
    if items is None:
        items = doc.get("items")
    if not isinstance(items, list):
        raise ValueError("fingerprint document has no 'functions' list")
    out: dict[int, Mapping[str, Any]] = {}
    for item in items:
        if not isinstance(item, Mapping) or "ea" not in item:
            raise ValueError(f"fingerprint entry without 'ea': {item!r}"[:200])
        out[contracts.ea_int(item["ea"])] = item
    return out


def _signature(prepared: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        prepared["in_degree"],
        prepared["out_degree"],
        prepared["bbl_count"],
        tuple(sorted(prepared["consts"].items())),
        tuple(sorted(prepared["opcodes"].items())),
    )


def _match_prov(doc_a: Mapping[str, Any], doc_b: Mapping[str, Any]) -> dict[str, Any]:
    pa = doc_a.get("prov") if isinstance(doc_a.get("prov"), Mapping) else {}
    pb = doc_b.get("prov") if isinstance(doc_b.get("prov"), Mapping) else {}
    sha_a = str(pa.get("binary_sha256") or _ZERO_SHA)
    idb_a = str(pa.get("idb") or "<fingerprint-a>")
    sha_b = str(pb.get("binary_sha256") or _ZERO_SHA)
    idb_b = str(pb.get("idb") or "<fingerprint-b>")
    return contracts.prov(
        sha_a,
        idb_a,
        idb_sha256=pa.get("idb_sha256"),
        imagebase=pa.get("ida_imagebase"),
        pie=pa.get("pie"),
        peer_binary_sha256=sha_b,
        peer_idb=idb_b,
    )


def match(
    a: Mapping[str, Any] | str | os.PathLike[str],
    b: Mapping[str, Any] | str | os.PathLike[str],
) -> dict[str, Any]:
    """Mutual-best structural matching returning a ``pi.match/1`` artifact."""
    doc_a = _load_document(a)
    doc_b = _load_document(b)
    fa = _functions_of(doc_a)
    fb = _functions_of(doc_b)
    prepared_a = {ea: _prepare(fp) for ea, fp in fa.items()}
    prepared_b = {ea: _prepare(fp) for ea, fp in fb.items()}

    def candidates(pool_a: dict[int, dict[str, Any]], pool_b: dict[int, dict[str, Any]]):
        by_count: dict[int, list[int]] = defaultdict(list)
        for ea_b in sorted(pool_b):
            by_count[pool_b[ea_b]["bbl_count"]].append(ea_b)
        keys = sorted(by_count)

        def near_blocks(count: int) -> list[int]:
            low = count // BLOCK_RATIO
            high = count * BLOCK_RATIO + 1
            return keys[bisect_left(keys, low) : bisect_right(keys, high)]

        for ea_a in sorted(pool_a):
            pa = pool_a[ea_a]
            for key in near_blocks(pa["bbl_count"]):
                for ea_b in by_count[key]:
                    yield ea_a, ea_b, _score(pa, pool_b[ea_b])

    pairs: list[dict[str, Any]] = []
    paired_a: set[int] = set()
    used_b: set[int] = set()
    classes_a: dict[tuple[Any, ...], list[int]] = defaultdict(list)
    classes_b: dict[tuple[Any, ...], list[int]] = defaultdict(list)
    for ea, prepared in prepared_a.items():
        classes_a[_signature(prepared)].append(ea)
    for ea, prepared in prepared_b.items():
        classes_b[_signature(prepared)].append(ea)
    for signature, members_a in classes_a.items():
        members_b = classes_b.get(signature)
        if not members_b:
            continue
        for ea_a, ea_b in zip(sorted(members_a), sorted(members_b)):
            pairs.append(
                {"ea_a": contracts.addr(ea_a), "ea_b": contracts.addr(ea_b), "score": 1.0}
            )
            paired_a.add(ea_a)
            used_b.add(ea_b)

    pool_a = {ea: p for ea, p in prepared_a.items() if ea not in paired_a}
    pool_b = {ea: p for ea, p in prepared_b.items() if ea not in used_b}
    best_a: dict[int, float] = {}
    best_b: dict[int, float] = {}
    for ea_a, ea_b, score in candidates(pool_a, pool_b):
        if score > best_a.get(ea_a, -1.0):
            best_a[ea_a] = score
        if score > best_b.get(ea_b, -1.0):
            best_b[ea_b] = score
    tops_a: dict[int, list[int]] = defaultdict(list)
    for ea_a, ea_b, score in candidates(pool_a, pool_b):
        if score == best_a[ea_a] and score == best_b[ea_b]:
            tops_a[ea_a].append(ea_b)
    order = sorted(tops_a, key=lambda ea: (len(tops_a[ea]), ea))
    for ea_a in order:
        for ea_b in sorted(tops_a[ea_a]):
            if ea_b in used_b:
                continue
            pairs.append(
                {
                    "ea_a": contracts.addr(ea_a),
                    "ea_b": contracts.addr(ea_b),
                    "score": best_a[ea_a],
                }
            )
            paired_a.add(ea_a)
            used_b.add(ea_b)
            break

    pairs.sort(key=lambda pair: (pair["score"], contracts.ea_int(pair["ea_a"])))
    return contracts.envelope(
        SCHEMA_MATCH,
        prov_block=_match_prov(doc_a, doc_b),
        order=MATCH_ORDER,
        pairs=pairs,
        unmatched_a=[contracts.addr(ea) for ea in sorted(set(prepared_a) - paired_a)],
        unmatched_b=[contracts.addr(ea) for ea in sorted(set(prepared_b) - used_b)],
    )


def diff_match(
    a: str | os.PathLike[str],
    b: str | os.PathLike[str],
    limit: int = 40,
) -> dict[str, Any]:
    """High-level cross-build function match that preserves any active IDA session."""
    with session.preserve_session() as prev:
        first = extract(a)
        second = extract(b)
        found = match(first, second)
    pairs = found.get("pairs") or []
    found["pairs"] = pairs[: max(1, int(limit))]
    found["pairs_total"] = len(pairs)
    found["session_restored"] = prev is not None
    return contracts.enforce_size(found)


def _lift(path: str | os.PathLike[str], eas: list[int]) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    session.open_target(path)
    try:
        for ea in eas:
            artifacts.append(constr.static_constraints(ea))
    finally:
        session.close_target()
    return artifacts


def _normalize_smt2(text: str) -> str:
    names: dict[str, str] = {}

    def substitute(m: re.Match[str]) -> str:
        name = m.group(0)
        if name not in names:
            names[name] = f"v{len(names)}"
        return names[name]

    return _CONSTRAINT_VAR.sub(substitute, text)


def _constraint_key(constraint: Mapping[str, Any]) -> str:
    return _normalize_smt2(str(constraint.get("smt2", "")))


def _multiset_difference(left: list[Any], right: list[Any]) -> list[Any]:
    available = Counter(_constraint_key(item) for item in right)
    out: list[Any] = []
    for item in left:
        key = _constraint_key(item)
        if available[key] > 0:
            available[key] -= 1
        else:
            out.append(item)
    return out


def constraint_diff(
    db_a: str | os.PathLike[str],
    ea_a: int,
    db_b: str | os.PathLike[str],
    ea_b: int,
) -> dict[str, Any]:
    """SMT-LIB constraint difference across two builds, preserving active session."""
    path_a = Path(db_a).expanduser().resolve()
    path_b = Path(db_b).expanduser().resolve()
    ea_a_int, ea_b_int = contracts.ea_int(ea_a), contracts.ea_int(ea_b)
    with session.preserve_session():
        if path_a == path_b:
            artifact_a, artifact_b = _lift(path_a, [ea_a_int, ea_b_int])
        else:
            (artifact_a,) = _lift(path_a, [ea_a_int])
            (artifact_b,) = _lift(path_b, [ea_b_int])

    constraints_a = list(artifact_a.get("constraints") or ())
    constraints_b = list(artifact_b.get("constraints") or ())
    return {
        "only_a": _multiset_difference(constraints_a, constraints_b),
        "only_b": _multiset_difference(constraints_b, constraints_a),
        "smtlib_a": constr.smt2_script(artifact_a),
        "smtlib_b": constr.smt2_script(artifact_b),
    }


def _write_json(document: Mapping[str, Any], path: str | os.PathLike[str]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(document, fh, ensure_ascii=False, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pi_ida.diff",
        description="Fingerprint, structurally match, and constraint-diff two binaries.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub_extract = sub.add_parser("extract", help="write per-function fingerprints of a binary")
    sub_extract.add_argument("binary", help="input binary or its .i64 database")
    sub_extract.add_argument("out", help="fingerprint document to write")

    sub_match = sub.add_parser(
        "match", help="mutually best structural matching of two fingerprint documents"
    )
    sub_match.add_argument("a", help="fingerprint document of the first binary")
    sub_match.add_argument("b", help="fingerprint document of the second binary")

    args = parser.parse_args(argv)
    if args.command == "extract":
        document = extract(args.binary)
        path = _write_json(document, args.out)
        print(
            json.dumps(
                {
                    "out": str(path),
                    "count": document["count"],
                    "binary_sha256": document["prov"].get("binary_sha256"),
                },
                sort_keys=True,
            )
        )
        return 0

    document = match(args.a, args.b)
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0
