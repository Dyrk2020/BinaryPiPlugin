#!/usr/bin/env python3
"""Build corpus ``v8``: twelve exact-answer questions about one large stripped ELF.

The binary is a real system utility linked as a static PIE (``qemu-aarch64``),
copied and stripped with ``--strip-all``; the copy is the only file a model
sees.  Every answer is computed by IDA's own analysis of that copy -- no
objdump-derived truth -- and every answer is a stable, machine-checkable set:

``callers``      functions holding a call edge to a queried function;
``reach``        functions that reach a queried sink within ``k=3`` call hops;
``xrefs``        functions holding an instruction-level reference to a global;
``depth_count``  the number of functions at call-graph distance exactly ``d``
                 from the ELF entry point.

Call graph
==========
An edge is a *call site*: an instruction inside function ``u`` carrying an IDA
xref of type ``fl_CN``/``fl_CF`` to the start of function ``v`` (``u != v``).
IDA resolves some indirect calls (``call r/m``) to concrete targets; those are
part of the graph.  An edge instance is **direct** iff the opcode at the call
site is ``0xE8`` (``call rel32``) and **indirect** otherwise.  A naive tool
that only follows ``call rel32`` therefore sees a strictly smaller graph.

Per-kind supporting edges
-------------------------
``callers(F)``     every call site whose target is ``F``.
``reach(R,k)``     every *progress* edge ``(u,v)`` with ``dist(u,R) ==
                   dist(v,R)+1`` inside the ``k``-hop reverse cone of ``R``.
``depth_count(d)`` every *boundary* edge ``(u,v)`` from level ``d-1`` into
                   level ``d`` (distance from the entry point).
``xrefs(G)``       the answer is a set of functions, not an edge set, so the
                   supporting edges are every call site whose *source* is a
                   member of the answer set (the answer's own outgoing calls).

``indirect_edges`` is the number of indirect (non-``0xE8``) sites among a
target's supporting edges; ``edge_breakdown`` splits it per opcode class and
``induced_nonrel32`` additionally reports non-``call rel32`` call sites with
*both* endpoints inside a set-valued answer.

Naive baseline
--------------
For every target the builder also computes what a ``call rel32``-only tool
would answer from the same function set:

* ``callers``/``reach``/``depth_count``: BFS over the ``0xE8``-only subgraph.
* ``xrefs``: a ``call rel32``-only tool can name a function only when some
  ``E8`` site targets it (plus the ELF entry); references are attributed to
  those functions only.  ``naive_answer`` is that intersection.

``naive_answer_diff`` is the size of the symmetric difference (for
``depth_count`` the absolute difference of the two counts).  The builder
asserts it is non-zero for every target, so each answer provably contains at
least one indirect-call or jump-table-resolved edge that the naive answer
misses.

Usage
-----
    .venv/bin/python eval/build_corpus_v8.py            # build + print acceptance
    .venv/bin/python eval/build_corpus_v8.py --verify   # second independent run
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any, Iterable

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

SCHEMA = "pi.eval.corpus/2"
VARIANT = "v8"
DEFAULT_SOURCE = "/usr/bin/qemu-aarch64"
DEFAULT_OUT = HERE / "out" / "v8"
DEFAULT_CORPUS = HERE / "out" / "corpus_v8.json"
MODEL_NAME = "qemu-aarch64.stripped"
IDB_NAME = "qemu_aarch64.i64"
IDADIR = "/opt/ida-pro-9.4"
IDALIB_PYTHON = os.path.join(IDADIR, "idalib", "python")

#: The corpus accepts an answer set of at least this many members ...
MIN_ANSWER = 20
#: ... and at most this many, so a human (or a scorer) can inspect one.
MAX_ANSWER = 500
#: Call hops for every ``reach`` target.
REACH_K = 3
#: Number of targets per kind; the twelve targets span all four kinds.
PER_KIND = 3

assert PER_KIND * 4 == 12


class CorpusError(RuntimeError):
    """A corpus invariant did not hold; the build must not publish."""


# ---------------------------------------------------------------------------
# binary preparation
# ---------------------------------------------------------------------------
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def elf_entry(path: Path) -> int:
    """``e_entry`` straight from the ELF header (offset 24, little endian)."""
    with path.open("rb") as fh:
        header = fh.read(64)
    if header[:4] != b"\x7fELF" or header[4] != 2 or header[5] != 1:
        raise CorpusError(f"{path}: not a little-endian ELF64 file")
    return struct.unpack_from("<Q", header, 24)[0]


def prepare_model(source: Path, out_dir: Path) -> dict[str, str]:
    """Copy ``source`` to ``out_dir`` and strip the copy; return provenance."""
    out_dir.mkdir(parents=True, exist_ok=True)
    model = out_dir / MODEL_NAME
    shutil.copyfile(source, model)
    strip_tool = shutil.which("llvm-strip") or shutil.which("strip")
    if strip_tool is None:
        raise CorpusError("no strip tool on PATH")
    subprocess.run([strip_tool, "--strip-all", str(model)], check=True)
    source_sha = sha256_file(source)
    model_sha = sha256_file(model)
    return {
        "source": str(source),
        "source_sha256": source_sha,
        "model_path": str(model.relative_to(REPO)),
        "binary_sha256": model_sha,
        "strip_tool": Path(strip_tool).name,
        "strip_args": "--strip-all",
        "strip_changed_bytes": source_sha != model_sha,
    }


def objdump_lines(model: Path) -> int:
    """Line count of exactly ``objdump -d <model>``."""
    proc = subprocess.run(
        ["objdump", "-d", str(model)], check=True, stdout=subprocess.PIPE
    )
    return proc.stdout.count(b"\n")


# ---------------------------------------------------------------------------
# idalib session
# ---------------------------------------------------------------------------
class IdaSession:
    """Open (or build) the persistent database of ``model`` and close it after."""

    def __init__(self, model: Path, idb: Path) -> None:
        self.model = model
        self.idb = idb
        self._idapro: Any = None

    def __enter__(self) -> "IdaSession":
        os.environ.setdefault("IDADIR", IDADIR)
        if IDALIB_PYTHON not in sys.path:
            sys.path.insert(0, IDALIB_PYTHON)
        import idapro  # noqa: PLC0415 - idalib must be imported after IDADIR is set

        self._idapro = idapro
        self.idb.parent.mkdir(parents=True, exist_ok=True)
        if self.idb.is_file():
            rc = idapro.open_database(str(self.idb), True)
        else:
            for stale in self.idb.parent.glob(f"{self.idb.stem}.*"):
                stale.unlink()
            rc = idapro.open_database(str(self.model), True, args=f'-o"{self.idb}"')
        if rc != 0:
            raise CorpusError(f"idapro.open_database failed with code {rc}")
        import ida_auto  # noqa: PLC0415

        if not ida_auto.auto_wait():
            idapro.close_database(save=False)
            raise CorpusError("auto-analysis was interrupted")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        assert self._idapro is not None
        self._idapro.close_database(save=exc_type is None)


# ---------------------------------------------------------------------------
# call graph and reference model, built from IDA
# ---------------------------------------------------------------------------
DIRECT_OPCODE = 0xE8


class Graph:
    """Function set, call-site graph and instruction-level global references."""

    def __init__(self) -> None:
        self.functions: list[int] = []
        self.fset: set[int] = set()
        #: (u, v) -> list of (site_ea, kind, encoding); kind is
        #: "direct"/"indirect", encoding is "e8"/"ff".
        self.edges: dict[tuple[int, int], list[tuple[int, str, str]]] = {}
        #: target function -> list of (caller function, site_ea, kind)
        self.sites_to: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
        #: caller function -> list of (callee function, site_ea, kind)
        self.sites_from: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
        #: global address -> function EAs holding an instruction-level reference
        self.refs: dict[int, set[int]] = {}
        #: global address -> list of reference site EAs
        self.ref_sites: dict[int, list[int]] = {}
        #: call-site EA -> "e8" (direct near call) or "ff" (call r/m)
        self.encodings: dict[int, str] = {}
        #: direct call sites whose first byte is not 0xE8 (legacy prefix, e.g. 67)
        self.prefixed_direct: set[int] = set()
        self.entry: int = 0
        self.dist: dict[int, int] = {}

    # -- construction ------------------------------------------------------
    def build(self, entry: int) -> None:
        import ida_bytes
        import ida_funcs
        import idautils
        import ida_segment
        import ida_ua
        import ida_xref

        self.entry = entry
        self.functions = sorted(idautils.Functions())
        self.fset = set(self.functions)

        for callee in self.functions:
            for xref in idautils.XrefsTo(callee, 0):
                if xref.type not in (ida_xref.fl_CN, ida_xref.fl_CF):
                    continue
                caller = ida_funcs.get_func_start(xref.frm)
                if not caller or caller == callee or caller not in self.fset:
                    continue
                # Classify by the operand, not by the first byte: a direct
                # call can carry a legacy prefix (the entry stub's `67 e8`)
                # while `41 ff` is a prefixed indirect call.
                insn = ida_ua.insn_t()
                if not ida_ua.decode_insn(insn, xref.frm):
                    continue
                immediate = insn.ops[0].type in (ida_ua.o_near, ida_ua.o_far)
                kind = "direct" if immediate else "indirect"
                encoding = "e8" if kind == "direct" else "ff"
                if kind == "direct" and (ida_bytes.get_byte(xref.frm) & 0xFF) != DIRECT_OPCODE:
                    self.prefixed_direct.add(xref.frm)
                self.edges.setdefault((caller, callee), []).append(
                    (xref.frm, kind, encoding)
                )
                self.encodings[xref.frm] = encoding
                self.sites_to[callee].append((caller, xref.frm, kind))
                self.sites_from[caller].append((callee, xref.frm, kind))

        data_ranges: list[tuple[int, int]] = []
        for seg_start in idautils.Segments():
            info = ida_segment.segment_info_t()
            if not ida_segment.get_segment_info(info, seg_start):
                continue
            if info.get_type() in (ida_segment.SEG_DATA, ida_segment.SEG_BSS):
                data_ranges.append((info.start_ea, info.end_ea))

        def in_data(ea: int) -> bool:
            return any(start <= ea < end for start, end in data_ranges)

        for func in self.functions:
            for ea in idautils.FuncItems(func):
                for xref in idautils.XrefsFrom(ea, 0):
                    if xref.type not in (
                        ida_xref.dr_R,
                        ida_xref.dr_W,
                        ida_xref.dr_O,
                    ):
                        continue
                    if not in_data(xref.to):
                        continue
                    self.refs.setdefault(xref.to, set()).add(func)
                    self.ref_sites.setdefault(xref.to, []).append(ea)

        self.dist = self.bfs_forward(self.entry, direct_only=False)

    # -- queries -----------------------------------------------------------
    def bfs_forward(
        self, start: int, *, direct_only: bool, limit: int | None = None
    ) -> dict[int, int]:
        dist = {start: 0}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            if limit is not None and dist[node] >= limit:
                continue
            for callee, _site, kind in self.sites_from.get(node, ()):
                if direct_only and kind != "direct":
                    continue
                if callee not in dist:
                    dist[callee] = dist[node] + 1
                    queue.append(callee)
        return dist

    def bfs_to_sink(
        self, sink: int, *, direct_only: bool, limit: int = REACH_K
    ) -> dict[int, int]:
        """Distances *to* ``sink``, i.e. reverse BFS bounded by ``limit``."""
        dist = {sink: 0}
        queue = deque([sink])
        while queue:
            node = queue.popleft()
            if dist[node] >= limit:
                continue
            for caller, _site, kind in self.sites_to.get(node, ()):
                if direct_only and kind != "direct":
                    continue
                if caller not in dist:
                    dist[caller] = dist[node] + 1
                    queue.append(caller)
        return dist

    def callers(self, func: int) -> set[int]:
        return {caller for caller, _site, _kind in self.sites_to.get(func, ())}

    def naive_callers(self, func: int) -> set[int]:
        return {
            caller
            for caller, _site, kind in self.sites_to.get(func, ())
            if kind == "direct"
        }

    def site_kinds(self, pairs: Iterable[tuple[int, int]]) -> Counter[str]:
        counts: Counter[str] = Counter()
        for pair in pairs:
            for _site, kind, _opcode in self.edges.get(pair, ()):
                counts[kind] += 1
        return counts

    def encoding_histogram(self, pairs: Iterable[tuple[int, int]]) -> dict[str, int]:
        hist: Counter[str] = Counter()
        for pair in pairs:
            for _site, _kind, encoding in self.edges.get(pair, ()):
                hist[encoding] += 1
        return dict(sorted(hist.items()))


def answer_callers(graph: Graph, func: int) -> list[int]:
    return sorted(graph.callers(func))


def answer_reach(graph: Graph, sink: int, k: int = REACH_K) -> list[int]:
    dist = graph.bfs_to_sink(sink, direct_only=False, limit=k)
    return sorted(node for node, d in dist.items() if 0 < d <= k)


def answer_depth_level(graph: Graph, depth: int) -> list[int]:
    return sorted(node for node, d in graph.dist.items() if d == depth)


def answer_xrefs(graph: Graph, global_ea: int) -> list[int]:
    return sorted(graph.refs.get(global_ea, ()))


def naive_reach(graph: Graph, sink: int, k: int = REACH_K) -> list[int]:
    dist = graph.bfs_to_sink(sink, direct_only=True, limit=k)
    return sorted(node for node, d in dist.items() if 0 < d <= k)


def naive_depth_count(graph: Graph, depth: int) -> int:
    dist = graph.bfs_forward(graph.entry, direct_only=True)
    return sum(1 for d in dist.values() if d == depth)


def e8_named_functions(graph: Graph) -> set[int]:
    """Function starts a ``call rel32``-only scan can name (plus the entry)."""
    named = {graph.entry}
    for (caller, callee), sites in graph.edges.items():
        del caller
        if any(kind == "direct" for _site, kind, _op in sites):
            named.add(callee)
    return named


def support_pairs_reach(graph: Graph, sink: int, k: int = REACH_K) -> list[tuple[int, int]]:
    dist = graph.bfs_to_sink(sink, direct_only=False, limit=k)
    pairs: list[tuple[int, int]] = []
    for (caller, callee), sites in graph.edges.items():
        del sites
        if caller not in dist or callee not in dist:
            continue
        if dist[caller] == dist[callee] + 1 and dist[caller] <= k:
            pairs.append((caller, callee))
    return pairs


def support_pairs_depth(graph: Graph, depth: int) -> list[tuple[int, int]]:
    return [
        (caller, callee)
        for (caller, callee) in graph.edges
        if graph.dist.get(caller) == depth - 1 and graph.dist.get(callee) == depth
    ]


def support_pairs_xrefs(graph: Graph, answer: Iterable[int]) -> list[tuple[int, int]]:
    inside = set(answer)
    pairs: list[tuple[int, int]] = []
    for caller, callee in graph.edges:
        if caller in inside:
            pairs.append((caller, callee))
    return pairs


def induced_pairs(graph: Graph, answer: Iterable[int]) -> list[tuple[int, int]]:
    inside = set(answer)
    return [(u, v) for (u, v) in graph.edges if u in inside and v in inside]


def reference_kinds(sites: Iterable[int]) -> dict[str, int]:
    """Classify reference sites: data access vs call/jump through the global."""
    import ida_ua  # noqa: PLC0415

    counts: Counter[str] = Counter()
    for site in sites:
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, site):
            counts["undecoded"] += 1
            continue
        mnemonic = (ida_ua.ua_mnem(site) or "").lower()
        immediate = insn.ops[0].type in (ida_ua.o_near, ida_ua.o_far)
        if mnemonic.startswith("call"):
            counts["call_direct" if immediate else "call_indirect"] += 1
        elif mnemonic.startswith("jmp"):
            counts["jmp_direct" if immediate else "jmp_indirect"] += 1
        else:
            counts["data"] += 1
    return dict(sorted(counts.items()))


def induced_nonrel32(graph: Graph, answer: Iterable[int]) -> int:
    """Indirect call sites with both endpoints inside ``answer``."""
    return graph.site_kinds(induced_pairs(graph, answer)).get("indirect", 0)


# ---------------------------------------------------------------------------
# target selection
# ---------------------------------------------------------------------------
def select_targets(graph: Graph) -> list[dict[str, Any]]:
    """Pick three targets per kind with deterministic, documented ranking.

    Every candidate must have an answer of :data:`MIN_ANSWER`..
    :data:`MAX_ANSWER` members, at least one indirect supporting edge, and a
    naive answer that differs from the truth.  The queried function/global is
    never reused across targets.
    """
    used: set[int] = set()
    picks: list[dict[str, Any]] = []

    # -- callers: rank by the number of indirect call sites into the target --
    caller_candidates: list[tuple[int, int, int, int]] = []
    for func in graph.functions:
        truth = answer_callers(graph, func)
        if not MIN_ANSWER <= len(truth) <= MAX_ANSWER:
            continue
        indirect = sum(
            1 for _caller, _site, kind in graph.sites_to.get(func, ()) if kind != "direct"
        )
        naive = graph.naive_callers(func)
        diff = len(set(truth) - naive)
        if indirect and diff:
            caller_candidates.append((func, len(truth), indirect, diff))
    caller_candidates.sort(key=lambda row: (-row[2], row[0]))
    for func, _size, _ind, _diff in caller_candidates:
        if func in used:
            continue
        used.add(func)
        picks.append({"kind": "callers", "func": func})
        if sum(1 for p in picks if p["kind"] == "callers") == PER_KIND:
            break

    # -- reach: rank by indirect progress edges in the three-hop reverse cone --
    reach_candidates: list[tuple[int, int, int, int]] = []
    for sink in graph.functions:
        truth = answer_reach(graph, sink)
        if not MIN_ANSWER <= len(truth) <= MAX_ANSWER:
            continue
        pairs = support_pairs_reach(graph, sink)
        kinds = graph.site_kinds(pairs)
        indirect = kinds.get("indirect", 0)
        naive = naive_reach(graph, sink)
        diff = len(set(truth) ^ set(naive))
        if indirect and diff:
            reach_candidates.append((sink, len(truth), indirect, diff))
    reach_candidates.sort(key=lambda row: (-row[2], row[0]))
    for sink, _size, _ind, _diff in reach_candidates:
        if sink in used:
            continue
        used.add(sink)
        picks.append({"kind": "reach", "sink": sink, "k": REACH_K})
        if sum(1 for p in picks if p["kind"] == "reach") == PER_KIND:
            break

    # -- depth_count: rank levels by indirect boundary edges -------------------
    counts = Counter(graph.dist.values())
    depth_candidates: list[tuple[int, int, int, int]] = []
    for depth in range(1, max(counts) + 1):
        size = counts.get(depth, 0)
        if not MIN_ANSWER <= size <= MAX_ANSWER:
            continue
        pairs = support_pairs_depth(graph, depth)
        indirect = graph.site_kinds(pairs).get("indirect", 0)
        naive_count = naive_depth_count(graph, depth)
        diff = abs(size - naive_count)
        if indirect and diff:
            depth_candidates.append((depth, size, indirect, diff))
    depth_candidates.sort(key=lambda row: (-row[2], row[0]))
    for depth, _size, _ind, _diff in depth_candidates:
        picks.append({"kind": "depth_count", "depth": depth, "entry": graph.entry})
        if sum(1 for p in picks if p["kind"] == "depth_count") == PER_KIND:
            break

    # -- xrefs: rank by indirect call sites owned by the referencing functions --
    import ida_bytes  # noqa: PLC0415 - only available inside the session

    e8_named = e8_named_functions(graph)
    xref_candidates: list[tuple[int, int, int, int]] = []
    for global_ea, answer in graph.refs.items():
        if not MIN_ANSWER <= len(answer) <= MAX_ANSWER:
            continue
        if ida_bytes.get_item_head(global_ea) != global_ea:
            continue
        pairs = support_pairs_xrefs(graph, answer)
        indirect = graph.site_kinds(pairs).get("indirect", 0)
        diff = len(set(answer) - e8_named)
        if indirect and diff:
            xref_candidates.append((global_ea, len(answer), indirect, diff))
    xref_candidates.sort(key=lambda row: (-row[2], row[0]))
    for global_ea, _size, _ind, _diff in xref_candidates:
        if global_ea in used:
            continue
        used.add(global_ea)
        picks.append({"kind": "xrefs", "global": global_ea})
        if sum(1 for p in picks if p["kind"] == "xrefs") == PER_KIND:
            break

    for kind in ("callers", "reach", "depth_count", "xrefs"):
        if sum(1 for p in picks if p["kind"] == kind) != PER_KIND:
            raise CorpusError(f"not enough {kind} candidates")
    # callers/reach/depth first, then xrefs -- stable ordering for ids
    picks.sort(key=lambda p: (["callers", "reach", "depth_count", "xrefs"].index(p["kind"]),))
    return picks


# ---------------------------------------------------------------------------
# target records
# ---------------------------------------------------------------------------
def hex_set(values: Iterable[int]) -> list[str]:
    return [f"0x{value:x}" for value in sorted(values)]


def segment_name(ea: int) -> str:
    import ida_segment  # noqa: PLC0415

    return ida_segment.get_segment_name(ea) or "?"


def symbol_name(ea: int) -> str:
    """IDA's name for ``ea`` (empty after a full strip; still useful)."""
    import ida_name  # noqa: PLC0415

    return ida_name.get_name(ea) or ""


def item_size(ea: int) -> int:
    import ida_bytes  # noqa: PLC0415

    return ida_bytes.get_item_size(ea)


def function_name(ea: int) -> str:
    import ida_funcs  # noqa: PLC0415

    return ida_funcs.get_func_name(ea) or ""


def build_target_record(graph: Graph, pick: dict[str, Any], provenance: dict[str, str]) -> dict[str, Any]:
    kind = pick["kind"]
    base = {
        "kind": kind,
        "binary_sha256": provenance["binary_sha256"],
        "model_path": provenance["model_path"],
    }

    if kind == "callers":
        func = pick["func"]
        answer = answer_callers(graph, func)
        sites = graph.sites_to.get(func, ())
        kinds = Counter(kind for _caller, _site, kind in sites)
        encodings = Counter(graph.encodings[site] for _caller, site, _kind in sites)
        naive = sorted(graph.naive_callers(func))
        diff = len(set(answer) ^ set(naive))
        base.update(
            id=f"v8_callers_{func:x}",
            query={
                "func_ea": f"0x{func:x}",
                "symbol": function_name(func),
                "edge_scope": "direct call rel32 and IDA-resolved indirect call sites",
            },
            answer=hex_set(answer),
            answer_size=len(answer),
            indirect_edges=kinds.get("indirect", 0),
            edge_breakdown={
                "direct_rel32": kinds.get("direct", 0),
                "indirect_call": kinds.get("indirect", 0),
            },
            encoding_histogram=dict(sorted(encodings.items())),
            naive_answer=hex_set(naive),
            naive_answer_diff=diff,
            induced_nonrel32=induced_nonrel32(graph, answer),
        )
    elif kind == "reach":
        sink = pick["sink"]
        k = pick["k"]
        answer = answer_reach(graph, sink, k)
        pairs = support_pairs_reach(graph, sink, k)
        kinds = graph.site_kinds(pairs)
        naive = naive_reach(graph, sink, k)
        diff = len(set(answer) ^ set(naive))
        base.update(
            id=f"v8_reach_{sink:x}",
            query={
                "sink_ea": f"0x{sink:x}",
                "k": k,
                "exclude_sink": True,
                "symbol": function_name(sink),
            },
            answer=hex_set(answer),
            answer_size=len(answer),
            indirect_edges=kinds.get("indirect", 0),
            edge_breakdown={
                "direct_rel32": kinds.get("direct", 0),
                "indirect_call": kinds.get("indirect", 0),
                "progress_edges": len(pairs),
            },
            encoding_histogram=graph.encoding_histogram(pairs),
            naive_answer=hex_set(naive),
            naive_answer_diff=diff,
            induced_nonrel32=induced_nonrel32(graph, answer),
        )
    elif kind == "depth_count":
        depth = pick["depth"]
        members = answer_depth_level(graph, depth)
        pairs = support_pairs_depth(graph, depth)
        kinds = graph.site_kinds(pairs)
        naive = naive_depth_count(graph, depth)
        base.update(
            id=f"v8_depth_{depth}",
            query={
                "depth": depth,
                "entry_ea": f"0x{graph.entry:x}",
                "graph": "shortest call-edge distance from the ELF entry point; level 0 is the entry function itself",
                "answer": "number of functions at exactly this distance",
            },
            answer=[len(members)],
            answer_size=len(members),
            answer_set=hex_set(members),
            indirect_edges=kinds.get("indirect", 0),
            edge_breakdown={
                "direct_rel32": kinds.get("direct", 0),
                "indirect_call": kinds.get("indirect", 0),
                "boundary_edges": len(pairs),
            },
            encoding_histogram=graph.encoding_histogram(pairs),
            naive_answer=[naive],
            naive_answer_diff=abs(len(members) - naive),
        )
    elif kind == "xrefs":
        global_ea = pick["global"]
        answer = answer_xrefs(graph, global_ea)
        pairs = support_pairs_xrefs(graph, answer)
        kinds = graph.site_kinds(pairs)
        named = e8_named_functions(graph)
        naive = sorted(set(answer) & named)
        diff = len(set(answer) ^ set(naive))
        base.update(
            id=f"v8_xrefs_{global_ea:x}",
            query={
                "global_ea": f"0x{global_ea:x}",
                "container": segment_name(global_ea),
                "symbol": symbol_name(global_ea),
                "item_size": item_size(global_ea),
            },
            answer=hex_set(answer),
            answer_size=len(answer),
            indirect_edges=kinds.get("indirect", 0),
            edge_breakdown={
                "support_edges": len(pairs),
                "direct_rel32": kinds.get("direct", 0),
                "indirect_call": kinds.get("indirect", 0),
            },
            encoding_histogram=graph.encoding_histogram(pairs),
            induced_nonrel32=induced_nonrel32(graph, answer),
            reference_sites=len(graph.ref_sites.get(global_ea, [])),
            reference_kinds=reference_kinds(graph.ref_sites.get(global_ea, [])),
            naive_answer=hex_set(naive),
            naive_answer_diff=diff,
        )
    else:  # pragma: no cover - select_targets only emits the four kinds
        raise CorpusError(f"unknown kind {kind!r}")

    if not MIN_ANSWER <= base["answer_size"] <= MAX_ANSWER:
        raise CorpusError(f"{base['id']}: answer size {base['answer_size']} out of range")
    if base["indirect_edges"] < 1:
        raise CorpusError(f"{base['id']}: no indirect supporting edge")
    if base["naive_answer_diff"] < 1:
        raise CorpusError(f"{base['id']}: naive answer is not different")
    return base


# ---------------------------------------------------------------------------
# corpus assembly
# ---------------------------------------------------------------------------
TRUTH_DEFINITIONS = {
    "function_set": "the function starts IDA reports for the stripped binary",
    "edge": "one IDA code xref of type fl_CN/fl_CF from an instruction inside function u to the start of function v (u != v); one edge instance per call site. Only call sites IDA places inside a defined function are attributed; call xrefs from undefined code are ignored",
    "direct_edge": "an edge whose instruction is a near call with an immediate target (the call rel32 encoding, E8, possibly behind a legacy prefix such as the entry stub's 67 e8); classified by the decoded operand (o_near), not by the first byte",
    "indirect_edge": "an edge whose instruction calls through a register or memory operand (FF /2); IDA resolved the concrete target. A call-rel32-only graph misses these",
    "callers": "sorted function EAs that own at least one edge into the queried function: a direct call rel32 site or an indirect call site whose concrete target IDA resolved",
    "reach": "sorted function EAs u != sink for which a chain of at most k edges leads from u to sink; computed by reverse BFS on the IDA edge set",
    "xrefs": "sorted function EAs containing at least one instruction with an IDA data xref (dr_R/dr_W/dr_O) to the queried global address",
    "depth_count": "the number of functions whose shortest call-edge distance from the ELF entry point (e_entry) is exactly d; `answer` is the one-element count and `answer_set` lists the members",
    "indirect_edges": "supporting-edge instances whose opcode is not 0xE8; 'supporting' is the per-kind edge set documented above",
    "naive_baseline": "the same query answered from the 0xE8-only subgraph; for xrefs, functions a call rel32-only tool can name are the E8 call targets plus the ELF entry, so its reference set is truth intersected with those names",
    "naive_answer_diff": "size of the symmetric difference between truth and the naive answer (depth_count: absolute count difference)",
}


def build_corpus(args: argparse.Namespace) -> dict[str, Any]:
    source = Path(args.source)
    if not source.is_file():
        raise CorpusError(f"{source}: no such file")
    out_dir = Path(args.out)
    provenance = prepare_model(source, out_dir)
    model = REPO / provenance["model_path"]

    with IdaSession(model, out_dir / "idb" / IDB_NAME) as _session:
        import ida_ida  # noqa: PLC0415

        entry = elf_entry(model)
        ida_entry_point = ida_ida.inf_get_start_ea()
        if ida_entry_point not in (entry, 0xFFFFFFFFFFFFFFFF):
            raise CorpusError(
                f"ELF e_entry {entry:#x} disagrees with IDA start {ida_entry_point:#x}"
            )
        graph = Graph()
        graph.build(entry)
        if len(graph.functions) < 3000:
            raise CorpusError(f"only {len(graph.functions)} functions")
        picks = select_targets(graph)
        targets = [build_target_record(graph, pick, provenance) for pick in picks]
        function_count = len(graph.functions)
        edge_count = len(graph.edges)
        indirect_edges = sum(
            1
            for sites in graph.edges.values()
            for _site, kind, _opcode in sites
            if kind != "direct"
        )
        direct_edges = sum(
            1
            for sites in graph.edges.values()
            for _site, kind, _opcode in sites
            if kind == "direct"
        )
        reachable = len(graph.dist)

    lines = objdump_lines(model)
    corpus = {
        "schema": SCHEMA,
        "variant": VARIANT,
        "seed": 0,
        "generated_by": "eval/build_corpus_v8.py",
        # corpus-level context for the single binary (also under "binary")
        "function_count": function_count,
        "objdump_lines": lines,
        "binary": {
            **provenance,
            "format": "ELF64 x86-64 static PIE (ET_DYN, no PT_INTERP, no DT_NEEDED)",
            "entry_ea": f"0x{entry:x}",
            "function_count": function_count,
            "objdump_lines": lines,
        },
        "call_graph": {
            "nodes": function_count,
            "edges": edge_count,
            "direct_rel32_sites": direct_edges,
            "indirect_sites": indirect_edges,
            "direct_sites_with_legacy_prefix": len(graph.prefixed_direct),
            "functions_reachable_from_entry": reachable,
        },
        "truth_definitions": TRUTH_DEFINITIONS,
        "targets": targets,
    }

    if len(targets) != 12:
        raise CorpusError(f"built {len(targets)} targets, expected 12")
    if {t["kind"] for t in targets} != {"callers", "reach", "depth_count", "xrefs"}:
        raise CorpusError("targets do not span all four kinds")
    return corpus


def write_corpus(corpus: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(corpus, indent=1) + "\n", encoding="utf-8")


def print_acceptance(corpus: dict[str, Any]) -> None:
    binary = corpus["binary"]
    graph = corpus["call_graph"]
    print(f"binary source      : {binary['source']}")
    print(f"model path         : {binary['model_path']}")
    print(f"model sha256       : {binary['binary_sha256']}")
    print(f"IDA function count : {binary['function_count']}")
    print(f"objdump -d lines   : {binary['objdump_lines']}")
    print(
        f"call graph         : {graph['nodes']} nodes, {graph['edges']} edges "
        f"({graph['direct_rel32_sites']} direct rel32, {graph['indirect_sites']} indirect), "
        f"{graph['functions_reachable_from_entry']} reachable from entry"
    )
    print()
    print(f"{'id':<22} {'kind':<12} {'answer':>6} {'indirect':>8} {'naive_diff':>10}")
    for target in corpus["targets"]:
        print(
            f"{target['id']:<22} {target['kind']:<12} {target['answer_size']:>6} "
            f"{target['indirect_edges']:>8} {target['naive_answer_diff']:>10}"
        )
    print()
    print(f"corpus targets     : {len(corpus['targets'])}")


# ---------------------------------------------------------------------------
# verification: recompute every answer in a fresh IDA session
# ---------------------------------------------------------------------------
def verify_corpus(args: argparse.Namespace) -> int:
    corpus_path = Path(args.corpus)
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    out_dir = Path(args.out)
    model = REPO / corpus["binary"]["model_path"]
    failures = 0
    with IdaSession(model, out_dir / "idb" / IDB_NAME) as _session:
        graph = Graph()
        graph.build(int(corpus["binary"]["entry_ea"], 16))
        if len(graph.functions) != corpus["binary"]["function_count"]:
            raise CorpusError(
                f"function count drifted: {len(graph.functions)} != "
                f"{corpus['binary']['function_count']}"
            )
        for target in corpus["targets"]:
            kind = target["kind"]
            query = target["query"]
            if kind == "callers":
                recomputed = hex_set(answer_callers(graph, int(query["func_ea"], 16)))
            elif kind == "reach":
                recomputed = hex_set(
                    answer_reach(graph, int(query["sink_ea"], 16), int(query["k"]))
                )
            elif kind == "xrefs":
                recomputed = hex_set(answer_xrefs(graph, int(query["global_ea"], 16)))
            elif kind == "depth_count":
                recomputed = [len(answer_depth_level(graph, int(query["depth"])))]
            else:  # pragma: no cover
                raise CorpusError(f"unknown kind {kind!r}")
            expected = target["answer"]
            same = recomputed == expected
            if not same:
                failures += 1
            print(
                f"{target['id']:<22} {'identical' if same else 'MISMATCH':<9} "
                f"members={target['answer_size']}"
            )
    total = len(corpus["targets"])
    print(f"verify: {total - failures}/{total} targets identical on a second IDA session")
    return 0 if failures == 0 else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", default=DEFAULT_SOURCE, help="ELF to strip and analyze")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="artifact directory")
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS), help="corpus JSON path")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="recompute every answer in a fresh IDA session and compare with --corpus",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.verify:
        return verify_corpus(args)
    corpus = build_corpus(args)
    write_corpus(corpus, Path(args.corpus))
    print_acceptance(corpus)
    print(f"corpus written     : {Path(args.corpus).relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except CorpusError as exc:
        print(f"build_corpus_v8: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
