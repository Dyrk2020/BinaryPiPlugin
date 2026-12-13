#!/usr/bin/env python3
"""Compiler-grounded call-graph truth from DWARF, ``.eh_frame`` and ``.rela*``.

This module is the truth pipeline for corpus ``v8plus``.  Unlike
``build_corpus_v8.py`` it never opens IDA: every answer is derived from data the
*compiler and linker* emitted, so the corpus can be regenerated on a machine
that has no IDA licence.

Sources and what each one is allowed to contribute
==================================================
``dwarf_call_site`` (edges)
    A ``DW_TAG_call_site`` DIE names a call site by the *return* PC and, for a
    resolved call, its callee through ``DW_AT_call_origin`` -- a reference to
    the callee's ``DW_TAG_subprogram`` DIE.  The enclosing concrete subprogram
    (or inlined instance, which is attributed to its enclosing subprogram) is
    the owner.  The edge is ``(owner_low_pc -> callee_low_pc)``.  This is the
    compiler's own statement of "this function calls that function", which is
    what makes it stronger than reading ``e8`` bytes: a call emitted as
    ``call foo@plt`` still records ``foo``, not the PLT stub.

``dwarf_call_target`` (edges, rare)
    An indirect call site (``DW_AT_call_target``, no ``DW_AT_call_origin``)
    carries a DWARF expression that computes the callee.  When that expression
    reduces to a constant address (``DW_OP_addr`` … ``DW_OP_stack_value``) or
    to exactly ``DW_OP_addr T; DW_OP_deref`` with a known pointer at ``T``, the
    site is resolved and emitted as an edge.  Anything else (a register, a
    stack slot, an indexed table) is reported as *unresolved*, never guessed --
    an over-approximated edge would be indistinguishable from a wrong answer.

``reloc`` (edges and data references)
    ``SHT_RELA``/``SHT_REL`` sections are walked in both directions:

    * a relocation whose *target* section is executable and whose symbol is a
      defined ``STT_FUNC`` contributes an edge ``owner(site) -> st_value``.  The
      instruction at the site is inspected only to classify the encoding
      (``e8`` vs ``ff /2``) and to detect that the encoded displacement points
      somewhere else (a PLT stub, i.e. the call was linked through a thunk);
    * a relocation whose target section is executable and whose symbol is a
      defined ``STT_OBJECT`` contributes a *data reference*
      ``global -> owner(site)``; that is the truth for ``xrefs`` queries;
    * a relocation in a non-executable section whose resolved value is a
      defined function contributes a *pointer slot* ``slot -> function``; it is
      used to resolve ``DW_OP_addr T; DW_OP_deref`` call targets and is also
      published as ``data_pointers`` (a jump-table/vtable view of the binary).

    Relocations only survive in a linked executable when the link used
    ``-Wl,-q`` (``--emit-relocs``); the ``v8plus`` builds do.  When a binary
    carries no text relocations this module simply contributes no ``reloc``
    edges and the corpus builder reports a smaller provenance mix.

``eh_frame`` (functions only)
    ``.eh_frame`` FDEs give function starts for code that has unwind info but
    no ``DW_AT_low_pc`` (assembly, library objects linked without ``-g``).  An
    FDE never yields an edge, so an answer that is supported *only* by
    ``eh_frame`` provenance is reported and the builder drops it.

``instr`` (edges)
    The instruction stream completes the graph.  Neither of the other edge
    sources is complete on real optimised code: GCC omits a
    ``DW_TAG_call_site`` for some calls, and a call the linker resolved in
    place leaves no relocation.  Both gaps were measured on the shipped
    binaries (``sqlite3IsReadOnly`` calls ``sqlite3ErrorMsg`` with no DIE and
    no reloc; 19 of ``sqlite3ErrorMsg``'s callers were missing without this
    source).  Every function extent is decoded with capstone and a
    ``call rel32``/``jmp rel32`` becomes an edge only when the encoded target
    is a known function start, which is also what keeps stray ``e8``/``e9``
    bytes in immediates and padding from becoming edges.  Indirect calls are
    never resolved here.

An edge therefore exists when *any* source states it, and the endpoint rule is
the same everywhere: both functions must be in the function set.  The sources
are independent enough to cross-check each other: a relocation wins over a
DWARF name that resolved to a different function (one call site cannot have two
callees), and the encoded displacement wins over a name that resolved to a
clone.  Both corrections are counted in ``stats``.

Function identity
=================
A node is an **``.eh_frame`` FDE start**, not a DWARF subprogram start.  The
FDE table is the only function table the shipped file advertises: DWARF may
name an inner boundary (a fragment, a ``.part`` clone) and a disassembler may
merge neighbours into one function or leave code undefined.  Sources are
therefore *canonicalised* onto the FDE table:

* a start inside an FDE becomes that FDE's start (``canon:moved``);
* a start no FDE covers is dropped (``canon:dropped``);
* a call site is credited to the FDE that contains the instruction, which is
  what makes the answer expressible in the binary's own terms;
* FDEs that cover only linker scaffolding (``.plt``/``.plt.sec``/``.plt.got``/
  ``.iplt``) are excluded: a PLT stub is not a program function, and its only
  instruction is an indirect jump.  Calls that reach a stub are resolved to
  their real callee by the relocation that names it.

So the function set is the union of

* non-zero ``.eh_frame`` FDE initial locations inside an executable segment
  (outside the linker's PLT sections),
* ``DW_TAG_subprogram`` starts, defined ``STT_FUNC`` symbols and relocation
  values, each mapped onto the FDE that contains it.

Call encodings
==============
``kind`` records how a call site was encoded, independently of provenance:

``direct``     ``e8 rel32``
``tail_jmp``   ``e9 rel32`` or ``ff /4``: a sibling call, which DWARF reports
               as a call site but which no ``call``-only reader can see
``indirect``   ``ff /2``: target in a register or memory slot

``via_stub`` is set when the encoded target is not the callee, i.e. the linker
routed the call through a PLT-style thunk.  Those are exactly the edges a
byte-level ``call rel32`` reader attributes to the wrong function.

Every function and every edge keeps the set of sources that supported it, so a
consumer can audit any single answer.

Answer model
============
The four query kinds match ``server/pi_ida/graph.py`` exactly, so an arm that
answers from IDA and an arm that answers from this module are comparable:

``callers(f)``      ``{u : edge u->f}``
``reach(f, k)``     ``{u : 0 < dist(u, f) <= k}`` in the reverse graph
``depth_count(e,d)`` size of the forward BFS level ``d`` from ``e`` (level 0 is
                    ``e`` itself)
``xrefs(g)``        ``{u : u holds a relocation against the object at g}``

Provenance is recorded per edge, not per answer: an answer is a plain sorted set
of EAs, and ``edges_supporting_*`` helpers expose the edges behind it.

Usage
-----
    .venv/bin/python eval/truth_dwarf.py BIN                  # summary
    .venv/bin/python eval/truth_dwarf.py BIN --stats          # + provenance
    .venv/bin/python eval/truth_dwarf.py BIN --json out.json  # full dump

The module is importable: ``from truth_dwarf import build, Truth`` and then
``Truth.callers``/``reach``/``depth_level``/``xrefs`` answer queries in memory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any, Iterable, Iterator

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

SCHEMA = "pi.eval.truth_dwarf/1"

#: Provenance tags.  Exactly these strings appear in every dump.
PROV_DWARF_SITE = "dwarf_call_site"
PROV_DWARF_TARGET = "dwarf_call_target"
PROV_RELOC = "reloc"
PROV_EH_FRAME = "eh_frame"
PROV_INSTR = "instr"

#: ``st_info['type']`` values.  pyelftools reports these as *names*, not ints.
STT_NOTYPE = "STT_NOTYPE"
STT_OBJECT = "STT_OBJECT"
STT_FUNC = "STT_FUNC"
STT_GNU_IFUNC = "STT_GNU_IFUNC"
STT_SECTION = "STT_SECTION"

SHF_EXECINSTR = 0x4
SHF_ALLOC = 0x2
SHT_RELA = 4
SHT_REL = 9

#: x86-64 relocation types this module understands.
R_X86_64_64 = 1
R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7
R_X86_64_RELATIVE = 8
R_X86_64_32 = 10
R_X86_64_32S = 11
R_X86_64_GOTPCREL = 9
R_X86_64_GOTPCRELX = 41
R_X86_64_REX_GOTPCRELX = 42

#: Relocations that live in an executable section and may name a call target.
#: The GOT forms are how ``call *foo@GOTPCREL(%rip)`` is encoded.
CALL_RELOC_TYPES = frozenset(
    {
        R_X86_64_PC32,
        R_X86_64_PLT32,
        R_X86_64_32,
        R_X86_64_32S,
        R_X86_64_64,
        R_X86_64_GOTPCREL,
        R_X86_64_GOTPCRELX,
        R_X86_64_REX_GOTPCRELX,
    }
)
#: Relocations that live in an executable section and name a *data* target.
DATA_REF_RELOC_TYPES = frozenset(
    {
        R_X86_64_PC32,
        R_X86_64_32,
        R_X86_64_32S,
        R_X86_64_64,
        R_X86_64_GOTPCREL,
        R_X86_64_GOTPCRELX,
        R_X86_64_REX_GOTPCRELX,
    }
)


class CorpusError(RuntimeError):
    """The binary cannot support the truth pipeline."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _uleb(data: bytes, i: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        byte = data[i]
        i += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return result, i


def _sleb(data: bytes, i: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        byte = data[i]
        i += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, i


def _attr_int(die, name: str) -> int | None:
    attr = die.attributes.get(name)
    if attr is None:
        return None
    value = attr.value
    return value if isinstance(value, int) else None


def _die_name(die) -> str | None:
    for attr_name in ("DW_AT_name", "DW_AT_linkage_name"):
        attr = die.attributes.get(attr_name)
        if attr is not None:
            value = attr.value
            if isinstance(value, bytes):
                return value.decode("utf-8", "replace")
            return str(value)
    return None


def _attr_str(die, name: str) -> str | None:
    attr = die.attributes.get(name)
    if attr is None:
        return None
    value = attr.value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _die_ref_abs(die, name: str) -> int | None:
    """Absolute DIE offset of a ``DW_AT_*`` reference attribute."""
    attr = die.attributes.get(name)
    if attr is None:
        return None
    value = attr.value
    if not isinstance(value, int):
        return None
    # ``ref_addr`` is already absolute; every other ref form is CU-relative.
    if attr.form in ("DW_FORM_ref_addr",):
        return value
    if attr.form in (
        "DW_FORM_ref1",
        "DW_FORM_ref2",
        "DW_FORM_ref4",
        "DW_FORM_ref8",
        "DW_FORM_ref_udata",
    ):
        return die.cu.cu_offset + value
    return None


def _expr_constant(expr: bytes, address_size: int) -> tuple[int | None, int | None]:
    """Evaluate a DWARF expression as far as constants allow.

    Returns ``(value, deref_addr)``:

    * ``value`` is the constant the expression computes, or ``None`` when the
      expression depends on run-time state;
    * ``deref_addr`` is set for the very common
      ``DW_OP_addr T; DW_OP_deref`` shape -- the caller may then resolve the
      pointer stored at ``T``.

    Ops that make the result unknowable (registers, frame base, dereference of
    a computed address, arithmetic on unknowns) abort the evaluation instead of
    inventing a value.
    """
    stack: list[int] = []
    deref_addr: int | None = None
    i = 0
    try:
        while i < len(expr):
            op = expr[i]
            i += 1
            if op == 0x03:  # DW_OP_addr
                stack.append(int.from_bytes(expr[i : i + address_size], "little"))
                i += address_size
            elif 0x30 <= op <= 0x4F:  # DW_OP_lit0 .. DW_OP_lit31
                stack.append(op - 0x30)
            elif op == 0x10:  # DW_OP_constu
                value, i = _uleb(expr, i)
                stack.append(value)
            elif op == 0x11:  # DW_OP_consts
                value, i = _sleb(expr, i)
                stack.append(value)
            elif op == 0x22:  # DW_OP_plus
                if len(stack) < 2:
                    return None, None
                right = stack.pop()
                left = stack.pop()
                stack.append(left + right)
            elif op == 0x23:  # DW_OP_plus_uconst
                value, i = _uleb(expr, i)
                if not stack:
                    return None, None
                stack.append(stack.pop() + value)
            elif op == 0x9F:  # DW_OP_stack_value
                continue
            elif op == 0x06:  # DW_OP_deref
                if len(stack) != 1:
                    return None, None
                deref_addr = stack.pop()
                return None, deref_addr
            else:
                return None, None
    except IndexError:
        return None, None
    return (stack[-1] if len(stack) == 1 else None), deref_addr


# ---------------------------------------------------------------------------
# truth container
# ---------------------------------------------------------------------------
class Truth:
    """Function set, call-site graph, data references and provenance."""

    def __init__(self) -> None:
        self.path = ""
        self.sha256 = ""
        self.entry = 0
        self.kind = ""

        #: sorted function starts
        self.functions: list[int] = []
        self.fset: set[int] = set()
        #: function -> {provenance}
        self.func_prov: dict[int, set[str]] = defaultdict(set)
        #: function -> best known byte extent (from DWARF high_pc / FDE / symtab)
        self.func_size: dict[int, int] = {}
        #: function -> byte extent asserted by an ``.eh_frame`` FDE.  This is
        #: exactly what survives ``strip --strip-all``, so the corpus builder
        #: uses it to model a tool that has no DWARF.
        self.eh_frame_size: dict[int, int] = {}
        #: ``"eh_frame"`` when the binary advertises a function table, else
        #: ``"identity"`` (no canonicalisation is then possible).
        self.canon_mode = "identity"
        self._fde_starts: list[int] = []
        #: function -> name (DWARF name or symbol name), for prompt rendering
        self.func_name: dict[int, str] = {}

        #: (caller, callee) -> {site: (kind, {provenance}, via_stub)}
        self.edges: dict[tuple[int, int], dict[int, tuple[str, set[str], bool]]] = {}
        #: callee -> [(caller, site, kind, provenance, via_stub)]
        self.sites_to: dict[int, list[tuple[int, int, str, tuple[str, ...], bool]]] = defaultdict(list)
        #: caller -> [(callee, site, kind, provenance, via_stub)]
        self.sites_from: dict[int, list[tuple[int, int, str, tuple[str, ...], bool]]] = defaultdict(list)

        #: global address -> {referencing function: first reference site}
        self.global_refs: dict[int, dict[int, int]] = defaultdict(dict)
        #: global address -> name (DWARF object name or symbol name)
        self.global_name: dict[int, str] = {}
        #: pointer slot -> [(function, reloc addend)] found by the linker
        self.data_pointers: dict[int, list[tuple[int, int]]] = defaultdict(list)

        #: (owner, return_pc, expression bytes) of call sites we refuse to guess
        self.indirect_unresolved: list[tuple[int, int, bytes]] = []
        #: call sites whose DWARF expression was resolved through a pointer slot
        self.indirect_resolved: list[tuple[int, int, int, int]] = []

        self.stats: Counter = Counter()
        #: sorted starts used for owner lookup; built by :meth:`index`
        self._starts: list[int] = []
        self._extent: dict[int, int] = {}

    # -- function identity -------------------------------------------------
    def set_fde_table(self, fdes) -> None:
        """Install the binary's own function table (``.eh_frame`` FDEs).

        Function identity in this corpus is the FDE start, because that is the
        only function table the shipped binary advertises: DWARF subprograms and
        ``.symtab`` symbols may name inner boundaries, and a disassembler may
        infer coarser or finer ones.  Canonicalising to FDEs is what makes a
        truth set expressible in the language of the stripped file.
        """
        table = sorted((start, size) for start, size in fdes if start and size > 0)
        if not table:
            self.canon_mode = "identity"
            self._fde_starts = []
            return
        self.eh_frame_size = dict(table)
        self._fde_starts = [start for start, _size in table]
        self.canon_mode = "eh_frame"

    def canonicalize(self, ea: int) -> tuple[int | None, bool]:
        """``(fde_start, moved)`` for ``ea``; ``(None, False)`` when uncovered."""
        if self.canon_mode != "eh_frame":
            return ea, False
        index = bisect_right(self._fde_starts, ea) - 1
        if index < 0:
            return None, False
        start = self._fde_starts[index]
        if ea < start + self.eh_frame_size[start]:
            return start, start != ea
        return None, False

    def canonical_stats(self) -> dict:
        table = {
            "mode": self.canon_mode,
            "fde_starts": len(self._fde_starts),
            "functions": len(self.functions),
        }
        for key, value in sorted(self.stats.items()):
            if key.startswith("canon:"):
                table[key[len("canon:"):]] = value
        return table

    # -- construction ------------------------------------------------------
    def add_function(
        self, ea: int, prov: str, size: int | None = None, name: str | None = None
    ) -> int | None:
        """Add a function start, canonicalised to the FDE that contains it.

        Returns the canonical start, or ``None`` when no FDE covers ``ea`` (the
        start is then dropped: it cannot be named in the binary's own terms).
        """
        if not ea:
            return None
        canonical, moved = self.canonicalize(ea)
        if canonical is None:
            self.stats[f"canon:dropped:{prov}"] += 1
            return None
        if moved:
            # A boundary that moved does not name or size the survivor: the FDE
            # already provides both, and the inner DIE is a fragment of it.
            self.stats[f"canon:moved:{prov}"] += 1
            size, name = None, None
        self.func_prov[canonical].add(prov)
        self.stats[f"func:{prov}"] += 1
        if size and size > self.func_size.get(canonical, 0):
            self.func_size[canonical] = size
        if name and canonical not in self.func_name:
            self.func_name[canonical] = name
        return canonical

    def index(self) -> None:
        """Freeze the function set and build the owner-lookup extent table."""
        self.functions = sorted(self.func_prov)
        self.fset = set(self.functions)
        self._starts = self.functions
        extent: dict[int, int] = {}
        for i, start in enumerate(self._starts):
            declared = self.func_size.get(start, 0)
            if declared > 0:
                extent[start] = declared
                continue
            # No size: bound the function by the next known start.  A tail
            # without a size can only be attributed to the last function.
            nxt = self._starts[i + 1] if i + 1 < len(self._starts) else None
            extent[start] = (nxt - start) if nxt else 0
        self._extent = extent

    def owner(self, ea: int) -> int | None:
        """Function that owns ``ea`` (``ea`` itself when it is a start)."""
        i = bisect_right(self._starts, ea) - 1
        if i < 0:
            return None
        start = self._starts[i]
        size = self._extent.get(start, 0)
        if size == 0 or ea < start + size:
            return start
        return None

    def add_edge(
        self, caller: int, callee: int, site: int, kind: str, prov: str, via_stub: bool = False
    ) -> None:
        """Record one call site.

        A site observed by several sources (DWARF and a relocation) is one
        edge with several provenances, not several edges: the graph must count
        a call once even when the compiler and the linker both describe it.
        """
        if not caller or not callee:
            return
        owner_canonical, _moved = self.canonicalize(caller)
        site_canonical, _moved = self.canonicalize(site)
        if owner_canonical is not None and (
            site_canonical is None or site_canonical == owner_canonical
        ):
            canonical_caller = owner_canonical
        elif site_canonical is not None:
            # DWARF's attribution and the instruction disagree: the call
            # instruction is the fact, so it belongs to the FDE that contains it.
            canonical_caller = site_canonical
            self.stats["canon:caller_by_site"] += 1
        else:
            canonical_caller = owner_canonical
        canonical_callee, _moved = self.canonicalize(callee)
        if canonical_caller is None or canonical_callee is None:
            self.stats["canon:edge_dropped_uncovered"] += 1
            return
        if canonical_caller == canonical_callee:
            self.stats["canon:edge_dropped_self"] += 1
            return
        caller, callee = canonical_caller, canonical_callee
        bucket = self.edges.setdefault((caller, callee), {})
        record = bucket.get(site)
        if record is None:
            bucket[site] = (kind, {prov}, via_stub)
            self.stats["edge:%s:%s" % (prov, kind)] += 1
        else:
            rkind, provs, rvia = record
            if prov not in provs:
                provs.add(prov)
                self.stats["edge:%s:%s" % (prov, kind)] += 1
            bucket[site] = (rkind, provs, rvia or via_stub)

    def finalize(self) -> None:
        """Drop edges whose endpoints are not functions; build indexes."""
        if not self._starts:
            self.index()
        kept: dict[tuple[int, int], dict[int, tuple[str, set[str], bool]]] = {}
        for (caller, callee), records in self.edges.items():
            if caller not in self.fset or callee not in self.fset:
                self.stats["edge:dropped_not_function"] += len(records)
                continue
            kept[(caller, callee)] = records

        # One call site cannot have two callees.  A relocation names the symbol
        # the linker actually patched, so it is authoritative: a DWARF origin
        # that resolved a name to a different function (a clone, or a name
        # shared by several statics) is dropped in its favour.
        by_site: dict[tuple[int, int], list[int]] = defaultdict(list)
        for (caller, callee), records in kept.items():
            for site in records:
                by_site[(caller, site)].append(callee)
        for (caller, site), callees in by_site.items():
            if len(callees) < 2:
                continue
            authoritative = [
                callee for callee in callees if PROV_RELOC in kept[(caller, callee)][site][1]
            ]
            if not authoritative:
                continue
            for callee in callees:
                if callee in authoritative:
                    continue
                del kept[(caller, callee)][site]
                self.stats["edge:contradiction_dropped"] += 1
                if not kept[(caller, callee)]:
                    del kept[(caller, callee)]

        for (caller, callee), records in kept.items():
            for site, (kind, provs, via_stub) in sorted(records.items()):
                prov = tuple(sorted(provs))
                self.sites_to[callee].append((caller, site, kind, prov, via_stub))
                self.sites_from[caller].append((callee, site, kind, prov, via_stub))
        self.edges = kept
        for ea in self.functions:
            self.func_prov[ea] = set(self.func_prov[ea])
        for addresses in (self.global_refs,):
            for key in list(addresses):
                addresses[key] = {
                    fn: site for fn, site in addresses[key].items() if fn in self.fset
                }
                if not addresses[key]:
                    del addresses[key]
        for slot in list(self.data_pointers):
            values = [(fn, a) for fn, a in self.data_pointers[slot] if fn in self.fset]
            if values:
                self.data_pointers[slot] = values
            else:
                del self.data_pointers[slot]

    def annotate_encodings(self, image: "_Elf") -> None:
        """Set ``kind``/``via_stub`` from the bytes at each call site.

        Provenance says how an edge was discovered; the instruction says how it
        was *encoded*.  Doing this once, after every source has contributed,
        keeps the two independent: an edge is ``via_stub`` when the site is a
        ``call rel32`` whose displacement does not reach the callee (the linker
        routed it through a PLT-like thunk), which is precisely the edge a
        byte-level reader cannot attribute.
        """
        for (caller, callee), records in self.edges.items():
            del caller
            for site, (kind, provs, via_stub) in list(records.items()):
                enc_kind, enc_via = _classify_call_site(
                    image.bytes_at(site, 8), site, callee
                )
                if enc_kind == "indirect":
                    kind = "indirect"
                records[site] = (kind, provs, via_stub or enc_via)

    # -- queries -----------------------------------------------------------
    def callers(self, func: int) -> set[int]:
        return {caller for caller, _s, _k, _p, _v in self.sites_to.get(func, ())}

    def callees(self, func: int) -> set[int]:
        return {callee for callee, _s, _k, _p, _v in self.sites_from.get(func, ())}

    def bfs_to_sink(self, sink: int, limit: int) -> dict[int, int]:
        dist = {sink: 0}
        queue = deque([sink])
        while queue:
            node = queue.popleft()
            if dist[node] >= limit:
                continue
            for caller, _site, _kind, _prov, _via in self.sites_to.get(node, ()):
                if caller not in dist:
                    dist[caller] = dist[node] + 1
                    queue.append(caller)
        return dist

    def bfs_forward(self, start: int, limit: int | None = None) -> dict[int, int]:
        dist = {start: 0}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            if limit is not None and dist[node] >= limit:
                continue
            for callee, _site, _kind, _prov, _via in self.sites_from.get(node, ()):
                if callee not in dist:
                    dist[callee] = dist[node] + 1
                    queue.append(callee)
        return dist

    def reach(self, sink: int, k: int) -> list[int]:
        dist = self.bfs_to_sink(sink, k)
        return sorted(node for node, d in dist.items() if 0 < d <= k)

    def depth_level(self, entry: int, depth: int) -> list[int]:
        dist = self.bfs_forward(entry)
        return sorted(node for node, d in dist.items() if d == depth)

    def depth_count(self, entry: int, depth: int) -> int:
        return len(self.depth_level(entry, depth))

    def xrefs(self, global_ea: int) -> list[int]:
        return sorted(self.global_refs.get(global_ea, ()))

    def support_pairs_reach(self, sink: int, k: int) -> list[tuple[int, int]]:
        """Edges that make up the ``k``-hop reverse cone of ``sink``.

        Walks the cone's own adjacency rather than the whole edge set: the
        corpus builder asks this for every candidate sink, so the cost must be
        proportional to the answer, not to the binary.
        """
        dist = self.bfs_to_sink(sink, k)
        pairs: set[tuple[int, int]] = set()
        for caller in dist:
            for callee, _site, _kind, _prov, _via in self.sites_from.get(caller, ()):
                if callee in dist and dist[callee] == dist[caller] - 1:
                    pairs.add((caller, callee))
        return sorted(pairs)

    def support_pairs_depth(self, entry: int, depth: int) -> list[tuple[int, int]]:
        dist = self.bfs_forward(entry)
        return [
            (caller, callee)
            for (caller, callee) in self.edges
            if dist.get(caller) == depth - 1 and dist.get(callee) == depth
        ]

    def support_pairs_xrefs(self, answer: Iterable[int]) -> list[tuple[int, int]]:
        inside = set(answer)
        return [(caller, callee) for (caller, callee) in self.edges if caller in inside]

    def site_histogram(self, pairs: Iterable[tuple[int, int]]) -> dict[str, int]:
        hist: Counter = Counter()
        for pair in pairs:
            for _site, (kind, provs, _via) in self.edges.get(pair, {}).items():
                for prov in provs:
                    hist[prov] += 1
                hist[f"kind:{kind}"] += 1
        return dict(sorted(hist.items()))

    # -- serialisation -----------------------------------------------------
    def to_json(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "path": self.path,
            "sha256": self.sha256,
            "kind": self.kind,
            "entry": self.entry,
            "function_count": len(self.functions),
            "functions": [f"0x{ea:x}" for ea in self.functions],
            "functions_by_provenance": dict(
                sorted(Counter(p for provs in self.func_prov.values() for p in provs).items())
            ),
            "edge_count": sum(len(v) for v in self.edges.values()),
            "edges": [
                {
                    "caller": f"0x{caller:x}",
                    "callee": f"0x{callee:x}",
                    "sites": [
                        {
                            "ea": f"0x{site:x}",
                            "kind": kind,
                            "prov": sorted(provs),
                            "via_stub": via_stub,
                        }
                        for site, (kind, provs, via_stub) in sorted(records.items())
                    ],
                }
                for (caller, callee), records in sorted(self.edges.items())
            ],
            "global_refs": {
                f"0x{global_ea:x}": {
                    "name": self.global_name.get(global_ea),
                    "functions": [f"0x{fn:x}" for fn in sorted(refs)],
                }
                for global_ea, refs in sorted(self.global_refs.items())
            },
            "data_pointers": {
                f"0x{slot:x}": [f"0x{fn:x}" for fn, _a in values]
                for slot, values in sorted(self.data_pointers.items())
            },
            "unresolved_indirect": len(self.indirect_unresolved),
            "resolved_indirect": len(self.indirect_resolved),
            "stats": dict(sorted(self.stats.items())),
        }

    def summary(self) -> dict[str, Any]:
        prov = Counter(p for provs in self.func_prov.values() for p in provs)
        edge_prov = Counter(
            p
            for records in self.edges.values()
            for _s, (_k, provs, _v) in records.items()
            for p in provs
        )
        edge_kind = Counter(
            kind
            for records in self.edges.values()
            for _s, (kind, _p, _v) in records.items()
        )
        return {
            "path": self.path,
            "kind": self.kind,
            "entry": f"0x{self.entry:x}",
            "functions": len(self.functions),
            "functions_by_provenance": dict(sorted(prov.items())),
            "edges": sum(len(v) for v in self.edges.values()),
            "edges_by_provenance": dict(sorted(edge_prov.items())),
            "edges_by_kind": dict(sorted(edge_kind.items())),
            "edges_via_stub": sum(
                1
                for records in self.edges.values()
                for _s, (_k, _p, via) in records.items()
                if via
            ),
            "globals_with_refs": len(self.global_refs),
            "pointer_slots": len(self.data_pointers),
            "unresolved_indirect": len(self.indirect_unresolved),
            "resolved_indirect": len(self.indirect_resolved),
        }


# ---------------------------------------------------------------------------
# ELF plumbing
# ---------------------------------------------------------------------------
class _Elf:
    """Thin read-only view of the file: section/segment addressing and symbols."""

    def __init__(self, elf: ELFFile, raw: memoryview) -> None:
        self.elf = elf
        self.raw = raw
        self.sections = [s for s in elf.iter_sections()]
        self.exec_ranges: list[tuple[int, int]] = []
        for seg in elf.iter_segments():
            if seg.header.p_type != "PT_LOAD":
                continue
            start = seg.header.p_vaddr
            end = start + seg.header.p_memsz
            if seg.header.p_flags & 1:  # PF_X
                self.exec_ranges.append((start, end))
        self.exec_ranges.sort()
        self.image_ranges: list[tuple[int, int, int]] = []
        for seg in elf.iter_segments():
            if seg.header.p_type != "PT_LOAD" or seg.header.p_filesz == 0:
                continue
            self.image_ranges.append(
                (
                    seg.header.p_vaddr,
                    seg.header.p_vaddr + seg.header.p_filesz,
                    seg.header.p_offset,
                )
            )
        self._symtab = None
        self._dynsym = None
        for sec in self.sections:
            if not isinstance(sec, SymbolTableSection):
                continue
            if sec.name == ".symtab":
                self._symtab = sec
            elif sec.name == ".dynsym":
                self._dynsym = sec

    def bytes_at(self, vaddr: int, count: int) -> bytes:
        for start, end, offset in self.image_ranges:
            if start <= vaddr and vaddr + count <= end:
                base = offset + (vaddr - start)
                return bytes(self.raw[base : base + count])
        return b""

    def in_exec(self, vaddr: int) -> bool:
        return any(start <= vaddr < end for start, end in self.exec_ranges)

    #: Sections the linker fills with call stubs.  An FDE covering one of them
    #: describes scaffolding, not a program function.
    PLT_SECTIONS = (".plt", ".plt.sec", ".plt.got", ".plt.bnd", ".iplt")

    def plt_ranges(self) -> list[tuple[int, int]]:
        ranges: list[tuple[int, int]] = []
        for section in self.sections:
            if section.name not in self.PLT_SECTIONS:
                continue
            start = section["sh_addr"]
            size = section["sh_size"]
            if size:
                ranges.append((start, start + size))
        return ranges

    def symbol_tables(self) -> Iterator[SymbolTableSection]:
        for table in (self._symtab, self._dynsym):
            if table is not None:
                yield table


def _collect_symbols(image: _Elf, truth: Truth) -> None:
    """Function starts and object names from the symbol tables."""
    for table in image.symbol_tables():
        local = table.name == ".symtab"
        for symbol in table.iter_symbols():
            info = symbol["st_info"]
            stype = info["type"]
            value = symbol["st_value"]
            size = symbol["st_size"]
            if stype in (STT_FUNC, STT_GNU_IFUNC) and value:
                if not image.in_exec(value):
                    continue
                truth.add_function(
                    value,
                    "symtab" if local else "dynsym",
                    size=size,
                    name=symbol.name or None,
                )
            elif stype == STT_OBJECT and value and symbol.name:
                truth.global_name.setdefault(value, symbol.name)


def _collect_eh_frame(image: _Elf, truth: Truth) -> None:
    """Function starts from ``.eh_frame`` FDEs (never edges)."""
    try:
        dwarf = image.elf.get_dwarf_info(relocate_dwarf_sections=False)
    except Exception as exc:  # noqa: BLE001 - pyelftools raises broadly
        truth.stats["eh_frame:error"] += 1
        truth.stats[f"eh_frame:error:{type(exc).__name__}"] += 1
        return
    try:
        entries = dwarf.EH_CFI_entries()
    except Exception as exc:  # noqa: BLE001
        truth.stats["eh_frame:error"] += 1
        truth.stats[f"eh_frame:error:{type(exc).__name__}"] += 1
        return
    fdes: list[tuple[int, int]] = []
    for entry in entries:
        # pyelftools puts an FDE's range in ``entry.header``; CIE/ZERO entries
        # have no ``initial_location`` key and are skipped here.
        header = getattr(entry, "header", None)
        if not header or "initial_location" not in header:
            continue
        start = header["initial_location"]
        size = header.get("address_range", 0)
        if not start or not size:
            continue
        if not image.in_exec(start):
            continue
        fdes.append((start, size))
    plt_ranges = image.plt_ranges()
    if plt_ranges:
        kept = []
        for start, size in fdes:
            if any(low <= start < high for low, high in plt_ranges):
                truth.stats["canon:excluded_plt_fde"] += 1
                continue
            kept.append((start, size))
        fdes = kept
    truth.set_fde_table(fdes)
    for start, size in fdes:
        truth.add_function(start, PROV_EH_FRAME, size=size)


PREFIXES = frozenset({0x66, 0x67, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65})


def _modrm_disp_len(code: bytes, index: int) -> int:
    """Bytes following the ModRM byte at ``index`` (SIB + displacement)."""
    modrm = code[index]
    mod = modrm >> 6
    rm = modrm & 7
    if mod == 3:
        return 0
    if mod == 0:
        if rm == 4:
            sib = code[index + 1]
            return 4 if (sib & 7) == 5 else 1
        return 4 if rm == 5 else 0
    return 1 if mod == 1 else 4


def _call_ending_at(
    image: "_Elf", ret: int, callee: int | None
) -> tuple[int, str, int | None] | None:
    """The call instruction whose return address is ``ret``.

    The DIE gives only the *return* address, so the site is recovered by
    requiring an x86-64 call encoding to end exactly at ``ret``: ``e8 rel32``
    (validated against ``callee`` when known) or ``ff /2`` with a correctly
    decoded ModRM/SIB/displacement.  Returning ``None`` means no call ends
    there, and the caller must not invent a site: reading bytes at a guessed
    address yields padding that makes the encoding flags meaningless.
    """
    for back in range(2, 9):
        start = ret - back
        code = image.bytes_at(start, 8)
        if len(code) != 8:
            continue
        i = 0
        while i < len(code) and (code[i] in PREFIXES or 0x40 <= code[i] <= 0x4F):
            i += 1
        if i >= len(code):
            continue
        opcode = code[i]
        if opcode in (0xE8, 0xE9) and start + i + 5 == ret:
            disp = int.from_bytes(code[i + 1 : i + 5], "little", signed=True)
            target = start + i + 5 + disp
            if callee is None or target == callee:
                return start, ("direct" if opcode == 0xE8 else "tail_jmp"), target
        elif opcode == 0xFF and i + 1 < len(code):
            group = (code[i + 1] >> 3) & 0x7
            if group in (2, 4) and start + i + 2 + _modrm_disp_len(code, i + 1) == ret:
                return start, ("indirect" if group == 2 else "tail_jmp"), None
    return None


def _site_from_return(image: "_Elf", ret: int) -> tuple[int, str]:
    """Best-effort call site when :func:`_call_ending_at` cannot identify one.

    Used only for reporting; the encoding flags for such an edge stay unset so
    a guessed address never turns into a ``via_stub`` claim.
    """
    hit = _call_ending_at(image, ret, None)
    if hit is not None:
        return hit[0], hit[1]
    return ret, "unknown"


def _collect_dwarf(image: _Elf, truth: Truth) -> None:
    """``DW_TAG_subprogram`` starts plus ``DW_TAG_call_site`` edges.

    One tree walk per CU collects three things: concrete subprogram starts
    (``DW_AT_low_pc``), the ``DW_AT_specification``/``DW_AT_abstract_origin``
    chain that lets a declaration DIE point at its definition, and every call
    site.  Resolution happens after the walk because a call site may name a
    callee whose DIE appears later in the stream.

    Cross-CU calls are the common case in a large binary: a call to a function
    defined in another translation unit is recorded as a reference to a
    *declaration* DIE, which has no ``DW_AT_low_pc``.  Such a site is resolved
    by name (``DW_AT_linkage_name`` first, then ``DW_AT_name``) and only when
    that name denotes exactly one defined function -- an ambiguous name is
    reported as unresolved rather than guessed.
    """
    try:
        # ``-Wl,-q`` leaves ``.rela.debug_*`` records behind although the
        # linker already wrote final section bytes; pyelftools' relocation
        # applier does not know every x86-64 type (DTPOFF32, ...), so it must
        # not run at all.
        dwarf = image.elf.get_dwarf_info(relocate_dwarf_sections=False)
    except Exception as exc:  # noqa: BLE001
        raise CorpusError(f"no usable DWARF in {truth.path}: {exc}") from exc
    address_size = 8
    #: DIE offset -> low_pc, for every concrete subprogram of every CU.
    lowpc_by_offset: dict[int, int] = {}
    #: DIE offset -> DIE offset of its specification / abstract origin.
    chain: dict[int, int] = {}
    #: DIE offset -> (name, linkage_name) of a subprogram, defined or not.
    sub_meta: dict[int, tuple[str | None, str | None]] = {}
    #: name -> {low_pc} of *defined* functions carrying that name.
    defined_names: dict[str, set[int]] = defaultdict(set)
    #: (owner_start, return_pc, origin DIE offset | None, expression | None)
    sites: list[tuple[int, int, int | None, bytes | None]] = []

    for cu in dwarf.iter_CUs():
        address_size = cu["address_size"] or 8

        def walk(die, owner: int | None) -> None:
            for child in die.iter_children():
                tag = child.tag
                offset = child.offset
                low: int | None = None
                if tag == "DW_TAG_subprogram":
                    declaration = child.attributes.get("DW_AT_declaration")
                    low = _attr_int(child, "DW_AT_low_pc")
                    if low is not None and declaration is not None and bool(declaration.value):
                        low = None
                    name = _die_name(child)
                    linkage = _attr_str(child, "DW_AT_linkage_name")
                    if name is not None or linkage is not None:
                        sub_meta[offset] = (name, linkage)
                    if low is not None:
                        high = child.attributes.get("DW_AT_high_pc")
                        if high is None:
                            size = 0
                        elif high.form == "DW_FORM_addr":
                            size = max(high.value - low, 0)
                        else:
                            size = high.value if isinstance(high.value, int) else 0
                        lowpc_by_offset[offset] = low
                        truth.add_function(low, PROV_DWARF_SITE, size=size, name=name)
                        truth.stats["dwarf:subprogram"] += 1
                        for key in (linkage, name):
                            if key:
                                defined_names[key].add(low)
                target = _die_ref_abs(child, "DW_AT_abstract_origin")
                if target is None:
                    target = _die_ref_abs(child, "DW_AT_specification")
                if target is not None:
                    chain[offset] = target
                elif tag in ("DW_TAG_variable", "DW_TAG_constant"):
                    # A file-static table or counter carries its address in
                    # DW_AT_location.  The name is compiler-grounded and lets
                    # the corpus ask "who references G" for a named object
                    # that .symtab would expose only as `section + offset`.
                    name = _die_name(child)
                    location = child.attributes.get("DW_AT_location")
                    if name and location is not None and isinstance(location.value, list):
                        address, _deref = _expr_constant(
                            bytes(location.value), address_size
                        )
                        if address is not None and not image.in_exec(address):
                            truth.global_name.setdefault(address, name)
                if tag == "DW_TAG_call_site":
                    if owner is not None:
                        ret = _attr_int(child, "DW_AT_call_return_pc")
                        if ret is not None:
                            target_attr = child.attributes.get("DW_AT_call_target")
                            expr = None
                            if target_attr is not None and isinstance(target_attr.value, list):
                                expr = bytes(target_attr.value)
                            sites.append(
                                (
                                    owner,
                                    ret,
                                    _die_ref_abs(child, "DW_AT_call_origin"),
                                    expr,
                                )
                            )
                    walk(child, owner)
                elif tag == "DW_TAG_subprogram":
                    walk(child, low)
                else:
                    walk(child, owner)

        walk(cu.get_top_DIE(), None)

    truth.stats["dwarf:call_sites"] = len(sites)

    def resolve(origin: int | None) -> tuple[int | None, str]:
        offset = origin
        hops = 0
        while offset is not None and hops < 8:
            if offset in lowpc_by_offset:
                return lowpc_by_offset[offset], "die"
            nxt = chain.get(offset)
            if nxt is not None:
                offset = nxt
                hops += 1
                continue
            meta = sub_meta.get(offset)
            if meta is not None:
                for key in (meta[1], meta[0]):  # linkage name is unambiguous
                    if not key:
                        continue
                    candidates = defined_names.get(key)
                    if candidates and len(candidates) == 1:
                        return next(iter(candidates)), "name"
                return None, "ambiguous_name" if meta[0] and defined_names.get(meta[0]) else "unknown_name"
            return None, "not_a_subprogram"
        return None, "unresolved"

    defined_starts = set(lowpc_by_offset.values())
    for owner, ret, origin, expr in sites:
        callee: int | None = None
        how = "no_origin"
        if origin is not None:
            callee, how = resolve(origin)
            truth.stats[f"dwarf:origin_{how}"] += 1
        if callee is not None:
            hit = _call_ending_at(image, ret, callee)
            if hit is None:
                # The call at this return address does not reach the resolved
                # callee, which happens in two ordinary cases: the callee was
                # redirected to a clone (`foo.isra.0`), or the linker routed the
                # call through a PLT-style thunk.  Recovering the encoding
                # without validating it distinguishes the two: a known function
                # start is the real callee, anything else is a thunk and the
                # name resolution stands with ``via_stub`` set.
                loose = _call_ending_at(image, ret, None)
                if loose is not None:
                    if loose[2] is not None and loose[2] in defined_starts and loose[2] != callee:
                        truth.stats["dwarf:origin_encoded_clone"] += 1
                        callee = loose[2]
                    hit = loose
            if hit is None:
                # DWARF may describe a call whose encoding the linker rewrote.
                # The edge is still real; only its site is approximate, so the
                # encoding flags stay unset.
                site, kind, encoded_target = ret, "direct", None
                truth.stats["dwarf:site_unrecovered"] += 1
            else:
                site, kind, encoded_target = hit
            via_stub = encoded_target is not None and encoded_target != callee
            truth.add_edge(owner, callee, site, kind, PROV_DWARF_SITE, via_stub)
        elif expr:
            site, _kind = _site_from_return(image, ret)
            value, deref = _expr_constant(expr, address_size)
            resolved = None
            if value is not None and image.in_exec(value):
                resolved = value
            elif deref is not None:
                # Pointer slots are only known after the relocation pass, so
                # the site is retried by :func:`_resolve_pending_indirect`.
                truth.stats["dwarf:call_target_deref_pending"] += 1
            if resolved is not None:
                truth.add_edge(owner, resolved, site, "indirect", PROV_DWARF_TARGET)
                truth.indirect_resolved.append((owner, ret, resolved, 0))
            else:
                truth.indirect_unresolved.append((owner, ret, expr))
        else:
            truth.stats["dwarf:unresolved_call_site"] += 1


def _reloc_site(image: _Elf, section, reloc) -> int | None:
    """Address of the patched location, for both ``ET_REL`` and linked images."""
    section_type = image.elf.header["e_type"]
    if section_type == "ET_REL":
        return section["sh_addr"] + reloc["r_offset"]
    return reloc["r_offset"]


def _collect_relocs(image: _Elf, truth: Truth) -> None:
    """Call edges and data references from ``.rela*``/``.rel*`` sections."""
    for section in image.sections:
        if not isinstance(section, RelocationSection):
            continue
        target_index = section["sh_info"]
        if target_index >= len(image.sections):
            continue
        target = image.sections[target_index]
        if target.name.startswith(".debug") or target.name in (".eh_frame", ".eh_frame_hdr"):
            # Linker bookkeeping for debug/unwind data, not program structure.
            continue
        target_exec = bool(target["sh_flags"] & SHF_EXECINSTR)
        truth.stats[f"reloc:{section.name}:entries"] += section.num_relocations()
        # ``sh_link`` names the symbol table this reloc section indexes.
        symtab = image.elf.get_section(section["sh_link"])
        for reloc in section.iter_relocations():
            rtype = reloc["r_info_type"]
            sym_index = reloc["r_info_sym"]
            site = _reloc_site(image, target, reloc)
            if site is None:
                continue
            symbol = None
            if sym_index and symtab is not None:
                try:
                    symbol = symtab.get_symbol(sym_index)
                except Exception:  # noqa: BLE001 - broken table is not fatal
                    symbol = None
            name = symbol.name if symbol is not None else ""
            defined = symbol is not None and symbol["st_shndx"] != "SHN_UNDEF"
            stype = symbol["st_info"]["type"] if symbol is not None else STT_NOTYPE
            value = symbol["st_value"] if symbol is not None else 0

            if target_exec:
                if not image.in_exec(site):
                    continue
                if not defined:
                    truth.stats["reloc:text_external_symbol"] += 1
                    continue
                call = None
                if stype in (STT_FUNC, STT_GNU_IFUNC) and rtype in CALL_RELOC_TYPES:
                    call = _call_from_reloc(image, site, value)
                if call is not None:
                    insn, kind, via_stub = call
                    owner = truth.owner(insn)
                    if owner is None:
                        truth.stats["reloc:text_without_owner"] += 1
                        continue
                    truth.add_edge(owner, value, insn, kind, PROV_RELOC, via_stub)
                    if via_stub:
                        truth.stats["reloc:edge_via_stub"] += 1
                    continue
                if rtype in DATA_REF_RELOC_TYPES and stype == STT_OBJECT:
                    owner = truth.owner(site)
                    if owner is not None:
                        truth.global_refs[value].setdefault(owner, site)
                        truth.stats["reloc:data_refs"] += 1
                    continue
                if rtype in DATA_REF_RELOC_TYPES and stype in (STT_SECTION, STT_NOTYPE):
                    # A file-static object is addressed as `section + offset`:
                    # the compiler emits a relocation against the section
                    # symbol and puts the byte offset in the addend.  For
                    # R_X86_64_PC32 the field holds `S + A - P` and the
                    # consumer's RIP is `P + 4`, so the referenced address is
                    # `S + A + 4`; the absolute 32/64-bit forms have no such
                    # bias.  The computed address is only accepted when it is
                    # a *named* object, so jump tables and string literals do
                    # not turn into fake globals.
                    owner = truth.owner(site)
                    if owner is None:
                        continue
                    addend = reloc["r_addend"] if reloc.is_RELA() else 0
                    bias = 4 if rtype == R_X86_64_PC32 else 0
                    target = value + addend + bias
                    if target in truth.global_name:
                        truth.global_refs[target].setdefault(owner, site)
                        truth.stats["reloc:data_refs_section_symbol"] += 1
                    continue
                truth.stats["reloc:not_a_call_instruction"] += 1
                continue

            # Non-executable target: a slot whose value the linker computes.
            addend = reloc["r_addend"] if reloc.is_RELA() else 0
            if rtype == R_X86_64_RELATIVE:
                if image.in_exec(addend):
                    # A pointer that lands in an unclaimed part of an
                    # executable segment is a function start nobody else
                    # declared (hand-written asm, a linked-in .S object).
                    # A pointer into the middle of a known function is a
                    # label, not a function, and is not added.
                    canonical = truth.add_function(addend, PROV_RELOC) or addend
                    truth.data_pointers[site].append((canonical, addend))
            elif rtype in (R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT) and defined:
                if stype in (STT_FUNC, STT_GNU_IFUNC):
                    truth.add_function(value, PROV_RELOC)
                    truth.data_pointers[site].append((value, addend or 0))


def _decode_call(code: bytes, site: int) -> tuple[str | None, int | None]:
    """Decode the call instruction at ``site`` (its first byte).

    Returns ``(kind, encoded_target)``: ``"direct"`` (``e8 rel32``) with the
    address the displacement computes, ``"indirect"`` (``ff /2``) with ``None``
    because the target is a register or a memory slot, or ``(None, None)`` when
    the bytes are not a call at all.
    """
    i = 0
    while i < len(code) and (code[i] in PREFIXES or 0x40 <= code[i] <= 0x4F):
        i += 1
    if i >= len(code):
        return None, None
    opcode = code[i]
    if opcode in (0xE8, 0xE9) and i + 5 <= len(code):
        # ``e8`` calls, ``e9`` is the sibling call the optimiser emits for a
        # call that is immediately followed by a return.  DWARF records both as
        # a call site, so both are edges; they stay distinguishable by kind.
        disp = int.from_bytes(code[i + 1 : i + 5], "little", signed=True)
        return ("direct" if opcode == 0xE8 else "tail_jmp"), site + i + 5 + disp
    if opcode == 0xFF and i + 1 < len(code):
        group = (code[i + 1] >> 3) & 0x7
        if group == 2:
            return "indirect", None
        if group == 4:
            return "tail_jmp", None
    return None, None


def _classify_call_site(code: bytes, site: int, symbol_value: int) -> tuple[str | None, bool]:
    """``(kind, via_stub)`` for the call at ``site``.

    ``via_stub`` is true when the encoded target is *not* the callee, i.e. the
    call was linked through a PLT-like thunk.
    """
    kind, target = _decode_call(code, site)
    return kind, target is not None and target != symbol_value


def _call_from_reloc(
    image: "_Elf", field: int, symbol_value: int
) -> tuple[int, str, bool] | None:
    """Recover the call instruction whose relocation field starts at ``field``.

    A relocation names the *field* it patches, which for a call is the
    displacement, not the opcode: ``e8 <field>`` puts it one byte into the
    instruction and ``ff 15 <field>`` two.  Scanning a seven-byte window back
    for a call opcode whose operand lands exactly on ``field`` therefore
    recovers the call site without a decoder.  ``via_stub`` compares the
    encoded ``rel32`` target with the symbol the linker relocates against: a
    difference means the call was routed through a PLT-style thunk.
    """
    for start in range(field - 7, field):
        if start < 0:
            continue
        code = image.bytes_at(start, 16)
        if len(code) != 16:
            continue
        i = 0
        while i < len(code) and (code[i] in PREFIXES or 0x40 <= code[i] <= 0x4F):
            i += 1
        if i >= len(code):
            continue
        opcode = code[i]
        if opcode in (0xE8, 0xE9) and start + i + 1 == field and i + 5 <= len(code):
            disp = int.from_bytes(code[i + 1 : i + 5], "little", signed=True)
            encoded = start + i + 5 + disp
            kind = "direct" if opcode == 0xE8 else "tail_jmp"
            return start, kind, encoded != symbol_value
        if opcode == 0xFF and i + 1 < len(code) and start + i + 2 == field:
            group = (code[i + 1] >> 3) & 0x7
            if group == 2:
                return start, "indirect", False
            if group == 4:
                return start, "tail_jmp", False
    return None


def _collect_instruction_calls(image: _Elf, truth: Truth) -> None:
    """Complete the graph from the instruction stream itself.

    Neither of the other two edge sources is complete.  GCC omits a
    ``DW_TAG_call_site`` for some calls (measured: ``sqlite3IsReadOnly`` calls
    ``sqlite3ErrorMsg`` with no DIE), and a call the linker resolved in place
    leaves no relocation (measured: the same call in a PIE, where the
    displacement reaches the callee directly).  The instructions are the
    compiler's final output, so they are decoded as the third source.

    Only validated facts become edges:

    * a ``call rel32``/``jmp rel32`` (``e9`` is the sibling call the optimiser
      emits before a return) is accepted when its target is a known function
      start -- that filter also keeps ``e8``/``e9`` bytes that occur inside
      immediates or padding from turning into edges;
    * an indirect ``call``/``jmp`` is *not* resolved here: the callee of a
      register or memory target is a run-time value, and a guess would be
      indistinguishable from a wrong answer.

    Decoding is linear over each function's extent, so a function containing
    inline data can desynchronise; the "target is a function start" rule is
    what keeps that harmless, and every accepted site is still reported with
    ``instr`` provenance so a consumer can audit it.
    """
    try:
        import capstone  # noqa: PLC0415 - optional dependency
    except ImportError:
        truth.stats["instr:capstone_missing"] += 1
        return
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = False
    decoder.skipdata = True
    starts = truth._starts
    for index, start in enumerate(starts):
        size = truth._extent.get(start, 0)
        if size <= 0:
            continue
        # One section is never larger than a few MiB; a cap keeps a bogus
        # extent from reading the whole file into memory.
        chunk = image.bytes_at(start, min(size, 1 << 22))
        if not chunk:
            truth.stats["instr:no_bytes"] += 1
            continue
        for insn in decoder.disasm(chunk, start):
            truth.stats["instr:decoded"] += 1
            mnemonic = insn.mnemonic
            if mnemonic not in ("call", "jmp", "lcall", "ljmp"):
                continue
            kind = "tail_jmp" if mnemonic in ("jmp", "ljmp") else "direct"
            operand = insn.op_str.strip()
            if not operand.startswith("0x"):
                truth.stats["instr:indirect_site"] += 1
                continue
            try:
                target = int(operand, 16)
            except ValueError:
                continue
            if target not in truth.fset:
                truth.stats["instr:target_outside_function_set"] += 1
                continue
            truth.add_edge(start, target, insn.address, kind, PROV_INSTR)


# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------
def build(path: str | Path, *, kind: str | None = None) -> Truth:
    """Run the whole truth pipeline over ``path`` (an unstripped ELF)."""
    path = Path(path)
    raw = memoryview(path.read_bytes())
    with path.open("rb") as fh:
        elf = ELFFile(fh)
        truth = Truth()
        truth.path = str(path)
        truth.sha256 = hashlib.sha256(raw).hexdigest()
        truth.entry = elf.header.e_entry
        if kind:
            truth.kind = kind
        elif elf.header.e_type != "ET_DYN":
            truth.kind = "executable"
        elif elf.header.e_entry:
            truth.kind = "pie-executable"
        else:
            truth.kind = "shared"
        image = _Elf(elf, raw)

        if elf.get_section_by_name(".debug_info") is None:
            raise CorpusError(f"{path}: no .debug_info section")
        # The binary's own function table first: every later source is
        # canonicalised onto it, so DWARF fragments and symbol aliases cannot
        # invent boundaries the shipped file does not advertise.
        _collect_eh_frame(image, truth)
        _collect_dwarf(image, truth)
        _collect_symbols(image, truth)
        truth.index()
        _collect_relocs(image, truth)
        truth.index()
        truth.index()
        _collect_instruction_calls(image, truth)
        _resolve_pending_indirect(image, truth)
        truth.finalize()
        truth.annotate_encodings(image)
        return truth


def _resolve_pending_indirect(image: _Elf, truth: Truth) -> None:
    """Second look at ``DW_OP_addr T; DW_OP_deref`` targets.

    Data-pointer slots are only known after the relocation pass, so indirect
    call targets are retried here.  A slot resolves an edge only when every
    pointer stored in it names the same function -- otherwise the callee would
    be an over-approximation and the site stays unresolved.
    """
    if not truth.indirect_unresolved:
        return
    pending = truth.indirect_unresolved
    truth.indirect_unresolved = []
    for owner, ret, expr in pending:
        value, deref = _expr_constant(expr, 8)
        resolved = None
        if value is not None and image.in_exec(value):
            resolved = value
        elif deref is not None:
            targets = {fn for fn, _addend in truth.data_pointers.get(deref, ())}
            if len(targets) == 1:
                resolved = targets.pop()
        if resolved is None:
            truth.indirect_unresolved.append((owner, ret, expr))
            continue
        truth.add_edge(owner, resolved, ret, "indirect", PROV_DWARF_TARGET)
        truth.indirect_resolved.append((owner, ret, resolved, 0))


def _stats_lines(truth: Truth) -> list[str]:
    summary = truth.summary()
    lines = [
        f"{summary['path']}  ({summary['kind']}, entry {summary['entry']})",
        f"  functions        {summary['functions']}",
        f"    provenance     {summary['functions_by_provenance']}",
        f"  edges            {summary['edges']}",
        f"    provenance     {summary['edges_by_provenance']}",
        f"    kind           {summary['edges_by_kind']}",
        f"    via PLT stub   {summary['edges_via_stub']}",
        f"  globals w/ refs  {summary['globals_with_refs']}",
        f"  pointer slots    {summary['pointer_slots']}",
        f"  indirect         resolved={summary['resolved_indirect']} unresolved={summary['unresolved_indirect']}",
    ]
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary", type=Path, help="unstripped ELF with DWARF")
    parser.add_argument("--json", type=Path, help="dump the full truth as JSON")
    parser.add_argument(
        "--stats", action="store_true", help="print the raw provenance counters"
    )
    parser.add_argument(
        "--edge-provenance",
        action="store_true",
        help="print per-provenance edge counts of the top functions",
    )
    args = parser.parse_args(argv)

    truth = build(args.binary)
    for line in _stats_lines(truth):
        print(line)
    if args.stats:
        print("  raw stats:")
        for key, value in sorted(truth.stats.items()):
            print(f"    {key:44s} {value}")
    if args.edge_provenance:
        ranked = sorted(
            truth.functions, key=lambda ea: -len(truth.sites_from.get(ea, ()))
        )[:10]
        for ea in ranked:
            hist = truth.site_histogram(
                [(ea, callee) for callee in truth.callees(ea)]
            )
            name = truth.func_name.get(ea, "")
            print(f"    0x{ea:x} {name[:40]:40s} callees={len(truth.callees(ea))} {hist}")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(truth.to_json(), indent=1) + "\n")
        print(f"  wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
