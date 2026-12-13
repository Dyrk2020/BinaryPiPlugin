#!/usr/bin/env python3
"""Build corpus ``v8plus``: compiler-grounded call-graph questions.

``v8`` asked twelve questions about one stripped ELF and computed every answer
with IDA.  ``v8plus`` asks twenty-four questions about four stripped ELFs and
computes every answer with :mod:`eval.truth_dwarf` -- DWARF call sites, linker
relocations, ``.eh_frame`` and (where those are provably incomplete) the
instruction stream -- so truth never depends on IDA and the corpus can be
regenerated without it.

Binaries
========
Four real programs, all built with ``-g -O2`` and ``-Wl,-q`` (``--emit-relocs``
so the linker's own symbol resolution survives in the stripped image as well as
in the truth copy), each shipped twice: an unstripped truth copy and a
``strip --strip-all`` model copy that is the only file a model ever sees.

=====================  =========  ===========================================
id                     shape      source
=====================  =========  ===========================================
``qemu_aarch64``       PIE exe    qemu 11.1.3, ``--target-list=aarch64-linux-user``
``libzstd``            shared     zstd 1.5.7 library objects
``libsqlite3``         shared     sqlite 3.54.1 amalgamation
``sqlite3``            PIE exe    sqlite 3.54.1 shell + amalgamation
=====================  =========  ===========================================

Questions
=========
Per binary: two ``callers``, two ``reach``, one ``xrefs`` and one
``depth_count`` -- six targets, twenty-four in total.  The kinds are the ones
``server/pi_ida/graph.py`` answers:

``callers(F)``       functions holding a call site whose callee is ``F``
``reach(S, k)``      functions that reach sink ``S`` within ``k`` call hops
``xrefs(G)``         functions holding a relocation against global ``G``
``depth_count(E,d)`` size of the call-graph level ``d`` from entry ``E``

A call site is a ``call rel32``, a sibling call (``jmp rel32``/``jmp r/m``,
which the optimiser emits before a return and which DWARF still reports as a
call) or an indirect call the compiler or linker resolved.  ``edge_breakdown``
per target counts those encodings, and ``via_stub`` counts calls the linker
routed through a PLT-style thunk.

Function identity is the binary's own table: an FDE start from ``.eh_frame``
(linker PLT scaffolding excluded).  DWARF subprogram starts are mapped onto the
FDE that contains them, and starts no FDE covers are dropped, so every answer
can be reproduced from the shipped file without trusting a disassembler's
function inference.  Per-binary counts live in ``binaries[].canonicalization``.

Verification is a second opinion, never a source
================================================
``--ida-crosscheck`` opens each model through ``server/pi_ida/session.py`` and
records agreement under three conventions, per target:

``literal``          what ``graph.py``'s own tools return verbatim;
``thunk_resolved``   the same, with calls routed through an IDA thunk moved to
                     the function the thunk jumps to;
``fde_normalized``   IDA's *edge discovery* attributed to the FDE that contains
                     each instruction -- the binary's own boundaries -- with
                     thunk resolution applied.

A ``depth_count`` level whose size depends on edges no tool can verify (an
indirect call target that only a disassembler's value analysis resolves) is a
degenerate question: no answer can match it.  ``--reconcile-depth`` therefore
re-points such a target at the nearest level whose size agrees with the
FDE-normalised IDA graph.  Only the *selection* is tool-assisted; the answer is
still computed by ``truth_dwarf``, and every substitution is recorded in
``depth_reconciliation`` with both counts.

Selecting a query
=================
A candidate is only considered when

* the truth answer is non-empty and inside ``[MIN_ANSWER, MAX_ANSWER]``;
* the answer is supported by *call-site* evidence -- at least one
  ``dwarf_call_site``, ``dwarf_call_target`` or ``reloc`` edge for the three
  edge-valued kinds, a ``reloc`` data reference for ``xrefs``.  An answer whose
  only support is ``eh_frame`` function starts is exactly the kind of answer
  DWARF cannot defend, so it is never published;
* for ``xrefs`` at least one referencing function is invisible to a
  ``call rel32``-only reader (otherwise the question is a restatement of the
  call graph).

Candidates are then ranked to make the question *diagnostic*: most call sites
whose encoded target is not the callee (a call the linker routed through a PLT
thunk) first, then the largest disagreement with the naive baseline.

Naive baseline
==============
Every target also records what a tool that only reads ``e8`` bytes would say,
computed by parsing ``objdump -d`` of the *stripped* model -- the same bytes a
model sees:

* function starts come from ``.eh_frame`` only (the one function boundary a
  stripped ELF still advertises);
* an edge exists only for an instruction whose first byte is ``0xE8`` and whose
  computed ``rel32`` target is one of those starts (a prefixed ``67 e8`` call,
  an indirect ``ff /2`` call, a call to a thunk and a call found by DWARF but
  not by a linear byte scan are all invisible);
* ``xrefs`` reports only referencing functions the reader can name, i.e. the
  entry point and ``e8`` targets (``v8``'s documented naive rule).

``naive_answer_diff`` is the symmetric difference (absolute difference of the
counts for ``depth_count``).  The build refuses to publish when fewer than
``MIN_NAIVE_DIFF`` targets differ: a corpus that the naive baseline already
solves measures nothing.

Outputs
=======
``eval/targets_v8plus/<id>.elf``          unstripped truth copy
``eval/targets_v8plus/<id>.stripped``     model copy (the only staged file)
``eval/targets_v8plus/MANIFEST.json``     sha256 + exact build command per binary
``eval/out/corpus_v8plus.json``           the corpus

Usage
-----
    .venv/bin/python eval/build_corpus_v8plus.py            # build + verify
    .venv/bin/python eval/build_corpus_v8plus.py --ida-crosscheck
    .venv/bin/python eval/build_corpus_v8plus.py --src-dir eval/targets_v8plus/unstripped
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any, Iterable

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import truth_dwarf  # noqa: E402 - resolved through the sys.path line above

SCHEMA = "pi.eval.corpus/2"
VARIANT = "v8plus"
TARGETS_DIR = HERE / "targets_v8plus"
UNSTRIPPED_DIR = TARGETS_DIR / "unstripped"
CORPUS_OUT = HERE / "out" / "corpus_v8plus.json"
CROSSCHECK_OUT = HERE / "out" / "v8plus_ida_crosscheck.json"
VERIFY_OUT = HERE / "out" / "v8plus_verify.json"
DEFAULT_SRC_DIR = Path("/tmp/v8p/bin")
IDADIR = "/opt/ida-pro-9.4"

#: Call hops for ``reach``; the tail entry is only used when a binary's graph is
#: too small for ``REACH_K`` to stay inside the answer-size window.
REACH_DEPTHS = (3, 2)
#: Answer-size window.  Small enough to be scoreable, large enough that a
#: guessed answer has no chance of matching a set.
MIN_ANSWER = 8
#: ``xrefs`` answers are naturally smaller than call-graph answers.
MIN_XREFS = 5
MAX_ANSWER = 400
#: ``depth_count`` answers are a single integer, so a level may be large.
MAX_DEPTH_ANSWER = 2000
#: Per-binary quota; the four kinds total six targets per binary.
PER_BINARY = (("callers", 2), ("reach", 2), ("xrefs", 1), ("depth_count", 1))
#: ``depth_count`` levels frozen after a reconciliation run: a level whose size
#: is stable under the FDE-normalised reference tool (see ``--reconcile-depth``
#: and ``depth_reconciliation`` in the corpus).  Pinning them keeps the artifact
#: reproducible by a plain ``build_corpus`` run, which needs no IDA.
PINNED_DEPTHS: dict[str, int] = {
    # Level 8: truth 190, IDA 190, naive 181.  Depth 3 was the free choice but
    # its size differs between truth (159) and the FDE-normalised IDA graph
    # (176), so no tool could answer it; see depth_reconciliation in the corpus.
    "sqlite3": 8,
}

#: The corpus is only useful when the naive baseline fails on enough targets.
MIN_NAIVE_DIFF = 12
MIN_TARGETS = 24
MIN_BINARIES = 3
#: At least one binary must be big enough to make the task a real RE problem.
MIN_FUNCTIONS_FOR_LARGE = 10_000

#: Provenance that can support an edge-valued answer.
EDGE_EVIDENCE = frozenset(
    {
        truth_dwarf.PROV_DWARF_SITE,
        truth_dwarf.PROV_DWARF_TARGET,
        truth_dwarf.PROV_RELOC,
        truth_dwarf.PROV_INSTR,
    }
)

BINARIES: tuple[dict[str, str], ...] = (
    {
        "id": "qemu_aarch64",
        "source": "qemu-aarch64.reloc",
        "label": "qemu-aarch64",
        "shape": "PIE executable",
        "build": (
            "tar -xf qemu-11.1.3.tar.xz && "
            "PATH=<venv>/bin:$PATH ./configure --target-list=aarch64-linux-user "
            "--disable-werror --disable-docs --disable-tools --without-default-features "
            '--extra-cflags="-g -O2" --extra-ldflags="-Wl,-q" --python=/usr/bin/python3 && '
            "ninja -j8"
        ),
    },
    {
        "id": "libzstd",
        "source": "libzstd.so",
        "label": "libzstd",
        "shape": "shared library",
        "build": (
            "gcc -g -O2 -fPIC -shared -Wl,-q -Ilib -Ilib/common -o libzstd.so "
            "lib/common/*.c lib/compress/*.c lib/decompress/*.c lib/decompress/*.S "
            "lib/dictBuilder/*.c"
        ),
    },
    {
        "id": "libsqlite3",
        "source": "libsqlite3.so",
        "label": "libsqlite3",
        "shape": "shared library",
        "build": (
            "gcc -g -O2 -fPIC -shared -Wl,-q -o libsqlite3.so sqlite3.c "
            "-lpthread -ldl -lm"
        ),
    },
    {
        "id": "sqlite3",
        "source": "sqlite3",
        "label": "sqlite3",
        "shape": "PIE executable",
        "build": (
            "gcc -g -O2 -Wl,-q -o sqlite3 shell.c sqlite3.c -lpthread -ldl -lm"
        ),
    },
)


class BuildError(RuntimeError):
    """A corpus invariant did not hold; nothing is published."""


# ---------------------------------------------------------------------------
# binary staging
# ---------------------------------------------------------------------------
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def repo_relative(path: Path) -> str:
    return Path(os.path.relpath(path, REPO)).as_posix()


def stage_binaries(src_dir: Path, *, force: bool) -> list[dict[str, Any]]:
    """Copy each source into the corpus twice: truth copy and stripped model."""
    UNSTRIPPED_DIR.mkdir(parents=True, exist_ok=True)
    strip_tool = shutil.which("llvm-strip") or shutil.which("strip")
    if strip_tool is None:
        raise BuildError("no strip tool on PATH")
    staged: list[dict[str, Any]] = []
    for spec in BINARIES:
        truth_path = UNSTRIPPED_DIR / f"{spec['id']}.elf"
        model_path = TARGETS_DIR / f"{spec['id']}.stripped"
        source = src_dir / spec["source"]
        if force or not truth_path.is_file():
            if not source.is_file():
                raise BuildError(f"{source}: missing (pass --src-dir)")
            shutil.copyfile(source, truth_path)
        if force or not model_path.is_file():
            shutil.copyfile(truth_path, model_path)
            subprocess.run(
                [strip_tool, "--strip-all", str(model_path)], check=True
            )
        if not truth_path.is_file() or not model_path.is_file():
            raise BuildError(f"{spec['id']}: staging did not produce both copies")
        if sha256_file(truth_path) == sha256_file(model_path):
            raise BuildError(f"{spec['id']}: strip changed nothing")
        staged.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "shape": spec["shape"],
                "build_command": spec["build"],
                "truth_path": truth_path,
                "model_path": model_path,
                "truth_sha256": sha256_file(truth_path),
                "model_sha256": sha256_file(model_path),
                "strip_tool": Path(strip_tool).name,
            }
        )
    manifest = [
        {
            key: (repo_relative(value) if isinstance(value, Path) else value)
            for key, value in record.items()
        }
        for record in staged
    ]
    (TARGETS_DIR / "MANIFEST.json").write_text(json.dumps(manifest, indent=1) + "\n")
    return staged


# ---------------------------------------------------------------------------
# naive baseline: e8-only scan of the stripped model
# ---------------------------------------------------------------------------
_OBJDUMP_LINE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$")


def objdump_e8_sites(model: Path) -> list[tuple[int, int]]:
    """``(site, target)`` for every instruction whose first byte is ``0xE8``.

    Parsed from ``objdump -d`` text exactly as a naive reader would: the
    instruction's own raw bytes and the address it appears at.  A call whose
    encoding carries a legacy prefix therefore does not match, and neither does
    ``ff /2``.
    """
    proc = subprocess.run(
        ["objdump", "-d", str(model)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    sites: list[tuple[int, int]] = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        match = _OBJDUMP_LINE.match(line)
        if match is None:
            continue
        text = match.group(3).strip()
        if not text.startswith("call"):
            continue
        raw = match.group(2).split()
        if len(raw) < 5 or raw[0] != "e8":
            continue
        displacement = int.from_bytes(
            bytes(int(byte, 16) for byte in raw[1:5]), "little", signed=True
        )
        address = int(match.group(1), 16)
        sites.append((address, address + 5 + displacement))
    return sites


class NaiveGraph:
    """Call graph a ``call rel32``-only reader can build from a stripped ELF."""

    def __init__(self, starts: list[int], extents: dict[int, int]) -> None:
        self.starts = starts
        self.extents = extents
        self.edges: dict[tuple[int, int], set[int]] = defaultdict(set)
        self.sites_from: dict[int, set[int]] = defaultdict(set)
        self.sites_to: dict[int, set[int]] = defaultdict(set)
        self.e8_sites = 0
        self.e8_targets_in_function_set = 0
        self.e8_targets_outside = 0

    def owner(self, ea: int) -> int | None:
        index = bisect_right(self.starts, ea) - 1
        if index < 0:
            return None
        start = self.starts[index]
        size = self.extents.get(start, 0)
        if size == 0 or ea < start + size:
            return start
        return None

    def build(self, model: Path) -> "NaiveGraph":
        starts_set = set(self.starts)
        for site, target in objdump_e8_sites(model):
            self.e8_sites += 1
            if target not in starts_set:
                self.e8_targets_outside += 1
                continue
            self.e8_targets_in_function_set += 1
            caller = self.owner(site)
            if caller is None or caller == target:
                continue
            self.edges[(caller, target)].add(site)
            self.sites_from[caller].add(target)
            self.sites_to[target].add(caller)
        return self

    # -- the four queries ------------------------------------------------
    def callers(self, func: int) -> set[int]:
        return set(self.sites_to.get(func, ()))

    def reach(self, sink: int, k: int) -> set[int]:
        dist = {sink: 0}
        queue = deque([sink])
        while queue:
            node = queue.popleft()
            if dist[node] >= k:
                continue
            for caller in self.sites_to.get(node, ()):
                if caller not in dist:
                    dist[caller] = dist[node] + 1
                    queue.append(caller)
        return {node for node, d in dist.items() if 0 < d <= k}

    def bfs_forward(self, start: int) -> dict[int, int]:
        dist = {start: 0}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            for callee in self.sites_from.get(node, ()):
                if callee not in dist:
                    dist[callee] = dist[node] + 1
                    queue.append(callee)
        return dist

    def depth_count(self, entry: int, depth: int) -> int:
        return sum(1 for value in self.bfs_forward(entry).values() if value == depth)

    def named_functions(self, entry: int) -> set[int]:
        """Functions a byte scanner can name: ``e8`` targets plus the entry."""
        named = {entry}
        for _caller, callee in self.edges:
            named.add(callee)
        return named


def naive_from_truth(truth: truth_dwarf.Truth, model: Path) -> NaiveGraph:
    """Naive graph over the ``.eh_frame`` function set of ``model``.

    ``.eh_frame`` is the only function boundary that survives
    ``strip --strip-all``; its FDE ranges are also the only extents such a
    reader has, so they are used verbatim.
    """
    starts = sorted(
        func
        for func in truth.functions
        if truth_dwarf.PROV_EH_FRAME in truth.func_prov.get(func, ())
    )
    extents: dict[int, int] = {}
    for index, start in enumerate(starts):
        size = truth.eh_frame_size.get(start, 0)
        if size <= 0 and index + 1 < len(starts):
            size = starts[index + 1] - start
        extents[start] = max(size, 0)
    return NaiveGraph(starts, extents).build(model)


# ---------------------------------------------------------------------------
# query selection
# ---------------------------------------------------------------------------
def _hex(value: int) -> str:
    return f"0x{value:x}"


def _symbol(truth: truth_dwarf.Truth, ea: int) -> str:
    return truth.func_name.get(ea) or f"sub_{ea:X}"


def evidence(truth: truth_dwarf.Truth, pairs: Iterable[tuple[int, int]]) -> tuple[Counter, int]:
    """Provenance histogram and via-thunk count of the edges in ``pairs``."""
    provs: Counter = Counter()
    via_stub = 0
    for pair in pairs:
        for _site, (_kind, prov_set, stub) in truth.edges.get(pair, {}).items():
            for prov in prov_set:
                provs[prov] += 1
            via_stub += int(stub)
    return provs, via_stub


def _supported(provs: Counter) -> bool:
    return any(provs.get(prov) for prov in EDGE_EVIDENCE)


def choose_entry(
    truth: truth_dwarf.Truth, naive: NaiveGraph, label: str
) -> tuple[int, str]:
    """Call-graph root for ``depth_count``.

    ``e_entry`` is the natural root of an executable, but a dynamically linked
    ``_start`` only calls ``__libc_start_main``, which is outside the binary, so
    its level 1 is empty and every deeper level is unreachable.  The root is
    therefore chosen by structure, deterministically, and only among functions
    the *naive* baseline can also see (an ``.eh_frame`` start) -- otherwise the
    naive answer would be zero by construction rather than by blindness:

    1. ``main`` when the binary defines it;
    2. otherwise the function with the largest forward-reachable set among the
       64 highest-out-degree ``.eh_frame`` functions, preferring one with at
       least one ``e8`` call site of its own so the naive answer is non-empty;
    3. ``e_entry`` itself when its level 1 is non-empty (statically linked
       image), then the first function.

    The chosen root and the rule that picked it are recorded per binary, and
    the prompt always names the EA, so the question stays well defined.
    """
    def eligible(ea: int) -> bool:
        return ea in truth.fset and naive.owner(ea) == ea

    main_ea = next(
        (ea for ea, name in truth.func_name.items() if name == "main" and eligible(ea)),
        None,
    )
    if main_ea is not None and len(truth.bfs_forward(main_ea)) > 1:
        return main_ea, "main"

    ranked = sorted(
        (ea for ea in truth.functions if eligible(ea)),
        key=lambda ea: -len(truth.sites_from.get(ea, ())),
    )[:64]
    best: tuple[tuple[int, int, int], int] | None = None
    for ea in ranked:
        score = (
            int(bool(naive.sites_from.get(ea))),
            len(truth.bfs_forward(ea)),
            -ea,
        )
        if best is None or score > best[0]:
            best = (score, ea)
    if best is not None and best[0][1] > 1:
        return best[1], "max_reach"

    if truth.entry and truth.entry in truth.fset and truth.sites_from.get(truth.entry):
        return truth.entry, "elf_entry"
    first = truth.functions[0] if truth.functions else 0
    if not first:
        raise BuildError(f"{label}: no function can root depth_count")
    return first, "first_function"


def _candidate(
    kind: str, operand: int, answer_size: int, naive_diff: int, via_stub: int, provs: Counter, **extra: Any
) -> dict[str, Any]:
    return {
        "kind": kind,
        "operand": operand,
        "answer_size": answer_size,
        "naive_diff": naive_diff,
        "via_stub": via_stub,
        "provs": provs,
        **extra,
    }


def rank_callers(truth: truth_dwarf.Truth, naive: NaiveGraph) -> list[dict[str, Any]]:
    ranked: list[dict[str, Any]] = []
    for func in truth.functions:
        answer = truth.callers(func)
        if not MIN_ANSWER <= len(answer) <= MAX_ANSWER:
            continue
        pairs = [(caller, func) for caller in answer]
        provs, via_stub = evidence(truth, pairs)
        if not _supported(provs):
            continue
        naive_answer = naive.callers(func)
        diff = len(answer ^ naive_answer)
        ranked.append(
            _candidate("callers", func, len(answer), diff, via_stub, provs, pairs=pairs)
        )
    ranked.sort(key=lambda row: (-row["via_stub"], -row["naive_diff"], -row["answer_size"], row["operand"]))
    return ranked


def rank_reach(truth: truth_dwarf.Truth, naive: NaiveGraph) -> list[dict[str, Any]]:
    ranked: list[dict[str, Any]] = []
    # ``reach`` contains ``callers``, so a sink with fewer than MIN_ANSWER
    # direct callers can never produce a large enough answer.  Filtering on
    # that bound keeps this pass linear-ish on a 16k-function binary.
    candidates = [
        func
        for func in truth.functions
        if len(truth.sites_to.get(func, ())) >= MIN_ANSWER
    ]
    for sink in candidates:
        best: dict[str, Any] | None = None
        for k in REACH_DEPTHS:
            answer = truth.reach(sink, k)
            if not MIN_ANSWER <= len(answer) <= MAX_ANSWER:
                continue
            pairs = truth.support_pairs_reach(sink, k)
            provs, via_stub = evidence(truth, pairs)
            if not _supported(provs):
                continue
            naive_answer = naive.reach(sink, k)
            diff = len(set(answer) ^ naive_answer)
            record = _candidate(
                "reach", sink, len(answer), diff, via_stub, provs, pairs=pairs, k=k
            )
            if best is None or (record["naive_diff"], -k) > (best["naive_diff"], -best["k"]):
                best = record
        if best is not None:
            ranked.append(best)
    ranked.sort(key=lambda row: (-row["naive_diff"], -row["via_stub"], -row["answer_size"], row["operand"]))
    return ranked


def rank_depth(truth: truth_dwarf.Truth, naive: NaiveGraph, entry: int) -> list[dict[str, Any]]:
    dist = truth.bfs_forward(entry)
    sizes = Counter(dist.values())
    ranked: list[dict[str, Any]] = []
    for depth in range(1, (max(sizes) if sizes else 0) + 1):
        size = sizes.get(depth, 0)
        if not MIN_ANSWER <= size <= MAX_DEPTH_ANSWER:
            continue
        pairs = truth.support_pairs_depth(entry, depth)
        provs, via_stub = evidence(truth, pairs)
        if not _supported(provs):
            continue
        naive_count = naive.depth_count(entry, depth)
        diff = abs(size - naive_count)
        ranked.append(
            _candidate(
                "depth_count",
                depth,
                size,
                diff,
                via_stub,
                provs,
                pairs=pairs,
                depth=depth,
                entry=entry,
            )
        )
    ranked.sort(key=lambda row: (-row["naive_diff"], -row["via_stub"], row["operand"]))
    return ranked


def rank_xrefs(truth: truth_dwarf.Truth, naive_named: set[int]) -> list[dict[str, Any]]:
    ranked: list[dict[str, Any]] = []
    for global_ea, refs in truth.global_refs.items():
        answer = set(refs)
        if not MIN_XREFS <= len(answer) <= MAX_ANSWER:
            continue
        naive_answer = answer & naive_named
        diff = len(answer - naive_answer)
        if diff == 0:
            # Every referencing function is nameable from `call rel32`, so the
            # question would not test data-reference analysis at all.
            continue
        ranked.append(
            _candidate(
                "xrefs",
                global_ea,
                len(answer),
                diff,
                0,
                Counter({truth_dwarf.PROV_RELOC: len(answer)}),
                pairs=[],
            )
        )
    ranked.sort(key=lambda row: (-row["naive_diff"], -row["answer_size"], row["operand"]))
    return ranked


def select_targets(
    truth: truth_dwarf.Truth,
    naive: NaiveGraph,
    entry: int,
    pinned_depth: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Per-binary pick: the documented quota, then extra depth/callers if short."""
    naive_named = naive.named_functions(entry)
    pools = {
        "callers": rank_callers(truth, naive),
        "reach": rank_reach(truth, naive),
        "xrefs": rank_xrefs(truth, naive_named),
        "depth_count": rank_depth(truth, naive, entry),
    }
    for pool in pools.values():
        pool.sort(key=lambda row: (-row["via_stub"], -row["naive_diff"], row["operand"]))
    if pinned_depth is not None:
        pools["depth_count"].sort(
            key=lambda row: (0 if row["operand"] == pinned_depth else 1,
                             -row["via_stub"], -row["naive_diff"], row["operand"])
        )

    used: set[int] = set()
    picks: list[dict[str, Any]] = []
    taken: Counter = Counter()

    def take(kind: str) -> bool:
        for candidate in pools[kind]:
            operand = candidate["operand"]
            if operand in used:
                continue
            used.add(operand)
            picks.append(candidate)
            taken[kind] += 1
            return True
        return False

    for kind, quota in PER_BINARY:
        for _ in range(quota):
            if not take(kind):
                break
    # Fill any shortage (a binary without defensible xrefs truth) from the
    # kinds that are always available, so every binary contributes six.
    target_per_binary = sum(quota for _kind, quota in PER_BINARY)
    for kind in ("depth_count", "callers", "reach", "xrefs"):
        while len(picks) < target_per_binary and take(kind):
            pass
    order = {"callers": 0, "reach": 1, "xrefs": 2, "depth_count": 3}
    picks.sort(key=lambda row: (order[row["kind"]], row["operand"]))
    return picks, dict(taken)


# ---------------------------------------------------------------------------
# target records
# ---------------------------------------------------------------------------
def _edge_breakdown(truth: truth_dwarf.Truth, pairs: Iterable[tuple[int, int]]) -> dict[str, int]:
    counts = Counter()
    for pair in pairs:
        for _site, (kind, _provs, stub) in truth.edges.get(pair, {}).items():
            counts[kind] += 1
            counts["via_stub"] += int(stub)
    return dict(sorted(counts.items()))


def make_target(
    *,
    spec: dict[str, Any],
    truth: truth_dwarf.Truth,
    naive: NaiveGraph,
    naive_named: set[int],
    pick: dict[str, Any],
) -> dict[str, Any]:
    kind = pick["kind"]
    operand = pick["operand"]
    provs: Counter = pick["provs"]
    record: dict[str, Any] = {
        "kind": kind,
        "binary_path": repo_relative(spec["model_path"]),
        "binary_sha256": spec["model_sha256"],
        "binary_functions": len(truth.functions),
        "truth_binary_path": repo_relative(spec["truth_path"]),
        "truth_binary_sha256": spec["truth_sha256"],
        "truth_source": "dwarf+reloc",
        "edge_breakdown": _edge_breakdown(truth, pick["pairs"]),
        "via_stub_sites": pick["via_stub"],
        "provenance": dict(sorted(provs.items())),
    }

    if kind == "callers":
        answer = sorted(truth.callers(operand))
        naive_answer = sorted(naive.callers(operand))
        record["id"] = f"v8p_{spec['id']}_callers_{operand:x}"
        record["query"] = {
            "func_ea": _hex(operand),
            "symbol": _symbol(truth, operand),
            "edge_scope": "compiler call sites (DWARF call_site + linker relocs)",
        }
        record["answer"] = [_hex(ea) for ea in answer]
        record["truth"] = {"set": [_hex(ea) for ea in answer]}
        record["answer_size"] = len(answer)
        record["naive_answer"] = [_hex(ea) for ea in naive_answer]
        record["naive_answer_diff"] = len(set(answer) ^ set(naive_answer))
    elif kind == "reach":
        k = pick["k"]
        answer = sorted(truth.reach(operand, k))
        naive_answer = sorted(naive.reach(operand, k))
        record["id"] = f"v8p_{spec['id']}_reach_{operand:x}_k{k}"
        record["query"] = {
            "func_ea": _hex(operand),
            "symbol": _symbol(truth, operand),
            "k": k,
            "edge_scope": "compiler call sites (DWARF call_site + linker relocs)",
        }
        record["answer"] = [_hex(ea) for ea in answer]
        record["truth"] = {"set": [_hex(ea) for ea in answer]}
        record["answer_size"] = len(answer)
        record["naive_answer"] = [_hex(ea) for ea in naive_answer]
        record["naive_answer_diff"] = len(set(answer) ^ set(naive_answer))
    elif kind == "xrefs":
        answer = sorted(truth.xrefs(operand))
        naive_answer = sorted(set(answer) & naive_named)
        record["id"] = f"v8p_{spec['id']}_xrefs_{operand:x}"
        record["query"] = {
            "global_ea": _hex(operand),
            "symbol": truth.global_name.get(operand) or f"global_{operand:X}",
            "reference_kind": "linker relocation against the object",
        }
        record["answer"] = [_hex(ea) for ea in answer]
        record["truth"] = {"set": [_hex(ea) for ea in answer]}
        record["answer_size"] = len(answer)
        record["naive_answer"] = [_hex(ea) for ea in naive_answer]
        record["naive_answer_diff"] = len(set(answer) ^ set(naive_answer))
    elif kind == "depth_count":
        depth = pick["depth"]
        entry = pick["entry"]
        level = sorted(truth.depth_level(entry, depth))
        naive_count = naive.depth_count(entry, depth)
        record["id"] = f"v8p_{spec['id']}_depth_{depth}"
        record["query"] = {
            "entry_ea": _hex(entry),
            "entry": _hex(entry),
            "symbol": _symbol(truth, entry),
            "depth": depth,
            "edge_scope": "compiler call sites (DWARF call_site + linker relocs)",
        }
        record["answer"] = [len(level)]
        record["truth"] = {"count": len(level), "level": [_hex(ea) for ea in level]}
        record["answer_size"] = len(level)
        record["naive_answer"] = [naive_count]
        record["naive_answer_diff"] = abs(len(level) - naive_count)
    else:  # pragma: no cover - guarded by the caller
        raise BuildError(f"unknown kind {kind!r}")
    return record


# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------
def build_corpus(src_dir: Path, *, force: bool) -> dict[str, Any]:
    staged = stage_binaries(src_dir, force=force)
    binaries: list[dict[str, Any]] = []
    targets: list[dict[str, Any]] = []

    for spec in staged:
        truth = truth_dwarf.build(spec["truth_path"])
        naive = naive_from_truth(truth, spec["model_path"])
        entry, entry_source = choose_entry(truth, naive, spec["label"])
        pinned_depth = PINNED_DEPTHS.get(spec["id"])
        picks, taken = select_targets(truth, naive, entry, pinned_depth=pinned_depth)
        naive_named = naive.named_functions(entry)

        print(
            f"{spec['label']:16s} functions={len(truth.functions):6d} "
            f"edges={sum(len(v) for v in truth.edges.values()):6d} "
            f"via_stub={truth.summary()['edges_via_stub']:5d} "
            f"globals={len(truth.global_refs):5d} "
            f"e8_sites={naive.e8_sites:7d} e8_outside={naive.e8_targets_outside:7d} "
            f"picks={taken}"
        )

        summary = truth.summary()
        binaries.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "shape": spec["shape"],
                "binary_path": repo_relative(spec["model_path"]),
                "binary_sha256": spec["model_sha256"],
                "truth_binary_path": repo_relative(spec["truth_path"]),
                "truth_binary_sha256": spec["truth_sha256"],
                "strip_tool": spec["strip_tool"],
                "build_command": spec["build_command"],
                "entry_ea": _hex(entry),
                "entry_source": entry_source,
                "functions": len(truth.functions),
                "functions_by_provenance": summary["functions_by_provenance"],
                "edges": summary["edges"],
                "edges_by_provenance": summary["edges_by_provenance"],
                "edges_by_kind": summary["edges_by_kind"],
                "edges_via_stub": summary["edges_via_stub"],
                "globals_with_refs": summary["globals_with_refs"],
                "pointer_slots": summary["pointer_slots"],
                "indirect_resolved": summary["resolved_indirect"],
                "indirect_unresolved": summary["unresolved_indirect"],
                "canonicalization": truth.canonical_stats(),
                "depth_pinned": pinned_depth,
                "naive_e8_sites": naive.e8_sites,
                "naive_e8_targets_outside_functions": naive.e8_targets_outside,
                "targets_by_kind": taken,
            }
        )

        for pick in picks:
            targets.append(
                make_target(
                    spec=spec,
                    truth=truth,
                    naive=naive,
                    naive_named=naive_named,
                    pick=pick,
                )
            )

    # ---- acceptance -----------------------------------------------------
    kinds = Counter(target["kind"] for target in targets)
    per_binary = Counter(target["binary_path"] for target in targets)
    differing = sum(1 for target in targets if target["naive_answer_diff"] > 0)
    empty = [target["id"] for target in targets if target["answer_size"] == 0]
    functions_per_binary = {binary["id"]: binary["functions"] for binary in binaries}
    acceptance = {
        "binaries": len(binaries),
        "targets": len(targets),
        "targets_by_kind": dict(sorted(kinds.items())),
        "targets_by_binary": {
            binary["id"]: per_binary[binary["binary_path"]] for binary in binaries
        },
        "functions_per_binary": functions_per_binary,
        "empty_truth": empty,
        "naive_differing_targets": differing,
        "min_naive_diff_required": MIN_NAIVE_DIFF,
        "large_binary_functions": max(functions_per_binary.values(), default=0),
    }
    problems: list[str] = []
    if len(binaries) < MIN_BINARIES:
        problems.append(f"only {len(binaries)} binaries")
    if len(targets) < MIN_TARGETS:
        problems.append(f"only {len(targets)} targets")
    if empty:
        problems.append(f"empty truth: {empty}")
    if differing < MIN_NAIVE_DIFF:
        problems.append(f"naive baseline differs on only {differing} targets")
    if max(functions_per_binary.values(), default=0) < MIN_FUNCTIONS_FOR_LARGE:
        problems.append("no binary with >= 10k functions")
    if problems:
        raise BuildError("acceptance failed: " + "; ".join(problems))

    corpus = {
        "schema": SCHEMA,
        "variant": VARIANT,
        "seed": 0,
        "generated_by": "eval/build_corpus_v8plus.py",
        "truth_source": "dwarf+reloc",
        "truth_sources": [
            "dwarf_call_site",
            "dwarf_call_target",
            "reloc",
            "eh_frame",
            "instr",
        ],
        "truth_pipeline": "eval/truth_dwarf.py",
        "truth_source_note": (
            "DWARF call sites, linker relocations and .eh_frame are the primary "
            "sources; the instruction stream completes the graph where those "
            "two are provably incomplete (see eval/truth_dwarf.py). IDA is "
            "never used. 'truth_source' keeps the corpus contract string; the "
            "per-target 'provenance' block lists the sources that actually "
            "support that answer."
        ),
        "answer_kinds": ["callers", "reach", "xrefs", "depth_count"],
        "naive_baseline": (
            "objdump -d of the stripped model: e8 rel32 instructions only, function "
            "starts from .eh_frame only, targets restricted to those starts"
        ),
        "binaries": binaries,
        "targets": targets,
        "acceptance": acceptance,
        "depth_policy": {
            "pinned": dict(sorted(PINNED_DEPTHS.items())),
            "why": (
                "A depth_count level size depends on the whole edge set below it, so a "
                "level whose size differs between truth and a reference tool cannot be "
                "answered by that tool at any effort.  These levels were chosen once by "
                "--reconcile-depth as the nearest level whose size agrees with the "
                "FDE-normalised IDA graph, and are pinned here so a plain build "
                "reproduces the corpus without IDA.  The counts themselves always come "
                "from eval/truth_dwarf.py."
            ),
        },
    }
    CORPUS_OUT.parent.mkdir(parents=True, exist_ok=True)
    CORPUS_OUT.write_text(json.dumps(corpus, indent=1) + "\n")
    return corpus


# ---------------------------------------------------------------------------
# self-verification
# ---------------------------------------------------------------------------
def objdump_call_sites(binary: Path) -> list[tuple[int, int]]:
    """``(site, target)`` for every ``e8``/``e9`` instruction in ``objdump -d``.

    Deliberately independent of :func:`objdump_e8_sites`: this one accepts the
    sibling-call encoding too, because the control it feeds checks whether the
    *compiler's* edge set can be reproduced from the instruction stream alone.
    """
    proc = subprocess.run(
        ["objdump", "-d", str(binary)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    sites: list[tuple[int, int]] = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        match = _OBJDUMP_LINE.match(line)
        if match is None:
            continue
        text = match.group(3).strip()
        if not (text.startswith("call") or text.startswith("jmp")):
            continue
        raw = match.group(2).split()
        if len(raw) < 5 or raw[0] not in ("e8", "e9"):
            continue
        displacement = int.from_bytes(
            bytes(int(byte, 16) for byte in raw[1:5]), "little", signed=True
        )
        address = int(match.group(1), 16)
        sites.append((address, address + 5 + displacement))
    return sites


def _score_module():
    """Import ``eval/score.py`` without shadowing the stdlib ``score`` name."""
    import importlib.util  # noqa: PLC0415

    path = HERE / "score.py"
    spec = importlib.util.spec_from_file_location("pi_eval_score", path)
    if spec is None or spec.loader is None:
        raise BuildError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_corpus(corpus_path: Path = CORPUS_OUT) -> dict[str, Any]:
    """Recompute the whole corpus and run positive/negative controls.

    Four independent checks per target:

    *recompute*      the answer is regenerated from the truth binaries and must
                     equal the published one byte for byte, so the corpus is a
                     function of its inputs and not of the build's memory;
    *positive*       the published answer scores ``exact == 1`` under
                     ``eval/score.py``'s ``score_v8``;
    *negative*       a one-member perturbation (or ``count + 1``) scores
                     ``exact == 0``, an empty answer too, and the naive answer
                     too wherever it differs from truth;
    *objdump*        for ``callers`` targets, an ``objdump -d`` scan of the
                     truth binary must reproduce the answer (exactly when the
                     answer has no indirect edge, as a superset otherwise).
    """
    corpus = json.loads(corpus_path.read_text())
    if corpus.get("schema") != SCHEMA:
        raise BuildError(f"{corpus_path}: unexpected schema {corpus.get('schema')!r}")
    scorer = _score_module()

    truths: dict[str, tuple[truth_dwarf.Truth, NaiveGraph]] = {}
    sites_cache: dict[str, list[tuple[int, int]]] = {}
    problems: list[str] = []
    rows: list[dict[str, Any]] = []
    n_recompute = n_positive = n_perturbed = n_empty = n_naive = 0
    n_objdump = n_objdump_exact = n_objdump_superset = 0
    naive_differing = 0

    for target in corpus["targets"]:
        path = target["binary_path"]
        if path not in truths:
            binary = next(b for b in corpus["binaries"] if b["binary_path"] == path)
            truth = truth_dwarf.build(REPO / binary["truth_binary_path"])
            truths[path] = (truth, naive_from_truth(truth, REPO / path))
        truth, naive = truths[path]
        kind = target["kind"]
        query = target["query"]
        row: dict[str, Any] = {"id": target["id"], "kind": kind, "checks": []}

        if kind == "callers":
            operand = int(query["func_ea"], 16)
            recomputed = sorted(truth.callers(operand))
            naive_answer = sorted(naive.callers(operand))
        elif kind == "reach":
            operand = int(query["func_ea"], 16)
            k = int(query["k"])
            recomputed = sorted(truth.reach(operand, k))
            naive_answer = sorted(naive.reach(operand, k))
        elif kind == "xrefs":
            operand = int(query["global_ea"], 16)
            entry = int(
                next(b for b in corpus["binaries"] if b["binary_path"] == path)["entry_ea"],
                16,
            )
            recomputed = sorted(truth.xrefs(operand))
            naive_answer = sorted(set(recomputed) & naive.named_functions(entry))
        elif kind == "depth_count":
            entry = int(query["entry_ea"], 16)
            depth = int(query["depth"])
            recomputed = [len(truth.depth_level(entry, depth))]
            naive_answer = [naive.depth_count(entry, depth)]
        else:  # pragma: no cover
            problems.append(f"{target['id']}: unknown kind {kind!r}")
            continue

        published = target["answer"]
        naive_published = target["naive_answer"]
        if kind == "depth_count":
            matches = recomputed == published
            naive_matches = naive_answer == naive_published
        else:
            matches = [_hex(ea) for ea in recomputed] == published
            naive_matches = [_hex(ea) for ea in naive_answer] == naive_published
        if matches:
            n_recompute += 1
        else:
            problems.append(f"{target['id']}: recomputed answer differs")
        if not naive_matches:
            problems.append(f"{target['id']}: recomputed naive answer differs")
        row["checks"].append("recompute")

        if scorer.score_v8(published, target)["exact"] == 1:
            n_positive += 1
        else:
            problems.append(f"{target['id']}: published truth does not score exact")
        if kind == "depth_count":
            perturbed: Any = [int(published[0]) + 1]
        else:
            perturbed = published[:-1] if published else ["0x1"]
        if scorer.score_v8(perturbed, target)["exact"] == 0:
            n_perturbed += 1
        else:
            problems.append(f"{target['id']}: perturbed truth still scores exact")
        if scorer.score_v8(None, target)["exact"] == 0:
            n_empty += 1
        else:
            problems.append(f"{target['id']}: empty answer scores exact")
        if target["naive_answer_diff"] > 0:
            naive_differing += 1
            if scorer.score_v8(naive_published, target)["exact"] == 0:
                n_naive += 1
            else:
                problems.append(f"{target['id']}: naive answer scores exact")
        row["checks"].extend(["positive", "perturbed_rejected", "empty_rejected"])

        if kind == "callers":
            if path not in sites_cache:
                sites_cache[path] = objdump_call_sites(REPO / target["truth_binary_path"])
            func = int(query["func_ea"], 16)
            from_objdump = {
                owner
                for site, call_target in sites_cache[path]
                if call_target == func
                for owner in (truth.owner(site),)
                if owner is not None
            }
            truth_set = {int(ea, 16) for ea in target["truth"]["set"]}
            n_objdump += 1
            # A caller whose only edge to the target is routed through a
            # PLT-style thunk is *expected* to be invisible to an objdump scan:
            # the displacement reaches the stub, not the callee.  Those callers
            # are the ones truth flags ``via_stub``.
            def stub_routed(caller: int) -> bool:
                records = truth.edges.get((caller, func), {})
                return bool(records) and all(via for _s, (_k, _p, via) in records.items())

            expected_visible = {caller for caller in truth_set if not stub_routed(caller)}
            unexpected = from_objdump - truth_set
            if from_objdump == truth_set:
                n_objdump_exact += 1
                row["checks"].append("objdump_exact")
            elif not unexpected and from_objdump == expected_visible:
                n_objdump_superset += 1
                row["checks"].append("objdump_stub_routed")
            else:
                problems.append(
                    f"{target['id']}: objdump callers differ "
                    f"(objdump={len(from_objdump)} truth={len(truth_set)} "
                    f"missing_visible={len(expected_visible - from_objdump)} "
                    f"extra={len(unexpected)})"
                )
        rows.append(row)

    report = {
        "schema": "pi.eval.v8plus_verify/1",
        "corpus": repo_relative(corpus_path),
        "targets": len(corpus["targets"]),
        "recomputed_exactly": n_recompute,
        "positive_exact": n_positive,
        "perturbed_rejected": n_perturbed,
        "empty_rejected": n_empty,
        "naive_differing": naive_differing,
        "naive_rejected": n_naive,
        "objdump_callers_targets": n_objdump,
        "objdump_exact": n_objdump_exact,
        "objdump_superset": n_objdump_superset,
        "problems": problems,
        "rows": rows,
    }
    if problems:
        raise BuildError("verification failed: " + "; ".join(problems))
    return report


# ---------------------------------------------------------------------------
# IDA cross-check (independent second opinion, never used as truth)
# ---------------------------------------------------------------------------
def _ida_modules():
    idadir = os.environ.get("IDADIR", IDADIR)
    idalib_python = os.path.join(idadir, "idalib", "python")
    if idalib_python not in sys.path:
        sys.path.insert(0, idalib_python)
    if str(REPO / "server") not in sys.path:
        sys.path.insert(0, str(REPO / "server"))
    os.environ.setdefault("IDADIR", idadir)
    import idapro  # noqa: PLC0415

    return idapro


def _thunk_targets() -> dict[int, int]:
    """PLT-style thunk EA -> the function its jump reaches (IDA's own view).

    ``FUNC_THUNK`` lives in the function record, not in the byte flags, and the
    only accessor IDA still offers for it is ``get_func`` (deprecated but
    correct); the deprecation warning is silenced because the replacement
    accessor does not expose function flags.
    """
    import warnings  # noqa: PLC0415

    import ida_funcs  # noqa: PLC0415
    import idautils  # noqa: PLC0415
    import ida_xref  # noqa: PLC0415

    mapping: dict[int, int] = {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        for ea in idautils.Functions():
            function = ida_funcs.get_func(ea)
            if function is None or not (function.flags & ida_funcs.FUNC_THUNK):
                continue
            for xref in idautils.XrefsFrom(ea, 0):
                if xref.type in (ida_xref.fl_JN, ida_xref.fl_JF):
                    mapping[ea] = xref.to
                    break
    return mapping


def _invert(out: dict[int, set[int]]) -> dict[int, set[int]]:
    """Caller -> callees becomes callee -> callers."""
    inverted: dict[int, set[int]] = defaultdict(set)
    for caller, callees in out.items():
        for callee in callees:
            inverted[callee].add(caller)
    return inverted


def _ida_levels(out: dict[int, set[int]], entry: int, fset: set[int]) -> dict[int, int]:
    """Forward BFS levels, expanding only function starts (graph.py's rule)."""
    dist = {entry: 0}
    queue = deque([entry])
    while queue:
        node = queue.popleft()
        if node not in fset:
            continue
        for callee in out.get(node, ()):
            if callee not in dist:
                dist[callee] = dist[node] + 1
                queue.append(callee)
    return dist


def _ida_reach(inv: dict[int, set[int]], sink: int, k: int) -> set[int]:
    dist = {sink: 0}
    queue = deque([sink])
    while queue:
        node = queue.popleft()
        if dist[node] >= k:
            continue
        for caller in inv.get(node, ()):
            if caller not in dist:
                dist[caller] = dist[node] + 1
                queue.append(caller)
    return {node for node, hops in dist.items() if 0 < hops <= k}


def _model_view(model: Path) -> tuple[truth_dwarf.Truth, "truth_dwarf._Elf"]:
    """The model's own function table plus a byte view of the shipped file."""
    from elftools.elf.elffile import ELFFile  # noqa: PLC0415

    holder = truth_dwarf.Truth()
    holder.path = str(model)
    raw = memoryview(model.read_bytes())
    with model.open("rb") as fh:
        elf = ELFFile(fh)
        image = truth_dwarf._Elf(elf, raw)
        truth_dwarf._collect_eh_frame(image, holder)
    return holder, image


def _ida_edges_by_fde(
    fde_truth: truth_dwarf.Truth,
    graph_module,
    fset: set[int],
    thunks: dict[int, int],
    image: "truth_dwarf._Elf",
) -> tuple[dict[int, set[int]], dict[str, int]]:
    """IDA's call sites, attributed to the FDE that contains each instruction.

    ``graph.py`` attributes a site to the enclosing IDA function, which can be
    coarser than the binary's table (adjacent FDEs merged into one function) or
    absent entirely (code IDA left undefined).  Re-attributing by FDE keeps
    IDA's *edge discovery* and swaps only the boundary model, so a remaining
    difference is a discovery difference rather than a naming one.
    """
    import idautils  # noqa: PLC0415

    call_types = graph_module._call_xref_types()
    tail_type = graph_module._tail_jmp_type()
    fde_set = set(fde_truth.eh_frame_size)
    out: dict[int, set[int]] = defaultdict(set)
    stats: Counter = Counter()
    for callee in fde_set | fset:
        in_table = callee in fde_set
        if not in_table and callee not in thunks:
            stats["xref_target_outside_fde_table"] += 1
            continue
        for xref in idautils.XrefsTo(callee, 0):
            kind = int(xref.type)
            # The tail rule needs a node in the binary's table; a call to a
            # thunk is collected so it can be redirected to the thunk's target.
            if kind not in call_types and not (
                kind == tail_type and (in_table or callee in thunks)
            ):
                continue
            site = int(xref.frm)
            if not graph_module._is_transfer(site):
                stats["site_undecodable"] += 1
                continue
            # Verify the reference against the instruction at the site.  IDA
            # models a `.cold` fragment as a tail chunk of its parent and emits
            # a synthetic xref from the function to that chunk; nothing in the
            # instruction stream transfers there.  A direct call whose encoded
            # target really is the callee stays; an indirect site stays because
            # its target is a run-time value IDA resolved and the truth
            # deliberately does not guess.
            enc_kind, enc_target = truth_dwarf._decode_call(
                image.bytes_at(site, 8), site
            )
            if enc_kind == "direct" and enc_target != callee:
                stats["xref_target_mismatch"] += 1
                continue
            if enc_kind is None:
                stats["xref_without_call_instruction"] += 1
                continue
            if enc_kind == "indirect":
                stats["xref_indirect_resolved"] += 1
            owner, _moved = fde_truth.canonicalize(site)
            if owner is None:
                stats["site_outside_fde_table"] += 1
                continue
            if owner == callee:
                stats["self_recursive_or_intra_fde"] += 1
                continue
            out[owner].add(callee)
            stats["edges"] += 1
    return out, stats


def _ida_xrefs_by_fde(
    fde_truth: truth_dwarf.Truth, graph_module, global_ea: int
) -> tuple[set[int], dict[str, int]]:
    """IDA's data references to ``global_ea``, attributed by FDE.

    The same boundary problem applies to ``xrefs``: a reference site can sit in
    code IDA never turned into a function, and ``graph.py`` then drops it.
    """
    import idautils  # noqa: PLC0415

    data_types = graph_module._data_xref_types()
    stats: Counter = Counter()
    found: set[int] = set()
    for xref in idautils.XrefsTo(global_ea, 0):
        if int(xref.type) not in data_types:
            continue
        site = int(xref.frm)
        owner, _moved = fde_truth.canonicalize(site)
        if owner is None:
            stats["site_outside_fde_table"] += 1
            continue
        found.add(owner)
        stats["references"] += 1
    return found, stats


def ida_crosscheck(
    corpus: dict[str, Any], level_sink: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Second opinion from IDA, using ``server/pi_ida/graph.py`` directly.

    For every binary the model is opened in idalib and the call graph is built
    exactly as ``graph.py``'s ``callers``/``reach``/``depth`` define it:
    ``fl_CN``/``fl_CF`` xrefs between function starts.  Two answers are
    recorded per target:

    ``literal``
        the tool's own answer -- what an arm calling ``graph.py`` gets;
    ``thunk_resolved``
        the same graph with every call to an IDA thunk redirected to the
        function the thunk jumps to, because that is what the compiler's call
        really targets (and what ``truth_dwarf`` resolves through the linker
        relocation).

    The public tool functions are also called for each target, and the scan is
    required to agree with them, so the resolved numbers are derived from a
    graph that provably matches the tools an arm would use.
    """
    _ida_modules()  # makes idalib + server/ importable
    import idautils  # noqa: PLC0415

    from pi_ida import session as session_module  # noqa: PLC0415 - server/pi_ida/session.py
    import pi_ida.graph as graph_module  # noqa: PLC0415 - server/pi_ida/graph.py

    report: dict[str, Any] = {
        "schema": "pi.eval.v8plus_ida_crosscheck/1",
        "note": (
            "IDA answers are a second opinion only; corpus truth comes from "
            "eval/truth_dwarf.py.  'shipped_tool' is what an arm gets from "
            "graph.py's public callers/reach/xrefs/depth.  'literal' rebuilds the "
            "edge set from graph.py's own edge primitive over IDA's function list, "
            "'thunk_resolved' adds thunk following on top, and 'fde_normalized' is "
            "this builder's independent scan (own FDE/PLT/thunk model, and it keeps "
            "indirect targets that only a value analysis resolved, which the shipped "
            "tool deliberately drops)."
        ),
        "binaries": [],
    }
    by_binary: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for target in corpus["targets"]:
        by_binary[target["binary_path"]].append(target)

    for binary in corpus["binaries"]:
        model = REPO / binary["binary_path"]
        # session.py owns the idalib lifecycle: one database per process, a
        # content-addressed IDB cache and the private copy that keeps artifacts
        # stable across opens.  Using it directly is the documented way to drive
        # the same analysis the MCP tools see, without going through MCP.
        session_module.open_target(str(model))
        try:
            fset = set(idautils.Functions())
            thunks = _thunk_targets()

            # Literal edge set, defined exactly like graph.py's callers().
            out_literal: dict[int, set[int]] = defaultdict(set)
            for callee in fset:
                for caller in graph_module._inbound_callers(callee, fset):
                    out_literal[caller].add(callee)
            inv_literal = _invert(out_literal)
            out_resolved: dict[int, set[int]] = {
                caller: set(callees) for caller, callees in out_literal.items()
            }
            # A call to a stub *is* a call to the function the stub jumps to:
            # move the stub's callers onto its target.
            for stub, target in thunks.items():
                for caller in inv_literal.get(stub, ()):
                    if caller != target:
                        out_resolved.setdefault(caller, set()).add(target)
            inv_resolved = _invert(out_resolved)

            # Third convention: IDA's discovery on the binary's own boundaries.
            fde_truth, fde_image = _model_view(model)
            fde_set = set(fde_truth.eh_frame_size)
            out_fde, fde_stats = _ida_edges_by_fde(
                fde_truth, graph_module, fset, thunks, fde_image
            )
            # Same thunk rule as above, now on FDE-attributed edges: a call to a
            # PLT stub is a call to the function the stub jumps to.
            inv_fde_raw = _invert(out_fde)
            out_fde_resolved: dict[int, set[int]] = {
                caller: set(callees) for caller, callees in out_fde.items()
            }
            for stub, target in thunks.items():
                for caller in inv_fde_raw.get(stub, ()):
                    if caller != target:
                        out_fde_resolved.setdefault(caller, set()).add(target)
            inv_fde = _invert(out_fde_resolved)

            entry = int(binary["entry_ea"], 16)
            levels_literal = _ida_levels(out_literal, entry, fset)
            levels_resolved = _ida_levels(out_resolved, entry, fset)
            levels_fde = _ida_levels(out_fde_resolved, entry, fde_set)

            # Boundary diagnostics: how the two tables differ.
            import ida_funcs  # noqa: PLC0415

            def func_start(ea: int) -> int | None:
                start = int(ida_funcs.get_func_start(ea))
                return None if start == -1 else start

            merged: list[int] = []
            absent: list[int] = []
            for ea in sorted(fde_set):
                if ea in fset:
                    continue
                start = func_start(ea)
                if start is None:
                    absent.append(ea)
                else:
                    merged.append(ea)
            extra = sorted(ea for ea in fset if ea not in fde_set)

            if level_sink is not None:
                level_sink[binary["binary_path"]] = {
                    "binary": binary,
                    # level size per depth, not node -> hops
                    "levels": dict(Counter(levels_fde.values())),
                    "fde_starts": len(fde_set),
                }
            by_kind: dict[str, Counter] = defaultdict(Counter)
            details: list[dict[str, Any]] = []
            for target in by_binary[binary["binary_path"]]:
                kind = target["kind"]
                query = target["query"]
                truth_set: set[int] = set()
                truth_count = 0
                shipped: Any
                if kind == "callers":
                    func = int(query["func_ea"], 16)
                    truth_set = {int(ea, 16) for ea in target["truth"]["set"]}
                    literal = set(inv_literal.get(func, ()))
                    resolved = set(inv_resolved.get(func, ()))
                    fde_norm = set(inv_fde.get(func, ()))
                    tool = {int(ea, 16) for ea in graph_module.callers(func)["answer"]}
                    shipped = tool
                    consistent = tool == literal
                elif kind == "reach":
                    sink = int(query["func_ea"], 16)
                    k = int(query["k"])
                    truth_set = {int(ea, 16) for ea in target["truth"]["set"]}
                    literal = _ida_reach(inv_literal, sink, k)
                    resolved = _ida_reach(inv_resolved, sink, k)
                    fde_norm = _ida_reach(inv_fde, sink, k)
                    tool = {int(ea, 16) for ea in graph_module.reach(sink, k)["answer"]}
                    shipped = tool
                    consistent = tool == literal
                elif kind == "xrefs":
                    global_ea = int(query["global_ea"], 16)
                    truth_set = {int(ea, 16) for ea in target["truth"]["set"]}
                    literal = {
                        int(ea, 16) for ea in graph_module.xrefs(global_ea)["answer"]
                    }
                    resolved = literal
                    fde_norm, _xref_stats = _ida_xrefs_by_fde(
                        fde_truth, graph_module, global_ea
                    )
                    shipped = literal
                    consistent = True
                elif kind == "depth_count":
                    depth = int(query["depth"])
                    truth_count = int(target["truth"]["count"])
                    literal_count = sum(
                        1 for hops in levels_literal.values() if hops == depth
                    )
                    resolved_count = sum(
                        1 for hops in levels_resolved.values() if hops == depth
                    )
                    fde_count = sum(1 for hops in levels_fde.values() if hops == depth)
                    tool_count = int(graph_module.depth(entry, depth)["answer"][0])
                    shipped = tool_count
                    consistent = tool_count == literal_count
                    literal = resolved = fde_norm = set()
                else:  # pragma: no cover
                    continue

                by_kind[kind]["targets"] += 1
                by_kind[kind]["tool_consistent"] += int(consistent)
                if kind == "depth_count":
                    exact = {
                        "literal": truth_count == literal_count,
                        "thunk_resolved": truth_count == resolved_count,
                        "fde_normalized": truth_count == fde_count,
                        "shipped_tool": truth_count == shipped,
                    }
                    sizes = {
                        "truth": truth_count,
                        "literal": literal_count,
                        "thunk_resolved": resolved_count,
                        "fde_normalized": fde_count,
                    }
                    residual = {
                        name: {"tool_only": None, "truth_only": None}
                        for name in ("literal", "thunk_resolved", "fde_normalized", "shipped_tool")
                    }
                else:
                    exact = {
                        "literal": truth_set == literal,
                        "thunk_resolved": truth_set == resolved,
                        "fde_normalized": truth_set == fde_norm,
                        "shipped_tool": truth_set == shipped,
                    }
                    sizes = {
                        "truth": len(truth_set),
                        "literal": len(literal),
                        "thunk_resolved": len(resolved),
                        "fde_normalized": len(fde_norm),
                    }
                    residual = {
                        "literal": _named_residual(truth_set, literal),
                        "thunk_resolved": _named_residual(truth_set, resolved),
                        "fde_normalized": _named_residual(truth_set, fde_norm),
                        "shipped_tool": _named_residual(truth_set, shipped),
                    }
                for convention, ok in exact.items():
                    by_kind[kind][f"exact_{convention}"] += int(ok)
                if exact["fde_normalized"]:
                    by_kind[kind]["fde_exact"] += 1
                details.append(
                    {
                        "id": target["id"],
                        "kind": kind,
                        "sizes": sizes,
                        "exact": exact,
                        "residuals": residual,
                        "tool_matches_scan": bool(consistent),
                    }
                )
            report["binaries"].append(
                {
                    "id": binary["id"],
                    "binary_path": binary["binary_path"],
                    "ida_functions": len(fset),
                    "truth_functions": binary["functions"],
                    "ida_thunks": len(thunks),
                    "boundaries": {
                        "fde_starts": len(fde_set),
                        "ida_functions": len(fset),
                        "fde_merged_into_ida_function": len(merged),
                        "fde_absent_from_ida": len(absent),
                        "ida_only_function_starts": len(extra),
                        "samples": {
                            "merged": [_hex(ea) for ea in merged[:8]],
                            "absent": [_hex(ea) for ea in absent[:8]],
                            "ida_only": [_hex(ea) for ea in extra[:8]],
                        },
                    },
                    "fde_edge_discovery": dict(sorted(fde_stats.items())),
                    "by_kind": {
                        kind: {
                            "targets": counters["targets"],
                            "exact_literal": counters["exact_literal"],
                            "exact_thunk_resolved": counters["exact_thunk_resolved"],
                            "exact_fde_normalized": counters["exact_fde_normalized"],
                            "exact_shipped_tool": counters["exact_shipped_tool"],
                            "tool_consistent": counters["tool_consistent"],
                        }
                        for kind, counters in sorted(by_kind.items())
                    },
                    "targets": details,
                }
            )
            total_exact = {
                convention: sum(c[f"exact_{convention}"] for c in by_kind.values())
                for convention in ("literal", "thunk_resolved", "fde_normalized", "shipped_tool")
            }
            targets_here = sum(c["targets"] for c in by_kind.values())
            print(
                f"IDA {binary['label']:16s} funcs={len(fset):6d} fde={len(fde_set):6d} "
                f"thunks={len(thunks):4d} exact: literal={total_exact['literal']}/{targets_here} "
                f"thunk={total_exact['thunk_resolved']}/{targets_here} "
                f"fde_normalized={total_exact['fde_normalized']}/{targets_here} "
                f"shipped={total_exact['shipped_tool']}/{targets_here}"
            )
        finally:
            session_module.close_target(save=False)

    CROSSCHECK_OUT.parent.mkdir(parents=True, exist_ok=True)
    CROSSCHECK_OUT.write_text(json.dumps(report, indent=1) + "\n")
    return report


_RESIDUAL_SAMPLE = 12


def _named_residual(truth: set[int], tool: set[int]) -> dict[str, Any]:
    """Both sides of a set difference, addresses named, for a report."""
    import ida_name  # noqa: PLC0415

    tool_only = sorted(tool - truth)
    truth_only = sorted(truth - tool)
    return {
        "tool_only_count": len(tool_only),
        "truth_only_count": len(truth_only),
        "tool_only": [
            {"ea": _hex(ea), "name": ida_name.get_name(ea) or None}
            for ea in tool_only[:_RESIDUAL_SAMPLE]
        ],
        "truth_only": [
            {"ea": _hex(ea), "name": ida_name.get_name(ea) or None}
            for ea in truth_only[:_RESIDUAL_SAMPLE]
        ],
    }


def reconcile_depth(corpus: dict[str, Any], sink: dict[str, Any]) -> list[dict[str, Any]]:
    """Re-point unstable ``depth_count`` targets at a level that tools can hit.

    A level size is a function of the *whole* edge set between the root and that
    depth, so a level whose size differs between truth and a tool cannot be
    answered by that tool at any effort -- the question is degenerate rather
    than hard.  This step therefore chooses the nearest level whose size agrees
    with the FDE-normalised IDA graph and rebuilds the target.

    Selection is tool-assisted; the *answer* is still computed by
    ``truth_dwarf`` alone, and the substitution is recorded on the target so a
    reader can see exactly what moved and why.  Only ``depth_count`` targets are
    touched.
    """
    truth_cache: dict[str, tuple[truth_dwarf.Truth, NaiveGraph]] = {}
    substitutions: list[dict[str, Any]] = []

    for index, target in enumerate(corpus["targets"]):
        if target["kind"] != "depth_count":
            continue
        entry_state = sink.get(target["binary_path"])
        if not entry_state:
            continue
        binary = entry_state["binary"]
        ida_levels = Counter(entry_state["levels"])
        depth = int(target["query"]["depth"])
        truth_count = int(target["truth"]["count"])
        ida_count = ida_levels.get(depth, 0)
        # Two ways a depth question can be unusable: its size depends on edges
        # only a tool can see, or the naive baseline already lands on it (then
        # the question measures nothing).
        unstable = truth_count != ida_count
        undiscriminating = int(target["naive_answer_diff"]) == 0
        if not unstable and not undiscriminating:
            continue

        path = target["binary_path"]
        if path not in truth_cache:
            truth = truth_dwarf.build(REPO / binary["truth_binary_path"])
            naive = naive_from_truth(truth, REPO / path)
            truth_cache[path] = (truth, naive)
        truth, naive = truth_cache[path]
        entry = int(target["query"]["entry_ea"], 16)

        sizes = Counter(truth.bfs_forward(entry).values())
        candidates = []
        for other in range(1, (max(sizes) if sizes else 0) + 1):
            size = sizes.get(other, 0)
            if not MIN_ANSWER <= size <= MAX_DEPTH_ANSWER:
                continue
            if ida_levels.get(other, 0) != size:
                continue
            pairs = truth.support_pairs_depth(entry, other)
            provs, via_stub = evidence(truth, pairs)
            if not _supported(provs):
                continue
            naive_count = naive.depth_count(entry, other)
            if undiscriminating and size == naive_count:
                continue
            candidates.append(
                (
                    abs(other - depth),
                    0 if size != naive_count else 1,
                    other,
                    size,
                    pairs,
                    provs,
                    via_stub,
                    naive_count,
                )
            )
        if not candidates and undiscriminating:
            # No discriminating stable level: keep the question stable instead.
            for other in range(1, (max(sizes) if sizes else 0) + 1):
                size = sizes.get(other, 0)
                if not MIN_ANSWER <= size <= MAX_DEPTH_ANSWER:
                    continue
                if ida_levels.get(other, 0) != size:
                    continue
                pairs = truth.support_pairs_depth(entry, other)
                provs, via_stub = evidence(truth, pairs)
                if not _supported(provs):
                    continue
                naive_count = naive.depth_count(entry, other)
                candidates.append(
                    (abs(other - depth), 1, other, size, pairs, provs, via_stub, naive_count)
                )
        if not candidates:
            substitutions.append(
                {
                    "id": target["id"],
                    "kept": True,
                    "reason": "no stable level found",
                    "truth": truth_count,
                    "ida": ida_count,
                }
            )
            continue
        # Prefer a stable level the naive baseline also gets wrong, so the
        # substituted question keeps its discriminating power; then nearest.
        candidates.sort(key=lambda row: (row[1], row[0], row[2]))
        (
            _delta,
            _differs,
            new_depth,
            size,
            pairs,
            provs,
            via_stub,
            naive_count,
        ) = candidates[0]
        pick = _candidate(
            "depth_count",
            new_depth,
            size,
            abs(size - naive_count),
            via_stub,
            provs,
            pairs=pairs,
            depth=new_depth,
            entry=entry,
        )
        spec = {
            "id": binary["id"],
            "model_path": REPO / binary["binary_path"],
            "truth_path": REPO / binary["truth_binary_path"],
            "model_sha256": binary["binary_sha256"],
            "truth_sha256": binary["truth_binary_sha256"],
        }
        rebuilt = make_target(
            spec=spec,
            truth=truth,
            naive=naive,
            naive_named=set(),
            pick=pick,
        )
        rebuilt["substituted_from"] = {
            "depth": depth,
            "truth_count": truth_count,
            "ida_count": ida_count,
            "reason": (
                "level size differed between truth and FDE-normalised IDA because "
                "IDA discovers call edges truth cannot verify (indirect targets, "
                "resolved call sites); the nearest level whose size agrees was used"
            ),
        }
        corpus["targets"][index] = rebuilt
        substitutions.append(
            {
                "id_from": target["id"],
                "id_to": rebuilt["id"],
                "depth_from": depth,
                "depth_to": new_depth,
                "truth_count_from": truth_count,
                "ida_count_from": ida_count,
                "truth_count_to": size,
                "ida_count_to": ida_levels.get(new_depth, 0),
            }
        )
    return substitutions


# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--src-dir",
        type=Path,
        default=DEFAULT_SRC_DIR,
        help="directory holding the built binaries (default: %(default)s)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="re-copy and re-strip even when targets_v8plus is already populated",
    )
    parser.add_argument(
        "--ida-crosscheck",
        action="store_true",
        help="open every model in idalib and record per-target agreement",
    )
    parser.add_argument(
        "--print",
        action="store_true",
        help="print the acceptance block after building",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="recompute the corpus and run positive/negative/objdump controls",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="skip the build and verify the published corpus",
    )
    parser.add_argument(
        "--crosscheck-only",
        action="store_true",
        help="skip the build and re-run the IDA cross-check on the published corpus",
    )
    parser.add_argument(
        "--reconcile-depth",
        action="store_true",
        help="re-point depth targets at a level whose size agrees with IDA, then re-verify",
    )
    args = parser.parse_args(argv)

    if args.crosscheck_only:
        corpus = json.loads(CORPUS_OUT.read_text())
        sink: dict[str, Any] = {}
        corpus["ida_crosscheck"] = _crosscheck_block(
            corpus, ida_crosscheck(corpus, level_sink=sink)
        )
        if args.reconcile_depth:
            substitutions = reconcile_depth(corpus, sink)
            corpus["depth_reconciliation"] = substitutions
            changed = [row for row in substitutions if not row.get("kept")]
            print(f"reconciled {len(changed)} depth target(s):")
            for row in substitutions:
                print(f"  {row}")
            if changed:
                corpus["ida_crosscheck"] = _crosscheck_block(
                    corpus, ida_crosscheck(corpus, level_sink=sink)
                )
        CORPUS_OUT.write_text(json.dumps(corpus, indent=1) + "\n")
        return 0

    if args.verify_only:
        report = verify_corpus()
        VERIFY_OUT.write_text(json.dumps(report, indent=1) + "\n")
        print(
            f"verified {report['targets']} targets: recomputed={report['recomputed_exactly']} "
            f"positive={report['positive_exact']} perturbed_rejected={report['perturbed_rejected']} "
            f"empty_rejected={report['empty_rejected']} "
            f"naive_rejected={report['naive_rejected']}/{report['naive_differing']} "
            f"objdump_exact={report['objdump_exact']} "
            f"objdump_superset={report['objdump_superset']}/{report['objdump_callers_targets']}"
        )
        print(f"  wrote {VERIFY_OUT}")
        return 0

    corpus = build_corpus(args.src_dir, force=args.force)
    acceptance = corpus["acceptance"]
    print(
        f"\npublished {CORPUS_OUT}  binaries={acceptance['binaries']} "
        f"targets={acceptance['targets']} differing={acceptance['naive_differing_targets']}"
    )
    print(f"  by kind   {acceptance['targets_by_kind']}")
    print(f"  by binary {acceptance['targets_by_binary']}")
    print(f"  functions {acceptance['functions_per_binary']}")
    if args.print:
        print(json.dumps(acceptance, indent=1))

    if args.verify:
        report = verify_corpus()
        VERIFY_OUT.write_text(json.dumps(report, indent=1) + "\n")
        print(
            f"verified {report['targets']} targets: recomputed={report['recomputed_exactly']} "
            f"positive={report['positive_exact']} perturbed_rejected={report['perturbed_rejected']} "
            f"empty_rejected={report['empty_rejected']} "
            f"naive_rejected={report['naive_rejected']}/{report['naive_differing']} "
            f"objdump_exact={report['objdump_exact']} "
            f"objdump_superset={report['objdump_superset']}/{report['objdump_callers_targets']}"
        )
        print(f"  wrote {VERIFY_OUT}")

    if args.ida_crosscheck:
        corpus["ida_crosscheck"] = _crosscheck_block(corpus, ida_crosscheck(corpus))
        CORPUS_OUT.write_text(json.dumps(corpus, indent=1) + "\n")
    return 0


def _crosscheck_block(corpus: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """The measured agreement, shaped for the corpus (truth is never touched)."""
    def _totals(entry: dict[str, Any]) -> dict[str, Any]:
        counts = {
            "targets": 0,
            "literal": 0,
            "thunk_resolved": 0,
            "fde_normalized": 0,
            "shipped_tool": 0,
        }
        for counters in entry["by_kind"].values():
            counts["targets"] += counters["targets"]
            counts["literal"] += counters["exact_literal"]
            counts["thunk_resolved"] += counters["exact_thunk_resolved"]
            counts["fde_normalized"] += counters["exact_fde_normalized"]
            counts["shipped_tool"] += counters["exact_shipped_tool"]
        return counts

    return {
        "path": repo_relative(CROSSCHECK_OUT),
        "note": (
            "shipped_tool = graph.py's public tools; literal = graph.py's edge "
            "primitive rebuilt over IDA's function list; thunk_resolved = that plus "
            "thunk following; fde_normalized = this builder's independent scan."
        ),
        "exact_counts": {
            "literal": sum(_totals(b)["literal"] for b in report["binaries"]),
            "thunk_resolved": sum(
                _totals(b)["thunk_resolved"] for b in report["binaries"]
            ),
            "fde_normalized": sum(
                _totals(b)["fde_normalized"] for b in report["binaries"]
            ),
            "targets": sum(_totals(b)["targets"] for b in report["binaries"]),
        },
        "binaries": [
            {
                "id": binary["id"],
                "ida_functions": binary["ida_functions"],
                "truth_functions": binary["truth_functions"],
                "boundaries": binary["boundaries"],
                "by_kind": binary["by_kind"],
                "exact": _totals(binary),
            }
            for binary in report["binaries"]
        ],
    }


if __name__ == "__main__":
    sys.exit(main())
