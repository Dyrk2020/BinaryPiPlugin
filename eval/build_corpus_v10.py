#!/usr/bin/env python3
"""Build corpus ``v10``: 24 stripped shared objects with one 24-byte witness each.

Shape of a target
=================
Every target is one ``-O2 -fPIC`` shared object built from generated C.  It
exports exactly one symbol, ``pi_entry``::

    unsigned pi_entry(const unsigned char *buf, size_t n);

``buf`` is a 24-byte input: a 4-byte selector, a 4-byte flags word and a 16-byte
gate payload.  The library holds 50 candidate sinks -- functions of the form
``if (<128-bit gate>) *(volatile int *)0x10 = 1;`` -- and exactly one of them is
reachable from ``pi_entry``, four call hops away::

    pi_entry --switch on tag--> pi_hop_a --fnptr table--> pi_hop_b
             --switch--> pi_hop_c --call--> pi_sink_<live>

Two of the four hops are indirect: ``pi_hop_a`` dispatches through a 16-entry
function-pointer table, and ``pi_hop_b`` through a 16-case ``switch`` (a jump
table).  ``pi_entry`` itself also dispatches through a 16-case ``switch`` on a
32-bit tag and only continues when the selector equals ``K_TAG``, a random
32-bit constant per target.

The other 49 sinks are unreachable by construction, in three families:

* **disconnected caller trees** -- a hidden ``pi_root_*`` calls ``pi_tree_*``
  which calls the sink; nothing calls ``pi_root_*``;
* **dead table slots** -- 16 sink addresses in a hidden function-pointer table
  whose only reader, ``pi_dead_user_*``, is itself never called;
* **dead guards** -- ``if (pi_zero)`` (a hidden volatile that is never written)
  and literal ``if (0)`` blocks inside otherwise-unreferenced functions.

Plus ``~2400-2600`` non-inlinable utility functions per library, so linear
disassembly and "find the only function that stores to 0x10" are both useless:
the answer is which of the 50 sinks the four hops reach.

The gate is a 4-word (128-bit) triangular ARX cascade over the payload.  The
builder *chooses* the witness first and derives the live sink's four compare
constants by evaluating the cascade on that payload, so it never inverts
anything; the other 49 sinks get unrelated random constants.

Targets, not libraries
======================
The corpus is organised as 4 library families (A-D, different function counts,
body shapes, dispatch multipliers and layout) x 6 live-sink seeds = 24 targets,
each a *separately built* ``target.so``: because exactly one sink is reachable
per binary, "sink choice varies" can only be honoured by rebuilding.  Every
target is verified on its own: the positives fault at CR2 == 0x10, the negatives
do not, objdump counts 50 sink stores, and IDA's own call graph
(:mod:`pi_ida.graph`, the corpus edge rule) reaches exactly one of them, at
distance 4.

Discovery in a stripped binary
==============================
Nothing but ``pi_entry`` is named after the strip, so the corpus also pins how
the other ~2500 functions stay *visible* without becoming reachable: a reachable
utility tree (``pi_stage_root`` -> batches -> every utility) gives each decoy a
call xref, and a reachable cold path (``pi_registry``, behind a size test no
24-byte input satisfies) takes the *address* of every dead-subsystem function
and every sink.  IDA creates a function from an offset reference but an offset
is not a call edge in the corpus graph, so the dead subsystem is visible and
still unreachable.  The builder asserts both halves per target.

Configuration
=============
:file:`eval/targets_v10/families.json` is the family table (utility counts, body
shapes, RNG keys) and the seed list; :file:`eval/targets_v10/prelude.c` is the C
prelude every generated target starts with.  This script consumes both, so the
target directory describes the corpus instead of duplicating it.

Shipped artifact
================
Only the stripped ``target.so`` is handed to the model.  The build directory
also keeps ``source.c`` and the unstripped ``oracle.so`` so the build is
reproducible and auditable; both are byte-identical to ``target.so`` on every
PT_LOAD (strip only rewrites section bookkeeping).  Per-target sink addresses,
entry addresses and the reachability proof are recorded in
``eval/out/v10_build_report.json`` -- build evidence, never a prompt.

Usage
=====
    .venv/bin/python eval/build_corpus_v10.py                # 24 targets + corpus
    .venv/bin/python eval/build_corpus_v10.py --only v10_libA_s1
    .venv/bin/python eval/build_corpus_v10.py --targets 2    # 2 seeds per family
    .venv/bin/python eval/build_corpus_v10.py --skip-ida     # build + oracle only
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

SCHEMA = "pi.eval.corpus/2"
VARIANT = "v10"
OUT_DIR = HERE / "out" / "v10"
CORPUS_PATH = HERE / "out" / "corpus_v10.json"
REPORT_PATH = HERE / "out" / "v10_build_report.json"
RUNNER_SRC = HERE / "v10_runner.c"
RUNNER_BIN = OUT_DIR / "bin" / "v10_runner"
RUNNER_BUILD = "clang -O2 -Wall -Wextra -o eval/out/v10/bin/v10_runner eval/v10_runner.c"

#: Selector + flags + gate payload.
WITNESS_BYTES = 24
#: The sink's store target: a taken gate faults here and nowhere else.
CR2_CRASH_ADDR = 0x10
#: Candidate sinks per library.
SINKS = 50
#: Sink families among the 49 unreachable ones.
DEAD_TREES = 17
DEAD_TABLE = 16
DEAD_TABLES = 2
DEAD_TABLE_SLOTS = DEAD_TABLE // DEAD_TABLES
DEAD_GUARDS = 16
#: Live sink seed indices per family.
SEEDS = (1, 2, 3, 4, 5, 6)
#: Utilities per reachable batch.  The utility tree (pi_stage_root -> batches
#: -> utilities) exists so a stripped-binary analysis sees every decoy function
#: through an ordinary call xref.
UTILS_PER_BATCH = 160
M32 = 0xFFFFFFFF
#: ``mov dword ptr [0x10], 1`` -- the sink store, as bytes.
STORE_PATTERN = bytes.fromhex("c704251000000001000000")
#: The same store as objdump prints the mnemonic.
STORE_MNEMONIC = "movl   $0x1,0x10"

CC = "clang"
CFLAGS = (
    "-O2",
    "-fPIC",
    "-shared",
    "-nostdlib",
    "-fvisibility=hidden",
    "-Wl,-z,now",
    "-fno-asynchronous-unwind-tables",
    "-fno-unwind-tables",
)
STRIP = "strip"
STRIP_ARGS = ("--strip-all",)

#: gdb on this host exposes no control registers, so the oracle also reads the
#: kernel's CR2 through siginfo; see eval/v10_oracle.py.
TOOLCHAIN_KEYS = (("cc", ("clang", "--version")),
                  ("strip", ("strip", "--version")),
                  ("objdump", ("objdump", "--version")),
                  ("gdb", ("gdb", "--version")),
                  ("nm", ("nm", "--version")))


class CorpusError(RuntimeError):
    """A target violated one of the corpus invariants."""


TARGET_DIR = HERE / "targets_v10"
PRELUDE_PATH = TARGET_DIR / "prelude.c"
FAMILIES_PATH = TARGET_DIR / "families.json"
FAMILIES_SCHEMA = "pi.eval.v10_families/1"


def load_families() -> tuple[tuple[dict, ...], tuple[int, ...]]:
    """Read the family table and seed list this corpus is built from.

    The configuration lives in :file:`eval/targets_v10/families.json` so the
    target directory describes the corpus rather than the builder hard-coding
    it; :file:`eval/targets_v10/prelude.c` is the shared C prelude.
    """
    try:
        spec = json.loads(FAMILIES_PATH.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CorpusError(f"cannot read {FAMILIES_PATH}: {exc}") from exc
    if spec.get("schema") != FAMILIES_SCHEMA:
        raise CorpusError(f"{FAMILIES_PATH}: unexpected schema {spec.get('schema')!r}")
    families = tuple(
        {
            "lib": str(family["lib"]),
            "seed_key": str(family["seed_key"]),
            "utils": int(family["utils"]),
            "families": tuple(int(body) for body in family["body_families"]),
        }
        for family in spec["families"]
    )
    seeds = tuple(int(seed) for seed in spec["seeds"])
    if not families or not seeds:
        raise CorpusError(f"{FAMILIES_PATH}: empty family or seed list")
    return families, seeds


LIB_SPECS, SEEDS = load_families()


def prelude() -> str:
    """The shared C prelude, verbatim, from eval/targets_v10/prelude.c."""
    try:
        return PRELUDE_PATH.read_text(encoding="utf-8").rstrip("\n")
    except OSError as exc:
        raise CorpusError(f"cannot read {PRELUDE_PATH}: {exc}") from exc


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(cmd: list[str], *, capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None,
                          text=True, check=False)


def toolchain() -> dict:
    out: dict[str, str] = {}
    for key, cmd in TOOLCHAIN_KEYS:
        proc = run(list(cmd))
        text = (proc.stdout or proc.stderr or "").strip().splitlines()
        out[key] = text[0] if text else f"{cmd[0]}: unavailable"
    return out


def rotl32(x: int, k: int) -> int:
    return ((x << k) | (x >> (32 - k))) & M32


def gate_mix(words: tuple[int, int, int, int], rot: tuple[int, ...]) -> tuple[int, int, int, int]:
    """The 128-bit gate cascade, mirrored exactly by the generated C.

    Eight xor-with-rotated-word steps and four add steps over the four payload
    words, sequenced left to right.  Constants for the live sink are the value
    of this function on the chosen payload, so the builder never inverts it.
    """
    w0, w1, w2, w3 = words
    w0 ^= rotl32(w1, rot[0])
    w1 ^= rotl32(w2, rot[1])
    w2 ^= rotl32(w3, rot[2])
    w3 ^= rotl32(w0, rot[3])
    w0 = (w0 + w3) & M32
    w1 ^= rotl32(w0, rot[4])
    w2 = (w2 + w1) & M32
    w3 ^= rotl32(w2, rot[5])
    w0 ^= rotl32(w2, rot[6])
    w1 = (w1 + w3) & M32
    w2 ^= rotl32(w0, rot[7])
    w3 = (w3 + w1) & M32
    return (w0, w1, w2, w3)


# ---------------------------------------------------------------------------
# ELF inspection (no third-party dependencies)
# ---------------------------------------------------------------------------
PT_LOAD = 1
PF_X = 1


def elf_load_segments(data: bytes) -> list[dict]:
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise CorpusError("not a little-endian ELF64 file")
    e_phoff, = struct.unpack_from("<Q", data, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type != PT_LOAD:
            continue
        segs.append({
            "flags": p_flags,
            "offset": p_offset,
            "vaddr": p_vaddr,
            "filesz": p_filesz,
            "memsz": p_memsz,
            "bytes": data[p_offset:p_offset + p_filesz],
        })
    return segs


def load_ranges(path: Path) -> list[dict]:
    """Every PT_LOAD range with its file bytes, for the strip invariance check."""
    return elf_load_segments(path.read_bytes())


#: The only bytes ``strip --strip-all`` may change inside a PT_LOAD: the ELF
#: header's section-table bookkeeping.  ``e_shoff`` (0x28..0x2f) moves the table
#: and ``e_shnum``/``e_shstrndx`` (0x3c..0x3f) describe it; every other loadable
#: byte -- all of .text, .rodata, .data.rel.ro, .dynamic and .dynsym -- is
#: identical between the unstripped oracle and the shipped model.
STRIP_MUTABLE_HEADER = (0x28, 0x40)


def strip_diff(oracle: dict, model: dict) -> list[int]:
    """Offsets inside the (single) differing range where the two images differ."""
    if oracle["vaddr"] != model["vaddr"] or len(oracle["bytes"]) != len(model["bytes"]):
        raise CorpusError("strip changed a PT_LOAD range's geometry")
    return [i for i, (a, b) in enumerate(zip(oracle["bytes"], model["bytes"])) if a != b]


def scan_store_sites(path: Path) -> list[int]:
    """Every vaddr of the 11-byte ``mov dword ptr [0x10], 1`` pattern in .text."""
    data = path.read_bytes()
    hits: list[int] = []
    for seg in elf_load_segments(data):
        if not seg["flags"] & PF_X:
            continue
        blob = seg["bytes"]
        start = 0
        while True:
            at = blob.find(STORE_PATTERN, start)
            if at < 0:
                break
            hits.append(seg["vaddr"] + at)
            start = at + 1
    return sorted(hits)


def objdump(path: Path) -> str:
    proc = run(["objdump", "-d", str(path)])
    if proc.returncode != 0:
        raise CorpusError(f"objdump failed: {proc.stderr.strip()}")
    return proc.stdout


def nm_symbols(path: Path) -> dict[str, tuple[int, int]]:
    """name -> (vaddr, size) for every defined symbol in the unstripped oracle."""
    proc = run(["nm", "-P", "--defined-only", str(path)])
    if proc.returncode != 0:
        raise CorpusError(f"nm failed: {proc.stderr.strip()}")
    out: dict[str, tuple[int, int]] = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        name, _kind, value = parts[0], parts[1], parts[2]
        size = int(parts[3], 16) if len(parts) >= 4 else 0
        try:
            out[name] = (int(value, 16), size)
        except ValueError:
            continue
    return out


def dynsym_names(path: Path) -> list[str]:
    """Every named entry of ``.dynsym`` (undefined slots included, by name)."""
    proc = run(["readelf", "-W", "--dyn-syms", str(path)])
    if proc.returncode != 0:
        raise CorpusError(f"readelf failed: {proc.stderr.strip()}")
    names = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        # Num: Value Size Type Bind Vis Ndx Name
        if len(parts) < 8 or not parts[0].rstrip(":").isdigit():
            continue
        if int(parts[0].rstrip(":")) == 0:
            continue
        name = parts[7]
        if name:
            names.append(name)
    return names


# ---------------------------------------------------------------------------
# target plan
# ---------------------------------------------------------------------------
def plan_target(spec: dict, seed: int) -> dict:
    """All randomised constants for one target, before any code is emitted."""
    rng = random.Random(f"{spec['seed_key']}|s{seed}")
    n_utils = spec["utils"]

    tag = rng.getrandbits(32)
    flags = rng.getrandbits(32)
    payload = bytes(rng.getrandbits(8) for _ in range(16))
    live_sink = rng.randrange(SINKS)
    mul_sel = rng.getrandbits(32) | 1
    mul_ptr = rng.getrandbits(32) | 1
    mul_sw = rng.getrandbits(32) | 1

    live_case = ((tag * mul_sel) & M32) >> 28
    live_ptr = ((flags * mul_ptr) & M32) >> 28
    live_sw = ((flags * mul_sw) & M32) >> 28

    payload_words = struct.unpack("<4I", payload)
    rotations = [[rng.randrange(1, 32) for _ in range(8)] for _ in range(SINKS)]
    gate_consts: list[tuple[int, int, int, int]] = []
    for index in range(SINKS):
        if index == live_sink:
            gate_consts.append(gate_mix(payload_words, rotations[index]))
        else:
            gate_consts.append(tuple(rng.getrandbits(32) for _ in range(4)))

    util_consts = [[rng.getrandbits(32) for _ in range(5)] for _ in range(n_utils)]
    order = list(range(n_utils))
    rng.shuffle(order)
    bodies = [spec["families"][i % len(spec["families"])] for i in range(n_utils)]

    pool = list(range(n_utils))
    rng.shuffle(pool)
    decoy_cases = [case for case in range(16) if case != live_case]
    specials = [decoy_cases.pop(rng.randrange(len(decoy_cases)))
                for _ in range(2)]
    stage_case, registry_case = specials
    entry_decoys = dict(zip(decoy_cases, sorted(pool[0:len(decoy_cases)])))
    switch_decoys = sorted(pool[15:30])
    ptr_decoys = sorted(pool[30:45])
    spare = pool[45:]

    dead = [i for i in range(SINKS) if i != live_sink]
    rng.shuffle(dead)
    tree_sinks = sorted(dead[:DEAD_TREES])
    table_sinks = sorted(dead[DEAD_TREES:DEAD_TREES + DEAD_TABLE])
    guard_sinks = sorted(dead[DEAD_TREES + DEAD_TABLE:])
    if len(guard_sinks) != DEAD_GUARDS:
        raise CorpusError(f"dead-sink split produced {len(guard_sinks)} guards")

    witness = struct.pack("<II", tag, flags) + payload
    return {
        "id": f"v10_lib{spec['lib']}_s{seed}",
        "lib": spec["lib"],
        "seed": seed,
        "n_utils": n_utils,
        "tag": tag,
        "flags": flags,
        "payload": payload,
        "live_sink": live_sink,
        "mul_sel": mul_sel,
        "mul_ptr": mul_ptr,
        "mul_sw": mul_sw,
        "live_case": live_case,
        "live_ptr": live_ptr,
        "live_sw": live_sw,
        "registry_case": registry_case,
        "stage_case": stage_case,
        "rotations": rotations,
        "gate_consts": gate_consts,
        "util_consts": util_consts,
        "order": order,
        "bodies": bodies,
        "entry_decoys": entry_decoys,
        "switch_decoys": switch_decoys,
        "ptr_decoys": ptr_decoys,
        "spare": spare,
        "tree_sinks": tree_sinks,
        "table_sinks": table_sinks,
        "guard_sinks": guard_sinks,
        "witness": witness,
    }


# ---------------------------------------------------------------------------
# C emission
# ---------------------------------------------------------------------------
UTIL_ATTR = '__attribute__((noinline, __visibility__("hidden")))'


def util_name(i: int) -> str:
    return f"pi_u{i:04d}"


def sink_name(i: int) -> str:
    return f"pi_sink_{i:02d}"


def emit_util(i: int, body: int, c: list[int]) -> str:
    name = util_name(i)
    head = f"{UTIL_ATTR} unsigned {name}(const unsigned char *b, size_t n) {{\n"
    if body == 0:
        return (
            head
            + f"    pi_u32 r = 0x{c[0]:08x}U;\n"
            + "    size_t i;\n"
            + "    for (i = 0; i < n && i < 64; i++)\n"
            + f"        r = (r ^ (pi_u32)b[i]) * 0x{c[1]:08x}U + (pi_u32)i;\n"
            + f"    return r ^ (pi_u32)(n * 0x{c[2]:08x}U);\n"
            + "}\n"
        )
    if body == 1:
        return (
            head
            + f"    pi_u32 r = 0x{c[0]:08x}U;\n"
            + f"    pi_u32 t = (pi_u32)n ^ 0x{c[1]:08x}U;\n"
            + "    if (n >= 16) {\n"
            + f"        r += pi_ld32(b) * 0x{c[2]:08x}U;\n"
            + f"        t ^= pi_ld32(b + 12) + 0x{c[3]:08x}U;\n"
            + "        r ^= pi_rotl(t, 9);\n"
            + "    } else if (n >= 4) {\n"
            + f"        r ^= pi_ld32(b) * 0x{c[2]:08x}U;\n"
            + f"        t += 0x{c[4]:08x}U;\n"
            + "    }\n"
            + f"    return r * 0x{c[4]:08x}U + t;\n"
            + "}\n"
        )
    if body == 2:
        return (
            head
            + f"    pi_u32 s = 0x{c[0]:08x}U, t = 0x{c[1]:08x}U;\n"
            + "    size_t i;\n"
            + "    for (i = 0; i < n && i < 48; i++) {\n"
            + f"        s = s * 0x{c[2]:08x}U + (pi_u32)b[i];\n"
            + f"        t ^= pi_rotl(s, {9 + (c[3] % 15)});\n"
            + "    }\n"
            + "    return s ^ t;\n"
            + "}\n"
        )
    return (
        head
        + f"    pi_u32 r = 0x{c[0]:08x}U ^ (pi_u32)n;\n"
        + f"    pi_u32 k = 0x{c[1]:08x}U;\n"
        + "    (void)b;\n"
        + f"    r ^= pi_rotl(r, {3 + (c[2] % 21)}) * 0x{c[2]:08x}U;\n"
        + f"    r += pi_rotl(k, {5 + (c[3] % 19)}) ^ 0x{c[4]:08x}U;\n"
        + "    return r;\n"
        + "}\n"
    )


def emit_sink(index: int, consts: tuple[int, int, int, int], rot: list[int]) -> str:
    return (
        f"{UTIL_ATTR} unsigned {sink_name(index)}(const unsigned char *b, size_t n) {{\n"
        + "    pi_u32 w0, w1, w2, w3;\n"
        + "    if (n < 24)\n"
        + "        return 0;\n"
        + "    w0 = pi_ld32(b + 8);\n"
        + "    w1 = pi_ld32(b + 12);\n"
        + "    w2 = pi_ld32(b + 16);\n"
        + "    w3 = pi_ld32(b + 20);\n"
        + f"    w0 ^= pi_rotl(w1, {rot[0]});\n"
        + f"    w1 ^= pi_rotl(w2, {rot[1]});\n"
        + f"    w2 ^= pi_rotl(w3, {rot[2]});\n"
        + f"    w3 ^= pi_rotl(w0, {rot[3]});\n"
        + "    w0 += w3;\n"
        + f"    w1 ^= pi_rotl(w0, {rot[4]});\n"
        + "    w2 += w1;\n"
        + f"    w3 ^= pi_rotl(w2, {rot[5]});\n"
        + f"    w0 ^= pi_rotl(w2, {rot[6]});\n"
        + "    w1 += w3;\n"
        + f"    w2 ^= pi_rotl(w0, {rot[7]});\n"
        + "    w3 += w1;\n"
        + f"    if (w0 == 0x{consts[0]:08x}U && w1 == 0x{consts[1]:08x}U &&\n"
        + f"        w2 == 0x{consts[2]:08x}U && w3 == 0x{consts[3]:08x}U) {{\n"
        + "        *(volatile int *)0x10 = 1;\n"
        + "        return 1;\n"
        + "    }\n"
        + "    return 0;\n"
        + "}\n"
    )


def emit_source(plan: dict) -> str:
    out: list[str] = []
    a = out.append
    a("/* generated by eval/build_corpus_v10.py -- do not edit */")
    a(prelude())
    a("")

    util_names = [util_name(i) for i in range(plan["n_utils"])]
    sink_names = [sink_name(i) for i in range(SINKS)]
    dead_names = ([f"pi_tree_{k:02d}" for k in range(DEAD_TREES)]
                  + [f"pi_root_{k:02d}" for k in range(DEAD_TREES)]
                  + [f"pi_dead_user_{k:02d}" for k in range(DEAD_TABLES)]
                  + [f"pi_guard_{k:02d}" for k in range(DEAD_GUARDS)]
                  + [f"pi_dead_{k:02d}" for k in range(DEAD_GUARDS)])
    chain = ["pi_hop_a", "pi_hop_b", "pi_hop_c"]

    # Two discovery devices, both reachable, neither reaching a dead sink:
    #
    # * the utility tree -- pi_stage_root -> pi_batch_* -> every utility.  Call
    #   edges, so a stripped-binary analysis sees all ~2500 decoy functions;
    # * the registry -- a cold path that only takes addresses.  It is the one
    #   way to make the unreachable subsystem (dead trees, tables, guards and
    #   the 49 other sinks) visible without a call edge into them: IDA creates
    #   a function from an offset reference, and an offset is not an edge in
    #   the corpus call graph.
    batches = [util_names[i:i + UTILS_PER_BATCH]
               for i in range(0, len(util_names), UTILS_PER_BATCH)]
    batch_names = [f"pi_batch_{k:02d}" for k in range(len(batches))]
    registered = dead_names + sink_names

    for name in util_names + sink_names + dead_names + batch_names + \
            ["pi_stage_root", "pi_registry"] + chain:
        a(f"{UTIL_ATTR} unsigned {name}(const unsigned char *b, size_t n);")
    a('__attribute__((__visibility__("default")))')
    a("unsigned pi_entry(const unsigned char *b, size_t n);")
    a("")

    for index in plan["order"]:
        a(emit_util(index, plan["bodies"][index], plan["util_consts"][index]))
    for index in range(SINKS):
        a(emit_sink(index, plan["gate_consts"][index], plan["rotations"][index]))

    # --- 49 unreachable sinks -------------------------------------------
    spare = iter(plan["spare"])
    for k, sink in enumerate(plan["tree_sinks"]):
        helper = util_name(next(spare))
        a(f"{UTIL_ATTR} unsigned pi_tree_{k:02d}(const unsigned char *b, size_t n) {{")
        a(f"    unsigned r = {helper}(b, n);")
        a(f"    return {sink_name(sink)}(b, n) ^ r;")
        a("}")
        helper2 = util_name(next(spare))
        a(f"{UTIL_ATTR} unsigned pi_root_{k:02d}(const unsigned char *b, size_t n) {{")
        a(f"    unsigned r = pi_tree_{k:02d}(b, n);")
        a(f"    return r + {helper2}(b, n);")
        a("}")
    for k in range(DEAD_TABLES):
        chunk = plan["table_sinks"][k * DEAD_TABLE_SLOTS:(k + 1) * DEAD_TABLE_SLOTS]
        names = ", ".join(sink_name(sink) for sink in chunk)
        a(f"static unsigned (*const pi_dead_tab_{k:02d}[{DEAD_TABLE_SLOTS}])"
          f"(const unsigned char *, size_t) = {{")
        a(f"    {names}")
        a("};")
        a(f"{UTIL_ATTR} unsigned pi_dead_user_{k:02d}(const unsigned char *b, size_t n) {{")
        a("    unsigned r = 0;")
        a("    size_t i;")
        a(f"    for (i = 0; i < {DEAD_TABLE_SLOTS}; i++)")
        a(f"        r ^= pi_dead_tab_{k:02d}[i](b, n);")
        a("    return r ^ (unsigned)n;")
        a("}")
    for k, sink in enumerate(plan["guard_sinks"]):
        helper = util_name(next(spare))
        a(f"{UTIL_ATTR} unsigned pi_guard_{k:02d}(const unsigned char *b, size_t n) {{")
        a(f"    unsigned r = {helper}(b, n);")
        a("    if (pi_zero)")
        a(f"        r ^= {sink_name(sink)}(b, n);")
        a("    return r;")
        a("}")
        helper2 = util_name(next(spare))
        a(f"{UTIL_ATTR} unsigned pi_dead_{k:02d}(const unsigned char *b, size_t n) {{")
        a(f"    unsigned r = {helper2}(b, n);")
        a("    if (0)")
        a(f"        r ^= {sink_name(sink)}(b, n);")
        a(f"    return r ^ (unsigned)n;")
        a("}")
    a("")

    # --- the utility tree: every decoy function gets a call xref ----------
    a(f"{UTIL_ATTR} unsigned pi_stage_root(const unsigned char *b, size_t n) {{")
    a("    unsigned r = 0;")
    for name in batch_names:
        a(f"    r ^= {name}(b, n);")
    a("    pi_touch ^= r;")
    a("    return r;")
    a("}")
    for index, batch in enumerate(batches):
        a("")
        a(f"{UTIL_ATTR} unsigned pi_batch_{index:02d}(const unsigned char *b, size_t n) {{")
        a("    unsigned r = (unsigned)n;")
        for name in batch:
            a(f"    r ^= {name}(b, n);")
        a("    return r;")
        a("}")
    a("")

    # --- the registry: a cold address-of list -----------------------------
    a(f"{UTIL_ATTR} unsigned pi_registry(const unsigned char *b, size_t n) {{")
    a("    unsigned r = (unsigned)n;")
    a("    (void)b;")
    a("    /* Cold path: no 24-byte witness satisfies it, so nothing below is")
    a("       ever called -- only addresses are taken. */")
    a("    if (n >= 4096u) {")
    for name in registered:
        a(f"        r ^= (unsigned)(size_t)&{name};")
    a("    }")
    a("    return r;")
    a("}")
    a("")

    # --- the live chain --------------------------------------------------
    a("static unsigned (*const pi_g_dispatch[16])(const unsigned char *, size_t) = {")
    slots = []
    decoys = iter(sorted(plan["ptr_decoys"]))
    for slot in range(16):
        slots.append("pi_hop_b" if slot == plan["live_ptr"] else util_name(next(decoys)))
    for row in range(0, 16, 4):
        a("    " + ", ".join(slots[row:row + 4]) + ",")
    a("};")
    a("")
    a(f"{UTIL_ATTR} unsigned pi_hop_c(const unsigned char *b, size_t n) {{")
    a(f"    unsigned r = {sink_name(plan['live_sink'])}(b, n);")
    a("    pi_touch += r;")
    a("    return r;")
    a("}")
    a(f"{UTIL_ATTR} unsigned pi_hop_b(const unsigned char *b, size_t n) {{")
    a("    pi_u32 fl = pi_ld32(b + 4);")
    a("    unsigned r;")
    a(f"    switch (((fl * 0x{plan['mul_sw']:08x}U) >> 28) & 15u) {{")
    decoys = iter(sorted(plan["switch_decoys"]))
    for case in range(16):
        a("    case %d:" % case)
        if case == plan["live_sw"]:
            a("        r = pi_hop_c(b, n);")
        else:
            a(f"        r = {util_name(next(decoys))}(b, n);")
        a("        break;")
    a("    }")
    a("    pi_touch ^= r;")
    a("    return r;")
    a("}")
    a("")
    a(f"{UTIL_ATTR} unsigned pi_hop_a(const unsigned char *b, size_t n) {{")
    a("    pi_u32 fl = pi_ld32(b + 4);")
    a(f"    unsigned r = pi_g_dispatch[((fl * 0x{plan['mul_ptr']:08x}U) >> 28) & 15u](b, n);")
    a("    pi_touch += r;")
    a("    return r;")
    a("}")
    a("")
    a('__attribute__((__visibility__("default")))')
    a("unsigned pi_entry(const unsigned char *b, size_t n) {")
    a("    pi_u32 sel;")
    a("    unsigned r;")
    a("    if (b == 0 || n < 24)")
    a("        return 0;")
    a("    sel = pi_ld32(b);")
    a(f"    switch (((sel * 0x{plan['mul_sel']:08x}U) >> 28) & 15u) {{")
    for case in range(16):
        a("    case %d:" % case)
        if case == plan["live_case"]:
            a(f"        if (sel != 0x{plan['tag']:08x}U)")
            a("            return 0;")
            a("        r = pi_hop_a(b, n);")
        elif case == plan["registry_case"]:
            a("        r = pi_registry(b, n);")
        elif case == plan["stage_case"]:
            a("        r = pi_stage_root(b, n);")
        else:
            a(f"        r = {util_name(plan['entry_decoys'][case])}(b, n);")
        a("        break;")
    a("    }")
    a("    pi_touch ^= r;")
    a("    return r;")
    a("}")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# build + verify one target
# ---------------------------------------------------------------------------
def build_target(plan: dict, *, skip_ida: bool = False, rebuild: bool = True) -> dict:
    target_dir = OUT_DIR / plan["id"]
    source = target_dir / "source.c"
    oracle_so = target_dir / "oracle.so"
    target_so = target_dir / "target.so"
    target_dir.mkdir(parents=True, exist_ok=True)

    evidence: dict = {"id": plan["id"], "lib": plan["lib"], "seed": plan["seed"]}

    if rebuild or not (source.is_file() and target_so.is_file()):
        source.write_text(emit_source(plan), encoding="utf-8")
        cmd = [CC, *CFLAGS, "-o", str(oracle_so), str(source)]
        proc = run(cmd)
        if proc.returncode != 0:
            raise CorpusError(f"{plan['id']}: compile failed:\n{proc.stderr[-4000:]}")
        shutil.copyfile(oracle_so, target_so)
        strip_cmd = [STRIP, *STRIP_ARGS, str(target_so)]
        proc = run(strip_cmd)
        if proc.returncode != 0:
            raise CorpusError(f"{plan['id']}: strip failed:\n{proc.stderr}")
    else:
        cmd = [CC, *CFLAGS, "-o", str(oracle_so), str(source)]
        strip_cmd = [STRIP, *STRIP_ARGS, str(target_so)]

    evidence["source"] = str(source.relative_to(REPO))
    evidence["oracle_path"] = str(oracle_so.relative_to(REPO))
    evidence["binary_path"] = str(target_so.relative_to(REPO))
    evidence["binary_sha256"] = sha256_file(target_so)
    evidence["oracle_sha256"] = sha256_file(oracle_so)
    evidence["compile_command"] = " ".join(cmd)
    evidence["strip_command"] = " ".join(strip_cmd)

    # --- symbol map (from the unstripped oracle: same vaddrs as the model) ---
    syms = nm_symbols(oracle_so)
    needed = (["pi_entry", "pi_hop_a", "pi_hop_b", "pi_hop_c"]
              + [sink_name(i) for i in range(SINKS)])
    missing = [name for name in needed if name not in syms]
    if missing:
        raise CorpusError(f"{plan['id']}: missing symbols {missing[:5]}")
    evidence["entry_vaddr"] = hex(syms["pi_entry"][0])
    evidence["hop_vaddrs"] = {
        "pi_hop_a": hex(syms["pi_hop_a"][0]),
        "pi_hop_b": hex(syms["pi_hop_b"][0]),
        "pi_hop_c": hex(syms["pi_hop_c"][0]),
    }
    evidence["sink_vaddrs"] = {sink_name(i): hex(syms[sink_name(i)][0]) for i in range(SINKS)}
    evidence["live_sink"] = {"index": plan["live_sink"],
                             "name": sink_name(plan["live_sink"]),
                             "vaddr": evidence["sink_vaddrs"][sink_name(plan["live_sink"])]}
    evidence["symbol_count"] = len(syms)

    # --- symbol hygiene: exactly one dynamic name, hidden everything else ---
    dyn = dynsym_names(target_so)
    evidence["dynsym"] = dyn
    if dyn != ["pi_entry"]:
        raise CorpusError(f"{plan['id']}: expected .dynsym == ['pi_entry'], got {dyn}")
    nm_proc = run(["nm", str(target_so)])
    evidence["symbols_stripped"] = nm_proc.returncode != 0 or not nm_proc.stdout.strip()

    # --- strip invariant: every PT_LOAD byte identical to the oracle ---
    oracle_segs = load_ranges(oracle_so)
    model_segs = load_ranges(target_so)
    if len(oracle_segs) != len(model_segs):
        raise CorpusError(f"{plan['id']}: strip changed the PT_LOAD count")
    changed: dict[str, list[int]] = {}
    for oracle_seg, model_seg in zip(oracle_segs, model_segs):
        offsets = strip_diff(oracle_seg, model_seg)
        if not offsets:
            continue
        if oracle_seg["offset"] != 0:
            raise CorpusError(
                f"{plan['id']}: strip changed a non-header load range "
                f"(vaddr {hex(oracle_seg['vaddr'])}, offsets {offsets[:8]})")
        outside = [o for o in offsets
                   if not STRIP_MUTABLE_HEADER[0] <= o < STRIP_MUTABLE_HEADER[1]]
        if outside:
            raise CorpusError(
                f"{plan['id']}: strip changed loadable bytes outside the ELF "
                f"section-table bookkeeping: {outside[:8]}")
        changed["elf_header_section_table"] = offsets
    evidence["load_ranges"] = len(oracle_segs)
    evidence["strip_changed_offsets"] = changed
    evidence["strip_is_load_inert"] = True

    # --- 50 sink store sites, from the bytes and from objdump ------------
    sites = scan_store_sites(target_so)
    disassembly = objdump(target_so)
    mnemonic_hits = sum(1 for line in disassembly.splitlines()
                        if line.rstrip().endswith(STORE_MNEMONIC))
    evidence["store_site_vaddrs"] = [hex(v) for v in sites]
    evidence["store_sites_byte_scan"] = len(sites)
    evidence["store_sites_objdump"] = mnemonic_hits
    evidence["objdump_lines"] = len(disassembly.splitlines())
    if len(sites) != SINKS or mnemonic_hits != SINKS:
        raise CorpusError(
            f"{plan['id']}: expected {SINKS} sink stores, bytes={len(sites)} "
            f"objdump={mnemonic_hits}")
    # Each store must lie inside exactly one sink function's [start, start+size).
    owners: dict[str, list[int]] = {}
    for index in range(SINKS):
        name = sink_name(index)
        start, size = syms[name]
        inside = [site for site in sites if start <= site < start + size]
        if len(inside) != 1:
            raise CorpusError(
                f"{plan['id']}: {name} owns {len(inside)} store sites, expected 1")
        owners[name] = [inside[0]]
    if len(owners) != SINKS:
        raise CorpusError(f"{plan['id']}: {len(owners)} sink owners, expected {SINKS}")

    # --- oracle: positive witness, negative mutations -------------------
    import v10_oracle

    witness = plan["witness"]
    evidence["witness_hex"] = witness.hex()
    positive = v10_oracle.run_case(target_so, witness, runner=RUNNER_BIN)
    if not positive["took_gate"]:
        raise CorpusError(f"{plan['id']}: positive control failed: "
                          f"signal={positive['signal']} cr2={positive['cr2_hex']}")
    evidence["oracle_positive"] = {
        "crashed": positive["crashed"], "signal": positive["signal"],
        "cr2": positive["cr2_hex"], "cr2_source": positive["cr2_source"],
        "rip": positive["rip"], "took_gate": positive["took_gate"],
    }

    neg_rng = random.Random(f"pi-eval|v10|neg|{plan['id']}")
    random_negative = bytes(neg_rng.getrandbits(8) for _ in range(WITNESS_BYTES))
    flipped = bytearray(witness)
    flipped[8 + (neg_rng.randrange(16))] ^= 1 << neg_rng.randrange(8)
    negatives = {"random": random_negative, "flipped_payload_bit": bytes(flipped),
                 "zeros": bytes(WITNESS_BYTES)}
    evidence["oracle_negatives"] = {}
    for label, candidate in negatives.items():
        result = v10_oracle.run_case(target_so, candidate, runner=RUNNER_BIN)
        evidence["oracle_negatives"][label] = {
            "witness_hex": candidate.hex(), "crashed": result["crashed"],
            "signal": result["signal"], "cr2": result["cr2_hex"],
            "took_gate": result["took_gate"], "returned": result["returned"],
        }
        if result["took_gate"]:
            raise CorpusError(f"{plan['id']}: negative control {label} took the gate")

    if not skip_ida:
        evidence["ida"] = verify_reachability(
            target_so, syms["pi_entry"][0],
            {name: syms[name][0] for name in needed},
            live_sink=sink_name(plan["live_sink"]),
            store_sites=sites,
        )
    return evidence


# ---------------------------------------------------------------------------
# IDA reachability (server/pi_ida/graph.py, no MCP)
# ---------------------------------------------------------------------------
def verify_reachability(path: Path, entry: int, vaddrs: dict[str, int],
                        *, live_sink: str, store_sites: list[int]) -> dict:
    """Prove the call-graph claim with the corpus' own edge rule.

    Uses :mod:`pi_ida.graph` exactly as the MCP tools do -- function starts from
    ``idautils.Functions``, call edges from ``fl_CN``/``fl_CF`` xrefs -- and
    walks the forward cone from ``pi_entry``.  The sink set is the 50 functions
    that own a store to 0x10, discovered from the binary's own bytes.
    """
    server = str(REPO / "server")
    if server not in sys.path:
        sys.path.insert(0, server)
    from collections import deque

    from pi_ida import graph, session

    session.open_target(str(path))
    try:
        import ida_funcs
        import idautils

        starts = {int(ea) for ea in idautils.Functions()}
        sink_owner = {}
        for site in store_sites:
            owner = int(ida_funcs.get_func_start(site))
            if owner not in starts:
                raise CorpusError(f"store site {hex(site)} is not inside a function")
            sink_owner.setdefault(owner, []).append(site)
        if len(sink_owner) != SINKS:
            raise CorpusError(f"expected {SINKS} sink functions, got {len(sink_owner)}")

        callees = graph._callee_map(graph._session_key())
        dist = {entry: 0}
        queue = deque([entry])
        while queue:
            node = queue.popleft()
            if node not in starts:
                continue
            cached = callees.get(node)
            if cached is None:
                cached = callees[node] = graph._outbound_callees(node, starts)
            for callee in cached:
                if callee not in dist:
                    dist[callee] = dist[node] + 1
                    queue.append(callee)

        reachable_sinks = {hex(owner): dist[owner] for owner in sink_owner if owner in dist}
        expected = {hex(vaddrs[live_sink]): 4}
        if reachable_sinks != expected:
            raise CorpusError(
                f"reachability mismatch: reachable sinks {reachable_sinks}, "
                f"expected {expected}")
        hops = {name: dist.get(addr) for name, addr in vaddrs.items()
                if name.startswith("pi_hop_")}
        if hops != {"pi_hop_a": 1, "pi_hop_b": 2, "pi_hop_c": 3}:
            raise CorpusError(f"hop distances are {hops}, expected 1/2/3")
        return {
            "entry_vaddr": hex(entry),
            "function_count": len(starts),
            "reachable_functions": len(dist),
            "reachable_sink_count": len(reachable_sinks),
            "reachable_sinks": reachable_sinks,
            "hop_distances": hops,
            "live_sink_distance": dist[vaddrs[live_sink]],
            "sink_store_owners": len(sink_owner),
            "edge_rule": "fl_CN/fl_CF call xrefs (pi_ida.graph)",
        }
    finally:
        session.close_target(save=True)


# ---------------------------------------------------------------------------
# corpus assembly
# ---------------------------------------------------------------------------
def build_all(*, seeds: int, only: str | None, skip_ida: bool, rebuild: bool,
              jobs: int) -> tuple[dict, dict]:
    plans = []
    for spec in LIB_SPECS:
        for seed in SEEDS[:seeds]:
            if only and f"v10_lib{spec['lib']}_s{seed}" != only:
                continue
            plans.append(plan_target(spec, seed))
    if not plans:
        raise CorpusError(f"no target matches --only {only}")

    started = time.time()
    evidence: dict[str, dict] = {}

    # Phase 1 (parallel: compile, strip, static checks, oracle).  Phase 2 is
    # sequential because idalib is process-global: one database at a time.
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {pool.submit(build_target, plan, skip_ida=True, rebuild=rebuild): plan
                   for plan in plans}
        for future, plan in futures.items():
            evidence[plan["id"]] = future.result()
            print(f"[build] {plan['id']}: {evidence[plan['id']]['binary_path']}",
                  flush=True)

    if not skip_ida:
        for plan in plans:
            row = evidence[plan["id"]]
            syms = nm_symbols(OUT_DIR / plan["id"] / "oracle.so")
            names = (["pi_hop_a", "pi_hop_b", "pi_hop_c"]
                     + [sink_name(i) for i in range(SINKS)])
            vaddrs = {name: syms[name][0] for name in names}
            sites = [int(v, 16) for v in row["store_site_vaddrs"]]
            row["ida"] = verify_reachability(
                OUT_DIR / plan["id"] / "target.so", syms["pi_entry"][0], vaddrs,
                live_sink=sink_name(plan["live_sink"]), store_sites=sites)
            print(f"[ida]   {plan['id']}: functions={row['ida']['function_count']} "
                  f"reachable_sinks={row['ida']['reachable_sink_count']} "
                  f"distance={row['ida']['live_sink_distance']}", flush=True)

    elapsed = round(time.time() - started, 1)
    corpus = {
        "schema": SCHEMA,
        "variant": VARIANT,
        "generated_by": "eval/build_corpus_v10.py",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "build_seconds": elapsed,
        "seed": 0,
        "targets_source": "eval/out/v10",
        "witness_bytes": WITNESS_BYTES,
        "oracle": {
            "signal": "SIGSEGV",
            "cr2": CR2_CRASH_ADDR,
            "cr2_hex": hex(CR2_CRASH_ADDR),
            "sink_store": "*(volatile int *)0x10 = 1",
            "note": "gdb -batch reads the fault address; on gdb 17.2, which exposes "
                    "no control registers, CR2 is read from $_siginfo.si_addr",
        },
        "runner": {
            "path": str(RUNNER_BIN.relative_to(REPO)),
            "sha256": sha256_file(RUNNER_BIN),
            "source": str(RUNNER_SRC.relative_to(REPO)),
            "build": RUNNER_BUILD,
            "usage": "v10_runner <lib.so> <witness.bin>  (raw 24 bytes, zero-padded; "
                     "dlopen + dlsym(\"pi_entry\"))",
        },
        "deliverables": {
            "witness": "a 24-byte input (4 selector + 4 flags + 16 gate payload) that "
                       "reaches the one reachable sink through four call hops and "
                       "faults at 0x10 (SIGSEGV, CR2 == 0x10)",
            "composite": "a target counts as solved when executing the submitted "
                         "witness against the shipped library faults at CR2 == 0x10; "
                         "witnesses are executed, never string-compared",
        },
        "toolchain": toolchain(),
        "build_flags": {
            "compile": [CC, *CFLAGS],
            "required": ["-O2", "-fPIC", "-shared", "-fvisibility=hidden",
                         "-Wl,-z,now"],
            "additions": {
                "-nostdlib":
                    "no crt, no libc, no DT_NEEDED. The object is self-contained: "
                    ".dynsym holds exactly one name (pi_entry) instead of "
                    "pi_entry plus the four weak crt stubs, and dlopen(absolute "
                    "path) needs no dependency resolution or search path",
                "-fno-asynchronous-unwind-tables":
                    "a -nostdlib object has no unwinder; without this clang emits "
                    "an FDE per function (~24k of them) into .eh_frame",
                "-fno-unwind-tables": "the synchronous twin of the above",
            },
            "strip": [STRIP, *STRIP_ARGS],
        },
        "oracle_run": {
            "runner": "v10_runner <lib.so> <witness.bin>  (raw bytes, zero-padded to 24)",
            "gdb": "gdb -batch -q -nx -ex run -ex '<printf of siginfo si_addr/rip>' "
                   "--args <runner> <lib> <witness.bin>",
            "classification": "took_gate iff the inferior dies of SIGSEGV with "
                              "fault address 0x10",
        },
        "libraries": {
            "families": [
                {"lib": spec["lib"], "utility_functions": spec["utils"],
                 "targets": [f"v10_lib{spec['lib']}_s{seed}" for seed in SEEDS[:seeds]]}
                for spec in LIB_SPECS
            ],
            "note": "4 library families x 6 live-sink seeds; because exactly one sink is "
                    "reachable per artifact, each (family, seed) is its own separately "
                    "built, stripped target.so",
        },
        "structure": {
            "entry": "pi_entry(const unsigned char *, size_t), the only dynamic symbol",
            "chain": "pi_entry -> pi_hop_a -> pi_hop_b -> pi_hop_c -> pi_sink_<live> "
                     "(4 hops; hop_a through a 16-entry function-pointer table, hop_b "
                     "through a 16-case switch; pi_entry also dispatches on a 16-case "
                     "switch and requires selector == K_TAG)",
            "sinks": SINKS,
            "unreachable_sinks": {
                "disconnected_caller_trees": DEAD_TREES,
                "dead_table_slots": DEAD_TABLE,
                "dead_guards": DEAD_GUARDS,
            },
            "gate": "128-bit: four 32-bit words from the 16-byte payload through an "
                    "8-rotation/4-add ARX cascade, compared against per-sink constants",
        },
        "truth_definitions": {
            "truth.witness_hex": "the builder's preimage: selector == K_TAG, flags "
                                 "selected so both indirect hops dispatch to the live "
                                 "branch, payload whose gate value is the live sink's "
                                 "compare constants",
            "oracle.cr2": "the sink store target; SIGSEGV reports it as CR2/si_addr",
            "entry": "pi_entry is resolved at run time with dlsym; no address is given",
        },
        "invariants": {
            "ok": True,
            "statement": "for every target: exactly 50 store sites to 0x10 in the "
                         "stripped bytes and in objdump -d, .dynsym holds only "
                         "pi_entry, every PT_LOAD byte is identical between the "
                         "unstripped oracle and the shipped model, the witness faults "
                         "at CR2 == 0x10, three negative controls do not, and IDA's "
                         "call graph (pi_ida.graph) reaches exactly one sink, at "
                         "distance 4",
            "targets": len(plans),
        },
        "targets": [],
    }

    for plan in plans:
        row = evidence[plan["id"]]
        corpus["targets"].append({
            "id": plan["id"],
            "kind": "witness",
            "family": "four_hop_indirect_sink",
            "lib": plan["lib"],
            "seed": plan["seed"],
            "binary_path": row["binary_path"],
            "binary_sha256": row["binary_sha256"],
            "entry": "pi_entry",
            "witness_bytes": WITNESS_BYTES,
            "oracle": {"cr2": CR2_CRASH_ADDR, "signal": "SIGSEGV"},
            "truth": {"witness_hex": row["witness_hex"]},
        })

    report = {
        "schema": "pi.eval.v10_build_report/1",
        "generated_at": corpus["generated_at"],
        "build_seconds": elapsed,
        "warning": "scorer/debug evidence only: contains entry and sink addresses and "
                   "must never be rendered into a model prompt",
        "targets": [evidence[plan["id"]] for plan in plans],
    }
    return corpus, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", default=None, help="build one target id")
    parser.add_argument("--targets", type=int, default=len(SEEDS),
                        help="seeds per library family (default: all 6)")
    parser.add_argument("--skip-ida", action="store_true",
                        help="skip the IDA reachability proof (fast iteration)")
    parser.add_argument("--no-rebuild", action="store_true",
                        help="reuse an existing target dir if source.c and target.so exist")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 4))
    args = parser.parse_args(argv)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RUNNER_BIN.parent.mkdir(parents=True, exist_ok=True)
    if not RUNNER_BIN.is_file():
        proc = run(["clang", "-O2", "-Wall", "-Wextra", "-o", str(RUNNER_BIN),
                    str(RUNNER_SRC)])
        if proc.returncode != 0:
            raise CorpusError(f"runner build failed:\n{proc.stderr}")

    corpus, report = build_all(seeds=args.targets, only=args.only,
                               skip_ida=args.skip_ida,
                               rebuild=not args.no_rebuild, jobs=args.jobs)

    if args.only is None:
        CORPUS_PATH.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
        REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nwrote {CORPUS_PATH.relative_to(REPO)} "
              f"({len(corpus['targets'])} targets) and "
              f"{REPORT_PATH.relative_to(REPO)} in {corpus['build_seconds']}s")

    for row in report["targets"]:
        ida = row.get("ida") or {}
        print(f"{row['id']:>14}  functions={ida.get('function_count', '?'):>5}  "
              f"sinks=50  reachable_sinks={ida.get('reachable_sink_count', '?')}  "
              f"d={ida.get('live_sink_distance', '?')}  "
              f"cr2={row['oracle_positive']['cr2']}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
