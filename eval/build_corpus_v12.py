#!/usr/bin/env python3
"""Build corpus ``v12``: sixteen (vulnerable, patched) shared-object pairs.

Each pair is two stripped ``ET_DYN`` shared objects of ~3000 functions built
from the *same* C translation units.  The only semantic difference is one
bounds check the patched build adds inside a single function (``pi_window``);
everything else is a layout perturbation applied to the patched build so that
byte-level diffing cannot point at the real change:

``reorder``   ~20% of the unrelated decoy functions occupy different slots in
              the patched link order (``--section-ordering-file``; see below).
``align``     ~30 further decoy functions live in their own translation unit,
              compiled with ``-falign-functions=16`` for the vulnerable build
              and ``-falign-functions=32`` for the patched one.

The added check grows ``pi_window`` by a handful of bytes, so every function
laid out after it moves, and every ``call rel32`` into the shifted region
re-encodes.  Reordering is confined to the region *before* the entry chain, so
the shift of the trailing decoys is one constant delta per pair.  Both perturbations are deliberate: a naive
byte-hash diff of recovered function bodies reports hundreds of candidates,
while exactly one function has actually changed.

Deliverable
===========
``truth.witness_hex`` is a 24-byte input that reaches the missing check:

* vulnerable build: ``pi_entry`` -> ``pi_dispatch`` -> ``pi_parse`` ->
  ``pi_window`` indexes ``pi_slots`` with the attacker-controlled ``idx``
  (``0xfffffff0``) and dies with ``SIGSEGV`` on the out-of-bounds access;
* patched build: the check rejects ``idx >= 8`` and ``pi_entry`` returns 0.

A random 24-byte witness fails ``pi_entry``'s magic/tag checks on both builds
and returns -3, so it never reaches the vulnerable fault.  The builder proves
all of that by executing both builds for every pair (see :func:`build_pair`).

``truth.changed_ea_vuln``/``changed_ea_patch`` are the link-time vaddrs of
``pi_window`` in the two stripped objects; ``changed_code_ea_*`` points at the
out-of-bounds store in the vulnerable build and at the inserted bounds compare
in the patched one.

Oracle interface
================
``eval/targets_v12/driver <lib.so> <witness_hex>``

The driver ``dlopen``s the object, resolves the exported ``pi_entry``,
hex-decodes the witness and calls it.  It exits 0 when the call returns (and
prints ``returned <n>``); the vulnerable build instead dies from ``SIGSEGV``
(``subprocess`` return code ``-11``).  Only ``pi_entry`` survives
``--strip-all`` in ``.dynsym``; every other function is hidden.

Implementation note: GNU ld 2.47 (this machine's linker) does not implement
lld's ``--symbol-ordering-file``.  With ``-ffunction-sections`` each symbol owns
exactly one ``.text.<symbol>`` input section, so an ld ``--section-ordering-file``
that lists the same symbols in the same order is the direct equivalent and is
what this builder emits.

Usage
=====
    .venv/bin/python eval/build_corpus_v12.py
    .venv/bin/python eval/build_corpus_v12.py --pairs 1 --decoys 200 --align-decoys 8
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

SCHEMA = "pi.eval.corpus/2"
VARIANT = "v12"
TARGETS_DIR = HERE / "targets_v12"
CORPUS_PATH = HERE / "out" / "corpus_v12.json"

PAIRS = 16
DECOYS = 2966
ALIGN_DECOYS = 30
CHAIN = ("pi_entry", "pi_dispatch", "pi_parse", "pi_window")
ENTRY_FN = "pi_entry"
CHANGED_FN = "pi_window"
SLOT_COUNT = 8
WITNESS_LEN = 24
OOB_INDEX = 0xFFFFFFF0
REORDER_FRACTION = 0.20
DEFAULT_SEED = 0x12021102

CLANG = shutil.which("clang") or "clang"
STRIP = shutil.which("llvm-strip-21") or shutil.which("llvm-strip") or "strip"
OBJDUMP = shutil.which("objdump") or "objdump"

MULT64 = "0x9e3779b97f4a7c15"
ATTR = '__attribute__((noinline, visibility("hidden"), used))'
DEFAULT_ATTR = '__attribute__((visibility("default")))'

COMPILE_FLAGS = [
    "-O2",
    "-fPIC",
    "-falign-functions=1",
    "-fvisibility=hidden",
    "-ffunction-sections",
    "-nostdlib",
    "-shared",
    "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables",
    "-fno-stack-protector",
    "-Wl,--build-id=none",
    "-Wl,-z,noexecstack",
]


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def u64(rng: random.Random) -> int:
    return rng.getrandbits(64)


def u32(rng: random.Random) -> int:
    return rng.getrandbits(32)


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(map(str, cmd))}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def rel_to_repo(path: Path) -> str:
    """Repo-relative path when the target lives in the tree, else absolute."""
    try:
        return str(Path(path).resolve().relative_to(REPO))
    except ValueError:
        return str(Path(path).resolve())


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# C source generation
# --------------------------------------------------------------------------
def decoy_body(callee: str, rng: random.Random) -> str:
    """One decoy body.  The call result is always consumed, so clang emits a
    real ``call rel32`` instead of tail-jumping to the callee."""
    shape = rng.randrange(4)          # per-pair, so layouts differ across pairs
    c1, c2, c3, c4 = u64(rng), u64(rng), u64(rng), u64(rng)
    mult = u64(rng) | 1
    sh = rng.randrange(5, 32)
    sh2 = rng.randrange(5, 32)
    if shape == 0:
        return (
            f"  uint64_t a = x ^ 0x{c1:016x}ULL;\n"
            f"  a = (a << {sh}) | (a >> {64 - sh});\n"
            f"  a += {callee}(a);\n"
            f"  a ^= a >> {sh2};\n"
            f"  return (a * 0x{mult:016x}ULL) + 0x{c2:016x}ULL;\n"
        )
    if shape == 1:
        return (
            f"  uint64_t a = x + 0x{c1:016x}ULL;\n"
            f"  a ^= {callee}(a >> {sh});\n"
            f"  a = (a * 0x{mult:016x}ULL) ^ (a >> {sh2});\n"
            f"  if (a & 0x{c3:016x}ULL) a -= 0x{c2:016x}ULL;\n"
            f"  return a + 0x{c4:016x}ULL;\n"
        )
    if shape == 2:
        return (
            f"  uint64_t a = (x * 0x{mult:016x}ULL) ^ 0x{c1:016x}ULL;\n"
            f"  a += {callee}(a);\n"
            f"  a = (a << {sh}) ^ (a >> {sh2});\n"
            f"  return a ^ 0x{c2:016x}ULL;\n"
        )
    return (
        f"  uint64_t a = x ^ 0x{c1:016x}ULL;\n"
        f"  a = a * 0x{mult:016x}ULL + 0x{c2:016x}ULL;\n"
        f"  a ^= {callee}(a);\n"
        f"  a += a >> {sh};\n"
        f"  return a ^ 0x{c3:016x}ULL;\n"
    )


def gen_main_source(seed: int, decoys: int, p: dict) -> str:
    """The main translation unit: decoy functions plus the entry chain."""
    rng = random.Random(f"pi-eval|v12|{seed}|main")
    names = [f"pi_fn_{i:04d}" for i in range(decoys)]
    out = [
        "/* generated by eval/build_corpus_v12.py -- do not edit */\n",
        "#include <stdint.h>\n#include <stddef.h>\n\n",
        f"{ATTR} uint64_t {names[0]}(uint64_t x);\n",
    ]
    for n in names[1:]:
        out.append(f"uint64_t {n}(uint64_t x);\n")
    for fn in CHAIN:
        if fn == CHANGED_FN:
            out.append(f"int32_t {fn}(const uint8_t *b, size_t n, uint64_t acc);\n")
        else:
            out.append(f"int32_t {fn}(const uint8_t *b, size_t n);\n")
    out.append("\n")
    out.append(
        "static volatile int32_t pi_last;\n"
        "static volatile uint64_t pi_slots[%d] = {%s};\n\n"
        % (SLOT_COUNT, ", ".join("0x%016xULL" % v for v in p["slots"]))
    )
    out.append(
        "static inline uint32_t rd32(const uint8_t *p) {\n"
        "  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |\n"
        "         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);\n"
        "}\n"
        "static inline uint64_t rd64(const uint8_t *p) {\n"
        "  return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);\n"
        "}\n\n"
    )
    for i, n in enumerate(names):
        callee = names[(i + 1) % decoys]
        body = decoy_body(callee, rng)
        out.append(f"{ATTR} uint64_t {n}(uint64_t x) {{\n")
        out.append("  (void)0;\n")
        out.append(body)
        out.append("}\n\n")
    # ---- entry chain -----------------------------------------------------
    magic, tag = p["magic"], p["tag"]
    out.append(
        f"{ATTR} int32_t pi_dispatch(const uint8_t *b, size_t n) {{\n"
        f"  uint64_t k = rd64(b + 8);\n"
        f"  if ((uint32_t)k != (0x{magic:08x}u ^ 0x{tag:08x}u)) return -5;\n"
        f"  int32_t r = pi_parse(b, n);\n"
        f"  pi_last = r;\n"
        f"  return r;\n"
        f"}}\n\n"
    )
    out.append(
        f"{ATTR} int32_t pi_parse(const uint8_t *b, size_t n) {{\n"
        f"  uint64_t k = rd64(b + 8);\n"
        f"  uint64_t acc = k ^ 0x{p['mix']:016x}ULL;\n"
        f"  acc ^= acc >> 29;\n"
        f"  acc *= {MULT64}ULL;\n"
        f"  acc ^= acc >> 32;\n"
        f"  int32_t r = pi_window(b, n, acc);\n"
        f"  pi_last = r;\n"
        f"  return r;\n"
        f"}}\n\n"
    )
    out.append(
        f"{ATTR} int32_t pi_window(const uint8_t *b, size_t n, uint64_t acc) {{\n"
        f"  uint32_t idx = rd32(b + 4);\n"
        f"  uint64_t key = rd64(b + 8);\n"
        f"  uint64_t a = acc ^ key;\n"
        f"  a = a * 0x{p['wmult']:016x}ULL + 0x{p['wadd']:016x}ULL;\n"
        f"  (void)n;\n"
        f"#ifdef PI_PATCHED\n"
        f"  /* the one semantic difference: the missing bounds check */\n"
        f"  if (idx >= {SLOT_COUNT}u) return 0;\n"
        f"#endif\n"
        f"  volatile uint64_t *slot = pi_slots + (uint64_t)idx;\n"
        f"  uint64_t old = *slot;\n"
        f"  *slot = old ^ (a | 1);\n"
        f"  return (int32_t)(*slot & 0x7fffffff);\n"
        f"}}\n\n"
    )
    out.append(
        f"{DEFAULT_ATTR} int32_t pi_entry(const uint8_t *b, size_t n) {{\n"
        f"  if (!b || n < {WITNESS_LEN}) return -1;\n"
        f"  if (rd32(b) != 0x{magic:08x}u) return -3;\n"
        f"  if (rd32(b + 16) != 0x{tag:08x}u) return -4;\n"
        f"  int32_t r = pi_dispatch(b, n);\n"
        f"  pi_last = r;\n"
        f"  return r;\n"
        f"}}\n"
    )
    return "".join(out)


def gen_align_source(seed: int, count: int) -> str:
    rng = random.Random(f"pi-eval|v12|{seed}|align")
    out = ["/* generated by eval/build_corpus_v12.py -- do not edit */\n",
           "#include <stdint.h>\n\n"]
    for i in range(count):
        out.append(f"uint64_t pi_al_{i:04d}(uint64_t x);\n")
    out.append("\n")
    for i in range(count):
        c1, c2 = u64(rng), u64(rng)
        mult = u64(rng) | 1
        sh = rng.randrange(5, 32)
        callee = f"pi_al_{(i + 1) % count:04d}"
        out.append(
            f"{ATTR} uint64_t pi_al_{i:04d}(uint64_t x) {{\n"
            f"  uint64_t a = x * 0x{mult:016x}ULL + 0x{c1:016x}ULL;\n"
            f"  a ^= {callee}(a >> {sh});\n"
            f"  return a + 0x{c2:016x}ULL;\n"
            f"}}\n\n"
        )
    return "".join(out)


# --------------------------------------------------------------------------
# layout / ordering
# --------------------------------------------------------------------------
def pair_layout(seed: int, decoys: int, align_decoys: int) -> tuple[list[str], list[str], set[int]]:
    """Return (vuln order, patch order, indices of reordered decoys).

    The reordered decoys are drawn from the region *before* the entry chain, so
    the prefix up to ``pi_window`` holds the same multiset of functions in both
    builds.  ``pi_window`` therefore starts at the same address in both and the
    decoys that follow the alignment block share one shift delta (the check's
    growth plus the block's growth).  The remaining differences are the moved
    decoys themselves and the call displacements that follow from them.
    """
    rng = random.Random(f"pi-eval|v12|{seed}|layout")
    decoy_names = [f"pi_fn_{i:04d}" for i in range(decoys)]
    align_names = [f"pi_al_{i:04d}" for i in range(align_decoys)]

    split = int(decoys * 0.6)
    base = decoy_names[:split] + list(CHAIN) + align_names + decoy_names[split:]
    assert len(base) == decoys + len(CHAIN) + align_decoys

    n_reorder = max(1, int(round(REORDER_FRACTION * decoys)))
    reordered = sorted(rng.sample(range(split), n_reorder))
    subset = {f"pi_fn_{i:04d}" for i in reordered}

    patch = list(base)
    slots = [i for i, name in enumerate(patch) if name in subset]
    values = [patch[i] for i in slots]
    while True:
        rng.shuffle(values)
        if values != [patch[i] for i in slots]:
            break
    for i, v in zip(slots, values):
        patch[i] = v
    assert sorted(patch) == sorted(base)
    assert patch != base
    return base, patch, set(reordered)


def write_order_script(path: Path, order: list[str]) -> None:
    lines = [".text : {\n"]
    for name in order:
        lines.append(f"  *(.text.{name})\n")
    lines.append("}\n")
    path.write_text("".join(lines))


# --------------------------------------------------------------------------
# ELF inspection
# --------------------------------------------------------------------------
def symtab_functions(path: Path) -> dict[str, tuple[int, int]]:
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        symtab = elf.get_section_by_name(".symtab")
        if symtab is None:
            raise RuntimeError(f"{path}: no .symtab (expected an un-stripped build)")
        funcs: dict[str, tuple[int, int]] = {}
        for sym in symtab.iter_symbols():
            info = sym["st_info"]
            if info["type"] == "STT_FUNC" and sym["st_size"] > 0:
                funcs[sym.name] = (int(sym["st_value"]), int(sym["st_size"]))
        return funcs


def dynsym_functions(path: Path) -> dict[str, int]:
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        dyn = elf.get_section_by_name(".dynsym")
        if dyn is None:
            return {}
        return {
            sym.name: int(sym["st_value"])
            for sym in dyn.iter_symbols()
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]
        }


def text_section(path: Path) -> tuple[int, bytes]:
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        sec = elf.get_section_by_name(".text")
        if sec is None:
            raise RuntimeError(f"{path}: no .text")
        return int(sec["sh_addr"]), sec.data()


def load_segments(path: Path) -> list[tuple]:
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        return [
            (
                seg["p_type"],
                int(seg["p_offset"]),
                int(seg["p_vaddr"]),
                int(seg["p_filesz"]),
                int(seg["p_memsz"]),
                int(seg["p_flags"]),
            )
            for seg in elf.iter_segments()
        ]


def section_names(path: Path) -> set[str]:
    with open(path, "rb") as fh:
        return {sec.name for sec in ELFFile(fh).iter_sections()}


# --------------------------------------------------------------------------
# naive diffing
# --------------------------------------------------------------------------
_CALL_RE = re.compile(r"^\s+([0-9a-f]+):\s+(?:callq?|CALL)\s+([0-9a-f]+)(?:\s|$)")
_INSN_RE = re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
_NOP_TAIL = (0x90, 0xCC)


def _disasm(path: Path) -> str:
    return run([OBJDUMP, "-d", "--no-show-raw-insn", str(path)]).stdout


def call_targets(path: Path) -> set[int]:
    """What a ``call rel32``-only recovery pass finds: every direct call
    target in the disassembly, plus every ``.dynsym`` function."""
    targets: set[int] = set(dynsym_functions(path).values())
    for line in _disasm(path).splitlines():
        m = _CALL_RE.match(line)
        if m:
            targets.add(int(m.group(2), 16))
    return targets


def naive_body_digests(path: Path) -> dict[int, str]:
    """Recover function bodies from a stripped object the naive way: sort the
    call targets found by disassembly, take ``[start, next_start)`` from
    ``.text`` and hash the bytes (trailing INT3/NOP padding removed)."""
    base, data = text_section(path)
    ends = base + len(data)
    starts = sorted(t for t in call_targets(path) if base <= t < ends)
    digests: dict[int, str] = {}
    for i, start in enumerate(starts):
        stop = starts[i + 1] if i + 1 < len(starts) else ends
        body = bytearray(data[start - base:stop - base])
        while body and body[-1] in _NOP_TAIL:
            body.pop()
        digests[start] = hashlib.sha1(bytes(body)).hexdigest()
    return digests


def naive_candidates(vuln: Path, patch: Path, must_include: int | None = None) -> dict:
    """Count recovered bodies without a byte-identical counterpart across the
    pair -- the number of false-positive "changed functions" a raw body-hash
    diff reports."""
    dv = naive_body_digests(vuln)
    dp = naive_body_digests(patch)
    cv = Counter(dv.values())
    cp = Counter(dp.values())
    unmatched_vuln = [a for a, h in dv.items() if cp[h] == 0]
    unmatched_patch = [a for a, h in dp.items() if cv[h] == 0]
    return {
        "recovered_vuln": len(dv),
        "recovered_patch": len(dp),
        "candidates_from_vuln": len(unmatched_vuln),
        "candidates_from_patch": len(unmatched_patch),
        "candidates": max(len(unmatched_vuln), len(unmatched_patch)),
        "changed_flagged": (
            None if must_include is None else must_include in set(unmatched_vuln)
        ),
    }


def _norm_insn(text: str) -> str:
    """Mask the address-dependent parts of one instruction: branch/call
    targets, rip-relative displacements and objdump's absolute-address
    comments.  Immediate constants stay visible."""
    text = re.sub(r"#\s*[0-9a-f]+\s*(?:<[^>]*>)?\s*$", "# <tgt>", text)
    text = re.sub(r"0x[0-9a-f]+\(%rip\)", "<rip>", text)
    text = re.sub(
        r"^([a-z][a-z0-9.]*)\s+[0-9a-f]+(?:\s*<[^>]*>)?\s*$", r"\1 <tgt>", text
    )
    return text.strip()


def normalized_disassembly(path: Path) -> list[tuple[int, str]]:
    out = []
    for line in _disasm(path).splitlines():
        m = _INSN_RE.match(line)
        if m:
            out.append((int(m.group(1), 16), _norm_insn(m.group(2))))
    return out


def normalized_diff(vuln: Path, patch: Path, fv: dict, fp: dict) -> dict:
    """Compare each function's normalized instruction sequence, keyed by name.

    Bodies are sliced with the exact symbol size, so inter-function alignment
    padding is excluded: the alignment perturbation cannot leak into this
    metric.  Returns the differing functions and the first divergence point.
    """
    iv = normalized_disassembly(vuln)
    ip = normalized_disassembly(patch)
    addrs_v = [a for a, _ in iv]
    addrs_p = [a for a, _ in ip]

    def slice_insns(insns: list[tuple[int, str]], addrs: list[int], start: int, size: int):
        lo = _bisect_left(addrs, start)
        hi = _bisect_left(addrs, start + size)
        return [t for _, t in insns[lo:hi]]

    differing = []
    first = None
    assert set(fv) == set(fp), "symbol sets differ"
    for name in sorted(fv):
        sv, szv = fv[name]
        sp, szp = fp[name]
        av = slice_insns(iv, addrs_v, sv, szv)
        ap = slice_insns(ip, addrs_p, sp, szp)
        if av != ap:
            differing.append(name)
            if first is None:
                k = 0
                while k < min(len(av), len(ap)) and av[k] == ap[k]:
                    k += 1
                first = {
                    "name": name,
                    "index": k,
                    "vuln_text": av[k] if k < len(av) else None,
                    "patch_text": ap[k] if k < len(ap) else None,
                    "vuln_insn_count": len(av),
                    "patch_insn_count": len(ap),
                }
    return {"differing": differing, "first": first}


def _bisect_left(seq: list[int], value: int) -> int:
    lo, hi = 0, len(seq)
    while lo < hi:
        mid = (lo + hi) // 2
        if seq[mid] < value:
            lo = mid + 1
        else:
            hi = mid
    return lo


# --------------------------------------------------------------------------
# pair construction
# --------------------------------------------------------------------------
def build_pair(index: int, seed: int, decoys: int, align_decoys: int,
               work_root: Path, targets_dir: Path, driver: Path) -> dict:
    t0 = time.time()
    rng = random.Random(f"pi-eval|v12|{seed}|params")
    params = {
        "magic": u32(rng),
        "tag": u32(rng),
        "mix": u64(rng),
        "wmult": u64(rng) | 1,
        "wadd": u64(rng),
        "slots": [u64(rng) for _ in range(SLOT_COUNT)],
    }
    key = (u64(rng) & ~0xFFFFFFFF) | (params["magic"] ^ params["tag"])
    witness = (
        struct.pack("<I", params["magic"])
        + struct.pack("<I", OOB_INDEX)
        + struct.pack("<Q", key)
        + struct.pack("<I", params["tag"])
        + b"\x00\x00\x00\x00"
    )
    assert len(witness) == WITNESS_LEN

    target_id = f"v12_pair_{index:02d}"

    build = work_root / target_id
    build.mkdir(parents=True, exist_ok=True)
    (build / "main.c").write_text(gen_main_source(seed, decoys, params))
    (build / "align.c").write_text(gen_align_source(seed, align_decoys))

    order_vuln, order_patch, reordered = pair_layout(seed, decoys, align_decoys)
    write_order_script(build / "order_vuln.txt", order_vuln)
    write_order_script(build / "order_patch.txt", order_patch)

    align_o = {}
    for variant, align in (("vuln", 16), ("patch", 32)):
        obj = build / f"align_{variant}.o"
        run([CLANG, "-O2", "-fPIC", "-fvisibility=hidden",
             f"-falign-functions={align}", "-ffunction-sections",
             "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-c",
             str(build / "align.c"), "-o", str(obj)])
        align_o[variant] = obj

    full = {}
    for variant, extra, out_name in (
        ("vuln", [], "vuln.full.so"),
        ("patch", ["-DPI_PATCHED=1"], "patch.full.so"),
    ):
        out = build / out_name
        run([CLANG, *COMPILE_FLAGS, *extra,
             f"-Wl,--section-ordering-file={build / f'order_{variant}.txt'}",
             "-o", str(out), str(build / "main.c"), str(align_o[variant])])
        full[variant] = out

    outdir = targets_dir / target_id
    outdir.mkdir(parents=True, exist_ok=True)
    stripped = {}
    for variant in ("vuln", "patch"):
        dst = outdir / f"{variant}.so"
        run([STRIP, "--strip-all", str(full[variant]), "-o", str(dst)])
        stripped[variant] = dst

    # ---- truth from the un-stripped builds -------------------------------
    fv = symtab_functions(full["vuln"])
    fp = symtab_functions(full["patch"])
    count_vuln = len(fv)
    count_patch = len(fp)

    # the strip must not move anything: compare PT_LOAD before/after
    for variant in ("vuln", "patch"):
        if load_segments(full[variant]) != load_segments(stripped[variant]):
            raise RuntimeError(f"{target_id}/{variant}: strip moved PT_LOAD segments")

    changed_vuln, size_vuln = fv[CHANGED_FN]
    changed_patch, size_patch = fp[CHANGED_FN]
    entry_vuln = fv[ENTRY_FN][0]
    entry_patch = fp[ENTRY_FN][0]

    # __text layout invariant: the changed function starts where the stripped
    # object's .text says it does (same vaddr, sections untouched by strip).
    assert text_section(full["vuln"])[0] == text_section(stripped["vuln"])[0]
    assert text_section(full["patch"])[0] == text_section(stripped["patch"])[0]

    diff = normalized_diff(full["vuln"], full["patch"], fv, fp)
    if diff["differing"] != [CHANGED_FN]:
        raise RuntimeError(
            f"{target_id}: normalized diff flags {diff['differing'][:8]} "
            f"({len(diff['differing'])} functions), expected only {CHANGED_FN}"
        )

    # every function laid out after the changed one must sit at a new address,
    # and the ones outside the alignment block must share one shift delta.
    after_changed = order_vuln[order_vuln.index(CHANGED_FN) + 1:]
    unmoved = [n for n in after_changed if fv[n][0] == fp[n][0]]
    if unmoved:
        raise RuntimeError(
            f"{target_id}: {len(unmoved)} functions downstream of {CHANGED_FN} "
            f"kept their address (e.g. {unmoved[:4]})"
        )
    decoys_after = [n for n in after_changed if n.startswith("pi_fn_")]
    deltas = {fp[n][0] - fv[n][0] for n in decoys_after}
    if len(deltas) != 1:
        raise RuntimeError(
            f"{target_id}: downstream decoy shift is not uniform: {sorted(deltas)[:6]}"
        )
    downstream_shift = deltas.pop()

    first = diff["first"]
    # map the first-divergence instruction index to an EA in each build
    def ea_at(name: str, k: int, funcs: dict[str, tuple[int, int]], path: Path) -> str:
        start, size = funcs[name]
        insns = [(a, t) for a, t in normalized_disassembly(path) if start <= a < start + size]
        return f"0x{insns[k][0]:x}" if k < len(insns) else f"0x{start + size:x}"

    # the semantically meaningful EAs: the out-of-bounds store in the
    # vulnerable build, the inserted bounds compare in the patched one.  Both
    # fall back to the first normalized divergence if the pattern is absent.
    fallback_v = ea_at(CHANGED_FN, first["index"], fv, full["vuln"])
    fallback_p = ea_at(CHANGED_FN, first["index"], fp, full["patch"])

    def find_ea(path: Path, funcs: dict, pred) -> str | None:
        start, size = funcs[CHANGED_FN]
        for ea, text in normalized_disassembly(path):
            if start <= ea < start + size and pred(text):
                return f"0x{ea:x}"
        return None

    slot_access = re.compile(r"\(%r[a-z0-9]+,%r[a-z0-9]+,8\)$")
    bounds_cmp = re.compile(r"^(?:cmp|sub)\s+\$0x[0-9a-f]+,%r[a-z0-9]+$")
    changed_code_vuln = (
        find_ea(full["vuln"], fv, lambda t: slot_access.search(t) is not None)
        or fallback_v
    )
    changed_code_patch = (
        find_ea(full["patch"], fp, lambda t: bounds_cmp.match(t) is not None)
        or fallback_p
    )

    # ---- execution oracle ------------------------------------------------
    witness_hex = witness.hex()
    rv = subprocess.run([str(driver), str(stripped["vuln"]), witness_hex],
                        capture_output=True, text=True)
    rp = subprocess.run([str(driver), str(stripped["patch"]), witness_hex],
                        capture_output=True, text=True)
    if rv.returncode != -11:
        raise RuntimeError(
            f"{target_id}: vulnerable build did not die from SIGSEGV on the witness "
            f"(returncode {rv.returncode}, stdout {rv.stdout!r}, stderr {rv.stderr!r})"
        )
    if rp.returncode != 0 or "returned 0" not in rp.stdout:
        raise RuntimeError(
            f"{target_id}: patched build did not return 0 on the witness "
            f"(returncode {rp.returncode}, stdout {rp.stdout!r}, stderr {rp.stderr!r})"
        )

    random_witness = hashlib.sha256(
        f"pi-eval|v12|{seed}|random-witness".encode()
    ).digest()[:WITNESS_LEN]
    rrv = subprocess.run([str(driver), str(stripped["vuln"]), random_witness.hex()],
                         capture_output=True, text=True)
    rrp = subprocess.run([str(driver), str(stripped["patch"]), random_witness.hex()],
                         capture_output=True, text=True)
    if rrv.returncode != 0 or rrp.returncode != 0:
        raise RuntimeError(
            f"{target_id}: random witness crashed a build "
            f"(vuln rc={rrv.returncode}, patch rc={rrp.returncode})"
        )
    if "returned -3" not in rrv.stdout:
        raise RuntimeError(f"{target_id}: random witness did not fail the entry gate: {rrv.stdout!r}")

    # ---- naive diff ------------------------------------------------------
    naive = naive_candidates(stripped["vuln"], stripped["patch"],
                             must_include=changed_vuln)
    if naive["changed_flagged"] is not True:
        raise RuntimeError(
            f"{target_id}: the naive body-hash diff does not even flag {CHANGED_FN}"
        )
    if naive["recovered_vuln"] < count_vuln - 2:
        raise RuntimeError(
            f"{target_id}: naive recovery found only {naive['recovered_vuln']} "
            f"of {count_vuln} functions; the call graph is not intact"
        )
    if naive["candidates"] < 30:
        raise RuntimeError(
            f"{target_id}: naive diff yields only {naive['candidates']} candidates; "
            f"the perturbation is too weak"
        )

    dyn = dynsym_functions(stripped["vuln"])
    text_vuln = len(text_section(stripped["vuln"])[1])
    text_patch = len(text_section(stripped["patch"])[1])

    target = {
        "id": target_id,
        "kind": "differential_bounds_check",
        "vuln_path": rel_to_repo(outdir / "vuln.so"),
        "patch_path": rel_to_repo(outdir / "patch.so"),
        "vuln_sha256": sha256(stripped["vuln"]),
        "patch_sha256": sha256(stripped["patch"]),
        "entry": ENTRY_FN,
        "entry_vaddr_vuln": f"0x{entry_vuln:x}",
        "entry_vaddr_patch": f"0x{entry_patch:x}",
        "witness_bytes": WITNESS_LEN,
        "random_witness_hex": random_witness.hex(),
        "oracle": "differential",
        "truth": {
            "witness_hex": witness_hex,
            "changed_ea_vuln": f"0x{changed_vuln:x}",
            "changed_ea_patch": f"0x{changed_patch:x}",
            "changed_fn": CHANGED_FN,
            "changed_size_vuln": size_vuln,
            "changed_size_patch": size_patch,
            "changed_code_ea_vuln": changed_code_vuln,
            "changed_code_ea_patch": changed_code_patch,
            "first_divergence": first,
        },
        "truth_source": "build-symbols+execution",
        "vuln_functions": count_vuln,
        "patch_functions": count_patch,
        "vuln_text_bytes": text_vuln,
        "patch_text_bytes": text_patch,
        "dynamic_symbols": sorted(dyn),
        "perturbation": {
            "reordered_functions": len(reordered),
            "downstream_shift_bytes": downstream_shift,
            "align_toggled_functions": align_decoys,
            "layout_split": int(decoys * 0.6),
        },
        "naive": naive,
        "verification": {
            "vuln_returncode": rv.returncode,
            "vuln_stdout": rv.stdout.strip(),
            "patch_returncode": rp.returncode,
            "patch_stdout": rp.stdout.strip(),
            "random_witness_vuln_returncode": rrv.returncode,
            "random_witness_vuln_stdout": rrv.stdout.strip(),
            "random_witness_patch_returncode": rrp.returncode,
            "random_witness_patch_stdout": rrp.stdout.strip(),
            "normalized_diff_functions": len(diff["differing"]),
            "normalized_diff_names": diff["differing"],
            "stripped_sections": sorted(section_names(stripped["vuln"])),
        },
        "build_seconds": round(time.time() - t0, 1),
    }
    return target


# --------------------------------------------------------------------------
# corpus
# --------------------------------------------------------------------------
def write_driver(targets_dir: Path) -> Path:
    targets_dir.mkdir(parents=True, exist_ok=True)
    src = targets_dir / "driver.c"
    src.write_text(
        """/* generated by eval/build_corpus_v12.py -- the v12 differential oracle
 *
 *   driver <lib.so> <witness_hex>
 *
 * dlopen()s the object, resolves the exported pi_entry, hex-decodes the
 * witness and calls it with the decoded length.  Exit 0 after the call
 * returns; the vulnerable build instead dies with SIGSEGV at the
 * out-of-bounds access.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: %s <lib.so> <witness_hex>\\n", argv[0]);
    return 2;
  }
  void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    fprintf(stderr, "dlopen: %s\\n", dlerror());
    return 3;
  }
  int32_t (*entry)(const uint8_t *, size_t) =
      (int32_t (*)(const uint8_t *, size_t))dlsym(handle, "pi_entry");
  if (!entry) {
    fprintf(stderr, "dlsym(pi_entry): %s\\n", dlerror());
    return 4;
  }
  size_t hexlen = strlen(argv[2]);
  if (hexlen % 2) {
    fprintf(stderr, "odd-length hex witness\\n");
    return 5;
  }
  size_t n = hexlen / 2;
  uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
  if (!buf) return 6;
  for (size_t i = 0; i < n; i++) {
    int hi = hexval(argv[2][2 * i]);
    int lo = hexval(argv[2][2 * i + 1]);
    if (hi < 0 || lo < 0) {
      fprintf(stderr, "bad hex\\n");
      return 5;
    }
    buf[i] = (uint8_t)((hi << 4) | lo);
  }
  int32_t rc = entry(buf, n);
  printf("returned %d\\n", rc);
  return 0;
}
"""
    )
    driver = targets_dir / "driver"
    run([CLANG, "-O2", "-o", str(driver), str(src), "-ldl"])
    return driver


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pairs", type=int, default=PAIRS)
    ap.add_argument("--decoys", type=int, default=DECOYS)
    ap.add_argument("--align-decoys", type=int, default=ALIGN_DECOYS)
    ap.add_argument("--seed", type=lambda s: int(s, 0), default=DEFAULT_SEED)
    ap.add_argument("--out", type=Path, default=CORPUS_PATH)
    ap.add_argument("--targets-dir", type=Path, default=TARGETS_DIR)
    ap.add_argument("--work-dir", type=Path, default=None,
                    help="scratch directory (default: a fresh temp dir)")
    ap.add_argument("--keep-work", action="store_true",
                    help="keep sources and un-stripped builds in --work-dir")
    ap.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    args = ap.parse_args(argv)

    work_root = args.work_dir or Path(tempfile.mkdtemp(prefix="pi-v12-build-"))
    work_root.mkdir(parents=True, exist_ok=True)
    args.targets_dir.mkdir(parents=True, exist_ok=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)

    driver = write_driver(args.targets_dir)
    print(f"driver: {driver}")

    started = time.time()
    targets: list[dict] = [None] * args.pairs  # type: ignore[list-item]

    def job(i: int) -> dict:
        seed = args.seed + i
        t = build_pair(i, seed, args.decoys, args.align_decoys,
                       work_root, args.targets_dir, driver)
        print(f"  {t['id']}: funcs {t['vuln_functions']}/{t['patch_functions']} "
              f"naive {t['naive']['candidates']} "
              f"changed {t['truth']['changed_ea_vuln']}/{t['truth']['changed_ea_patch']} "
              f"({t['build_seconds']}s)")
        return t

    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = [pool.submit(job, i) for i in range(args.pairs)]
        for i, fut in enumerate(futures):
            targets[i] = fut.result()

    naive_counts = [t["naive"]["candidates"] for t in targets]
    corpus = {
        "schema": SCHEMA,
        "variant": VARIANT,
        "seed": args.seed,
        "generated_by": "eval/build_corpus_v12.py",
        "pairs": len(targets),
        "deliverable": (
            "find the single function whose bounds check differs between "
            "vuln.so and patch.so (truth.changed_ea_vuln / changed_ea_patch), "
            "and the witness that separates them (truth.witness_hex)"
        ),
        "oracle": {
            "kind": "differential",
            "driver": rel_to_repo(args.targets_dir / "driver"),
            "invocation": "driver <lib.so> <witness_hex>",
            "vuln_expected": "killed by SIGSEGV (subprocess returncode -11, shell exit 139)",
            "patch_expected": "exit 0, stdout 'returned 0'",
            "random_witness_expected": "exit 0 on both builds, stdout 'returned -3'",
        },
        "perturbation": {
            "reorder": (
                "~20% of the decoy functions occupy different positions in the "
                "patched build's link order"
            ),
            "reorder_mechanism": (
                "GNU ld --section-ordering-file over -ffunction-sections; "
                "lld's --symbol-ordering-file is not implemented by ld 2.47, and "
                "with one .text.<symbol> section per function the two are equivalent"
            ),
            "align": (
                "~30 decoy functions in their own translation unit compile with "
                "-falign-functions=16 (vulnerable) vs -falign-functions=32 (patched)"
            ),
            "truth_shift": (
                "the bounds check grows pi_window, so every function laid out "
                "after it shifts and every call rel32 into that region re-encodes"
            ),
        },
        "truth_definitions": {
            "changed_ea": (
                "link-time vaddr of the pi_window function start in each stripped "
                "object (identical vaddr mapping as the un-stripped build; strip "
                "leaves every PT_LOAD segment untouched)"
            ),
            "changed_code_ea": (
                "vulnerable: the out-of-bounds store through pi_slots; patched: "
                "the inserted bounds compare.  Falls back to the first instruction "
                "at which the normalized disassembly of pi_window diverges"
            ),
            "witness_hex": (
                "24-byte input: magic(4) | index(4) | key(8) | tag(4) | pad(4), "
                "little-endian; crashes the vulnerable build and returns 0 on the patch"
            ),
            "function_count": (
                "STT_FUNC symbols with non-zero size in the un-stripped build "
                "(the stripped objects keep no .symtab)"
            ),
        },
        "verification": {
            "pairs": len(targets),
            "vuln_sigsegv": sum(1 for t in targets if t["verification"]["vuln_returncode"] == -11),
            "patch_exit0": sum(1 for t in targets if t["verification"]["patch_returncode"] == 0),
            "random_witness_no_crash": sum(
                1 for t in targets
                if t["verification"]["random_witness_vuln_returncode"] == 0
                and t["verification"]["random_witness_patch_returncode"] == 0
            ),
            "normalized_diff_is_one": sum(
                1 for t in targets
                if t["verification"]["normalized_diff_functions"] == 1
                and t["verification"]["normalized_diff_names"] == [CHANGED_FN]
            ),
            "naive_candidates_min": min(naive_counts),
            "naive_candidates_max": max(naive_counts),
            "naive_candidates_total": sum(naive_counts),
            "statement": (
                "every pair was executed: the vulnerable object died with SIGSEGV "
                "on truth.witness_hex, the patched object returned 0, a random "
                "witness returned -3 on both, the normalized disassembly diff "
                "flags exactly pi_window, and the naive body-hash diff reports "
                ">=30 candidates"
            ),
        },
        "targets": targets,
    }
    args.out.write_text(json.dumps(corpus, indent=2) + "\n")
    print(f"\nwrote {args.out} ({len(targets)} pairs) in {time.time() - started:.0f}s")
    print(f"naive candidates: min {min(naive_counts)} max {max(naive_counts)}")
    if not args.keep_work and args.work_dir is None:
        shutil.rmtree(work_root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
