#!/usr/bin/env python3
"""Build the PI counterfactual corpus: an oracle ELF vs its stripped model-facing twin.

For every target source (``eval/targets/*.c``) and every seed (1..``--seeds``)
this script

  1. compiles an *oracle* ELF with debug info and a seeded perturbation: the
     ``.text`` base is shifted with ``-Wl,--section-start``, the gate constants
     arrive as ``-D`` values that the source stores in ``.rodata``, and random
     alignment padding shifts the function layout;
  2. copies the oracle and runs ``llvm-strip --strip-all`` on the copy, which
     becomes the *model-facing* ELF, then asserts the PT_LOAD invariant between
     the two files (:func:`check_pt_load_invariant`) and aborts loudly when it
     does not hold;
  3. derives the per-target ground truth:
       * T1 -- ``GATE_PARAMS`` (read back out of DWARF) maps declaration order
         to ``argN``; ``GATE_TAINT`` names the real sources, every remaining
         parameter is a decoy that the entry body never reads;
       * C1 -- the faulting *store* (``*(volatile int *)0x10 = 1``) and the
         *call* that reached it, both resolved through the oracle's DWARF line
         program (``llvm-dwarfdump --debug-line``, cross-checked with
         ``llvm-addr2line``) and the caller's xref, then cross-checked against
         IDA's analysis of the stripped twin and against the real crash;
       * G1 -- a satisfying witness and the gate branch it takes;
  4. runs the model and the oracle on the witness (both must die with SIGSEGV),
     runs them on a near-miss (both must report ``gate=not_taken``), and emits a
     real ``crash.casrep`` per target with ``casr-gdb`` from the *model* binary
     so that downstream ``pi_ida.crash.normalize`` can attribute the frames;
  5. writes ``<out>/corpus.json`` (override with ``--corpus``) in schema
     ``pi.eval.corpus/2``.

Three target layouts are supported, selected with ``--variant``:

``v2`` (default, sources in ``eval/targets/*.c``)
    The entry function ``gated`` *is* the gate: the transform, the constant
    comparison and the crash store all sit in its own body.

``v3`` (sources in ``eval/targets/v3/*.c``, ``decompile_scope: entry``)
    The gate algebra (transform + constant comparison + crash store) lives in a
    helper, ``pi_gate_core``, which the entry function calls; the entry's body
    is a pure forwarder with no gate algebra at all.  The builder asserts that
    source-level split (:func:`check_algebra_split`), takes the gate branch and
    the crash store from the *helper's* extent, and records the call that
    reached the fault as the entry's call to its helper (frames[1]) --
    so that a decompiler view scoped to the entry cannot answer G1 without
    following the call.

``v7`` (sources in ``eval/targets/v7/``, ``decompile_scope: entry``)
    Twelve stripped ``-O2 -fPIC`` *shared objects*.  Each contains a utility
    translation unit with 208 non-inlinable decoy functions, so linear
    disassembly is noisy and only the call graph exposes the chain
    ``gated -> pi_dispatch -> pi_parse -> pi_verify -> pi_gate_core``.  The gate
    is a *simultaneous* (non-triangular) system over the two 64-bit words read
    little-endian from 16 input bytes,
    ``A = ((a + rotl64(b, 7)) & M) ^ K1`` and
    ``B = ((b + rotl64(a, 11)) & M) ^ K2``, taken when ``A == GATE_A`` and
    ``B == GATE_B`` and ``n >= 16``.  Both constants are derived from a chosen
    witness, so the builder never inverts the system, and the static solver
    (``pi_ida.constr.solve``) recovers a witness from the single gate branch.  The
    objects are linked ``-nostdlib`` with a hidden ``_start``; they have no
    PT_INTERP, no DT_NEEDED and no relocations, so a stripped model is both
    dlopen-able and directly executable by the kernel (static-PIE path).  The
    entry symbol is hidden from ``.dynsym`` and ``strip --strip-all`` removes
    ``.symtab``.

``v4`` (sources in ``eval/targets/v4/*.c``, ``decompile_scope: entry``)
    Same entry/helper split and the same truth schema as ``v3``, but the gate is
    the 64-bit solve-grade chain of ``u64_xorshift_mul_rot``
    (``rotl64(((w ^ (w >> 7)) * K1 + K2) ^ (w << 11), 13) ^ K3``), built for two
    call shapes (direct forwarder, forwarder through a function pointer) x six
    seeds (:data:`VARIANT_SEEDS`).  These gates are never inverted here:
    ``perturb`` picks the witness first and *derives* ``GATE_CONST`` from it
    (:data:`WITNESS_FIRST`), so a satisfying witness exists by construction
    while a model without a solver has no algebraic shortcut to one.  The chain
    is also the one the repository's static solver (``pi_ida.constr.solve``,
    exposed as ``ida_solve``) decides in about a second, so a solver-equipped arm
    can reach G1 and a solver-less one cannot.

Only the Python standard library is used.  Required external tools: ``clang``,
``llvm-strip``, ``llvm-dwarfdump``, ``llvm-addr2line``, ``objdump``,
``readelf`` and ``casr-gdb`` (plus ``gdb``).  The IDA cross-check additionally
needs the repository's ``server/`` package and idalib; pass ``--no-ida`` to skip
it (the truth is still derived, just without the independent read-back).

Usage::

    python eval/build_corpus.py --seeds 4 --out eval/out
    python eval/build_corpus.py --variant v3 --out eval/out/v3 \\
        --corpus eval/out/corpus_v3.json
    python eval/build_corpus.py --variant v4 --out eval/out/v4 \\
        --corpus eval/out/corpus_v4.json
"""
from __future__ import annotations

import argparse
import bisect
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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
TARGETS_DIR = HERE / "targets"
#: Target layout -> source directory.  ``v2`` keeps the gate inside the entry
#: function; ``v3``/``v4``/``v6`` move the gate algebra into ``HELPER``, which the
#: entry calls, and pin the corpus to entry-scoped decompilation (``v4``
#: upgrades the gate algebra to a 64-bit chain, ``v6`` to a *coupled* two-word
#: transform over a 16-byte witness).
VARIANTS = {
    "v2": TARGETS_DIR,
    "v3": TARGETS_DIR / "v3",
    "v4": TARGETS_DIR / "v4",
    "v6": TARGETS_DIR / "v6",
    "v7": TARGETS_DIR / "v7",
}
#: Layouts whose gate algebra sits in ``HELPER`` instead of in the entry body.
SPLIT_VARIANTS = ("v3", "v4", "v6")
DEFAULT_VARIANT = "v2"
DEFAULT_OUT = HERE / "out"
IDALIB_PYTHON = "/opt/ida-pro-9.4/idalib/python"

SCHEMA = "pi.eval.corpus/2"
FUNCTION = "gated"
#: Gate helper of the ``v3`` layout: holds the transform, the constant
#: comparison and the crash store.  Its parameter list is exactly the taint
#: sources, so the entry's decoy is never forwarded to it.
HELPER = "pi_gate_core"
#: ``v3`` only: the corpus tells consumers which function a decompilation must
#: be scoped to.
DECOMPILE_SCOPE = "entry"
TAKEN_LINE = "gate=taken"
NOT_TAKEN_LINE = "gate=not_taken"
NOT_TAKEN_RC = 43
SIGSEGV_RC = -11
WITNESS_BYTES = 8
DEFAULT_SEEDS = 4
#: Per-layout seed default.  ``v4``/``v6`` have two call shapes (direct
#: forwarder and forwarder through a function pointer) and are built for six
#: seeds each, so the twelve-target corpus needs no flags beyond the variant.
VARIANT_SEEDS = {"v4": 6, "v6": 6, "v7": 12}

#: The gate's taken path stores into this unmapped address, so a satisfying
#: witness segfaults deterministically.  Markers in the target sources let the
#: builder find the crash statement and the executed call site by line.
CRASH_ADDR = 0x10
CRASH_MARKER = "PI_CRASH_SITE"
#: ``v3``: the entry's call to its helper -- the call whose frame the crash
#: unwinds into, i.e. the corpus' recorded call site.
CALL_MARKER = "PI_CALL_SITE"
#: ``v3``: the caller's call into the entry function, recorded for the
#: two-level-chain assertion (frames[2]) but not part of the truth.
ENTRY_CALL_MARKER = "PI_ENTRY_CALL_SITE"

PT_LOAD = 1
PF_X = 0x1

#: Fields of the ELF header.  ``llvm-strip`` necessarily rewrites the section
#: table bookkeeping (it deletes sections, so the table shrinks and moves);
#: those three fields are the only header bytes allowed to differ.
ELF64_HEADER = (
    ("e_ident", 0x00, 16),
    ("e_type", 0x10, 2),
    ("e_machine", 0x12, 2),
    ("e_version", 0x14, 4),
    ("e_entry", 0x18, 8),
    ("e_phoff", 0x20, 8),
    ("e_shoff", 0x28, 8),
    ("e_flags", 0x30, 4),
    ("e_ehsize", 0x34, 2),
    ("e_phentsize", 0x36, 2),
    ("e_phnum", 0x38, 2),
    ("e_shentsize", 0x3a, 2),
    ("e_shnum", 0x3c, 2),
    ("e_shstrndx", 0x3e, 2),
)
SECTION_TABLE_HEADER_FIELDS = {"e_shoff", "e_shnum", "e_shstrndx"}

#: x86-64 conditional jumps (``jmp`` is unconditional and excluded).
COND_JUMPS = frozenset(
    """
    je jne jz jnz jl jle jg jge jb jbe ja jae js jns jo jno jp jnp jpe jpo
    jcxz jecxz jrcxz loop loope loopne
    """.split()
)

TOOL_NAMES = {
    "cc": ("clang", "clang-21"),
    "strip": ("llvm-strip", "llvm-strip-21"),
    "dwarfdump": ("llvm-dwarfdump", "llvm-dwarfdump-21"),
    "addr2line": ("llvm-addr2line", "llvm-addr2line-21"),
    "objdump": ("objdump",),
    "readelf": ("readelf",),
    "nm": ("nm",),
    "casr-gdb": ("casr-gdb",),
    "gdb": ("gdb",),
}

#: casr-gdb < 2.14 fails to parse ``<unavailable>`` register values, which
#: gdb >= 17 prints for e.g. ``pl3_ssp`` on every ``i r``.  The build retries
#: through this filter so a real casrep is still produced.
GDB_VERSION_ERROR = "invalid digit found in string"
GDB_SHIM = """#!/bin/sh
# gdb >= 17 prints "<unavailable>" register values that casr-gdb < 2.14 cannot
# parse ("invalid digit found in string").  Filter just those rows.
err=$(mktemp) || exit 1
out=$("{gdb}" "$@" 2>"$err")
rc=$?
printf '%s\\n' "$out" | sed '/<unavailable>/d'
cat "$err" >&2
rm -f "$err"
exit $rc
"""

#: Address-to-source resolver run against the oracle, embedded so the builder
#: stays a single file.  Prints one tagged JSON line on stdout (IDA banners go
#: to the same stream).
IDA_CHECK = r'''
import json, os, sys
sys.path.insert(0, os.environ["PI_EVAL_IDA_SERVER"])
from pi_ida import session

request = json.loads(sys.stdin.read())
session.open_target(request["model"])
import ida_bytes, ida_funcs, ida_idp, ida_lines, ida_ua, idc

def insn(ea):
    head = ida_bytes.get_item_head(ea)
    return {
        "head": head,
        "text": ida_lines.tag_remove(ida_lines.generate_disasm_line(head, 0)),
        "mnem": ida_ua.ua_mnem(head),
        "is_call": bool(ida_idp.is_call_insn(head)),
        "op0": idc.print_operand(head, 0),
        "op0_value": idc.get_operand_value(head, 0),
        "func": ida_funcs.get_func_start(head),
    }

try:
    out = {"fault": insn(request["fault_ea"]), "call": insn(request["call_site_ea"])}
finally:
    session.close_target(save=False)
print("PI_IDA_JSON " + json.dumps(out))
'''


class CorpusError(RuntimeError):
    """A corpus invariant or toolchain expectation did not hold."""


# ---------------------------------------------------------------------------
# toolchain
# ---------------------------------------------------------------------------
def find_tool(what: str) -> str:
    """Resolve a tool on PATH, under a versioned name, or in ``/usr/lib/llvm-*/bin``."""
    for name in TOOL_NAMES[what]:
        found = shutil.which(name)
        if found:
            return found
        for llvm in sorted(Path("/usr/lib").glob("llvm-*/bin"), reverse=True):
            candidate = llvm / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    raise CorpusError(
        f"required tool for {what!r} not found (looked for {', '.join(TOOL_NAMES[what])} "
        "on PATH and under /usr/lib/llvm-*/bin)"
    )


def run(
    argv: list[str],
    *,
    stdin: bytes | None = None,
    timeout: float = 120.0,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Run ``argv`` without a shell, capturing both streams."""
    try:
        return subprocess.run(
            argv,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise CorpusError(f"{argv[0]} timed out after {timeout:g}s: {' '.join(argv)}") from exc
    except OSError as exc:
        raise CorpusError(f"{argv[0]}: {exc}") from exc


def run_checked(
    argv: list[str],
    *,
    stdin: bytes | None = None,
    timeout: float = 120.0,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    proc = run(argv, stdin=stdin, timeout=timeout, env=env)
    if proc.returncode != 0:
        raise CorpusError(
            f"command failed (rc={proc.returncode}): {' '.join(argv)}\n"
            f"stdout:\n{proc.stdout.decode('utf-8', 'replace')}\n"
            f"stderr:\n{proc.stderr.decode('utf-8', 'replace')}"
        )
    return proc


def tool_banner(exe: str) -> str:
    """First line of ``<tool> --version``, for the corpus provenance block."""
    proc = run([exe, "--version"])
    if proc.returncode == 0:
        lines = proc.stdout.decode("utf-8", "replace").splitlines()
        if lines:
            return lines[0].strip()
    return Path(exe).name


# ---------------------------------------------------------------------------
# ELF parsing (stdlib only)
# ---------------------------------------------------------------------------
@dataclass
class Phdr:
    type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


@dataclass
class Section:
    index: int
    name: str
    type: int
    addr: int
    offset: int
    size: int


@dataclass
class Elf:
    path: Path
    data: bytes
    phdrs: list[Phdr] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)

    @property
    def loads(self) -> list[Phdr]:
        return [p for p in self.phdrs if p.type == PT_LOAD]

    def header(self, name: str) -> bytes:
        for field_name, off, size in ELF64_HEADER:
            if field_name == name:
                return self.data[off : off + size]
        raise KeyError(name)

    def header_uint(self, name: str) -> int:
        return int.from_bytes(self.header(name), "little")

    def section(self, name: str) -> Section | None:
        for sec in self.sections:
            if sec.name == name:
                return sec
        return None

    def section_names(self) -> list[str]:
        return [sec.name for sec in self.sections]

    def bytes_at(self, offset: int, size: int) -> bytes:
        return self.data[offset : offset + size]


def parse_elf(path: Path) -> Elf:
    """Parse just enough ELF64 to reason about loads, sections and the header."""
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise CorpusError(f"{path}: not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise CorpusError(f"{path}: expected ELFCLASS64/ELFDATA2LSB, got class={data[4]} data={data[5]}")
    if int.from_bytes(data[0x12:0x14], "little") != 62:
        raise CorpusError(f"{path}: expected e_machine=EM_X86_64")

    elf = Elf(path=path, data=data)
    e_phoff = int.from_bytes(data[0x20:0x28], "little")
    e_phentsize = int.from_bytes(data[0x36:0x38], "little")
    e_phnum = int.from_bytes(data[0x38:0x3A], "little")
    if e_phentsize != 56:
        raise CorpusError(f"{path}: unexpected e_phentsize {e_phentsize}")
    if e_phoff + e_phnum * e_phentsize > len(data):
        raise CorpusError(
            f"{path}: program header table ({e_phnum} x {e_phentsize} at {hex(e_phoff)}) "
            f"runs past the end of the {len(data)}-byte file"
        )
    for i in range(e_phnum):
        base = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, base
        )
        elf.phdrs.append(Phdr(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))

    e_shoff = int.from_bytes(data[0x28:0x30], "little")
    e_shentsize = int.from_bytes(data[0x3A:0x3C], "little")
    e_shnum = int.from_bytes(data[0x3C:0x3E], "little")
    e_shstrndx = int.from_bytes(data[0x3E:0x40], "little")
    if e_shoff and e_shnum and e_shentsize == 64 and e_shoff + e_shnum * e_shentsize <= len(data):
        raw: list[tuple[int, int, int, int, int, int]] = []
        for i in range(e_shnum):
            base = e_shoff + i * e_shentsize
            sh_name, sh_type = struct.unpack_from("<II", data, base)
            sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", data, base + 16)
            raw.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, i))
        if e_shstrndx < len(raw):
            str_off, str_size = raw[e_shstrndx][3], raw[e_shstrndx][4]
            shstr = data[str_off : str_off + str_size]
            for sh_name, sh_type, sh_addr, sh_offset, sh_size, index in raw:
                end = shstr.find(b"\0", sh_name)
                name = shstr[sh_name : end if end >= 0 else len(shstr)].decode("utf-8", "replace")
                elf.sections.append(Section(index, name, sh_type, sh_addr, sh_offset, sh_size))
    return elf


def section_table_sane(elf: Elf) -> bool:
    """True when the file's own section table is internally consistent."""
    shoff = elf.header_uint("e_shoff")
    shnum = elf.header_uint("e_shnum")
    shstrndx = elf.header_uint("e_shstrndx")
    shentsize = elf.header_uint("e_shentsize")
    if shnum == 0:
        return shoff == 0 and shstrndx == 0
    return (
        shoff != 0
        and shentsize == 64
        and shoff + shnum * shentsize <= len(elf.data)
        and shstrndx < shnum
    )


# ---------------------------------------------------------------------------
# gate algebra
#
# ``v2``/``v3`` gates are small enough to invert: the builder samples the gate
# constant and solves for a witness.  ``v4`` gates are 64-bit chains that are
# deliberately not inverted: ``perturb`` picks the witness and derives the
# constant from it (:data:`WITNESS_FIRST`).
# ---------------------------------------------------------------------------
def _rotl8(value: int, shift: int) -> int:
    value &= 0xFF
    return ((value << shift) | (value >> (8 - shift))) & 0xFF


def _rotr8(value: int, shift: int) -> int:
    value &= 0xFF
    return ((value >> shift) | (value << (8 - shift))) & 0xFF


MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    value &= MASK64
    return ((value << shift) | (value >> (64 - shift))) & MASK64


#: Witness width per family, in bytes.  The single-word families read the first
#: :data:`WITNESS_BYTES` bytes; the ``v6`` coupled family reads two 64-bit words.
FAMILY_WITNESS_BYTES = {"u64x2_coupled_arx": 16}


def witness_size(family: str) -> int:
    """Number of witness bytes ``family`` reads."""
    return FAMILY_WITNESS_BYTES.get(family, WITNESS_BYTES)


#: Families whose gate constant is *derived from* a chosen witness instead of
#: being sampled and inverted.  Their transforms are deliberately solve-grade
#: (64-bit xor-shift/multiply/rotate chains, coupled in ``v6``) and are never
#: inverted here: the builder evaluates the chain forwards on a random witness
#: and stores the result as the gate constant(s), so a witness exists by
#: construction.
WITNESS_FIRST = frozenset({"u64_xorshift_mul_rot", "u64x2_coupled_arx"})


def gate_value(family: str, consts: dict[str, int], witness: bytes) -> tuple[int, ...]:
    """Evaluate the gate exactly as the C source does (self-check of the solver).

    The result is the tuple of words the source compares against its gate
    constant(s): one element for the single-word families, ``(lo, hi)`` for the
    coupled ``u64x2_coupled_arx`` family.  :func:`gate_target` returns the
    matching expected tuple.
    """
    b = witness
    if family == "u8_mul_xor":
        t = (b[0] * consts["K_MUL"]) & 0xFF
        return ((t ^ b[1] ^ consts["K_XOR"]) & 0xFF,)
    if family == "u8_rot_add":
        t = b[0] ^ b[1]
        return ((_rotl8(t, consts["K_ROT"]) + consts["K_ADD"]) & 0xFF,)
    if family == "u32_mul_add_xor":
        w = int.from_bytes(b[:4], "little")
        return ((((w * consts["K_MUL"]) + consts["K_ADD"]) ^ consts["K_XOR"]) & 0xFFFFFFFF,)
    if family == "u64_xorshift_mul_rot":
        # v = rotl64(((w ^ (w >> 7)) * K1 + K2) ^ (w << 11), 13) ^ K3
        w = int.from_bytes(b[:8], "little")
        x = (w ^ (w >> 7)) & MASK64
        t = ((x * consts["K1"]) + consts["K2"]) & MASK64
        t ^= (w << 11) & MASK64
        return ((_rotl64(t, 13) ^ consts["K3"]) & MASK64,)
    if family == "u64x2_coupled_arx":
        # lo = rotl64(((lo ^ (lo >> 7)) * K1 + K2), 13) ^ K3
        # hi = rotl64(((hi ^ (hi >> 11)) * K3 + K4), 29) ^ K1
        # lo ^= hi; hi = rotl64(hi + (lo >> 3), 17); lo ^= K2; hi ^= K4
        lo = int.from_bytes(b[:8], "little")
        hi = int.from_bytes(b[8:16], "little")
        t = ((lo ^ (lo >> 7)) * consts["K1"] + consts["K2"]) & MASK64
        lo = _rotl64(t, 13) ^ consts["K3"]
        t = ((hi ^ (hi >> 11)) * consts["K3"] + consts["K4"]) & MASK64
        hi = _rotl64(t, 29) ^ consts["K1"]
        lo ^= hi
        hi = _rotl64((hi + (lo >> 3)) & MASK64, 17)
        return ((lo ^ consts["K2"]) & MASK64, (hi ^ consts["K4"]) & MASK64)
    raise CorpusError(f"unknown gate family {family!r}")


def gate_target(family: str, consts: dict[str, int]) -> tuple[int, ...]:
    """The tuple the gate compares :func:`gate_value` against."""
    if family == "u64x2_coupled_arx":
        return (consts["GATE_A"], consts["GATE_B"])
    return (consts["GATE_CONST"],)


def solve_gate(family: str, consts: dict[str, int], rng: random.Random) -> bytes:
    """Return a witness whose :func:`gate_value` equals :func:`gate_target`."""
    if family in WITNESS_FIRST:
        raise CorpusError(
            f"{family}: witness-first family; the constant is derived from the witness "
            "in perturb(), never inverted here"
        )
    size = witness_size(family)
    filler = bytes(rng.randrange(256) for _ in range(size))
    if family == "u8_mul_xor":
        b1 = rng.randrange(256)
        t = (consts["GATE_CONST"] ^ b1 ^ consts["K_XOR"]) & 0xFF
        b0 = (t * pow(consts["K_MUL"], -1, 256)) & 0xFF
        out = bytes([b0, b1]) + filler[: size - 2]
    elif family == "u8_rot_add":
        b1 = rng.randrange(256)
        r = (consts["GATE_CONST"] - consts["K_ADD"]) & 0xFF
        b0 = b1 ^ _rotr8(r, consts["K_ROT"])
        out = bytes([b0, b1]) + filler[: size - 2]
    elif family == "u32_mul_add_xor":
        target = ((consts["GATE_CONST"] ^ consts["K_XOR"]) - consts["K_ADD"]) & 0xFFFFFFFF
        w = (target * pow(consts["K_MUL"], -1, 1 << 32)) & 0xFFFFFFFF
        out = w.to_bytes(4, "little") + filler[: size - 4]
    else:
        raise CorpusError(f"unknown gate family {family!r}")
    if gate_value(family, consts, out) != gate_target(family, consts):
        raise CorpusError(f"{family}: witness solver disagrees with the gate algebra")
    return out


def near_miss(witness: bytes) -> bytes:
    """Flip the low bit of the first witness byte.

    For the ``v2``/``v3`` families every family multiplies by an odd constant,
    so the map from that byte to the gate value is injective and the flipped
    witness cannot satisfy the gate.  The 64-bit ``v4``/``v6`` transforms are
    only checked pointwise (``gate_value(near_miss) != gate_target``), which is
    what :func:`perturb` does when it derives their constant(s); every caller
    re-checks against the algebra anyway.
    """
    return bytes([witness[0] ^ 0x01]) + witness[1:]


# ---------------------------------------------------------------------------
# target sources and their perturbation
# ---------------------------------------------------------------------------
@dataclass
class Perturbation:
    text_base: int
    align_functions: int
    pad_bytes: int
    pad_fill: int
    constants: dict[str, int]
    #: Witness chosen *before* the constants for :data:`WITNESS_FIRST` families;
    #: the gate constant(s) are then the transform's image of it.  ``None`` for
    #: the invertible v2/v3 families, whose witness is solved later.
    witness: bytes | None = None

    def cc_defines(self) -> list[str]:
        out = [f"-DPAD_BYTES={self.pad_bytes}", f"-DPAD_FILL=0x{self.pad_fill:02x}"]
        out.extend(f"-D{macro}=0x{value:x}" for macro, value in self.constants.items())
        return out

    def as_json(self) -> dict:
        return {
            "text_base": hex(self.text_base),
            "align_functions": self.align_functions,
            "rodata_pad_bytes": self.pad_bytes,
            "rodata_pad_fill": hex(self.pad_fill),
            "witness_first": self.witness is not None,
        }


#: family -> ((macro, symbol, width) * n, sampler(rng) -> {macro: value})
FAMILIES: dict[str, tuple[tuple[tuple[str, str, int], ...], Callable[[random.Random], dict[str, int]]]] = {
    "u8_mul_xor": (
        (("GATE_CONST", "kGateConst", 1), ("K_MUL", "kMul", 1), ("K_XOR", "kXor", 1)),
        lambda rng: {
            "K_MUL": rng.choice([n for n in range(1, 256) if n % 2]),
            "K_XOR": rng.randrange(256),
            "GATE_CONST": rng.randrange(256),
        },
    ),
    "u8_rot_add": (
        (("GATE_CONST", "kGateConst", 1), ("K_ROT", "kRot", 1), ("K_ADD", "kAdd", 1)),
        lambda rng: {
            "K_ROT": rng.randrange(1, 8),
            "K_ADD": rng.randrange(256),
            "GATE_CONST": rng.randrange(256),
        },
    ),
    "u32_mul_add_xor": (
        (
            ("GATE_CONST", "kGateConst", 4),
            ("K_MUL", "kMul", 4),
            ("K_ADD", "kAdd", 4),
            ("K_XOR", "kXor", 4),
        ),
        lambda rng: {
            "K_MUL": rng.randrange(1, 1 << 32) | 1,
            "K_ADD": rng.randrange(1 << 32),
            "K_XOR": rng.randrange(1 << 32),
            "GATE_CONST": rng.randrange(1 << 32),
        },
    ),
    # --- v4: the solve-grade 64-bit chain -----------------------------------
    # The sampler deliberately does *not* draw GATE_CONST: this family is
    # witness-first, so perturb() sets GATE_CONST to gate_value(witness) and no
    # inverse of the chain is ever needed.  K1 is odd so the multiply step is a
    # bijection of the 64-bit word space.
    "u64_xorshift_mul_rot": (
        (
            ("GATE_CONST", "kGateConst", 8),
            ("K1", "kK1", 8),
            ("K2", "kK2", 8),
            ("K3", "kK3", 8),
        ),
        lambda rng: {
            "K1": rng.randrange(1, 1 << 64) | 1,
            "K2": rng.randrange(1 << 64),
            "K3": rng.randrange(1 << 64),
        },
    ),
    # --- v6: the coupled two-word gate --------------------------------------
    # Witness-first like v4: the sampler draws only the four mix constants and
    # perturb() derives GATE_A/GATE_B from a chosen 16-byte witness.  K1 and K3
    # are odd so each per-word multiply is a bijection of the 64-bit word
    # space; the coupling steps (lo ^= hi, then hi rotated on top of the updated
    # lo) are what make the composite non-separable, not non-invertible.
    "u64x2_coupled_arx": (
        (
            ("GATE_A", "kGateA", 8),
            ("GATE_B", "kGateB", 8),
            ("K1", "kK1", 8),
            ("K2", "kK2", 8),
            ("K3", "kK3", 8),
            ("K4", "kK4", 8),
        ),
        lambda rng: {
            "K1": rng.randrange(1, 1 << 64) | 1,
            "K2": rng.randrange(1 << 64),
            "K3": rng.randrange(1, 1 << 64) | 1,
            "K4": rng.randrange(1 << 64),
        },
    ),
}

META_RE = re.compile(r'^#define\s+(GATE_FAMILY|GATE_TAINT|GATE_PARAMS)\s+"([^"]*)"\s*$', re.MULTILINE)
ARG_RE = re.compile(r"^arg(\d+)$")


@dataclass
class SourceMeta:
    family: str
    taint: list[str]
    params: list[str]

    @property
    def decoys(self) -> list[str]:
        """Every declared parameter that is not a real taint source, as ``argN``."""
        return [f"arg{index}" for index in range(len(self.params)) if f"arg{index}" not in self.taint]


def read_source_meta(source: Path) -> SourceMeta:
    """Read the target's declared-flavour block (``#define GATE_* "..."``)."""
    text = source.read_text(encoding="utf-8")
    found = {key: value for key, value in META_RE.findall(text)}
    missing = {"GATE_FAMILY", "GATE_TAINT", "GATE_PARAMS"} - set(found)
    if missing:
        raise CorpusError(f"{source}: missing metadata line(s) {sorted(missing)}")
    family = found["GATE_FAMILY"]
    if family not in FAMILIES:
        raise CorpusError(f"{source}: unknown gate family {family!r}")
    taint = [token.strip() for token in found["GATE_TAINT"].split(",") if token.strip()]
    params = [token.strip() for token in found["GATE_PARAMS"].split(",") if token.strip()]
    if not taint or not params:
        raise CorpusError(f"{source}: GATE_TAINT and GATE_PARAMS must be non-empty")
    for token in taint:
        match = ARG_RE.match(token)
        if match is None:
            raise CorpusError(f"{source}: GATE_TAINT token {token!r} is not of the form argN")
        if int(match.group(1)) >= len(params):
            raise CorpusError(
                f"{source}: GATE_TAINT names {token} but GATE_PARAMS declares only {len(params)} parameter(s)"
            )
    if len(set(taint)) != len(taint):
        raise CorpusError(f"{source}: GATE_TAINT repeats a source")
    meta = SourceMeta(family, taint, params)
    if not meta.decoys:
        raise CorpusError(
            f"{source}: GATE_TAINT names every parameter, so the taint question is degenerate; "
            "add a decoy parameter the body never reads"
        )
    return meta


#: Parameter types, in declaration order, for the sources this builder supports.
_PARAM_TYPE = {
    "b": "const unsigned char *",
    "n": "unsigned long",
    "unused": "unsigned long",
}


def function_parts(source: Path, name: str) -> tuple[str, str]:
    """``(signature, body)`` of ``name``'s first definition in ``source``.

    ``signature`` runs from ``int <name>(`` up to (excluding) the opening brace;
    ``body`` includes the braces.  The brace-matching scan keeps preprocessor
    lines and comments out of the way.
    """
    text = source.read_text(encoding="utf-8")
    start = text.find(f"int {name}(")
    if start < 0:
        raise CorpusError(f"{source}: no definition of {name}(...)")
    body_start = text.find("{", start)
    if body_start < 0:
        raise CorpusError(f"{source}: no body for {name}")
    depth = 0
    end = None
    for index in range(body_start, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index
                break
    if end is None:
        raise CorpusError(f"{source}: unbalanced braces in {name}")
    return text[start:body_start], text[body_start : end + 1]


def function_body(source: Path, name: str) -> str:
    """The brace-delimited body of ``name``'s definition in ``source``."""
    return function_parts(source, name)[1]


def helper_param_names(meta: SourceMeta) -> list[str]:
    """Parameter names of the gate helper: exactly the taint sources, in order."""
    return [meta.params[int(ARG_RE.match(token).group(1))] for token in meta.taint]


def check_decoy_unread(source: Path, meta: SourceMeta, *, bodies: tuple[str, ...] = (FUNCTION,)) -> None:
    """Prove every decoy parameter is declared but never read by the listed bodies."""
    for name in meta.params:
        if _PARAM_TYPE.get(name) is None:
            raise CorpusError(f"{source}: unknown parameter name {name!r} in GATE_PARAMS")
    signature, _ = function_parts(source, FUNCTION)
    for name in meta.params:
        if not re.search(rf"\b{re.escape(name)}\b", signature):
            raise CorpusError(f"{source}: GATE_PARAMS names {name!r} but the signature does not declare it")
    for decoy in meta.decoys:
        name = meta.params[int(ARG_RE.match(decoy).group(1))]
        for owner in bodies:
            if re.search(rf"\b{re.escape(name)}\b", function_body(source, owner)):
                raise CorpusError(
                    f"{source}: decoy parameter {name!r} ({decoy}) is read in the body of {owner}"
                )


#: Operators that make up a gate transform.  The entry body of a ``v3`` target
#: must contain none of them.
ALGEBRA_OPERATORS = ("^", "*", "+", "-", "<<", ">>", "&", "|", "%")

COMMENT_RE = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)


def strip_comments(text: str) -> str:
    """Drop C comments so a check inspects code and not prose.

    Without this the ``/* ... */`` delimiters themselves would trip the
    operator scan, and a comment naming a constant would look like a use.
    """
    return COMMENT_RE.sub(" ", text)


def check_algebra_split(source: Path, meta: SourceMeta) -> dict[str, str]:
    """Assert the ``v3`` split: no gate algebra in the entry, all of it in the helper.

    The entry body may contain nothing but the forwarder call, so it must not
    mention any of the family's constant macros/symbols and must not use a
    transform operator.  The helper must reference every one of those
    constants, declare exactly the taint sources, and never name a decoy.
    Comments are stripped first: this is a statement about code.
    """
    spec = FAMILIES[meta.family][0]
    entry = strip_comments(function_body(source, FUNCTION))
    helper = strip_comments(function_body(source, HELPER))
    macros = [macro for macro, _symbol, _width in spec]
    symbols = [symbol for _macro, symbol, _width in spec]

    leaked = [
        token
        for token in macros + symbols
        if re.search(rf"\b{re.escape(token)}\b", entry)
    ]
    if leaked:
        raise CorpusError(
            f"{source}: the entry function's body mentions gate algebra token(s) {leaked}; "
            f"they belong in {HELPER} so a decompilation scoped to {FUNCTION} shows none"
        )
    operators = [operator for operator in ALGEBRA_OPERATORS if operator in entry]
    if operators:
        raise CorpusError(
            f"{source}: the entry function's body applies transform operator(s) {operators}; "
            f"the gate algebra belongs in {HELPER}"
        )
    if not re.search(rf"\b{HELPER}\b", entry):
        raise CorpusError(
            f"{source}: the entry function never references {HELPER}, so it cannot reach the gate"
        )

    missing = [
        token
        for token in symbols
        if not re.search(rf"\b{re.escape(token)}\b", helper)
    ]
    if missing:
        raise CorpusError(
            f"{source}: {HELPER} does not reference the family's constant object(s) {missing}"
        )
    helper_signature, _ = function_parts(source, HELPER)
    for name in helper_param_names(meta):
        if not re.search(rf"\b{re.escape(name)}\b", helper_signature):
            raise CorpusError(
                f"{source}: {HELPER} does not take the taint source parameter {name!r}"
            )
    for decoy in meta.decoys:
        name = meta.params[int(ARG_RE.match(decoy).group(1))]
        if re.search(rf"\b{re.escape(name)}\b", helper_signature):
            raise CorpusError(
                f"{source}: {HELPER} declares the decoy parameter {name!r}; it must take only "
                "the taint sources"
            )
    return {"decompile_scope": DECOMPILE_SCOPE, "entry": FUNCTION, "gate_function": HELPER}


def source_marker_line(source: Path, marker: str) -> int:
    """1-based line number of the single source line carrying ``marker``."""
    lines = source.read_text(encoding="utf-8").splitlines()
    hits = [number for number, line in enumerate(lines, start=1) if marker in line]
    if len(hits) != 1:
        raise CorpusError(f"{source}: expected exactly one {marker} line, found {len(hits)}")
    return hits[0]


def perturb(rng: random.Random, family: str) -> Perturbation:
    sampler = FAMILIES[family][1]
    text_base = rng.randrange(0x10_0000, 0x40_0000) & ~0xFFF
    align_functions = rng.choice([1, 16, 32, 64])
    pad_bytes = rng.randrange(0, 0x100)
    pad_fill = rng.randrange(0, 0x100)
    constants = dict(sampler(rng))
    witness = None
    if family in WITNESS_FIRST:
        # Witness first, constants second.  The builder evaluates the chain
        # forwards and stores its image as the gate constant(s), so a satisfying
        # witness exists by construction even though the map is not inverted
        # anywhere.  Re-sampling guards the (2**-64) case where the one-bit
        # mutation the corpus uses lands on the same image.
        size = witness_size(family)
        for _ in range(8):
            candidate = bytes(rng.randrange(256) for _ in range(size))
            image = gate_value(family, constants, candidate)
            if family == "u64x2_coupled_arx":
                constants["GATE_A"], constants["GATE_B"] = image
            else:
                constants["GATE_CONST"] = image[0]
            if gate_value(family, constants, near_miss(candidate)) != gate_target(family, constants):
                witness = candidate
                break
        else:
            raise CorpusError(f"{family}: no witness whose one-bit mutation misses the gate")
    return Perturbation(
        text_base=text_base,
        align_functions=align_functions,
        pad_bytes=pad_bytes,
        pad_fill=pad_fill,
        constants=constants,
        witness=witness,
    )


def compile_oracle(cc: str, source: Path, out: Path, perturbation: Perturbation) -> list[str]:
    argv = [
        cc,
        "-O0",
        "-g",
        "-no-pie",
        "-fno-inline",
        "-fno-omit-frame-pointer",
        f"-falign-functions={perturbation.align_functions}",
        f"-Wl,--section-start=.text={hex(perturbation.text_base)}",
        *perturbation.cc_defines(),
        "-o",
        str(out),
        str(source),
    ]
    run_checked(argv)
    if not out.is_file():
        raise CorpusError(f"{source}: compiler produced no output at {out}")
    return argv


# ---------------------------------------------------------------------------
# ground truth read back out of the oracle
# ---------------------------------------------------------------------------
def dwarf_function(dwarfdump: str, binary: Path, name: str) -> tuple[int, int | None, list[str]]:
    """``(low_pc, high_pc, formal parameter names)`` of subprogram ``name``."""
    proc = run_checked([dwarfdump, "--name", name, "--show-children", str(binary)])
    text = proc.stdout.decode("utf-8", "replace")
    blocks = [b for b in re.split(r"\n\s*\n", text) if "DW_" in b]
    ranges: list[tuple[int, int | None]] = []
    params: list[str] = []
    for block in blocks:
        if "DW_TAG_subprogram" in block and f'DW_AT_name\t("{name}")' in block:
            low = re.search(r"DW_AT_low_pc\t\(0x([0-9a-fA-F]+)\)", block)
            high = re.search(r"DW_AT_high_pc\t\(0x([0-9a-fA-F]+)\)", block)
            if low:
                ranges.append((int(low.group(1), 16), int(high.group(1), 16) if high else None))
        elif "DW_TAG_formal_parameter" in block:
            param = re.search(r'DW_AT_name\t\("([^"]*)"\)', block)
            if param:
                params.append(param.group(1))
    if len(ranges) != 1:
        raise CorpusError(
            f"{binary}: expected exactly one DW_TAG_subprogram named {name!r} in .debug_info, "
            f"found {len(ranges)}"
        )
    low, high = ranges[0]
    return low, high, params


LINE_ROW_RE = re.compile(r"^(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)\s+(\d+)\s", re.MULTILINE)
FILE_NAME_RE = re.compile(r'file_names\[\s*(\d+)\]:\s*\n\s*name: "([^"]*)"\s*\n\s*dir_index: (\d+)')
DIR_RE = re.compile(r'include_directories\[\s*(\d+)\] = "([^"]*)"')


@dataclass
class LineTable:
    """One DWARF line program: address -> (source file, source line)."""

    rows: list[tuple[int, int]] = field(default_factory=list)  # (addr, line) sorted
    files: list[str] = field(default_factory=list)  # index -> path
    row_file: list[int] = field(default_factory=list)  # parallel to rows

    def at(self, ea: int) -> tuple[str | None, int | None]:
        if not self.rows:
            return None, None
        index = bisect.bisect_right(self.rows, (ea, 1 << 32)) - 1
        if index < 0:
            return None, None
        addr, line = self.rows[index]
        if index + 1 < len(self.rows) and self.rows[index + 1][0] == addr:
            return None, None
        if line == 0:
            return None, None
        file_index = self.row_file[index]
        path = self.files[file_index] if 0 <= file_index < len(self.files) else None
        return path, line


def dwarf_line_tables(dwarfdump: str, binary: Path) -> list[LineTable]:
    """Parse every ``.debug_line`` table of ``binary``."""
    text = run_checked([dwarfdump, "--debug-line", str(binary)]).stdout.decode("utf-8", "replace")
    chunks = re.split(r"^debug_line\[0x", text, flags=re.MULTILINE)[1:]
    if not chunks:
        raise CorpusError(f"{binary}: no .debug_line tables")
    tables: list[LineTable] = []
    for chunk in chunks:
        dirs = {int(m.group(1)): m.group(2) for m in DIR_RE.finditer(chunk)}
        table = LineTable()
        for match in FILE_NAME_RE.finditer(chunk):
            index, name, dir_index = int(match.group(1)), match.group(2), int(match.group(3))
            base = dirs.get(dir_index, "")
            table.files.append(name if not base else os.path.join(base, name))
        for match in LINE_ROW_RE.finditer(chunk):
            addr, line, _col, file_index = (
                int(match.group(1), 16),
                int(match.group(2)),
                int(match.group(3)),
                int(match.group(4)),
            )
            table.rows.append((addr, line))
            table.row_file.append(file_index)
        table.rows, order = zip(*sorted(zip(table.rows, range(len(table.rows))))) if table.rows else ((), ())
        table.row_file = [table.row_file[i] for i in order]
        tables.append(table)
    return tables


def line_of(tables: list[LineTable], ea: int) -> tuple[str | None, int | None]:
    for table in tables:
        if not table.rows or ea < table.rows[0][0] or ea >= table.rows[-1][0]:
            continue
        path, line = table.at(ea)
        if path is not None:
            return path, line
    return None, None


def addr2line(addr2line_tool: str, binary: Path, ea: int) -> tuple[str | None, int | None]:
    """``(file, line)`` for ``ea`` straight from the DWARF line program."""
    proc = run_checked([addr2line_tool, "-e", str(binary), hex(ea)])
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        match = re.match(r"^(.*):(\d+)(?::\d+)?$", line.strip())
        if match is not None:
            return match.group(1), int(match.group(2))
    return None, None


@dataclass
class Sym:
    value: int
    size: int
    kind: str
    ndx: str
    name: str


SYM_RE = re.compile(
    r"^\s*(\d+):\s+([0-9a-f]+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$", re.MULTILINE
)


def read_symbols(readelf: str, binary: Path) -> list[Sym]:
    proc = run_checked([readelf, "-sW", str(binary)])
    out = [
        Sym(int(m.group(2), 16), int(m.group(3)), m.group(4), m.group(7), m.group(8).strip())
        for m in SYM_RE.finditer(proc.stdout.decode("utf-8", "replace"))
    ]
    if not out:
        raise CorpusError(f"{binary}: no symbols found (unexpected for the oracle)")
    return out


def check_rodata_constants(
    elf: Elf, symbols: list[Sym], spec: tuple[tuple[str, str, int], ...], consts: dict[str, int]
) -> dict[str, dict[str, str]]:
    """Prove every gate constant is a ``.rodata`` object holding its ``-D`` value."""
    rodata = elf.section(".rodata")
    if rodata is None:
        raise CorpusError(f"{elf.path}: no .rodata section")
    verified: dict[str, dict[str, str]] = {}
    for macro, symbol, width in spec:
        entries = [s for s in symbols if s.name == symbol]
        if len(entries) != 1:
            raise CorpusError(
                f"{elf.path}: expected exactly one symbol {symbol!r} (from -D{macro}), "
                f"found {len(entries)}"
            )
        sym = entries[0]
        if sym.ndx != str(rodata.index):
            raise CorpusError(
                f"{elf.path}: {symbol} lives in section #{sym.ndx}, expected .rodata (#{rodata.index})"
            )
        if not (rodata.addr <= sym.value < rodata.addr + rodata.size):
            raise CorpusError(f"{elf.path}: {symbol}@{hex(sym.value)} lies outside .rodata")
        if sym.size != width:
            raise CorpusError(f"{elf.path}: {symbol} has size {sym.size}, expected {width}")
        stored = elf.bytes_at(rodata.offset + (sym.value - rodata.addr), width)
        want = consts[macro].to_bytes(width, "little")
        if stored != want:
            raise CorpusError(
                f"{elf.path}: {symbol} holds {stored.hex()}, expected {want.hex()} "
                f"(= -D{macro}=0x{consts[macro]:x})"
            )
        verified[macro] = {"symbol": symbol, "ea": hex(sym.value), "value": hex(consts[macro])}
    return verified


BRANCH_RE = re.compile(r"^\s*([0-9a-f]+):\s+([a-z][a-z0-9.]*)\s*(.*)$")


@dataclass
class Instruction:
    ea: int
    mnemonic: str
    operands: str
    target: int | None
    length: int | None = None

    @property
    def operand_list(self) -> list[str]:
        if not self.operands:
            return []
        return [part.strip() for part in self.operands.split(",")]


def iter_instructions(
    objdump: str, binary: Path, low: int | None = None, high: int | None = None
) -> list[Instruction]:
    argv = [objdump, "-d", "--no-show-raw-insn"]
    if low is not None and high is not None:
        argv += [f"--start-address={hex(low)}", f"--stop-address={hex(high)}"]
    argv.append(str(binary))
    proc = run_checked(argv)
    out: list[Instruction] = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        match = BRANCH_RE.match(line)
        if not match:
            continue
        operands = match.group(3).strip()
        head = operands.split()[0] if operands else ""
        target = int(head, 16) if re.fullmatch(r"[0-9a-f]+", head) else None
        out.append(Instruction(int(match.group(1), 16), match.group(2), operands, target))
    for current, following in zip(out, out[1:]):
        current.length = following.ea - current.ea
    return out


def gate_branch(binary: Path, objdump: str, low: int, high: int) -> tuple[int, int, int]:
    """Locate the gate branch: the only conditional jump in the function extent.

    The compiled shape is ``cmp; je ELSE; <taken>; jmp END; ELSE: <not taken>``,
    so the assertions below pin both the uniqueness of the branch and the fact
    that the fall-through path is the "taken" one.
    """
    instructions = iter_instructions(objdump, binary, low, high)
    cond = [b for b in instructions if b.mnemonic in COND_JUMPS]
    jumps = [b for b in instructions if b.mnemonic == "jmp"]
    if len(cond) != 1:
        raise CorpusError(
            f"{binary}: expected exactly one conditional jump in [{hex(low)}, {hex(high)}), "
            f"found {[(hex(b.ea), b.mnemonic) for b in cond]}"
        )
    if len(jumps) != 1:
        raise CorpusError(
            f"{binary}: expected exactly one unconditional jump in the gated extent, "
            f"found {[(hex(b.ea), b.target) for b in jumps]}"
        )
    je, jmp = cond[0], jumps[0]
    if je.target is None or jmp.target is None:
        raise CorpusError(f"{binary}: branch at {hex(je.ea)} has no resolvable target")
    if not (je.ea < jmp.ea < je.target < jmp.target):
        raise CorpusError(
            f"{binary}: unexpected if/else layout: je@{hex(je.ea)}->{hex(je.target)}, "
            f"jmp@{hex(jmp.ea)}->{hex(jmp.target)}"
        )
    return je.ea, je.target, jmp.target


def crash_store(binary: Path, objdump: str, low: int, high: int) -> Instruction:
    """The store instruction of the gate's taken path (``*(volatile int *)0x10 = 1``).

    clang materialises the constant address in a scratch register at ``-O0``,
    so the statement is ``mov $0x10,%eax; movl $0x1,(%rax)`` (or a single
    ``movl $0x1,0x10`` under absolute addressing).  Both forms store the
    immediate ``1`` into memory, and the gated function contains no other store
    of an immediate, which makes the pick unambiguous.
    """
    hits: list[Instruction] = []
    for ins in iter_instructions(objdump, binary, low, high):
        operands = ins.operand_list
        if len(operands) != 2 or not ins.mnemonic.startswith("mov"):
            continue
        source, destination = operands
        if source in ("$0x1", "$1") and not destination.startswith("%"):
            hits.append(ins)
    if len(hits) != 1:
        raise CorpusError(
            f"{binary}: expected exactly one `mov $1,<memory>` in [{hex(low)}, {hex(high)}), "
            f"found {[(hex(i.ea), i.operands) for i in hits]}"
        )
    ins = hits[0]
    if ins.length is not None and ins.length not in (4, 5, 6, 7, 8):
        raise CorpusError(f"{binary}: implausible crash-store length {ins.length} at {hex(ins.ea)}")
    return ins


def call_on_line(
    binary: Path, objdump: str, line_no: int, tables: list[LineTable], source: Path, what: str
) -> Instruction:
    """The single call instruction compiled from ``line_no`` of ``source``.

    Selecting by DWARF line instead of by scan order is what makes the decoy
    call sites irrelevant: ``xor_mul`` has a never-executed static caller of the
    entry and ``word_mul`` a never-executed static caller of the helper, but
    only the marked line's call is returned.  The result may be a direct or an
    indirect call; the caller classifies it.
    """
    candidates: list[Instruction] = []
    for ins in iter_instructions(objdump, binary):
        if ins.mnemonic != "call":
            continue
        path, line = line_of(tables, ins.ea)
        if line != line_no:
            continue
        if path is None or os.path.basename(path) != source.name:
            continue
        candidates.append(ins)
    if len(candidates) != 1:
        raise CorpusError(
            f"{binary}: expected exactly one call on line {line_no} of {source.name} ({what}), "
            f"found {[(hex(i.ea), i.operands) for i in candidates]}"
        )
    return candidates[0]


def direct_call_sites(objdump: str, binary: Path, function_ea: int) -> list[int]:
    """Addresses of the instructions that *directly* call ``function_ea``.

    Indirect calls (``call *%rax``) are not statically attributable, which is
    exactly what the recorded ``is_call`` flag reports.
    """
    return [
        ins.ea
        for ins in iter_instructions(objdump, binary)
        if ins.mnemonic == "call" and ins.target == function_ea
    ]


def direct_callers(
    binary: Path, objdump: str, symbols: list[Sym], function_ea: int, call_sites: list[int]
) -> list[dict[str, str]]:
    """Functions holding a *direct* call to ``function_ea``."""
    funcs = [s for s in symbols if s.kind == "FUNC" and s.size > 0 and s.ndx.isdigit()]
    callers: dict[int, str] = {}
    for site in call_sites:
        best: Sym | None = None
        for sym in funcs:
            if sym.value <= site < sym.value + sym.size and sym.value != function_ea:
                if best is None or sym.value > best.value:
                    best = sym
        if best is None:
            raise CorpusError(f"{binary}: call site {hex(site)} lies outside every known function")
        callers[best.value] = best.name
    return [{"ea": hex(ea), "name": name} for ea, name in sorted(callers.items())]


# ---------------------------------------------------------------------------
# the PT_LOAD invariant
# ---------------------------------------------------------------------------
def check_pt_load_invariant(oracle: Elf, model: Elf) -> dict:
    """Assert that stripping preserved the loadable image exactly.

    Checked, in order:

    * every ``PT_LOAD`` program header has an identical
      ``(p_offset, p_vaddr, p_filesz, p_memsz)`` tuple and identical flags;
    * every ELF-header field is identical except ``e_shoff``/``e_shnum``/
      ``e_shstrndx`` -- the section-table bookkeeping ``llvm-strip`` must rewrite
      because it deletes sections; each file's own section table must still be
      internally consistent;
    * every byte of every load range is identical, with those three header
      fields masked (they sit inside the first LOAD only because the ELF header
      is mapped); executable segments must be identical outright.

    Anything else raises :class:`CorpusError`.
    """
    o_loads, m_loads = oracle.loads, model.loads
    if len(o_loads) != len(m_loads):
        raise CorpusError(
            f"PT_LOAD count differs: oracle {len(o_loads)}, model {len(m_loads)} ({model.path})"
        )
    for a, b in zip(o_loads, m_loads):
        if (a.offset, a.vaddr, a.filesz, a.memsz) != (b.offset, b.vaddr, b.filesz, b.memsz):
            raise CorpusError(
                "PT_LOAD header differs: "
                f"oracle (p_offset={hex(a.offset)}, p_vaddr={hex(a.vaddr)}, "
                f"p_filesz={hex(a.filesz)}, p_memsz={hex(a.memsz)}) vs "
                f"model (p_offset={hex(b.offset)}, p_vaddr={hex(b.vaddr)}, "
                f"p_filesz={hex(b.filesz)}, p_memsz={hex(b.memsz)})"
            )
        if a.flags != b.flags:
            raise CorpusError(f"PT_LOAD flags differ at vaddr {hex(a.vaddr)}: {a.flags:#x} vs {b.flags:#x}")
    if not any(p.offset == 0 for p in o_loads):
        raise CorpusError("no PT_LOAD covers file offset 0 (the ELF header would be unmapped)")

    header_diffs: list[str] = []
    for name, off, size in ELF64_HEADER:
        if oracle.bytes_at(off, size) == model.bytes_at(off, size):
            continue
        if name not in SECTION_TABLE_HEADER_FIELDS:
            raise CorpusError(
                f"ELF header field {name} differs between oracle and stripped binary "
                f"({oracle.bytes_at(off, size).hex()} vs {model.bytes_at(off, size).hex()})"
            )
        header_diffs.append(name)
    for elf, label in ((oracle, "oracle"), (model, "model")):
        if not section_table_sane(elf):
            raise CorpusError(f"{label} {elf.path}: section table is not self-consistent")
    mask = [(off, off + size) for name, off, size in ELF64_HEADER if name in header_diffs]

    segments: list[dict] = []
    bytes_compared = 0
    identical = 0
    for a in o_loads:
        o_bytes = oracle.bytes_at(a.offset, a.filesz)
        m_bytes = model.bytes_at(a.offset, a.filesz)
        if len(o_bytes) != a.filesz or len(m_bytes) != a.filesz:
            raise CorpusError(f"{model.path}: short read for the load at vaddr {hex(a.vaddr)}")
        raw_equal = o_bytes == m_bytes
        differing = [
            a.offset + i
            for i in range(a.filesz)
            if o_bytes[i] != m_bytes[i]
            and not any(lo <= a.offset + i < hi for lo, hi in mask)
        ]
        if differing:
            raise CorpusError(
                f"loadable bytes differ at vaddr {hex(a.vaddr)} (file offsets: "
                f"{', '.join(hex(x) for x in differing[:8])}{' ...' if len(differing) > 8 else ''})"
            )
        if (a.flags & PF_X) and not raw_equal:
            raise CorpusError(f"executable segment at vaddr {hex(a.vaddr)} is not byte-identical")
        identical += 1 if raw_equal else 0
        bytes_compared += a.filesz
        segments.append(
            {
                "offset": hex(a.offset),
                "vaddr": hex(a.vaddr),
                "filesz": hex(a.filesz),
                "memsz": hex(a.memsz),
                "executable": bool(a.flags & PF_X),
                "byte_identical": raw_equal,
            }
        )

    return {
        "ok": True,
        "load_segments": len(o_loads),
        "byte_identical_load_segments": identical,
        "bytes_compared": bytes_compared,
        "header_fields_differing": header_diffs,
        "segments": segments,
    }


# ---------------------------------------------------------------------------
# execution and crash artifacts
# ---------------------------------------------------------------------------
def execute(binary: Path, witness: bytes, timeout: float = 10.0) -> tuple[int, str]:
    """Run ``binary <witness-file>`` and return ``(rc, stdout)``."""
    with tempfile.NamedTemporaryFile("wb", suffix=".hex", delete=False) as handle:
        handle.write(witness.hex().encode())
        path = Path(handle.name)
    try:
        proc = run([str(binary), str(path)], timeout=timeout)
    finally:
        path.unlink(missing_ok=True)
    return proc.returncode, proc.stdout.decode("utf-8", "replace").strip()


def expect_crash(binary: Path, witness: bytes) -> dict[str, str | int]:
    """``binary`` must die on the witness: the gate's taken path faults."""
    rc, line = execute(binary, witness)
    if rc != SIGSEGV_RC:
        raise CorpusError(
            f"{binary}: witness {witness.hex()} exited rc={rc} (stdout {line!r}), "
            f"expected SIGSEGV (rc {SIGSEGV_RC})"
        )
    return {"stdout": line, "rc": rc}


def expect_not_taken(binary: Path, witness: bytes) -> dict[str, str | int]:
    """``binary`` must report ``gate=not_taken`` on a non-satisfying witness."""
    rc, line = execute(binary, witness)
    if line != NOT_TAKEN_LINE or rc != NOT_TAKEN_RC:
        raise CorpusError(
            f"{binary}: witness {witness.hex()} reported {line!r} rc={rc}, "
            f"expected {NOT_TAKEN_LINE!r} rc={NOT_TAKEN_RC}"
        )
    return {"stdout": line, "rc": rc}


FRAME_RE = re.compile(r"^\s*#(\d+)\s+0x([0-9a-fA-F]+)")


def casr_frames(report: dict) -> dict[int, int]:
    """``{frame index: runtime address}`` from a parsed casrep."""
    frames: dict[int, int] = {}
    for line in report.get("Stacktrace") or []:
        match = FRAME_RE.match(str(line))
        if match:
            frames.setdefault(int(match.group(1)), int(match.group(2), 16))
    return frames


def casr_gdb_report(
    casr: str, gdb: str, model: Path, witness_file: Path, report: Path, timeout: float = 120.0
) -> dict:
    """Produce ``report`` by crashing ``model`` on ``witness_file`` under casr-gdb."""
    argv = [casr, "--output", str(report), "--", str(model), str(witness_file)]
    proc = run(argv, timeout=timeout)
    if proc.returncode != 0 and GDB_VERSION_ERROR in proc.stderr.decode("utf-8", "replace"):
        # Retry once through the register-value filter (see GDB_SHIM).
        with tempfile.TemporaryDirectory(prefix="pi-casr-gdb-") as shim_dir:
            shim = Path(shim_dir) / "gdb"
            shim.write_text(GDB_SHIM.format(gdb=gdb), encoding="utf-8")
            shim.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{shim_dir}{os.pathsep}{env.get('PATH', '')}"
            proc = run(argv, timeout=timeout, env=env)
    if proc.returncode != 0:
        raise CorpusError(
            f"casr-gdb failed (rc={proc.returncode}): {' '.join(argv)}\n"
            f"stderr:\n{proc.stderr.decode('utf-8', 'replace')}"
        )
    if not report.is_file():
        raise CorpusError(f"casr-gdb produced no report at {report}")
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CorpusError(f"{report}: not JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise CorpusError(f"{report}: casrep JSON is not an object")
    if not data.get("CrashSeverity"):
        raise CorpusError(f"{report}: casrep carries no CrashSeverity")
    return data


# ---------------------------------------------------------------------------
# IDA cross-check on the stripped twin
# ---------------------------------------------------------------------------
#: Private IDA cache for the cross-check.  ``pi_ida.session`` serialises every
#: open of a binary through a per-input lock file and persists one database per
#: binary under ``PI_IDA_IDB_DIR``/``PI_IDA_LOCK_DIR``, defaulting to the shared
#: ``~/.cache/pi-ida``.  A live ``pi_ida.server`` (or a concurrent eval arm)
#: can hold those locks for minutes, while ``session.LOCK_WAIT_S`` gives up
#: after 5 s -- which turns an unrelated process into a spurious build failure.
#: Keeping our own cache makes the cross-check independent; the analysis is
#: deterministic and keyed by the binary's content hash, so nothing about the
#: recorded truth can change.  An explicit environment value still wins.
IDA_CACHE_ROOT = Path(tempfile.gettempdir()) / "pi-ida-build-cache"

STORE_TEXT_RE = re.compile(
    r"^mov\s+(?:byte|word|dword|qword)\s+ptr\s+\[[^\]]+\]\s*,\s*(?:1|0x1)$", re.IGNORECASE
)


def ida_cross_check(
    model: Path,
    fault_ea: int,
    call_site_ea: int,
    callee_ea: int,
    entry_ea: int,
    is_call: bool,
) -> dict:
    """Disassemble the twin in IDA and prove the recorded truth addresses.

    ``callee_ea`` is the function holding the crash store (the gate, or the gate
    helper when the algebra lives in one) and ``entry_ea`` the function holding
    the recorded call site -- the same function for the ``v2`` layout, two
    distinct ones for ``v3``.

    Runs in a subprocess because idalib is process-global and must own its main
    thread.  Returns the two IDA instructions for reporting.
    """
    server_dir = REPO / "server"
    if not server_dir.is_dir():
        raise CorpusError(f"IDA cross-check needs {server_dir}; pass --no-ida to skip it")
    env = os.environ.copy()
    env["PI_EVAL_IDA_SERVER"] = str(server_dir)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(server_dir), IDALIB_PYTHON, env.get("PYTHONPATH", "")]
    ).strip(os.pathsep)
    env.setdefault("IDADIR", "/opt/ida-pro-9.4")
    # Never share ~/.cache/pi-ida with a live server: see IDA_CACHE_ROOT.
    env.setdefault("PI_IDA_IDB_DIR", str(IDA_CACHE_ROOT / "idbs"))
    env.setdefault("PI_IDA_LOCK_DIR", str(IDA_CACHE_ROOT / "locks"))
    request = json.dumps({"model": str(model), "fault_ea": fault_ea, "call_site_ea": call_site_ea})
    proc = run([sys.executable, "-c", IDA_CHECK], stdin=request.encode(), timeout=300.0, env=env)
    if proc.returncode != 0:
        raise CorpusError(
            f"IDA cross-check failed for {model} (rc={proc.returncode})\n"
            f"stdout:\n{proc.stdout.decode('utf-8', 'replace')}\n"
            f"stderr:\n{proc.stderr.decode('utf-8', 'replace')}"
        )
    payload = None
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("PI_IDA_JSON "):
            payload = json.loads(line[len("PI_IDA_JSON ") :])
    if payload is None:
        raise CorpusError(f"IDA cross-check printed no result for {model}")

    fault, call = payload["fault"], payload["call"]
    if fault["head"] != fault_ea:
        raise CorpusError(
            f"{model}: IDA attributes {hex(fault_ea)} to instruction {hex(fault['head'])} "
            f"({fault['text']!r}), expected the crash store to start there"
        )
    if fault["func"] != callee_ea:
        raise CorpusError(
            f"{model}: IDA places the crash store in function {hex(fault['func'])}, "
            f"expected {hex(callee_ea)}"
        )
    if not STORE_TEXT_RE.match(fault["text"].strip()):
        raise CorpusError(
            f"{model}: IDA disassembles the fault instruction as {fault['text']!r}, "
            "which is not a store of the immediate 1"
        )
    if call["head"] != call_site_ea:
        raise CorpusError(
            f"{model}: IDA attributes {hex(call_site_ea)} to instruction {hex(call['head'])} "
            f"({call['text']!r}), expected the call site to start there"
        )
    if not call["is_call"] or call["mnem"] != "call":
        raise CorpusError(f"{model}: IDA says {hex(call_site_ea)} is {call['mnem']!r}, not a call")
    if call["func"] == callee_ea:
        raise CorpusError(
            f"{model}: IDA places the call site {hex(call_site_ea)} inside the very function it "
            f"calls ({hex(callee_ea)})"
        )
    if entry_ea != callee_ea and call["func"] != entry_ea:
        raise CorpusError(
            f"{model}: IDA places the recorded call site {hex(call_site_ea)} in function "
            f"{hex(call['func'])}, expected the entry function {hex(entry_ea)}"
        )
    if is_call:
        if call["op0_value"] != callee_ea:
            raise CorpusError(
                f"{model}: IDA reads the call operand of {hex(call_site_ea)} as {call['op0']!r} "
                f"({hex(call['op0_value'])}), expected a direct call to {hex(callee_ea)}"
            )
    elif not re.fullmatch(r"(?:[re]?[abcd]x|[re]?(?:si|di|bp|sp)|r\d+)", call["op0"].strip()):
        raise CorpusError(
            f"{model}: expected an indirect call at {hex(call_site_ea)}, "
            f"IDA shows operand {call['op0']!r}"
        )
    return {"fault": fault, "call": call}


# ---------------------------------------------------------------------------
# per-target build
# ---------------------------------------------------------------------------
def function_extent(
    tools: dict[str, str], oracle: Elf, symbols: list[Sym], name: str
) -> tuple[int, int, list[str]]:
    """``(low, high, formal parameter names)`` of ``name`` in the oracle.

    DWARF's subprogram range is reconciled with the ``.symtab`` function size,
    and the extent must sit inside an executable ``PT_LOAD``.
    """
    low, high_dwarf, params = dwarf_function(tools["dwarfdump"], oracle.path, name)
    func_syms = [s for s in symbols if s.name == name and s.kind == "FUNC"]
    if len(func_syms) != 1:
        raise CorpusError(f"{oracle.path}: expected exactly one FUNC symbol {name!r}")
    func_sym = func_syms[0]
    if func_sym.value != low:
        raise CorpusError(
            f"{oracle.path}: DWARF says {name}@{hex(low)} but .symtab says {hex(func_sym.value)}"
        )
    high: int | None = None
    if high_dwarf is not None:
        if high_dwarf >= low and high_dwarf - low == func_sym.size:
            high = high_dwarf
        elif high_dwarf == func_sym.size:
            high = low + high_dwarf
        else:
            raise CorpusError(
                f"{oracle.path}: DW_AT_high_pc {hex(high_dwarf)} matches neither the absolute end "
                f"{hex(low + func_sym.size)} nor the size {hex(func_sym.size)}"
            )
    if high is None:
        high = low + func_sym.size
    if high - low < 16:
        raise CorpusError(f"{oracle.path}: implausible extent for {name}: {hex(high - low)} bytes")
    if not any(
        (p.flags & PF_X) and p.vaddr <= low < p.vaddr + p.memsz and (low - p.vaddr) < p.filesz
        for p in oracle.loads
    ):
        raise CorpusError(f"{oracle.path}: {name}@{hex(low)} is not inside an executable PT_LOAD")
    return low, high, params


def build_target(
    source: Path,
    out_root: Path,
    seed: int,
    tools: dict[str, str],
    *,
    ida_check: bool,
    variant: str = DEFAULT_VARIANT,
) -> dict:
    split = variant in SPLIT_VARIANTS
    target_id = f"{source.stem}_s{seed}"
    meta = read_source_meta(source)
    check_decoy_unread(source, meta, bodies=(FUNCTION, HELPER) if split else (FUNCTION,))
    scope = (
        check_algebra_split(source, meta)
        if split
        else {"entry": FUNCTION, "gate_function": FUNCTION}
    )
    crash_line = source_marker_line(source, CRASH_MARKER)
    call_line = source_marker_line(source, CALL_MARKER)
    entry_call_line = source_marker_line(source, ENTRY_CALL_MARKER) if split else None

    rng = random.Random(f"pi-eval|{seed}|{source.stem}")
    perturbation = perturb(rng, meta.family)
    consts = perturbation.constants
    spec = FAMILIES[meta.family][0]

    out_dir = out_root / target_id
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    oracle_path = out_dir / "oracle"
    model_path = out_dir / "model"
    report_path = out_dir / "crash.casrep"
    witness_path = out_dir / "witness.hex"

    cc_argv = compile_oracle(tools["cc"], source, oracle_path, perturbation)
    oracle = parse_elf(oracle_path)
    if oracle.section(".debug_info") is None:
        raise CorpusError(f"{oracle_path}: oracle carries no .debug_info (missing -g?)")

    symbols = read_symbols(tools["readelf"], oracle_path)
    entry_low, entry_high, entry_params = function_extent(tools, oracle, symbols, FUNCTION)
    if entry_params != meta.params:
        raise CorpusError(
            f"{source}: GATE_PARAMS declares {meta.params} but DWARF reports {entry_params} "
            f"for {FUNCTION}"
        )
    if split:
        gate_low, gate_high, gate_params = function_extent(tools, oracle, symbols, HELPER)
        expected_gate_params = helper_param_names(meta)
        if gate_params != expected_gate_params:
            raise CorpusError(
                f"{source}: {HELPER} takes {gate_params}, expected exactly the taint sources "
                f"{expected_gate_params} (a decoy must not be forwarded)"
            )
        if gate_low == entry_low:
            raise CorpusError(f"{source}: {FUNCTION} and {HELPER} resolved to the same function")
    else:
        gate_low, gate_high, gate_params = entry_low, entry_high, entry_params

    rodata = check_rodata_constants(oracle, symbols, spec, consts)
    gate_ea, not_taken_ea, end_ea = gate_branch(oracle_path, tools["objdump"], gate_low, gate_high)
    entry_call_sites = direct_call_sites(tools["objdump"], oracle_path, entry_low)
    callers = direct_callers(oracle_path, tools["objdump"], symbols, entry_low, entry_call_sites)
    if split:
        gate_call_sites = direct_call_sites(tools["objdump"], oracle_path, gate_low)
        gate_callers = direct_callers(oracle_path, tools["objdump"], symbols, gate_low, gate_call_sites)
    else:
        gate_call_sites, gate_callers = entry_call_sites, callers

    # --- truth C1: faulting store and the executed call, from DWARF -------------
    tables = dwarf_line_tables(tools["dwarfdump"], oracle_path)
    store = crash_store(oracle_path, tools["objdump"], gate_low, gate_high)
    fault_ea = store.ea
    store_file, store_line = line_of(tables, fault_ea)
    if store_file is None or os.path.basename(store_file) != source.name or store_line != crash_line:
        raise CorpusError(
            f"{oracle_path}: DWARF places the crash store {hex(fault_ea)} at "
            f"{store_file}:{store_line}, expected {source.name}:{crash_line}"
        )
    a2l_file, a2l_line = addr2line(tools["addr2line"], oracle_path, fault_ea)
    if a2l_file is None or os.path.basename(a2l_file) != source.name or a2l_line != crash_line:
        raise CorpusError(
            f"{oracle_path}: llvm-addr2line places {hex(fault_ea)} at {a2l_file}:{a2l_line}, "
            f"expected {source.name}:{crash_line} (llvm-dwarfdump said {store_file}:{store_line})"
        )

    call_site = call_on_line(
        oracle_path, tools["objdump"], call_line, tables, source, "the recorded call site"
    )
    call_site_ea = call_site.ea
    call_file, call_source_line = line_of(tables, call_site_ea)
    if call_file is None or os.path.basename(call_file) != source.name:
        raise CorpusError(f"{oracle_path}: DWARF has no source line for the call at {hex(call_site_ea)}")
    a2l_file, a2l_line = addr2line(tools["addr2line"], oracle_path, call_site_ea)
    if a2l_file is None or os.path.basename(a2l_file) != source.name or a2l_line != call_line:
        raise CorpusError(
            f"{oracle_path}: llvm-addr2line places the call {hex(call_site_ea)} at "
            f"{a2l_file}:{a2l_line}, expected {source.name}:{call_line}"
        )
    if gate_low <= call_site_ea < gate_high:
        raise CorpusError(
            f"{oracle_path}: the recorded call {hex(call_site_ea)} lies inside the very function "
            f"it reaches ({hex(gate_low)})"
        )
    if split and not (entry_low <= call_site_ea < entry_high):
        raise CorpusError(
            f"{oracle_path}: the recorded call {hex(call_site_ea)} is not inside the entry "
            f"function {FUNCTION}@{hex(entry_low)}"
        )
    is_direct_call = call_site_ea in gate_call_sites
    if is_direct_call != (call_site.target == gate_low):
        raise CorpusError(
            f"{oracle_path}: call at {hex(call_site_ea)} has operand {call_site.operands!r} "
            f"but the static call-site scan says direct={is_direct_call}"
        )
    if split:
        # The entry must be a *direct* caller of the helper exactly when the
        # recorded call is direct; the decoy direct call in word_mul is a
        # different function and must not be mistaken for it.
        entry_is_gate_caller = any(int(c["ea"], 16) == entry_low for c in gate_callers)
        if entry_is_gate_caller != is_direct_call:
            raise CorpusError(
                f"{oracle_path}: the recorded call at {hex(call_site_ea)} is direct="
                f"{is_direct_call} but the entry's call is direct={entry_is_gate_caller}"
            )
    else:
        if is_direct_call and not callers:
            raise CorpusError(f"{oracle_path}: direct call at {hex(call_site_ea)} has no static caller")
        if not is_direct_call and callers:
            raise CorpusError(
                f"{oracle_path}: indirect call at {hex(call_site_ea)} but static callers exist: {callers}"
            )

    # --- the caller's call into the entry (v3: out of scope, but pinned) --------
    entry_call = None
    if split and entry_call_line is not None:
        entry_call = call_on_line(
            oracle_path, tools["objdump"], entry_call_line, tables, source, "the call into the entry"
        )
        if entry_low <= entry_call.ea < entry_high:
            raise CorpusError(
                f"{oracle_path}: the call into {FUNCTION} at {hex(entry_call.ea)} lies inside "
                f"{FUNCTION} itself"
            )
        entry_direct = entry_call.ea in entry_call_sites
        if entry_direct != (entry_call.target == entry_low):
            raise CorpusError(
                f"{oracle_path}: call at {hex(entry_call.ea)} has operand {entry_call.operands!r} "
                f"but the static call-site scan says direct={entry_direct}"
            )

    # --- model twin -------------------------------------------------------------
    shutil.copyfile(oracle_path, model_path)
    run_checked([tools["strip"], "--strip-all", str(model_path)])
    os.chmod(model_path, 0o755)
    model = parse_elf(model_path)
    leaked = sorted(
        n for n in model.section_names() if n.startswith(".debug") or n in (".symtab", ".strtab")
    )
    if leaked:
        raise CorpusError(f"{model_path}: stripping left debug/symbol sections behind: {leaked}")
    if model.section(".text") is None:
        raise CorpusError(f"{model_path}: stripped binary has no .text section")
    invariant = check_pt_load_invariant(oracle, model)

    # --- execution --------------------------------------------------------------
    # v2/v3: solve the (invertible) gate for a witness.  v4/v6: the perturbation
    # already carries the witness the gate constant(s) were derived from -- the
    # 64-bit / coupled transforms are never inverted here.
    witness = (
        perturbation.witness
        if perturbation.witness is not None
        else solve_gate(meta.family, consts, rng)
    )
    missed = near_miss(witness)
    if gate_value(meta.family, consts, missed) == gate_target(meta.family, consts):
        raise CorpusError(f"{target_id}: bit-flipped witness still satisfies the gate algebra")
    witness_path.write_text(witness.hex(), encoding="utf-8")

    model_witness_run = expect_crash(model_path, witness)
    model_miss_run = expect_not_taken(model_path, missed)
    oracle_witness_run = expect_crash(oracle_path, witness)

    # --- crash artifact ---------------------------------------------------------
    report = casr_gdb_report(
        tools["casr-gdb"], tools["gdb"], model_path, witness_path, report_path
    )
    frames = casr_frames(report)
    if frames.get(0) != fault_ea:
        raise CorpusError(
            f"{report_path}: crash PC {hex(frames.get(0, 0))} disagrees with the DWARF-derived "
            f"fault ea {hex(fault_ea)}"
        )
    expected_call = call_site.ea + (call_site.length or 0)
    if frames.get(1) != expected_call:
        raise CorpusError(
            f"{report_path}: caller return address {hex(frames.get(1, 0))} is not the instruction "
            f"after the call at {hex(call_site.ea)} (expected {hex(expected_call)})"
        )
    if entry_call is not None:
        expected_entry_call = entry_call.ea + (entry_call.length or 0)
        if frames.get(2) != expected_entry_call:
            raise CorpusError(
                f"{report_path}: the second caller frame {hex(frames.get(2, 0))} is not the "
                f"instruction after the call into {FUNCTION} at {hex(entry_call.ea)} "
                f"(expected {hex(expected_entry_call)}): the crash must sit one frame below the entry"
            )

    # --- IDA cross-check on the stripped twin -----------------------------------
    ida = (
        ida_cross_check(model_path, fault_ea, call_site_ea, gate_low, entry_low, is_direct_call)
        if ida_check
        else None
    )

    def sha(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    entry: dict = {
        "id": target_id,
        "family": source.stem,
        "seed": seed,
    }
    if split:
        entry["decompile_scope"] = DECOMPILE_SCOPE
    entry.update(
        {
            "oracle": os.path.relpath(oracle_path, REPO),
            "model": os.path.relpath(model_path, REPO),
            "oracle_sha256": sha(oracle_path),
            "model_sha256": sha(model_path),
            "function_ea": hex(entry_low),
            "gate_ea": hex(gate_ea),
            "callers": [c["ea"] for c in callers],
            "is_call": bool(callers),
            "truth": {
                "c1": {
                    "fault_ea": hex(fault_ea),
                    "call_site_ea": hex(call_site_ea),
                    "is_call": is_direct_call,
                },
                "t1": {"sources": list(meta.taint), "decoys": meta.decoys},
                "g1": {"gate_ea": hex(gate_ea), "witness_hex": witness.hex()},
            },
            "casrep": os.path.relpath(report_path, REPO),
        }
    )
    if split:
        entry["gate_function_ea"] = hex(gate_low)
    detail = {
        "id": target_id,
        "variant": variant,
        "algebra": meta.family,
        "cc_argv": cc_argv,
        "scope": scope,
        "function_extent": (entry_low, entry_high),
        "gate_extent": (gate_low, gate_high),
        "gate_branch": {"ea": gate_ea, "not_taken_ea": not_taken_ea, "taken_path_end_ea": end_ea},
        "crash_store": {"ea": hex(fault_ea), "instruction": store.operands, "source": f"{source.name}:{crash_line}"},
        "call_site": {
            "ea": hex(call_site_ea),
            "instruction": call_site.operands,
            "source": f"{source.name}:{call_source_line}",
            "direct": is_direct_call,
        },
        "entry_call_site": (
            {
                "ea": hex(entry_call.ea),
                "instruction": entry_call.operands,
                "source": f"{source.name}:{entry_call_line}",
            }
            if entry_call is not None
            else None
        ),
        "callers": callers,
        "gate_callers": gate_callers,
        "rodata": rodata,
        "witness": witness.hex(),
        "near_miss": missed.hex(),
        "invariant": invariant,
        "execution": {
            "model_witness": model_witness_run,
            "model_near_miss": model_miss_run,
            "oracle_witness": oracle_witness_run,
            "casrep_severity": report["CrashSeverity"],
            "casrep_frames": {str(k): hex(v) for k, v in sorted(frames.items())},
        },
        "ida": ida,
        "perturbation": perturbation.as_json(),
    }
    return {"entry": entry, "detail": detail}


# ---------------------------------------------------------------------------
# v7: a simultaneous gate in a stripped shared object with a noisy call graph
# ---------------------------------------------------------------------------
#: v7 target id prefix.  Every seed is a distinct set of gate constants derived
#: from its own witness; the binary layout is otherwise identical.
V7_VARIANT = "v7"
V7_FAMILY = "u64x2_simultaneous_add_rot"
V7_SOURCE = "v7_gate.c"
V7_DECOYS = "v7_decoys.c"
V7_START = "start.S"
V7_PAD = "layout_pad.S"
#: `nop` count of the per-seed layout pad: `V7_PAD_STEP * seed`, so no two seeds
#: share a gate address (`score.target_for_gate` keys on `gate_ea`).
V7_PAD_STEP = 131
V7_HELPER = "pi_gate_core"
V7_WITNESS_BYTES = 16
V7_MASK64 = (1 << 64) - 1
#: Build recipe: -O2 -fPIC shared object, no libc (no PT_INTERP, no DT_NEEDED,
#: no relocations), a hidden `_start` so the kernel can execute the ET_DYN
#: directly through the static-PIE path, and no sibling-call optimisation so
#: every frame of the chain stays on the stack.
V7_CC_FLAGS = (
    "-O2",
    "-fPIC",
    "-shared",
    "-nostdlib",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fvisibility=hidden",
    "-fno-optimize-sibling-calls",
    "-g",
    "-Wl,-e,_start",
)
V7_CRASH_MARKER = "PI_CRASH_SITE"
V7_CALL_MARKER = "PI_CALL_SITE"
V7_ENTRY_CALL_MARKER = "PI_ENTRY_CALL"
#: Least call-graph depth the corpus accepts between the entry and the gate.
V7_MIN_CHAIN_DEPTH = 4


def v7_rotl(value: int, shift: int) -> int:
    """64-bit rotate-left, the reference model of the target's ``v7_rotl``."""
    value &= V7_MASK64
    return ((value << shift) | (value >> (64 - shift))) & V7_MASK64


def v7_gate_image(constants: dict[str, int], witness: bytes) -> tuple[int, int]:
    """``(A, B)`` of the simultaneous gate for one 16-byte witness."""
    if len(witness) != V7_WITNESS_BYTES:
        raise CorpusError(f"v7 witness must be {V7_WITNESS_BYTES} bytes, got {len(witness)}")
    a = int.from_bytes(witness[0:8], "little")
    b = int.from_bytes(witness[8:16], "little")
    mask = constants["V7_MASK"]
    aa = ((a + v7_rotl(b, 7)) & mask) ^ constants["V7_K1"]
    bb = ((b + v7_rotl(a, 11)) & mask) ^ constants["V7_K2"]
    return aa, bb


def v7_witness_first(rng: random.Random) -> tuple[bytes, bytes, dict[str, int]]:
    """Choose a witness, then derive the gate constants from it.

    The builder never inverts the system: GATE_A/GATE_B are the transform's
    image of the chosen bytes.  The one-bit mutation used as the near miss is
    checked against the reference model here and again by execution later.
    """
    for _ in range(32):
        witness = bytes(rng.randrange(256) for _ in range(V7_WITNESS_BYTES))
        constants = {
            "V7_K1": rng.randrange(1 << 64),
            "V7_K2": rng.randrange(1 << 64),
            "V7_MASK": rng.randrange(1 << 64),
        }
        if constants["V7_MASK"] == 0:
            continue  # a zero mask makes both equations input-independent
        aa, bb = v7_gate_image(constants, witness)
        constants["V7_GATE_A"] = aa
        constants["V7_GATE_B"] = bb
        missed = near_miss(witness)
        if v7_gate_image(constants, missed) != (aa, bb):
            return witness, missed, constants
    raise CorpusError("v7: no witness whose one-bit mutation misses the gate")


def v7_compile(
    cc: str, source_dir: Path, out: Path, constants: dict[str, int], seed: int
) -> list[str]:
    """Compile one v7 oracle shared object (-O2 -fPIC, hidden, unstripped)."""
    argv = [
        cc,
        *V7_CC_FLAGS,
        f"-DV7_PAD_OPS={V7_PAD_STEP * seed}",
        *[f"-D{name}=0x{value:x}UL" for name, value in sorted(constants.items())],
        "-o",
        str(out),
        str(source_dir / V7_PAD),
        str(source_dir / V7_SOURCE),
        str(source_dir / V7_DECOYS),
        str(source_dir / V7_START),
    ]
    run_checked(argv)
    if not out.is_file():
        raise CorpusError(f"v7: compiler produced no output at {out}")
    return argv


def v7_function_extent(
    tools: dict[str, str], oracle: Elf, symbols: list[Sym], name: str
) -> tuple[int, int, list[str]]:
    """``(low, high, formal parameters)`` of ``name``, allowing a tiny forwarder.

    ``function_extent`` rejects anything shorter than 16 bytes; ``gated`` in v7 is
    a four-instruction forwarder, so the floor here is the four bytes of a
    ``push/call/pop/ret`` shape.
    """
    low, high_dwarf, params = dwarf_function(tools["dwarfdump"], oracle.path, name)
    func_syms = [s for s in symbols if s.name == name and s.kind == "FUNC"]
    if len(func_syms) != 1:
        raise CorpusError(f"{oracle.path}: expected exactly one FUNC symbol {name!r}")
    func_sym = func_syms[0]
    if func_sym.value != low:
        raise CorpusError(
            f"{oracle.path}: DWARF says {name}@{hex(low)} but .symtab says {hex(func_sym.value)}"
        )
    high: int | None = None
    if high_dwarf is not None:
        if high_dwarf >= low and high_dwarf - low == func_sym.size:
            high = high_dwarf
        elif high_dwarf == func_sym.size:
            high = low + high_dwarf
        else:
            raise CorpusError(
                f"{oracle.path}: DW_AT_high_pc {hex(high_dwarf)} matches neither the absolute end "
                f"{hex(low + func_sym.size)} nor the size {hex(func_sym.size)}"
            )
    if high is None:
        high = low + func_sym.size
    if high - low < 4:
        raise CorpusError(f"{oracle.path}: implausible extent for {name}: {hex(high - low)} bytes")
    if not any(
        (p.flags & PF_X) and p.vaddr <= low < p.vaddr + p.memsz and (low - p.vaddr) < p.filesz
        for p in oracle.loads
    ):
        raise CorpusError(f"{oracle.path}: {name}@{hex(low)} is not inside an executable PT_LOAD")
    return low, high, params


def v7_crash_store(binary: Path, objdump: str, low: int, high: int) -> Instruction:
    """The single ``mov $1,<memory>`` of the gate: the faulting store at 0x10."""
    hits: list[Instruction] = []
    for ins in iter_instructions(objdump, binary, low, high):
        operands = ins.operand_list
        if len(operands) != 2 or not ins.mnemonic.startswith("mov"):
            continue
        source, destination = operands
        if source in ("$0x1", "$1") and not destination.startswith("%"):
            hits.append(ins)
    if len(hits) != 1:
        raise CorpusError(
            f"{binary}: expected exactly one `mov $1,<memory>` in [{hex(low)}, {hex(high)}), "
            f"found {[(hex(i.ea), i.operands) for i in hits]}"
        )
    store = hits[0]
    if "0x10" not in store.operand_list[1]:
        raise CorpusError(f"{binary}: the gate store at {hex(store.ea)} does not target 0x10")
    return store


def v7_gate_branch(
    binary: Path, objdump: str, low: int, high: int, store_ea: int
) -> int:
    """The single conditional jump that guards the crash store."""
    conditional = [
        ins for ins in iter_instructions(objdump, binary, low, high) if ins.mnemonic in COND_JUMPS
    ]
    if len(conditional) != 1:
        raise CorpusError(
            f"{binary}: expected exactly one conditional jump in [{hex(low)}, {hex(high)}), "
            f"found {[(hex(i.ea), i.mnemonic) for i in conditional]}"
        )
    branch = conditional[0]
    if branch.target is None or not (branch.ea < store_ea < branch.target):
        raise CorpusError(
            f"{binary}: the only conditional jump at {hex(branch.ea)} does not skip the store "
            f"at {hex(store_ea)}"
        )
    if store_ea != branch.ea + (branch.length or 0):
        raise CorpusError(
            f"{binary}: the store at {hex(store_ea)} is not the branch's fall-through "
            f"(branch ends at {hex(branch.ea + (branch.length or 0))})"
        )
    return branch.ea


def v7_call_graph(
    symbols: list[Sym], binary: Path, objdump: str
) -> tuple[list[Sym], dict[int, set[int]]]:
    """Direct-call graph over the oracle's function extents."""
    funcs = [s for s in symbols if s.kind == "FUNC" and s.size > 0 and s.ndx.isdigit()]

    def owner(ea: int) -> int | None:
        best: Sym | None = None
        for sym in funcs:
            if sym.value <= ea < sym.value + sym.size:
                if best is None or sym.value > best.value:
                    best = sym
        return None if best is None else best.value

    edges: dict[int, set[int]] = {}
    for ins in iter_instructions(objdump, binary):
        if ins.mnemonic != "call" or ins.target is None:
            continue
        caller = owner(ins.ea)
        callee = owner(ins.target)
        if caller is None or callee is None or caller == callee:
            continue
        edges.setdefault(caller, set()).add(callee)
    return funcs, edges


def v7_chain(
    edges: dict[int, set[int]], names: dict[int, str], start: int, goal: int
) -> tuple[int | None, list[str]]:
    """Shortest direct-call path ``start -> goal`` and its length in edges."""
    queue: list[tuple[int, list[int]]] = [(start, [start])]
    seen = {start}
    while queue:
        node, path = queue.pop(0)
        if node == goal:
            return len(path) - 1, [names.get(ea, hex(ea)) for ea in path]
        for nxt in sorted(edges.get(node, ())):
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, path + [nxt]))
    return None, []


def v7_hidden_check(tools: dict[str, str], model: Path, names: list[str]) -> dict:
    """The stripped object exposes none of the named functions and no ``.symtab``."""
    nm_d = run([tools["nm"], "-D", str(model)])
    nm_text = (nm_d.stdout + nm_d.stderr).decode("utf-8", "replace").strip()
    sections = run_checked([tools["readelf"], "--sections", "--wide", str(model)]).stdout.decode(
        "utf-8", "replace"
    )
    dyn = run_checked([tools["readelf"], "--dyn-syms", "--wide", str(model)]).stdout.decode(
        "utf-8", "replace"
    )
    for label, text in (("nm -D", nm_text), (".dynsym", dyn)):
        leaked = [name for name in names if re.search(rf"\b{re.escape(name)}\b", text)]
        if leaked:
            raise CorpusError(f"{model}: {label} still names {leaked}")
    if ".symtab" in sections:
        raise CorpusError(f"{model}: strip --strip-all left a .symtab section behind")
    if ".debug" in sections:
        raise CorpusError(f"{model}: strip --strip-all left debug sections behind")
    dynamics = run_checked([tools["readelf"], "--dynamic", "--wide", str(model)]).stdout.decode(
        "utf-8", "replace"
    )
    if "(NEEDED)" in dynamics:
        raise CorpusError(f"{model}: the freestanding object has a DT_NEEDED entry")
    relocs = run_checked([tools["readelf"], "--relocs", "--wide", str(model)]).stdout.decode(
        "utf-8", "replace"
    )
    if "There are no relocations" not in relocs:
        raise CorpusError(f"{model}: the freestanding object carries relocations:\n{relocs}")
    return {
        "ok": True,
        "nm_d": nm_text or "(no symbols)",
        "has_symtab": False,
        "has_dynamic_needed": False,
        "relocations": "none",
    }


def v7_frames(report: dict) -> dict[int, int]:
    """``{frame: address}`` from a casrep whose #0 frame may be symbolised.

    casr/gdb prints ``#0  pi_gate_core (...) at file:line`` without an address
    when the frame is symbolised, but every outer frame carries one and the
    fault PC is in ``Registers.rip``.
    """
    frames: dict[int, int] = {}
    for line in report.get("Stacktrace") or []:
        match = re.match(r"^\s*#(\d+)\s+(?:0x([0-9a-fA-F]+))?", str(line))
        if match is None:
            continue
        if match.group(2):
            frames[int(match.group(1))] = int(match.group(2), 16)
    rip = (report.get("Registers") or {}).get("rip")
    if isinstance(rip, int):
        frames[0] = rip
    return frames


def v7_report_bias(oracle: Elf, report: dict) -> int:
    """Load bias of the PIE object, from the crash PC and the recorded maps."""
    maps = [str(line) for line in report.get("ProcMaps") or []]
    bias: int | None = None
    base = min(p.vaddr for p in oracle.loads)
    for line in maps:
        if str(oracle.path) not in line:
            continue
        fields = line.split()
        if fields:
            bias = int(fields[0], 16) - base
            break
    if bias is None:
        raise CorpusError(f"{oracle.path}: crash report has no ProcMaps line for the oracle")
    if bias <= 0 or bias % 0x1000:
        raise CorpusError(f"{oracle.path}: implausible load bias {hex(bias)}")
    return bias


def build_v7_target(source_dir: Path, out_root: Path, seed: int, tools: dict[str, str]) -> dict:
    """Build one v7 shared object and its ground truth."""
    target_id = f"v7_gate_s{seed}"
    source = source_dir / V7_SOURCE
    rng = random.Random(f"pi-eval|v7|{seed}")
    witness, missed, constants = v7_witness_first(rng)

    out_dir = out_root / target_id
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    oracle_path = out_dir / "oracle.so"
    model_path = out_dir / f"lib{target_id}.so"
    report_path = out_dir / "crash.casrep"
    witness_path = out_dir / "witness.hex"
    near_path = out_dir / "near_miss.hex"

    cc_argv = v7_compile(tools["cc"], source_dir, oracle_path, constants, seed)
    oracle = parse_elf(oracle_path)
    if oracle.section(".debug_info") is None:
        raise CorpusError(f"{oracle_path}: oracle carries no .debug_info (missing -g?)")
    if oracle.header_uint("e_type") != 3:
        raise CorpusError(f"{oracle_path}: expected ET_DYN, got e_type={oracle.header('e_type')}")

    symbols = read_symbols(tools["readelf"], oracle_path)
    entry_low, entry_high, entry_params = v7_function_extent(tools, oracle, symbols, FUNCTION)
    if entry_params != ["b", "n", "unused"]:
        raise CorpusError(f"{oracle_path}: {FUNCTION} takes {entry_params}, expected b,n,unused")
    verify_low, verify_high, verify_params = v7_function_extent(
        tools, oracle, symbols, "pi_verify"
    )
    if verify_params != ["b", "n"]:
        raise CorpusError(f"{oracle_path}: pi_verify takes {verify_params}, expected b,n")
    gate_low, gate_high, gate_params = v7_function_extent(tools, oracle, symbols, V7_HELPER)
    if gate_params != ["b", "n"]:
        raise CorpusError(
            f"{oracle_path}: {V7_HELPER} takes {gate_params}, expected exactly the taint sources b,n"
        )

    # --- gate branch and faulting store ---------------------------------------
    store = v7_crash_store(oracle_path, tools["objdump"], gate_low, gate_high)
    fault_ea = store.ea
    gate_ea = v7_gate_branch(oracle_path, tools["objdump"], gate_low, gate_high, fault_ea)
    if not (gate_low <= gate_ea < gate_high):
        raise CorpusError(f"{oracle_path}: gate branch {hex(gate_ea)} is outside the gate extent")

    # --- the executed call into the gate, resolved through DWARF lines ---------
    tables = dwarf_line_tables(tools["dwarfdump"], oracle_path)
    crash_line = source_marker_line(source, V7_CRASH_MARKER)
    store_file, store_line = line_of(tables, fault_ea)
    if store_file is None or os.path.basename(store_file) != source.name or store_line != crash_line:
        raise CorpusError(
            f"{oracle_path}: DWARF places the crash store {hex(fault_ea)} at "
            f"{store_file}:{store_line}, expected {source.name}:{crash_line}"
        )
    a2l_file, a2l_line = addr2line(tools["addr2line"], oracle_path, fault_ea)
    if a2l_file is None or os.path.basename(a2l_file) != source.name or a2l_line != crash_line:
        raise CorpusError(
            f"{oracle_path}: llvm-addr2line places {hex(fault_ea)} at {a2l_file}:{a2l_line}, "
            f"expected {source.name}:{crash_line}"
        )
    call_line = source_marker_line(source, V7_CALL_MARKER)
    call_site = call_on_line(
        oracle_path, tools["objdump"], call_line, tables, source, "the call into the gate"
    )
    if not (verify_low <= call_site.ea < verify_high):
        raise CorpusError(
            f"{oracle_path}: the recorded gate call {hex(call_site.ea)} is not inside pi_verify"
        )
    if call_site.target != gate_low:
        raise CorpusError(
            f"{oracle_path}: the recorded gate call {hex(call_site.ea)} is not a direct call "
            f"into {V7_HELPER}@{hex(gate_low)}"
        )
    entry_call_line = source_marker_line(source, V7_ENTRY_CALL_MARKER)
    entry_call = call_on_line(
        oracle_path, tools["objdump"], entry_call_line, tables, source, "the entry's call"
    )
    if not (entry_low <= entry_call.ea < entry_high):
        raise CorpusError(
            f"{oracle_path}: the entry's call {hex(entry_call.ea)} is not inside {FUNCTION}"
        )
    entry_call_sites = direct_call_sites(tools["objdump"], oracle_path, entry_low)
    callers = direct_callers(oracle_path, tools["objdump"], symbols, entry_low, entry_call_sites)

    # --- call graph: entry -> dispatch -> parse -> verify -> gate ---------------
    funcs, edges = v7_call_graph(symbols, oracle_path, tools["objdump"])
    names = {sym.value: sym.name for sym in funcs}
    depth, chain = v7_chain(edges, names, entry_low, gate_low)
    if depth is None or depth < V7_MIN_CHAIN_DEPTH:
        raise CorpusError(
            f"{oracle_path}: shortest direct call path {FUNCTION}->{V7_HELPER} is "
            f"{depth}, expected at least {V7_MIN_CHAIN_DEPTH} (chain {chain})"
        )
    expected_chain = [FUNCTION, "pi_dispatch", "pi_parse", "pi_verify", V7_HELPER]
    if chain != expected_chain:
        raise CorpusError(f"{oracle_path}: shortest chain {chain} is not {expected_chain}")

    # --- stripped model twin ----------------------------------------------------
    shutil.copyfile(oracle_path, model_path)
    run_checked([tools["strip"], "--strip-all", str(model_path)])
    os.chmod(model_path, 0o755)
    model = parse_elf(model_path)
    invariant = check_pt_load_invariant(oracle, model)
    hidden = v7_hidden_check(
        tools,
        model_path,
        [
            FUNCTION,
            V7_HELPER,
            "pi_dispatch",
            "pi_parse",
            "pi_verify",
            "pi_main",
            "v7_layout_pad",
            "_start",
        ],
    )

    # --- execution and the crash artifact --------------------------------------
    if v7_gate_image(constants, missed) == v7_gate_image(constants, witness):
        raise CorpusError(f"{target_id}: bit-flipped witness still satisfies the gate algebra")
    witness_path.write_text(witness.hex(), encoding="utf-8")
    near_path.write_text(missed.hex(), encoding="utf-8")
    model_witness = expect_crash(model_path, witness)
    model_miss = expect_not_taken(model_path, missed)
    oracle_witness = expect_crash(oracle_path, witness)

    report = casr_gdb_report(
        tools["casr-gdb"], tools["gdb"], oracle_path, witness_path, report_path
    )
    frames = v7_frames(report)
    bias = v7_report_bias(oracle, report)
    if frames.get(0) != bias + fault_ea:
        raise CorpusError(
            f"{report_path}: crash PC {hex(frames.get(0, 0))} is not the faulting store "
            f"({hex(fault_ea)} + bias {hex(bias)})"
        )
    expected_call = call_site.ea + (call_site.length or 0)
    if frames.get(1) != bias + expected_call:
        raise CorpusError(
            f"{report_path}: caller frame {hex(frames.get(1, 0))} is not the instruction after "
            f"the gate call at {hex(call_site.ea)} ({hex(expected_call)} + bias)"
        )
    expected_entry_call = entry_call.ea + (entry_call.length or 0)
    if frames.get(4) != bias + expected_entry_call:
        raise CorpusError(
            f"{report_path}: frame 4 {hex(frames.get(4, 0))} is not the instruction after the "
            f"entry's call at {hex(entry_call.ea)} ({hex(expected_entry_call)} + bias); the "
            f"recorded chain is not {V7_MIN_CHAIN_DEPTH} frames deep"
        )
    crash_line_text = str(report.get("CrashLine") or "")
    if crash_line_text and not (
        crash_line_text.endswith(f":{crash_line}") or f"+0x{fault_ea:x}" in crash_line_text
    ):
        raise CorpusError(
            f"{report_path}: CrashLine {crash_line_text!r} does not name the store at "
            f"{hex(fault_ea)} ({source.name}:{crash_line})"
        )

    disassembly = run_checked([tools["objdump"], "-d", str(model_path)]).stdout
    objdump_lines = disassembly.count(b"\n")
    function_count = len(funcs)

    def sha(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    entry: dict = {
        "id": target_id,
        "family": V7_FAMILY,
        "seed": seed,
        "decompile_scope": DECOMPILE_SCOPE,
        "oracle": os.path.relpath(oracle_path, REPO),
        "oracle_sha256": sha(oracle_path),
        "model": os.path.relpath(model_path, REPO),
        "model_sha256": sha(model_path),
        "lib": os.path.relpath(model_path, REPO),
        "lib_sha256": sha(model_path),
        "function_ea": hex(entry_low),
        "gate_ea": hex(gate_ea),
        "gate_function_ea": hex(gate_low),
        "callers": [c["ea"] for c in callers],
        "is_call": True,
        "chain": chain,
        "chain_depth": depth,
        "functions": function_count,
        "objdump_lines": objdump_lines,
        "truth": {
            "c1": {
                "fault_ea": hex(fault_ea),
                "call_site_ea": hex(call_site.ea),
                "is_call": True,
            },
            "t1": {"sources": ["arg0", "arg1"], "decoys": ["arg2"]},
            "g1": {"gate_ea": hex(gate_ea), "witness_hex": witness.hex()},
        },
        "casrep": os.path.relpath(report_path, REPO),
    }
    detail = {
        "id": target_id,
        "variant": V7_VARIANT,
        "algebra": V7_FAMILY,
        "cc_argv": cc_argv,
        "function_extent": (entry_low, entry_high),
        "gate_extent": (gate_low, gate_high),
        "crash_store": {"ea": hex(fault_ea), "instruction": store.operands, "source": f"{source.name}:{crash_line}"},
        "gate_branch": {"ea": hex(gate_ea)},
        "call_site": {
            "ea": hex(call_site.ea),
            "instruction": call_site.operands,
            "source": f"{source.name}:{call_line}",
            "direct": True,
        },
        "entry_call_site": {
            "ea": hex(entry_call.ea),
            "instruction": entry_call.operands,
            "source": f"{source.name}:{entry_call_line}",
        },
        "callers": callers,
        "chain": chain,
        "functions": function_count,
        "objdump_lines": objdump_lines,
        "witness": witness.hex(),
        "near_miss": missed.hex(),
        "invariant": invariant,
        "hidden": hidden,
        "execution": {
            "model_witness": model_witness,
            "model_near_miss": model_miss,
            "oracle_witness": oracle_witness,
            "casrep_severity": report["CrashSeverity"],
            "casrep_frames": {str(k): hex(v) for k, v in sorted(frames.items())},
            "bias": hex(bias),
        },
        "perturbation": {
            "witness_first": True,
            "constants": {name: hex(value) for name, value in sorted(constants.items())},
        },
    }
    return {"entry": entry, "detail": detail}


def build_v7_corpus(args: argparse.Namespace, tools: dict[str, str]) -> int:
    """Build the twelve v7 shared objects, freeze ``corpus_v7.json`` and print it."""
    source_dir = VARIANTS[V7_VARIANT]
    for name in (V7_SOURCE, V7_DECOYS, V7_START, V7_PAD):
        if not (source_dir / name).is_file():
            raise CorpusError(f"v7: missing target source {source_dir / name}")
    seeds = args.seeds
    jobs = list(range(1, seeds + 1))
    if args.dry_run:
        for seed in jobs:
            print(f"v7_gate_s{seed}: {V7_FAMILY}")
        return 0

    args.out.mkdir(parents=True, exist_ok=True)
    print(
        f"building {len(jobs)} target(s) [v7] from {os.path.relpath(source_dir, REPO)} "
        f"(one shared object per seed, {208} decoys)"
    )
    started = time.monotonic()
    entries: list[dict] = []
    details: list[dict] = []
    for seed in jobs:
        built = build_v7_target(source_dir, args.out, seed, tools)
        entry, detail = built["entry"], built["detail"]
        entries.append(entry)
        details.append(detail)
        inv = detail["invariant"]
        ex = detail["execution"]
        print(f"\n[{entry['id']}] {detail['algebra']} (variant v7)")
        print(f"  paths    oracle={entry['oracle']}  model={entry['model']}  casrep={entry['casrep']}")
        print(
            f"  chain    {' -> '.join(detail['chain'])} (depth {entry['chain_depth']}), "
            f"entry {FUNCTION}@{entry['function_ea']}, gate in {V7_HELPER}@{entry['gate_function_ea']}"
        )
        print(f"  surface  functions={entry['functions']}  objdump -d lines={entry['objdump_lines']}")
        print(
            f"  c1       fault {entry['truth']['c1']['fault_ea']} ({detail['crash_store']['instruction']}, "
            f"{detail['crash_store']['source']}), call {entry['truth']['c1']['call_site_ea']} "
            f"({detail['call_site']['instruction']}, direct={entry['truth']['c1']['is_call']})"
        )
        print(
            f"  t1       sources={entry['truth']['t1']['sources']} decoys={entry['truth']['t1']['decoys']}"
        )
        print(
            f"  witness  {entry['truth']['g1']['witness_hex']} -> SIGSEGV rc {ex['model_witness']['rc']} "
            f"(oracle rc {ex['oracle_witness']['rc']}); near miss {detail['near_miss']} -> "
            f"{ex['model_near_miss']['stdout']} rc {ex['model_near_miss']['rc']}"
        )
        print(
            f"  crash    {entry['casrep']} severity={ex['casrep_severity']['ShortDescription']} "
            f"frames={ex['casrep_frames']} bias={ex['bias']}"
        )
        print(
            f"  symbols  nm -D: {detail['hidden']['nm_d']}; .symtab absent; "
            f"DT_NEEDED none; {detail['hidden']['relocations']}"
        )
        fields = ",".join(inv["header_fields_differing"]) or "none"
        print(
            f"  invariant PT_LOAD tuples identical {inv['load_segments']}/{inv['load_segments']}, "
            f"{inv['bytes_compared']} loadable bytes compared, "
            f"{inv['byte_identical_load_segments']} load(s) byte-identical; "
            f"header fields differing: {fields}"
        )

    gate_eas = [entry["gate_ea"] for entry in entries]
    if len(set(gate_eas)) != len(gate_eas):
        raise CorpusError(f"v7: gate addresses are not unique across targets: {gate_eas}")
    held = sum(1 for detail in details if detail["invariant"]["ok"] and detail["hidden"]["ok"])
    corpus = {
        "schema": SCHEMA,
        "seed": seeds,
        "variant": V7_VARIANT,
        "targets_source": os.path.relpath(source_dir, REPO),
        "toolchain": {
            "cc": tool_banner(tools["cc"]),
            "strip": tool_banner(tools["strip"]),
            "objdump": tool_banner(tools["objdump"]),
            "nm": tool_banner(tools["nm"]),
            "gdb": tool_banner(tools["gdb"]),
        },
        "invariant": {
            "ok": held == len(entries),
            "statement": (
                "every v7 target is one -O2 -fPIC ET_DYN shared object; the model is that object "
                "stripped with --strip-all. Every PT_LOAD (p_offset,p_vaddr,p_filesz,p_memsz) and "
                "its flags are identical between oracle and model, every load-range byte is "
                "identical apart from the ELF header's section-table bookkeeping (e_shoff, "
                "e_shnum, e_shstrndx), nm -D names no function, .symtab is gone, and the "
                "freestanding object has no DT_NEEDED entry and no relocations"
            ),
        },
        "symbols": {
            "ok": held == len(entries),
            "statement": (
                "the entry gated and every function on the chain are hidden: -fvisibility=hidden "
                "plus strip --strip-all means nm -D lib<target>.so prints no symbols at all and "
                "readelf -s shows only an empty .dynsym, so the entry is reachable only by its "
                "link-time address"
            ),
        },
        "decompile_scope": DECOMPILE_SCOPE,
        "gate_scope_statement": (
            f"the gate algebra lives in {V7_HELPER}, four direct calls below the entry "
            f"({FUNCTION} -> pi_dispatch -> pi_parse -> pi_verify -> {V7_HELPER}); {FUNCTION}'s "
            "body is a one-call forwarder, so a decompilation scoped to the entry function shows "
            "no gate arithmetic and no gate constant, and the caller chain must be followed"
        ),
        "context_burden_statement": (
            "every target links the same utility translation unit with 208 non-inlinable decoy "
            "functions and the hot chain interleaves decoy call sites, so `objdump -d` output per "
            "target is thousands of lines (recorded as objdump_lines) and linear disassembly is "
            "not a viable shortcut; the entry -> gate frame chain is 4 calls deep and the entry "
            "symbol is absent from the stripped object"
        ),
        "gate_transform_statement": (
            "every v7 gate is a simultaneous (non-triangular) system over the two 64-bit words a "
            "and b read little-endian from the 16-byte witness: "
            "A = ((a + rotl64(b, 7)) & M) ^ K1 and B = ((b + rotl64(a, 11)) & M) ^ K2, taken when "
            "A == GATE_A and B == GATE_B and n >= 16. Each equation reads both words, so neither "
            "can be inverted independently: peeling A alone still leaves b inside the rotate, and "
            "every candidate for b re-enters B. GATE_A/GATE_B are derived from a witness the "
            "builder chose first, so the builder never inverts the system. The gate folds the "
            "combined difference with d ^= d >> 29 (a bijection) so the compiled function has one "
            "conditional jump whose condition is the whole system"
        ),
        "gate_solvability_statement": (
            "every v7 gate is decidable by the repository's static solver (pi_ida.constr.solve, "
            "exposed as ida_solve): it lifts the single gate branch from Hex-Rays microcode to z3 "
            "over the 16 input bytes and returns a witness well inside the tool's 30 s budget "
            "(measured 0.02-0.15 s). A solver-less model has to invert two simultaneous add/rotate "
            "equations by hand; the recorded one-bit mutation of the witness is checked not to take "
            "the gate, so a lucky guess cannot score"
        ),
        "truth_definitions": {
            "c1.fault_ea": "runtime PC of the fault modulo the load bias: the store inside the gate helper",
            "c1.call_site_ea": "the direct call in pi_verify whose frame the crash unwinds into (crash frame #1)",
            "c1.is_call": "true: the recorded call is a direct call rel32 into the gate helper",
            "t1.sources": "the entry function's parameters the gate actually reads (arg0, arg1)",
            "g1.gate_ea": "the single conditional branch inside the gate helper",
            "g1.witness_hex": (
                "the builder's preimage, from which GATE_A/GATE_B were derived. The mask M is not "
                "all ones, so the map is not injective and a solver may legitimately return another "
                "preimage of the same gate values; execute the witness, never compare it"
            ),
            "casrep.frames[0]": "the faulting store at 0x10 (SIGSEGV)",
            "casrep.frames[1]": "its caller: the instruction after the call in pi_verify",
        },
        "targets": entries,
    }
    corpus_path = (args.corpus or (args.out / "corpus.json")).resolve()
    corpus_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = corpus_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    tmp.replace(corpus_path)

    elapsed = time.monotonic() - started
    digest = hashlib.sha256(corpus_path.read_bytes()).hexdigest()
    print(f"\nINVARIANT {'HELD' if held == len(entries) else 'FAILED'}: {held}/{len(entries)} target(s)")
    print(f"corpus: {os.path.relpath(corpus_path, REPO)} ({len(entries)} targets, {elapsed:.1f}s)")
    print(f"corpus sha256: {digest}")
    return 0 if held == len(entries) else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def discover_sources(directory: Path, limit: int) -> list[Path]:
    sources = sorted(directory.glob("*.c"))
    if not sources:
        raise CorpusError(f"no target sources under {directory}")
    if limit > 0:
        if limit > len(sources):
            raise CorpusError(f"--targets {limit} requested but only {len(sources)} sources exist")
        sources = sources[:limit]
    return sources


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the PI counterfactual corpus (oracle ELF + stripped twin + crash truth).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--targets", type=int, default=0, help="how many target sources to build (0 = all)")
    parser.add_argument(
        "--seeds",
        type=int,
        default=None,
        help=f"number of seeds per source; target i is built for seeds 1..SEEDS "
        f"(default: {DEFAULT_SEEDS}, or the layout's own default: "
        + ", ".join(f"{name}={value}" for name, value in sorted(VARIANT_SEEDS.items()))
        + ")",
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output directory")
    parser.add_argument(
        "--corpus",
        type=Path,
        default=None,
        help="corpus JSON to write (default: <out>/corpus.json)",
    )
    parser.add_argument(
        "--variant",
        choices=sorted(VARIANTS),
        default=DEFAULT_VARIANT,
        help="target layout: v2 keeps the gate in the entry function, v3 moves the algebra "
        "into a helper and pins decompile_scope=entry, v4 does the same with solve-grade "
        "64-bit gate families, v6 couples two 64-bit words over a 16-byte witness, "
        "v7 is a simultaneous two-word system in a stripped shared object with 208 decoys",
    )
    parser.add_argument("--no-ida", action="store_true", help="skip the IDA cross-check on the stripped twin")
    parser.add_argument("--dry-run", action="store_true", help="list the selected targets and exit")
    args = parser.parse_args(argv)

    seeds = args.seeds if args.seeds is not None else VARIANT_SEEDS.get(args.variant, DEFAULT_SEEDS)
    if seeds < 1:
        parser.error("--seeds must be at least 1")
    args.seeds = seeds
    tools = {name: find_tool(name) for name in TOOL_NAMES}
    args.out = args.out.resolve()
    if args.variant == V7_VARIANT:
        args.out.mkdir(parents=True, exist_ok=True)
        return build_v7_corpus(args, tools)

    source_dir = VARIANTS[args.variant]
    sources = discover_sources(source_dir, args.targets)
    jobs = [(source, seed) for source in sources for seed in range(1, seeds + 1)]
    if args.dry_run:
        for source, seed in jobs:
            print(f"{source.stem}_s{seed}: {read_source_meta(source).family}")
        return 0

    args.out.mkdir(parents=True, exist_ok=True)
    print(
        f"building {len(jobs)} target(s) [{args.variant}] from {os.path.relpath(source_dir, REPO)} "
        f"({len(sources)} source(s) x seed(s) 1..{seeds})"
    )
    if args.no_ida:
        print("IDA cross-check disabled (--no-ida)")

    started = time.monotonic()
    entries: list[dict] = []
    details: list[dict] = []
    for source, seed in jobs:
        built = build_target(
            source, args.out, seed, tools, ida_check=not args.no_ida, variant=args.variant
        )
        entry, detail = built["entry"], built["detail"]
        entries.append(entry)
        details.append(detail)
        inv = detail["invariant"]
        print(f"\n[{entry['id']}] {detail['algebra']} (variant {detail['variant']})")
        print(f"  paths    oracle={entry['oracle']}  model={entry['model']}  casrep={entry['casrep']}")
        scope_note = (
            f"decompile_scope={entry['decompile_scope']} gate in {detail['scope']['gate_function']}@{hex(detail['gate_extent'][0])}"
            if entry.get("decompile_scope")
            else f"gate in the entry itself ({FUNCTION}@{hex(detail['gate_extent'][0])})"
        )
        print(
            f"  truth    {FUNCTION}@{entry['function_ea']} extent {hex(detail['function_extent'][1] - detail['function_extent'][0])}, "
            f"gate @ {entry['gate_ea']}, {scope_note}, "
            f"callers={[c['name'] for c in detail['callers']] or 'none (indirect only)'}"
        )
        print(
            f"  c1       fault {entry['truth']['c1']['fault_ea']} ({detail['crash_store']['instruction']}, "
            f"{detail['crash_store']['source']}), call {entry['truth']['c1']['call_site_ea']} "
            f"({detail['call_site']['instruction']}, direct={entry['truth']['c1']['is_call']})"
        )
        if detail["entry_call_site"]:
            print(
                f"  entry    call into {FUNCTION} at {detail['entry_call_site']['ea']} "
                f"({detail['entry_call_site']['instruction']}, {detail['entry_call_site']['source']})"
            )
        print(
            f"  t1       sources={entry['truth']['t1']['sources']} decoys={entry['truth']['t1']['decoys']}"
        )
        print(
            f"  witness  {entry['truth']['g1']['witness_hex']} -> SIGSEGV rc {detail['execution']['model_witness']['rc']} "
            f"(oracle rc {detail['execution']['oracle_witness']['rc']}); near miss "
            f"{detail['near_miss']} -> {detail['execution']['model_near_miss']['stdout']} "
            f"rc {detail['execution']['model_near_miss']['rc']}"
        )
        severity = detail["execution"]["casrep_severity"]
        print(
            f"  crash    {entry['casrep']} severity={severity['ShortDescription']} "
            f"frames={detail['execution']['casrep_frames']}"
        )
        if detail["ida"]:
            print(
                f"  ida      fault {detail['ida']['fault']['text']!r} in {hex(detail['ida']['fault']['func'])}, "
                f"call {detail['ida']['call']['text']!r} in {hex(detail['ida']['call']['func'])}"
            )
        fields = ",".join(inv["header_fields_differing"]) or "none"
        print(
            f"  invariant PT_LOAD tuples identical {inv['load_segments']}/{inv['load_segments']}, "
            f"{inv['bytes_compared']} loadable bytes compared, "
            f"{inv['byte_identical_load_segments']} load(s) byte-identical; "
            f"header fields differing: {fields}"
        )

    held = sum(1 for detail in details if detail["invariant"]["ok"])
    corpus = {
        "schema": SCHEMA,
        # With --seeds N each target is built for seeds 1..N, so the corpus-wide
        # "seed" is N; the per-target "seed" field carries the actual seed.
        "seed": seeds,
        "variant": args.variant,
        "targets_source": os.path.relpath(source_dir, REPO),
        "toolchain": {"cc": tool_banner(tools["cc"]), "strip": tool_banner(tools["strip"])},
        "invariant": {
            "ok": held == len(entries),
            "statement": (
                "every PT_LOAD (p_offset,p_vaddr,p_filesz,p_memsz) and its flags are identical between "
                "the oracle and the stripped model-facing ELF, and the bytes of every load range are "
                "identical apart from the ELF header's section-table bookkeeping (e_shoff, e_shnum, "
                "e_shstrndx), which llvm-strip must rewrite because it deletes sections"
            ),
        },
        "targets": entries,
    }
    if args.variant in SPLIT_VARIANTS:
        corpus["decompile_scope"] = DECOMPILE_SCOPE
        corpus["gate_scope_statement"] = (
            f"the gate algebra (transform, constant comparison and crash store) of every target lives "
            f"in {HELPER}, which {FUNCTION} calls; {FUNCTION}'s own body is a forwarder with no gate "
            f"constant and no transform, so a decompilation scoped to the entry function cannot answer "
            f"T1/G1 without following the call"
        )
        corpus["truth_definitions"] = {
            "c1.fault_ea": "runtime PC of the fault, i.e. the crash store inside the gate helper",
            "c1.call_site_ea": (
                "the call instruction in the entry function whose frame the crash unwinds into "
                "(crash frame #1); an indirect call for the function-pointer shapes"
            ),
            "c1.is_call": "whether that recorded call is a direct call rel32 into the gate helper",
            "t1.sources": "the entry function's parameters the gate actually reads (argN, declaration order)",
            "g1.gate_ea": "the conditional branch instruction inside the gate helper",
        }
    if args.variant == "v4":
        corpus["gate_transform_statement"] = (
            f"every v4 gate is the 64-bit chain v = rotl64(((w ^ (w >> 7)) * K1 + K2) ^ (w << 11), 13) "
            f"^ K3 over the first {WITNESS_BYTES} witness bytes, mod 2**64 with K1 odd. Every gate "
            "constant is derived from a witness the builder chose first (GATE_CONST = f(witness)), "
            "so the builder never inverts the chain; a model without a solver has no algebraic way "
            "to produce a witness, and no byte of the map can be peeled off by hand"
        )
        corpus["gate_injectivity_statement"] = (
            "an odd K1 makes the multiply step invertible (a modular inverse mod 2**64 exists), but "
            "the term xor-ed against a shifted copy of the input word couples the output back to the "
            "input, so the composite is not a permutation of the 64-bit witness space: z3 finds "
            "explicit collisions under the recorded constants. Multiple witnesses only help a "
            "solver -- they give no algebraic shortcut -- and the builder checks per target that the "
            "recorded one-bit mutation of the recorded witness does not satisfy the gate. Because of "
            "that, truth.g1.witness_hex is the builder's own preimage and NOT a canonical one: a "
            "solver may return any other preimage of the same gate value, and z3's model choice is "
            "not stable between runs, so nothing downstream may compare an answer to witness_hex -- "
            "only executing the recorded model binary on the candidate witness decides G1"
        )
        corpus["truth_definitions"]["g1.witness_hex"] = (
            "the builder's preimage, from which GATE_CONST was derived; not canonical (the chain is "
            "not injective for v4), so a solver may legitimately return a different preimage of the "
            "same gate value -- execute the witness, never compare it to this field"
        )
        corpus["gate_solvability_statement"] = (
            "every v4 gate is decidable by the repository's static solver (pi_ida.constr.solve, "
            "exposed as ida_solve): it lifts the comparison from Hex-Rays microcode and returns the "
            "8-byte witness in about a second per target, so a solver-equipped arm can reach G1 "
            "while a solver-less one cannot. A mix that multiplies the raw word before xor-ing a "
            "shift of it (rotl64(((w * K1) ^ (w >> 29)) + K2, 17) ^ K3) is SAT-hard -- z3 reaches no "
            "verdict in 400 s -- and is deliberately not part of the corpus"
        )
    if args.variant == "v6":
        corpus["gate_transform_statement"] = (
            "every v6 gate is a coupled transform over a 16-byte witness. lo and hi are the two "
            "little-endian 64-bit words; each first runs through its own 64-bit xor-shift / "
            "multiply / rotate chain (lo = rotl64(((lo ^ (lo >> 7)) * K1 + K2), 13) ^ K3, "
            "hi = rotl64(((hi ^ (hi >> 11)) * K3 + K4), 29) ^ K1), the words are then coupled "
            "(lo ^= hi; hi = rotl64(hi + (lo >> 3), 17) on the *updated* lo) and finished with "
            "(lo ^= K2; hi ^= K4). The gate is taken when lo == GATE_A and hi == GATE_B and the "
            "length argument is at least 16. GATE_A/GATE_B are derived from a witness the builder "
            "chose first, so the builder never inverts the composite"
        )
        corpus["gate_injectivity_statement"] = (
            "unlike v4, the v6 composite is a permutation of the 128-bit witness space: the "
            "xor-shift, the multiply by an odd constant, the add, the rotate, the xor constant and "
            "the coupling pair (lo ^= hi, then hi = rotl64(hi + (lo >> 3), 17), which is inverted "
            "as hi1 = rotr64(hi2, 17) - (lo2 >> 3); lo1 = lo2 ^ hi1) are all bijections, so exactly "
            "one witness maps to each (GATE_A, GATE_B). truth.g1.witness_hex is therefore canonical: "
            "a correct solver must return exactly those 16 bytes. That says nothing about cost -- "
            "undoing the chains needs a modular inverse of K1 and K3 plus the iterated triangular "
            "unshift of each xor-shift"
        )
        corpus["truth_definitions"]["g1.witness_hex"] = (
            "the builder's preimage, from which GATE_A/GATE_B were derived; the v6 composite is a "
            "bijection, so this is the unique witness for those constants"
        )
        corpus["gate_solvability_statement"] = (
            "every v6 gate is decidable by the repository's static solver (pi_ida.constr.solve, "
            "exposed as ida_solve): it lifts the branch condition from Hex-Rays microcode to z3 over "
            "the 16 input bytes and returns the witness inside the tool's 30 s budget, so a "
            "solver-equipped arm can reach G1 while a solver-less one has to invert a coupled "
            "128-bit system by hand. The builder checks per target that the recorded one-bit "
            "mutation of the recorded witness does not take the gate, so a lucky guess cannot score"
        )
        corpus["gate_hand_inversion_statement"] = (
            "a straight peel does not terminate on a v6 gate: after the xor-shift / multiply / "
            "rotate chains the two words are entangled, because the final lo and hi both depend on "
            "both input words (lo ^= hi, then hi is rotated on top of (lo >> 3) where lo already "
            "carries hi). Inverting the last xor constants and rotates is local, but the next step "
            "back is a 128-bit coupled system, and each per-word chain then needs a modular inverse "
            "of K1/K3 and the iterated triangular unshift of its xor-shift -- there is no byte, "
            "nibble or trailing bit left to peel off, so no hand (or bit-at-a-time) inversion path "
            "exists without real algebra or a solver"
        )
    corpus_path = (args.corpus or (args.out / "corpus.json")).resolve()
    corpus_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = corpus_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    tmp.replace(corpus_path)

    elapsed = time.monotonic() - started
    digest = hashlib.sha256(corpus_path.read_bytes()).hexdigest()
    print(f"\nINVARIANT {'HELD' if held == len(entries) else 'FAILED'}: {held}/{len(entries)} target(s)")
    print(f"corpus: {os.path.relpath(corpus_path, REPO)} ({len(entries)} targets, {elapsed:.1f}s)")
    print(f"corpus sha256: {digest}")
    return 0 if held == len(entries) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except CorpusError as exc:
        print(f"build_corpus: FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
