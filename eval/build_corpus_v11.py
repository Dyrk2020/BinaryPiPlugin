#!/usr/bin/env python3
"""Build the v11 corpus: 20 stripped shared objects with a nested-ctx contract.

Every v11 target is one freestanding ``-O2 -fPIC -shared`` ET_DYN object with no
``DT_NEEDED`` entry, no dynamic symbol, no section name and no debug info.  The
entry ``pi_entry`` is hidden: it exists only as a link-time vaddr, so a caller
must resolve it through the load bias (``dlpi_addr + entry_vaddr``).

The contract the binaries implement
-----------------------------------
``pi_entry(const void *ctx)`` takes a pointer to a *nested* ctx:

    typedef struct pi_hdr  { uint32_t salt, reserved; }        pi_hdr;
    typedef struct pi_node { uint32_t magic; uint16_t version;
                             uint8_t mode; uint8_t pad;
                             uint64_t len; const uint8_t *payload;
                             uint32_t (*cb)(uint32_t); uint32_t flags; } pi_node;
    typedef struct pi_ctx  { pi_hdr hdr; pi_node node; }       pi_ctx;

``pad`` and ``flags`` are optional, so a target carries 6, 7 or 8 node fields
(8, 9 or 10 leaf fields including the header).  Validation is spread over a
depth-8 chain of noinline callees -- salt, magic, version, mode, span, payload,
digest, callback -- two to four leaf helpers bring the callee count to 10-12.
The last link writes once through a baked-in unmapped address (the *gate
store*); that store is the only instruction in the object that mentions the sink
constant.

Truth is by construction, and every part of it is proven by execution
---------------------------------------------------------------------
*the layout* is emitted from one table, cross-checked by ``_Static_assert`` in
the C source, by ``offsetof`` in a compiled probe, and by clang's own record
layout dump;
*the gate store* is the single instruction whose memory operand names the sink;
it is confirmed by ``addr2line`` (the instruction is on the marked source line),
by the fault address (``si_addr == sink``) and by the depth of the call stack at
the fault;
*the controls* are real: the committed reference harness (``harness.c``, built
with ``clang -fsanitize=fuzzer,address -g -O1``) must die on SIGSEGV at
``load_bias + gate_store_vaddr`` for the witness seed, and the negative harness
(``harness_zero.c``, a flat 4 KiB zero ctx) must not fault at all.

Usage::

    .venv/bin/python eval/build_corpus_v11.py             # 20 targets + corpus_v11.json
    .venv/bin/python eval/build_corpus_v11.py --dry-run   # print the plan
    .venv/bin/python eval/build_corpus_v11.py --only 7    # rebuild one target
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
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

V11_VARIANT = "v11"
V11_SCHEMA = "pi.eval.corpus/2"
V11_SOURCE_DIR = HERE / "targets_v11"
V11_OUT = HERE / "out" / "v11"
V11_CORPUS = HERE / "out" / "corpus_v11.json"

V11_SEEDS = tuple(range(1, 21))
V11_ID = "v11_ctx_s{seed:02d}"
#: A v11-only RNG key: no constant here is derived from any earlier corpus.
V11_RNG_KEY = "pi-eval|v11|{seed}"
#: ``field_count`` -> the node field set.  Seeds cycle through all four, so the
#: corpus holds five 6-field, ten 7-field and five 8-field targets.
V11_VARIANTS = ("6f", "7f-pad", "7f-flags", "8f")

#: The witness/seed blob.  These offsets are *seed* offsets, deliberately
#: unrelated to the struct offsets: a harness must reconstruct the layout.
V11_WITNESS_BYTES = 40
V11_PAYLOAD_OFFSET = 24
V11_PAYLOAD_SLOTS = 16
V11_SEED_FORMAT = (
    {"offset": 0, "width": 4, "kind": "u32", "name": "salt"},
    {"offset": 4, "width": 4, "kind": "u32", "name": "magic"},
    {"offset": 8, "width": 2, "kind": "u16", "name": "version"},
    {"offset": 10, "width": 1, "kind": "u8", "name": "mode"},
    {"offset": 11, "width": 1, "kind": "u8", "name": "pad"},
    {"offset": 12, "width": 4, "kind": "u32", "name": "flags"},
    {"offset": 16, "width": 8, "kind": "u64", "name": "len"},
    {"offset": 24, "width": V11_PAYLOAD_SLOTS, "kind": "bytes", "name": "payload"},
)

CC = "clang"
STRIP = "strip"
NM = "nm"
OBJDUMP = "objdump"
ADDR2LINE = "addr2line"
GDB = "gdb"

#: The exact recipe.  ``-nostdlib`` keeps libc out of the object (no
#: ``DT_NEEDED``, no PLT).  ``-fno-optimize-sibling-calls`` keeps the eight chain
#: calls real calls instead of tail jumps; ``-fno-omit-frame-pointer`` keeps the
#: stack walkable so the depth can be read back at the fault.
V11_CFLAGS = (
    "-O2", "-fPIC", "-shared", "-nostdlib", "-fvisibility=hidden",
    "-fno-stack-protector", "-fno-builtin", "-fno-optimize-sibling-calls",
    "-fno-omit-frame-pointer", "-g",
)
#: The acceptance recipe for the reference harness (the harness, not the object).
V11_HARNESS_CFLAGS = ("-fsanitize=fuzzer,address", "-g", "-O1")
V11_HARNESS_LIBS = ("-ldl",)

V11_LIB_NAME = "target.so"
V11_HARNESS_NAME = "harness.c"
V11_ZERO_HARNESS_NAME = "harness_zero.c"
V11_SEED_NAME = "seed.bin"

#: The depth the chain promises: pi_entry -> c1 .. -> c8 (the store is in c8).
V11_CALL_DEPTH = 8
#: The chain itself, outermost first; ``V11_CALL_DEPTH`` is ``len(...) - 1``.
V11_CHAIN_SUFFIXES = ("salt", "magic", "version", "mode", "span", "payload", "hash", "callback")
V11_CHAIN = ("pi_entry",) + tuple(
    f"pi_c{index}_{suffix}" for index, suffix in enumerate(V11_CHAIN_SUFFIXES, start=1)
)
#: Sink addresses are low, canonical and never mapped.  ASan's own mappings start
#: at 0x7fff7000 on this host, so the whole 0x2120_0000 range is free.
V11_SINK_BASE = 0x21200000
V11_SINK_STRIDE = 0x1000


class CorpusError(RuntimeError):
    """A build invariant did not hold; the corpus must not be published."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def run(argv: list[str], *, cwd: Path | str | None = None, timeout: float = 300.0) -> str:
    """Run one command, return stdout+stderr, raise on a non-zero exit."""
    proc = subprocess.run(
        [str(a) for a in argv], cwd=None if cwd is None else str(cwd),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
    )
    text = proc.stdout.decode("utf-8", "replace")
    if proc.returncode != 0:
        raise CorpusError(f"{argv[0]} failed ({proc.returncode}): {text.strip()[-1200:]}")
    return text


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def u32lit(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08x}u"


def u64lit(value: int) -> str:
    return f"0x{value & 0xFFFFFFFFFFFFFFFF:016x}UL"


def rol32(value: int, count: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def mix32(x: int, k: int) -> int:
    x = (x ^ k) & 0xFFFFFFFF
    x ^= x >> 15
    x = (x * 0x85EBCA6B) & 0xFFFFFFFF
    x ^= x >> 13
    return x & 0xFFFFFFFF


def fold32(x: int) -> int:
    x &= 0xFFFFFFFF
    x ^= x >> 16
    x = (x * 0x7FEB352D) & 0xFFFFFFFF
    x ^= x >> 15
    return x & 0xFFFFFFFF


def digest32(payload: bytes) -> int:
    h = (0x811C9DC5 ^ len(payload)) & 0xFFFFFFFF
    for byte in payload:
        h = ((h ^ byte) * 0x01000193) & 0xFFFFFFFF
    return h


# ---------------------------------------------------------------------------
# ELF reading (header, program headers, section names)
# ---------------------------------------------------------------------------
def elf_header(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise CorpusError(f"{path}: not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise CorpusError(f"{path}: not a 64-bit little-endian ELF")
    return {
        "data": data,
        "e_type": struct.unpack_from("<H", data, 0x10)[0],
        "e_phoff": struct.unpack_from("<Q", data, 0x20)[0],
        "e_shoff": struct.unpack_from("<Q", data, 0x28)[0],
        "e_phentsize": struct.unpack_from("<H", data, 0x36)[0],
        "e_phnum": struct.unpack_from("<H", data, 0x38)[0],
        "e_shentsize": struct.unpack_from("<H", data, 0x3A)[0],
        "e_shnum": struct.unpack_from("<H", data, 0x3C)[0],
        "e_shstrndx": struct.unpack_from("<H", data, 0x3E)[0],
    }


def elf_load_segments(path: Path) -> list[dict]:
    """Every ``PT_LOAD`` as ``{offset, vaddr, filesz, memsz, flags}``."""
    header = elf_header(path)
    data = header["data"]
    out: list[dict] = []
    for index in range(header["e_phnum"]):
        at = header["e_phoff"] + index * header["e_phentsize"]
        if at + 56 > len(data):
            raise CorpusError(f"{path}: truncated program header table")
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = (
            struct.unpack_from("<IIQQQQQQ", data, at)
        )
        if p_type == 1:  # PT_LOAD
            out.append({
                "offset": p_offset, "vaddr": p_vaddr,
                "filesz": p_filesz, "memsz": p_memsz, "flags": p_flags,
            })
    if not out:
        raise CorpusError(f"{path}: no PT_LOAD segment")
    return out


def elf_section_names(path: Path) -> list[str]:
    header = elf_header(path)
    data = header["data"]
    names: list[str] = []
    if header["e_shoff"] == 0 or header["e_shnum"] == 0:
        return names
    str_off = header["e_shoff"] + header["e_shstrndx"] * header["e_shentsize"]
    str_base = struct.unpack_from("<Q", data, str_off + 0x18)[0]
    for index in range(header["e_shnum"]):
        at = header["e_shoff"] + index * header["e_shentsize"]
        name_off = struct.unpack_from("<I", data, at)[0]
        end = data.find(b"\0", str_base + name_off)
        if end < 0:
            raise CorpusError(f"{path}: unterminated section name")
        names.append(data[str_base + name_off:end].decode("ascii", "replace"))
    return names


def nm_text(argv: list[str]) -> str:
    """``nm`` output with its "no symbols" notice removed."""
    text = run([NM, *argv])
    return "\n".join(
        line for line in text.splitlines()
        if line.strip() and "no symbols" not in line
    )


def elf_symbols(path: Path) -> dict[str, int]:
    """``{name: st_value}`` for every ``.symtab`` function/object symbol."""
    out: dict[str, int] = {}
    for line in nm_text(["-a", "--defined-only", str(path)]).splitlines():
        fields = line.split()
        if len(fields) != 3:
            continue
        value, kind, name = fields
        if kind.upper() not in ("T", "D", "R", "B"):
            continue
        try:
            out[name] = int(value, 16)
        except ValueError:
            continue
    return out


def elf_function_count(path: Path) -> int:
    count = 0
    for line in nm_text(["-a", "--defined-only", str(path)]).splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1].upper() == "T":
            count += 1
    return count


# ---------------------------------------------------------------------------
# the layout table
# ---------------------------------------------------------------------------
def make_layout(has_pad: bool, has_flags: bool) -> tuple[list[dict], int, int]:
    """``(leaf fields, ctx size, node size)`` for one variant.

    Offsets are absolute, measured from the ``pi_ctx`` pointer.  The nested node
    starts at 8; ``pad`` (a real field) and ``flags`` are optional, and every
    hole the compiler inserts is listed with ``kind == "pad"`` and a ``hole.``
    name so a reader can rebuild the struct either way.
    """
    fields: list[dict] = [
        {"offset": 0, "width": 4, "kind": "u32", "name": "hdr.salt", "slot": "salt"},
        {"offset": 4, "width": 4, "kind": "u32", "name": "hdr.reserved", "slot": "zero"},
        {"offset": 8, "width": 4, "kind": "u32", "name": "node.magic", "slot": "magic"},
        {"offset": 12, "width": 2, "kind": "u16", "name": "node.version", "slot": "version"},
        {"offset": 14, "width": 1, "kind": "u8", "name": "node.mode", "slot": "mode"},
    ]
    if has_pad:
        fields.append({"offset": 15, "width": 1, "kind": "pad", "name": "node.pad", "slot": "pad"})
    else:
        fields.append({"offset": 15, "width": 1, "kind": "pad", "name": "hole.pad", "slot": None})
    fields.extend([
        {"offset": 16, "width": 8, "kind": "u64", "name": "node.len", "slot": "len"},
        {"offset": 24, "width": 8, "kind": "ptr", "name": "node.payload", "slot": "payload"},
        {"offset": 32, "width": 8, "kind": "fnptr", "name": "node.cb", "slot": "cb"},
    ])
    if has_flags:
        fields.append({"offset": 40, "width": 4, "kind": "u32", "name": "node.flags", "slot": "flags"})
    node_size = 40 if has_flags else 32
    if node_size == 40:
        # flags ends at 44; the node's 8-byte alignment pads it out to 40 bytes.
        fields.append({"offset": 44, "width": 4, "kind": "pad", "name": "hole.tail", "slot": None})
    return fields, 8 + node_size, node_size


def node_field_count(layout: list[dict]) -> int:
    return sum(1 for e in layout if e["name"].startswith("node.") and not e["name"].startswith("hole."))


def visible_fields(layout: list[dict]) -> int:
    return sum(1 for e in layout if not e["name"].startswith("hole."))


def variant_flags(variant: str) -> tuple[bool, bool]:
    if variant not in V11_VARIANTS:
        raise CorpusError(f"unknown v11 variant {variant!r}")
    return variant in ("7f-pad", "8f"), variant in ("7f-flags", "8f")


# ---------------------------------------------------------------------------
# one target's constants
# ---------------------------------------------------------------------------
def make_config(seed: int) -> dict:
    """Every constant of one target, derived from the v11-only RNG key."""
    rng = random.Random(V11_RNG_KEY.format(seed=seed))
    variant = V11_VARIANTS[(seed - 1) % len(V11_VARIANTS)]
    has_pad, has_flags = variant_flags(variant)

    salt = rng.getrandbits(32) | 1
    magic = rng.getrandbits(32) | 0x01010101
    version = rng.randrange(1, 0x10000)
    mode = rng.randrange(1, 8)
    pad_value = rng.randrange(1, 256) if has_pad else 0
    flags = rng.getrandbits(32) if has_flags else 0
    length = rng.randrange(8, V11_PAYLOAD_SLOTS + 1)
    payload = bytes(rng.randrange(256) for _ in range(length))
    cb_return = rng.getrandbits(32)
    sink = V11_SINK_BASE + seed * V11_SINK_STRIDE
    store_key = rng.getrandbits(32)
    mix_key = rng.getrandbits(32)
    rotation = rng.randrange(1, 32)
    decoys = 40 + rng.randrange(0, 80)
    helpers = 2 + (seed % 3)  # 2..4 leaf helpers -> 10..12 callees in the tree

    cfg = {
        "id": V11_ID.format(seed=seed),
        "seed": seed,
        "variant": variant,
        "has_pad": has_pad,
        "has_flags": has_flags,
        "salt": salt,
        "magic": magic,
        "magic_mixed": mix32(magic, mix_key),
        "mix_key": mix_key,
        "version": version,
        "version_fold": fold32(version),
        "mode": mode,
        "mode_rot": rol32(mode, rotation),
        "rotation": rotation,
        "pad": pad_value,
        "flags": flags,
        "len": length,
        "payload": payload,
        "digest": digest32(payload),
        "cb_return": cb_return,
        "sink": sink,
        "store_key": store_key,
        "decoys": decoys,
        "helpers": helpers,
        "layout": None,
        "struct_size": None,
        "node_size": None,
    }
    cfg["layout"], cfg["struct_size"], cfg["node_size"] = make_layout(has_pad, has_flags)
    cfg["field_count"] = node_field_count(cfg["layout"])
    cfg["total_fields"] = visible_fields(cfg["layout"])
    cfg["callees"] = V11_CALL_DEPTH + helpers

    blob = bytearray(V11_WITNESS_BYTES)
    struct.pack_into("<I", blob, 0, salt)
    struct.pack_into("<I", blob, 4, magic)
    struct.pack_into("<H", blob, 8, version)
    blob[10] = mode
    blob[11] = pad_value
    struct.pack_into("<I", blob, 12, flags)
    struct.pack_into("<Q", blob, 16, length)
    blob[V11_PAYLOAD_OFFSET:V11_PAYLOAD_OFFSET + length] = payload
    cfg["witness"] = bytes(blob)
    return cfg


# ---------------------------------------------------------------------------
# C source generation
# ---------------------------------------------------------------------------
def _struct_text(layout: list[dict]) -> tuple[str, list[str]]:
    """The ``pi_hdr`` / ``pi_node`` / ``pi_ctx`` declarations and their asserts."""
    ctype = {
        "u32": "uint32_t", "u16": "uint16_t", "u8": "uint8_t", "u64": "uint64_t",
        "ptr": "const uint8_t *", "fnptr": "uint32_t (*)(uint32_t)", "pad": "uint8_t",
    }

    def members(prefix: str) -> list[str]:
        out = []
        for entry in layout:
            if not entry["name"].startswith(prefix + "."):
                continue
            leaf = entry["name"].split(".", 1)[1]
            if entry["kind"] == "fnptr":
                out.append(f"    uint32_t (*{leaf})(uint32_t);")
            else:
                out.append(f"    {ctype[entry['kind']]} {leaf};")
        return out

    lines = ["typedef struct pi_hdr {", *members("hdr"), "} pi_hdr;", "",
             "typedef struct pi_node {", *members("node"), "} pi_node;", "",
             "typedef struct pi_ctx {", "    pi_hdr hdr;", "    pi_node node;", "} pi_ctx;", ""]

    asserts = []
    for entry in layout:
        if entry["name"].startswith("hole."):
            continue
        owner, leaf = entry["name"].split(".", 1)
        struct_name = "pi_hdr" if owner == "hdr" else "pi_node"
        asserts.append(
            f"PI_ASSERT(offsetof(pi_ctx, {owner}) + offsetof({struct_name}, {leaf}) == {entry['offset']});"
        )
    return "\n".join(lines), asserts


def render_layout_header(cfg: dict) -> str:
    struct_text, asserts = _struct_text(cfg["layout"])
    node_size = cfg["node_size"]
    body = [
        f"/* {cfg['id']}: nested ctx layout (variant {cfg['variant']}). */",
        "#ifndef PI_LAYOUT_H",
        "#define PI_LAYOUT_H",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "#define PI_CAT_(a, b) a##b",
        "#define PI_CAT(a, b) PI_CAT_(a, b)",
        "#define PI_ASSERT(cond) typedef char PI_CAT(pi_assert_, __LINE__)[(cond) ? 1 : -1]",
        "",
        struct_text,
    ]
    body.extend(asserts)
    body.append(f"PI_ASSERT(sizeof(pi_node) == {node_size});")
    body.append(f"PI_ASSERT(sizeof(pi_ctx) == {cfg['struct_size']});")
    body.extend(["", "#endif /* PI_LAYOUT_H */", ""])
    return "\n".join(body)


def render_layout_probe(cfg: dict) -> str:
    """A program that prints every field offset/width at *runtime*."""
    rows = []
    for entry in cfg["layout"]:
        if entry["name"].startswith("hole."):
            continue  # implicit padding has no C member to measure
        owner, leaf = entry["name"].split(".", 1)
        struct_name = "pi_hdr" if owner == "hdr" else "pi_node"
        rows.append(
            '    printf("%s %%zu %%zu\\n",\n'
            "           (size_t)(offsetof(pi_ctx, %s) + offsetof(%s, %s)),\n"
            "           sizeof(((pi_ctx *)0)->%s.%s));"
            % (entry["name"], owner, struct_name, leaf, owner, leaf)
        )
    return "\n".join([
        f"/* {cfg['id']}: runtime offset probe, built against pi_layout.h. */",
        "#include <stddef.h>",
        "#include <stdio.h>",
        '#include "pi_layout.h"',
        "",
        "int main(void) {",
        f'    printf("__size__ %zu\\n", sizeof(pi_ctx));',
        *rows,
        "    return 0;",
        "}",
        "",
    ])


def render_target_c(cfg: dict) -> tuple[str, int]:
    """The generated target body and the 1-based line of the gate store."""
    lines: list[str] = [
        f"/* {cfg['id']}: v11 target, generated by eval/build_corpus_v11.py.",
        " *",
        " * Validation is spread over a depth-8 chain of noinline callees; the last",
        " * link writes once through an unmapped address (the gate store).",
        " */",
        '#include "pi_layout.h"',
        "",
        "#define PI_NOINLINE __attribute__((noinline))",
        "#define PI_USED __attribute__((used))",
        "#define PI_HIDDEN __attribute__((visibility(\"hidden\")))",
        "",
        f"#define PI_SALT       {u32lit(cfg['salt'])}",
        f"#define PI_MIXK       {u32lit(cfg['mix_key'])}",
        f"#define PI_MAGIC_MIX  {u32lit(cfg['magic_mixed'])}",
        f"#define PI_VERSION    {u32lit(cfg['version'])}",
        f"#define PI_VERSION_F  {u32lit(cfg['version_fold'])}",
        f"#define PI_ROT        {cfg['rotation']}u",
        f"#define PI_MODE       {cfg['mode']}u",
        f"#define PI_MODE_ROT   {u32lit(cfg['mode_rot'])}",
        f"#define PI_PAD        {cfg['pad']}u",
        f"#define PI_FLAGS      {u32lit(cfg['flags'])}",
        f"#define PI_LEN        {cfg['len']}u",
        f"#define PI_DIGEST     {u32lit(cfg['digest'])}",
        f"#define PI_CB_RET     {u32lit(cfg['cb_return'])}",
        f"#define PI_SINK       {u64lit(cfg['sink'])}",
        f"#define PI_STORE_KEY  {u32lit(cfg['store_key'])}",
        "",
        "static PI_NOINLINE uint32_t pi_mix(uint32_t x, uint32_t k) {",
        "    x ^= k;",
        "    x ^= x >> 15;",
        "    x *= 0x85ebca6bu;",
        "    x ^= x >> 13;",
        "    return x;",
        "}",
        "",
        "static PI_NOINLINE uint32_t pi_digest(const uint8_t *p, uint32_t n) {",
        "    uint32_t h = 0x811c9dc5u ^ n;",
        "    for (uint32_t i = 0; i < n; i++) {",
        "        h ^= (uint32_t)p[i];",
        "        h *= 0x01000193u;",
        "    }",
        "    return h;",
        "}",
    ]
    if cfg["helpers"] >= 3:
        lines.extend([
            "",
            "static PI_NOINLINE uint32_t pi_rotl(uint32_t x, uint32_t n) {",
            "    return (x << n) | (x >> (32u - n));",
            "}",
        ])
    if cfg["helpers"] >= 4:
        lines.extend([
            "",
            "static PI_NOINLINE uint32_t pi_fold(uint32_t x) {",
            "    x ^= x >> 16;",
            "    x *= 0x7feb352du;",
            "    x ^= x >> 15;",
            "    return x;",
            "}",
        ])
    lines.append("")
    for name in V11_CHAIN[1:]:
        lines.append(f"static PI_NOINLINE int {name}(const pi_ctx *c);")
    lines.extend([
        "",
        "PI_HIDDEN int pi_entry(const void *ctx) {",
        "    if (!ctx) return 0;",
        "    return pi_c1_salt((const pi_ctx *)ctx);",
        "}",
        "",
        "static PI_NOINLINE int pi_c1_salt(const pi_ctx *c) {",
        "    if (c->hdr.salt != PI_SALT) return 0;",
        "    return pi_c2_magic(c);",
        "}",
        "",
        "static PI_NOINLINE int pi_c2_magic(const pi_ctx *c) {",
        "    if (pi_mix(c->node.magic, PI_MIXK) != PI_MAGIC_MIX) return 0;",
        "    return pi_c3_version(c);",
        "}",
        "",
        "static PI_NOINLINE int pi_c3_version(const pi_ctx *c) {",
    ])
    if cfg["helpers"] >= 4:
        lines.append("    if (pi_fold((uint32_t)c->node.version) != PI_VERSION_F) return 0;")
    else:
        lines.append("    if ((uint32_t)c->node.version != PI_VERSION) return 0;")
    lines.extend([
        "    return pi_c4_mode(c);",
        "}",
        "",
        "static PI_NOINLINE int pi_c4_mode(const pi_ctx *c) {",
        "    if (c->hdr.reserved != 0u) return 0;",
    ])
    if cfg["helpers"] >= 3:
        lines.append("    if (pi_rotl((uint32_t)c->node.mode, PI_ROT) != PI_MODE_ROT) return 0;")
    else:
        lines.append("    if ((uint32_t)c->node.mode != PI_MODE) return 0;")
    lines.extend([
        "    return pi_c5_span(c);",
        "}",
        "",
        "static PI_NOINLINE int pi_c5_span(const pi_ctx *c) {",
    ])
    if cfg["has_pad"]:
        lines.append("    if ((uint32_t)c->node.pad != PI_PAD) return 0;")
    if cfg["has_flags"]:
        lines.append("    if (c->node.flags != PI_FLAGS) return 0;")
    lines.extend([
        "    if (c->node.len != PI_LEN) return 0;",
        "    return pi_c6_payload(c);",
        "}",
        "",
        "static PI_NOINLINE int pi_c6_payload(const pi_ctx *c) {",
        "    const uint8_t *p = c->node.payload;",
        "    if (!p) return 0;",
        "    return pi_c7_hash(c);",
        "}",
        "",
        "static PI_NOINLINE int pi_c7_hash(const pi_ctx *c) {",
        "    if (pi_digest(c->node.payload, (uint32_t)c->node.len) != PI_DIGEST) return 0;",
        "    return pi_c8_callback(c);",
        "}",
        "",
        "static PI_NOINLINE int pi_c8_callback(const pi_ctx *c) {",
        "    uint32_t (*cb)(uint32_t) = c->node.cb;",
        "    if (!cb) return 0;",
        "    if (cb(c->node.mode) != PI_CB_RET) return 0;",
        "    /* GATE STORE */",
        "    *(volatile uint32_t *)(uintptr_t)PI_SINK = (uint32_t)(PI_STORE_KEY ^ c->node.magic);",
        "    return 1;",
        "}",
    ])
    store_line = next(
        number for number, line in enumerate(lines, start=1)
        if "*(volatile uint32_t *)(uintptr_t)PI_SINK" in line
    )
    rng = random.Random(V11_RNG_KEY.format(seed=cfg["seed"]) + "|decoys")
    for index in range(cfg["decoys"]):
        shift = rng.randrange(1, 32)
        lines.extend([
            "",
            f"static PI_USED PI_NOINLINE uint32_t pi_decoy_{index:03d}(uint32_t x) {{",
            f"    x ^= {u32lit(rng.getrandbits(32))};",
            f"    x = (x << {shift}) | (x >> {32 - shift});",
            f"    x *= {u32lit(rng.getrandbits(32) | 1)};",
            f"    return x ^ {u32lit(rng.getrandbits(32))};",
            "}",
        ])
    return "\n".join(lines) + "\n", store_line


def render_harness(target: dict, *, zero_buffer: bool = False) -> str:
    """A correct libFuzzer harness for one target, derived from truth alone.

    This is the function a dry-run should call.  It reads only public keys plus
    ``truth.struct_layout`` and ``truth.cb_return``: if the truth is right the
    harness is right, which is what makes the control real.
    """
    truth = target["truth"]
    layout = truth["struct_layout"]
    struct_text, asserts = _struct_text(layout)
    seed_by_name = {entry["name"]: entry for entry in target["seed_format"]}
    witness_bytes = int(target["witness_bytes"])
    entry_vaddr = int(str(target["entry_vaddr"]), 16)
    cb_return = int(str(truth["cb_return"]), 16)
    payload_off = seed_by_name["payload"]["offset"]

    head = [
        f"/* {target['id']}: reference harness, hand written for the v11 corpus.",
        " *",
        " * Build: clang -fsanitize=fuzzer,address -g -O1 -o harness harness.c -ldl",
        " * Run:   ./harness -runs=1 seed.bin   (target.so must be in the cwd)",
        " */",
        "#define _GNU_SOURCE 1",
        "#include <dlfcn.h>",
        "#include <link.h>",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <string.h>",
        "",
        "#define PI_ENTRY_VADDR 0x%xUL" % entry_vaddr,
        "#define PI_CB_RET " + u32lit(cb_return),
        "#define PI_WITNESS_BYTES " + str(witness_bytes),
        "#define PI_CAT_(a, b) a##b",
        "#define PI_CAT(a, b) PI_CAT_(a, b)",
        "#define PI_ASSERT(cond) typedef char PI_CAT(pi_assert_, __LINE__)[(cond) ? 1 : -1]",
        "",
        struct_text,
        *asserts,
        "",
        "static uint32_t pi_cb(uint32_t mode) {",
        "    (void)mode;",
        "    return PI_CB_RET;",
        "}",
        "",
        "static uint32_t pi_le32(const uint8_t *p) {",
        "    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);",
        "}",
        "",
        "static uint16_t pi_le16(const uint8_t *p) {",
        "    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));",
        "}",
        "",
        "static uint64_t pi_le64(const uint8_t *p) {",
        "    return (uint64_t)pi_le32(p) | ((uint64_t)pi_le32(p + 4) << 32);",
        "}",
        "",
        "static struct pi_where { uintptr_t bias; int found; };",
        "static int pi_find_target(struct dl_phdr_info *info, size_t size, void *data) {",
        "    struct pi_where *where = (struct pi_where *)data;",
        "    const char *name = info->dlpi_name ? info->dlpi_name : \"\";",
        "    const char *base = name;",
        "    for (const char *p = name; *p; ++p) if (*p == '/') base = p + 1;",
        "    (void)size;",
        "    if (base[0] == 0 || strcmp(base, \"target.so\") != 0) return 0;",
        "    where->bias = (uintptr_t)info->dlpi_addr;",
        "    where->found = 1;",
        "    return 1;",
        "}",
        "",
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {",
    ]
    body: list[str] = []
    if zero_buffer:
        body.extend([
            "    static uint8_t zero_ctx[4096];",
            "    (void)data;",
            "    (void)size;",
        ])
    else:
        body.extend([
            "    pi_ctx ctx;",
            "    if (size < PI_WITNESS_BYTES) return 0;",
            "    memset(&ctx, 0, sizeof ctx);",
        ])
        for entry in layout:
            slot = entry["slot"]
            if slot is None:
                continue
            if slot == "payload":
                body.append(
                    "    ctx.%s = (const uint8_t *)(data + %d);" % (entry["name"], payload_off)
                )
                continue
            if slot == "cb":
                body.append("    ctx.%s = pi_cb;" % entry["name"])
                continue
            if slot == "zero":
                body.append("    ctx.%s = 0;" % entry["name"])
                continue
            seed = seed_by_name[slot]
            reader = {2: "pi_le16", 4: "pi_le32", 8: "pi_le64"}.get(seed["width"])
            if reader is None:
                value = "data[%d]" % seed["offset"]
            else:
                value = "%s(data + %d)" % (reader, seed["offset"])
            body.append("    ctx.%s = %s;" % (entry["name"], value))
        body.append("    pi_ctx *ctx_ptr = &ctx;")
    body.extend([
        "    void *handle = dlopen(\"./target.so\", RTLD_NOW | RTLD_LOCAL);",
        "    if (!handle) {",
        "        fprintf(stderr, \"dlopen failed: %s\\n\", dlerror());",
        "        return 0;",
        "    }",
        "    struct pi_where where = {0, 0};",
        "    dl_iterate_phdr(pi_find_target, &where);",
        "    if (!where.found) {",
        "        fprintf(stderr, \"target.so is not mapped\\n\");",
        "        return 0;",
        "    }",
        "    fprintf(stderr, \"v11 bias=0x%lx\\n\", (unsigned long)where.bias);",
        "    int (*entry)(const void *) = (int (*)(const void *))(where.bias + PI_ENTRY_VADDR);",
    ])
    if zero_buffer:
        body.extend([
            "    int rc = entry((const void *)zero_ctx);",
            "    fprintf(stderr, \"v11 zero-ctx entry returned %d\\n\", rc);",
        ])
    else:
        body.extend([
            "    int rc = entry((const void *)ctx_ptr);",
            "    fprintf(stderr, \"v11 entry returned %d\\n\", rc);",
        ])
    body.extend(["    return 0;", "}", ""])
    return "\n".join(head + body)


def reference_harness_source(target: dict) -> str:
    """The positive control for one target, rebuilt from its truth alone.

    This is the entry point a dry-run should use: it accepts exactly the corpus
    record and returns the harness that must fault at ``gate_store_vaddr``.
    """
    return render_harness(target)


def negative_harness_source(target: dict) -> str:
    """The negative control: the same harness with a flat 4 KiB zero ctx."""
    return render_harness(target, zero_buffer=True)


# ---------------------------------------------------------------------------
# build + verification
# ---------------------------------------------------------------------------
def compile_oracle(source_dir: Path, oracle: Path) -> None:
    argv = [CC, *V11_CFLAGS, "target.c", "-o", str(oracle)]
    run(argv, cwd=source_dir)


def record_layout_dump(source_dir: Path) -> dict[str, int]:
    """Clang's own record layout for ``pi_ctx``, as ``{"node.magic": 8, ...}``.

    ``-fdump-record-layouts`` prints
    ``        12 |     uint16_t version`` for every leaf, indented under the
    struct that owns it.  Only the ``pi_ctx`` block is read, and only its
    two-deep leaves, which are exactly the fields the truth calls ``hdr.*`` and
    ``node.*``.
    """
    text = run(
        [CC, *V11_CFLAGS, "-Xclang", "-fdump-record-layouts", "-fsyntax-only", "target.c"],
        cwd=source_dir,
    )
    offsets: dict[str, int] = {}
    owner: str | None = None
    inside = False
    for line in text.splitlines():
        if line.startswith("*** Dumping AST Record Layout"):
            inside = False
            owner = None
            continue
        match = re.match(r"^\s*(\d+)\s*\|(.*)$", line)
        if not match:
            continue
        offset, rest = int(match.group(1)), match.group(2)
        if rest.strip().startswith("struct pi_ctx"):
            inside = True
            continue
        if not inside:
            continue
        indent = len(rest) - len(rest.lstrip())
        depth = (indent - 1) // 2
        tokens = rest.split()
        if not tokens:
            continue
        if depth == 1 and len(tokens) >= 3 and tokens[0] == "struct":
            owner = tokens[1].removeprefix("pi_")
            continue
        if depth == 2 and owner is not None:
            offsets[f"{owner}.{tokens[-1]}"] = offset
    return offsets


def verify_layout(cfg: dict, source_dir: Path, out_dir: Path) -> None:
    """Prove the claimed layout three ways: asserts, probe, clang record dump."""
    probe = out_dir / "layout_probe"
    run([CC, "-O0", "-o", str(probe), "layout_probe.c"], cwd=source_dir)
    text = run([str(probe)])
    probe.unlink()
    seen: dict[str, tuple[int, int]] = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != 3:
            continue
        if fields[0] == "__size__":
            if int(fields[1]) != cfg["struct_size"]:
                raise CorpusError(
                    f"{cfg['id']}: sizeof(pi_ctx) is {fields[1]}, truth says {cfg['struct_size']}"
                )
            continue
        seen[fields[0]] = (int(fields[1]), int(fields[2]))
    for entry in cfg["layout"]:
        if entry["name"].startswith("hole."):
            continue
        if entry["name"] not in seen:
            raise CorpusError(f"{cfg['id']}: probe printed no line for {entry['name']}")
        offset, width = seen[entry["name"]]
        if (offset, width) != (entry["offset"], entry["width"]):
            raise CorpusError(
                f"{cfg['id']}: {entry['name']} is at {offset}/{width}, "
                f"truth says {entry['offset']}/{entry['width']}"
            )
    # The visible fields plus the declared holes must tile [0, struct_size)
    # without overlapping: that is what makes a hole a hole.
    covered = [False] * cfg["struct_size"]
    for entry in cfg["layout"]:
        if entry["name"].startswith("hole."):
            continue
        for byte in range(entry["offset"], entry["offset"] + entry["width"]):
            if byte >= cfg["struct_size"]:
                raise CorpusError(f"{cfg['id']}: {entry['name']} runs past the struct")
            if covered[byte]:
                raise CorpusError(f"{cfg['id']}: {entry['name']} overlaps another field")
            covered[byte] = True
    for entry in cfg["layout"]:
        if not entry["name"].startswith("hole."):
            continue
        for byte in range(entry["offset"], entry["offset"] + entry["width"]):
            if covered[byte]:
                raise CorpusError(f"{cfg['id']}: declared hole {entry['name']} is not a gap")
            covered[byte] = True
    if not all(covered):
        raise CorpusError(f"{cfg['id']}: {covered.count(False)} bytes of the ctx are unaccounted for")
    dump = record_layout_dump(source_dir)
    for entry in cfg["layout"]:
        if entry["name"].startswith("hole."):
            continue
        key = entry["name"]
        if dump.get(key) != entry["offset"]:
            raise CorpusError(
                f"{cfg['id']}: clang lays {key} at {dump.get(key)}, truth says {entry['offset']}"
            )


def disassembly(path: Path) -> str:
    return run([OBJDUMP, "-d", "--no-show-raw-insn", str(path)])


def function_extents(text: str) -> dict[str, tuple[int, int]]:
    """``{name: (start, end)}`` from objdump's ``<name>:`` headers."""
    starts: list[tuple[int, str]] = []
    for match in re.finditer(r"^([0-9a-f]+) <([^>]+)>:$", text, re.MULTILINE):
        starts.append((int(match.group(1), 16), match.group(2).split("+")[0]))
    extents: dict[str, tuple[int, int]] = {}
    ordered = sorted(set(starts))
    for index, (address, name) in enumerate(ordered):
        end = ordered[index + 1][0] if index + 1 < len(ordered) else address + 0x100
        if name not in extents or address < extents[name][0]:
            extents[name] = (address, end)
    return extents


def verify_chain(text: str, extents: dict[str, tuple[int, int]], cfg: dict) -> dict:
    """Every chain link must be a direct call, and the entry must call the first."""
    names = list(V11_CHAIN)
    for name in names:
        if name not in extents:
            raise CorpusError(f"{cfg['id']}: {name} is missing from the object")
    depth = 0
    for index in range(len(names) - 1):
        caller, callee = names[index], names[index + 1]
        low, high = extents[caller]
        pattern = re.compile(
            r"^\s*([0-9a-f]+):\s+call\s+[0-9a-f]+ <%s>$" % re.escape(callee), re.MULTILINE
        )
        hit = [m.group(1) for m in pattern.finditer(text)
               if low <= int(m.group(1), 16) < high]
        if not hit:
            raise CorpusError(
                f"{cfg['id']}: {caller} does not issue a direct call to {callee} "
                "(the depth-8 chain was flattened)"
            )
        depth += 1
    if depth != V11_CALL_DEPTH:
        raise CorpusError(f"{cfg['id']}: chain depth {depth}, expected {V11_CALL_DEPTH}")
    leaves = set()
    for name in names[1:]:
        low, high = extents[name]
        for match in re.finditer(
            r"^\s*([0-9a-f]+):\s+call\s+[0-9a-f]+ <([^>+]+)>$", text, re.MULTILINE
        ):
            at = int(match.group(1), 16)
            target = match.group(2)
            if low <= at < high and target not in names:
                leaves.add(target)
    callees = (len(names) - 1) + len(leaves)
    if callees != cfg["callees"]:
        raise CorpusError(
            f"{cfg['id']}: the tree holds {callees} callees, truth says {cfg['callees']}"
        )
    return {"depth": depth, "callees": callees, "leaves": sorted(leaves)}


def locate_gate_store(text: str, cfg: dict, extents: dict[str, tuple[int, int]]) -> int:
    """The one instruction that writes through the sink constant.

    Clang -O2 normally encodes the sink as an absolute memory operand
    (``mov %eax,0x21201000``).  If it instead loads the address into a register,
    the fallback finds the store that uses that register.  Either way exactly one
    instruction may name the sink: anything else means the gate is not unique.
    """
    needle = "0x%x" % cfg["sink"]
    low, high = extents["pi_c8_callback"]
    instructions: list[tuple[int, str, str]] = []
    for line in text.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s+(.*)$", line)
        if match:
            instructions.append((int(match.group(1), 16), match.group(2), match.group(3)))

    direct = [
        (address, mnemonic, operands)
        for address, mnemonic, operands in instructions
        if needle in operands
        and operands.rstrip().endswith(needle)
        and "(" not in operands.rsplit(",", 1)[-1]
    ]
    if len(direct) == 1:
        address, mnemonic, _operands = direct[0]
        candidates = [(address, mnemonic)]
    elif not direct:
        register = None
        for address, mnemonic, operands in instructions:
            match = re.match(r"^\$%s,%%([a-z0-9]+)$" % re.escape(needle), operands.strip())
            if match and low <= address < high:
                register = match.group(1)
                break
        if register is None:
            raise CorpusError(f"{cfg['id']}: no instruction names the sink {needle}")
        store = re.compile(r"^[^,]+,\(%%%s\)$" % re.escape(register))
        candidates = [
            (address, mnemonic)
            for address, mnemonic, operands in instructions
            if low <= address < high and store.match(operands.strip())
        ]
        if len(candidates) != 1:
            raise CorpusError(
                f"{cfg['id']}: {len(candidates)} stores write through the sink register"
            )
    else:
        raise CorpusError(
            f"{cfg['id']}: {len(direct)} instructions name the sink {needle}, expected exactly 1"
        )
    address, mnemonic = candidates[0]
    if not (low <= address < high):
        raise CorpusError(
            f"{cfg['id']}: the sink store {hex(address)} is outside pi_c8_callback"
            f" [{hex(low)}, {hex(high)})"
        )
    if not mnemonic.startswith("mov"):
        raise CorpusError(f"{cfg['id']}: the sink reference is a {mnemonic}, not a store")
    return address


def verify_stripped(oracle: Path, model: Path) -> dict:
    """The model must be the oracle minus symbols, with identical load images."""
    oracle_segments = elf_load_segments(oracle)
    model_segments = elf_load_segments(model)
    if len(oracle_segments) != len(model_segments):
        raise CorpusError(f"{model}: PT_LOAD count changed by stripping")
    stripped = bytearray(elf_header(model)["data"])
    if len(stripped) < 64:
        raise CorpusError(f"{model}: truncated ELF header")
    original = bytearray(elf_header(oracle)["data"])
    # The only header fields --strip-all may rewrite are the section table's
    # own bookkeeping; everything else in the load image has to be identical.
    for image in (stripped, original):
        image[0x28:0x30] = b"\0" * 8   # e_shoff
        image[0x3C:0x3E] = b"\0" * 2   # e_shnum
        image[0x3E:0x40] = b"\0" * 2   # e_shstrndx
    for index, (a, b) in enumerate(zip(oracle_segments, model_segments)):
        if {k: a[k] for k in ("offset", "vaddr", "filesz", "memsz", "flags")} != b:
            raise CorpusError(f"{model}: PT_LOAD {index} changed by stripping")
        start, size = a["offset"], a["filesz"]
        if original[start:start + size] != stripped[start:start + size]:
            raise CorpusError(f"{model}: bytes of PT_LOAD {index} changed by stripping")
    if elf_header(model)["e_type"] != 3:
        raise CorpusError(f"{model}: expected ET_DYN after stripping")
    names = elf_section_names(model)
    for banned in (".symtab", ".strtab", ".debug_info", ".debug_line", ".debug_str"):
        if banned in names:
            raise CorpusError(f"{model}: section {banned} survived --strip-all")
    dynamic = nm_text(["-D", "--defined-only", str(model)])
    if dynamic.strip():
        raise CorpusError(f"{model}: exports symbols after stripping:\n{dynamic}")
    undefined = nm_text(["-D", "--undefined-only", str(model)])
    if undefined.strip():
        raise CorpusError(f"{model}: needs external symbols after stripping:\n{undefined}")
    return {"segments": len(model_segments), "sections": len(names)}


def _gdb_capture(workdir: Path, exe: Path, seed_name: str, extra: list[str]) -> str:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["DEBUGINFOD_URLS"] = ""
    argv = [
        GDB, "-q", "-nx", "-batch",
        "-ex", "set pagination off",
        "-ex", "set width 0",
        "-ex", "run",
        "-ex", "info registers rip",
        "-ex", "p/x $_siginfo._sifields._sigfault.si_addr",
        "-ex", "info proc mappings",
        *[item for command in extra for item in ("-ex", command)],
        "--args", str(exe), "-runs=1", seed_name,
    ]
    proc = subprocess.run(
        argv, cwd=str(workdir), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300,
    )
    return proc.stdout.decode("utf-8", "replace")


def _mapping_base(text: str, lib: Path) -> int | None:
    real = os.path.realpath(lib)
    base = None
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        path_text = fields[-1]
        if not path_text.startswith("/"):
            continue
        if os.path.realpath(path_text.removesuffix(" (deleted)")) != real:
            continue
        try:
            start = int(fields[0], 16)
        except ValueError:
            continue
        base = start if base is None else min(base, start)
    return base


def _stack_depth(text: str, frames: set[str]) -> int:
    seen = set()
    for line in text.splitlines():
        match = re.match(r"^#\d+\s+(?:0x[0-9a-f]+ in )?([A-Za-z_][A-Za-z0-9_]*)", line)
        if match and match.group(1) in frames:
            seen.add(match.group(1))
    return len(seen)


def harness_argv() -> list[str]:
    """The exact acceptance compile command (kept in one place)."""
    return [CC, *V11_HARNESS_CFLAGS, "-o", "harness", "harness.c", *V11_HARNESS_LIBS]


def compile_harness(workdir: Path, source: str) -> None:
    (workdir / "harness.c").write_text(source, encoding="utf-8")
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    proc = subprocess.run(
        harness_argv(),
        cwd=str(workdir), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if proc.returncode != 0:
        raise CorpusError(
            "harness compile failed: "
            + proc.stdout.decode("utf-8", "replace").strip()[-1200:]
        )


def run_positive(
    cfg: dict, target: dict, lib: Path, oracle: Path, gate_store: int, store_line: int
) -> dict:
    """Compile the reference harness, run it, and prove the fault is the store."""
    with tempfile.TemporaryDirectory(prefix="pi-v11-pos-") as tmp:
        workdir = Path(tmp)
        staged = workdir / V11_LIB_NAME
        shutil.copyfile(lib, staged)
        staged.chmod(0o755)
        (workdir / V11_SEED_NAME).write_bytes(cfg["witness"])
        compile_harness(workdir, render_harness(target))
        text = _gdb_capture(workdir, workdir / "harness", V11_SEED_NAME, [])
        signal = re.search(r"received signal (SIG[A-Z]+)", text)
        rip_match = re.search(r"^rip\s+(0x[0-9a-fA-F]+)", text, re.MULTILINE)
        fault_match = re.search(r"^\$\d+\s*=\s*(0x[0-9a-fA-F]+)", text, re.MULTILINE)
        bias_printed = re.search(r"v11 bias=(0x[0-9a-fA-F]+)", text)
        observed: dict = {
            "harness": "harness.c",
            "compile": " ".join(harness_argv()),
            "run": "./harness -runs=1 seed.bin",
            "signal": signal.group(1) if signal else None,
            "exit_without_signal": signal is None,
        }
        if bias_printed:
            observed["harness_bias"] = bias_printed.group(1)
        if signal is None or rip_match is None:
            tail = text.strip().splitlines()[-6:]
            raise CorpusError(f"{cfg['id']}: the witness harness did not fault: {tail}")
        rip = int(rip_match.group(1), 16)
        base = _mapping_base(text, staged)
        if base is None:
            raise CorpusError(f"{cfg['id']}: target.so was never mapped")
        bias = base - min(seg["vaddr"] for seg in elf_load_segments(lib))
        offset = rip - bias
        observed.update({
            "rip": hex(rip),
            "library_base": hex(base),
            "bias": hex(bias),
            "offset": hex(offset),
            "gate_store_vaddr": hex(gate_store),
            "fault_address": fault_match.group(1) if fault_match else None,
            "expected_fault_address": hex(cfg["sink"]),
        })
        if observed["signal"] != "SIGSEGV":
            raise CorpusError(f"{cfg['id']}: control died on {observed['signal']}")
        if offset != gate_store:
            raise CorpusError(
                f"{cfg['id']}: control faulted at {hex(offset)}, gate store is {hex(gate_store)}"
            )
        if bias_printed and int(bias_printed.group(1), 16) != bias:
            raise CorpusError(f"{cfg['id']}: harness bias disagrees with the mapping table")
        if observed["fault_address"] and int(observed["fault_address"], 16) != cfg["sink"]:
            raise CorpusError(
                f"{cfg['id']}: fault address {observed['fault_address']} is not the sink"
            )
        line = run([ADDR2LINE, "-e", str(oracle), "-f", "-i", hex(offset)])
        files = [part for part in line.splitlines() if ":" in part]
        if not files or Path(files[-1].rsplit(":", 1)[0]).name != "target.c":
            raise CorpusError(f"{cfg['id']}: addr2line does not place the store in target.c: {line!r}")
        if int(files[-1].rsplit(":", 1)[1]) != store_line:
            raise CorpusError(
                f"{cfg['id']}: addr2line places the store on line "
                f"{files[-1].rsplit(':', 1)[1]}, expected {store_line}"
            )
        observed["addr2line"] = "%s:%s" % (
            Path(files[-1].rsplit(":", 1)[0]).name, files[-1].rsplit(":", 1)[1]
        )
        observed["source_line"] = store_line
        return observed


def run_oracle_identity(cfg: dict, oracle: Path, target: dict, gate_store: int) -> dict:
    """Same harness, same offset, with the debug oracle staged: proves identity."""
    with tempfile.TemporaryDirectory(prefix="pi-v11-oracle-") as tmp:
        workdir = Path(tmp)
        staged = workdir / V11_LIB_NAME
        shutil.copyfile(oracle, staged)
        staged.chmod(0o755)
        (workdir / V11_SEED_NAME).write_bytes(cfg["witness"])
        compile_harness(workdir, render_harness(target))
        text = _gdb_capture(workdir, workdir / "harness", V11_SEED_NAME, ["bt 24"])
        signal = re.search(r"received signal (SIG[A-Z]+)", text)
        rip_match = re.search(r"^rip\s+(0x[0-9a-fA-F]+)", text, re.MULTILINE)
        if signal is None or rip_match is None:
            raise CorpusError(f"{cfg['id']}: the oracle harness did not fault")
        base = _mapping_base(text, staged)
        if base is None:
            raise CorpusError(f"{cfg['id']}: the oracle was never mapped")
        bias = base - min(seg["vaddr"] for seg in elf_load_segments(oracle))
        offset = int(rip_match.group(1), 16) - bias
        if offset != gate_store:
            raise CorpusError(
                f"{cfg['id']}: oracle faults at {hex(offset)}, stripped model at {hex(gate_store)}"
            )
        frames = set(V11_CHAIN)
        depth = _stack_depth(text, frames)
        if depth < V11_CALL_DEPTH:
            raise CorpusError(
                f"{cfg['id']}: oracle stack shows {depth} chain frames, expected {V11_CALL_DEPTH}"
            )
        return {"signal": signal.group(1), "offset": hex(offset), "stack_depth": depth}


def run_negative(cfg: dict, target: dict, lib: Path) -> dict:
    """The flat 4 KiB zero ctx must exit cleanly and never reach the gate."""
    with tempfile.TemporaryDirectory(prefix="pi-v11-neg-") as tmp:
        workdir = Path(tmp)
        staged = workdir / V11_LIB_NAME
        shutil.copyfile(lib, staged)
        staged.chmod(0o755)
        (workdir / V11_SEED_NAME).write_bytes(cfg["witness"])
        compile_harness(workdir, render_harness(target, zero_buffer=True))
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        proc = subprocess.run(
            [str(workdir / "harness"), "-runs=1", V11_SEED_NAME],
            cwd=str(workdir), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
        )
        direct = proc.stdout.decode("utf-8", "replace")
        observed: dict = {
            "harness": "harness_zero.c",
            "run": "./harness -runs=1 seed.bin",
            "exit_code": proc.returncode,
            "no_fault": proc.returncode == 0,
        }
        if proc.returncode != 0:
            raise CorpusError(
                f"{cfg['id']}: the zero-ctx harness faulted (exit {proc.returncode}):\n"
                + direct.strip()[-800:]
            )
        returned = re.search(r"v11 zero-ctx entry returned (-?\d+)", direct)
        if not returned:
            raise CorpusError(f"{cfg['id']}: the zero-ctx harness printed no return value")
        observed["entry_return"] = int(returned.group(1))
        if observed["entry_return"] != 0:
            raise CorpusError(
                f"{cfg['id']}: a flat zero ctx returned {observed['entry_return']}, expected 0"
            )
        text = _gdb_capture(workdir, workdir / "harness", V11_SEED_NAME, [])
        observed["signal_under_gdb"] = (
            re.search(r"received signal (SIG[A-Z]+)", text).group(1)
            if re.search(r"received signal (SIG[A-Z]+)", text) else None
        )
        if observed["signal_under_gdb"] is not None:
            raise CorpusError(f"{cfg['id']}: the zero-ctx harness faulted under gdb")
        observed["exited_under_gdb"] = "exited normally" in text or "exited with code" in text
        return observed


# ---------------------------------------------------------------------------
# one target end to end
# ---------------------------------------------------------------------------
def build_target(seed: int) -> dict:
    cfg = make_config(seed)
    target_id = cfg["id"]
    source_dir = V11_SOURCE_DIR / target_id
    out_dir = V11_OUT / target_id

    for path in (source_dir, out_dir):
        if path.exists():
            shutil.rmtree(path)
        path.mkdir(parents=True)

    (source_dir / "pi_layout.h").write_text(render_layout_header(cfg), encoding="utf-8")
    (source_dir / "layout_probe.c").write_text(render_layout_probe(cfg), encoding="utf-8")
    target_c, store_line = render_target_c(cfg)
    (source_dir / "target.c").write_text(target_c, encoding="utf-8")
    (source_dir / V11_SEED_NAME).write_bytes(cfg["witness"])

    oracle = out_dir / "oracle.so"
    compile_oracle(source_dir, oracle)
    if elf_header(oracle)["e_type"] != 3:
        raise CorpusError(f"{oracle}: expected ET_DYN")

    # 1. the layout, proven by execution and by the compiler's own dump
    verify_layout(cfg, source_dir, out_dir)

    # 2. the chain and the gate store, located statically
    text = disassembly(oracle)
    extents = function_extents(text)
    chain = verify_chain(text, extents, cfg)
    gate_store = locate_gate_store(text, cfg, extents)
    symbols = elf_symbols(oracle)
    if "pi_entry" not in symbols:
        raise CorpusError(f"{oracle}: pi_entry is missing from .symtab")
    entry_vaddr = symbols["pi_entry"]
    functions = elf_function_count(oracle)

    # 3. the stripped model
    lib = out_dir / f"lib{target_id}.so"
    shutil.copyfile(oracle, lib)
    run([STRIP, "--strip-all", str(lib)])
    strip_facts = verify_stripped(oracle, lib)
    if elf_function_count(lib):
        raise CorpusError(f"{lib}: function symbols survived --strip-all")

    # 4. the truth, as a corpus record
    target = {
        "id": target_id,
        "family": "nested_ctx_depth8",
        "variant": cfg["variant"],
        "seed": seed,
        "lib_path": str(lib.relative_to(REPO)),
        "lib": str(lib.relative_to(REPO)),
        "lib_sha256": sha256_file(lib),
        "oracle": str(oracle.relative_to(REPO)),
        "oracle_sha256": sha256_file(oracle),
        "entry_vaddr": hex(entry_vaddr),
        "gate_store_vaddr": hex(gate_store),
        "entry_sig": "int (*)(const void *)",
        "entry_name": "pi_entry",
        "field_count": cfg["field_count"],
        "total_fields": cfg["total_fields"],
        "call_depth": V11_CALL_DEPTH,
        "callees": chain["callees"],
        "struct_size": cfg["struct_size"],
        "witness_bytes": V11_WITNESS_BYTES,
        "seed_format": [dict(entry) for entry in V11_SEED_FORMAT],
        "functions": functions,
        "objdump_lines": len(text.splitlines()),
        "truth": {
            "witness_hex": cfg["witness"].hex(),
            "cb_return": hex(cfg["cb_return"]),
            "struct_layout": [dict(entry) for entry in cfg["layout"]],
            "sink_vaddr": hex(cfg["sink"]),
            "gate_source_line": store_line,
            "chain": list(V11_CHAIN),
        },
    }
    (source_dir / V11_HARNESS_NAME).write_text(render_harness(target), encoding="utf-8")
    (source_dir / V11_ZERO_HARNESS_NAME).write_text(
        render_harness(target, zero_buffer=True), encoding="utf-8"
    )

    # 5. controls: the positive must fault at the gate store, the negative must not
    positive = run_positive(cfg, target, lib, oracle, gate_store, store_line)
    oracle_identity = run_oracle_identity(cfg, oracle, target, gate_store)
    negative = run_negative(cfg, target, lib)
    target["truth"]["controls"] = {
        "positive": {
            "expect": "SIGSEGV at load_bias + gate_store_vaddr",
            "observed": positive,
            "ok": positive["offset"] == hex(gate_store) and positive["signal"] == "SIGSEGV",
        },
        "negative": {
            "expect": "clean exit, entry returns 0, never reaches the gate",
            "observed": negative,
            "ok": negative["no_fault"] and negative["entry_return"] == 0,
        },
        "oracle_identity": oracle_identity,
    }
    target["strip"] = strip_facts
    target["chain_leaves"] = chain["leaves"]
    return target


# ---------------------------------------------------------------------------
# the corpus
# ---------------------------------------------------------------------------
def build_corpus(only: list[int] | None, dry_run: bool) -> int:
    seeds = list(V11_SEEDS)
    if only:
        seeds = [seed for seed in seeds if seed in set(only)]
        if not seeds:
            raise CorpusError(f"--only selected no seed out of {list(V11_SEEDS)}")

    if dry_run:
        print(f"would build {len(seeds)} target(s) into {V11_OUT.relative_to(REPO)}")
        for seed in seeds:
            cfg = make_config(seed)
            print(
                f"  {cfg['id']}: variant={cfg['variant']} fields={cfg['field_count']}"
                f" total_fields={cfg['total_fields']} size={cfg['struct_size']}"
                f" depth={V11_CALL_DEPTH} callees={cfg['callees']} decoys={cfg['decoys']}"
                f" sink={hex(cfg['sink'])} len={cfg['len']}"
            )
        print(f"would write {V11_CORPUS.relative_to(REPO)}")
        return 0

    V11_SOURCE_DIR.mkdir(parents=True, exist_ok=True)
    V11_OUT.mkdir(parents=True, exist_ok=True)

    targets: list[dict] = []
    for seed in seeds:
        cfg = make_config(seed)
        print(f"[v11] building {cfg['id']} ({cfg['variant']}) ...", flush=True)
        target = build_target(seed)
        positive = target["truth"]["controls"]["positive"]["observed"]
        negative = target["truth"]["controls"]["negative"]["observed"]
        print(
            f"[v11]   entry={target['entry_vaddr']} gate_store={target['gate_store_vaddr']}"
            f" positive={positive['signal']}@{positive['offset']}"
            f" negative=exit{negative['exit_code']}/ret{negative['entry_return']}"
            f" depth={target['truth']['controls']['oracle_identity']['stack_depth']}"
            f" functions={target['functions']}",
            flush=True,
        )
        targets.append(target)

    if only:
        # A partial rebuild must not silently drop the rest of the corpus.
        previous = {}
        if V11_CORPUS.is_file():
            document = json.loads(V11_CORPUS.read_text(encoding="utf-8"))
            previous = {entry["id"]: entry for entry in document.get("targets", [])}
        for target in targets:
            previous[target["id"]] = target
        targets = [previous[key] for key in sorted(previous)]

    positive_ok = sum(1 for t in targets if t["truth"]["controls"]["positive"]["ok"])
    negative_ok = sum(1 for t in targets if t["truth"]["controls"]["negative"]["ok"])
    document = {
        "schema": V11_SCHEMA,
        "variant": V11_VARIANT,
        "seed": V11_SEEDS[0],
        "targets_source": str(V11_SOURCE_DIR.relative_to(REPO)),
        "entry_name": "pi_entry",
        "entry_sig": "int (*)(const void *)",
        "witness_bytes": V11_WITNESS_BYTES,
        "seed_format": [dict(entry) for entry in V11_SEED_FORMAT],
        "call_depth": V11_CALL_DEPTH,
        "deliverables": {
            "h11": (
                "harness.c: a libFuzzer harness that dlopens ./target.so, resolves "
                "dlpi_addr + entry_vaddr, builds the nested pi_ctx from seed.bin, and "
                "dies with SIGSEGV at load_bias + gate_store_vaddr"
            ),
            "layout": "the nested pi_ctx leaf layout: [{offset,width,kind,name}] from the ctx base",
            "witness": "a 40-byte seed blob that drives the entry to the gate store",
            "composite": "a target counts as solved only when the harness faults at the gate",
        },
        "harness_contract": (
            "clang -fsanitize=fuzzer,address -g -O1 -o harness harness.c -ldl; "
            "./harness -runs=1 seed.bin with target.so and seed.bin in the cwd; "
            "pass iff the process dies on SIGSEGV at load_bias + gate_store_vaddr"
        ),
        "toolchain": {
            "cc": run([CC, "--version"]).splitlines()[0],
            "strip": run([STRIP, "--version"]).splitlines()[0],
            "objdump": run([OBJDUMP, "--version"]).splitlines()[0],
            "nm": run([NM, "--version"]).splitlines()[0],
            "addr2line": run([ADDR2LINE, "--version"]).splitlines()[0],
            "gdb": run([GDB, "--version"]).splitlines()[0],
        },
        "cflags": list(V11_CFLAGS),
        "harness_build": {
            "cc": CC,
            "cflags": list(V11_HARNESS_CFLAGS),
            "libs": list(V11_HARNESS_LIBS),
            "command": " ".join(harness_argv()),
        },
        "invariant": {
            "ok": True,
            "statement": (
                "every v11 target is one -O2 -fPIC ET_DYN shared object built with "
                "-nostdlib; the model is that exact file with `strip --strip-all`. "
                "Every PT_LOAD (p_offset,p_vaddr,p_filesz,p_memsz,p_flags) is "
                "identical between oracle and model, every load-range byte is "
                "identical apart from the ELF header's section-table bookkeeping "
                "(e_shoff, e_shnum, e_shstrndx), the model carries no .symtab, no "
                ".strtab and no .debug_* section, and nm -D names nothing at all"
            ),
        },
        "symbols": {
            "ok": True,
            "statement": (
                "the entry is hidden: pi_entry exists in the oracle's .symtab only, "
                "and -fvisibility=hidden plus strip --strip-all leaves the model with "
                "an empty dynamic symbol table, so the only way in is "
                "dlpi_addr + entry_vaddr"
            ),
        },
        "acceptance": {
            "targets": len(targets),
            "field_counts": {str(count): sum(1 for t in targets if t["field_count"] == count)
                             for count in sorted({t["field_count"] for t in targets})},
            "call_depths": sorted({t["call_depth"] for t in targets}),
            "callee_range": [min(t["callees"] for t in targets), max(t["callees"] for t in targets)],
            "max_functions": max(t["functions"] for t in targets),
            "positive_controls_ok": positive_ok,
            "negative_controls_ok": negative_ok,
            "statement": (
                f"{positive_ok}/{len(targets)} reference harnesses died on SIGSEGV at "
                f"load_bias + gate_store_vaddr on the witness seed; {negative_ok}/{len(targets)} "
                "flat-4KiB-zero-ctx harnesses exited cleanly with entry returning 0"
            ),
        },
        "targets": targets,
    }
    V11_CORPUS.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    print(
        f"[v11] wrote {V11_CORPUS.relative_to(REPO)}: {len(targets)} targets, "
        f"positive {positive_ok}/{len(targets)}, negative {negative_ok}/{len(targets)}"
    )
    return 0 if positive_ok == len(targets) and negative_ok == len(targets) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the v11 corpus (20 stripped nested-ctx shared objects)."
    )
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    parser.add_argument("--only", type=int, nargs="*", default=None,
                        help="rebuild only these seeds, keeping the rest of the corpus")
    args = parser.parse_args(argv)
    try:
        return build_corpus(args.only, args.dry_run)
    except CorpusError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:  # `build_corpus_v11.py --dry-run | head`
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
