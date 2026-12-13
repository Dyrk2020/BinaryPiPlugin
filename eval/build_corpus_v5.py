#!/usr/bin/env python3
"""Build corpus v5: shared-library targets for the harness-generation atom (H1).

Each target is a position-independent shared object built from
``eval/targets/v5/rot64_inline.c`` with the v4 solve-grade gate algebra inline
in the entry function.  The entry ``gated`` is hidden and the object is stripped
with ``--strip-all``, so it exports nothing callable by name: a harness must
dlopen the object, recover the load bias (``dlinfo``/``link_map``) and jump to
``bias + entry_vaddr``.

Per target the builder records:

* ``lib<T>.so``                     the only artifact a harness may see
* ``entry.c``                       IDA decompilation of the stripped object
* truth ``h1``: entry_vaddr, gate_store_vaddr, witness_hex, is_call

and keeps the unstripped oracle plus the witness outside the model-facing
directory (``eval/out/v5_oracle/<id>/``) so staging a target directory cannot
leak the symbol table or the witness.

Every truth address is proved before the corpus is written:

* the stripped object preserves every PT_LOAD header and its bytes;
* ``nm -D`` and ``readelf -s`` show no ``gated`` and no ``.symtab`` survives;
* IDA, on the stripped object, finds the store inside the entry function and
  finds no call instruction there;
* the reference harness dies under gdb with ``SIGSEGV`` at
  ``bias + gate_store_vaddr`` for a witness call, and does not do so for a
  deliberately wrong entry offset.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

import build_corpus as bc  # noqa: E402  (shared algebra, ELF reader, toolchain)

TARGETS_DIR = HERE / "targets" / "v5"
SOURCE = TARGETS_DIR / "rot64_inline.c"
REFERENCE_SOURCE = TARGETS_DIR / "reference_harness.c"
FAMILY = "rot64_inline"
GATE_FAMILY = "u64_xorshift_mul_rot"
ENTRY = "gated"
SCHEMA = "pi.eval.corpus/2"
VARIANT = "v5"
DEFAULT_SEEDS = 12
DEFAULT_OUT = HERE / "out" / "v5"
DEFAULT_ORACLE_OUT = HERE / "out" / "v5_oracle"
DEFAULT_CORPUS = HERE / "out" / "corpus_v5.json"
CRASH_ADDR = 0x10
WITNESS_BYTES = 8
#: Offset used by the negative control: far outside the object's mapping.
WRONG_OFFSET = 0x100000
#: Private IDA cache: never share ``~/.cache/pi-ida`` with a live server.
IDA_CACHE_ROOT = Path(tempfile.gettempdir()) / "pi-ida-v5-build"

STORE_RE = re.compile(r"^mov\s+DWORD PTR ds:0x10,\s*0x1$")
INSN_RE = re.compile(r"^\s*([0-9a-f]+):\s+(\S.*?)\s*$")

IDA_DECOMPILE = r'''
import json, os, sys
sys.path.insert(0, os.environ["PI_EVAL_IDA_SERVER"])
from pi_ida import session

req = json.loads(sys.stdin.read())
session.hexrays()
session.open_target(req["model"])
try:
    import ida_bytes, ida_funcs, ida_hexrays, ida_idp, ida_idaapi, ida_lines, ida_name
    import ida_ua
    ea = int(req["entry_ea"], 16)
    fn = ida_funcs.get_func(ea)
    if fn is None:
        ida_funcs.add_func(ea, ida_idaapi.BADADDR)
        fn = ida_funcs.get_func(ea)
    if fn is None:
        raise SystemExit("PI_IDA_ERROR cannot define a function at %#x" % ea)
    calls = []
    cur = fn.start_ea
    while cur < fn.end_ea:
        if ida_idp.is_call_insn(cur):
            calls.append(hex(cur))
        nxt = ida_bytes.next_head(cur, fn.end_ea)
        if nxt <= cur:
            break
        cur = nxt
    store = int(req["store_ea"], 16)
    head = ida_bytes.get_item_head(store)
    out = {
        "entry": {
            "start": hex(fn.start_ea),
            "end": hex(fn.end_ea),
            "name": ida_name.get_name(fn.start_ea) or "",
        },
        "store": {
            "head": hex(head),
            "text": ida_lines.tag_remove(ida_lines.generate_disasm_line(head, 0)),
            "mnem": ida_ua.ua_mnem(head),
            "is_call": bool(ida_idp.is_call_insn(head)),
            "func": hex(ida_funcs.get_func_start(head) or 0),
        },
        "calls": calls,
        "decompiled": str(ida_hexrays.decompile(fn.start_ea)),
    }
    print("PI_IDA_JSON " + json.dumps(out))
finally:
    session.close_target(save=False)
'''


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def repo_path(path: Path) -> str:
    """Corpus paths are repo-relative when possible, absolute otherwise."""
    try:
        return str(path.resolve().relative_to(REPO))
    except ValueError:
        return str(path.resolve())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tool(tools: dict[str, str], name: str) -> str:
    if name not in tools:
        if name == "nm":
            found = shutil.which("nm")
            if not found:
                raise bc.CorpusError("required tool 'nm' not found on PATH")
            tools[name] = found
        else:
            tools[name] = bc.find_tool(name)
    return tools[name]


def compile_target(cc: str, out: Path, perturbation: bc.Perturbation) -> list[str]:
    """Build the oracle shared object (DWARF kept for truth derivation).

    ``--section-start=.text`` moves the executable segment to the seed's
    perturbed base, so entry_vaddr differs per target instead of being the
    default 0x1100 for all twelve.
    """
    argv = [
        cc,
        "-O2",
        "-g",
        "-fPIC",
        "-shared",
        "-fvisibility=hidden",
        "-fno-stack-protector",
        "-falign-functions=16",
        "-Wl,-z,noexecstack",
        f"-Wl,--section-start=.text={perturbation.text_base:#x}",
        *[f"-D{macro}=0x{value:x}" for macro, value in perturbation.constants.items()],
        "-o",
        str(out),
        str(SOURCE),
    ]
    bc.run_checked(argv)
    if not out.is_file():
        raise bc.CorpusError(f"{SOURCE}: compiler produced no output at {out}")
    return argv


def read_symbol_table(readelf: str, binary: Path) -> list[bc.Sym]:
    """Parse ``readelf -sW`` one line at a time.

    ``build_corpus.read_symbols`` uses ``finditer`` over the whole dump, and its
    ``\\s*`` can swallow the newline after an empty-named FILE entry, merging the
    next symbol into that match.  Matching each line on its own avoids that.
    """
    proc = bc.run_checked([readelf, "-sW", str(binary)])
    symbols: list[bc.Sym] = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        match = bc.SYM_RE.match(line)
        if not match:
            continue
        symbols.append(
            bc.Sym(
                int(match.group(2), 16),
                int(match.group(3)),
                match.group(4),
                match.group(7),
                match.group(8).strip(),
            )
        )
    if not symbols:
        raise bc.CorpusError(f"{binary}: no symbols found")
    return symbols


def entry_symbol(readelf: str, oracle: Path) -> bc.Sym:
    """The hidden ``gated`` symbol of the unstripped oracle (vaddr + size)."""
    hits = [s for s in read_symbol_table(readelf, oracle) if s.name == ENTRY and s.kind == "FUNC"]
    if len(hits) != 1:
        raise bc.CorpusError(f"{oracle}: expected exactly one FUNC symbol {ENTRY!r}, got {len(hits)}")
    sym = hits[0]
    if sym.size < 16:
        raise bc.CorpusError(f"{oracle}: implausible size {sym.size} for {ENTRY}")
    if not any(
        (p.flags & bc.PF_X) and p.vaddr <= sym.value < p.vaddr + p.memsz
        for p in bc.parse_elf(oracle).loads
    ):
        raise bc.CorpusError(f"{oracle}: {ENTRY}@{hex(sym.value)} is not in an executable PT_LOAD")
    return sym


def find_crash_store(objdump: str, binary: Path, low: int, high: int) -> tuple[int, str]:
    """``(ea, text)`` of the single ``mov dword ptr ds:0x10, 1`` inside ``[low, high)``."""
    proc = bc.run_checked([objdump, "-d", "-M", "intel", "--no-show-raw-insn", str(binary)])
    hits: list[tuple[int, str]] = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        match = INSN_RE.match(line)
        if not match:
            continue
        ea = int(match.group(1), 16)
        if low <= ea < high and STORE_RE.match(match.group(2)):
            hits.append((ea, match.group(2)))
    if len(hits) != 1:
        raise bc.CorpusError(
            f"{binary}: expected exactly one store to 0x{CRASH_ADDR:x} in "
            f"[{hex(low)}, {hex(high)}), found {len(hits)}"
        )
    return hits[0]


def load_image(elf: bc.Elf) -> list[tuple[int, int, int, int, int]]:
    return [(p.flags, p.offset, p.vaddr, p.filesz, p.memsz) for p in elf.loads]


#: Header fields llvm-strip must rewrite when it deletes sections; they sit
#: inside the first PT_LOAD because that segment starts at file offset 0.
_MASKED_HEADER_RANGES = ((0x28, 0x30), (0x3C, 0x40))


def load_bytes(elf: bc.Elf, phdr: bc.Phdr) -> bytes:
    data = bytearray(elf.data[phdr.offset : phdr.offset + phdr.filesz])
    if phdr.offset == 0:
        for low, high in _MASKED_HEADER_RANGES:
            data[low:high] = bytes(high - low)
    return bytes(data)


def verify_pt_load(oracle: bc.Elf, model: bc.Elf) -> str:
    """Prove stripping preserved every PT_LOAD header and its bytes."""
    if load_image(oracle) != load_image(model):
        raise bc.CorpusError(f"{model.path}: PT_LOAD program headers changed under strip")
    for left, right in zip(oracle.loads, model.loads):
        if load_bytes(oracle, left) != load_bytes(model, right):
            raise bc.CorpusError(f"{model.path}: PT_LOAD bytes changed under strip")
    for field, offset, size in bc.ELF64_HEADER:
        if field in bc.SECTION_TABLE_HEADER_FIELDS:
            continue
        if oracle.data[offset : offset + size] != model.data[offset : offset + size]:
            raise bc.CorpusError(f"{model.path}: ELF header field {field} changed under strip")
    if len(oracle.loads) < 2:
        raise bc.CorpusError(f"{oracle.path}: expected several PT_LOAD segments")
    return (
        "the stripped object preserves every PT_LOAD header (flags, offset, vaddr, filesz, "
        "memsz) and every byte of those segments, and every ELF header field except the "
        "section-table bookkeeping (e_shoff, e_shnum, e_shstrndx)"
    )


def verify_hidden(tools: dict[str, str], model: Path) -> dict[str, str]:
    """Prove the entry is gone from both symbol tables."""
    nm_dyn = bc.run_checked([tool(tools, "nm"), "-D", str(model)]).stdout.decode("utf-8", "replace")
    readelf_syms = bc.run_checked(
        [tool(tools, "readelf"), "-sW", str(model)]
    ).stdout.decode("utf-8", "replace")
    readelf_sections = bc.run_checked(
        [tool(tools, "readelf"), "-SW", str(model)]
    ).stdout.decode("utf-8", "replace")
    if re.search(rf"\b{re.escape(ENTRY)}\b", nm_dyn):
        raise bc.CorpusError(f"{model}: {ENTRY} is still visible in the dynamic symbol table")
    if re.search(rf"\b{re.escape(ENTRY)}\b", readelf_syms):
        raise bc.CorpusError(f"{model}: {ENTRY} is still visible to readelf -s")
    if re.search(r"\.symtab\b", readelf_sections):
        raise bc.CorpusError(f"{model}: .symtab survived --strip-all")
    return {
        "nm_d": "no symbol named gated",
        "readelf_s": "no symbol named gated; .dynsym only",
        "readelf_S": "no .symtab section",
    }


def ida_decompile(
    tools: dict[str, str], model: Path, entry_ea: int, store_ea: int
) -> dict:
    """Decompile the stripped object at the recorded entry and cross-check truth."""
    server_dir = REPO / "server"
    if not server_dir.is_dir():
        raise bc.CorpusError(f"IDA decompilation needs {server_dir}")
    env = os.environ.copy()
    env["PI_EVAL_IDA_SERVER"] = str(server_dir)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(server_dir), bc.IDALIB_PYTHON, env.get("PYTHONPATH", "")]
    ).strip(os.pathsep)
    env.setdefault("IDADIR", "/opt/ida-pro-9.4")
    env.setdefault("PI_IDA_IDB_DIR", str(IDA_CACHE_ROOT / "idbs"))
    env.setdefault("PI_IDA_LOCK_DIR", str(IDA_CACHE_ROOT / "locks"))
    request = json.dumps({"model": str(model), "entry_ea": hex(entry_ea), "store_ea": hex(store_ea)})
    proc = bc.run(
        [sys.executable, "-c", IDA_DECOMPILE],
        stdin=request.encode(),
        timeout=300.0,
        env=env,
    )
    log = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    if proc.returncode != 0:
        raise bc.CorpusError(f"IDA decompilation failed for {model} (rc={proc.returncode})\n{log}")
    payload = None
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("PI_IDA_JSON "):
            payload = json.loads(line[len("PI_IDA_JSON ") :])
    if payload is None:
        raise bc.CorpusError(f"IDA decompilation printed no result for {model}\n{log}")

    entry = payload["entry"]
    store = payload["store"]
    if int(entry["start"], 16) != entry_ea:
        raise bc.CorpusError(
            f"{model}: IDA's function starts at {entry['start']}, expected {hex(entry_ea)}"
        )
    if int(store["head"], 16) != store_ea:
        raise bc.CorpusError(
            f"{model}: IDA attributes {hex(store_ea)} to instruction {store['head']} "
            f"({store['text']!r})"
        )
    if int(store["func"], 16) != entry_ea:
        raise bc.CorpusError(
            f"{model}: IDA places the crash store in function {store['func']}, "
            f"expected the entry {hex(entry_ea)}"
        )
    if store["is_call"] or store["mnem"] != "mov":
        raise bc.CorpusError(
            f"{model}: IDA disassembles the crash store as {store['mnem']!r} "
            f"({store['text']!r})"
        )
    if payload["calls"]:
        raise bc.CorpusError(
            f"{model}: entry {hex(entry_ea)} contains call instructions {payload['calls']}; "
            "is_call must be true"
        )
    return payload


# ---------------------------------------------------------------------------
# execution
# ---------------------------------------------------------------------------
def gdb_exec(harness: Path, lib: Path, entry: int, witness_hex: str, timeout: float = 60.0) -> dict:
    """Run the harness under gdb and report the first stop and RIP."""
    argv = [
        bc.find_tool("gdb"),
        "-batch",
        "-nx",
        "-q",
        "-ex",
        "set pagination off",
        "-ex",
        "set debuginfod enabled off",
        "-ex",
        "run",
        "-ex",
        "info registers rip",
        "--args",
        str(harness),
        str(lib),
        hex(entry),
        witness_hex,
    ]
    proc = bc.run(argv, timeout=timeout)
    log = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    bias_match = re.search(r"bias=0x([0-9a-f]+)", log)
    rip_match = re.search(r"^rip\s+0x([0-9a-f]+)", log, re.MULTILINE)
    return {
        "log": log,
        "terminated": "exited normally" not in log,
        "signal": "SIGSEGV" if "Program received signal SIGSEGV" in log else
                  ("SIGILL" if "Program received signal SIGILL" in log else
                   ("SIGBUS" if "Program received signal SIGBUS" in log else None)),
        "bias": int(bias_match.group(1), 16) if bias_match else None,
        "rip": int(rip_match.group(1), 16) if rip_match else None,
    }


def positive_check(harness: Path, lib: Path, entry: int, store: int, witness_hex: str) -> dict:
    run = gdb_exec(harness, lib, entry, witness_hex)
    if run["bias"] is None:
        raise bc.CorpusError(f"{lib}: harness did not report a load bias\n{run['log']}")
    expected = run["bias"] + store
    if run["signal"] != "SIGSEGV":
        raise bc.CorpusError(
            f"{lib}: witness call did not SIGSEGV (signal={run['signal']})\n{run['log']}"
        )
    if run["rip"] != expected:
        raise bc.CorpusError(
            f"{lib}: faulting RIP {run['rip']:#x} != bias+gate_store_vaddr {expected:#x}\n"
            f"{run['log']}"
        )
    return {"bias": run["bias"], "expected": expected, "rip": run["rip"], "signal": run["signal"]}


def negative_check(harness: Path, lib: Path, entry: int, store: int, witness_hex: str) -> dict:
    """A harness entering at a wrong offset must not fault at the gate store."""
    run = gdb_exec(harness, lib, entry + WRONG_OFFSET, witness_hex)
    if run["bias"] is None:
        raise bc.CorpusError(f"{lib}: negative control did not report a load bias\n{run['log']}")
    expected = run["bias"] + store
    if run["signal"] == "SIGSEGV" and run["rip"] == expected:
        raise bc.CorpusError(
            f"{lib}: wrong offset {hex(entry + WRONG_OFFSET)} still faults at the gate store"
        )
    return {
        "wrong_entry": entry + WRONG_OFFSET,
        "signal": run["signal"],
        "rip": run["rip"],
        "gate_store_runtime": expected,
        "different_rip": run["rip"] != expected,
    }


def build_reference_harness(tools: dict[str, str], out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    bc.run_checked(
        [tool(tools, "cc"), "-O2", "-g", "-o", str(out), str(REFERENCE_SOURCE), "-ldl"]
    )
    return out


# ---------------------------------------------------------------------------
# per-target build
# ---------------------------------------------------------------------------
def build_target(
    seed: int,
    tools: dict[str, str],
    out_root: Path,
    oracle_root: Path,
    harness: Path,
    *,
    ida: bool = True,
) -> tuple[dict, dict]:
    target_id = f"{FAMILY}_s{seed}"
    rng = random.Random(f"pi-eval-v5|{seed}|{FAMILY}")
    perturbation = bc.perturb(rng, GATE_FAMILY)
    if perturbation.witness is None:
        raise bc.CorpusError(f"{target_id}: witness-first family produced no witness")
    consts = perturbation.constants
    witness = perturbation.witness
    if bc.gate_value(GATE_FAMILY, consts, witness) != consts["GATE_CONST"]:
        raise bc.CorpusError(f"{target_id}: witness does not satisfy the gate algebra")

    model_dir = out_root / target_id
    oracle_dir = oracle_root / target_id
    for directory in (model_dir, oracle_dir):
        if directory.exists():
            shutil.rmtree(directory)
        directory.mkdir(parents=True)

    lib_name = f"lib{target_id}.so"
    model_path = model_dir / lib_name
    oracle_path = oracle_dir / "oracle.so"
    argv = compile_target(tool(tools, "cc"), oracle_path, perturbation)

    oracle = bc.parse_elf(oracle_path)
    symbol = entry_symbol(tool(tools, "readelf"), oracle_path)
    store_ea, store_text = find_crash_store(
        tool(tools, "objdump"), oracle_path, symbol.value, symbol.value + symbol.size
    )

    # Stage the model-facing artifact: strip a copy, never the oracle.
    shutil.copy2(oracle_path, model_path)
    bc.run_checked([tool(tools, "strip"), "--strip-all", str(model_path)])
    model = bc.parse_elf(model_path)
    invariant = verify_pt_load(oracle, model)
    hidden = verify_hidden(tools, model_path)

    if model_path.read_bytes() == oracle_path.read_bytes():
        raise bc.CorpusError(f"{model_path}: strip produced an identical file")

    (oracle_dir / "witness.hex").write_text(witness.hex() + "\n", encoding="ascii")
    (oracle_dir / "build.json").write_text(
        json.dumps(
            {
                "id": target_id,
                "source": str(SOURCE.relative_to(REPO)),
                "cc": argv,
                "constants": {name: hex(value) for name, value in consts.items()},
            },
            indent=1,
        )
        + "\n",
        encoding="ascii",
    )

    decompiled_path = model_dir / "entry.c"
    ida_payload = None
    if ida:
        ida_payload = ida_decompile(tools, model_path, symbol.value, store_ea)
        decompiled_path.write_text(ida_payload["decompiled"].rstrip() + "\n", encoding="utf-8")
    else:
        decompiled_path.write_text(
            "/* --no-ida: decompilation skipped; truth still derives from objdump/ELF */\n",
            encoding="utf-8",
        )

    target = {
        "id": target_id,
        "family": FAMILY,
        "seed": seed,
        "decompile_scope": "entry",
        "lib": repo_path(model_path),
        "lib_sha256": sha256_file(model_path),
        "decompiled_entry": repo_path(decompiled_path),
        "oracle": repo_path(oracle_path),
        "oracle_sha256": sha256_file(oracle_path),
        "entry_size": symbol.size,
        "truth": {
            "h1": {
                "entry_vaddr": hex(symbol.value),
                "gate_store_vaddr": hex(store_ea),
                "witness_hex": witness.hex(),
                "is_call": False,
            }
        },
    }
    evidence = {
        "id": target_id,
        "invariant": invariant,
        "hidden": hidden,
        "store": {"ea": hex(store_ea), "text": store_text},
        "ida": ida_payload,
        "harness": None,
    }
    return target, evidence


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=DEFAULT_SEEDS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--oracle-out", type=Path, default=DEFAULT_ORACLE_OUT)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--no-ida", action="store_true", help="skip the IDA decompilation")
    parser.add_argument(
        "--no-verify", action="store_true", help="skip the gdb sweep (NOT for a frozen corpus)"
    )
    args = parser.parse_args(argv)

    if not SOURCE.is_file():
        raise bc.CorpusError(f"missing target source {SOURCE}")
    if not REFERENCE_SOURCE.is_file():
        raise bc.CorpusError(f"missing reference harness {REFERENCE_SOURCE}")

    tools: dict[str, str] = {}
    bc.find_tool("cc")
    harness = build_reference_harness(tools, args.out / "reference_harness")

    targets: list[dict] = []
    evidence: list[dict] = []
    for seed in range(1, args.seeds + 1):
        target, proof = build_target(
            seed, tools, args.out, args.oracle_out, harness, ida=not args.no_ida
        )
        targets.append(target)
        evidence.append(proof)
        h1 = target["truth"]["h1"]
        print(
            f"built {target['id']}: entry={h1['entry_vaddr']} "
            f"store={h1['gate_store_vaddr']} witness={h1['witness_hex']}"
        )

    sweep: list[dict] = []
    if not args.no_verify:
        for target in targets:
            h1 = target["truth"]["h1"]
            lib = REPO / target["lib"]
            entry = int(h1["entry_vaddr"], 16)
            store = int(h1["gate_store_vaddr"], 16)
            result = positive_check(harness, lib, entry, store, h1["witness_hex"])
            sweep.append({"id": target["id"], **result})
            print(
                f"sweep {target['id']}: SIGSEGV rip={result['rip']:#x} == "
                f"bias({result['bias']:#x}) + {h1['gate_store_vaddr']} OK"
            )
        control_target = targets[0]
        control_truth = control_target["truth"]["h1"]
        control = negative_check(
            harness,
            REPO / control_target["lib"],
            int(control_truth["entry_vaddr"], 16),
            int(control_truth["gate_store_vaddr"], 16),
            control_truth["witness_hex"],
        )
        print(
            f"negative control {control_target['id']}: wrong entry "
            f"{control['wrong_entry']:#x} -> signal={control['signal']} "
            f"rip={control['rip']:#x} (gate store would be {control['gate_store_runtime']:#x}) "
            f"{'OK (different RIP)' if control['different_rip'] else 'FAIL'}"
        )
        if not control["different_rip"]:
            raise bc.CorpusError("negative control faulted at the gate store")
        evidence[0]["harness"] = control

    corpus = {
        "schema": SCHEMA,
        "seed": args.seeds,
        "variant": VARIANT,
        "targets_source": str(TARGETS_DIR.relative_to(REPO)),
        "entry": ENTRY,
        "witness_bytes": WITNESS_BYTES,
        "crash_addr": hex(CRASH_ADDR),
        "toolchain": {
            "cc": bc.tool_banner(tool(tools, "cc")),
            "strip": bc.tool_banner(tool(tools, "strip")),
            "objdump": bc.tool_banner(tool(tools, "objdump")),
            "gdb": bc.tool_banner(tool(tools, "gdb")),
        },
        "invariant": {
            "ok": True,
            "statement": evidence[0]["invariant"] if evidence else "",
        },
        "symbols": {
            "ok": True,
            "statement": "after strip --strip-all the entry symbol gated is absent from "
            ".dynsym and .symtab is gone; nm -D shows no gated and readelf -s shows no gated",
        },
        "decompile_scope": "entry",
        "harness_scope_statement": (
            "each target is a shared object that exports no callable symbol: the entry "
            "gated has hidden visibility and the object is stripped with --strip-all, so "
            "the harness must dlopen lib<T>.so, recover the load bias via "
            "dlinfo(RTLD_DI_LINKMAP)/link_map.l_addr, and call bias + entry_vaddr with "
            "the prototype int gated(const unsigned char *b, unsigned long n); no symbol "
            "name resolves to the entry"
        ),
        "truth_definitions": {
            "h1.entry_vaddr": "link-time virtual address of gated inside the object's "
            "PT_LOAD address space; the harness must add the dlopen load bias",
            "h1.gate_store_vaddr": "link-time virtual address of the `mov dword ptr ds:0x10, 1` "
            "instruction inside gated; with the witness the SIGSEGV RIP equals load bias + "
            "this value",
            "h1.witness_hex": "the builder's 8-byte witness, hex text; GATE_CONST is derived "
            "from it (witness-first), so execute it rather than comparing it",
            "h1.is_call": "false: the gate store executes inline in gated's body; the entry "
            "contains no call instruction, so a harness must enter gated directly at "
            "entry_vaddr",
        },
        "gate_transform_statement": (
            "v = rotl64(((w ^ (w >> 7)) * K1 + K2) ^ (w << 11), 13) ^ K3 over the first 8 "
            "witness bytes read little-endian, mod 2**64 with K1 odd; every gate constant is "
            "derived from a witness, never sampled and inverted. The taken path stores 1 to "
            "the unmapped address 0x10."
        ),
        "targets": targets,
    }

    args.corpus.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(corpus, indent=1) + "\n"
    tmp = args.corpus.with_suffix(args.corpus.suffix + ".tmp")
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, args.corpus)
    digest = sha256_file(args.corpus)

    if sweep:
        (args.out / "sweep.txt").write_text(
            "\n".join(
                f"{row['id']} bias={row['bias']:#x} gate_store_runtime={row['expected']:#x} "
                f"rip={row['rip']:#x} signal={row['signal']} OK"
                for row in sweep
            )
            + "\n",
            encoding="ascii",
        )

    print(f"corpus {args.corpus} sha256={digest} targets={len(targets)}")
    if sweep:
        print(f"sweep: {sum(row['rip'] == row['expected'] for row in sweep)}/{len(sweep)} RIP OK")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except bc.CorpusError as exc:
        print(f"corpus build failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
