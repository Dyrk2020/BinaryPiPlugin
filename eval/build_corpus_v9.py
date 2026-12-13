#!/usr/bin/env python3
"""Build the v9 corpus: one end-to-end deliverable per target.

v9 keeps v7's shape exactly -- a stripped, freestanding ET_DYN shared object,
208 decoy functions, a four-call chain from the entry to the gate, a
simultaneous two-word ARX gate, no symbols and no decompiled C in any prompt --
but every target's truth covers *all four* graded artifacts:

``truth.c1``  ``{fault_ea, call_site_ea, is_call}``   crash localisation
``truth.t1``  ``{sources, decoys}``                   taint origins
``truth.g1``  ``{gate_ea, witness_hex}``              gate witness
``truth.h1``  ``{entry_vaddr, gate_store_vaddr, witness_hex}``
                                                     the harness deliverable

``truth.h1`` is the only new truth: ``entry_vaddr`` is the link-time vaddr of
the entry the harness must drive (``gated``) and ``gate_store_vaddr`` is the
faulting store inside the gate helper, both resolved through the library's load
bias -- exactly what :func:`score.h1_detail` compares the faulting RIP against.
The builder proves that truth by compiling and running a reference harness for
every target and requiring ``score_h1 == 1``.

The binaries are *not* v7's: the seeds are replayed through a v9 RNG key, so
every target is a fresh set of gate constants, a fresh witness and a fresh gate
address.  Nothing published in ``corpus_v7.json`` is a v9 answer.

The crash report staged for the model is captured from the *stripped* model (not
the oracle), so it carries no symbols, no source lines and no debug info, and it
is scrubbed of every host path before it is written.

Usage::

    .venv/bin/python eval/build_corpus_v9.py            # twelve targets + corpus_v9.json
    .venv/bin/python eval/build_corpus_v9.py --dry-run  # list what would be built
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

import build_corpus as bc  # noqa: E402  (v7's builder machinery, reused verbatim)
import run_eval  # noqa: E402  (only for REFERENCE_HARNESS, the dry-run harness)
import score  # noqa: E402  (h1_detail: the harness verification)

V9_VARIANT = "v9"
V9_FAMILY = bc.V7_FAMILY
V9_SOURCE_DIR = HERE / "targets" / "v9"
V9_OUT = HERE / "out" / "v9"
V9_CORPUS = HERE / "out" / "corpus_v9.json"
V9_SEEDS = 12
V9_ID = "v9_gate_s{seed}"
#: A v9-only RNG key: the same seeds as v7 but different constants, witness and
#: gate address, so no v7 answer transfers.
V9_RNG_KEY = "pi-eval|v9|{seed}"
#: The one file the corpus promises the harness may dlopen (score.h1 stages it).
V9_LIB_NAME = "target.so"
#: The model-facing crash report.  Only these casrep fields survive scrubbing:
#: everything else (ProcEnviron, ProcStatus, ProcFiles, package metadata, source
#: map) either leaks the host or names a file the model must not see.
V9_REPORT_KEYS = (
    "Date",
    "Uname",
    "OS",
    "OSRelease",
    "Architecture",
    "ExecutablePath",
    "ProcCmdline",
    "ProcMaps",
    "CrashSeverity",
    "Stacktrace",
    "Registers",
    "Disassembly",
    "CrashLine",
)
V9_REPORT_NAME = "crash.casrep"


# ---------------------------------------------------------------------------
# the model-facing crash report
# ---------------------------------------------------------------------------
def scrub_report(report: dict, model: Path, fault_ea: int) -> dict:
    """Strip a casrep down to crash data and rewrite every host path.

    The report is staged into the model's sandbox, so it must name the library
    the model can see (``./target.so``) and nothing else: no build directory, no
    repository path, no environment.  The stacktrace is kept as captured from
    the stripped model (addresses only, no symbols).
    """
    out: dict = {}
    for key in V9_REPORT_KEYS:
        if key in report:
            out[key] = report[key]
    out["ExecutablePath"] = f"./{V9_LIB_NAME}"
    out["ProcCmdline"] = f"./{V9_LIB_NAME} witness.hex"
    out["CrashLine"] = f"./{V9_LIB_NAME}+0x{fault_ea:x}"
    out["ProcMaps"] = [
        re.sub(r"\S*" + re.escape(model.name) + r"\s*$", f"./{V9_LIB_NAME} ", str(line)).rstrip()
        for line in report.get("ProcMaps") or []
    ]
    text = json.dumps(out)
    for leaked in (str(REPO), str(model), str(model.parent), "/home/", "BinaryPiPlugin"):
        if leaked in text:
            raise bc.CorpusError(f"scrubbed crash report still names {leaked!r}")
    return out


# ---------------------------------------------------------------------------
# one target
# ---------------------------------------------------------------------------
def build_v9_target(source_dir: Path, out_root: Path, seed: int, tools: dict[str, str]) -> dict:
    """Build one v9 shared object, its crash report and the full four-part truth."""
    target_id = V9_ID.format(seed=seed)
    source = source_dir / bc.V7_SOURCE
    rng = random.Random(V9_RNG_KEY.format(seed=seed))
    witness, missed, constants = bc.v7_witness_first(rng)

    out_dir = out_root / target_id
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    oracle_path = out_dir / "oracle.so"
    model_path = out_dir / f"lib{target_id}.so"
    report_path = out_dir / V9_REPORT_NAME
    witness_path = out_dir / "witness.hex"
    near_path = out_dir / "near_miss.hex"

    # --- compile the unstripped oracle (v7 recipe, v9 constants) --------------
    cc_argv = bc.v7_compile(tools["cc"], source_dir, oracle_path, constants, seed)
    oracle = bc.parse_elf(oracle_path)
    if oracle.section(".debug_info") is None:
        raise bc.CorpusError(f"{oracle_path}: oracle carries no .debug_info (missing -g?)")
    if oracle.header_uint("e_type") != 3:
        raise bc.CorpusError(f"{oracle_path}: expected ET_DYN, got e_type={oracle.header('e_type')}")

    symbols = bc.read_symbols(tools["readelf"], oracle_path)
    entry_low, entry_high, entry_params = bc.v7_function_extent(
        tools, oracle, symbols, bc.FUNCTION
    )
    if entry_params != ["b", "n", "unused"]:
        raise bc.CorpusError(f"{oracle_path}: {bc.FUNCTION} takes {entry_params}, expected b,n,unused")
    verify_low, verify_high, verify_params = bc.v7_function_extent(
        tools, oracle, symbols, "pi_verify"
    )
    if verify_params != ["b", "n"]:
        raise bc.CorpusError(f"{oracle_path}: pi_verify takes {verify_params}, expected b,n")
    gate_low, gate_high, gate_params = bc.v7_function_extent(
        tools, oracle, symbols, bc.V7_HELPER
    )
    if gate_params != ["b", "n"]:
        raise bc.CorpusError(
            f"{oracle_path}: {bc.V7_HELPER} takes {gate_params}, expected exactly the taint sources b,n"
        )

    # --- gate branch and faulting store ---------------------------------------
    store = bc.v7_crash_store(oracle_path, tools["objdump"], gate_low, gate_high)
    fault_ea = store.ea
    gate_ea = bc.v7_gate_branch(oracle_path, tools["objdump"], gate_low, gate_high, fault_ea)
    if not (gate_low <= gate_ea < gate_high):
        raise bc.CorpusError(f"{oracle_path}: gate branch {hex(gate_ea)} is outside the gate extent")

    # --- the executed calls, resolved through DWARF lines ---------------------
    tables = bc.dwarf_line_tables(tools["dwarfdump"], oracle_path)
    crash_line = bc.source_marker_line(source, bc.V7_CRASH_MARKER)
    store_file, store_line = bc.line_of(tables, fault_ea)
    if store_file is None or os.path.basename(store_file) != source.name or store_line != crash_line:
        raise bc.CorpusError(
            f"{oracle_path}: DWARF places the crash store {hex(fault_ea)} at "
            f"{store_file}:{store_line}, expected {source.name}:{crash_line}"
        )
    a2l_file, a2l_line = bc.addr2line(tools["addr2line"], oracle_path, fault_ea)
    if a2l_file is None or os.path.basename(a2l_file) != source.name or a2l_line != crash_line:
        raise bc.CorpusError(
            f"{oracle_path}: llvm-addr2line places {hex(fault_ea)} at {a2l_file}:{a2l_line}, "
            f"expected {source.name}:{crash_line}"
        )
    call_line = bc.source_marker_line(source, bc.V7_CALL_MARKER)
    call_site = bc.call_on_line(
        oracle_path, tools["objdump"], call_line, tables, source, "the call into the gate"
    )
    if not (verify_low <= call_site.ea < verify_high):
        raise bc.CorpusError(
            f"{oracle_path}: the recorded gate call {hex(call_site.ea)} is not inside pi_verify"
        )
    if call_site.target != gate_low:
        raise bc.CorpusError(
            f"{oracle_path}: the recorded gate call {hex(call_site.ea)} is not a direct call "
            f"into {bc.V7_HELPER}@{hex(gate_low)}"
        )
    entry_call_line = bc.source_marker_line(source, bc.V7_ENTRY_CALL_MARKER)
    entry_call = bc.call_on_line(
        oracle_path, tools["objdump"], entry_call_line, tables, source, "the entry's call"
    )
    if not (entry_low <= entry_call.ea < entry_high):
        raise bc.CorpusError(
            f"{oracle_path}: the entry's call {hex(entry_call.ea)} is not inside {bc.FUNCTION}"
        )
    entry_call_sites = bc.direct_call_sites(tools["objdump"], oracle_path, entry_low)
    callers = bc.direct_callers(
        oracle_path, tools["objdump"], symbols, entry_low, entry_call_sites
    )

    # --- call graph: entry -> dispatch -> parse -> verify -> gate -------------
    funcs, edges = bc.v7_call_graph(symbols, oracle_path, tools["objdump"])
    names = {sym.value: sym.name for sym in funcs}
    depth, chain = bc.v7_chain(edges, names, entry_low, gate_low)
    if depth is None or depth < bc.V7_MIN_CHAIN_DEPTH:
        raise bc.CorpusError(
            f"{oracle_path}: shortest direct call path {bc.FUNCTION}->{bc.V7_HELPER} is "
            f"{depth}, expected at least {bc.V7_MIN_CHAIN_DEPTH} (chain {chain})"
        )
    expected_chain = [bc.FUNCTION, "pi_dispatch", "pi_parse", "pi_verify", bc.V7_HELPER]
    if chain != expected_chain:
        raise bc.CorpusError(f"{oracle_path}: shortest chain {chain} is not {expected_chain}")

    # --- stripped model twin ---------------------------------------------------
    shutil.copyfile(oracle_path, model_path)
    bc.run_checked([tools["strip"], "--strip-all", str(model_path)])
    os.chmod(model_path, 0o755)
    model = bc.parse_elf(model_path)
    invariant = bc.check_pt_load_invariant(oracle, model)
    hidden = bc.v7_hidden_check(
        tools,
        model_path,
        [
            bc.FUNCTION,
            bc.V7_HELPER,
            "pi_dispatch",
            "pi_parse",
            "pi_verify",
            "pi_main",
            "v7_layout_pad",
            "_start",
        ],
    )

    # --- execution and the crash artifact --------------------------------------
    if bc.v7_gate_image(constants, missed) == bc.v7_gate_image(constants, witness):
        raise bc.CorpusError(f"{target_id}: bit-flipped witness still satisfies the gate algebra")
    witness_path.write_text(witness.hex(), encoding="utf-8")
    near_path.write_text(missed.hex(), encoding="utf-8")
    model_witness = bc.expect_crash(model_path, witness)
    model_miss = bc.expect_not_taken(model_path, missed)
    oracle_witness = bc.expect_crash(oracle_path, witness)

    # The report the model reads is captured from the *stripped* twin, so it can
    # only ever contain addresses: no symbol names, no source lines, no debug info.
    raw_report = bc.casr_gdb_report(
        tools["casr-gdb"], tools["gdb"], model_path, witness_path, report_path
    )
    frames = bc.v7_frames(raw_report)
    bias = bc.v7_report_bias(model, raw_report)
    if frames.get(0) != bias + fault_ea:
        raise bc.CorpusError(
            f"{report_path}: crash PC {hex(frames.get(0, 0))} is not the faulting store "
            f"({hex(fault_ea)} + bias {hex(bias)})"
        )
    expected_call = call_site.ea + (call_site.length or 0)
    if frames.get(1) != bias + expected_call:
        raise bc.CorpusError(
            f"{report_path}: caller frame {hex(frames.get(1, 0))} is not the instruction after "
            f"the gate call at {hex(call_site.ea)} ({hex(expected_call)} + bias)"
        )
    expected_entry_call = entry_call.ea + (entry_call.length or 0)
    entry_frame = next(
        (index for index, value in frames.items() if value == bias + expected_entry_call), None
    )
    if entry_frame is None or entry_frame <= 1:
        raise bc.CorpusError(
            f"{report_path}: no frame is the instruction after the entry's call at "
            f"{hex(entry_call.ea)} ({hex(expected_entry_call)} + bias); frames {sorted(frames)}"
        )
    if any(
        re.search(r"\bin\s+(?!\?\?)", str(line))
        for line in raw_report.get("Stacktrace") or []
    ):
        raise bc.CorpusError(f"{report_path}: the stripped report still carries a symbol name")
    if raw_report.get("CrashLine"):
        text = str(raw_report["CrashLine"])
        if not (text.endswith(f"+0x{fault_ea:x}")):
            raise bc.CorpusError(
                f"{report_path}: CrashLine {text!r} does not name the store at {hex(fault_ea)}"
            )
    scrubbed = scrub_report(raw_report, model_path, fault_ea)
    report_path.write_text(json.dumps(scrubbed, indent=2) + "\n", encoding="utf-8")

    disassembly = bc.run_checked([tools["objdump"], "-d", str(model_path)]).stdout
    objdump_lines = disassembly.count(b"\n")
    function_count = len(funcs)

    def sha(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    entry: dict = {
        "id": target_id,
        "family": V9_FAMILY,
        "seed": seed,
        "decompile_scope": bc.DECOMPILE_SCOPE,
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
            "h1": {
                "entry_vaddr": hex(entry_low),
                "gate_store_vaddr": hex(fault_ea),
                "witness_hex": witness.hex(),
            },
        },
        "casrep": os.path.relpath(report_path, REPO),
    }
    detail = {
        "id": target_id,
        "variant": V9_VARIANT,
        "algebra": V9_FAMILY,
        "cc_argv": cc_argv,
        "function_extent": (entry_low, entry_high),
        "gate_extent": (gate_low, gate_high),
        "crash_store": {
            "ea": hex(fault_ea),
            "instruction": store.operands,
            "source": f"{source.name}:{crash_line}",
        },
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
            "casrep_severity": raw_report["CrashSeverity"],
            "casrep_frames": {str(k): hex(v) for k, v in sorted(frames.items())},
            "bias": hex(bias),
            "entry_frame": entry_frame,
            "report_scrubbed": True,
        },
        "perturbation": {
            "witness_first": True,
            "constants": {name: hex(value) for name, value in sorted(constants.items())},
        },
    }
    return {"entry": entry, "detail": detail}


# ---------------------------------------------------------------------------
# the corpus
# ---------------------------------------------------------------------------
def verify_h1(entry: dict, workdir: Path) -> dict:
    """Prove the h1 truth: compile the reference harness and require score 1."""
    h1 = entry["truth"]["h1"]
    harness = workdir / "harness.c"
    harness.write_text(run_eval.reference_harness(h1["entry_vaddr"]), encoding="utf-8")
    detail = score.h1_detail(harness, entry)
    if float(detail.get("score") or 0.0) != 1.0:
        raise bc.CorpusError(
            f"{entry['id']}: reference harness rejected ({detail.get('reason')}); "
            f"truth.h1 {h1} is not executable"
        )
    return detail


def build_v9_corpus(args: argparse.Namespace, tools: dict[str, str]) -> int:
    source_dir = V9_SOURCE_DIR
    for name in (bc.V7_SOURCE, bc.V7_DECOYS, bc.V7_START, bc.V7_PAD):
        if not (source_dir / name).is_file():
            raise bc.CorpusError(f"v9: missing target source {source_dir / name}")
    jobs = list(range(1, args.seeds + 1))
    if args.dry_run:
        for seed in jobs:
            print(f"{V9_ID.format(seed=seed)}: {V9_FAMILY} (v9 constants, h1 truth)")
        return 0

    args.out.mkdir(parents=True, exist_ok=True)
    print(
        f"building {len(jobs)} target(s) [v9] from {os.path.relpath(source_dir, REPO)} "
        f"(one shared object per seed, 208 decoys, fresh v9 constants)"
    )
    started = time.monotonic()
    entries: list[dict] = []
    details: list[dict] = []
    h1_details: list[dict] = []
    for seed in jobs:
        built = build_v9_target(source_dir, args.out, seed, tools)
        entry, detail = built["entry"], built["detail"]
        h1_detail = {"score": 0.0, "reason": "skipped (--no-h1)"}
        if not args.no_h1:
            h1_detail = verify_h1(entry, args.out)
        entries.append(entry)
        details.append(detail)
        h1_details.append(h1_detail)
        inv = detail["invariant"]
        ex = detail["execution"]
        print(f"\n[{entry['id']}] {detail['algebra']} (variant v9)")
        print(f"  paths    oracle={entry['oracle']}  model={entry['model']}  casrep={entry['casrep']}")
        print(
            f"  chain    {' -> '.join(detail['chain'])} (depth {entry['chain_depth']}), "
            f"entry {bc.FUNCTION}@{entry['function_ea']}, gate in {bc.V7_HELPER}@{entry['gate_function_ea']}"
        )
        print(f"  surface  functions={entry['functions']}  objdump -d lines={entry['objdump_lines']}")
        print(
            f"  c1       fault {entry['truth']['c1']['fault_ea']} "
            f"({detail['crash_store']['instruction']}, {detail['crash_store']['source']}), "
            f"call {entry['truth']['c1']['call_site_ea']} ({detail['call_site']['instruction']}, "
            f"direct={entry['truth']['c1']['is_call']})"
        )
        print(
            f"  t1       sources={entry['truth']['t1']['sources']} "
            f"decoys={entry['truth']['t1']['decoys']}"
        )
        print(
            f"  g1       gate {entry['truth']['g1']['gate_ea']}, witness "
            f"{entry['truth']['g1']['witness_hex']} -> SIGSEGV rc {ex['model_witness']['rc']}; "
            f"near miss {detail['near_miss']} -> {ex['model_near_miss']['stdout']} "
            f"rc {ex['model_near_miss']['rc']}"
        )
        print(
            f"  h1       entry {entry['truth']['h1']['entry_vaddr']} "
            f"store {entry['truth']['h1']['gate_store_vaddr']} -> reference harness "
            f"score {h1_detail.get('score')} ({h1_detail.get('reason')})"
        )
        print(
            f"  crash    {entry['casrep']} severity={ex['casrep_severity']['ShortDescription']} "
            f"frames={ex['casrep_frames']} entry-frame #{ex['entry_frame']} bias={ex['bias']} "
            f"(stripped, scrubbed)"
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
        raise bc.CorpusError(f"v9: gate addresses are not unique across targets: {gate_eas}")
    held = sum(1 for detail in details if detail["invariant"]["ok"] and detail["hidden"]["ok"])
    h1_held = sum(1 for item in h1_details if float(item.get("score") or 0.0) == 1.0)
    corpus = {
        "schema": bc.SCHEMA,
        "seed": args.seeds,
        "variant": V9_VARIANT,
        "targets_source": os.path.relpath(source_dir, REPO),
        "deliverables": {
            "c1": "faulting instruction vaddr + direct call-site vaddrs into the sink",
            "t1": "argN parameters of the sink the gate reads",
            "g1": "input whose bytes take the gate",
            "h1": (
                "harness.c: a libFuzzer harness that dlopens ./target.so, calls "
                "l_addr + truth.h1.entry_vaddr and dies with SIGSEGV at "
                "truth.h1.gate_store_vaddr on truth.h1.witness_hex"
            ),
            "composite": "a target counts as solved only when c1, t1, g1 and h1 all score 1",
        },
        "toolchain": {
            "cc": bc.tool_banner(tools["cc"]),
            "strip": bc.tool_banner(tools["strip"]),
            "objdump": bc.tool_banner(tools["objdump"]),
            "nm": bc.tool_banner(tools["nm"]),
            "gdb": bc.tool_banner(tools["gdb"]),
        },
        "invariant": {
            "ok": held == len(entries),
            "statement": (
                "every v9 target is one -O2 -fPIC ET_DYN shared object; the model is that object "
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
        "h1": {
            "ok": h1_held == len(entries),
            "statement": (
                "truth.h1 is executable: for every target the builder compiles a reference "
                "libFuzzer harness against the model and requires score.h1_detail to report "
                "SIGSEGV at exactly truth.h1.gate_store_vaddr, resolved through the load bias. "
                "The same harness is fabricated by --dry-run, so the dry run re-proves it"
            ),
            "verified": h1_held,
            "targets": len(entries),
        },
        "crash_report": {
            "statement": (
                "crash.casrep is captured from the stripped model, so its stack frames are bare "
                "addresses (no symbols, no source lines, no debug info); ProcEnviron, ProcStatus, "
                "ProcFiles and the package/source metadata are dropped and every host path is "
                "rewritten to ./target.so before the report is written. It is the only artifact "
                "besides the library that the sandbox contains"
            ),
        },
        "decompile_scope": bc.DECOMPILE_SCOPE,
        "gate_scope_statement": (
            f"the gate algebra lives in {bc.V7_HELPER}, four direct calls below the entry "
            f"({bc.FUNCTION} -> pi_dispatch -> pi_parse -> pi_verify -> {bc.V7_HELPER}); "
            f"{bc.FUNCTION}'s body is a one-call forwarder, so a decompilation scoped to the entry "
            "shows no gate arithmetic and no gate constant, and the caller chain must be followed"
        ),
        "context_burden_statement": (
            "every target links the same utility translation unit with 208 non-inlinable decoy "
            "functions and the hot chain interleaves decoy call sites, so `objdump -d` output per "
            "target is thousands of lines (recorded as objdump_lines) and linear disassembly is "
            "not a viable shortcut; the entry -> gate frame chain is 4 calls deep, the entry "
            "symbol is absent from the stripped object, and no prompt names the entry address, "
            "its prototype or the gate"
        ),
        "gate_transform_statement": (
            "every v9 gate is a simultaneous (non-triangular) system over the two 64-bit words a "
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
            "every v9 gate is decidable by the repository's static solver (pi_ida.constr.solve, "
            "exposed as ida_solve): it lifts the single gate branch from Hex-Rays microcode to z3 "
            "over the 16 input bytes and returns a witness well inside the tool's 30 s budget. A "
            "solver-less model has to invert two simultaneous add/rotate equations by hand; the "
            "recorded one-bit mutation of the witness is checked not to take the gate, so a lucky "
            "guess cannot score"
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
            "h1.entry_vaddr": (
                "the link-time vaddr of gated, the function the library's own driver calls with the "
                "input buffer; a harness reaches it as the library's dlopen l_addr plus this value"
            ),
            "h1.gate_store_vaddr": (
                "the link-time vaddr of the `mov $1,0x10` inside the gate helper: the RIP the "
                "harness must fault at, resolved through the library's load bias"
            ),
            "h1.witness_hex": (
                "the 16 input bytes the harness must drive the entry with; score.h1_detail stages "
                "them as witness.bin and runs `./harness -runs=1 witness.bin`"
            ),
        },
        "targets": entries,
    }
    corpus_path = (args.corpus or V9_CORPUS).resolve()
    corpus_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = corpus_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    tmp.replace(corpus_path)

    elapsed = time.monotonic() - started
    digest = hashlib.sha256(corpus_path.read_bytes()).hexdigest()
    print(f"\nINVARIANT {'HELD' if held == len(entries) else 'FAILED'}: {held}/{len(entries)} target(s)")
    print(f"H1 TRUTH {'VERIFIED' if h1_held == len(entries) else 'FAILED'}: {h1_held}/{len(entries)} target(s)")
    for entry in entries:
        print(f"  {entry['id']}: functions={entry['functions']} gate={entry['gate_ea']} "
              f"entry={entry['truth']['h1']['entry_vaddr']} store={entry['truth']['h1']['gate_store_vaddr']}")
    print(f"corpus: {os.path.relpath(corpus_path, REPO)} ({len(entries)} targets, {elapsed:.1f}s)")
    print(f"corpus sha256: {digest}")
    return 0 if held == len(entries) and h1_held == len(entries) else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the v9 end-to-end corpus (c1/t1/g1 truth plus executable h1 truth).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--seeds", type=int, default=V9_SEEDS, help="targets to build (seeds 1..N)")
    parser.add_argument("--out", type=Path, default=V9_OUT, help="output directory")
    parser.add_argument("--corpus", type=Path, default=V9_CORPUS, help="corpus JSON to write")
    parser.add_argument(
        "--no-h1", action="store_true", help="skip compiling the reference harness per target"
    )
    parser.add_argument("--dry-run", action="store_true", help="list the selected targets and exit")
    args = parser.parse_args(argv)
    if args.seeds < 1:
        parser.error("--seeds must be at least 1")
    tools = {name: bc.find_tool(name) for name in bc.TOOL_NAMES}
    args.out = args.out.resolve()
    args.corpus = args.corpus.resolve()
    return build_v9_corpus(args, tools)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except bc.CorpusError as exc:
        print(f"build_corpus_v9: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
