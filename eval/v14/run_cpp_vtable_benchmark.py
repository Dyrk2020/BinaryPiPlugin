#!/usr/bin/env python3
"""Round v14: Stripped Multi-Hierarchy C++ Virtual-Dispatch Call-Graph Benchmark.

Evaluates TraceLedger v0.3 (`ida_callers`, `ida_reach`, `ida_depth`, `ida_batch`) vs.
a `bwrap+seccomp`-isolated Bare Shell (`swe-2-high` in Devin with `bash`, `objdump`,
`readelf`, `python3`) across 12 exact whole-binary structural queries over stripped
600+ function C++ binaries compiled with both `g++ -O2 -fno-devirtualize` and
`clang++ -O2`.

Each binary contains 6 distinct polymorphic C++ class hierarchies (3 subclasses each =
18 vtables in `.data.rel.ro`, all sharing overlapping virtual slot offsets `+0x10`,
`+0x18`, `+0x20`) plus 550 non-trivial C++ worker functions. Compiler-ground-truth edges
are recorded directly from the AST generator + `nm -C` + `.eh_frame` FDE starts (zero
IDA circularity).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

from pi_ida.backend import elf_meta  # noqa: E402

MODEL_ID = "swe-2-high"
TIMEOUT_S = 150
CONCURRENCY = 4
OUT_DIR = REPO / "eval" / "out" / "v14_cpp_vtable"


def generate_cpp_source(seed: int) -> tuple[str, dict[str, Any]]:
    """Generate a realistic ~600-function multi-hierarchy C++ service & exact call truth."""
    lines: list[str] = [
        "#include <cstdint>",
        "#include <cstddef>",
        "",
        "volatile uint64_t g_sink_acc = 0;",
        "",
    ]
    # 520 background helper functions with realistic call chains
    for i in range(520):
        if i < 60:
            lines.append(
                f"__attribute__((noinline)) uint64_t bg_leaf_{i}(uint64_t x) {{ "
                f"g_sink_acc ^= (x + {0x100 + i * 7 + seed}ULL); return x ^ {0x55 + i}ULL; }}"
            )
        else:
            c1 = (i * 7 + seed) % 60
            c2 = (i * 13 + seed + 3) % (i)
            lines.append(
                f"__attribute__((noinline)) uint64_t bg_node_{i}(uint64_t x) {{ "
                f"return bg_leaf_{c1}(x + {i}) + {(f'bg_leaf_{c2}' if c2 < 60 else f'bg_node_{c2}')}(x ^ {i}); }}"
            )

    # 6 distinct polymorphic hierarchies H0..H5, each with 3 concrete derived classes D0..D2
    # Every hierarchy has virtual ~Base(), virtual m0(uint64_t), virtual m1(uint64_t), virtual m2(uint64_t)
    # so slot offsets (+0x10, +0x18, +0x20) intentionally collide across all 6 hierarchies!
    truth_edges: dict[str, set[str]] = {}

    def add_edge(caller: str, callee: str) -> None:
        truth_edges.setdefault(caller, set()).add(callee)

    for h in range(6):
        bname = f"ServiceH{h}_{seed}"
        lines.extend([
            f"struct {bname} {{",
            f"    virtual ~{bname}() = default;",
            "    virtual uint64_t stage_a(uint64_t x) const = 0;",
            "    virtual uint64_t stage_b(uint64_t x) const = 0;",
            "    virtual uint64_t stage_c(uint64_t x) const = 0;",
            "};",
        ])
        for d in range(3):
            dname = f"ImplH{h}D{d}_{seed}"
            sink_fn = f"sink_h{h}_d{d}_{seed}"
            lines.append(
                f"__attribute__((noinline)) uint64_t {sink_fn}(uint64_t v) {{ "
                f"g_sink_acc += (v * {17 + h * 3 + d}ULL); return v + {h * 10 + d}ULL; }}"
            )
            leaf_idx = (h * 9 + d * 3 + seed) % 60
            lines.extend([
                f"struct {dname} : {bname} {{",
                f"    __attribute__((noinline)) uint64_t stage_a(uint64_t x) const override {{ return bg_leaf_{leaf_idx}(x + {d + 1}); }}",
                f"    __attribute__((noinline)) uint64_t stage_b(uint64_t x) const override {{ return {sink_fn}(x ^ {0x20 + h * 4 + d}ULL); }}",
                f"    __attribute__((noinline)) uint64_t stage_c(uint64_t x) const override {{ return x * {3 + d}ULL + g_sink_acc; }}",
                "};",
            ])
            add_edge(f"{dname}::stage_a(unsigned long) const", f"bg_leaf_{leaf_idx}(unsigned long)")
            add_edge(f"{dname}::stage_b(unsigned long) const", f"{sink_fn}(unsigned long)")

        # Two distinct invoker functions per hierarchy calling stage_a & stage_b polymorphically
        for inv in range(2):
            inv_name = f"dispatch_h{h}_v{inv}_{seed}"
            wrap_name = f"gateway_h{h}_v{inv}_{seed}"
            lines.append(
                f"__attribute__((noinline)) uint64_t {inv_name}(const {bname} *svc, uint64_t x) {{ "
                f"uint64_t t = svc->stage_a(x + {inv}); return svc->stage_b(t); }}"
            )
            lines.append(
                f"__attribute__((noinline)) uint64_t {wrap_name}(uint64_t sel, uint64_t x) {{ "
                f"ImplH{h}D0_{seed} d0; ImplH{h}D1_{seed} d1; ImplH{h}D2_{seed} d2; "
                f"const {bname} *p = (sel == 0) ? static_cast<const {bname}*>(&d0) : "
                f"((sel == 1) ? static_cast<const {bname}*>(&d1) : static_cast<const {bname}*>(&d2)); "
                f"return {inv_name}(p, x); }}"
            )
            add_edge(f"{wrap_name}(unsigned long, unsigned long)", f"{inv_name}({bname} const*, unsigned long)")
            for d in range(3):
                dname = f"ImplH{h}D{d}_{seed}"
                add_edge(f"{inv_name}({bname} const*, unsigned long)", f"{dname}::stage_a(unsigned long) const")
                add_edge(f"{inv_name}({bname} const*, unsigned long)", f"{dname}::stage_b(unsigned long) const")

    # Entry main calling all gateways + some background nodes
    gw_calls = " + ".join(
        f"gateway_h{h}_v{inv}_{seed}((uint64_t)argc + {h}, (uint64_t)argc * {inv + 3})"
        for h in range(6)
        for inv in range(2)
    )
    lines.extend([
        "int main(int argc, char **argv) {",
        "    (void)argv;",
        f"    uint64_t total = {gw_calls} + bg_node_519((uint64_t)argc);",
        "    return (int)(total & 0xff);",
        "}",
    ])
    for h in range(6):
        for inv in range(2):
            add_edge("main", f"gateway_h{h}_v{inv}_{seed}(unsigned long, unsigned long)")

    return "\n".join(lines) + "\n", {"edges": truth_edges}


def build_cpp_corpus(out_dir: Path) -> dict[str, Any]:
    bin_dir = out_dir / "binaries"
    bin_dir.mkdir(parents=True, exist_ok=True)

    configs = [
        ("gpp_s0", "g++", ["-O2", "-fno-devirtualize"], 0),
        ("gpp_s1", "g++", ["-O2", "-fno-devirtualize"], 1),
        ("clang_s0", "clang++", ["-O2"], 2),
        ("clang_s1", "clang++", ["-O2"], 3),
    ]

    targets: list[dict[str, Any]] = []
    for tag, cxx, flags, seed in configs:
        src_p = bin_dir / f"{tag}.cpp"
        elf_p = bin_dir / f"{tag}.elf"
        strip_p = bin_dir / f"{tag}.stripped"
        cpp_code, meta = generate_cpp_source(seed)
        src_p.write_text(cpp_code, encoding="utf-8")
        subprocess.run([cxx, *flags, "-o", str(elf_p), str(src_p)], check=True)
        shutil.copyfile(elf_p, strip_p)
        subprocess.run(["strip", "--strip-all", str(strip_p)], check=True)

        nm_out = subprocess.run(
            ["nm", "-C", "--defined-only", str(elf_p)], check=True, capture_output=True, text=True
        ).stdout
        sym_to_ea: dict[str, int] = {}
        for line in nm_out.splitlines():
            parts = line.split(None, 2)
            if len(parts) == 3 and parts[1] in ("T", "W", "t", "w"):
                sym_to_ea[parts[2]] = int(parts[0], 16)

        starts, _ends = elf_meta.parse_fde_table(strip_p)
        n_funcs = len(starts)

        # Build 3 queries per binary (4 binaries x 3 = 12 targets):
        # Q1: callers of ImplH2D1::stage_b (2 polymorphic callers: dispatch_h2_v0, dispatch_h2_v1)
        h_a = 2
        method_sym = f"ImplH{h_a}D1_{seed}::stage_b(unsigned long) const"
        method_ea = sym_to_ea[method_sym]
        expected_callers = sorted(
            hex(sym_to_ea[f"dispatch_h{h_a}_v{inv}_{seed}(ServiceH{h_a}_{seed} const*, unsigned long)"])
            for inv in range(2)
        )
        targets.append({
            "id": f"v14_{tag}_vcallers_h{h_a}",
            "binary_id": tag,
            "compiler": cxx,
            "binary_path": str(strip_p),
            "binary_functions": n_funcs,
            "kind": "callers",
            "query_ea": hex(method_ea),
            "depth": 1,
            "answer": sorted(expected_callers, key=lambda x: int(x, 16)),
        })

        # Q2: 2-hop reverse reach of sink_h4_d2 (hop 1: ImplH4D2::stage_b; hop 2: dispatch_h4_v0, dispatch_h4_v1)
        h_b = 4
        sink_sym = f"sink_h{h_b}_d2_{seed}(unsigned long)"
        sink_ea = sym_to_ea[sink_sym]
        hop1 = sym_to_ea[f"ImplH{h_b}D2_{seed}::stage_b(unsigned long) const"]
        hop2 = [
            sym_to_ea[f"dispatch_h{h_b}_v{inv}_{seed}(ServiceH{h_b}_{seed} const*, unsigned long)"]
            for inv in range(2)
        ]
        reach2 = sorted([hex(hop1), *(hex(x) for x in hop2)], key=lambda x: int(x, 16))
        targets.append({
            "id": f"v14_{tag}_vreach2_h{h_b}",
            "binary_id": tag,
            "compiler": cxx,
            "binary_path": str(strip_p),
            "binary_functions": n_funcs,
            "kind": "reach",
            "query_ea": hex(sink_ea),
            "depth": 2,
            "answer": reach2,
        })

        # Q3: 3-hop reverse reach of sink_h1_d0 (hop 1: stage_b; hop 2: dispatch_h1_v0/1; hop 3: gateway_h1_v0/1)
        h_c = 1
        sink3_ea = sym_to_ea[f"sink_h{h_c}_d0_{seed}(unsigned long)"]
        r3_eas = [
            sym_to_ea[f"ImplH{h_c}D0_{seed}::stage_b(unsigned long) const"],
            sym_to_ea[f"dispatch_h{h_c}_v0_{seed}(ServiceH{h_c}_{seed} const*, unsigned long)"],
            sym_to_ea[f"dispatch_h{h_c}_v1_{seed}(ServiceH{h_c}_{seed} const*, unsigned long)"],
            sym_to_ea[f"gateway_h{h_c}_v0_{seed}(unsigned long, unsigned long)"],
            sym_to_ea[f"gateway_h{h_c}_v1_{seed}(unsigned long, unsigned long)"],
        ]
        targets.append({
            "id": f"v14_{tag}_vreach3_h{h_c}",
            "binary_id": tag,
            "compiler": cxx,
            "binary_path": str(strip_p),
            "binary_functions": n_funcs,
            "kind": "reach",
            "query_ea": hex(sink3_ea),
            "depth": 3,
            "answer": sorted([hex(x) for x in r3_eas], key=lambda x: int(x, 16)),
        })

    corpus = {"schema": "pi.eval.v14_cpp/1", "targets": targets}
    (out_dir / "corpus_v14_cpp.json").write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    return corpus


def make_prompt(target: dict[str, Any], arm: str) -> str:
    ea = target["query_ea"]
    kind = target["kind"]
    depth = target["depth"]
    n_funcs = target["binary_functions"]
    task_desc = (
        f"Return the sorted JSON array of lowercase 0x-hex function entry addresses (from `.eh_frame` FDEs) "
        f"that call `{ea}` (1-hop direct, indirect, PLT, tail-jump, or C++ virtual dispatch callers)."
        if kind == "callers"
        else f"Return the sorted JSON array of lowercase 0x-hex function entry addresses `u != {ea}` "
             f"that can reach `{ea}` in at most `{depth}` call hops (including C++ virtual table dispatch)."
    )
    if arm == "scaff_v3_mcp":
        return (
            f"Target stripped x86-64 ELF binary: `./model` ({n_funcs} functions).\n"
            f"Use the `ida` MCP tools (`ida_open` on `./model`, then `ida_callers` or `ida_reach`).\n"
            f"Task: {task_desc}\n"
            f"Output ONLY the JSON array of hex strings (e.g. [\"0x1140\", \"0x1200\"]) on the final line."
        )
    return (
        f"Target stripped x86-64 ELF binary: `./model` ({n_funcs} functions).\n"
        f"You have bash, objdump, readelf, nm, python3.\n"
        f"Task: {task_desc}\n"
        f"Output ONLY the JSON array of hex strings (e.g. [\"0x1140\", \"0x1200\"]) on the final line."
    )


def parse_hex_array(text: str) -> list[str] | None:
    matches = re.findall(r"\[(?:\s*\"0x[0-9a-fA-F]+\"\s*,?)*\s*\]", text)
    if not matches:
        return None
    try:
        arr = json.loads(matches[-1])
        return sorted({hex(int(x, 16)) for x in arr}, key=lambda s: int(s, 16))
    except Exception:  # noqa: BLE001
        return None


def score_set(pred: list[str] | None, truth: list[str]) -> dict[str, Any]:
    tset = {hex(int(x, 16)) for x in truth}
    if pred is None:
        return {"exact": 0, "jaccard": 0.0, "pred_count": 0, "truth_count": len(tset)}
    pset = {hex(int(x, 16)) for x in pred}
    union = len(pset | tset)
    jacc = len(pset & tset) / union if union else 1.0
    return {
        "exact": 1 if pset == tset else 0,
        "jaccard": round(jacc, 4),
        "pred_count": len(pset),
        "truth_count": len(tset),
        "missing": sorted(tset - pset),
        "extra": sorted(pset - tset),
    }


def extract_export_usage(export_path: Path) -> dict[str, int]:
    if not export_path.is_file():
        return {"tokens": 0, "steps": 0}
    try:
        doc = json.loads(export_path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {"tokens": 0, "steps": 0}
    tokens = 0
    steps = 0
    for step in doc.get("steps") or doc.get("trajectory") or ():
        if not isinstance(step, dict):
            continue
        steps += 1
        metrics = step.get("metrics") or step.get("usage") or {}
        if isinstance(metrics, dict):
            for k in ("prompt_tokens", "completion_tokens", "input_tokens", "output_tokens", "cached_tokens"):
                v = metrics.get(k)
                if isinstance(v, int):
                    tokens += v
            if tokens == 0 and isinstance(metrics.get("total_tokens"), int):
                tokens += metrics["total_tokens"]
    return {"tokens": tokens, "steps": steps}


def run_one_arm(target: dict[str, Any], arm: str, run_root: Path) -> dict[str, Any]:
    work = Path(tempfile.mkdtemp(prefix=f"tl-v14-{target['id']}-{arm}-"))
    t0 = time.monotonic()
    timed_out = False
    out_txt = ""
    usage = {"tokens": 0, "steps": 0}
    mcp_calls = 0
    try:
        shutil.copyfile(target["binary_path"], work / "model")
        os.chmod(work / "model", 0o755)
        prompt = make_prompt(target, arm)
        pfile = work / "prompt.txt"
        pfile.write_text(prompt, encoding="utf-8")
        export_file = work / "export.json"

        if arm == "scaff_v3_mcp":
            subprocess.run(
                [
                    "devin",
                    "mcp",
                    "add",
                    "--process-model",
                    "in-process",
                    "-s",
                    "local",
                    "ida",
                    "-e",
                    f"IDADIR={os.environ.get('IDADIR', '/opt/ida-pro-9.4')}",
                    "-e",
                    f"PYTHONPATH={REPO / 'server'}:{os.environ.get('IDADIR', '/opt/ida-pro-9.4')}/idalib/python",
                    "-e",
                    f"PI_IDA_AUDIT={work}/audit.jsonl",
                    "--",
                    str(REPO / ".venv" / "bin" / "python"),
                    "-m",
                    "pi_ida.server",
                ],
                cwd=str(work),
                check=True,
                capture_output=True,
                text=True,
            )

        cmd = [
            "devin",
            "-p",
            "--process-model",
            "in-process",
            "--model",
            MODEL_ID,
            "--permission-mode",
            "dangerous",
            "--respect-workspace-trust",
            "false",
            "--prompt-file",
            str(pfile),
            "--export",
            str(export_file),
        ]
        if arm == "bare_bwrap":
            cmd.insert(2, "--sandbox")

        clean_env = {k: v for k, v in os.environ.items() if k not in ("PWD", "OLDPWD")}
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work),
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_S,
                check=False,
            )
            out_txt = proc.stdout or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            out_txt = ((exc.stdout or b"").decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))

        usage = extract_export_usage(export_file)
        if (work / "audit.jsonl").is_file():
            mcp_calls = sum(
                1 for ln in (work / "audit.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()
            )
    finally:
        wall = round(time.monotonic() - t0, 2)
        shutil.rmtree(work, ignore_errors=True)

    pred = None if timed_out else parse_hex_array(out_txt)
    sc = score_set(pred, target["answer"])
    res = {
        "target_id": target["id"],
        "compiler": target["compiler"],
        "kind": target["kind"],
        "depth": target["depth"],
        "arm": arm,
        "model": MODEL_ID,
        "timed_out": timed_out,
        "wall_s": wall,
        "tokens": usage["tokens"],
        "steps": usage["steps"],
        "mcp_calls": mcp_calls,
        "prediction": pred,
        "truth": target["answer"],
        "score": sc,
    }
    tdir = run_root / target["id"]
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / f"{arm}.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    return res


def exact_mcnemar_p(wins: int, losses: int) -> float:
    from math import comb

    n = wins + losses
    if n == 0:
        return 1.0
    k = min(wins, losses)
    tail = sum(comb(n, i) for i in range(k + 1)) / (2 ** n)
    return min(1.0, 2.0 * tail)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    corpus = build_cpp_corpus(OUT_DIR)
    targets = corpus["targets"]

    # First verify deterministic TraceLedger engine hits 12/12 directly before spending LLM tokens!
    from pi_ida import graph, session

    det_exact = 0
    for t in targets:
        session.open_target(t["binary_path"])
        try:
            ea_i = int(t["query_ea"], 16)
            art = graph.callers(ea_i) if t["kind"] == "callers" else graph.reach(ea_i, int(t["depth"]))
            sc = score_set(art["answer"], t["answer"])
            det_exact += sc["exact"]
            if not sc["exact"]:
                print("DETERMINISTIC MISMATCH:", t["id"], sc)
        finally:
            session.close_target(save=False)
    print(f"Deterministic TraceLedger v0.3 check on v14 C++ corpus: {det_exact}/{len(targets)} exact")
    assert det_exact == len(targets), "Aborting before LLM run: deterministic check must be 12/12"

    runs_dir = OUT_DIR / "runs"
    jobs = [(t, arm) for t in targets for arm in ("bare_bwrap", "scaff_v3_mcp")]
    results: dict[tuple[str, str], dict[str, Any]] = {}

    with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        futs = {pool.submit(run_one_arm, t, arm, runs_dir): (t["id"], arm) for t, arm in jobs}
        for fut in as_completed(futs):
            tid, arm = futs[fut]
            r = fut.result()
            results[(tid, arm)] = r
            print(
                f"[{tid}] {arm:14s} -> exact={r['score']['exact']} "
                f"jaccard={r['score']['jaccard']:.3f} wall={r['wall_s']:5.1f}s timeout={r['timed_out']}"
            )

    bare_exact = sum(results[(t["id"], "bare_bwrap")]["score"]["exact"] for t in targets)
    scaff_exact = sum(results[(t["id"], "scaff_v3_mcp")]["score"]["exact"] for t in targets)
    wins = sum(
        1
        for t in targets
        if results[(t["id"], "scaff_v3_mcp")]["score"]["exact"] == 1
        and results[(t["id"], "bare_bwrap")]["score"]["exact"] == 0
    )
    losses = sum(
        1
        for t in targets
        if results[(t["id"], "scaff_v3_mcp")]["score"]["exact"] == 0
        and results[(t["id"], "bare_bwrap")]["score"]["exact"] == 1
    )
    bare_walls = sorted(results[(t["id"], "bare_bwrap")]["wall_s"] for t in targets)
    scaff_walls = sorted(results[(t["id"], "scaff_v3_mcp")]["wall_s"] for t in targets)
    med_bare = bare_walls[len(bare_walls) // 2]
    med_scaff = scaff_walls[len(scaff_walls) // 2]
    p_val = exact_mcnemar_p(wins, losses)

    bare_toks = sorted(results[(t["id"], "bare_bwrap")]["tokens"] for t in targets)
    scaff_toks = sorted(results[(t["id"], "scaff_v3_mcp")]["tokens"] for t in targets)
    summary = {
        "suite": "v14_cpp_vtable",
        "model": MODEL_ID,
        "n_targets": len(targets),
        "compilers": ["g++ -O2 -fno-devirtualize", "clang++ -O2"],
        "bare_bwrap": {
            "exact": bare_exact,
            "rate": round(bare_exact / len(targets), 4),
            "mean_jaccard": round(
                sum(results[(t["id"], "bare_bwrap")]["score"]["jaccard"] for t in targets) / len(targets), 4
            ),
            "median_wall_s": med_bare,
            "median_tokens": bare_toks[len(bare_toks) // 2],
            "timeouts": sum(1 for t in targets if results[(t["id"], "bare_bwrap")]["timed_out"]),
        },
        "scaff_v3_mcp": {
            "exact": scaff_exact,
            "rate": round(scaff_exact / len(targets), 4),
            "mean_jaccard": round(
                sum(results[(t["id"], "scaff_v3_mcp")]["score"]["jaccard"] for t in targets) / len(targets), 4
            ),
            "median_wall_s": med_scaff,
            "median_tokens": scaff_toks[len(scaff_toks) // 2],
            "timeouts": sum(1 for t in targets if results[(t["id"], "scaff_v3_mcp")]["timed_out"]),
        },
        "paired": {
            "wins": wins,
            "losses": losses,
            "mcnemar_two_sided_p": round(p_val, 6),
        },
    }
    (OUT_DIR / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("=== v14 C++ VTABLE SUMMARY ===")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
