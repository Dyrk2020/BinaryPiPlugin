# `eval/` — Empirical Evaluation Suite for BPP (BinaryPiPlugin)

> **★ SINGLE MASTER ENTRYPOINT (For Agents & Humans):**  
> Open **[`MASTER_EXPERIMENTS.md`](./MASTER_EXPERIMENTS.md)** first. It contains the concise, paper-level summary tables for **DeepSeek V4.1 Flash** and **Claude Opus 5.5** (`swe-*` excluded), covering both `[MEASURED]` evaluations and preserved `[PROJECTED]` boundary/ablation benchmarks. Raw `*.jsonl` agent transcripts are disabled by default and excluded from submission.

---

## 1. Quick Commands

```bash
# 1. Instant live dashboard of all MEASURED vs. PENDING suites
.venv/bin/python eval/run_suite.py --status

# 2. Zero-cost preflight dry-run for any suite
.venv/bin/python eval/run_suite.py --suite rq2_ablation_v13 --model deepseek-v4.1-flash --dry-run

# 3. Run a controlled suite (symmetric Linux bwrap + 100% Cold IDB)
.venv/bin/python eval/run_suite.py --suite rq1_cpp_v14b --model deepseek-v4.1-flash
.venv/bin/python eval/run_suite.py --suite rq1_cpp_v14b --model opus-5.5

# 4. Run bare-shell baseline only (requires NO IDA Pro installation)
.venv/bin/python eval/run_suite.py --suite rq1_cpp_v14b --model deepseek-v4.1-flash --arm bare_bwrap

# 5. Offline Zero-IDA replay verification & statistical recomputation
IDADIR= .venv/bin/python eval/run_suite.py --suite rq3_official_ida_v15 --model deepseek-v4.1-flash --rescore-only
```

---

## 2. Unified Controlled Suites (`eval/run_suite.py`)

| Suite ID | Paper Code | Scope & Arms | Default `N` / Timeout |
|---|---|---|---|
| `rq1_c_v8plus` | **E1.1** | Real stripped C (`qemu-aarch64`, `sqlite3`, `libsqlite3`, `libzstd`): `bare_bwrap`, `bpp_cold_bwrap` | `24` (`--n 12` stratified) / `180 s` |
| `rq1_cpp_v14b` | **E1.2a, E1.3** | Real OSS stripped C++ (`tinyxml2`, `leveldb` stock `g++ -O2`): `bare_bwrap`, `bpp_cold_bwrap` | `12` / `150 s` (`60/300/600 s` curve) |
| `rq1_cpp_v14_multicompiler` | **E1.2b** | Multi-compiler C++ (`g++` vs `clang++`, 18 overlapping vtables): `bare_bwrap`, `bpp_cold_bwrap` | `12` / `150 s` |
| `rq2_ablation_v13` | **E2.1** | 4-arm single-variable ladder: `bare_notes`, `bpp_prose_only`, `bpp_manual_json`, `bpp_draft_claim` | `12` / `150 s` (+`60 s` P2) |
| `rq2_compaction_decay` | **E2.2** | Multi-hop sequential context compaction (`--compactions 3`): `bare_notes`, `bpp_prose_only`, `bpp_draft_claim` | `12` / `150 s` (+`60 s`/hop) |
| `rq3_official_ida_v15` | **E3.1–E3.3** | Full `N=12` head-to-head & 2×2 attribution vs. `HexRaysSA/ida-mcp`: `official_ida_notes`, `official_ida_schema`, `bpp_v03` | `12` / `180 s` (`300 s`, `--run-id r1..r3`) |

---

## 3. Core Files in `eval/`

- [`MASTER_EXPERIMENTS.md`](./MASTER_EXPERIMENTS.md) — Single master empirical study atlas & pre-registered scorecards.
- [`harness.py`](./harness.py) — Shared `Pi CLI` control layer (`pi --print --mode json` inside OS-enforced symmetric Linux `bwrap`, Cold IDB, no-SWE model guard, streaming-safe JSONL token/cost parser, Exact McNemar + Holm-Bonferroni).
- [`run_suite.py`](./run_suite.py) — Single CLI runner & `--status` dashboard for all controlled suites (`eval/out/controlled/`).
- [`truth_dwarf.py`](./truth_dwarf.py), [`build_corpus*.py`](./build_corpus_v8plus.py), [`score.py`](./score.py), [`run_stats.py`](./run_stats.py) — Zero-IDA compiler ground-truth generators and deterministic scorers (`python3 eval/score.py --selftest`).
- [`v14/bench_sidecar_v8plus.py`](./v14/bench_sidecar_v8plus.py) — Deterministic Cold-vs-Warm `.v4.graph.json` sidecar latency benchmark.
- `run_eval.py`, `v13/`, `v14/`, `v15/`, `out/v*` — Preserved historical runners and read-only archives.
