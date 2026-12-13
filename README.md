# BPP (`BinaryPiPlugin` v0.3.0) — *A Trace Ledger for Binary Code*

**Provenance-Governed C/C++ Binary Analysis, Sub-Millisecond Call-Graph Sidecars, Instruction-Level Compare Tracing, and Zero-IDA Epistemic Claim Verification for LLM Agents**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#installation--quickstart)
[![Schemas](https://img.shields.io/badge/JSON_Schemas-15_Draft--07-1e4d7b.svg)](schemas/)
[![Tests](https://img.shields.io/badge/tests-26_pytest_%2B_2_node_passing-brightgreen.svg)](tests/)
[![Governance](https://img.shields.io/badge/Security_Gates-8%2F8_passing-0f766e.svg)](#tier-2-ida-pro-deterministic-benchmarks--governance-gates-zero-llm)

**BPP (`BinaryPiPlugin`)** connects the **Pi** coding-agent runtime (`extensions/pi-ida.ts`) to headless **IDA Pro 9.4 (`idalib`)**, **Capstone**, **Z3**, and a **hybrid `LD_PRELOAD` + native `ptrace` instruction compare tracer** via the Model Context Protocol (MCP). Every emitted artifact carries cryptographic binary/IDB/epoch provenance (`pi.*/1`), while **`ida_draft_claim`** synthesizes typed epistemic ledgers (`pi.claim/1`: `witnessed` / `inferred` / `unresolved`) that survive multi-hop session compaction and verify offline inside a **Linux `bubblewrap` (`bwrap`) sandbox without an IDA Pro license (`traceledger verify`)**.

---

## Controlled-Variable Empirical Summary

All primary evaluations hold the agent host (**`Pi CLI`** `--print --mode json --no-session`), OS sandbox (**symmetric Linux `bwrap`**, read-only `/` with ground-truth directories masked via `--tmpfs`), IDB state (**100% Cold IDB** inside wall-clock time), and scoring oracles constant across two model tiers: **DeepSeek V4.1 Flash** (`$0.30/$0.01/$1.20` per 1M tokens) and **Claude Opus 5.5** (`$4.00/$0.20/$20.00` per 1M tokens). Full paper-level tables are in **[`eval/MASTER_EXPERIMENTS.md`](eval/MASTER_EXPERIMENTS.md)** (and Chinese summary **[`RESULTS.md`](RESULTS.md)**).

| Research Question & Controlled Suite | Baseline (`Pi + bwrap`) | BPP (`Pi + bwrap`, Cold IDB) | Token & API USD Cost (`Bare` $\to$ `BPP`) | Exact McNemar $p$ |
|---|---|---|---|---|
| **RQ1a. Whole-Binary Stripped C** (`610`–`15,928` fns, $N=48$ pooled) | `19/48` (`39.6%`, `173.5 s`) | **`47/48` (`97.9%`, `44.8 s`, `3.9x`)** | `396k` $\to$ **`106k`** tok \| `$13.02` $\to$ **`$3.37`** (`-74.1%`) | **$7.45 \times 10^{-9}$** |
| **RQ1b. Real OSS Stripped C++** (`tinyxml2` + `leveldb`, `g++ -O2`, $N=24$ pooled) | `4/24` (`16.7%`, `150.0 s`) | **`24/24` (`100.0%`, `18.2 s`, `8.2x`)** | `316k` $\to$ **`56k`** tok \| `$4.76` $\to$ **`$1.02`** (`-78.5%`) | **$1.91 \times 10^{-6}$** |
| **RQ1c. Multi-Compiler C++ `vtable`** (`g++` + `clang++`, 18 vtables, $N=24$ pooled) | `7/24` (`29.2%`, `143.3 s`) | **`24/24` (`100.0%`, `14.2 s`, `10.1x`)** | `303k` $\to$ **`74k`** tok \| `$4.56` $\to$ **`$1.25`** (`-72.5%`) | **$1.53 \times 10^{-5}$** |
| **RQ1d. Localized 1–3 Fn Boundary** (`v7, v9–v12`, $N=84$ negative controls) | Parity on localized tasks | Parity (`12/12` on `v7`) | **`-31.7%` mean tokens** (`$0.039` $\to$ `$0.026`/q on `v7`) | $p \ge 0.18$ (honest boundary) |
| **RQ2a. 4-Arm Control-Plane Ablation** (`A0` Bare $\to$ `A2` Hand JSON $\to$ `A3` `draft_claim`, $N=24$) | `13/24` (`A0`) / `16/24` (`A2` trap) | **`24/24` (`100%` acc), `23/24` (`95.8%` Zero-IDA)** | `$6.14` (`A2`) $\to$ **`$4.10` (`A3`, `-33.2%`)** | **$9.77 \times 10^{-4}$** (`A3` vs `A0`) |
| **RQ2b. 3-Hop Context-Compaction Decay** (`full` $\to$ `<=80w` $\to$ `<=45w`, $N=24$ at Hop 3) | `9/24` (`37.5%`, **`54.2%` overclaim** prose) | **`24/24` (`100%`, `0.0%` overclaim)** | `$0.039`/q (DS) \| `$0.322`/q (Opus) across 3 hops | **$6.10 \times 10^{-5}$** |
| **RQ3. vs. Official Hex-Rays IDA MCP** (`HexRaysSA/ida-mcp`, `180 s` Cold IDB, $N=24$) | `11/24` (`45.8%` acc, **`0/24` Zero-IDA**) | **`23/24` (`95.8%` acc, `23/24` Zero-IDA, `1.4x–1.8x`)** | `-22.7%` to `-26.4%` med. tok \| **`-27.6%` med. $/query** | **$4.88 \times 10^{-4}$ / $2.38 \times 10^{-7}$** |
| **RQ4. Sidecar, `-O2` `ptrace` & Security** (Deterministic systems & `audit-pilot`) | `0%` `LD_PRELOAD` on `-O2` inlined `cmp` | **`0.443 ms`** warm graph query; **`100%`** `-O2` `ptrace`; **`8/8`** security gates | Zero LLM tokens (`2.43 s` full 8-gate pilot) | `26/26` `pytest` + `2/2` Node |

---

## System Architecture

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ Agent Host & Data Plane (`Pi CLI` + `extensions/pi-ida.ts`)                  │
│  • Symmetric Linux `bwrap` isolation + `codemode` structuredContent          │
│  • `ida_emit_artifact` (12 kinds, direct disk write) + `ida_batch`           │
│  • Single-call `ida_draft_claim` (`pi.claim/1` + `continuation_handoff.md`)  │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ MCP over stdio (19 tools, 15 JSON Schemas)
┌────────────────────────────────────▼─────────────────────────────────────────┐
│ Analysis Plane (`server/pi_ida/` + `native/`)                                │
│  • `backend/`  : Pure-Python ELF/.eh_frame parser + content-locked IDB       │
│                  staging (`PI_IDA_IDB_DIR` supports 100% Cold-IDB isolation) │
│  • `analysis/` : FDE + Itanium ABI `.data.rel.ro` `vtable`/RTTI call graph   │
│                  (`.v4.graph.json` < 1 ms sidecar), Hex-Rays `GLBOPT3` taint,│
│                  Z3 `QF_BV` solver, struct/diff recovery, crash/harness spec │
│  • `native/`   : `cmp.so` (`LD_PRELOAD`) + `insn_cmp_tracer` (`ptrace` -O2)  │
└───────────────┬────────────────────────────────────────────┬─────────────────┘
                │ `.pi/artifacts/<kind>/<sha>.json`          │ `var/audit.jsonl`
┌───────────────▼────────────────────────────────────────────▼─────────────────┐
│ Control & Governance Plane (`server/pi_ida/ledger/`)                         │
│  • `traceledger verify`      : Zero-IDA SHA-256 + anti-overclaim + `bwrap`   │
│                                dual-mode (`retained` vs `fresh`) ELF replay  │
│  • `traceledger mutate`      : `.i64.txsnap` atomic rollback IDB write-back  │
│  • `traceledger staleness`   : Binary / IDB / microcode `func_epoch` check   │
│  • `traceledger audit-pilot` : 8-gate `bwrap` `EROFS` & `.rodata` injection  │
└──────────────────────────────────────────────────────────────────────────────┘
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for module-level details.

---

## Repository Organization

- [`server/pi_ida/`](server/pi_ida/) — Python FastMCP server (`backend/`, `analysis/`, `ledger/`, and `traceledger` CLI).
- [`extensions/pi-ida.ts`](extensions/pi-ida.ts) — TypeScript Pi extension enforcing `64 KiB` caps, schema checks, and direct artifact persistence.
- [`native/`](native/) — Native C runtime compare interposer (`cmp_interpose.c`) and `ptrace` `-O2` instruction compare tracer (`insn_cmp_tracer.c`).
- [`schemas/`](schemas/) — 15 JSON Draft-07 artifact schemas (`pi.session/1` through `pi.claim/1`, `pi.batch/1`, `pi.mutation/1`, `pi.pilot/1`).
- [`fixtures/retained_state_qa/`](fixtures/retained_state_qa/) — Standalone Zero-IDA verification bundle (`verify_no_ida.sh`).
- [`tests/`](tests/) — `26` Python unit/integration tests + `2` Node extension contract & symlink-containment tests.
- [`eval/`](eval/) — Counterfactual corpora (`eval/out/corpus*.json`), DWARF/ELF ground-truth builders (`truth_dwarf.py`), deterministic scorers (`score.py`), unified `Pi + bwrap` runner (`harness.py`, `run_suite.py`), and written summary atlas ([`eval/MASTER_EXPERIMENTS.md`](eval/MASTER_EXPERIMENTS.md)).

---

## Installation & Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Compile native C tracers (native/cmp.so & native/insn_cmp_tracer)
make native
```

---

## Reproducing Results (Tiered by IDA Pro License Availability)

### Tier 0: Zero-IDA & Zero-LLM Verification (Runs Anywhere)
Verify deterministic scorers, extension contracts, DWARF ground-truth registration, and Zero-IDA `bwrap` claim replay **without an IDA Pro installation or LLM API key**:
```bash
# 1. Offline Zero-IDA claim ledger replay inside Linux bwrap (unset IDADIR explicitly)
env -u IDADIR bash fixtures/retained_state_qa/verify_no_ida.sh

# 2. Scorer self-tests (26/26 assertions executing real stripped ELF binaries)
.venv/bin/python eval/score.py --selftest

# 3. Node extension contract & 64 KiB / path-containment tests (2/2)
node --test tests/test_extension_contracts.mjs

# 4. Rebuild stripped system C benchmark targets (qemu-aarch64, sqlite3, libsqlite3, libzstd) locally
.venv/bin/python eval/build_corpus_v8plus.py
```

### Tier 1: Zero-IDA Live-LLM Baselines
Run any bare-shell baseline arm inside the symmetric `bwrap` sandbox without IDA Pro:
```bash
.venv/bin/python eval/run_suite.py --suite rq1_cpp_v14b --model deepseek-v4.1-flash --arm bare_bwrap
```

### Tier 2: IDA Pro Deterministic Benchmarks & Governance Gates (Zero-LLM)
Requires headless IDA Pro 9.4 (`IDADIR=/opt/ida-pro-9.4`):
```bash
# Full 26/26 pytest suite + 8/8 OS sandbox, rollback & prompt-injection quarantine gates
IDADIR=/opt/ida-pro-9.4 .venv/bin/python -m pytest -q
IDADIR=/opt/ida-pro-9.4 .venv/bin/traceledger audit-pilot

# Sub-millisecond .v4.graph.json call-graph sidecar benchmark across all 24 v8plus queries
IDADIR=/opt/ida-pro-9.4 .venv/bin/python eval/v14/bench_sidecar_v8plus.py
```

### Tier 3: Full Controlled Multi-Model LLM Evaluation Suites
Requires `Pi CLI` (`pi`) configured with model providers plus `IDADIR=/opt/ida-pro-9.4` (and `HexRaysSA/ida-mcp` for `rq3_official_ida_v15`):
```bash
# Inspect live suite configuration & prerequisite status
.venv/bin/python eval/run_suite.py --status

# Dry-run preflight check across all 6 controlled suites
for s in rq1_c_v8plus rq1_cpp_v14b rq1_cpp_v14_multicompiler rq2_ablation_v13 rq2_compaction_decay rq3_official_ida_v15; do
  .venv/bin/python eval/run_suite.py --suite "$s" --model deepseek-v4.1-flash --dry-run
done

# Run controlled suites (100% Cold IDB + symmetric bwrap; raw JSONL transcripts disabled by default)
.venv/bin/python eval/run_suite.py --suite rq1_c_v8plus        --model deepseek-v4.1-flash --n 24 --timeout 180
.venv/bin/python eval/run_suite.py --suite rq1_cpp_v14b        --model deepseek-v4.1-flash --timeout 150
.venv/bin/python eval/run_suite.py --suite rq2_ablation_v13    --model deepseek-v4.1-flash --timeout 150
.venv/bin/python eval/run_suite.py --suite rq2_compaction_decay --model deepseek-v4.1-flash --compactions 3 --timeout 150
.venv/bin/python eval/run_suite.py --suite rq3_official_ida_v15 --model deepseek-v4.1-flash --timeout 180
```
