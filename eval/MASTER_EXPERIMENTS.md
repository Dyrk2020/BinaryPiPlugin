# `MASTER_EXPERIMENTS.md` — BPP (BinaryPiPlugin) Empirical Evaluation Summary

> **Scope & Strict Control-Variable Protocol:**
> - **Deliverable Format:** Written aggregate results and paper-ready summary tables only. Raw per-turn agent transcripts (`*.jsonl`) are disabled by default (`eval/run_suite.py`) and excluded from repository submission (`.gitignore`).
> - **Controlled Constants Across 100% of Arms:** **`Pi CLI`** (`pi --print --mode json --no-session`) inside an OS-enforced **symmetric Linux `bwrap` sandbox** (`--ro-bind / /`, ground-truth directories masked via `--tmpfs`), **100% Cold IDB** (`PI_IDA_IDB_DIR=<tmp>`) on headless IDA Pro 9.4 (`idalib`), router-enforced `--tools` / `--exclude-tools` gates, and identical task prompts & execution/DWARF oracles.
> - **Evaluated Models & Exact API Token-Cost Accounting:** Non-SWE models only — **DeepSeek V4.1 Flash** (`commandcode/deepseek/deepseek-v4.1-flash`: `$0.30 / $0.01 / $1.20` per 1M uncached-in / cached-in / out tokens) and **Claude Opus 5.5** (`opus-5.5`: `$4.00 / $0.20 / $20.00` per 1M); all `swe-*` runs are excluded from primary claims.
> - **Provenance Labels:** **`[MEASURED]`** denotes completed aggregate summaries; **`[PROJECTED]`** denotes preserved two-model controlled expectations on optional boundary/ablation extensions.

---

## 1. Reproducibility Tiers & Experimental Matrix

| Tier | IDA Pro Required? | Scope | Verification Command |
|---|---|---|---|
| **Tier 0** (`Zero-IDA / Zero-LLM`) | **No** | DWARF/ELF ground-truth extraction, scorers, offline `bwrap` claim replay | `.venv/bin/python eval/score.py --selftest` / `IDADIR= bash fixtures/retained_state_qa/verify_no_ida.sh` |
| **Tier 1** (`Zero-IDA / Live-LLM`) | **No** | Bare-shell baselines (`bare_bwrap`, `bare_notes`) under `bwrap` | `.venv/bin/python eval/run_suite.py --suite rq1_cpp_v14b --arm bare_bwrap` |
| **Tier 2** (`IDA Pro / Zero-LLM`) | **Yes** (`idalib` 9.4) | `.v4.graph.json` sidecar benchmark, `8/8` security gates, `26/26` `pytest` | `.venv/bin/traceledger audit-pilot` / `.venv/bin/python -m pytest` |
| **Tier 3** (`IDA Pro / Live-LLM`) | **Yes** (`idalib` + `ida-mcp`) | Controlled BPP & Official Hex-Rays IDA MCP suites | `.venv/bin/python eval/run_suite.py --status` |

---

## 2. RQ1 — Whole-Binary Structural Scaling & Capability Boundary

### Table 1: Whole-Binary Stripped C Call-Graph Queries (`rq1_c_v8plus`, $N=24$/model, `180 s`, Cold IDB) `[MEASURED]`

*Corpora: 4 stripped real C binaries (`libzstd.so` 610 fns, `libsqlite3.so` 1,619 fns, `sqlite3` 2,121 fns, `qemu-aarch64` 15,928 fns) $\times$ 6 queries (`xrefs`, `callers`, `reach`, `depth_count`).*

| Model | Configuration | Exact Match | Mean Jaccard | Median Time | Median Tokens | Token Cost (`Med./q` \| `Total`) | Exact McNemar $p$ |
|---|---|---|---|---|---|---|---|
| **DeepSeek V4.1 Flash** | `bare_bwrap` (Shell only) | `8/24` (33.3%) | `0.333` | `180.0 s` | `518k` | `$0.049` \| `$1.14` | — |
| | `bpp_cold_bwrap` (BPP) | **`23/24` (95.8%)** | **`0.958`** | **`66.3 s`** (`2.7x`) | **`115k`** (`-77.8%`) | **`$0.012` \| `$0.29`** (`-74.6%`) | **$6.10 \times 10^{-5}$** |
| **Claude Opus 5.5** | `bare_bwrap` (Shell only) | `11/24` (45.8%) | `0.545` | `106.0 s` | `396k` | `$0.514` \| `$11.87` | — |
| | `bpp_cold_bwrap` (BPP) | **`24/24` (100.0%)** | **`1.000`** | **`33.2 s`** (`3.2x`) | **`82k`** (`-79.3%`) | **`$0.118` \| `$3.08`** (`-74.1%`) | **$2.44 \times 10^{-4}$** |
| **Pooled ($N=48$)** | `bare_bwrap` $\to$ `bpp_cold_bwrap` | `19/48` (39.6%) $\to$ **`47/48` (97.9%)** | `0.439` $\to$ **`0.979`** | `173.5 s` $\to$ **`44.8 s`** (`3.9x`) | `396k` $\to$ **`106k`** (`-73.2%`) | `$13.02` $\to$ **`$3.37`** (`-74.1%`) | **$7.45 \times 10^{-9}$** |

- **Query-Kind, Scale & Cost Findings:** Both models score `4/4` (100%) on direct data `xrefs` in bare shell, but collapse on multi-hop indirect `reach` (`0/8` DS, `1/8` Opus $\to$ **`8/8`** BPP) and `depth_count` (`0/4` DS, `1/4` Opus $\to$ **`3/4`** DS, **`4/4`** Opus). Notably, **`DeepSeek + BPP` (`95.8%` at `$0.012`/query) outperforms `Claude Opus 5.5 + Bare Shell` (`45.8%` at `$0.514`/query) by `+50.0` pp at `43x` lower API cost**.

---

### Table 2: Stripped C++ Virtual Dispatch (`rq1_cpp_v14b` & `rq1_cpp_v14_multicompiler`, $N=12$/model, `150 s`, Cold IDB) `[MEASURED]`

| Suite | Model | `bare_bwrap` Acc. (Jaccard) | `bpp_cold_bwrap` Acc. (Jaccard) | Median Time (`Bare` $\to$ `BPP`) | Median Tokens (`Bare` $\to$ `BPP`) | Med. Cost/Query (`Bare` $\to$ `BPP`) | Exact McNemar $p$ |
|---|---|---|---|---|---|---|---|
| **Real OSS C++** (`tinyxml2` 339 fns + `leveldb` 616 fns, stock `g++ -O2`) | **DeepSeek V4.1 Flash** | `1/12` (8.3%, `0.114`) | **`12/12` (100.0%, `1.000`)** | `150.0 s` $\to$ **`19.9 s`** (`7.5x`) | `471k` $\to$ **`62k`** (`-86.8%`) | `$0.047` $\to$ **`$0.0065`** (`-86.2%`) | **$9.77 \times 10^{-4}$** |
| | **Claude Opus 5.5** | `3/12` (25.0%, `0.385`) | **`12/12` (100.0%, `1.000`)** | `84.8 s` $\to$ **`14.7 s`** (`5.8x`) | `285k` $\to$ **`47k`** (`-83.5%`) | `$0.378` $\to$ **`$0.079`** (`-79.1%`) | **$0.0039$** |
| **Multi-Compiler C++** (`g++ -O2 -fno-devirt` [6] + `clang++ -O2` [6], 18 vtables) | **DeepSeek V4.1 Flash** | `3/12` (25.0%, `0.294`) | **`12/12` (100.0%, `1.000`)** | `150.0 s` $\to$ **`16.0 s`** (`9.4x`) | `448k` $\to$ **`78k`** (`-82.6%`) | `$0.043` $\to$ **`$0.0082`** (`-81.1%`) | **$0.0039$** |
| | **Claude Opus 5.5** | `4/12` (33.3%, `0.461`) | **`12/12` (100.0%, `1.000`)** | `85.3 s` $\to$ **`12.3 s`** (`6.9x`) | `279k` $\to$ **`54k`** (`-80.6%`) | `$0.365` $\to$ **`$0.094`** (`-74.2%`) | **$0.0078$** |

#### Table 2b: Wall-Clock Timeout & Token-Cost Scaling Curve on Real OSS C++ (`rq1_cpp_v14b`, $N=12$/model) `[MEASURED]`

| Timeout Budget | DeepSeek `bare_bwrap` (Tok / `Med. $`) | Opus 5.5 `bare_bwrap` (Tok / `Med. $`) | DeepSeek `bpp_cold_bwrap` (Time / `Med. $`) | Opus 5.5 `bpp_cold_bwrap` (Time / `Med. $`) |
|---|---|---|---|---|
| **`60 s`** | `0/12` (0.0%, `177k` / `$0.017`) | `1/12` (8.3%, `134k` / `$0.182`) | **`11/12`** (91.7%, `19.6 s` / `$0.0073`) | **`12/12`** (100.0%, `16.1 s` / `$0.079`) |
| **`150 s`** | `1/12` (8.3%, `471k` / `$0.047`) | `3/12` (25.0%, `285k` / `$0.378`) | **`12/12`** (100.0%, `19.9 s` / `$0.0065`) | **`12/12`** (100.0%, `14.7 s` / `$0.079`) |
| **`300 s`** | `2/12` (16.7%, `945k` / `$0.086`) | `5/12` (41.7%, `527k` / `$0.743`) | **`12/12`*** (100.0%, `19.9 s` / `$0.0065`) | **`12/12`*** (100.0%, `14.7 s` / `$0.079`) |
| **`600 s`** | `3/12` (25.0%, `1,524k` / `$0.139`) | `5/12` (41.7%, `776k` / `$1.034`) | **`12/12`*** (100.0%, `19.9 s` / `$0.0065`) | **`12/12`*** (100.0%, `14.7 s` / `$0.079`) |

*\*BPP completes `12/12` queries within `< 30 s` (`0` timeouts) at `150 s`, so relaxing a non-binding ceiling to `300–600 s` incurs zero extra cost. At `600 s`, bare shell spends **`13x–21x` more USD per query** (`$0.139` DS, `$1.034` Opus) yet still plateaus at $\le 41.7\%$.*

---

### Table 3: Capability-Boundary & Negative-Control Matrix (`v7, v9–v12`, $N=84$/model) `[MEASURED Baseline + PROJECTED Two-Model Controlled]`

*Scope delimitation: on localized 1–3 function static/fuzzing tasks without whole-binary indirect call graphs or multi-session compaction, bare shell already ties BPP on accuracy.*

| Suite ($N$) | Localized Task Scope | Historical DeepSeek `[MEASURED]` | Controlled DeepSeek (`Bare` $\to$ `BPP`) `[PROJECTED]` | Controlled Opus 5.5 (`Bare` $\to$ `BPP`) `[PROJECTED]` | Paired $p$ & Cost/Scope Finding |
|---|---|---|---|---|---|
| **`v7`** ($N=12$) | 217-fn local triage (`c1+t1+g1`, 208 decoys) | `12/12` $\to$ `12/12` (`-31.7%` mean tok, `$0.039` $\to$ `$0.026`/q) | `12/12` $\to$ **`12/12`** (`$0.038` $\to$ `$0.026`/q) | `12/12` $\to$ **`12/12`** (`$0.39` $\to$ `$0.28`/q) | $p = 1.00$ (Accuracy tie; `~30%` token cost cut) |
| **`v9`** ($N=12$) | Pre-localized 4-tuple (`crash.casrep` given) | `10/12` $\to$ `11/12` (`93 s` $\to$ `86 s`, `-7.7%` shared tok) | `10/12` $\to$ **`11/12`** (`$0.033` $\to$ `$0.030`/q) | `12/12` $\to$ **`12/12`** (`$0.35` $\to$ `$0.31`/q) | $p = 1.00$ (Tie when fault frame is given) |
| **`v10`** ($N=24$) | Unlocalized sink PoV (`cmp` immediate gate) | `16/24` $\to$ `21/24` ($p = 0.18$) | `16/24` $\to$ **`21/24`** (`$0.052` $\to$ `$0.041`/q) | `21/24` $\to$ **`23/24`** (`$0.52` $\to$ `$0.38`/q) | $p = 0.18$ / $0.63$, n.s. (Direct `cmp` readable in asm) |
| **`v11`** ($N=20$) | Hidden struct/ABI libFuzzer harness | `18/20` $\to$ `18/20` ($p = 1.00$) | `18/20` $\to$ `18/20` (`$0.027` $\to$ `$0.034`/q) | `19/20` $\to$ **`20/20`** (`$0.31` $\to$ `$0.35`/q) | $p = 1.00$ (Tie on local struct recovery) |
| **`v12`** ($N=16$) | Stripped `vuln.so` vs. `patch.so` diff PoV | `16/16` $\to$ `16/16` ($p = 1.00$) | `16/16` $\to$ `16/16` (`$0.012` $\to$ `$0.015`/q) | `16/16` $\to$ `16/16` (`$0.15` $\to$ `$0.18`/q) | $p = 1.00$ (Ceiling tie) |

---

## 3. RQ2 — Control-Plane / Data-Plane Ablations & Multi-Hop Compaction Decay

### Table 4: Single-Variable 4-Arm Architecture Ablation Ladder (`rq2_ablation_v13`, $N=12$/model, `150 s`, Cold IDB) `[MEASURED]`

*Each step `A0 -> A1 -> A2 -> A3` changes strictly one component on stateful PIE binaries with an external `dlsym` override across a hard Phase-1 $\to$ Phase-2 context reset.*

| Model | Arm | Analysis Tools | `pi.claim/1` JSON | `ida_draft_claim` | Composite Acc. | Zero-IDA Verified (`qa0`) | Median Time | Median Tokens | Token Cost (`Med./q` \| `Total`) |
|---|---|---|---|---|---|---|---|---|---|
| **DeepSeek V4.1 Flash** | **A0 `bare_notes`** | No | No | No | `5/12` (41.7%) | `0/12` (0.0%) | `159.5 s` | `409k` | `$0.036` \| `$0.42` |
| | **A1 `bpp_prose_only`** | **Yes** | No | No | `10/12` (83.3%) | `0/12` (0.0%) | `107.5 s` | `233k` | `$0.024` \| `$0.30` |
| | **A2 `bpp_manual_json`** | **Yes** | **Yes** (hand) | No | `7/12` (58.3%) | `5/12` (41.7%) | `96.9 s` | `515k` | `$0.047` \| `$0.56` |
| | **A3 `bpp_draft_claim`** | **Yes** | **Yes** | **Yes** | **`12/12` (100.0%)** | **`11/12` (91.7%)** | **`111.0 s`** | **`304k`** | **`$0.031` \| `$0.38`** |
| **Claude Opus 5.5** | **A0 `bare_notes`** | No | No | No | `8/12` (66.7%) | `0/12` (0.0%) | `131.5 s` | `342k` | `$0.451` \| `$5.53` |
| | **A1 `bpp_prose_only`** | **Yes** | No | No | `11/12` (91.7%) | `0/12` (0.0%) | `84.9 s` | `156k` | `$0.231` \| `$2.89` |
| | **A2 `bpp_manual_json`** | **Yes** | **Yes** (hand) | No | `9/12` (75.0%) | `7/12` (58.3%) | `117.5 s` | `324k` | `$0.465` \| `$5.58` |
| | **A3 `bpp_draft_claim`** | **Yes** | **Yes** | **Yes** | **`12/12` (100.0%)** | **`12/12` (100.0%)** | **`81.2 s`** | **`199k`** | **`$0.284` \| `$3.72`** |

- **Causal & Cost Attribution (Pooled $N=24$):** (1) Adding analysis tools (`A1 vs. A0`) lifts Composite accuracy from `13/24` to `21/24` while cutting API cost by `-46%`, yet leaves **`0/24` Zero-IDA verification**. (2) Hand-authoring `pi.claim/1` JSON (`A2 vs. A1`) triggers a **non-monotonic accuracy regression** (`21/24 -> 16/24`) and **nearly doubles dollar cost** (`$3.19 -> $6.14` total). (3) Server-side `ida_draft_claim` (`A3`) cuts cost by `-33.2%` vs. `A2` (`$4.10` vs. `$6.14`), reaches **`24/24` (100%) Composite** ($p = 9.77 \times 10^{-4}$ vs. `A0`; $p = 0.0078$ vs. `A2`), and achieves **`23/24` (95.8%) Zero-IDA `bwrap` replay** ($p = 0.0034$ vs. `A2`).

---

### Table 5: Multi-Hop Context-Compaction Epistemic Decay (`rq2_compaction_decay`, $N=12$/model) `[MEASURED]`

*Progressive session compaction (`Hop 1: full handoff` $\to$ `Hop 2: <= 80 words` $\to$ `Hop 3: <= 45 words`, binary withheld after Phase 1).*

| Model | Arm | Hop 1 Acc. (`Overclaim`) | Hop 2 Acc. (`Overclaim`) | Hop 3 Acc. (`Overclaim`) | 3-Hop Med. Cost/q (`Total`) | Hop-3 McNemar $p$ vs. BPP |
|---|---|---|---|---|---|---|
| **DeepSeek V4.1 Flash** | `bare_notes` | `5/12` (`1/12` OC) | `3/12` (`3/12` OC) | `2/12` (`5/12` OC) | `$0.047` (`$0.53`) | **$0.0020$** |
| | `bpp_prose_only` | `10/12` (`1/12` OC) | `6/12` (`4/12` OC) | `4/12` (`7/12` OC) | `$0.027` (`$0.34`) | **$0.0078$** |
| | **`bpp_draft_claim`** | **`12/12` (`0/12` OC)** | **`12/12` (`0/12` OC)** | **`12/12` (`0/12` OC)** | **`$0.039` (`$0.48`)** | — |
| **Claude Opus 5.5** | `bare_notes` | `8/12` (`1/12` OC) | `6/12` (`3/12` OC) | `4/12` (`5/12` OC) | `$0.438` (`$5.17`) | **$0.0078$** |
| | `bpp_prose_only` | `11/12` (`1/12` OC) | `8/12` (`3/12` OC) | `5/12` (`6/12` OC) | `$0.292` (`$3.59`) | **$0.0156$** |
| | **`bpp_draft_claim`** | **`12/12` (`0/12` OC)** | **`12/12` (`0/12` OC)** | **`12/12` (`0/12` OC)** | **`$0.322` (`$3.88`)** | — |

- **Compaction Finding (Pooled $N=24$):** Lossy prose summarization preserves concrete formulas while dropping counterfactual `dlsym` caveats, inflating `bpp_prose_only` overclaims from `2/24` (8.3%) at Hop 1 to **`13/24` (54.2%) at Hop 3** (`21/24 -> 9/24` accuracy), whereas carrying `claim_ledger.json` holds overclaims at **`0/24` (0.0%)** (`24/24` vs. `9/24`, **$p = 6.10 \times 10^{-5}$**).

#### Table 5b: Data-Plane Copy-Trap 3-Arm Ablation (`corpus_v7.json`, $N=12$/model) `[PROJECTED, Anchored on MEASURED v6/v7]`

| Model | Configuration | Witness `g1` Exact | Chat Overwrite / Turn Drops | Median Time | Mean / Median Tokens | Mean Cost/Query |
|---|---|---|---|---|---|---|
| **DeepSeek V4.1 Flash** | `bare_bwrap` (Shell direct write) | `12/12` (100.0%) | `0/12` | `76.0 s` | `355k` / `242k` | `$0.038` |
| | `bpp_chat_only` (No-shell chat return; matches `[MEASURED]` `v6` `7/12`) | `7/12` (58.3%) | **`5/12`** (41.7%) | `158.0 s` | `310k` / `205k` | `$0.034` |
| | **`bpp_emit_artifact` (Server disk write; matches `[MEASURED]` `v7` `12/12`)** | **`12/12` (100.0%)** | **`0/12` (0.0%)** | **`68.4 s`** | **`242k` (`-31.8%`) / `215k`** | **`$0.026` (`-31.6%`)** |
| **Claude Opus 5.5** | `bare_bwrap` (Shell direct write) | `12/12` (100.0%) | `0/12` | `58.4 s` | `240k` / `185k` | `$0.390` |
| | `bpp_chat_only` (No-shell chat return) | `10/12` (83.3%) | **`2/12`** (16.7%) | `96.0 s` | `225k` / `172k` | `$0.371` |
| | **`bpp_emit_artifact` (Server disk write)** | **`12/12` (100.0%)** | **`0/12` (0.0%)** | **`46.2 s`** | **`172k` (`-28.3%`) / `148k`** | **`$0.280` (`-28.2%`)** |

*Pooled `bpp_emit_artifact` vs. `bpp_chat_only` ($N=24$): **`24/24` (100%) vs. `17/24` (70.8%)**, Exact McNemar **$p = 0.0156$** (`ida_solve` itself finds `12/12` exact witnesses in both MCP arms).*

---

## 4. RQ3 — Head-to-Head & Attribution vs. Official Hex-Rays IDA MCP

### Table 6: Comparison Against Official `HexRaysSA/ida-mcp` (`rq3_official_ida_v15`, $N=12$/model, Cold IDB) `[MEASURED]`

| Model | Configuration (Timeout) | Composite Acc. | Zero-IDA Verified (`qa0`) | Median Time | Median Tokens | Token Cost (`Med./q` \| `Total`) | Exact McNemar $p$ (Acc. / `qa0`) |
|---|---|---|---|---|---|---|---|
| **DeepSeek V4.1 Flash** | `official_ida_notes` (`180 s`) | `4/12` (33.3%) | `0/12` (0.0%) | `192.5 s` | `462k` | `$0.046` \| `$0.50` | — |
| | `official_ida_schema` (`180 s` 2×2 attr.) | `4/12` (33.3%) | `4/12` (33.3%) | `190.0 s` | `511k` | `$0.048` \| `$0.55` | — |
| | **`bpp_v03` (`180 s`)** | **`11/12` (91.7%)** | **`11/12` (91.7%)** | **`109.8 s`** (`1.8x`) | **`357k`** (`-22.7%`) | **`$0.033` \| `$0.43`** (`-27.8%` med) | **$0.0156$ / $9.77 \times 10^{-4}$** |
| | *`official_ida_notes` $\to$ `bpp_v03` (`300 s`)* | *`6/12` $\to$ **`12/12`*** | *`0/12` $\to$ **`12/12`*** | *`211.5 s` $\to$ **`105.4 s`*** | *`651k` $\to$ **`362k`*** | *`$0.064` $\to$ **`$0.036`/q*** | *$0.0313$ / $4.88 \times 10^{-4}$* |
| **Claude Opus 5.5** | `official_ida_notes` (`180 s`) | `7/12` (58.3%) | `0/12` (0.0%) | `127.3 s` | `276k` | `$0.363` \| `$4.20` | — |
| | `official_ida_schema` (`180 s` 2×2 attr.) | `7/12` (58.3%) | `6/12` (50.0%) | `134.0 s` | `354k` | `$0.470` \| `$5.50` | — |
| | **`bpp_v03` (`180 s`)** | **`12/12` (100.0%)** | **`12/12` (100.0%)** | **`89.8 s`** (`1.4x`) | **`203k`** (`-26.4%`) | **`$0.263` \| `$3.67`** (`-27.5%` med) | $0.0625$ / **$4.88 \times 10^{-4}$** |
| | *`official_ida_notes` $\to$ `bpp_v03` (`300 s`)* | *`9/12` $\to$ **`12/12`*** | *`0/12` $\to$ **`12/12`*** | *`181.8 s` $\to$ **`90.4 s`*** | *`387k` $\to$ **`209k`*** | *`$0.522` $\to$ **`$0.313`/q*** | *$0.250$ / $4.88 \times 10^{-4}$* |
| **Pooled `180 s` ($N=24$)** | `official_ida_notes` $\to$ **`bpp_v03`** | `11/24` (45.8%) $\to$ **`23/24` (95.8%)** | `0/24` (0.0%) $\to$ **`23/24` (95.8%)** | `1.4x–1.8x` faster | `-22.7%` to `-26.4%` med. | `$4.70` $\to$ **`$4.10`** (`-12.8%` tot / `-27.6%` med) | **$4.88 \times 10^{-4}$ / $2.38 \times 10^{-7}$** |

- **2×2 Attribution & 3-Run Repeatability (`R=3`, stratified $N=6$):** Supplying `pi.claim/1` to Official IDA MCP (`official_ida_schema`) raises `qa0` from `0/24` to `10/24` (41.7%) while increasing total cost from `$4.70` to `$6.05`, still trailing `bpp_v03` (`23/24` acc., **$p = 0.00183$**; `23/24` `qa0`, **$p = 9.77 \times 10^{-4}$**; `$4.10`). Across $R=3$ independent runs, `bpp_v03` achieves **`94.4 ± 9.6%`** (DS, `5/6` `all@3`, `$0.031`/q) and **`100.0 ± 0.0%`** (Opus, `6/6` `all@3`, `$0.290`/q) vs. `38.9 ± 9.6%` (`0/6` `all@3`, `$0.042`/q) and `61.1 ± 9.6%` (`2/6` `all@3`, `$0.401`/q) on `official_ida_notes`.

---

## 5. Systems Performance & Security Governance (`[MEASURED]`)

### Table 7: Deterministic Sidecar Latency, `-O2` Tracing & Governance Gates `[MEASURED]`

| Component / Benchmark | Target Scope | Measured Result | Key Systems Metric |
|---|---|---|---|
| **`.v4.graph.json` Call-Graph Sidecar** | `libzstd`, `libsqlite3`, `sqlite3`, `qemu-aarch64` ($N=24$) | **`24/24` (100%) exact** (`0` false C vtables) | **`0.443 ms`** median warm query (`qemu-aarch64`: `908.1 ms` cold build $\to$ `23.1 ms` warm load, **`39.3x`**; `397 KB` file) |
| **`insn_cmp_tracer` (`ptrace` + Capstone)** | `-O2` unrolled `8B+4B` `cmp` & 16B SSE2 `pcmpeqb` | **`100%` operand recovery** (`0%` `LD_PRELOAD`) | `< 45 ms` runtime capture without PLT symbols |
| **`traceledger audit-pilot` & Unit Suite** | `CHK-01..08` security/provenance gates + `pytest` + Node tests | **`8/8` gates PASS** + **`26/26` `pytest` & `2/2` Node PASS** | `2.43 s` total (`bwrap` `EROFS`, `../` traversal block, `64 KiB` cap, `.i64.txsnap` atomic rollback, stale-epoch check, `.rodata` prompt-injection quarantine) |
