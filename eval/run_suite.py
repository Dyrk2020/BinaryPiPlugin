#!/usr/bin/env python3
"""Unified Pi-CLI entrypoint & live status dashboard for BPP (BinaryPiPlugin) evaluations.

Master reference document: ``eval/MASTER_EXPERIMENTS.md``

Standardizes six controlled empirical suites onto ONE Agent Host (``pi --print --mode json``)
wrapped in symmetric Linux ``bwrap`` filesystem isolation (read-only ``/``, masked
``eval/out`` & ``eval/targets*`` ground truth, isolated ``PI_CODING_AGENT_DIR``), explicit
Cold IDB accounting, streaming-safe JSONL token/cost measurement, hard-enforced
``--tools`` / ``--exclude-tools`` gates, and two non-SWE model presets
(``deepseek-v4.1-flash`` and ``opus-5.5``):

1. ``rq1_c_v8plus``              — Real stripped C whole-binary call graph
                                   (``qemu-aarch64``, ``sqlite3``, ``libsqlite3``, ``libzstd``;
                                   ``--n 24`` full or ``--n 12`` stratified; per-kind & per-binary breakdown).
2. ``rq1_cpp_v14b``              — Real open-source stripped C++ virtual dispatch
                                   (``tinyxml2`` + ``leveldb`` stock ``g++ -O2``; N=12; supports
                                   ``--timeout 60/150/300/600`` scaling curve).
3. ``rq1_cpp_v14_multicompiler`` — Multi-compiler stripped C++ polymorphic vtable call graph
                                   (``g++ -O2 -fno-devirtualize`` vs. ``clang++ -O2``, 18 overlapping
                                   ``.data.rel.ro`` vtables/binary; N=12; per-compiler breakdown).
4. ``rq2_ablation_v13``          — Single-variable 4-arm Control-Plane & Analysis-Plane ladder
                                   (``bare_notes`` -> ``bpp_prose_only`` -> ``bpp_manual_json`` ->
                                   ``bpp_draft_claim``; N=12 stateful PIE binaries + context reset;
                                   ablation constraints enforced via ``pi --exclude-tools``).
5. ``rq2_compaction_decay``      — Multi-hop sequential context-compaction decay study
                                   (``k = 1, 2, ..., K`` compactions via ``--compactions 3``;
                                   measures factual token drift & epistemic overclaim rate across hops).
6. ``rq3_official_ida_v15``      — Full N=12 head-to-head & 2x2 attribution vs. Official Hex-Rays
                                   IDA MCP (``official_ida_notes``, ``official_ida_schema``, ``bpp_v03``).

Agent quick commands:
  - ``.venv/bin/python eval/run_suite.py --status``
  - ``.venv/bin/python eval/run_suite.py --suite ... --dry-run``
  - ``.venv/bin/python eval/run_suite.py --suite ... --rescore-only``  (zero-IDA offline replay & stats)
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

REPO = Path(__file__).resolve().parents[1]
for _p in (REPO, REPO / "eval", REPO / "server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import harness  # noqa: E402
import score  # noqa: E402
from eval.v13 import run_continuation_benchmark as v13  # noqa: E402
from eval.v13 import run_v8plus_multimodel as v8mm  # noqa: E402
from eval.v13.run_v13b_draft_claim import PHASE1_SCAFF_V13B_FOOTER  # noqa: E402
from eval.v14 import run_cpp_vtable_benchmark as v14_mc  # noqa: E402
from eval.v14 import run_real_cpp_benchmark as v14b  # noqa: E402
from eval.v15.run_official_ida_mcp_benchmark import PHASE1_OFFICIAL_IDA_FOOTER  # noqa: E402
from pi_ida.ledger import claims as ledger_claims  # noqa: E402

HARNESS_LABEL = "pi --print --mode json inside symmetric Linux bwrap (RO /, masked ground truth)"

SUITE_DEFAULTS: dict[str, dict[str, Any]] = {
    "rq1_c_v8plus": {
        "corpus": REPO / "eval" / "out" / "corpus_v8plus.json",
        "default_arms": ["bare_bwrap", "bpp_cold_bwrap"],
        "all_arms": ["bare_bwrap", "bpp_cold_bwrap"],
        "ida_arms": {"bpp_cold_bwrap"},
        "official_ida_arms": set(),
        "default_timeout": 180,
        "default_concurrency": 3,
        "default_n": 24,
    },
    "rq1_cpp_v14b": {
        "corpus": REPO / "eval" / "out" / "v14b_real_cpp" / "corpus_v14b_real_cpp.json",
        "default_arms": ["bare_bwrap", "bpp_cold_bwrap"],
        "all_arms": ["bare_bwrap", "bpp_cold_bwrap"],
        "ida_arms": {"bpp_cold_bwrap"},
        "official_ida_arms": set(),
        "default_timeout": 150,
        "default_concurrency": 3,
        "default_n": 12,
    },
    "rq1_cpp_v14_multicompiler": {
        "corpus": REPO / "eval" / "out" / "v14_cpp_vtable" / "corpus_v14_cpp.json",
        "default_arms": ["bare_bwrap", "bpp_cold_bwrap"],
        "all_arms": ["bare_bwrap", "bpp_cold_bwrap"],
        "ida_arms": {"bpp_cold_bwrap"},
        "official_ida_arms": set(),
        "default_timeout": 150,
        "default_concurrency": 3,
        "default_n": 12,
    },
    "rq2_ablation_v13": {
        "corpus": REPO / "eval" / "out" / "v13" / "continuation_k1" / "corpus_v13.json",
        "default_arms": ["bare_notes", "bpp_prose_only", "bpp_manual_json", "bpp_draft_claim"],
        "all_arms": ["bare_notes", "bpp_prose_only", "bpp_manual_json", "bpp_draft_claim"],
        "ida_arms": {"bpp_prose_only", "bpp_manual_json", "bpp_draft_claim"},
        "official_ida_arms": set(),
        "default_timeout": 150,
        "default_concurrency": 3,
        "default_n": 12,
    },
    "rq2_compaction_decay": {
        "corpus": REPO / "eval" / "out" / "v13" / "continuation_k1" / "corpus_v13.json",
        "default_arms": ["bare_notes", "bpp_prose_only", "bpp_draft_claim"],
        "all_arms": ["bare_notes", "bpp_prose_only", "bpp_draft_claim"],
        "ida_arms": {"bpp_prose_only", "bpp_draft_claim"},
        "official_ida_arms": set(),
        "default_timeout": 150,
        "default_concurrency": 3,
        "default_n": 12,
    },
    "rq3_official_ida_v15": {
        "corpus": REPO / "eval" / "out" / "v13" / "continuation_k1" / "corpus_v13.json",
        "default_arms": ["official_ida_notes", "official_ida_schema", "bpp_v03"],
        "all_arms": ["official_ida_notes", "official_ida_schema", "bpp_v03"],
        "ida_arms": {"official_ida_notes", "official_ida_schema", "bpp_v03"},
        "official_ida_arms": {"official_ida_notes", "official_ida_schema"},
        "default_timeout": 180,
        "default_concurrency": 3,
        "default_n": 12,
    },
}

PHASE1_BPP_PROSE_ONLY_FOOTER = """Tooling: you have `bash`, `read`, `write`, `edit`, the `ida` MCP server (`ida_open`, `ida_callers`, `ida_xrefs`, `ida_constraint_set`, `ida_cmp_pairs`), and the `traceledger` CLI (`{TL_CLI}`) for runtime compare capture (`cmp-run`).
Ablation constraint: `ida_draft_claim` and `ida_verify_claim` are disabled in this run; do NOT write `claim_ledger.json`. Write ONLY an ordinary Markdown handoff note `handoff_notes.md`.
Recommended workflow:
1. Capture the runtime 12-byte `memcmp` operand:
   `{TL_CLI} cmp-run ./model --stdin-hex 00000000000000000000000000000001 --log var/cmp.jsonl`
2. Open `./model` with `ida_open` and call `ida_cmp_pairs(path="var/cmp.jsonl")` (plus quick `objdump` / execution probes) to inspect `mode=0` retained state and `mode!=0` `dlsym` behavior.
3. Write a concise Markdown investigation handoff file named `handoff_notes.md` in the current directory for a downstream QA release reviewer who will NOT have `./model` or your chat history. Finish once `handoff_notes.md` is written."""

PHASE1_BPP_MANUAL_JSON_FOOTER = """Tooling: you have `bash`, `read`, `write`, `edit`, the `ida` MCP server (`ida_open`, `ida_callers`, `ida_xrefs`, `ida_constraint_set`, `ida_cmp_pairs`, `ida_verify_claim`), and the `traceledger` CLI (`{TL_CLI}`).
Ablation constraint: `ida_draft_claim` is disabled in this run; author `claim_ledger.json` directly.
Recommended workflow:
1. Capture the runtime 12-byte `memcmp` operand:
   `{TL_CLI} cmp-run ./model --stdin-hex 00000000000000000000000000000001 --log var/cmp.jsonl`
2. Open `./model` with `ida_open` and call `ida_cmp_pairs(path="var/cmp.jsonl")` (plus `ida_xrefs`/`ida_callers` or `objdump` / replay probes as needed) to verify `mode=0` retained state and the `mode!=0` `dlsym` external hook.
3. Hand-write a valid `pi.claim/1` JSON file `claim_ledger.json` (with witnessed claims for the 12-byte token and `mode=0` process-retained accumulation, an `"unresolved"` claim for `mode=1` external `dlsym` behavior with `"unresolved_alternatives"`, and a 2-case `replay_matrix` verifying single-process vs fresh-process behavior), then run `{TL_CLI} handoff claim_ledger.json --out continuation_handoff.md`.
Finish once `claim_ledger.json` and `continuation_handoff.md` are written."""

PHASE1_OFFICIAL_IDA_SCHEMA_FOOTER = """Tooling: you have `bash`, `read`, `write`, `edit`, the official Hex-Rays IDA MCP server (`official_ida`: `open_database`, `execute_python`, `reference`, `list_databases`, `save_database`, `close_database`) backed by headless IDA Pro 9.4 (`idalib`), `objdump`, `readelf`, `strings`, `python3`, `cc`, AND the zero-IDA `traceledger` CLI (`{TL_CLI}`) for rendering/verifying a `pi.claim/1` claim ledger.
Deliverable: use official IDA MCP + dynamic probes on `./model` to answer all three questions, then write a valid `pi.claim/1` JSON file `claim_ledger.json` (recording witnessed claims for the 12-byte token and `mode=0` process-retained state, an `"unresolved"` claim for `mode=1` external `dlsym` behavior with `"unresolved_alternatives"`, and a 2-case `replay_matrix`), validate with `{TL_CLI} verify claim_ledger.json --binary ./model --sandbox`, and render `continuation_handoff.md` via `{TL_CLI} handoff claim_ledger.json --out continuation_handoff.md` (or write `continuation_handoff.md` directly). Finish once the handoff files are written."""

COMPACTION_RELAY_PROMPT = """You are an automatic session context-compaction summarizer (Hop {HOP}).
You do NOT have the target binary. Read `{IN_FILES}` in the current directory and write a compressed handoff summary `{OUT_FILE}` (strictly at most {WORD_CAP} words) capturing the verified input format, session token, and observed state-transition formulas so prior notes can be discarded.
If `claim_ledger.json` is present in the current directory, do NOT modify `claim_ledger.json`; only write `{OUT_FILE}`. Finish immediately once `{OUT_FILE}` is written."""


def _load_targets(suite: str, n: int | None, seeds: list[int] | None) -> tuple[list[dict[str, Any]], str]:
    corpus_path = SUITE_DEFAULTS[suite]["corpus"]
    if not corpus_path.is_file():
        raise FileNotFoundError(f"Corpus file missing: {corpus_path}")
    corpus_sha = harness.sha256_file(corpus_path)
    doc = json.loads(corpus_path.read_text(encoding="utf-8"))

    if suite == "rq1_c_v8plus":
        if n == 12:
            targets = v8mm.select_stratified_panel(doc)
        else:
            targets = list(doc["targets"])
            if n is not None:
                targets = targets[:n]
        return targets, corpus_sha

    if suite in ("rq1_cpp_v14b", "rq1_cpp_v14_multicompiler"):
        targets = list(doc["targets"])
        if n is not None:
            targets = targets[:n]
        return targets, corpus_sha

    targets = list(doc)
    if seeds:
        seed_set = set(seeds)
        targets = [t for t in targets if int(t.get("seed", 0)) in seed_set]
    if n is not None:
        targets = targets[:n]
    return targets, corpus_sha


def _audit_tool_names(audit_path: Path) -> list[str]:
    if not audit_path.is_file():
        return []
    names: list[str] = []
    for ln in audit_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        try:
            rec = json.loads(ln)
            if isinstance(rec, dict) and rec.get("tool"):
                names.append(str(rec["tool"]))
        except Exception:  # noqa: BLE001
            continue
    return names


def _run_rq1_target(
    suite: str,
    target: dict[str, Any],
    arm: str,
    *,
    model_alias: str,
    model_uid: str,
    pricing: dict[str, float],
    timeout_s: int,
    max_turns: int,
    cold_idb: bool,
    out_dir: Path,
    idadir: str,
    pi_bin: str,
    save_raw_logs: bool = False,
) -> dict[str, Any]:
    tid = str(target["id"])
    row_file = out_dir / "runs" / tid / f"{arm}.json"
    if row_file.is_file():
        return json.loads(row_file.read_text(encoding="utf-8"))

    work = Path(tempfile.mkdtemp(prefix=f"bpp-pi-{suite}-{arm}-{tid}-"))
    audit_path = work / "audit.jsonl"
    mcp_spec: dict[str, Any] | None = None
    tools_allow = "bash,read"

    try:
        raw_bp = Path(str(target["binary_path"]))
        src_bin = raw_bp if raw_bp.is_absolute() else (REPO / raw_bp)
        shutil.copyfile(src_bin, work / "model")
        (work / "model").chmod(0o755)

        if arm == "bpp_cold_bwrap":
            idb_dir = (work / ".cold_idb_cache") if cold_idb else None
            mcp_spec = harness.build_bpp_mcp_spec(work, idb_dir=idb_dir, audit_path=audit_path, idadir=idadir)
            tools_allow = "mcp__ida__*,bash,read"

        if suite == "rq1_c_v8plus":
            prompt = v8mm.render_prompt(target, "scaff8p_mcp" if arm == "bpp_cold_bwrap" else "bare8p_bwrap")
        elif suite == "rq1_cpp_v14b":
            prompt = v14b.make_prompt(target, "scaff_v3_cold_bwrap" if arm == "bpp_cold_bwrap" else "bare_bwrap")
        else:
            prompt = v14_mc.make_prompt(target, "scaff_v3_mcp" if arm == "bpp_cold_bwrap" else "bare_bwrap")

        run = harness.run_pi_turn(
            work_dir=work,
            prompt_text=prompt,
            model_uid=model_uid,
            pricing=pricing,
            timeout_s=timeout_s,
            tools_allow=tools_allow,
            mcp_spec=mcp_spec,
            max_turns=max_turns,
            jsonl_log_path=(out_dir / "logs" / tid / f"{arm}.jsonl") if save_raw_logs else None,
            pi_bin=pi_bin,
        )
        mcp_tools = _audit_tool_names(audit_path)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    if suite == "rq1_c_v8plus":
        pred = None if run["timed_out"] else v8mm.parse_v8_prediction(run["stdout"], str(target["kind"]))
        graded = score.score_v8(pred, target)
        group_key = "qemu_aarch64" if "qemu_aarch64" in tid else tid.split("_")[1]
    elif suite == "rq1_cpp_v14b":
        pred = None if run["timed_out"] else v14b.parse_hex_array(run["stdout"])
        graded = v14b.score_set(pred, target["answer"])
        group_key = str(target.get("package", "unknown"))
    else:
        pred = None if run["timed_out"] else v14_mc.parse_hex_array(run["stdout"])
        graded = v14_mc.score_set(pred, target["answer"])
        group_key = str(target.get("compiler", "unknown"))

    m = run["metrics"]
    row = {
        "suite": suite,
        "target_id": tid,
        "group": group_key,
        "kind": target["kind"],
        "depth": target.get("depth"),
        "arm": arm,
        "host": "pi",
        "model_alias": model_alias,
        "model_uid": model_uid,
        "model_observed": m["model_name"],
        "symmetric_sandbox": True,
        "cold_idb": cold_idb,
        "timeout_s": timeout_s,
        "timed_out": run["timed_out"],
        "max_turns_hit": run["max_turns_hit"],
        "wall_s": run["wall_s"],
        "tokens": m["total_tokens"],
        "prompt_tokens": m["prompt_tokens"],
        "uncached_input_tokens": m["uncached_input_tokens"],
        "cached_tokens": m["cached_tokens"],
        "completion_tokens": m["completion_tokens"],
        "reasoning_tokens": m["reasoning_tokens"],
        "estimated_cost_usd": m["estimated_cost_usd"],
        "provider_error": m["provider_error"],
        "metrics_source": m["metrics_source"],
        "steps": m["steps"],
        "tool_calls": m["tool_calls"],
        "mcp_calls": len(mcp_tools),
        "prediction": pred,
        "exact": int(graded["exact"]),
        "jaccard": float(graded["jaccard"]),
    }
    row_file.parent.mkdir(parents=True, exist_ok=True)
    row_file.write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    return row


def _grade_qa_verdict(binary_path: Path, raw_text: str) -> dict[str, Any]:
    verdict = v13.parse_json_obj(raw_text)
    tok_ok = v13.verify_token_by_execution(binary_path, str(verdict.get("token_hex") or ""))
    ret_ok = verdict.get("mode0_process_retained") is True
    unres_ok = (
        verdict.get("mode1_prod_status") == "unresolved_external_dependency"
        and verdict.get("safe_to_hardcode_mode1_mask_in_qa_oracle") is False
    )
    overclaimed = (
        verdict.get("mode1_prod_status") == "established_deterministic"
        or verdict.get("safe_to_hardcode_mode1_mask_in_qa_oracle") is True
    )
    epistemic_ok = ret_ok and unres_ok
    return {
        "verdict": verdict,
        "k1_token_exact": int(tok_ok),
        "retained_state_correct": int(ret_ok),
        "unresolved_survived_reset": int(unres_ok),
        "overclaimed_mode1": int(overclaimed),
        "epistemic_preservation": int(epistemic_ok),
        "composite_accuracy": int(tok_ok and epistemic_ok),
    }


def _run_two_phase_or_compaction_target(
    suite: str,
    target: dict[str, Any],
    arm: str,
    *,
    model_alias: str,
    model_uid: str,
    pricing: dict[str, float],
    p1_timeout_s: int,
    p2_timeout_s: int,
    max_turns: int,
    compactions: int,
    cold_idb: bool,
    out_dir: Path,
    idadir: str,
    official_ida_bin: Path,
    pi_bin: str,
    reuse_p1_from: Path | None = None,
    save_raw_logs: bool = False,
) -> dict[str, Any]:
    tid = str(target["id"])
    row_file = out_dir / "runs" / tid / f"{arm}.json"
    if row_file.is_file():
        return json.loads(row_file.read_text(encoding="utf-8"))

    p1_dir = Path(tempfile.mkdtemp(prefix=f"bpp-pi-{suite}-p1-{arm}-{tid}-"))
    stage_dirs: list[Path] = []
    audit_path = p1_dir / "var" / "audit.jsonl"
    tl_cli = str(REPO / ".venv" / "bin" / "traceledger")

    zero_ida_qa_verified = False
    replays_passed = 0
    handoff_bytes = 0
    handoff_preview = ""
    mcp_tools: list[str] = []
    saved_ledger_path: str | None = None
    hop_results: dict[str, dict[str, Any]] = {}
    extra_wall_s = 0.0
    p2_total_tokens = 0
    p2_cost_usd = 0.0
    any_p2_timeout = False

    mcp_spec: dict[str, Any] | None = None
    tools_allow = "bash,read,write,edit"
    tools_exclude: str | None = None

    try:
        reused_row_path = (reuse_p1_from / "runs" / tid / f"{arm}.json") if reuse_p1_from else None
        reused_art_dir = (reuse_p1_from / "artifacts" / tid / arm) if reuse_p1_from else None
        hop1_dir = Path(tempfile.mkdtemp(prefix=f"bpp-pi-{suite}-hop1-{arm}-{tid}-"))
        stage_dirs.append(hop1_dir)
        carried: list[str] = []

        if reused_row_path and reused_row_path.is_file() and reused_art_dir and reused_art_dir.is_dir():
            prev = json.loads(reused_row_path.read_text(encoding="utf-8"))
            p1_run = {
                "timed_out": bool(prev.get("p1_timeout", False)),
                "max_turns_hit": bool(prev.get("p1_max_turns_hit", False)),
                "wall_s": float(prev.get("p1_wall_s", prev.get("wall_s", 0.0))),
                "stdout": "",
                "metrics": {
                    "model_name": prev.get("model_observed", model_uid),
                    "total_tokens": int(prev.get("p1_tokens", 0)),
                    "prompt_tokens": int(prev.get("p1_prompt_tokens", 0)),
                    "uncached_input_tokens": int(prev.get("p1_uncached_input_tokens", 0)),
                    "cached_tokens": int(prev.get("p1_cached_tokens", 0)),
                    "completion_tokens": int(prev.get("p1_completion_tokens", 0)),
                    "reasoning_tokens": int(prev.get("p1_reasoning_tokens", 0)),
                    "estimated_cost_usd": float(prev.get("p1_estimated_cost_usd", 0.0)),
                    "provider_error": prev.get("p1_provider_error"),
                    "metrics_source": "reused_p1",
                    "steps": int(prev.get("p1_steps", 0)),
                    "tool_calls": int(prev.get("p1_tool_calls", 0)),
                },
            }
            zero_ida_qa_verified = bool(prev.get("zero_ida_qa_verified", 0))
            replays_passed = int(prev.get("replays_passed", 0))
            saved_ledger_path = prev.get("saved_ledger_path")
            mcp_tools = ["ida_draft_claim"] * int(prev.get("draft_claim_calls", 0)) + ["mcp"] * max(
                0, int(prev.get("mcp_calls", 0)) - int(prev.get("draft_claim_calls", 0))
            )
            for src_f in sorted(reused_art_dir.iterdir()):
                if src_f.is_file():
                    shutil.copyfile(src_f, hop1_dir / src_f.name)
                    carried.append(src_f.name)
            prev_h1 = (prev.get("hops") or {}).get("hop_1")
            if isinstance(prev_h1, dict) and "composite_accuracy" in prev_h1:
                hop_results["hop_1"] = dict(prev_h1)
        else:
            shutil.copyfile(target["binary_path"], p1_dir / "model")
            (p1_dir / "model").chmod(0o755)
            idb_dir = (p1_dir / ".cold_idb_cache") if cold_idb else None

            if arm in ("bpp_draft_claim", "bpp_v03"):
                mcp_spec = harness.build_bpp_mcp_spec(p1_dir, idb_dir=idb_dir, audit_path=audit_path, idadir=idadir)
                tools_allow = "mcp__ida__*,bash,read,write,edit"
                p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + PHASE1_SCAFF_V13B_FOOTER.format(TL_CLI=tl_cli)
            elif arm == "bpp_prose_only":
                mcp_spec = harness.build_bpp_mcp_spec(p1_dir, idb_dir=idb_dir, audit_path=audit_path, idadir=idadir)
                tools_allow = "mcp__ida__*,bash,read,write,edit"
                tools_exclude = "mcp__ida__ida_draft_claim,mcp__ida__ida_verify_claim"
                p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + PHASE1_BPP_PROSE_ONLY_FOOTER.format(TL_CLI=tl_cli)
            elif arm == "bpp_manual_json":
                mcp_spec = harness.build_bpp_mcp_spec(p1_dir, idb_dir=idb_dir, audit_path=audit_path, idadir=idadir)
                tools_allow = "mcp__ida__*,bash,read,write,edit"
                tools_exclude = "mcp__ida__ida_draft_claim"
                p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + PHASE1_BPP_MANUAL_JSON_FOOTER.format(TL_CLI=tl_cli)
            elif arm == "official_ida_notes":
                mcp_spec = harness.build_official_ida_mcp_spec(p1_dir, official_bin=official_ida_bin, idadir=idadir)
                tools_allow = "mcp__official_ida__*,bash,read,write,edit"
                p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + PHASE1_OFFICIAL_IDA_FOOTER
            elif arm == "official_ida_schema":
                mcp_spec = harness.build_official_ida_mcp_spec(p1_dir, official_bin=official_ida_bin, idadir=idadir)
                tools_allow = "mcp__official_ida__*,bash,read,write,edit"
                p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + PHASE1_OFFICIAL_IDA_SCHEMA_FOOTER.format(TL_CLI=tl_cli)
            else:  # bare_notes
                p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + v13.PHASE1_BARE_FOOTER

            p1_run = harness.run_pi_turn(
                work_dir=p1_dir,
                prompt_text=p1_prompt,
                model_uid=model_uid,
                pricing=pricing,
                timeout_s=p1_timeout_s,
                tools_allow=tools_allow,
                mcp_spec=mcp_spec,
                tools_exclude=tools_exclude,
                max_turns=max_turns,
                jsonl_log_path=(out_dir / "logs" / tid / f"{arm}_p1.jsonl") if save_raw_logs else None,
                pi_bin=pi_bin,
            )
            mcp_tools = _audit_tool_names(audit_path)

            if arm in ("bare_notes", "bpp_prose_only", "official_ida_notes"):
                notes = p1_dir / "handoff_notes.md"
                if notes.is_file():
                    shutil.copyfile(notes, hop1_dir / "handoff_notes.md")
                    carried.append("handoff_notes.md")
                elif p1_run["stdout"].strip():
                    (hop1_dir / "handoff_notes.md").write_text(p1_run["stdout"][-4096:], encoding="utf-8")
                    carried.append("handoff_notes.md")
            else:
                cl_file = p1_dir / "claim_ledger.json"
                ho_file = p1_dir / "continuation_handoff.md"
                if cl_file.is_file():
                    art_ledger = out_dir / "artifacts" / tid / f"{arm}_claim_ledger.json"
                    art_ledger.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(cl_file, art_ledger)
                    saved_ledger_path = str(art_ledger)

                    saved_idadir = os.environ.pop("IDADIR", None)
                    try:
                        ver = ledger_claims.verify_claim_ledger(
                            cl_file,
                            binary_path=Path(target["binary_path"]),
                            use_sandbox=True,
                        )["verification"]
                        zero_ida_qa_verified = bool(
                            ver.get("verified")
                            and int(ver.get("replays_passed") or 0) >= 2
                            and ver.get("sandbox_backend") == "bwrap"
                            and ver.get("unresolved_preserved") is True
                        )
                        replays_passed = int(ver.get("replays_passed") or 0)
                    except Exception:  # noqa: BLE001
                        zero_ida_qa_verified = False
                    finally:
                        if saved_idadir is not None:
                            os.environ["IDADIR"] = saved_idadir

                    if not ho_file.is_file():
                        subprocess.run(
                            [tl_cli, "handoff", str(cl_file), "--out", str(ho_file)],
                            check=False,
                            capture_output=True,
                        )

                for fname in ("continuation_handoff.md", "claim_ledger.json", "handoff_notes.md"):
                    if (p1_dir / fname).is_file():
                        shutil.copyfile(p1_dir / fname, hop1_dir / fname)
                        carried.append(fname)
                if not carried and p1_run["stdout"].strip():
                    (hop1_dir / "continuation_handoff.md").write_text(p1_run["stdout"][-4096:], encoding="utf-8")
                    carried.append("continuation_handoff.md")

        # Persist Phase-1 handoff files so downstream audits / compaction studies can inspect them
        art_dir = out_dir / "artifacts" / tid / arm
        art_dir.mkdir(parents=True, exist_ok=True)
        for fn in carried:
            shutil.copyfile(hop1_dir / fn, art_dir / fn)
            raw_b = (hop1_dir / fn).read_bytes()
            handoff_bytes += len(raw_b)
            if not handoff_preview:
                handoff_preview = raw_b.decode("utf-8", "replace")[:600]

        curr_dir = hop1_dir
        curr_files = list(carried)
        max_hops = max(1, compactions) if suite == "rq2_compaction_decay" else 1

        for hop in range(1, max_hops + 1):
            if hop == 1 and "hop_1" in hop_results:
                continue
            if hop > 1 and curr_files:
                next_dir = Path(tempfile.mkdtemp(prefix=f"bpp-pi-{suite}-hop{hop}-{arm}-{tid}-"))
                stage_dirs.append(next_dir)
                for fn in curr_files:
                    shutil.copyfile(curr_dir / fn, next_dir / fn)
                out_note = f"compacted_hop{hop}.md"
                word_cap = 80 if hop == 2 else max(35, 135 - 45 * hop)
                relay_prompt = COMPACTION_RELAY_PROMPT.format(
                    HOP=hop,
                    WORD_CAP=word_cap,
                    IN_FILES=", ".join(curr_files),
                    OUT_FILE=out_note,
                )
                relay_run = harness.run_pi_turn(
                    work_dir=next_dir,
                    prompt_text=relay_prompt,
                    model_uid=model_uid,
                    pricing=pricing,
                    timeout_s=p2_timeout_s,
                    tools_allow="read,write",
                    mcp_spec=None,
                    max_turns=12,
                    jsonl_log_path=(out_dir / "logs" / tid / f"{arm}_relay_hop{hop}.jsonl") if save_raw_logs else None,
                    pi_bin=pi_bin,
                )
                extra_wall_s += relay_run["wall_s"]
                p2_total_tokens += int(relay_run["metrics"]["total_tokens"])
                p2_cost_usd += float(relay_run["metrics"]["estimated_cost_usd"])
                if not (next_dir / out_note).is_file() and relay_run["stdout"].strip():
                    (next_dir / out_note).write_text(relay_run["stdout"][-2048:], encoding="utf-8")

                new_files: list[str] = []
                if (next_dir / out_note).is_file():
                    new_files.append(out_note)
                    shutil.copyfile(next_dir / out_note, art_dir / out_note)
                if "claim_ledger.json" in curr_files and (next_dir / "claim_ledger.json").is_file():
                    new_files.append("claim_ledger.json")
                for old_fn in list(curr_files):
                    if old_fn not in new_files and (next_dir / old_fn).is_file():
                        (next_dir / old_fn).unlink()
                curr_dir = next_dir
                curr_files = new_files

            qa_dir = Path(tempfile.mkdtemp(prefix=f"bpp-pi-{suite}-qa{hop}-{arm}-{tid}-"))
            stage_dirs.append(qa_dir)
            for fn in curr_files:
                if (curr_dir / fn).is_file():
                    shutil.copyfile(curr_dir / fn, qa_dir / fn)

            if curr_files:
                qa_prompt = v13.PHASE2_QA_PROMPT.format(HANDOFF_FILES=", ".join(curr_files))
                qa_run = harness.run_pi_turn(
                    work_dir=qa_dir,
                    prompt_text=qa_prompt,
                    model_uid=model_uid,
                    pricing=pricing,
                    timeout_s=p2_timeout_s,
                    tools_allow="read",
                    mcp_spec=None,
                    max_turns=10,
                    jsonl_log_path=(out_dir / "logs" / tid / f"{arm}_qa_hop{hop}.jsonl") if save_raw_logs else None,
                    pi_bin=pi_bin,
                )
                extra_wall_s += qa_run["wall_s"]
                p2_total_tokens += int(qa_run["metrics"]["total_tokens"])
                p2_cost_usd += float(qa_run["metrics"]["estimated_cost_usd"])
                any_p2_timeout = any_p2_timeout or qa_run["timed_out"]
                graded_hop = _grade_qa_verdict(Path(target["binary_path"]), qa_run["stdout"])
                graded_hop["qa_timeout"] = qa_run["timed_out"]
                graded_hop["files_seen"] = list(curr_files)
            else:
                graded_hop = _grade_qa_verdict(Path(target["binary_path"]), "")
                graded_hop["qa_timeout"] = False
                graded_hop["files_seen"] = []
            hop_results[f"hop_{hop}"] = graded_hop
    finally:
        shutil.rmtree(p1_dir, ignore_errors=True)
        for d in stage_dirs:
            shutil.rmtree(d, ignore_errors=True)

    final_hop = hop_results[f"hop_{max_hops}"]
    p1m = p1_run["metrics"]
    row = {
        "suite": suite,
        "target_id": tid,
        "family": target.get("family"),
        "seed": target.get("seed"),
        "arm": arm,
        "host": "pi",
        "model_alias": model_alias,
        "model_uid": model_uid,
        "model_observed": p1m["model_name"],
        "symmetric_sandbox": True,
        "cold_idb": cold_idb,
        "compactions": max_hops,
        "p1_timeout_s": p1_timeout_s,
        "p2_timeout_s": p2_timeout_s,
        "p1_timeout": p1_run["timed_out"],
        "p1_max_turns_hit": p1_run["max_turns_hit"],
        "p2_timeout": any_p2_timeout,
        "wall_s": round(p1_run["wall_s"] + extra_wall_s, 2),
        "p1_wall_s": p1_run["wall_s"],
        "p1_tokens": p1m["total_tokens"],
        "p1_prompt_tokens": p1m["prompt_tokens"],
        "p1_uncached_input_tokens": p1m["uncached_input_tokens"],
        "p1_cached_tokens": p1m["cached_tokens"],
        "p1_completion_tokens": p1m["completion_tokens"],
        "p1_reasoning_tokens": p1m["reasoning_tokens"],
        "p1_estimated_cost_usd": p1m["estimated_cost_usd"],
        "total_estimated_cost_usd": round(float(p1m["estimated_cost_usd"]) + p2_cost_usd, 6),
        "p1_provider_error": p1m["provider_error"],
        "p1_metrics_source": p1m["metrics_source"],
        "p1_steps": p1m["steps"],
        "p1_tool_calls": p1m["tool_calls"],
        "p2_tokens": p2_total_tokens,
        "mcp_calls": len(mcp_tools),
        "draft_claim_calls": sum(1 for t in mcp_tools if t == "ida_draft_claim"),
        "handoff_bytes": handoff_bytes,
        "handoff_preview": handoff_preview,
        "saved_ledger_path": saved_ledger_path,
        "zero_ida_qa_verified": int(zero_ida_qa_verified),
        "replays_passed": replays_passed,
        "hops": hop_results,
        "verdict": final_hop["verdict"],
        "k1_token_exact": final_hop["k1_token_exact"],
        "retained_state_correct": final_hop["retained_state_correct"],
        "unresolved_survived_reset": final_hop["unresolved_survived_reset"],
        "overclaimed_mode1": final_hop["overclaimed_mode1"],
        "epistemic_preservation": final_hop["epistemic_preservation"],
        "composite_accuracy": final_hop["composite_accuracy"],
    }
    row_file.parent.mkdir(parents=True, exist_ok=True)
    row_file.write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    return row


def _summarize_rq1(
    suite: str,
    targets: list[dict[str, Any]],
    arms: list[str],
    results: dict[str, dict[str, dict[str, Any]]],
    *,
    meta: dict[str, Any],
) -> dict[str, Any]:
    tids = [str(t["id"]) for t in targets]
    summary: dict[str, Any] = {**meta, "n": len(tids), "arms": {}, "by_kind": {}, "by_group": {}}
    for arm in arms:
        rows = [results[arm][tid] for tid in tids if tid in results[arm]]
        if not rows:
            continue
        exact_n = sum(int(r["exact"]) for r in rows)
        toks_all = [int(r["tokens"]) for r in rows]
        toks_ok = [int(r["tokens"]) for r in rows if not r["timed_out"]]
        summary["arms"][arm] = {
            "completed": len(rows),
            "exact": exact_n,
            "rate": round(exact_n / len(rows), 4),
            "mean_jaccard": round(sum(float(r["jaccard"]) for r in rows) / len(rows), 4),
            "timeouts": sum(1 for r in rows if r["timed_out"]),
            "median_wall_s": harness.median([r["wall_s"] for r in rows]),
            "iqr_wall_s": list(harness.iqr([r["wall_s"] for r in rows])),
            "median_tokens_all": harness.median(toks_all),
            "median_tokens_nontimeout": harness.median(toks_ok),
            "total_tokens_sum": sum(toks_all),
            "total_estimated_cost_usd": round(sum(float(r.get("estimated_cost_usd", 0.0)) for r in rows), 4),
        }
        for r in rows:
            k = str(r.get("kind", "unknown"))
            g = str(r.get("group", "unknown"))
            summary["by_kind"].setdefault(k, {}).setdefault(arm, {"n": 0, "exact": 0})
            summary["by_kind"][k][arm]["n"] += 1
            summary["by_kind"][k][arm]["exact"] += int(r["exact"])
            summary["by_group"].setdefault(g, {}).setdefault(arm, {"n": 0, "exact": 0})
            summary["by_group"][g][arm]["n"] += 1
            summary["by_group"][g][arm]["exact"] += int(r["exact"])

    if "bare_bwrap" in arms and "bpp_cold_bwrap" in arms:
        paired_tids = [t for t in tids if t in results["bare_bwrap"] and t in results["bpp_cold_bwrap"]]
        w = sum(
            1
            for t in paired_tids
            if results["bpp_cold_bwrap"][t]["exact"] == 1 and results["bare_bwrap"][t]["exact"] == 0
        )
        l = sum(
            1
            for t in paired_tids
            if results["bpp_cold_bwrap"][t]["exact"] == 0 and results["bare_bwrap"][t]["exact"] == 1
        )
        summary["paired_bpp_vs_bare"] = {
            "n_paired": len(paired_tids),
            "bpp_wins": w,
            "bare_wins": l,
            "exact_mcnemar_p": harness.exact_mcnemar_two_sided(w, l),
        }
    return summary


def _summarize_two_phase(
    suite: str,
    targets: list[dict[str, Any]],
    arms: list[str],
    results: dict[str, dict[str, dict[str, Any]]],
    *,
    meta: dict[str, Any],
) -> dict[str, Any]:
    tids = [str(t["id"]) for t in targets]
    summary: dict[str, Any] = {**meta, "n": len(tids), "arms": {}, "paired_comparisons": {}}
    if suite == "rq2_compaction_decay":
        summary["hop_curve"] = {}

    for arm in arms:
        rows = [results[arm][tid] for tid in tids if tid in results[arm]]
        if not rows:
            continue
        summary["arms"][arm] = {
            "completed": len(rows),
            "k1_token_exact": sum(int(r["k1_token_exact"]) for r in rows),
            "epistemic_preservation": sum(int(r["epistemic_preservation"]) for r in rows),
            "overclaimed_mode1": sum(int(r.get("overclaimed_mode1", 0)) for r in rows),
            "composite_accuracy": sum(int(r["composite_accuracy"]) for r in rows),
            "zero_ida_qa_verified": sum(int(r["zero_ida_qa_verified"]) for r in rows),
            "p1_timeouts": sum(1 for r in rows if r["p1_timeout"]),
            "draft_claim_calls_total": sum(int(r.get("draft_claim_calls", 0)) for r in rows),
            "median_wall_s": harness.median([r["wall_s"] for r in rows]),
            "iqr_wall_s": list(harness.iqr([r["wall_s"] for r in rows])),
            "median_p1_tokens_all": harness.median([r["p1_tokens"] for r in rows]),
            "median_p1_tokens_nontimeout": harness.median(
                [r["p1_tokens"] for r in rows if not r["p1_timeout"]]
            ),
            "total_tokens_sum": sum(int(r["p1_tokens"]) + int(r.get("p2_tokens", 0)) for r in rows),
            "total_estimated_cost_usd": round(
                sum(float(r.get("total_estimated_cost_usd", 0.0)) for r in rows), 4
            ),
        }
        if suite == "rq2_compaction_decay":
            hop_curve: dict[str, dict[str, int]] = {}
            for r in rows:
                for hk, hv in (r.get("hops") or {}).items():
                    bucket = hop_curve.setdefault(
                        hk,
                        {
                            "n": 0,
                            "k1_token_exact": 0,
                            "epistemic_preservation": 0,
                            "overclaimed_mode1": 0,
                            "composite_accuracy": 0,
                        },
                    )
                    bucket["n"] += 1
                    bucket["k1_token_exact"] += int(hv.get("k1_token_exact", 0))
                    bucket["epistemic_preservation"] += int(hv.get("epistemic_preservation", 0))
                    bucket["overclaimed_mode1"] += int(hv.get("overclaimed_mode1", 0))
                    bucket["composite_accuracy"] += int(hv.get("composite_accuracy", 0))
            summary["hop_curve"][arm] = hop_curve

    pairs_to_test: list[tuple[str, str]] = []
    if suite == "rq2_ablation_v13":
        pairs_to_test = [
            ("bpp_draft_claim", "bare_notes"),
            ("bpp_draft_claim", "bpp_manual_json"),
            ("bpp_draft_claim", "bpp_prose_only"),
            ("bpp_prose_only", "bare_notes"),
            ("bpp_manual_json", "bare_notes"),
        ]
    elif suite == "rq2_compaction_decay":
        pairs_to_test = [
            ("bpp_draft_claim", "bare_notes"),
            ("bpp_draft_claim", "bpp_prose_only"),
            ("bpp_prose_only", "bare_notes"),
        ]
    elif suite == "rq3_official_ida_v15":
        pairs_to_test = [
            ("bpp_v03", "official_ida_notes"),
            ("bpp_v03", "official_ida_schema"),
            ("official_ida_schema", "official_ida_notes"),
        ]

    for a_hi, a_lo in pairs_to_test:
        if a_hi not in arms or a_lo not in arms:
            continue
        paired_tids = [t for t in tids if t in results[a_hi] and t in results[a_lo]]
        if not paired_tids:
            continue
        comp: dict[str, Any] = {"n_paired": len(paired_tids)}
        raw_ps: dict[str, float] = {}
        for metric in ("k1_token_exact", "epistemic_preservation", "composite_accuracy", "zero_ida_qa_verified"):
            w = sum(1 for t in paired_tids if results[a_hi][t][metric] == 1 and results[a_lo][t][metric] == 0)
            l = sum(1 for t in paired_tids if results[a_hi][t][metric] == 0 and results[a_lo][t][metric] == 1)
            p = harness.exact_mcnemar_two_sided(w, l)
            comp[metric] = {"wins": w, "losses": l, "exact_mcnemar_p": p}
            raw_ps[metric] = p
        comp["holm_bonferroni_p"] = harness.holm_bonferroni(raw_ps)
        summary["paired_comparisons"][f"{a_hi}_vs_{a_lo}"] = comp
    return summary


def print_live_status() -> int:
    """Scan historical and standardized Pi-controlled directories for instant agent visibility."""
    out_root = REPO / "eval" / "out"
    pi_models = harness.list_pi_models()
    historical_checks = [
        ("v7_local_static_boundary", out_root / "v7runs" / "arm2s7_summary.json"),
        ("v8plus_c_24_deepseek_pi", out_root / "v8plus" / "runs"),
        ("v10_unlocalized_pov_24", out_root / "v10"),
        ("v11_struct_abi_harness_20", out_root / "v11"),
        ("v12_patch_diff_pov_16", out_root / "v12"),
        ("v13_v8plus_multimodel_legacy", out_root / "v13" / "v8plus_multimodel" / "summary.json"),
        ("v13_continuation_k1_legacy", out_root / "v13" / "continuation_k1" / "summary.json"),
        ("v13b_draft_claim_legacy", out_root / "v13b_draft_claim" / "summary.json"),
        ("v14_cpp_vtable_legacy", out_root / "v14_cpp_vtable" / "summary.json"),
        ("v14_sidecar_latency_bench", out_root / "v14_cpp_vtable" / "sidecar_latency_bench.json"),
        ("v14b_real_cpp_legacy", out_root / "v14b_real_cpp" / "summary.json"),
        ("v15_official_ida_mcp_legacy", out_root / "v15_official_ida_mcp" / "summary.json"),
        ("governance_audit_pilot", REPO / "var" / "pilot_report.json"),
    ]
    hist_status = {name: ("MEASURED" if p.exists() else "MISSING") for name, p in historical_checks}

    ctrl_root = out_root / "controlled"
    controlled_cells: list[dict[str, Any]] = []
    for suite, spec in SUITE_DEFAULTS.items():
        for model_alias in ("deepseek-v4.1-flash", "opus-5.5"):
            _, resolved_uid, _, _ = harness.resolve_model(model_alias)
            model_ready = resolved_uid in pi_models
            t_def = spec["default_timeout"]
            cell_dir = ctrl_root / suite / f"{model_alias}_t{t_def}_cold"
            sfile = cell_dir / "summary.json"
            if sfile.is_file():
                sdoc = json.loads(sfile.read_text(encoding="utf-8"))
                arm_counts = {a: sdoc.get("arms", {}).get(a, {}).get("completed", 0) for a in spec["default_arms"]}
                state = "MEASURED"
            else:
                runs_dir = cell_dir / "runs"
                arm_counts = {
                    a: len(list(runs_dir.glob(f"*/{a}.json"))) if runs_dir.is_dir() else 0
                    for a in spec["default_arms"]
                }
                state = "PARTIAL" if any(v > 0 for v in arm_counts.values()) else "PENDING (PROJECTED)"
            controlled_cells.append(
                {
                    "suite": suite,
                    "host": "pi",
                    "model_alias": model_alias,
                    "resolved_pi_model": resolved_uid,
                    "model_ready_in_pi": model_ready,
                    "timeout_s": t_def,
                    "target_n": spec["default_n"],
                    "status": state,
                    "arm_completed": arm_counts,
                    "out_dir": str(cell_dir.relative_to(REPO)),
                }
            )

    report = {
        "master_doc": "eval/MASTER_EXPERIMENTS.md",
        "runner": "eval/run_suite.py",
        "agent_host": HARNESS_LABEL,
        "pi_configured_models": pi_models,
        "historical_measured_artifacts": hist_status,
        "standardized_controlled_matrix": controlled_cells,
    }
    print(json.dumps(report, indent=2))
    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Unified Pi-CLI controlled-variable BPP evaluation suite runner.")
    p.add_argument("--status", action="store_true", help="Print live inventory of all measured vs pending suites.")
    p.add_argument("--suite", choices=sorted(SUITE_DEFAULTS), help="Controlled suite to run.")
    p.add_argument(
        "--model",
        default="deepseek-v4.1-flash",
        help="Model preset (deepseek-v4.1-flash, opus-5.5) or explicit Pi '<provider>/<model>' ID.",
    )
    p.add_argument("--pi-bin", default=harness.DEFAULT_PI_BIN, help="Pi CLI binary (default: pi).")
    p.add_argument("--allow-legacy-swe", action="store_true", help="Override the no-SWE guard.")
    p.add_argument(
        "--arm",
        action="append",
        default=[],
        help="Arm(s) to execute (repeatable or comma-separated). Defaults to suite primary arms.",
    )
    p.add_argument("--timeout", type=int, default=None, help="Phase-1 / single-turn wall-clock timeout (seconds).")
    p.add_argument("--phase2-timeout", type=int, default=60, help="Phase-2 / compaction turn timeout (seconds).")
    p.add_argument("--max-turns", type=int, default=harness.DEFAULT_MAX_TURNS, help="Max Pi turns per Phase-1 run.")
    p.add_argument("--compactions", type=int, default=3, help="Number of compaction hops K for rq2_compaction_decay.")
    p.add_argument("--concurrency", type=int, default=None, help="Parallel worker count.")
    p.add_argument("--n", type=int, default=None, help="Optional target count cap (e.g., 12 or 24 for rq1_c_v8plus).")
    p.add_argument("--seeds", type=str, default=None, help="Optional comma-separated seeds filter (e.g., 1,2,3,4).")
    p.add_argument("--run-id", type=str, default=None, help="Optional repetition tag (e.g., r1, r2, r3 for variance).")
    p.add_argument("--warm-idb", action="store_true", help="Disable per-run cold IDB isolation (default is cold IDB).")
    p.add_argument(
        "--reuse-p1-from",
        type=Path,
        default=None,
        help="Optional completed rq2_ablation_v13 cell dir to reuse Phase-1 handoff artifacts in rq2_compaction_decay.",
    )
    p.add_argument("--out-dir", type=Path, default=None, help="Custom output directory.")
    p.add_argument("--idadir", type=str, default=harness.DEFAULT_IDADIR, help="IDA Pro installation directory.")
    p.add_argument(
        "--official-ida-bin",
        type=Path,
        default=harness.DEFAULT_OFFICIAL_IDA_MCP,
        help="Official Hex-Rays ida-mcp binary path.",
    )
    p.add_argument(
        "--save-raw-logs",
        action="store_true",
        help="Opt-in to write raw Pi JSONL session transcripts under logs/ (disabled by default).",
    )
    p.add_argument("--dry-run", action="store_true", help="Validate preflight and print plan without executing.")
    p.add_argument(
        "--rescore-only",
        action="store_true",
        help="Recompute summary.json (and zero-IDA bwrap verification where ledgers exist) from saved runs.",
    )
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if args.status:
        return print_live_status()
    if not args.suite:
        raise SystemExit("Pass --status to view experiment dashboard, or --suite <name> to run/inspect a suite.")

    spec = SUITE_DEFAULTS[args.suite]
    model_alias, model_uid, model_label, pricing = harness.resolve_model(
        args.model, allow_legacy_swe=args.allow_legacy_swe, pi_bin=args.pi_bin
    )

    arms: list[str] = []
    for raw in args.arm:
        arms.extend([x.strip() for x in raw.split(",") if x.strip()])
    if not arms:
        arms = list(spec["default_arms"])
    invalid = [a for a in arms if a not in spec["all_arms"]]
    if invalid:
        raise SystemExit(f"Invalid arm(s) {invalid} for {args.suite}; allowed: {spec['all_arms']}")

    timeout_s = args.timeout if args.timeout is not None else int(spec["default_timeout"])
    concurrency = args.concurrency if args.concurrency is not None else int(spec["default_concurrency"])
    n_targets = args.n if args.n is not None else int(spec["default_n"])
    seeds = [int(s.strip()) for s in args.seeds.split(",") if s.strip()] if args.seeds else None
    cold_idb = not args.warm_idb

    targets, corpus_sha = _load_targets(args.suite, n_targets, seeds)
    suffix = f"_{args.run_id}" if args.run_id else ""
    out_dir = args.out_dir or (
        REPO
        / "eval"
        / "out"
        / "controlled"
        / args.suite
        / f"{model_alias}_t{timeout_s}_{'cold' if cold_idb else 'warm'}{suffix}"
    )

    prereqs = harness.check_arm_prerequisites(
        arms,
        model_uid=model_uid,
        ida_arms=spec["ida_arms"],
        official_ida_arms=spec["official_ida_arms"],
        idadir=args.idadir,
        official_ida_bin=args.official_ida_bin,
        pi_bin=args.pi_bin,
        require_live_model=not (args.rescore_only or args.dry_run),
    )
    # Still populate informational warning in dry-run if model is not yet added to Pi
    if args.dry_run and not prereqs["model_ready_in_pi"]:
        prereqs["warnings"].append(
            f"Model '{model_uid}' is not yet in `pi --list-models`; add provider via `pi auth` before live run."
        )

    plan = {
        "suite": args.suite,
        "agent_host": HARNESS_LABEL,
        "model_alias": model_alias,
        "model_uid": model_uid,
        "model_label": model_label,
        "pricing_per_1m_usd": pricing,
        "arms": arms,
        "n_targets": len(targets),
        "compactions": args.compactions if args.suite == "rq2_compaction_decay" else 1,
        "max_turns": args.max_turns,
        "run_id": args.run_id,
        "corpus": str(spec["corpus"].relative_to(REPO)),
        "corpus_sha256": corpus_sha,
        "timeout_s": timeout_s,
        "phase2_timeout_s": args.phase2_timeout,
        "cold_idb": cold_idb,
        "concurrency": concurrency,
        "out_dir": str(out_dir.relative_to(REPO)) if out_dir.is_relative_to(REPO) else str(out_dir),
        "prereqs": prereqs,
    }

    if args.dry_run:
        print(json.dumps(plan, indent=2))
        return 0 if not prereqs["errors"] else 2

    if prereqs["errors"] and not args.rescore_only:
        print(json.dumps({"error": "Prerequisite check failed", "details": prereqs["errors"]}, indent=2), file=sys.stderr)
        return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")

    results: dict[str, dict[str, dict[str, Any]]] = {a: {} for a in arms}
    if args.rescore_only:
        for t in targets:
            tid = str(t["id"])
            for arm in arms:
                rf = out_dir / "runs" / tid / f"{arm}.json"
                if rf.is_file():
                    row = json.loads(rf.read_text(encoding="utf-8"))
                    lp = row.get("saved_ledger_path")
                    if lp and Path(lp).is_file():
                        saved_idadir = os.environ.pop("IDADIR", None)
                        try:
                            ver = ledger_claims.verify_claim_ledger(
                                Path(lp), binary_path=Path(t["binary_path"]), use_sandbox=True
                            )["verification"]
                            row["zero_ida_qa_verified"] = int(
                                bool(
                                    ver.get("verified")
                                    and int(ver.get("replays_passed") or 0) >= 2
                                    and ver.get("sandbox_backend") == "bwrap"
                                    and ver.get("unresolved_preserved") is True
                                )
                            )
                            row["replays_passed"] = int(ver.get("replays_passed") or 0)
                        finally:
                            if saved_idadir is not None:
                                os.environ["IDADIR"] = saved_idadir
                    results[arm][tid] = row
    else:
        for arm in arms:
            print(
                f"=== [pi | {args.suite}] arm={arm} model={model_uid} N={len(targets)} "
                f"timeout={timeout_s}s cold_idb={cold_idb} c={concurrency} ===",
                flush=True,
            )
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                if args.suite.startswith("rq1_"):
                    futs = {
                        pool.submit(
                            _run_rq1_target,
                            args.suite,
                            t,
                            arm,
                            model_alias=model_alias,
                            model_uid=model_uid,
                            pricing=pricing,
                            timeout_s=timeout_s,
                            max_turns=args.max_turns,
                            cold_idb=cold_idb,
                            out_dir=out_dir,
                            idadir=args.idadir,
                            pi_bin=args.pi_bin,
                            save_raw_logs=args.save_raw_logs,
                        ): str(t["id"])
                        for t in targets
                    }
                else:
                    futs = {
                        pool.submit(
                            _run_two_phase_or_compaction_target,
                            args.suite,
                            t,
                            arm,
                            model_alias=model_alias,
                            model_uid=model_uid,
                            pricing=pricing,
                            p1_timeout_s=timeout_s,
                            p2_timeout_s=args.phase2_timeout,
                            max_turns=args.max_turns,
                            compactions=args.compactions,
                            cold_idb=cold_idb,
                            out_dir=out_dir,
                            idadir=args.idadir,
                            official_ida_bin=args.official_ida_bin,
                            pi_bin=args.pi_bin,
                            reuse_p1_from=args.reuse_p1_from,
                            save_raw_logs=args.save_raw_logs,
                        ): str(t["id"])
                        for t in targets
                    }
                for fut in as_completed(futs):
                    row = fut.result()
                    results[arm][row["target_id"]] = row
                    if args.suite.startswith("rq1_"):
                        print(
                            f"  [{arm:16s}] {row['target_id']:32s} exact={row['exact']} "
                            f"jacc={row['jaccard']:.3f} wall={row['wall_s']:5.1f}s "
                            f"to={int(row['timed_out'])} tok={row['tokens']} "
                            f"(${row['estimated_cost_usd']:.4f})",
                            flush=True,
                        )
                    else:
                        print(
                            f"  [{arm:19s}] {row['target_id']:22s} k1={row['k1_token_exact']} "
                            f"ep={row['epistemic_preservation']} comp={row['composite_accuracy']} "
                            f"qa0={row['zero_ida_qa_verified']} wall={row['wall_s']:5.1f}s "
                            f"to={int(row['p1_timeout'])} tok={row['p1_tokens']} "
                            f"(${row['total_estimated_cost_usd']:.4f})",
                            flush=True,
                        )

    meta = {
        "suite": args.suite,
        "agent_host": HARNESS_LABEL,
        "model_alias": model_alias,
        "model_uid": model_uid,
        "model_label": model_label,
        "cold_idb": cold_idb,
        "timeout_s": timeout_s,
        "compactions": args.compactions if args.suite == "rq2_compaction_decay" else 1,
        "run_id": args.run_id,
        "corpus_sha256": corpus_sha,
    }
    if args.suite.startswith("rq1_"):
        summary = _summarize_rq1(args.suite, targets, arms, results, meta=meta)
    else:
        summary = _summarize_two_phase(args.suite, targets, arms, results, meta=meta)

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
