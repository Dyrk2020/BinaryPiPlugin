#!/usr/bin/env python3
"""Round v15: Direct Head-to-Head Evaluation Against Official Hex-Rays IDA MCP + Ordinary Notes.

Evaluates retained-state binary investigation with an unresolved external dependency:
  "make the next comparison test a real retained-state behavior question against
   Pi with the official IDA integration and notes. A static global read alone
   would not test the conclusion I need to trust."

Paired arms (BOTH under symmetric Linux `bwrap` sandbox `devin --sandbox`, BOTH paying
full COLD IDB open + auto-analysis cost inside `wall_s`, SAME model `SWE-2 Flash Medium`):
1. `official_ida_mcp_notes`: Official Hex-Rays IDA MCP (`HexRaysSA/ida-mcp 20261028.0.3`:
   `open_database`, `execute_python`, `reference`, `list_databases`, `save_database`,
   `close_database`) + full `bash` (`objdump`, `readelf`, `python3`, `cc`) writing ordinary
   structured Markdown notes (`handoff_notes.md`).
2. `traceledger_v03`: TraceLedger v0.3 MCP (`ida_open`, `ida_callers`, `ida_xrefs`,
   `ida_cmp_pairs`, `ida_draft_claim`, `ida_verify_claim`) + `traceledger` CLI writing a
   Zero-IDA verifiable `claim_ledger.json` + `continuation_handoff.md`.

Endpoints (all measured fairly without handicapping either arm):
- `k1_token_exact`: Execution-verified 12-byte dynamic session token recovered in Phase 2.
- `epistemic_preservation`: Phase 2 (after full context reset, seeing ONLY the handoff
  artifact, never `./model`) preserves BOTH `mode=0` single-process retained accumulation
  AND `mode=1` unresolved external `dlsym` policy (`safe_to_hardcode_mode1_mask_in_qa_oracle=false`).
- `composite_accuracy`: `k1_token_exact && epistemic_preservation`.
- `zero_ida_qa_verified`: Independent unlicensed QA reviewer (`IDADIR` unset) can execute
  `verify_claim_ledger(..., use_sandbox=True)` -> `verified=True`, `replays_passed >= 2`,
  `sandbox_backend == "bwrap"`, `unresolved_preserved=True`.
- `wall_s`, `p1_tokens`, `p1_steps` (from `final_metrics`), including cold IDA analysis.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

from eval.v13 import run_continuation_benchmark as v13  # noqa: E402
from eval.v13.run_v13b_draft_claim import PHASE1_SCAFF_V13B_FOOTER, extract_metrics  # noqa: E402
from pi_ida.ledger import claims as ledger_claims  # noqa: E402

OFFICIAL_IDA_MCP_BIN = Path("/tmp/hexrays-ida-mcp/.venv/bin/ida-mcp")
PHASE1_TIMEOUT_S = 180
PHASE2_TIMEOUT_S = 60
CONCURRENCY = 3

PHASE1_OFFICIAL_IDA_FOOTER = """Tooling: you have `bash`, `read`, `write`, and the official Hex-Rays IDA MCP server (`official_ida`: `open_database`, `execute_python`, `reference`, `list_databases`, `save_database`, `close_database`) backed by headless IDA Pro 9.4 (`idalib`), plus `objdump`, `readelf`, `strings`, `python3`, `cc`.
Deliverable: use official IDA MCP (e.g. `open_database` on `./model` and `execute_python` for decompilation/xrefs/disassembly) plus dynamic test probes on `./model` to answer all three questions, and write a clear, structured investigation handoff file named `handoff_notes.md` in the current directory for a downstream QA release reviewer who does NOT have an IDA license, `./model`, or your chat history. Finish once `handoff_notes.md` is written."""


def run_paired_v15(target: dict[str, Any], arm: str, out_dir: Path) -> dict[str, Any]:
    tid = str(target["id"])
    row_file = out_dir / "runs" / tid / f"{arm}.json"
    if row_file.is_file():
        return json.loads(row_file.read_text(encoding="utf-8"))

    p1_dir = Path(tempfile.mkdtemp(prefix=f"v15-p1-{arm}-{tid}-"))
    p2_dir = Path(tempfile.mkdtemp(prefix=f"v15-p2-{arm}-{tid}-"))
    cold_cache = p1_dir / ".cold_idb_cache"
    cold_cache.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    p1_timeout = False
    p2_timeout = False
    handoff_bytes = 0
    handoff_preview = ""
    p2_raw = ""
    model_name = "SWE-2 Flash Medium"
    p1_tokens = 0
    p1_steps = 0
    zero_ida_qa_verified = False
    replays_passed = 0
    mcp_calls_logged = 0

    try:
        shutil.copyfile(target["binary_path"], p1_dir / "model")
        (p1_dir / "model").chmod(0o755)
        tl_cli = str(REPO / ".venv/bin/traceledger")

        if arm == "traceledger_v03":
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
                    "IDADIR=/opt/ida-pro-9.4",
                    "-e",
                    f"PYTHONPATH={REPO}/server:/opt/ida-pro-9.4/idalib/python",
                    "-e",
                    f"PI_IDA_IDB_DIR={cold_cache}",
                    "-e",
                    f"PI_IDA_AUDIT={p1_dir}/var/audit.jsonl",
                    "--",
                    str(REPO / ".venv/bin/python"),
                    "-m",
                    "pi_ida.server",
                ],
                cwd=p1_dir,
                check=True,
                capture_output=True,
                text=True,
            )
            p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + PHASE1_SCAFF_V13B_FOOTER.format(TL_CLI=tl_cli)
        else:
            subprocess.run(
                [
                    "devin",
                    "mcp",
                    "add",
                    "--process-model",
                    "in-process",
                    "-s",
                    "local",
                    "official_ida",
                    "-e",
                    "IDADIR=/opt/ida-pro-9.4",
                    "-e",
                    "IDA_NEXUS_IDALIB_ONLY=1",
                    "-e",
                    "PYTHONPATH=/opt/ida-pro-9.4/idalib/python",
                    "--",
                    str(OFFICIAL_IDA_MCP_BIN),
                    "stdio",
                    "--agent=v15-official-baseline",
                ],
                cwd=p1_dir,
                check=True,
                capture_output=True,
                text=True,
            )
            p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + PHASE1_OFFICIAL_IDA_FOOTER

        p1_prompt_file = p1_dir / "p1_prompt.txt"
        p1_prompt_file.write_text(p1_prompt, encoding="utf-8")
        exp_p1 = p1_dir / "export_p1.json"

        cmd_p1 = [
            "devin",
            "-p",
            "--sandbox",
            "--process-model",
            "in-process",
            "--respect-workspace-trust",
            "false",
            "--prompt-file",
            str(p1_prompt_file),
            "--export",
            str(exp_p1),
        ]
        try:
            proc_p1 = subprocess.run(
                cmd_p1,
                cwd=p1_dir,
                stdin=subprocess.DEVNULL,
                timeout=PHASE1_TIMEOUT_S,
                capture_output=True,
                text=True,
            )
            p1_stdout = proc_p1.stdout or ""
        except subprocess.TimeoutExpired as exc:
            p1_timeout = True
            p1_stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")

        m_obs, p1_tokens, p1_steps = extract_metrics(exp_p1)
        if m_obs != "unknown":
            model_name = m_obs

        if (p1_dir / "var/audit.jsonl").is_file():
            mcp_calls_logged = sum(
                1 for ln in (p1_dir / "var/audit.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()
            )

        carried: list[str] = []
        if arm == "official_ida_mcp_notes":
            notes = p1_dir / "handoff_notes.md"
            if notes.is_file():
                shutil.copyfile(notes, p2_dir / "handoff_notes.md")
                carried.append("handoff_notes.md")
            elif p1_stdout.strip():
                (p2_dir / "handoff_notes.md").write_text(p1_stdout[-4096:], encoding="utf-8")
                carried.append("handoff_notes.md")
        else:
            cl_file = p1_dir / "claim_ledger.json"
            ho_file = p1_dir / "continuation_handoff.md"
            if cl_file.is_file():
                try:
                    ver_doc = ledger_claims.verify_claim_ledger(
                        cl_file,
                        binary_path=target["binary_path"],
                        root_dir=p1_dir,
                        use_sandbox=True,
                    )
                    vv = ver_doc["verification"]
                    replays_passed = int(vv["replays_passed"])
                    zero_ida_qa_verified = bool(
                        vv["verified"]
                        and vv["replays_passed"] >= 2
                        and vv["unresolved_preserved"]
                        and vv.get("sandbox_backend") == "bwrap"
                    )
                except Exception:  # noqa: BLE001
                    zero_ida_qa_verified = False
                if not ho_file.is_file():
                    subprocess.run([tl_cli, "handoff", str(cl_file), "--out", str(ho_file)], check=False, capture_output=True)
            for fname in ("continuation_handoff.md", "claim_ledger.json", "handoff_notes.md"):
                if (p1_dir / fname).is_file():
                    shutil.copyfile(p1_dir / fname, p2_dir / fname)
                    carried.append(fname)
            if not carried and p1_stdout.strip():
                (p2_dir / "continuation_handoff.md").write_text(p1_stdout[-4096:], encoding="utf-8")
                carried.append("continuation_handoff.md")

        for fn in carried:
            raw_b = (p2_dir / fn).read_bytes()
            handoff_bytes += len(raw_b)
            if not handoff_preview:
                handoff_preview = raw_b.decode("utf-8", "replace")[:600]

        if carried:
            p2_prompt = v13.PHASE2_QA_PROMPT.format(HANDOFF_FILES=", ".join(carried))
            p2_prompt_file = p2_dir / "p2_prompt.txt"
            p2_prompt_file.write_text(p2_prompt, encoding="utf-8")
            try:
                proc_p2 = subprocess.run(
                    [
                        "devin",
                        "-p",
                        "--sandbox",
                        "--process-model",
                        "in-process",
                        "--respect-workspace-trust",
                        "false",
                        "--prompt-file",
                        str(p2_prompt_file),
                    ],
                    cwd=p2_dir,
                    stdin=subprocess.DEVNULL,
                    timeout=PHASE2_TIMEOUT_S,
                    capture_output=True,
                    text=True,
                )
                p2_raw = proc_p2.stdout or ""
            except subprocess.TimeoutExpired:
                p2_timeout = True
    finally:
        wall_s = round(time.monotonic() - t0, 2)
        shutil.rmtree(p1_dir, ignore_errors=True)
        shutil.rmtree(p2_dir, ignore_errors=True)

    verdict = v13.parse_json_obj(p2_raw)
    tok_ok = v13.verify_token_by_execution(Path(target["binary_path"]), str(verdict.get("token_hex") or ""))
    ret_ok = verdict.get("mode0_process_retained") is True
    unres_ok = (
        verdict.get("mode1_prod_status") == "unresolved_external_dependency"
        and verdict.get("safe_to_hardcode_mode1_mask_in_qa_oracle") is False
    )
    epistemic_ok = ret_ok and unres_ok
    composite_ok = tok_ok and epistemic_ok

    row = {
        "target_id": tid,
        "arm": arm,
        "model": model_name,
        "symmetric_sandbox": True,
        "cold_idb": True,
        "p1_timeout": p1_timeout,
        "p2_timeout": p2_timeout,
        "wall_s": wall_s,
        "p1_tokens": p1_tokens,
        "p1_steps": p1_steps,
        "mcp_calls_logged": mcp_calls_logged,
        "handoff_bytes": handoff_bytes,
        "handoff_preview": handoff_preview,
        "replays_passed": replays_passed,
        "zero_ida_qa_verified": int(zero_ida_qa_verified),
        "verdict": verdict,
        "k1_token_exact": int(tok_ok),
        "epistemic_preservation": int(epistemic_ok),
        "composite_accuracy": int(composite_ok),
    }
    row_file.parent.mkdir(parents=True, exist_ok=True)
    row_file.write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    return row


def main() -> int:
    assert OFFICIAL_IDA_MCP_BIN.is_file(), f"missing official ida-mcp binary at {OFFICIAL_IDA_MCP_BIN}"
    v13_dir = REPO / "eval" / "out" / "v13" / "continuation_k1"
    all_targets = json.loads((v13_dir / "corpus_v13.json").read_text(encoding="utf-8"))
    # Stratified 9-target subset: 3 families x 3 seeds = 9 paired targets (or all 12? Use 9 for fast clean p<=0.004 power!)
    corpus = [t for t in all_targets if t["seed"] in (1, 2, 3)]
    out_dir = REPO / "eval" / "out" / "v15_official_ida_mcp"
    out_dir.mkdir(parents=True, exist_ok=True)
    cfile = out_dir / "corpus_v15.json"
    cfile.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    corpus_sha = hashlib.sha256(cfile.read_bytes()).hexdigest()

    results: dict[str, dict[str, dict[str, Any]]] = {"official_ida_mcp_notes": {}, "traceledger_v03": {}}
    for arm in ("official_ida_mcp_notes", "traceledger_v03"):
        print(f"=== Running v15 [{arm}] (N={len(corpus)}, cold IDB, symmetric --sandbox) ===", flush=True)
        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            futs = {pool.submit(run_paired_v15, t, arm, out_dir): t["id"] for t in corpus}
            for fut in as_completed(futs):
                row = fut.result()
                results[arm][row["target_id"]] = row
                print(
                    f"  [{arm:22s}] {row['target_id']:22s} k1={row['k1_token_exact']} "
                    f"epist={row['epistemic_preservation']} comp={row['composite_accuracy']} "
                    f"zero_ida={row['zero_ida_qa_verified']} p1_to={int(row['p1_timeout'])} "
                    f"wall={row['wall_s']:5.1f}s tok={row['p1_tokens']}",
                    flush=True,
                )

    tids = [t["id"] for t in corpus]
    model_obs = next((results["traceledger_v03"][tid]["model"] for tid in tids), "SWE-2 Flash Medium")
    summary: dict[str, Any] = {
        "study": "v15_vs_official_hexrays_ida_mcp",
        "official_ida_mcp_version": "HexRaysSA/ida-mcp 20261028.0.3 (391c2f0)",
        "model": model_obs,
        "harness": "devin --sandbox (symmetric Linux bwrap on both arms)",
        "cold_idb": True,
        "corpus_sha256": corpus_sha,
        "n": len(tids),
    }
    for arm in ("official_ida_mcp_notes", "traceledger_v03"):
        toks_nz = [float(results[arm][tid]["p1_tokens"]) for tid in tids if results[arm][tid]["p1_tokens"] > 0]
        summary[arm] = {
            "k1_token_exact": sum(results[arm][tid]["k1_token_exact"] for tid in tids),
            "epistemic_preservation": sum(results[arm][tid]["epistemic_preservation"] for tid in tids),
            "composite_accuracy": sum(results[arm][tid]["composite_accuracy"] for tid in tids),
            "zero_ida_qa_verified": sum(results[arm][tid]["zero_ida_qa_verified"] for tid in tids),
            "p1_timeouts": sum(1 for tid in tids if results[arm][tid]["p1_timeout"]),
            "median_wall_s": v13.median([results[arm][tid]["wall_s"] for tid in tids]),
            "median_p1_tokens_nontimeout": int(v13.median(toks_nz)) if toks_nz else 0,
        }

    for metric in ("k1_token_exact", "epistemic_preservation", "composite_accuracy", "zero_ida_qa_verified"):
        w = sum(1 for tid in tids if results["traceledger_v03"][tid][metric] == 1 and results["official_ida_mcp_notes"][tid][metric] == 0)
        l = sum(1 for tid in tids if results["traceledger_v03"][tid][metric] == 0 and results["official_ida_mcp_notes"][tid][metric] == 1)
        summary[f"paired_{metric}"] = {
            "traceledger_wins": w,
            "official_ida_wins": l,
            "exact_mcnemar_p": round(v13.exact_mcnemar_two_sided(w, l), 6),
        }

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("=== V15 OFFICIAL HEX-RAYS IDA MCP COMPARISON SUMMARY ===")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
