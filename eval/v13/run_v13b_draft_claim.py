#!/usr/bin/env python3
"""Round v13b: Post-Fix Rerun of the Exact 12-Target v13 Continuation + K1 Corpus Using `ida_draft_claim`.

Runs BOTH paired arms (`bare_notes` vs `scaff_draft_claim`) on the EXACT same 12 stripped
targets (`corpus_v13.json`, SHA-256 verified) under SYMMETRIC Linux `bwrap` sandboxing
(`devin --sandbox`) on `SWE-2 Flash Medium` (Devin CLI default), logging exact
`final_metrics` token counts and independent Zero-IDA `bwrap` QA verification.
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
from pi_ida.ledger import claims as ledger_claims  # noqa: E402

PHASE1_TIMEOUT_S = 150
PHASE2_TIMEOUT_S = 60
CONCURRENCY = 4

PHASE1_SCAFF_V13B_FOOTER = """Tooling: you have `bash`, `read`, `write`, the `ida` MCP server (`ida_open`, `ida_callers`, `ida_xrefs`, `ida_cmp_pairs`, `ida_draft_claim`, `ida_verify_claim`), and the `traceledger` CLI (`{TL_CLI}`).
Fast 3-step workflow (do NOT hand-write `pi.claim/1` JSON):
1. Capture the runtime 12-byte `memcmp` operand:
   `{TL_CLI} cmp-run ./model --stdin-hex 00000000000000000000000000000001 --log var/cmp.jsonl`
2. Open `./model` with `ida_open` and call `ida_cmp_pairs(path="var/cmp.jsonl")` (plus quick `objdump` / replay probes on `./model` to check `mode=0` single-process retained vs fresh-process reset and check `dlsym` on `mode!=0`).
3. Call `ida_draft_claim(...)` ONCE with:
   - `question`: concise summary of the investigation question
   - `claims_spec`: 3 items — (a) `CLM-TOKEN` (`status="witnessed"`, statement includes the exact 24 lowercase hex token), (b) `CLM-MODE0` (`status="witnessed"`, `state_retention="process_retained"`, `object_lifetime="static_storage"`), and (c) `CLM-MODE1` (`status="unresolved"`, `unresolved_alternatives=["external dlsym hook policy", "standalone local mask fallback"]`, `does_not_discriminate=["standalone runs without LD_PRELOAD plugin"]`)
   - `replay_matrix`: 2 cases (`single_process_retained` and `fresh_process_per_input`) proving `mode=0` accumulation vs restart using the recovered 12-byte token (remember `expected_outputs_hex` is lowercase hex encoding of the ASCII stdout lines without newlines, e.g., `"00000010"` -> `"3030303030303130"`).
`ida_draft_claim` automatically validates, verifies replays, and writes BOTH `claim_ledger.json` and `continuation_handoff.md` in one call. Finish immediately once `ida_draft_claim` succeeds."""


def extract_metrics(export_path: Path) -> tuple[str, int, int]:
    if not export_path.is_file():
        return ("unknown", 0, 0)
    try:
        doc = json.loads(export_path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return ("unknown", 0, 0)
    model_name = str((doc.get("agent") or {}).get("model_name") or "unknown")
    fm = doc.get("final_metrics") or {}
    toks = int(fm.get("total_prompt_tokens") or 0) + int(fm.get("total_completion_tokens") or 0)
    steps = int(fm.get("total_steps") or 0)
    return (model_name, toks, steps)


def run_arm_v13b(target: dict[str, Any], arm: str, out_dir: Path) -> dict[str, Any]:
    tid = str(target["id"])
    row_file = out_dir / "runs" / tid / f"{arm}.json"
    if row_file.is_file():
        return json.loads(row_file.read_text(encoding="utf-8"))

    p1_dir = Path(tempfile.mkdtemp(prefix=f"v13b-p1-{arm}-{tid}-"))
    p2_dir = Path(tempfile.mkdtemp(prefix=f"v13b-p2-{arm}-{tid}-"))
    t0 = time.monotonic()
    p1_timeout = False
    p2_timeout = False
    handoff_bytes = 0
    handoff_preview = ""
    p2_raw = ""
    model_name = "SWE-2 Flash Medium"
    p1_tokens = 0
    p1_steps = 0
    draft_claim_verified = False
    draft_claim_replays = 0
    zero_ida_bwrap_ok = False

    try:
        shutil.copyfile(target["binary_path"], p1_dir / "model")
        (p1_dir / "model").chmod(0o755)
        tl_cli = str(REPO / ".venv/bin/traceledger")

        if arm == "scaff_draft_claim":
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
            p1_prompt = v13.PHASE1_COMMON_TASK + "\n" + v13.PHASE1_BARE_FOOTER

        p1_prompt_file = p1_dir / "p1_prompt.txt"
        p1_prompt_file.write_text(p1_prompt, encoding="utf-8")
        exp_p1 = p1_dir / "export_p1.json"

        # SYMMETRIC --sandbox (bwrap) on BOTH arms!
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

        carried: list[str] = []
        if arm == "bare_notes":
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
                    draft_claim_verified = bool(vv["verified"])
                    draft_claim_replays = int(vv["replays_passed"])
                    zero_ida_bwrap_ok = bool(
                        vv["verified"] and vv["replays_passed"] > 0 and vv.get("sandbox_backend") == "bwrap"
                    )
                except Exception:  # noqa: BLE001
                    draft_claim_verified = False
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
        "p1_timeout": p1_timeout,
        "p2_timeout": p2_timeout,
        "wall_s": wall_s,
        "p1_tokens": p1_tokens,
        "p1_steps": p1_steps,
        "handoff_bytes": handoff_bytes,
        "handoff_preview": handoff_preview,
        "draft_claim_verified": draft_claim_verified,
        "draft_claim_replays_passed": draft_claim_replays,
        "zero_ida_bwrap_reproducible": zero_ida_bwrap_ok,
        "verdict": verdict,
        "k1_token_exact": int(tok_ok),
        "retained_state_correct": int(ret_ok),
        "unresolved_survived_reset": int(unres_ok),
        "epistemic_preservation": int(epistemic_ok),
        "composite": int(composite_ok),
    }
    row_file.parent.mkdir(parents=True, exist_ok=True)
    row_file.write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    return row


def main() -> int:
    v13_dir = REPO / "eval" / "out" / "v13" / "continuation_k1"
    corpus_file = v13_dir / "corpus_v13.json"
    corpus = json.loads(corpus_file.read_text(encoding="utf-8"))
    corpus_sha = hashlib.sha256(corpus_file.read_bytes()).hexdigest()

    out_dir = REPO / "eval" / "out" / "v13b_draft_claim"
    out_dir.mkdir(parents=True, exist_ok=True)

    results: dict[str, dict[str, dict[str, Any]]] = {"bare_notes": {}, "scaff_draft_claim": {}}
    for arm in ("scaff_draft_claim", "bare_notes"):
        print(f"=== Running v13b [{arm}] (N={len(corpus)}, symmetric --sandbox, c={CONCURRENCY}) ===", flush=True)
        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            futs = {pool.submit(run_arm_v13b, t, arm, out_dir): t["id"] for t in corpus}
            for fut in as_completed(futs):
                row = fut.result()
                results[arm][row["target_id"]] = row
                print(
                    f"  [{arm:17s}] {row['target_id']:22s} k1={row['k1_token_exact']} "
                    f"epist={row['epistemic_preservation']} comp={row['composite']} "
                    f"p1_to={int(row['p1_timeout'])} zero_ida={int(row['zero_ida_bwrap_reproducible'])} "
                    f"wall={row['wall_s']:5.1f}s tok={row['p1_tokens']}",
                    flush=True,
                )

    tids = [t["id"] for t in corpus]
    orig_scaff = {
        tid: json.loads((v13_dir / "runs" / tid / "scaff_ledger.json").read_text(encoding="utf-8"))
        for tid in tids
    }
    model_obs = next((results["scaff_draft_claim"][tid]["model"] for tid in tids), "SWE-2 Flash Medium")

    summary: dict[str, Any] = {
        "study": "v13b_draft_claim_symmetric_sandbox",
        "model": model_obs,
        "symmetric_sandbox": True,
        "corpus_sha256": corpus_sha,
        "n": len(tids),
        "v13_scaff_manual_historical_ref": {
            "model": "swe-2-high",
            "composite": sum(orig_scaff[tid]["composite"] for tid in tids),
            "p1_timeouts": sum(1 for tid in tids if orig_scaff[tid]["p1_timeout"]),
            "median_wall_s": v13.median([orig_scaff[tid]["wall_s"] for tid in tids]),
        },
    }
    for arm in ("bare_notes", "scaff_draft_claim"):
        summary[arm] = {
            "k1_token_exact": sum(results[arm][tid]["k1_token_exact"] for tid in tids),
            "epistemic_preservation": sum(results[arm][tid]["epistemic_preservation"] for tid in tids),
            "composite": sum(results[arm][tid]["composite"] for tid in tids),
            "p1_timeouts": sum(1 for tid in tids if results[arm][tid]["p1_timeout"]),
            "draft_claim_verified": sum(1 for tid in tids if results[arm][tid]["draft_claim_verified"]),
            "zero_ida_bwrap_reproducible": sum(1 for tid in tids if results[arm][tid]["zero_ida_bwrap_reproducible"]),
            "median_wall_s": v13.median([results[arm][tid]["wall_s"] for tid in tids]),
            "median_p1_tokens": int(v13.median([float(results[arm][tid]["p1_tokens"]) for tid in tids if results[arm][tid]["p1_tokens"] > 0])),
        }

    for metric in ("k1_token_exact", "epistemic_preservation", "composite", "zero_ida_bwrap_reproducible"):
        w = sum(1 for tid in tids if int(results["scaff_draft_claim"][tid][metric]) == 1 and int(results["bare_notes"][tid][metric]) == 0)
        l = sum(1 for tid in tids if int(results["scaff_draft_claim"][tid][metric]) == 0 and int(results["bare_notes"][tid][metric]) == 1)
        summary[f"paired_{metric}"] = {
            "scaff_wins": w,
            "bare_wins": l,
            "exact_mcnemar_p": round(v13.exact_mcnemar_two_sided(w, l), 6),
        }

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("=== V13B SUMMARY ===")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
