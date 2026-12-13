#!/usr/bin/env python3
"""Multi-model + bwrap-sandboxed cross-validation on ``corpus_v8plus.json``.

Eliminates two key threats to validity from the initial v8plus study:
1. Single-model dependence: evaluates ``swe-2-high`` (Devin harness over MCP stdio)
   alongside the primary ``deepseek-v4.1-flash`` (Pi harness) results.
2. Unisolated shell baseline: runs ``bare8p_bwrap`` with ``devin --sandbox``
   (Linux ``bwrap+seccomp``) in an isolated ``/tmp`` workspace with no corpus path.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import math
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
if str(REPO / "eval") not in sys.path:
    sys.path.insert(0, str(REPO / "eval"))
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

import run_eval  # noqa: E402
import score  # noqa: E402

MODEL_ID = "swe-2-high"
TIMEOUT_S = 180
CONCURRENCY = 4


def select_stratified_panel(corpus: dict[str, Any]) -> list[dict[str, Any]]:
    """Select 12 deterministic targets: 1 callers + 1 reach + 1 depth_count per binary."""
    wanted_kinds = ("callers", "reach", "depth_count")
    picked: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for target in corpus["targets"]:
        bpath = str(target["binary_path"])
        kind = str(target["kind"])
        if kind not in wanted_kinds:
            continue
        key = (bpath, kind)
        if key in seen:
            continue
        seen.add(key)
        picked.append(target)
    assert len(picked) == 12, f"expected 12 stratified targets, got {len(picked)}"
    return picked


def render_prompt(target: dict[str, Any], arm: str) -> str:
    tpl_file = (
        REPO / "eval" / "prompts" / ("arm_bare8p.txt" if arm == "bare8p_bwrap" else "arm_scaff8p.txt")
    )
    text = tpl_file.read_text(encoding="utf-8")
    placeholders = run_eval.v8_query_fields(target)
    placeholders["BINARY_FUNCTIONS"] = str(target["binary_functions"])
    placeholders["TARGET_ID"] = str(target["id"])
    for k, v in placeholders.items():
        text = text.replace("{{" + k + "}}", str(v))
    return text


def parse_v8_prediction(raw_text: str, kind: str) -> Any:
    """Extract JSON array (set kinds) or integer (depth_count) from assistant reply."""
    cleaned = raw_text.strip()
    # Strip optional code fences
    fence = re.search(r"```(?:json)?\s*(.*?)\s*```", cleaned, flags=re.DOTALL)
    if fence:
        cleaned = fence.group(1).strip()

    if kind == "depth_count":
        try:
            val = json.loads(cleaned)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
            if isinstance(val, dict) and "count" in val:
                return int(val["count"])
            if isinstance(val, list) and len(val) == 1 and isinstance(val[0], int):
                return val[0]
        except Exception:  # noqa: BLE001
            pass
        # Last bare integer in output
        nums = re.findall(r"(?<![0-9a-fx])\b(\d+)\b", cleaned)
        return int(nums[-1]) if nums else None

    # Set-valued kind: parse JSON array of hex addresses
    try:
        val = json.loads(cleaned)
        if isinstance(val, list):
            return val
        if isinstance(val, dict) and isinstance(val.get("answer"), list):
            return val["answer"]
    except Exception:  # noqa: BLE001
        pass
    arr_match = re.search(r"\[[^\]]*\]", cleaned, flags=re.DOTALL)
    if arr_match:
        try:
            val = json.loads(arr_match.group(0))
            if isinstance(val, list):
                return val
        except Exception:  # noqa: BLE001
            pass
    return None


def extract_export_usage(export_path: Path) -> dict[str, int]:
    """Sum token counts and agent steps from Devin ATIF export JSON."""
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
            for k in (
                "prompt_tokens",
                "completion_tokens",
                "input_tokens",
                "output_tokens",
                "cached_tokens",
            ):
                v = metrics.get(k)
                if isinstance(v, int):
                    tokens += v
            if tokens == 0 and isinstance(metrics.get("total_tokens"), int):
                tokens += metrics["total_tokens"]
    return {"tokens": tokens, "steps": steps}


def run_one(target: dict[str, Any], arm: str, out_dir: Path) -> dict[str, Any]:
    tid = str(target["id"])
    row_file = out_dir / "runs" / tid / f"{arm}.json"
    if row_file.is_file():
        return json.loads(row_file.read_text(encoding="utf-8"))

    wdir = Path(tempfile.mkdtemp(prefix=f"v8p-mm-{arm}-{tid}-"))
    t0 = time.monotonic()
    timed_out = False
    raw_out = ""
    usage = {"tokens": 0, "steps": 0}
    mcp_calls = 0

    try:
        src_bin = REPO / str(target["binary_path"])
        shutil.copyfile(src_bin, wdir / "model")
        (wdir / "model").chmod(0o755)

        if arm == "scaff8p_mcp":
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
                    f"PI_IDA_AUDIT={wdir}/audit.jsonl",
                    "--",
                    str(REPO / ".venv/bin/python"),
                    "-m",
                    "pi_ida.server",
                ],
                cwd=wdir,
                check=True,
                capture_output=True,
                text=True,
            )

        prompt_text = render_prompt(target, arm)
        pfile = wdir / "prompt.txt"
        pfile.write_text(prompt_text, encoding="utf-8")
        export_file = wdir / "export.json"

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
        if arm == "bare8p_bwrap":
            cmd.insert(2, "--sandbox")

        # Scrub repo paths from env
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("PWD", "OLDPWD")
        }
        try:
            proc = subprocess.run(
                cmd,
                cwd=wdir,
                env=clean_env,
                timeout=TIMEOUT_S,
                capture_output=True,
                text=True,
            )
            raw_out = proc.stdout or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            raw_out = (exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))

        usage = extract_export_usage(export_file)
        if (wdir / "audit.jsonl").is_file():
            mcp_calls = sum(
                1 for ln in (wdir / "audit.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()
            )
    finally:
        wall_s = round(time.monotonic() - t0, 2)
        shutil.rmtree(wdir, ignore_errors=True)

    pred = None if timed_out else parse_v8_prediction(raw_out, str(target["kind"]))
    graded = score.score_v8(pred, target)
    row = {
        "target_id": tid,
        "binary_path": target["binary_path"],
        "kind": target["kind"],
        "arm": arm,
        "model": MODEL_ID,
        "sandbox": "bwrap+seccomp" if arm == "bare8p_bwrap" else "mcp-stdio",
        "timed_out": timed_out,
        "prediction": pred,
        "exact": int(graded["exact"]),
        "jaccard": float(graded["jaccard"]),
        "wall_s": wall_s,
        "tokens": usage["tokens"],
        "steps": usage["steps"],
        "mcp_calls": mcp_calls,
        "raw_reply_tail": raw_out[-500:],
    }
    row_file.parent.mkdir(parents=True, exist_ok=True)
    row_file.write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    return row


def exact_mcnemar_two_sided(b: int, c: int) -> float:
    """Exact two-sided binomial McNemar p-value on discordant pairs (b, c)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2**n)
    return min(1.0, 2.0 * tail)


def median(vals: list[float]) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    m = len(s) // 2
    return float(s[m]) if len(s) % 2 == 1 else round((s[m - 1] + s[m]) / 2.0, 2)


def main() -> int:
    corpus_path = REPO / "eval" / "out" / "corpus_v8plus.json"
    corpus_bytes = corpus_path.read_bytes()
    corpus_sha = hashlib.sha256(corpus_bytes).hexdigest()
    corpus = json.loads(corpus_bytes.decode("utf-8"))
    panel = select_stratified_panel(corpus)

    out_dir = REPO / "eval" / "out" / "v13" / "v8plus_multimodel"
    out_dir.mkdir(parents=True, exist_ok=True)

    prereg = {
        "schema": "pi.eval.prereg/1",
        "study": "v8plus_multimodel_bwrap",
        "corpus_sha256": corpus_sha,
        "model": MODEL_ID,
        "harness": "devin-in-process",
        "arms": ["bare8p_bwrap", "scaff8p_mcp"],
        "n_targets": len(panel),
        "target_ids": [t["id"] for t in panel],
        "timeout_s": TIMEOUT_S,
        "concurrency": CONCURRENCY,
        "primary_endpoint": "ITT exact match (exact two-sided McNemar)",
    }
    prereg_file = out_dir / "PREREG_V8PLUS_MULTIMODEL.json"
    if not prereg_file.is_file():
        prereg_file.write_text(json.dumps(prereg, indent=2) + "\n", encoding="utf-8")

    results_by_arm: dict[str, dict[str, dict[str, Any]]] = {
        "bare8p_bwrap": {},
        "scaff8p_mcp": {},
    }
    for arm in ("scaff8p_mcp", "bare8p_bwrap"):
        print(f"=== Running {arm} ({len(panel)} targets, c={CONCURRENCY}) ===", flush=True)
        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            futs = {pool.submit(run_one, t, arm, out_dir): t["id"] for t in panel}
            for fut in as_completed(futs):
                row = fut.result()
                results_by_arm[arm][row["target_id"]] = row
                print(
                    f"  [{arm}] {row['target_id']:28s} exact={row['exact']} "
                    f"jaccard={row['jaccard']:.3f} wall={row['wall_s']:5.1f}s "
                    f"timeout={row['timed_out']}",
                    flush=True,
                )

    tids = [t["id"] for t in panel]
    bare_exact = sum(results_by_arm["bare8p_bwrap"][tid]["exact"] for tid in tids)
    scaff_exact = sum(results_by_arm["scaff8p_mcp"][tid]["exact"] for tid in tids)
    wins = sum(
        1
        for tid in tids
        if results_by_arm["scaff8p_mcp"][tid]["exact"] == 1
        and results_by_arm["bare8p_bwrap"][tid]["exact"] == 0
    )
    losses = sum(
        1
        for tid in tids
        if results_by_arm["scaff8p_mcp"][tid]["exact"] == 0
        and results_by_arm["bare8p_bwrap"][tid]["exact"] == 1
    )
    p_val = exact_mcnemar_two_sided(wins, losses)

    summary = {
        "study": "v8plus_multimodel_bwrap",
        "model": MODEL_ID,
        "corpus_sha256": corpus_sha,
        "n": len(tids),
        "bare8p_bwrap": {
            "exact_count": bare_exact,
            "exact_rate": round(bare_exact / len(tids), 4),
            "mean_jaccard": round(
                sum(results_by_arm["bare8p_bwrap"][tid]["jaccard"] for tid in tids) / len(tids), 4
            ),
            "median_wall_s": median([results_by_arm["bare8p_bwrap"][tid]["wall_s"] for tid in tids]),
            "median_tokens": int(
                median([float(results_by_arm["bare8p_bwrap"][tid]["tokens"]) for tid in tids])
            ),
            "timeouts": sum(1 for tid in tids if results_by_arm["bare8p_bwrap"][tid]["timed_out"]),
        },
        "scaff8p_mcp": {
            "exact_count": scaff_exact,
            "exact_rate": round(scaff_exact / len(tids), 4),
            "mean_jaccard": round(
                sum(results_by_arm["scaff8p_mcp"][tid]["jaccard"] for tid in tids) / len(tids), 4
            ),
            "median_wall_s": median([results_by_arm["scaff8p_mcp"][tid]["wall_s"] for tid in tids]),
            "median_tokens": int(
                median([float(results_by_arm["scaff8p_mcp"][tid]["tokens"]) for tid in tids])
            ),
            "timeouts": sum(1 for tid in tids if results_by_arm["scaff8p_mcp"][tid]["timed_out"]),
        },
        "paired": {
            "scaff_wins": wins,
            "bare_wins": losses,
            "ties": len(tids) - wins - losses,
            "exact_mcnemar_p": round(p_val, 6),
        },
        "per_target": [
            {
                "id": tid,
                "kind": results_by_arm["scaff8p_mcp"][tid]["kind"],
                "bare_exact": results_by_arm["bare8p_bwrap"][tid]["exact"],
                "scaff_exact": results_by_arm["scaff8p_mcp"][tid]["exact"],
                "bare_jaccard": results_by_arm["bare8p_bwrap"][tid]["jaccard"],
                "scaff_jaccard": results_by_arm["scaff8p_mcp"][tid]["jaccard"],
                "bare_wall_s": results_by_arm["bare8p_bwrap"][tid]["wall_s"],
                "scaff_wall_s": results_by_arm["scaff8p_mcp"][tid]["wall_s"],
            }
            for tid in tids
        ],
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("=== SUMMARY ===")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
