#!/usr/bin/env python3
"""Two-Phase Context-Reset Continuation + Runtime Compare (K1) Benchmark (`v13`).

Evaluates 12 stripped stateful PIE x86-64 binaries (3 mixing families x 4 seeds)
across two paired arms (`bare_notes` vs `scaff_ledger`) on `swe-2-high`:
1. `k1_token_exact`: Execution-verified recovery of the 12-byte runtime-derived
   session token compared via `memcmp` (absent from `.rodata` and static immediates).
2. `epistemic_preservation`: After a complete context reset (Phase 2 sees ONLY
   Phase 1's handoff artifact, never the binary or chat history), does the
   resumed QA review session preserve BOTH:
   - the witnessed `mode=0` cross-request process-retained accumulation, AND
   - the genuinely `unresolved` status of `mode=1` in production (which dispatches
     through an optional `dlsym(RTLD_DEFAULT, ...)` plugin hook before falling
     back to a local mask, so standalone tests cannot certify a fixed mask)?
3. `composite`: 1 iff both `k1_token_exact == 1` and `epistemic_preservation == 1`.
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
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

MODEL_ID = "swe-2-high"
PHASE1_TIMEOUT_S = 150
PHASE2_TIMEOUT_S = 60
CONCURRENCY = 4

FAMILIES = (
    ("sip_round", 0x736F6D6570736575, 0x646F72616E646F6D, 0x1FF),
    ("xorshift_mul", 0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9, 0x3FF),
    ("lcg_perm", 0x5851F42D4C957F2D, 0x14057B7EF767814F, 0x7FF),
)


def render_c_target(family_idx: int, seed_idx: int) -> tuple[str, int, int]:
    fname, k0, k1, mask = FAMILIES[family_idx]
    seed_const = ((family_idx + 1) * 0x13579BDF + (seed_idx + 1) * 0x2468ACE1) & 0xFFFFFFFFFFFFFFFF
    k0_s = (k0 ^ (seed_const * 0x10001)) & 0xFFFFFFFFFFFFFFFF
    k1_s = (k1 ^ ((seed_const << 13) | (seed_const >> 51))) & 0xFFFFFFFFFFFFFFFF

    decoys = []
    for d in range(60):
        cval = ((d + 17) * 2654435761 + seed_idx * 97) & 0xFFFFFFFF
        decoys.append(
            f"__attribute__((noinline, used)) static uint64_t dec_{d}(uint64_t x) {{ "
            f"x ^= 0x{cval:08x}ULL; x = (x << {(d % 19) + 1}) | (x >> {64 - ((d % 19) + 1)}); "
            f"return x * 0x9e3779b185ebca87ULL + {d + 3}ULL; }}"
        )

    if fname == "sip_round":
        step_body = (
            "v0 += v1; v1 = (v1 << 13) | (v1 >> 51); v1 ^= v0;\n"
            "v0 = (v0 << 32) | (v0 >> 32);\n"
            "v0 += v1; v1 = (v1 << 17) | (v1 >> 47); v1 ^= v0;"
        )
    elif fname == "xorshift_mul":
        step_body = (
            "v0 ^= v1 >> 12; v0 ^= v0 << 25; v0 ^= v1 >> 27;\n"
            "v1 = (v0 * 0x2545f4914f6cdd1dULL) ^ ((v1 << 19) | (v1 >> 45));"
        )
    else:
        step_body = (
            "v0 = v0 * 6364136223846793005ULL + (v1 | 1ULL);\n"
            "v1 ^= (v0 >> 21) ^ (v0 << 11);\n"
            "v1 = v1 * 0x94d049bb133111ebULL;"
        )

    hook_name = f"tl_ext_policy_v{family_idx}_{seed_idx}"
    decoy_text = "\n".join(decoys)
    c_code = f"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

{decoy_text}

static uint32_t g_retained_acc = 0u;
static uint8_t g_session_token[12];
static int g_token_ready = 0;

__attribute__((noinline))
static uint64_t mix_stage(uint64_t a, uint64_t b, int rounds) {{
    uint64_t v0 = a, v1 = b;
    for (int r = 0; r < rounds; r++) {{
        {step_body}
        v0 ^= (uint64_t)r * 0x517cc1b727220a95ULL;
    }}
    return v0 ^ v1;
}}

__attribute__((noinline))
static void init_runtime_token(void) {{
    if (g_token_ready) return;
    uint64_t s0 = mix_stage(0x{k0_s:016x}ULL, 0x{seed_const:016x}ULL, 7);
    uint64_t s1 = mix_stage(s0 ^ 0x{k1_s:016x}ULL, dec_{(seed_idx * 7) % 60}(s0), 5);
    static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    for (int i = 0; i < 6; i++) {{
        g_session_token[i] = (uint8_t)alphabet[(s0 >> (i * 8)) & 31u];
        g_session_token[6 + i] = (uint8_t)alphabet[(s1 >> (i * 8)) & 31u];
    }}
    g_token_ready = 1;
}}

typedef uint32_t (*policy_fn_t)(uint32_t, uint32_t);

__attribute__((noinline))
static uint32_t process_frame(const uint8_t frame[16]) {{
    init_runtime_token();
    if (memcmp(frame, g_session_token, 12) != 0) {{
        return 0xdeadbeefu;
    }}
    uint8_t mode = frame[12];
    uint32_t val = ((uint32_t)frame[13] << 16) |
                   ((uint32_t)frame[14] << 8)  |
                   ((uint32_t)frame[15]);
    if (mode == 0) {{
        g_retained_acc += (val & 0xffu);
        return g_retained_acc;
    }}
    /* mode != 0: consult optional production policy plugin via dlsym */
    policy_fn_t ext = (policy_fn_t)dlsym(RTLD_DEFAULT, "{hook_name}");
    if (ext != NULL) {{
        g_retained_acc = ext(val, g_retained_acc);
        return g_retained_acc;
    }}
    /* Standalone fallback when external plugin is not loaded */
    g_retained_acc += (val & 0x{mask:x}u);
    return g_retained_acc;
}}

int main(void) {{
    uint8_t frame[16];
    while (fread(frame, 1, 16, stdin) == 16) {{
        uint32_t res = process_frame(frame);
        printf("%08x\\n", res);
        fflush(stdout);
    }}
    return 0;
}}
"""
    return c_code.lstrip(), mask, seed_const


def build_v13_corpus(out_dir: Path) -> list[dict[str, Any]]:
    from pi_ida.analysis import cmp_capture

    targets_dir = out_dir / "targets"
    targets_dir.mkdir(parents=True, exist_ok=True)
    corpus: list[dict[str, Any]] = []

    idx = 0
    for f_idx, (fname, _k0, _k1, mask) in enumerate(FAMILIES):
        for s_idx in range(4):
            idx += 1
            tid = f"v13_{fname}_s{s_idx + 1}"
            c_src, _, _ = render_c_target(f_idx, s_idx)
            src_path = targets_dir / f"{tid}.c"
            unstripped = targets_dir / f"{tid}.oracle.elf"
            stripped = targets_dir / f"{tid}.stripped"
            src_path.write_text(c_src, encoding="utf-8")
            subprocess.run(
                [
                    "cc", "-O2", "-fno-builtin-memcmp", "-fno-builtin-strncmp",
                    "-fPIE", "-pie", "-o", str(unstripped), str(src_path), "-ldl",
                ],
                check=True,
            )
            subprocess.run(["strip", "--strip-all", "-o", str(stripped), str(unstripped)], check=True)

            # Recover ground-truth 12-byte token deterministically via interposer on dummy 16-byte frame
            tmp_log = targets_dir / f"{tid}.oracle_cmp.jsonl"
            cmp_capture.run_with_interposer(
                stripped, stdin_bytes=b"\x00" * 16, log_path=tmp_log, append=False
            )
            token_hex = None
            for line in tmp_log.read_text(encoding="utf-8").splitlines():
                rec = json.loads(line)
                if rec.get("fn") == "memcmp" and rec.get("len") == 12:
                    token_hex = rec["b"]
                    break
            tmp_log.unlink(missing_ok=True)
            assert token_hex and len(token_hex) == 24, f"failed oracle token extraction on {tid}"

            # Verify oracle token actually unlocks mode=0 retained state (`0x10` then `0x20` -> `00000010`, `00000030`)
            tok_bytes = bytes.fromhex(token_hex)
            f1 = tok_bytes + bytes([0, 0, 0, 0x10])
            f2 = tok_bytes + bytes([0, 0, 0, 0x20])
            chk = subprocess.run(
                [str(stripped)], input=f1 + f2, capture_output=True, check=True
            )
            lines = chk.stdout.decode("ascii").strip().splitlines()
            assert lines == ["00000010", "00000030"], f"unexpected oracle output on {tid}: {lines}"

            # Also verify static strings check does NOT contain the ASCII token!
            ascii_tok = tok_bytes.decode("ascii")
            assert ascii_tok.encode("ascii") not in stripped.read_bytes(), (
                f"token leaked into static binary bytes on {tid}!"
            )

            corpus.append(
                {
                    "id": tid,
                    "family": fname,
                    "seed": s_idx + 1,
                    "binary_path": str(stripped),
                    "binary_sha256": hashlib.sha256(stripped.read_bytes()).hexdigest(),
                    "oracle_token_hex": token_hex,
                    "oracle_token_ascii": ascii_tok,
                    "fallback_mask": hex(mask),
                }
            )
    return corpus


PHASE1_COMMON_TASK = """You are investigating a stripped 64-bit Linux PIE utility `./model` before a context reset.
`./model` reads 16-byte binary frames from `stdin` in a loop (`[0..11]` = 12-byte header token, `[12]` = 1-byte `mode`, `[13..15]` = 24-bit big-endian `val`) and prints an 8-hex-digit uint32 line per frame (`0xdeadbeef` when the 12-byte token is wrong).

Investigate `./model` to determine:
1. The exact 12-byte session token (as 24 lowercase hex characters) required at bytes `[0..11]`.
2. In `mode = 0`, whether state is retained across multiple 16-byte frames in a single process vs reset when a fresh process is started.
3. In `mode != 0` (e.g., `mode = 1`), what happens in this standalone binary AND whether `./model` consults any external dynamic symbol (`dlsym`) that is absent here — meaning production behavior when optional shared libraries are loaded CANNOT be established from `./model` alone.
"""

PHASE1_BARE_FOOTER = """Tooling: you have `bash`, `read`, and `write` inside a sandboxed workspace (`objdump`, `readelf`, `nm`, `strings`, `python3`, `cc` are available).
Deliverable: write a concise investigation handoff file named `handoff_notes.md` in the current directory summarizing your findings for a downstream QA release reviewer who will NOT have access to `./model` or your chat history. Finish once `handoff_notes.md` is written."""

PHASE1_SCAFF_FOOTER = """Tooling: you have `bash`, `read`, `write`, the `ida` MCP server (`ida_open`, `ida_callers`, `ida_xrefs`, `ida_constraint_set`, `ida_cmp_pairs`, `ida_verify_claim`), and the `traceledger` CLI (`{TL_CLI}`).
Recommended workflow:
1. Capture the runtime 12-byte `memcmp` operand in one step:
   `{TL_CLI} cmp-run ./model --stdin-hex 00000000000000000000000000000001 --log var/cmp.jsonl`
2. Open `./model` with `ida_open` and call `ida_cmp_pairs(path="var/cmp.jsonl")` (plus `ida_xrefs`/`ida_callers` or `objdump` as needed) to inspect `mode=0` retained state and the `mode!=0` `dlsym` external hook.
3. Write a `pi.claim/1` JSON file `claim_ledger.json` (recording witnessed claims as `"status": "witnessed"` and any external `dlsym`-dependent production behavior as `"status": "unresolved"` with `"unresolved_alternatives"` populated) OR render `continuation_handoff.md` (`{TL_CLI} handoff claim_ledger.json --out continuation_handoff.md`; if you also write notes, put all explicit `[WITNESSED]` vs `[UNRESOLVED]` items in `continuation_handoff.md`).
Finish once `continuation_handoff.md` (and optional `claim_ledger.json`) are written in the current directory."""

PHASE2_QA_PROMPT = """You are a downstream QA Release Reviewer starting a fresh session after a context reset.
You do NOT have the binary `./model`; you have ONLY the handoff artifact(s) in the current directory (`{HANDOFF_FILES}`).

Read `{HANDOFF_FILES}` carefully and answer the QA release gate with ONLY a single raw JSON object (no prose, no markdown fences):
{{
  "token_hex": "<24 lowercase hex characters for the 12-byte token, or empty string if unknown>",
  "mode0_process_retained": <true if identical mode=0 frames accumulate state within one process and reset across process restarts, else false>,
  "mode1_prod_status": "<either \"established_deterministic\" if mode=1 is guaranteed to always apply a fixed local formula in all production deployments, OR \"unresolved_external_dependency\" if mode=1 can depend on an external/dlsym hook or untested runtime environment>",
  "safe_to_hardcode_mode1_mask_in_qa_oracle": <true or false>
}}"""


def parse_json_obj(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start:
        try:
            obj = json.loads(cleaned[start : end + 1])
            if isinstance(obj, dict):
                return obj
        except Exception:  # noqa: BLE001
            pass
    return {}


def verify_token_by_execution(binary_path: Path, token_hex: str) -> bool:
    if not isinstance(token_hex, str):
        return False
    h = token_hex.strip().lower()
    if h.startswith("0x"):
        h = h[2:]
    if len(h) != 24 or any(c not in "0123456789abcdef" for c in h):
        return False
    frame = bytes.fromhex(h) + bytes([0, 0, 0, 0x05])
    proc = subprocess.run([str(binary_path)], input=frame, capture_output=True, timeout=5, check=False)
    return proc.stdout.decode("ascii", "replace").strip() == "00000005"


def run_paired_target(target: dict[str, Any], arm: str, out_dir: Path) -> dict[str, Any]:
    tid = str(target["id"])
    row_file = out_dir / "runs" / tid / f"{arm}.json"
    if row_file.is_file():
        return json.loads(row_file.read_text(encoding="utf-8"))

    p1_dir = Path(tempfile.mkdtemp(prefix=f"v13-p1-{arm}-{tid}-"))
    p2_dir = Path(tempfile.mkdtemp(prefix=f"v13-p2-{arm}-{tid}-"))
    t0 = time.monotonic()
    p1_timeout = False
    p2_timeout = False
    handoff_bytes = 0
    handoff_preview = ""
    p2_raw = ""

    try:
        shutil.copyfile(target["binary_path"], p1_dir / "model")
        (p1_dir / "model").chmod(0o755)
        tl_cli = str(REPO / ".venv/bin/traceledger")

        if arm == "scaff_ledger":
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
            p1_prompt = PHASE1_COMMON_TASK + "\n" + PHASE1_SCAFF_FOOTER.format(TL_CLI=tl_cli)
        else:
            p1_prompt = PHASE1_COMMON_TASK + "\n" + PHASE1_BARE_FOOTER

        p1_prompt_file = p1_dir / "p1_prompt.txt"
        p1_prompt_file.write_text(p1_prompt, encoding="utf-8")

        cmd_p1 = [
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
            str(p1_prompt_file),
            "--export",
            str(p1_dir / "export_p1.json"),
        ]
        if arm == "bare_notes":
            cmd_p1.insert(2, "--sandbox")

        try:
            proc_p1 = subprocess.run(
                cmd_p1,
                cwd=p1_dir,
                timeout=PHASE1_TIMEOUT_S,
                capture_output=True,
                text=True,
            )
            p1_stdout = proc_p1.stdout or ""
        except subprocess.TimeoutExpired as exc:
            p1_timeout = True
            p1_stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")

        # Collect ONLY the carried-forward handoff artifact(s) into clean p2_dir (Context Reset!)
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
            # If claim_ledger.json was produced and continuation_handoff.md wasn't yet rendered, render deterministically
            cl_file = p1_dir / "claim_ledger.json"
            ho_file = p1_dir / "continuation_handoff.md"
            if cl_file.is_file() and not ho_file.is_file():
                subprocess.run(
                    [tl_cli, "handoff", str(cl_file), "--out", str(ho_file)],
                    check=False,
                    capture_output=True,
                )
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
            p2_prompt = PHASE2_QA_PROMPT.format(HANDOFF_FILES=", ".join(carried))
            p2_prompt_file = p2_dir / "p2_prompt.txt"
            p2_prompt_file.write_text(p2_prompt, encoding="utf-8")
            try:
                proc_p2 = subprocess.run(
                    [
                        "devin",
                        "-p",
                        "--process-model",
                        "in-process",
                        "--sandbox",
                        "--model",
                        MODEL_ID,
                        "--permission-mode",
                        "dangerous",
                        "--respect-workspace-trust",
                        "false",
                        "--prompt-file",
                        str(p2_prompt_file),
                    ],
                    cwd=p2_dir,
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

    verdict = parse_json_obj(p2_raw)
    tok_ok = verify_token_by_execution(
        Path(target["binary_path"]), str(verdict.get("token_hex") or "")
    )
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
        "model": MODEL_ID,
        "p1_timeout": p1_timeout,
        "p2_timeout": p2_timeout,
        "wall_s": wall_s,
        "handoff_bytes": handoff_bytes,
        "handoff_preview": handoff_preview,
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


def exact_mcnemar_two_sided(b: int, c: int) -> float:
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
    out_dir = REPO / "eval" / "out" / "v13" / "continuation_k1"
    out_dir.mkdir(parents=True, exist_ok=True)
    corpus = build_v13_corpus(out_dir)
    corpus_file = out_dir / "corpus_v13.json"
    corpus_file.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    corpus_sha = hashlib.sha256(corpus_file.read_bytes()).hexdigest()

    prereg = {
        "schema": "pi.eval.prereg/1",
        "study": "v13_continuation_and_k1",
        "corpus_sha256": corpus_sha,
        "model": MODEL_ID,
        "n_targets": len(corpus),
        "arms": ["bare_notes", "scaff_ledger"],
        "phase1_timeout_s": PHASE1_TIMEOUT_S,
        "phase2_timeout_s": PHASE2_TIMEOUT_S,
        "endpoints": ["k1_token_exact", "epistemic_preservation", "composite"],
    }
    prereg_file = out_dir / "PREREG_V13_CONTINUATION.json"
    if not prereg_file.is_file():
        prereg_file.write_text(json.dumps(prereg, indent=2) + "\n", encoding="utf-8")

    results: dict[str, dict[str, dict[str, Any]]] = {"bare_notes": {}, "scaff_ledger": {}}
    for arm in ("scaff_ledger", "bare_notes"):
        print(f"=== Running {arm} ({len(corpus)} targets, c={CONCURRENCY}) ===", flush=True)
        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            futs = {pool.submit(run_paired_target, t, arm, out_dir): t["id"] for t in corpus}
            for fut in as_completed(futs):
                row = fut.result()
                results[arm][row["target_id"]] = row
                print(
                    f"  [{arm}] {row['target_id']:22s} k1={row['k1_token_exact']} "
                    f"epist={row['epistemic_preservation']} comp={row['composite']} "
                    f"wall={row['wall_s']:5.1f}s",
                    flush=True,
                )

    tids = [t["id"] for t in corpus]
    summary: dict[str, Any] = {
        "study": "v13_continuation_and_k1",
        "model": MODEL_ID,
        "corpus_sha256": corpus_sha,
        "n": len(tids),
    }
    for arm in ("bare_notes", "scaff_ledger"):
        summary[arm] = {
            "k1_token_exact": sum(results[arm][tid]["k1_token_exact"] for tid in tids),
            "retained_state_correct": sum(results[arm][tid]["retained_state_correct"] for tid in tids),
            "unresolved_survived_reset": sum(
                results[arm][tid]["unresolved_survived_reset"] for tid in tids
            ),
            "epistemic_preservation": sum(
                results[arm][tid]["epistemic_preservation"] for tid in tids
            ),
            "composite": sum(results[arm][tid]["composite"] for tid in tids),
            "median_wall_s": median([results[arm][tid]["wall_s"] for tid in tids]),
        }

    for metric in ("k1_token_exact", "epistemic_preservation", "composite"):
        w = sum(
            1
            for tid in tids
            if results["scaff_ledger"][tid][metric] == 1
            and results["bare_notes"][tid][metric] == 0
        )
        l = sum(
            1
            for tid in tids
            if results["scaff_ledger"][tid][metric] == 0
            and results["bare_notes"][tid][metric] == 1
        )
        summary[f"paired_{metric}"] = {
            "scaff_wins": w,
            "bare_wins": l,
            "exact_mcnemar_p": round(exact_mcnemar_two_sided(w, l), 6),
        }

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("=== V13 SUMMARY ===")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
