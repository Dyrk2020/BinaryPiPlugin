#!/usr/bin/env python3
"""Unified controlled-variable evaluation harness for BPP (BinaryPiPlugin) on Pi CLI.

Standardizes all controlled experiments onto:
  - Single Agent Host: ``pi --print --mode json --no-session`` (Pi coding agent)
  - Symmetric OS-level Linux ``bwrap`` sandboxing on EVERY arm (bare, BPP, official IDA MCP):
      * Read-only root filesystem (``--ro-bind / /``)
      * Ground-truth corpus & target directories masked with ``--tmpfs`` (zero leakage)
      * Isolated per-run writable workspace, ``/tmp``, and ``PI_CODING_AGENT_DIR``
  - Two non-SWE cross-family model presets:
      * ``deepseek-v4.1-flash`` -> ``commandcode/deepseek/deepseek-v4.1-flash``
      * ``opus-5.5``            -> auto-detected ``*opus*5*5*`` from ``pi --list-models``
                                   (or ``$PI_OPUS_MODEL`` / ``anthropic/claude-opus-5-5``)
  - Hard-enforced tool allowlists & ablation denylists via ``pi --tools`` / ``--exclude-tools``
  - Explicit Cold IDB isolation (fresh ``PI_IDA_IDB_DIR`` per run by default)
  - Live JSONL stream parser (``message_end`` / ``turn_end`` / ``message_update``) capturing
    exact ``uncached_input``, ``cache_read``, ``output``, ``reasoning``, ``total_tokens``,
    and USD cost even when a run is killed by wall-clock timeout or turn cap.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import threading
import time
from typing import Any

REPO = Path(__file__).resolve().parents[1]
DEFAULT_PI_BIN = os.environ.get("PI_BIN", "pi")
DEFAULT_IDADIR = os.environ.get("IDADIR", "/opt/ida-pro-9.4")
DEFAULT_OFFICIAL_IDA_MCP = Path(
    os.environ.get("OFFICIAL_IDA_MCP_BIN", "/tmp/hexrays-ida-mcp/.venv/bin/ida-mcp")
)
DEFAULT_MAX_TURNS = int(os.environ.get("PI_EVAL_MAX_TURNS", "40"))

# Canonical model registry for Pi CLI (all legacy swe-* models excluded).
MODEL_PRESETS: dict[str, dict[str, Any]] = {
    "deepseek-v4.1-flash": {
        "default_uid": "commandcode/deepseek/deepseek-v4.1-flash",
        "autodetect_regex": r"^(commandcode/deepseek/deepseek-v4\.1-flash|deepseek/deepseek-flash)$",
        "label": "DeepSeek V4.1 Flash",
        "family": "DeepSeek (open-weights reasoning)",
        "price_in_1m": 0.30,
        "price_cached_1m": 0.01,
        "price_out_1m": 1.20,
    },
    "opus-5.5": {
        "default_uid": os.environ.get("PI_OPUS_MODEL", "anthropic/claude-opus-5-5"),
        "autodetect_regex": r"opus[-_.]?5[-_.]?5",
        "label": "Claude Opus 5.5",
        "family": "Anthropic Claude (frontier flagship)",
        "price_in_1m": 4.00,
        "price_cached_1m": 0.20,
        "price_out_1m": 20.00,
    },
}


def list_pi_models(pi_bin: str = DEFAULT_PI_BIN) -> list[str]:
    """Return ``<provider>/<model>`` identifiers currently configured in ``pi --list-models``."""
    if not shutil.which(pi_bin):
        return []
    try:
        proc = subprocess.run(
            [pi_bin, "--list-models"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except Exception:  # noqa: BLE001
        return []
    models: list[str] = []
    for ln in (proc.stdout or "").splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[0].lower() != "provider":
            models.append(f"{parts[0]}/{parts[1]}")
    return models


def resolve_model(
    model_arg: str,
    *,
    allow_legacy_swe: bool = False,
    pi_bin: str = DEFAULT_PI_BIN,
) -> tuple[str, str, str, dict[str, float]]:
    """Return ``(alias, pi_model_uid, human_label, pricing_dict)`` and enforce no-SWE policy."""
    key = model_arg.strip()
    configured = list_pi_models(pi_bin)

    if key in MODEL_PRESETS:
        spec = MODEL_PRESETS[key]
        uid = str(spec["default_uid"])
        if uid not in configured:
            rx = re.compile(str(spec["autodetect_regex"]), re.IGNORECASE)
            for cand in configured:
                if rx.search(cand):
                    uid = cand
                    break
        pricing = {
            "price_in_1m": float(spec["price_in_1m"]),
            "price_cached_1m": float(spec["price_cached_1m"]),
            "price_out_1m": float(spec["price_out_1m"]),
        }
        return key, uid, str(spec["label"]), pricing

    low = key.lower()
    if not allow_legacy_swe and (low.startswith("swe") or "/swe-" in low or "swe-2" in low or "swe-1" in low):
        raise ValueError(
            f"SWE model '{key}' is excluded from the standardized Pi evaluation protocol. "
            f"Use one of {sorted(MODEL_PRESETS)} or a valid Pi '<provider>/<model>' ID."
        )
    is_opus = "opus" in low
    pricing = (
        {"price_in_1m": 4.00, "price_cached_1m": 0.20, "price_out_1m": 20.00}
        if is_opus
        else {"price_in_1m": 0.30, "price_cached_1m": 0.01, "price_out_1m": 1.20}
    )
    safe_alias = "".join(c if c.isalnum() or c in "._-" else "_" for c in key)
    return safe_alias, key, key, pricing


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_arm_prerequisites(
    arms: list[str],
    *,
    model_uid: str,
    ida_arms: set[str],
    official_ida_arms: set[str],
    idadir: str = DEFAULT_IDADIR,
    official_ida_bin: Path = DEFAULT_OFFICIAL_IDA_MCP,
    pi_bin: str = DEFAULT_PI_BIN,
    require_live_model: bool = True,
) -> dict[str, Any]:
    """Validate Pi CLI, symmetric bwrap, model availability, and arm-specific IDA dependencies."""
    needs_ida = any(a in ida_arms for a in arms)
    needs_official = any(a in official_ida_arms for a in arms)
    configured_models = list_pi_models(pi_bin)
    model_ready = (model_uid in configured_models) or any(
        m.endswith("/" + model_uid) for m in configured_models
    )

    checks: dict[str, Any] = {
        "pi": shutil.which(pi_bin),
        "bwrap": shutil.which("bwrap"),
        "pi_agent_config_exists": (Path.home() / ".pi" / "agent").is_dir(),
        "model_uid": model_uid,
        "model_ready_in_pi": model_ready,
        "pi_configured_models": configured_models,
        "needs_ida": needs_ida,
        "needs_official_ida_mcp": needs_official,
        "idadir": idadir,
        "idalib_python_exists": (Path(idadir) / "idalib" / "python").is_dir(),
        "official_ida_mcp_exists": official_ida_bin.is_file(),
        "warnings": [],
        "errors": [],
    }
    if require_live_model and not checks["pi"]:
        checks["errors"].append(f"Missing `{pi_bin}` CLI in PATH.")
    if not checks["bwrap"]:
        checks["errors"].append("Missing `bwrap` (bubblewrap) in PATH for symmetric sandboxing.")
    if require_live_model and not model_ready:
        msg = (
            f"Model '{model_uid}' is not yet configured in `pi --list-models` "
            f"(available: {configured_models}). Add provider via `pi auth` or pass `--model <provider/id>`."
        )
        checks["warnings"].append(msg)
        checks["errors"].append(msg)
    if needs_ida and not checks["idalib_python_exists"]:
        checks["errors"].append(
            f"Selected arm(s) require headless IDA Pro idalib, not found under {idadir}/idalib/python."
        )
    if needs_official and not checks["official_ida_mcp_exists"]:
        checks["errors"].append(
            f"Selected arm(s) require official Hex-Rays IDA MCP binary at {official_ida_bin}."
        )
    return checks


def build_bpp_mcp_spec(
    work_dir: Path,
    *,
    idb_dir: Path | None,
    audit_path: Path,
    idadir: str = DEFAULT_IDADIR,
) -> dict[str, Any]:
    """Build Pi ``mcp.json`` server definition for BPP (``pi_ida.server``)."""
    env: dict[str, str] = {
        "IDADIR": idadir,
        "PYTHONPATH": f"{REPO / 'server'}:{idadir}/idalib/python",
        "PI_IDA_AUDIT": str(audit_path),
    }
    if idb_dir is not None:
        idb_dir.mkdir(parents=True, exist_ok=True)
        lock_dir = work_dir / ".cold_idb_locks"
        lock_dir.mkdir(parents=True, exist_ok=True)
        env["PI_IDA_IDB_DIR"] = str(idb_dir)
        env["PI_IDA_LOCK_DIR"] = str(lock_dir)
    return {
        "mcpServers": {
            "ida": {
                "command": str(REPO / ".venv" / "bin" / "python"),
                "args": ["-m", "pi_ida.server"],
                "cwd": str(work_dir),
                "env": env,
                "exposure": "direct",
            }
        }
    }


def build_official_ida_mcp_spec(
    work_dir: Path,
    *,
    official_bin: Path = DEFAULT_OFFICIAL_IDA_MCP,
    idadir: str = DEFAULT_IDADIR,
    agent_tag: str = "bpp-pi-eval-official",
) -> dict[str, Any]:
    """Build Pi ``mcp.json`` server definition for Official Hex-Rays IDA MCP."""
    return {
        "mcpServers": {
            "official_ida": {
                "command": str(official_bin),
                "args": ["stdio", f"--agent={agent_tag}"],
                "cwd": str(work_dir),
                "env": {
                    "IDADIR": idadir,
                    "IDA_NEXUS_IDALIB_ONLY": "1",
                    "PYTHONPATH": f"{idadir}/idalib/python",
                },
                "exposure": "direct",
            }
        }
    }


def _usage_dict(u: Any) -> dict[str, float]:
    if not isinstance(u, dict):
        return {
            "input": 0,
            "cache_read": 0,
            "cache_write": 0,
            "output": 0,
            "reasoning": 0,
            "total": 0,
            "cost_usd": 0.0,
        }
    inp = int(u.get("input") or 0)
    cr = int(u.get("cacheRead") or 0)
    cw = int(u.get("cacheWrite") or 0)
    out = int(u.get("output") or 0)
    reas = int(u.get("reasoning") or 0)
    tot = int(u.get("totalTokens") or (inp + cr + cw + out))
    cost_obj = u.get("cost")
    cost_usd = float(cost_obj.get("total") or 0.0) if isinstance(cost_obj, dict) else 0.0
    return {
        "input": inp,
        "cache_read": cr,
        "cache_write": cw,
        "output": out,
        "reasoning": reas,
        "total": tot,
        "cost_usd": cost_usd,
    }


def parse_pi_jsonl(lines: list[str], pricing: dict[str, float]) -> dict[str, Any]:
    """Extract assistant reply, streaming-safe token breakdown, steps, and USD cost from ``pi --mode json``."""
    inp = cr = cw = out = reas = total = 0
    inflight: dict[str, float] | None = None
    provider_cost = 0.0
    turns = 0
    tool_calls = 0
    texts: list[str] = []
    observed_model = "unknown"
    provider_error: str | None = None

    for raw in lines:
        s = raw.strip()
        if not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        kind = ev.get("type")
        if kind == "tool_execution_start":
            tool_calls += 1
        elif kind == "message_start":
            msg = ev.get("message") or {}
            if msg.get("role") == "assistant":
                inflight = _usage_dict(msg.get("usage"))
        elif kind == "message_update":
            if ev.get("usage"):
                inflight = _usage_dict(ev.get("usage"))
        elif kind == "message_end":
            msg = ev.get("message") or {}
            if msg.get("role") != "assistant":
                continue
            turns += 1
            if msg.get("model"):
                prov = msg.get("provider")
                observed_model = f"{prov}/{msg['model']}" if prov else str(msg["model"])
            u = _usage_dict(msg.get("usage"))
            inp += int(u["input"])
            cr += int(u["cache_read"])
            cw += int(u["cache_write"])
            out += int(u["output"])
            reas += int(u["reasoning"])
            total += int(u["total"])
            provider_cost += float(u["cost_usd"])
            inflight = None

            if msg.get("stopReason") == "error":
                detail = msg.get("errorMessage")
                if isinstance(detail, str) and detail.strip():
                    provider_error = detail.strip()[:300]
            pieces = [
                blk.get("text", "")
                for blk in (msg.get("content") or [])
                if isinstance(blk, dict) and blk.get("type") == "text"
            ]
            non_empty = [p for p in pieces if p]
            if non_empty:
                texts = non_empty
        elif kind == "agent_end":
            inflight = None

    metrics_source = "pi_message_end"
    if inflight and int(inflight["total"]) > 0:
        inp += int(inflight["input"])
        cr += int(inflight["cache_read"])
        cw += int(inflight["cache_write"])
        out += int(inflight["output"])
        reas += int(inflight["reasoning"])
        total += int(inflight["total"])
        provider_cost += float(inflight["cost_usd"])
        turns += 1
        metrics_source = "pi_inflight_fallback"
    elif turns == 0:
        metrics_source = "empty"

    est_cost = (
        (inp + cw) * pricing["price_in_1m"]
        + cr * pricing["price_cached_1m"]
        + out * pricing["price_out_1m"]
    ) / 1_000_000.0

    return {
        "final_text": "\n".join(texts),
        "model_name": observed_model,
        "prompt_tokens": inp + cr + cw,
        "uncached_input_tokens": inp + cw,
        "cached_tokens": cr,
        "completion_tokens": out,
        "reasoning_tokens": reas,
        "total_tokens": total,
        "steps": turns,
        "tool_calls": tool_calls,
        "provider_cost_usd": round(provider_cost, 6),
        "estimated_cost_usd": round(est_cost, 6),
        "provider_error": provider_error,
        "metrics_source": metrics_source,
    }


def run_pi_turn(
    *,
    work_dir: Path,
    prompt_text: str,
    model_uid: str,
    pricing: dict[str, float],
    timeout_s: int,
    tools_allow: str,
    mcp_spec: dict[str, Any] | None = None,
    tools_exclude: str | None = None,
    extension_paths: list[Path] | None = None,
    max_turns: int = DEFAULT_MAX_TURNS,
    jsonl_log_path: Path | None = None,
    pi_bin: str = DEFAULT_PI_BIN,
) -> dict[str, Any]:
    """Execute one ``pi --print --mode json`` session inside an OS-isolated ``bwrap`` container."""
    home = Path.home()
    sb_meta = Path(tempfile.mkdtemp(prefix="pi-sb-meta-"))
    agent_copy = sb_meta / "pi_agent"
    session_dir = sb_meta / "pi_sessions"
    session_dir.mkdir(parents=True, exist_ok=True)

    src_agent = home / ".pi" / "agent"
    if src_agent.is_dir():
        shutil.copytree(src_agent, agent_copy)
    else:
        agent_copy.mkdir(parents=True, exist_ok=True)
    # Strip any ambient global MCP config so ONLY the explicit arm MCP spec is active
    if (agent_copy / "mcp.json").exists():
        (agent_copy / "mcp.json").unlink()
    if mcp_spec is not None:
        (agent_copy / "mcp.json").write_text(json.dumps(mcp_spec, indent=2) + "\n", encoding="utf-8")

    idapro_copy = sb_meta / "idapro"
    if (home / ".idapro").is_dir():
        shutil.copytree(home / ".idapro", idapro_copy)

    # Mask all repository ground-truth / oracle directories inside bwrap
    bwrap_cmd: list[str] = [
        "bwrap",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--ro-bind-try",
        "/tmp/hexrays-ida-mcp",
        "/tmp/hexrays-ida-mcp",
    ]
    for secret_rel in (
        "eval/out",
        "eval/targets",
        "eval/targets_v8plus",
        "eval/targets_v10",
        "eval/targets_v11",
        "eval/targets_v12",
        "eval/v13",
        "eval/v14",
        "eval/v15",
        "fixtures",
    ):
        mask_p = REPO / secret_rel
        if mask_p.is_dir():
            bwrap_cmd.extend(["--tmpfs", str(mask_p)])

    bwrap_cmd.extend(
        [
            "--bind",
            str(work_dir),
            str(work_dir),
            "--bind",
            str(sb_meta),
            str(sb_meta),
        ]
    )
    if idapro_copy.is_dir():
        bwrap_cmd.extend(["--bind", str(idapro_copy), str(home / ".idapro")])

    bwrap_cmd.extend(
        [
            "--setenv",
            "PI_CODING_AGENT_DIR",
            str(agent_copy),
            "--setenv",
            "PI_CODING_AGENT_SESSION_DIR",
            str(session_dir),
            "--setenv",
            "PI_OFFLINE",
            "1",
            "--chdir",
            str(work_dir),
            "--die-with-parent",
        ]
    )

    pi_cmd: list[str] = [
        pi_bin,
        "--print",
        "--mode",
        "json",
        "--no-session",
        "--no-approve",
        "--no-extensions",
        "--no-skills",
        "--no-prompt-templates",
        "--no-context-files",
        "--model",
        model_uid,
    ]
    if extension_paths:
        for ext in extension_paths:
            pi_cmd.extend(["--extension", str(ext)])
    if mcp_spec is None and not extension_paths:
        pi_cmd.append("--no-mcp")
    pi_cmd.extend(["--tools", tools_allow])
    if tools_exclude:
        pi_cmd.extend(["--exclude-tools", tools_exclude])
    pi_cmd.extend(["--", prompt_text])

    full_argv = bwrap_cmd + pi_cmd
    clean_env = {k: v for k, v in os.environ.items() if k not in ("PWD", "OLDPWD")}

    lines: list[str] = []
    stderr_chunks: list[str] = []
    turn_count = 0
    timed_out = False
    max_turns_hit = False
    t0 = time.monotonic()

    try:
        proc = subprocess.Popen(
            full_argv,
            cwd=str(work_dir),
            env=clean_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            start_new_session=True,
        )

        def _pump_out() -> None:
            nonlocal turn_count
            assert proc.stdout is not None
            try:
                for ln in proc.stdout:
                    lines.append(ln)
                    if '"type":"turn_end"' in ln.replace(" ", ""):
                        turn_count += 1
            except (ValueError, OSError):
                pass

        def _pump_err() -> None:
            assert proc.stderr is not None
            try:
                for ln in proc.stderr:
                    stderr_chunks.append(ln)
            except (ValueError, OSError):
                pass

        t_out = threading.Thread(target=_pump_out, daemon=True)
        t_err = threading.Thread(target=_pump_err, daemon=True)
        t_out.start()
        t_err.start()

        while True:
            if proc.poll() is not None:
                break
            if (time.monotonic() - t0) > timeout_s:
                timed_out = True
                break
            if turn_count > max_turns:
                max_turns_hit = True
                break
            time.sleep(0.1)

        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        returncode = proc.returncode
    finally:
        wall_s = round(time.monotonic() - t0, 2)
        shutil.rmtree(sb_meta, ignore_errors=True)

    if jsonl_log_path is not None:
        jsonl_log_path.parent.mkdir(parents=True, exist_ok=True)
        jsonl_log_path.write_text("".join(lines), encoding="utf-8")

    parsed = parse_pi_jsonl(lines, pricing)
    return {
        "stdout": parsed["final_text"],
        "stderr": "".join(stderr_chunks),
        "returncode": returncode,
        "timed_out": timed_out,
        "max_turns_hit": max_turns_hit,
        "wall_s": wall_s,
        "metrics": parsed,
    }


def exact_mcnemar_two_sided(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2**n)
    return round(min(1.0, 2.0 * tail), 8)


def holm_bonferroni(named_p: dict[str, float]) -> dict[str, float]:
    ordered = sorted(named_p.items(), key=lambda kv: kv[1])
    m = len(ordered)
    adjusted: dict[str, float] = {}
    running_max = 0.0
    for idx, (name, p) in enumerate(ordered):
        adj = min(1.0, p * (m - idx))
        running_max = max(running_max, adj)
        adjusted[name] = round(running_max, 8)
    return adjusted


def median(vals: list[float | int]) -> float:
    if not vals:
        return 0.0
    s = sorted(float(v) for v in vals)
    mid = len(s) // 2
    return round(s[mid], 2) if len(s) % 2 == 1 else round((s[mid - 1] + s[mid]) / 2.0, 2)


def iqr(vals: list[float | int]) -> tuple[float, float]:
    if not vals:
        return (0.0, 0.0)
    s = sorted(float(v) for v in vals)
    n = len(s)
    q1 = s[max(0, (n - 1) // 4)]
    q3 = s[min(n - 1, (3 * (n - 1)) // 4)]
    return (round(q1, 2), round(q3, 2))
