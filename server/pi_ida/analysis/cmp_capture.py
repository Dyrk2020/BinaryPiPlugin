"""Runtime compare operand capture and ASLR-rebased aggregation (``pi.cmp/1``).

Fixes the prototype defect where ``ida_cmp_pairs`` discarded the captured ``a``,
``b``, and ``ret`` fields and left ASLR return addresses unrebased.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Sequence

from .. import contracts

MAX_LOG_LINES = 20_000
MAX_SITES = 512
MAX_SAMPLES_PER_SITE = 8
_HEX_RE_CHARS = frozenset("0123456789abcdefABCDEF")


def interposer_path() -> Path:
    """Default location of compiled ``native/cmp.so``."""
    override = os.environ.get("PI_CMP_SO")
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parents[3] / "native" / "cmp.so"


def _hex_to_ascii_preview(hex_str: str, limit: int = 64) -> str:
    """Render printable ASCII bytes from ``hex_str`` (``.`` for non-printable)."""
    if not hex_str or len(hex_str) % 2 != 0:
        return ""
    try:
        raw = bytes.fromhex(hex_str[: limit * 2])
    except ValueError:
        return ""
    chars = [chr(b) if 0x20 <= b <= 0x7E else "." for b in raw]
    return contracts.scrub("".join(chars), limit=limit)


def _rebase_pc(
    pc_int: int,
    run_bias: int | None,
    imagebase: int | None,
    pie: bool | None,
) -> str | None:
    """Map runtime return ``pc`` onto static IDA EA space when load bias is known."""
    if pc_int <= 0:
        return None
    if not pie:
        return contracts.addr(pc_int)
    if run_bias is None or imagebase is None or pc_int < run_bias:
        return None
    offset = pc_int - run_bias
    # Guard against shared-library addresses far outside the main binary (e.g. > 256 MiB)
    if offset > (256 << 20):
        return None
    return contracts.addr(imagebase + offset)


def run_with_interposer(
    binary: str | os.PathLike[str],
    args: Sequence[str] = (),
    *,
    stdin_bytes: bytes = b"",
    log_path: str | os.PathLike[str],
    append: bool = False,
    insn_trace: bool = False,
    timeout: float = 10.0,
) -> subprocess.CompletedProcess[bytes]:
    """Execute ``binary`` under ``LD_PRELOAD=cmp.so`` (or hybrid ``ptrace`` when ``insn_trace=True``)."""
    if insn_trace:
        from . import insn_cmp_tracer

        return insn_cmp_tracer.run_with_insn_tracer(
            binary,
            args,
            stdin_bytes=stdin_bytes,
            log_path=log_path,
            append=append,
            also_preload_libc=True,
            timeout=timeout,
        )
    so = interposer_path()
    if not so.is_file():
        raise FileNotFoundError(f"interposer shared library not found at {so}")
    log_p = Path(log_path)
    log_p.parent.mkdir(parents=True, exist_ok=True)
    if not append:
        log_p.unlink(missing_ok=True)
    env = dict(os.environ)
    existing_preload = env.get("LD_PRELOAD", "").strip()
    env["LD_PRELOAD"] = f"{so}:{existing_preload}" if existing_preload else str(so)
    env["PI_CMP_LOG"] = str(log_p)
    return subprocess.run(
        [str(Path(binary).resolve()), *args],
        input=stdin_bytes,
        env=env,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def aggregate_cmp_log(
    path: str | os.PathLike[str] = "",
    *,
    session_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate ``PI_CMP_LOG`` JSONL into a schema-valid ``pi.cmp/1`` artifact.

    When ``session_state`` is ``None``, queries the active :mod:`pi_ida.session`.
    """
    if session_state is None:
        from .. import session

        session_state = session.state()

    p = Path(path or os.environ.get("PI_CMP_LOG", "var/cmp.jsonl"))
    log_exe: str | None = None
    last_bias: int | None = None
    first_bias: int | None = None
    runs_observed = 0
    last_meta_pid: int | None = None
    saw_insn_tracer = False
    warnings: list[str] = []

    imagebase = int(session_state.get("imagebase", 0))
    pie = bool(session_state.get("pie", False))

    agg: dict[tuple[str, str], dict[str, Any]] = {}
    sample_counts: dict[tuple[str, str], dict[tuple[str, str, int, int], dict[str, Any]]] = {}

    if p.is_file():
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= MAX_LOG_LINES:
                    warnings.append(f"compare log truncated at {MAX_LOG_LINES} lines")
                    break
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    continue
                if not isinstance(rec, dict):
                    continue
                fn = rec.get("fn")
                if fn == "__meta__":
                    meta_pid = rec.get("pid")
                    if rec.get("tracer") == "ptrace_insn":
                        saw_insn_tracer = True
                    if not (isinstance(meta_pid, int) and meta_pid == last_meta_pid):
                        runs_observed += 1
                    if isinstance(meta_pid, int):
                        last_meta_pid = meta_pid
                    exe = rec.get("exe")
                    if isinstance(exe, str) and log_exe is None:
                        log_exe = contracts.scrub(exe, 512)
                    bias_raw = rec.get("load_bias")
                    if isinstance(bias_raw, str):
                        try:
                            last_bias = contracts.ea_int(bias_raw)
                            if first_bias is None:
                                first_bias = last_bias
                        except ValueError:
                            pass
                    continue

                pc = rec.get("pc")
                ln = rec.get("len")
                if not isinstance(fn, str) or not isinstance(pc, str) or not isinstance(ln, int):
                    continue
                try:
                    pc_int = contracts.ea_int(pc)
                    pc_norm = contracts.addr(pc_int)
                except ValueError:
                    continue

                a_hex = str(rec.get("a") or "").lower()
                b_hex = str(rec.get("b") or "").lower()
                if not (set(a_hex) <= _HEX_RE_CHARS and len(a_hex) % 2 == 0):
                    a_hex = ""
                if not (set(b_hex) <= _HEX_RE_CHARS and len(b_hex) % 2 == 0):
                    b_hex = ""
                ret_val = rec.get("ret")
                ret_int = int(ret_val) if isinstance(ret_val, int) else 0

                static_ea = _rebase_pc(pc_int, last_bias, imagebase, pie)
                site_id = static_ea or pc_norm
                clean_fn = contracts.scrub(fn, 64)
                key = (clean_fn, site_id)
                slot = agg.get(key)
                if slot is None:
                    if len(agg) >= MAX_SITES:
                        continue
                    slot = {
                        "fn": clean_fn,
                        "pc": pc_norm,
                        "ea": static_ea,
                        "lens": [],
                        "n": 0,
                        "samples": [],
                    }
                    agg[key] = slot
                    sample_counts[key] = {}

                slot["n"] += 1
                if ln >= 0 and ln not in slot["lens"]:
                    slot["lens"] = sorted({*slot["lens"], ln})[:8]

                skey = (a_hex, b_hex, max(0, ln), ret_int)
                sdict = sample_counts[key]
                if skey in sdict:
                    sdict[skey]["count"] += 1
                elif len(sdict) < MAX_SAMPLES_PER_SITE:
                    entry = {
                        "a": a_hex,
                        "b": b_hex,
                        "a_ascii": _hex_to_ascii_preview(a_hex),
                        "b_ascii": _hex_to_ascii_preview(b_hex),
                        "len": max(0, ln),
                        "ret": ret_int,
                        "count": 1,
                    }
                    sdict[skey] = entry
                    slot["samples"].append(entry)
    else:
        warnings.append(f"compare log not found at {contracts.scrub(str(p), 256)}")

    verified = (
        log_exe is not None
        and os.path.exists(log_exe)
        and os.path.exists(str(session_state["path"]))
        and os.path.realpath(log_exe) == os.path.realpath(str(session_state["path"]))
    )
    if not verified and log_exe is not None:
        # Also verify by SHA-256 when staged copy has identical bytes at a different path
        try:
            if os.path.isfile(log_exe):
                verified = contracts.sha256_file(log_exe) == session_state["sha256"]
        except OSError:
            verified = False

    if log_exe is None and p.is_file():
        warnings.append(
            "compare log has no __meta__ record: target identity assumed from open session"
        )
    elif log_exe is not None and not verified:
        warnings.append(
            f"compare log came from {log_exe}, not the open target {session_state['path']}"
        )

    from datetime import datetime, timezone

    rt_mode = "LD_PRELOAD+ptrace_insn" if saw_insn_tracer else "LD_PRELOAD"
    rt_stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rt_pid = last_meta_pid if last_meta_pid is not None else 0
    runtime_id = f"{rt_mode}:pid={rt_pid}:runs={runs_observed}:utc={rt_stamp}"

    out = contracts.envelope(
        contracts.SCHEMA_CMP,
        prov_block=contracts.prov(
            str(session_state["sha256"]),
            str(session_state["idb"]),
            imagebase=session_state.get("imagebase"),
            pie=session_state.get("pie"),
            idb_sha256=session_state.get("idb_sha256"),
            runtime=runtime_id,
        ),
        source=str(p),
        log_executable=log_exe,
        load_bias=contracts.addr(first_bias) if first_bias is not None else None,
        runs_observed=runs_observed,
        provenance_verified=verified,
        pairs=list(agg.values())[:MAX_SITES],
        warnings=warnings,
    )
    return contracts.enforce_size(out)
