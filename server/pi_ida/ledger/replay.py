"""Deterministic zero-IDA replay engine for stateful vs fresh-restart binaries.

Executes ``replay_matrix`` vectors from ``pi.claim/1`` ledgers under two explicit
process-lifecycle regimes:
- ``single_process_retained``: feeds all request frames sequentially into ONE
  process over stdin, testing retained cross-request state (globals/heap).
- ``fresh_process_per_input``: spawns a fresh process per request frame,
  isolating per-request behavior from retained state.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import os
from pathlib import Path
import subprocess
from typing import Any


def execute_replay_case(
    binary_path: str | os.PathLike[str],
    case: Mapping[str, Any],
    *,
    timeout: float = 10.0,
    use_sandbox: bool = False,
) -> dict[str, Any]:
    """Run one ``replay_matrix`` entry and compare observed hex outputs."""
    exe = Path(binary_path).expanduser().resolve()
    if not exe.is_file():
        raise FileNotFoundError(f"replay target binary not found: {exe}")

    case_id = str(case["case_id"])
    mode = str(case["mode"])
    inputs_hex: Sequence[str] = list(case["inputs_hex"])
    expected_hex: Sequence[str] = [s.lower() for s in case["expected_outputs_hex"]]

    observed_hex: list[str] = []
    returncodes: list[int] = []
    sandbox_backend = "none"

    if use_sandbox:
        from . import sandbox

        if not sandbox.bwrap_available():
            raise RuntimeError(
                "bwrap sandbox requested (use_sandbox=True) but /usr/bin/bwrap is unavailable; "
                "refusing silent unsandboxed fallback"
            )
        sandbox_backend = "bwrap"

    def _invoke(payload: bytes) -> tuple[bytes, int]:
        if use_sandbox:
            from . import sandbox

            proc = sandbox.run_sandboxed(
                [str(exe)],
                work_dir=exe.parent,
                stdin_bytes=payload,
                timeout=timeout,
            )
            return proc.stdout, proc.returncode
        proc = subprocess.run(
            [str(exe)],
            input=payload,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return proc.stdout, proc.returncode

    if mode == "single_process_retained":
        raw_frames = b"".join(bytes.fromhex(h) for h in inputs_hex)
        stdout, rc = _invoke(raw_frames)
        returncodes.append(rc)
        # Split output by newline frames when line-oriented, else partition by expected lengths
        lines = [ln for ln in stdout.split(b"\n") if ln]
        if len(lines) == len(expected_hex) and all(
            (ln + b"\n").hex() == exp or ln.hex() == exp
            for ln, exp in zip(lines, expected_hex)
        ):
            observed_hex = [
                (ln + b"\n").hex() if (ln + b"\n").hex() == exp else ln.hex()
                for ln, exp in zip(lines, expected_hex)
            ]
        elif len(expected_hex) == 1:
            observed_hex = [stdout.hex()]
        else:
            # Slice sequentially according to expected byte widths
            cursor = 0
            for exp in expected_hex:
                want_len = len(exp) // 2
                chunk = stdout[cursor : cursor + want_len]
                observed_hex.append(chunk.hex())
                cursor += want_len
            if cursor < len(stdout) and observed_hex:
                observed_hex[-1] += stdout[cursor:].hex()
    elif mode == "fresh_process_per_input":
        for h in inputs_hex:
            stdout, rc = _invoke(bytes.fromhex(h))
            returncodes.append(rc)
            observed_hex.append(stdout.hex())
    else:
        raise ValueError(f"unsupported replay mode {mode!r}")

    # Normalize optional trailing newline differences if expected omitted \n
    normalized_obs: list[str] = []
    for idx, obs in enumerate(observed_hex):
        exp = expected_hex[idx] if idx < len(expected_hex) else ""
        if obs != exp and obs.endswith("0a") and obs[:-2] == exp:
            normalized_obs.append(obs[:-2])
        else:
            normalized_obs.append(obs)

    passed = normalized_obs == list(expected_hex)
    return {
        "case_id": case_id,
        "mode": mode,
        "passed": passed,
        "sandbox_backend": sandbox_backend,
        "expected_outputs_hex": list(expected_hex),
        "observed_outputs_hex": normalized_obs,
        "returncodes": returncodes,
    }
