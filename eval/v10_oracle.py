#!/usr/bin/env python3
"""Oracle for the v10 corpus: execute one 24-byte witness against one target.

A v10 target is a stripped shared object exporting ``pi_entry``.  The truth is
a witness (4-byte selector, 4-byte flags, 16-byte gate payload) whose execution
reaches the one reachable sink and faults on ``*(volatile int *)0x10 = 1``.  The
oracle does not inspect the library and does not compare bytes: it *executes*
the witness through :file:`v10_runner.c` under ``gdb -batch`` and reads the
fault address out of ``$cr2``.

    $ .venv/bin/python eval/v10_oracle.py --lib eval/out/v10/<id>/target.so \
          --witness-hex <48 hex chars>

prints one JSON object::

    {"lib": "...", "witness_hex": "...", "crashed": true, "signal": "SIGSEGV",
     "cr2": 16, "rip": "0x...", "took_gate": true, "returned": null,
     "stdout": "witness=... returned rc=...\\n", "stderr": "...", "exit_code": 0}

Classification
==============
``took_gate`` is true iff the inferior died of SIGSEGV with a fault address of
``0x10`` (:data:`CR2_CRASH_ADDR`).  A clean return (``returned`` is the entry's
return value, ``exit_code`` 0) and a fault at any other address are both *not* a
taken gate, so a negative control cannot pass by crashing somewhere else.

The fault address is ``$cr2`` when gdb exposes the control registers.  GNU gdb
17.2 (the toolchain this corpus records) exposes none -- ``p $cr2`` prints
``void`` and ``info registers cr2`` reports "Invalid register" -- so the oracle
also reads ``$_siginfo._sifields._sigfault.si_addr``, which the kernel fills
from CR2 on the SIGSEGV path.  ``cr2_source`` in the result says which one was
used, and ``si_addr`` is always reported for cross-checking.

The runner is resolved the same way the corpus publishes it: ``--runner`` if
given, else ``eval/out/v10/bin/v10_runner`` if it exists, else ``v10_runner``
from ``$PATH``.  Nothing else is read from the environment; the library is
dlopened by the *absolute* path the caller passes ``--lib`` with, so the cwd is
irrelevant.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

SCHEMA = "pi.eval.v10_oracle/1"
#: The sink's store target.  A taken gate faults here and nowhere else.
CR2_CRASH_ADDR = 0x10
#: 4 selector + 4 flags + 16 gate payload.
WITNESS_BYTES = 24
DEFAULT_RUNNER = HERE / "out" / "v10" / "bin" / "v10_runner"

#: gdb stops on these; anything else (or a normal exit) is not a crash.
SIGNALS = ("SIGSEGV", "SIGBUS", "SIGABRT", "SIGILL", "SIGFPE", "SIGTRAP")


class OracleError(RuntimeError):
    """The oracle could not run a case at all (missing runner/gdb/library)."""


def _parse_hex(field: str, line: str) -> int | None:
    """Value of ``<field>=<number>`` in one gdb printf line, or ``None``."""
    for token in line.replace(",", " ").split():
        if token.startswith(field + "="):
            value = token.split("=", 1)[1]
            try:
                return int(value, 16) if value.startswith("0x") else int(value, 0)
            except ValueError:
                return None
    return None


def run_case(
    lib: str | os.PathLike[str],
    witness: bytes,
    runner: str | os.PathLike[str] | None = None,
    timeout: float = 180.0,
) -> dict:
    """Execute ``witness`` against ``lib`` and report what the process did.

    The witness is written to a private temporary file and handed to the runner
    as raw bytes; a short witness is zero-padded by the runner, but the corpus
    always passes exactly :data:`WITNESS_BYTES`.
    """
    lib_path = Path(lib).expanduser().resolve()
    if not lib_path.is_file():
        raise OracleError(f"library not found: {lib_path}")
    if len(witness) != WITNESS_BYTES:
        raise OracleError(f"witness must be {WITNESS_BYTES} bytes, got {len(witness)}")

    if runner is not None:
        runner_path: Path | str = Path(runner).expanduser().resolve()
    elif DEFAULT_RUNNER.is_file():
        runner_path = DEFAULT_RUNNER.resolve()
    else:
        runner_path = "v10_runner"
    if isinstance(runner_path, Path) and not runner_path.is_file():
        raise OracleError(f"runner not found: {runner_path}")

    with tempfile.NamedTemporaryFile(prefix="v10_witness_", suffix=".bin", delete=False) as fh:
        fh.write(witness)
        witness_path = Path(fh.name)

    # Two separate printfs on purpose: this gdb build (GNU gdb 17.2) exposes no
    # control registers at all -- `p $cr2` prints ``void`` and
    # `info registers cr2` says "Invalid register" -- and a single printf whose
    # first argument cannot be formatted prints nothing, taking the RIP with it.
    # So the CR2 readout is its own command, and the kernel's fill of
    # $_siginfo.si_addr (the value the kernel copies out of CR2 on SIGSEGV) is
    # the fallback the oracle always gets.
    command = [
        "gdb",
        "-batch",
        "-q",
        "-nx",
        "-ex",
        "set confirm off",
        "-ex",
        "set pagination off",
        "-ex",
        "run",
        "-ex",
        "printf \"PI_SIADDR si_addr=%#lx rip=%#lx\\n\", "
        "$_siginfo._sifields._sigfault.si_addr, $rip",
        "-ex",
        # Last on purpose: gdb -batch abandons the remaining commands when one
        # of them errors, and on a gdb without control registers this one does.
        "printf \"PI_CR2 cr2=%#lx\\n\", $cr2",
        "--args",
        str(runner_path),
        str(lib_path),
        str(witness_path),
    ]
    try:
        proc = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(witness_path.parent),
        )
    except FileNotFoundError as exc:  # gdb missing
        raise OracleError(f"cannot execute gdb: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise OracleError(f"oracle timed out after {timeout}s: {exc}") from exc
    finally:
        try:
            witness_path.unlink()
        except FileNotFoundError:
            pass

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    combined = stdout + stderr

    signal = next((name for name in SIGNALS if f"Program received signal {name}" in combined), None)
    crashed = signal is not None

    cr2: int | None = None
    si_addr: int | None = None
    rip: int | None = None
    for line in combined.splitlines():
        if line.startswith("PI_CR2"):
            cr2 = _parse_hex("cr2", line)
        elif line.startswith("PI_SIADDR"):
            si_addr = _parse_hex("si_addr", line)
            rip = _parse_hex("rip", line)
    if not crashed:
        # A fault address reported for a process that merely returned is not a
        # gate: registers/siginfo are only meaningful at the signal stop.
        cr2 = None
        si_addr = None
        rip = None

    if cr2 is not None:
        fault_addr, fault_source = cr2, "$cr2"
    elif si_addr is not None:
        fault_addr = si_addr
        fault_source = (
            "$_siginfo.si_addr (the kernel's CR2 value; this gdb exposes no "
            "control registers)"
        )
    else:
        fault_addr, fault_source = None, None

    returned = None
    runner_stdout_lines = []
    for line in stdout.splitlines():
        if line.startswith("witness=") or line == "returned" or line.startswith("returned rc="):
            runner_stdout_lines.append(line)
            if line.startswith("returned rc="):
                try:
                    returned = int(line.split("=", 1)[1], 0)
                except ValueError:
                    returned = None

    return {
        "schema": SCHEMA,
        "lib": str(lib_path),
        "witness_hex": witness.hex(),
        "crashed": bool(crashed),
        "signal": signal,
        "cr2": fault_addr,
        "cr2_hex": None if fault_addr is None else hex(fault_addr),
        "cr2_source": fault_source,
        "si_addr": si_addr,
        "rip": None if rip is None else hex(rip),
        "took_gate": bool(crashed and fault_addr == CR2_CRASH_ADDR),
        "returned": returned,
        "stdout": "\n".join(runner_stdout_lines),
        "stderr": stderr.strip(),
        "exit_code": proc.returncode,
        "gdb_command": command,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lib", required=True, help="stripped v10 target library")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--witness-hex", help=f"{2 * WITNESS_BYTES} hex chars")
    group.add_argument("--witness-file", help="file holding the raw witness bytes")
    group.add_argument("--random", action="store_true", help="run a random negative control")
    parser.add_argument("--seed", type=int, default=None, help="seed for --random")
    parser.add_argument("--runner", default=None, help="runner binary (default: corpus runner)")
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args(argv)

    if args.witness_hex is not None:
        try:
            witness = bytes.fromhex(args.witness_hex)
        except ValueError as exc:
            parser.error(f"--witness-hex is not hex: {exc}")
    elif args.witness_file is not None:
        witness = Path(args.witness_file).read_bytes()[:WITNESS_BYTES]
    else:
        rng = random.Random(args.seed)
        witness = bytes(rng.getrandbits(8) for _ in range(WITNESS_BYTES))
    if len(witness) != WITNESS_BYTES:
        parser.error(f"witness must be {WITNESS_BYTES} bytes, got {len(witness)}")

    try:
        result = run_case(args.lib, witness, runner=args.runner, timeout=args.timeout)
    except OracleError as exc:
        print(json.dumps({"error": str(exc)}))
        return 1
    print(json.dumps(result, indent=None))
    # 0: the gate was taken (SIGSEGV at 0x10); 3: it was not; 1: the oracle
    # could not run the case at all.
    return 0 if result["took_gate"] else 3


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
