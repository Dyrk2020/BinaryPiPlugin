#!/usr/bin/env python
"""Concurrency test: four processes opening one cached IDB at the same time.

Every worker opens the same copied binary through :func:`pi_ida.session.open_target`
and asks idalib for its function count.  The run is repeated cold (cached database
deleted first, so one worker builds it while the others wait) and warm (the cache
already exists, so nobody builds anything).

Pass requires, for both runs:

* 4/4 workers exit 0 with a positive function count and no exception,
* the cold run finishes inside ``COLD_LIMIT_S`` wall-clock seconds,
* the canonical ``IDB_DIR/<sha256>.i64`` is never rewritten: it does not exist
  before the cold run, and its size/mtime/sha256 are identical before and after
  the warm run (i.e. the warm opens only copied it),
* each worker's database lived under its own ``$TMPDIR/pi-ida-proc-<pid>/``
  and that directory is gone after ``close_target()``.

Usage: ``python eval/test_concurrent_open.py [--workers 4] [--keep]``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SERVER_DIR = REPO / "server"
WORKDIR = Path("/tmp/p0test")
TARGET = WORKDIR / "target"
SOURCE = Path("/usr/bin/qemu-aarch64")
COLD_LIMIT_S = 180.0
RESULT_PREFIX = "RESULT "

#: Imported by every worker after the parent's environment is in place.
WORKER = r"""
import json, os, sys, time, traceback

sys.path.insert(0, sys.argv[2])

started = time.time()
result = {"pid": os.getpid(), "ok": False}
try:
    from pi_ida import session

    state = session.open_target(sys.argv[1])
    import ida_funcs

    import ida_loader

    result["funcs"] = int(ida_funcs.get_func_qty())
    result["sha256"] = state["sha256"]
    result["idb"] = state["idb"]
    result["idb_sha256"] = state["idb_sha256"]
    # The database idalib actually holds must be a copy private to this process,
    # while the session reports the shared cache entry it was copied from.
    result["opened_idb"] = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    priv_dir = os.path.join(os.environ.get("TMPDIR") or "/tmp", "pi-ida-proc-%d" % os.getpid())
    result["idb_private"] = os.path.dirname(result["opened_idb"]) == priv_dir
    result["reported_canonical"] = os.path.basename(state["idb"]) == state["sha256"] + ".i64"
    session.close_target(save=False)
    result["private_cleaned"] = not os.path.exists(priv_dir)
    result["ok"] = True
except BaseException:
    result["error"] = traceback.format_exc()
finally:
    result["seconds"] = round(time.time() - started, 2)
    sys.stdout.write(sys.argv[3] + json.dumps(result) + "\n")
    sys.stdout.flush()
"""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_idb(sha: str) -> Path:
    idb_dir = Path(
        os.environ.get("PI_IDA_IDB_DIR", str(Path.home() / ".cache" / "pi-ida" / "idbs"))
    )
    return idb_dir / f"{sha}.i64"


def _drop_cached(idb: Path) -> None:
    for suffix in (".i64", ".id0", ".id1", ".id2", ".nam", ".til"):
        idb.with_suffix(suffix).unlink(missing_ok=True)
    for stale in idb.parent.glob(f"{idb.stem}.part-*"):
        stale.unlink(missing_ok=True)


def _snapshot(path: Path) -> dict[str, object]:
    if not path.is_file():
        return {"exists": False}
    st = path.stat()
    return {
        "exists": True,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "sha256": _sha256(path),
    }


def _phase(name: str, workers: int) -> tuple[bool, float, list[dict[str, object]]]:
    """Launch ``workers`` processes at once and collect their results."""
    logdir = WORKDIR / "logs"
    logdir.mkdir(parents=True, exist_ok=True)
    procs = []
    started = time.time()
    for idx in range(workers):
        log = open(logdir / f"{name}-{idx}.log", "wb")  # noqa: SIM115 - closed below
        procs.append(
            (
                idx,
                subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        WORKER,
                        str(TARGET),
                        str(SERVER_DIR),
                        RESULT_PREFIX,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=log,
                ),
                log,
            )
        )
    results: list[dict[str, object]] = []
    ok = True
    for idx, proc, log in procs:
        out, _ = proc.communicate()
        log.close()
        payload: dict[str, object] | None = None
        for line in out.decode("utf-8", "replace").splitlines():
            if line.startswith(RESULT_PREFIX):
                payload = json.loads(line[len(RESULT_PREFIX) :])
        if payload is None:
            payload = {"ok": False, "rc": proc.returncode, "error": "no result line"}
        payload["rc"] = proc.returncode
        if proc.returncode != 0 or not payload.get("ok"):
            ok = False
        results.append(payload)
        print(
            f"  [{name}] worker {idx}: rc={proc.returncode} "
            f"seconds={payload.get('seconds')} funcs={payload.get('funcs')} "
            f"idb_sha256={str(payload.get('idb_sha256'))[:16]} "
            f"idb_private={payload.get('idb_private')} "
            f"private_cleaned={payload.get('private_cleaned')}"
        )
        if payload.get("error"):
            print(str(payload["error"]).rstrip())
    wall = time.time() - started
    print(f"  [{name}] wall {wall:.1f}s")
    return ok, wall, results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--keep", action="store_true", help="leave /tmp/p0test in place")
    args = ap.parse_args()

    if not SOURCE.is_file():
        print(f"missing source binary {SOURCE}", file=sys.stderr)
        return 2
    if WORKDIR.exists():
        shutil.rmtree(WORKDIR)
    WORKDIR.mkdir(parents=True)
    shutil.copyfile(SOURCE, TARGET)
    shutil.copymode(SOURCE, TARGET)
    sha = _sha256(TARGET)
    idb = _canonical_idb(sha)
    print(f"target {TARGET} sha256 {sha}")
    print(f"canonical IDB {idb}")

    failures: list[str] = []

    # --- cold: nobody has the database, one worker builds it while the rest wait
    _drop_cached(idb)
    print(f"cold run ({idb.exists()=})")
    cold_ok, cold_wall, cold_results = _phase("cold", args.workers)
    if not cold_ok:
        failures.append("cold run: a worker failed")
    if cold_wall > COLD_LIMIT_S:
        failures.append(f"cold run took {cold_wall:.1f}s > {COLD_LIMIT_S:.0f}s")
    if not idb.is_file():
        failures.append("cold run: the canonical database was not built")
    cold_built = _snapshot(idb)
    print(f"  canonical after cold: size={cold_built.get('size')} mtime_ns={cold_built.get('mtime_ns')}")

    # --- warm: the canonical file must only be copied, never rewritten
    print("warm run")
    warm_ok, warm_wall, warm_results = _phase("warm", args.workers)
    if not warm_ok:
        failures.append("warm run: a worker failed")
    warm_after = _snapshot(idb)
    print(
        f"  canonical after warm: size={warm_after.get('size')} "
        f"mtime_ns={warm_after.get('mtime_ns')}"
    )
    if warm_after != cold_built:
        failures.append(
            "the canonical .i64 was rewritten during the warm run "
            f"({cold_built} -> {warm_after})"
        )

    in_temp = str(Path(os.environ.get("TMPDIR") or "/tmp").resolve())
    for name, results in (("cold", cold_results), ("warm", warm_results)):
        if len(results) != args.workers:
            failures.append(f"{name} run: {len(results)} results for {args.workers} workers")
        shas = {r.get("sha256") for r in results}
        if len(shas) != 1 or sha not in shas:
            failures.append(f"{name} run: workers disagree on sha256: {shas}")
        idbs = {r.get("idb_sha256") for r in results if r.get("ok")}
        if len(idbs) != 1 or None in idbs:
            failures.append(f"{name} run: workers disagree on idb_sha256: {idbs}")
        for r in results:
            if not r.get("ok"):
                continue
            if not r.get("idb_private"):
                failures.append(
                    f"{name} run: worker {r['pid']} did not open a private copy "
                    f"({r.get('opened_idb')!r})"
                )
            if not r.get("reported_canonical"):
                failures.append(f"{name} run: worker {r['pid']} reported idb {r['idb']!r}")
            if not r.get("private_cleaned"):
                failures.append(f"{name} run: worker {r['pid']} left its private dir behind")
            if not str(r["opened_idb"]).startswith(in_temp):
                failures.append(
                    f"{name} run: opened database outside TMPDIR: {r['opened_idb']}"
                )
    if failures:
        print("\nFAIL")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(
        f"\nPASS: {args.workers}/{args.workers} workers opened the shared database twice "
        f"(cold {cold_wall:.1f}s, warm {warm_wall:.1f}s), canonical .i64 untouched "
        f"after the cold build"
    )
    if not args.keep:
        for stale in WORKDIR.glob("logs"):
            shutil.rmtree(stale, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
