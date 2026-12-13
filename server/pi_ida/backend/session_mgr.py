"""IDA 9.4 headless session lifecycle: content-locked canonical IDB + private copy.

Fixes the historical deleted-staging-path defect by staging canonical input
binaries under ``<IDB_DIR>/inputs/<sha256>.bin`` when building new IDBs, and
gracefully re-materializing or rebuilding when opening legacy IDBs whose
recorded input path was removed. Also provides :func:`preserve_session` so
multi-binary operations (such as ``ida_diff_match``) automatically restore the
previously open session.
"""
from __future__ import annotations

from contextlib import contextmanager
import errno
import fcntl
import gc
import hashlib
import os
import shutil
import stat
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any, Iterator

from .. import contracts
from . import elf_meta

IDADIR = os.environ.get("IDADIR", "/opt/ida-pro-9.4")
IDALIB_PYTHON = os.path.join(IDADIR, "idalib", "python")

LOCK_SUFFIX = ".pi.lock"
LOCK_WAIT_S = float(os.environ.get("PI_IDA_LOCK_WAIT_S", "900"))
LOCK_POLL_S = 0.05

IDB_SUFFIXES = (".i64", ".idb", ".id0")
_UNPACKED_SUFFIXES = (".id0", ".id1", ".id2", ".nam", ".til")

LOCK_DIR = Path(
    os.environ.get("PI_IDA_LOCK_DIR", str(Path.home() / ".cache" / "pi-ida" / "locks"))
)
IDB_DIR = Path(
    os.environ.get("PI_IDA_IDB_DIR", str(Path.home() / ".cache" / "pi-ida" / "idbs"))
)

_state: dict[str, Any] | None = None
_private_dir: Path | None = None
_private_idb: Path | None = None
_epoch_cache: dict[int, str] = {}


def _effective_lock_dir() -> Path:
    env = os.environ.get("PI_IDA_LOCK_DIR")
    return Path(env) if env else LOCK_DIR


def _effective_idb_dir() -> Path:
    env = os.environ.get("PI_IDA_IDB_DIR")
    return Path(env) if env else IDB_DIR


def _effective_input_dir() -> Path:
    env = os.environ.get("PI_IDA_INPUT_DIR")
    if env:
        return Path(env)
    return _effective_idb_dir() / "inputs"


def _idapro() -> Any:
    """Import and initialize the idalib Python bindings on the main thread."""
    ida_root = os.environ.get("IDADIR", IDADIR)
    os.environ.setdefault("IDADIR", ida_root)
    idalib_py = os.path.join(ida_root, "idalib", "python")
    if idalib_py not in sys.path:
        sys.path.insert(0, idalib_py)
    try:
        import idapro
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            f"cannot import idalib bindings from {idalib_py}: {exc}"
        ) from exc
    return idapro


def hexrays() -> Any:
    """Return the ``ida_hexrays`` module, running the preamble if needed."""
    _idapro()
    import ida_hexrays

    return ida_hexrays


def _opened_input_path() -> str | None:
    import ida_nalt

    return ida_nalt.get_input_file_path() or None


def _idb_path(fallback: str) -> str:
    import ida_loader

    return ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or fallback


def _lock_holder(fd: int) -> str:
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        pid = os.read(fd, 64).decode("ascii", "replace").strip()
    except OSError:
        pid = ""
    return f" (owner pid {pid})" if pid else ""


def _input_fingerprint(path: Path) -> tuple[str, int]:
    """``(sha256, crc32)`` of ``path``, computed from a single sequential read."""
    digest = hashlib.sha256()
    crc = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            crc = zlib.crc32(chunk, crc)
    return digest.hexdigest(), crc


def _input_digest(path: Path) -> str:
    try:
        return _input_fingerprint(path)[0]
    except OSError:
        return hashlib.sha256(str(path).encode("utf-8", "surrogateescape")).hexdigest()


def _lock_file(target: Path, key: str | None = None) -> Path:
    if key is None:
        key = _input_digest(target)
    return _effective_lock_dir() / f"{key[:32]}.lock"


def _acquire_lock(target: Path, key: str | None = None) -> int:
    lock_path = _lock_file(target, key)
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise RuntimeError(f"lock path {lock_path} is not a regular file")
    deadline = time.monotonic() + LOCK_WAIT_S
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN):
                os.close(fd)
                raise
            if time.monotonic() >= deadline:
                holder = _lock_holder(fd)
                os.close(fd)
                raise RuntimeError(
                    f"timed out after {LOCK_WAIT_S}s waiting for IDB lock {lock_path}{holder}"
                ) from None
            time.sleep(LOCK_POLL_S)
            continue
        break
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()}\n".encode())
    return fd


def _release_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _input_for_target(target: Path) -> Path:
    if target.suffix.lower() in IDB_SUFFIXES:
        return target.with_suffix("")
    return target


def idb_cache_path(binary_sha: str) -> Path:
    return _effective_idb_dir() / f"{binary_sha}.i64"


def _stage_canonical_input(source: Path, binary_sha: str) -> Path:
    """Persist a content-addressed copy of ``source`` so cached IDBs never dangle."""
    inp_dir = _effective_input_dir()
    inp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    staged = inp_dir / f"{binary_sha}.bin"
    if not staged.is_file():
        part = staged.with_name(f"{staged.name}.part-{os.getpid()}")
        part.unlink(missing_ok=True)
        shutil.copyfile(source, part)
        os.replace(part, staged)
    return staged


def _drop_unpacked(dest: Path) -> None:
    for suffix in _UNPACKED_SUFFIXES:
        try:
            dest.with_suffix(suffix).unlink()
        except FileNotFoundError:
            pass


def _build_canonical_idb(idapro: Any, source: Path, dest: Path, digest: str | None = None) -> None:
    """Analyze ``source`` once (against canonical staged input) and persist ``dest``."""
    import ida_auto

    if '"' in str(dest):
        raise RuntimeError(
            f"IDB cache path {contracts.scrub(str(dest))} contains a double quote"
        )
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    build_input = _stage_canonical_input(source, digest) if digest else source
    _drop_unpacked(dest)
    for stale in dest.parent.glob(f"{dest.stem}.part-*"):
        stale.unlink(missing_ok=True)
    part = dest.with_name(f"{dest.stem}.part-{os.getpid()}{dest.suffix}")
    part.unlink(missing_ok=True)
    _drop_unpacked(part)
    rc = idapro.open_database(str(build_input), run_auto_analysis=True, args=f'-o"{part}"')
    if rc != 0:
        raise RuntimeError(
            f"idapro.open_database({contracts.scrub(str(build_input))}) failed with code {rc}"
        )
    try:
        if not ida_auto.auto_wait():
            raise RuntimeError(
                f"auto-analysis of {contracts.scrub(str(build_input))} was interrupted"
            )
        gc.collect()
        idapro.close_database(save=True)
    except BaseException as exc:
        try:
            idapro.close_database(save=False)
        except Exception as close_exc:
            exc.add_note(f"close_database() also failed: {close_exc!r}")
        raise
    if not part.is_file():
        raise RuntimeError(
            f"{contracts.scrub(str(build_input))} was analyzed but no database was written"
        )
    os.replace(part, dest)


def _private_idb_dir() -> Path:
    global _private_dir
    if _private_dir is None:
        d = Path(tempfile.gettempdir()) / f"pi-ida-proc-{os.getpid()}"
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)
        d.mkdir(mode=0o700, parents=True)
        _private_dir = d
    return _private_dir


def _discard_private_idb() -> None:
    global _private_dir, _private_idb
    d, _private_dir = _private_dir, None
    _private_idb = None
    if d is not None:
        shutil.rmtree(d, ignore_errors=True)


def _private_copy(canonical: Path, digest: str) -> Path:
    global _private_idb
    dest = _private_idb_dir() / f"{digest}.i64"
    part = dest.with_name(f"{dest.name}.part-{os.getpid()}")
    part.unlink(missing_ok=True)
    shutil.copyfile(canonical, part)
    os.replace(part, dest)
    _drop_unpacked(dest)
    _private_idb = dest
    return dest


def _ensure_private(
    idapro: Any, source: Path, canonical: Path, digest: str, rebuild: bool = False
) -> Path:
    fd = _acquire_lock(canonical, key=digest)
    try:
        if rebuild:
            canonical.unlink(missing_ok=True)
            _drop_unpacked(canonical)
        if not canonical.is_file():
            _build_canonical_idb(idapro, source, canonical, digest=digest)
        else:
            # Ensure staged canonical input exists alongside pre-existing IDBs too
            _stage_canonical_input(source, digest)
        return _private_copy(canonical, digest)
    finally:
        _release_lock(fd)


def _promote_private_idb(st: dict[str, Any]) -> None:
    priv = _private_idb
    if priv is None or not priv.is_file():
        return
    sha = str(st["sha256"])
    canonical = idb_cache_path(sha)
    fd = _acquire_lock(canonical, key=sha)
    try:
        part = canonical.with_name(f"{canonical.name}.part-{os.getpid()}")
        part.unlink(missing_ok=True)
        shutil.copyfile(priv, part)
        os.replace(part, canonical)
        _drop_unpacked(canonical)
    finally:
        _release_lock(fd)


def _idb_digest(idb: str) -> str | None:
    p = Path(idb)
    if p.suffix.lower() != ".i64" or not p.is_file():
        return None
    return contracts.sha256_file(p)


def open_target(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Open ``path`` in idalib and return the session state dict."""
    global _state

    target = Path(path).expanduser().resolve()
    if _state is not None:
        same_input = _input_for_target(target) == Path(_state["path"])
        if same_input or target in (Path(_state["path"]), Path(_state["idb"])):
            return dict(_state)
        if fingerprint_match := (
            target.is_file()
            and target.suffix.lower() not in IDB_SUFFIXES
            and contracts.sha256_file(target) == _state["sha256"]
        ):
            _ = fingerprint_match
            return dict(_state)
        raise RuntimeError(
            f"another IDB is already open in this process ({_state['idb']}); "
            f"idalib is process-global, call close_target() before opening {target}"
        )

    idapro = _idapro()
    already = _opened_input_path()
    if already is not None:
        raise RuntimeError(
            f"an IDB is already open in this process ({already}); idalib is "
            f"process-global, call close_target() before opening {target}"
        )
    if not target.is_file():
        raise RuntimeError(f"target not found: {target}")

    lock_target = _input_for_target(target)
    fingerprint: tuple[str, int] | None = None
    if target.suffix.lower() not in IDB_SUFFIXES:
        fingerprint = _input_fingerprint(target)
    lock_key = fingerprint[0] if fingerprint is not None else _input_digest(lock_target)
    opened = False
    _epoch_cache.clear()
    try:
        db_path = target
        if fingerprint is not None:
            db_path = _ensure_private(
                idapro, target, idb_cache_path(fingerprint[0]), fingerprint[0]
            )
        need_auto = db_path.suffix.lower() not in IDB_SUFFIXES
        rc = idapro.open_database(str(db_path), run_auto_analysis=need_auto)
        if rc != 0:
            raise RuntimeError(
                f"idapro.open_database({contracts.scrub(str(db_path))}) failed with code {rc}"
            )
        opened = True
        opened_path = _opened_input_path()
        if opened_path is None and fingerprint is not None and db_path != target:
            try:
                idapro.close_database(save=False)
            finally:
                opened = False
            db_path = _ensure_private(
                idapro, target, idb_cache_path(fingerprint[0]), fingerprint[0], rebuild=True
            )
            rc = idapro.open_database(str(db_path), run_auto_analysis=True)
            if rc != 0:
                raise RuntimeError(
                    f"idapro.open_database({contracts.scrub(str(db_path))}) failed with code {rc}"
                )
            opened = True
            opened_path = _opened_input_path()
        if opened_path is None:
            raise RuntimeError(
                f"idalib reported success but holds no input file after opening "
                f"{contracts.scrub(str(db_path))}"
            )

        input_file = Path(opened_path).expanduser().resolve()
        if not input_file.is_file() and fingerprint is not None and db_path != target:
            # Legacy cached IDB recorded a deleted path. If it lies under temp, restore
            # cleanly; otherwise rebuild the canonical IDB once against our persistent
            # content-addressed input cache so arbitrary deleted directories never break reopen.
            in_temp = Path(tempfile.gettempdir()).resolve() in input_file.parents
            restored = False
            if in_temp:
                try:
                    input_file.parent.mkdir(parents=True, exist_ok=True)
                    staging = input_file.with_name(f"{input_file.name}.pi-{os.getpid()}")
                    shutil.copyfile(target, staging)
                    os.replace(staging, input_file)
                    restored = True
                except OSError:
                    restored = False
            if not restored:
                try:
                    idapro.close_database(save=False)
                finally:
                    opened = False
                db_path = _ensure_private(
                    idapro, target, idb_cache_path(fingerprint[0]), fingerprint[0], rebuild=True
                )
                need_auto = db_path.suffix.lower() not in IDB_SUFFIXES
                rc = idapro.open_database(str(db_path), run_auto_analysis=need_auto)
                if rc != 0:
                    raise RuntimeError(
                        f"idapro.open_database({contracts.scrub(str(db_path))}) failed with code {rc}"
                    )
                opened = True
                opened_path = _opened_input_path()
                if opened_path is None:
                    raise RuntimeError("rebuilt IDB still holds no input file")
                input_file = Path(opened_path).expanduser().resolve()

        if not input_file.is_file():
            raise RuntimeError(
                f"{contracts.scrub(str(target))} was built from "
                f"{contracts.scrub(str(input_file))}, which no longer exists"
            )

        if fingerprint is not None and input_file == target:
            binary_sha, crc = fingerprint
        else:
            binary_sha, crc = _input_fingerprint(input_file)
        if _lock_file(input_file, key=binary_sha) != _lock_file(lock_target, key=lock_key):
            lock_key = binary_sha

        import ida_nalt

        stored_crc = int(ida_nalt.retrieve_input_file_crc32())
        idb = _idb_path(str(input_file))
        if stored_crc != crc:
            raise RuntimeError(
                f"stale IDB: {contracts.scrub(str(idb))} records input CRC32 "
                f"0x{stored_crc:08x} but {contracts.scrub(str(input_file))} hashes to "
                f"CRC32 0x{crc:08x}"
            )
        imagebase = int(ida_nalt.get_imagebase())
        pie = elf_meta.is_pie(input_file)
        idb_sha256 = _idb_digest(idb)
        if _private_idb is not None and Path(idb) == _private_idb:
            idb = str(idb_cache_path(binary_sha))
    except BaseException as exc:
        if opened:
            try:
                idapro.close_database(save=False)
            except Exception as close_exc:
                exc.add_note(f"close_database() also failed: {close_exc!r}")
        _discard_private_idb()
        raise

    reported_path = input_file
    if fingerprint is not None and target != input_file and fingerprint[1] == stored_crc:
        reported_path = target
    _state = {
        "path": str(reported_path),
        "sha256": binary_sha,
        "idb": idb,
        "idb_sha256": idb_sha256,
        "imagebase": imagebase,
        "pie": pie,
    }
    return dict(_state)


def state() -> dict[str, Any]:
    """Return the current session state; raises when no target is open."""
    if _state is None:
        raise RuntimeError("no target open; call open_target(path) first")
    return dict(_state)


def current_target_path() -> str | None:
    """Path of the currently open binary, or ``None`` when idle."""
    return str(_state["path"]) if _state is not None else None


def active_private_idb_path() -> Path | None:
    """Path to the live process-private ``.i64`` file backing the current session."""
    if _private_idb is not None:
        return _private_idb
    if _state is not None:
        p = Path(str(_state["idb"]))
        if p.is_file():
            return p
    return None


def save_session(*, promote_canonical: bool = False) -> dict[str, Any]:
    """Flush in-memory IDA changes to the private ``.i64`` and refresh ``idb_sha256``."""
    if _state is None:
        raise RuntimeError("no target open; call open_target(path) first")
    priv = active_private_idb_path()
    if priv is None:
        raise RuntimeError("active session has no backing .i64 file")
    idapro = _idapro()
    _epoch_cache.clear()
    gc.collect()
    idapro.close_database(save=True)
    if promote_canonical:
        _promote_private_idb(_state)
    _state["idb_sha256"] = _idb_digest(str(priv))
    rc = idapro.open_database(str(priv), run_auto_analysis=False)
    if rc != 0:
        raise RuntimeError(f"failed to reopen saved private IDB {priv} (code {rc})")
    return dict(_state)


def close_target(save: bool = False) -> None:
    """Close the open database, drop its private copy, and release resources."""
    global _state

    if _state is None:
        return
    idapro = _idapro()
    st = _state
    _epoch_cache.clear()
    # Destroy any unreachable SWIG mba_t / cfuncptr_t wrappers while the IDB is still open
    gc.collect()
    try:
        idapro.close_database(save=save)
        if save:
            _promote_private_idb(st)
    finally:
        _state = None
        _epoch_cache.clear()
        _discard_private_idb()


@contextmanager
def preserve_session() -> Iterator[str | None]:
    """Temporarily close the active session for multi-IDB work and reopen on exit."""
    prev = current_target_path()
    if prev is not None:
        close_target(save=False)
    try:
        yield prev
    finally:
        if prev is not None and Path(prev).is_file():
            if _state is not None:
                close_target(save=False)
            open_target(prev)


def func_epoch(ea: int | str) -> str | None:
    """Identity digest (16 hex chars) over entry, prototype, and GLBOPT3 microcode."""
    key = contracts.ea_int(ea)
    cached = _epoch_cache.get(key)
    if cached is not None:
        return cached

    import ida_funcs
    import idaapi

    entry = int(ida_funcs.get_func_start(key))
    if entry == idaapi.BADADDR:
        return None
    cached = _epoch_cache.get(entry)
    if cached is not None:
        return cached

    hx = hexrays()
    try:
        cf = hx.decompile(entry, None, hx.DECOMP_NO_CACHE)
    except Exception:
        return None
    if cf is None or cf.mba is None:
        return None
    mba = cf.mba

    digest = hashlib.sha256()
    digest.update(
        f"{entry:x}\x1f{cf.type.dstr()}\x1f{mba.qty}\x1f{mba.frsize}\x1e".encode(
            "utf-8", "surrogateescape"
        )
    )
    for block_idx in range(mba.qty):
        ins = mba.get_mblock(block_idx).head
        while ins is not None:
            digest.update(
                f"{ins.ea:x}\x1f{ins.opcode}\x1f{ins.l.t}\x1f{ins.r.t}\x1f{ins.d.t}\x1e".encode(
                    "ascii"
                )
            )
            ins = ins.next

    epoch = digest.hexdigest()[: contracts.FUNC_EPOCH_HEX]
    _epoch_cache[key] = epoch
    _epoch_cache[entry] = epoch
    return epoch


def invalidate_epoch_cache() -> None:
    """Clear cached function epochs after an in-memory type or prototype edit."""
    _epoch_cache.clear()


def prov_block(
    ea: int | None = None,
    maturity: str | None = None,
    runtime: Any = None,
) -> dict[str, Any]:
    st = state()
    return contracts.prov(
        st["sha256"],
        st["idb"],
        ea=ea,
        imagebase=st["imagebase"],
        pie=st["pie"],
        idb_sha256=st.get("idb_sha256"),
        func_epoch=func_epoch(ea) if ea is not None else None,
        maturity=maturity,
        runtime=runtime,
    )


def session_artifact(st: dict[str, Any]) -> dict[str, Any]:
    """Wrap raw ``open_target`` state in a full ``pi.session/1`` envelope."""
    pblock = contracts.prov(
        st["sha256"],
        st["idb"],
        imagebase=st["imagebase"],
        pie=st["pie"],
        idb_sha256=st.get("idb_sha256"),
    )
    return contracts.envelope(
        contracts.SCHEMA_SESSION,
        prov_block=pblock,
        **st,
    )
