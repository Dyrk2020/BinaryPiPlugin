"""Crash normalization: CASR reports -> ``pi.crash/1`` artifacts.

Two entry points:

* :func:`collect` runs a ``casr-*`` tool over a command line and returns the
  ``.casrep`` it wrote.
* :func:`normalize` (or :func:`resolve` on an already parsed report) maps the
  runtime stack of that report onto the open IDB and returns the artifact.

No ``ida_*`` module is imported at import time: the parsing / address helpers
work without a database, and only :func:`file_offset_to_ea` / :func:`resolve`
require one.

A .casrep is untrusted input: every string taken from it (stack lines, frame
names, register names and values, severity text, module paths) is put through
:func:`contracts.scrub` before it reaches an artifact, the arrays it can inflate
are capped, and the artifact is byte-bound to ``contracts.MAX_ARTIFACT_BYTES``.

Run ``python -m pi_ida.crash`` with no arguments for the built-in self-test, or
``python -m pi_ida.crash --casrep FILE [--binary PATH]`` to print an artifact.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import contracts

log = logging.getLogger(__name__)

#: casr-* front ends that can produce a .casrep, keyed by the short kind that
#: ends up in the artifact.
CASR_TOOLS: dict[str, str] = {
    "gdb": "casr-gdb",
    "san": "casr-san",
    "afl": "casr-afl",
    "ubsan": "casr-ubsan",
    "core": "casr-core",
}

#: kind used when a report cannot be attributed to one of :data:`CASR_TOOLS`.
KIND_UNKNOWN = "casrep"

#: `casrep` value for a report resolved from a dict rather than a file.
_IN_MEMORY_SOURCE = "<in-memory casrep>"

_ELF_MAGIC = b"\x7fELF"
_PT_LOAD = 1
_ET_DYN = 3

#: Caps on report-supplied arrays.  A .casrep is attacker-writable, so its
#: Stacktrace/ProcMaps must not decide the artifact size: 2000 stack lines of
#: 300 B would push the artifact past ``contracts.MAX_ARTIFACT_BYTES``.
MAX_REGISTERS = 256
MAX_STACKTRACE = 256
MAX_PROC_MAPS = 512
#: Warnings are also report-driven: one is emitted per unresolvable stack frame,
#: so a 2000-frame report could otherwise fill the artifact with warnings alone.
MAX_WARNINGS = 128

# --------------------------------------------------------------------------- #
# collect(): run a casr-* tool
# --------------------------------------------------------------------------- #


def collect(
    kind: str,
    cmdline: str | Sequence[str],
    outdir: str | os.PathLike,
    *,
    timeout: float | None = 300.0,
) -> Path:
    """Run ``casr-<kind>`` over ``cmdline`` and return the ``.casrep`` path.

    ``cmdline`` is the crashing command: either a string (split with
    :func:`shlex.split`) or an argv sequence.  It is passed verbatim after
    ``--``.  A missing tool is reported as :class:`FileNotFoundError`; a tool
    that exits without writing a report as :class:`RuntimeError` (casr exits
    non-zero whenever it sees a crash, so the exit code alone is not an error).
    """
    tool = CASR_TOOLS.get(kind)
    if tool is None:
        raise ValueError(f"unknown casr kind {kind!r}; expected one of {sorted(CASR_TOOLS)}")
    argv = shlex.split(cmdline) if isinstance(cmdline, str) else list(cmdline)
    if not argv:
        raise ValueError("empty cmdline: nothing for the casr tool to run")
    exe = shutil.which(tool)
    if exe is None:
        raise FileNotFoundError(
            f"{tool} is not in PATH; install CASR or write the .casrep with the tool directly"
        )
    out = Path(outdir) / f"{tool}-{Path(argv[0]).name}.casrep"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.unlink(missing_ok=True)  # a stale report must not mask a failed run
    log.info("running %s -o %s -- %s", exe, out, " ".join(argv))
    proc = subprocess.run(
        [exe, "-o", str(out), "--", *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if not out.is_file():
        tail = " | ".join((proc.stderr or proc.stdout or "").strip().splitlines()[-5:])
        raise RuntimeError(f"{tool} wrote no report (exit {proc.returncode}): {tail}")
    return out


# --------------------------------------------------------------------------- #
# ProcMaps parsing
# --------------------------------------------------------------------------- #

#: /proc/<pid>/maps row: "start-end perms offset dev inode path".
_PROC_MAPS_RE = re.compile(
    r"^(?:0[xX])?(?P<start>[0-9a-fA-F]+)-(?:0[xX])?(?P<end>[0-9a-fA-F]+)\s+"
    r"(?P<perms>[rwxps-]{4})\s+(?:0[xX])?(?P<off>[0-9a-fA-F]+)\s+\S+\s+\d+\s*(?P<path>.*)$"
)

#: A permissions column ("r-xp", "rw-p", ...); never a hex number.
_PERMS_RE = re.compile(r"^[rwxps-]{4}$")

#: A plain hex field, with or without the 0x prefix.
_HEX_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")


def parse_procmaps(rows: Iterable[str]) -> list[dict]:
    """Parse ``ProcMaps`` lines into mappings.

    Both layouts found in .casrep files are accepted:

    * gdb ``info proc mappings``: ``start end size offset perms objfile``
      (older gdb omits ``perms``), and
    * ``/proc/<pid>/maps``: ``start-end perms offset dev inode path``.

    Each mapping is ``{"start": int, "end": int, "file_off": int,
    "perms": str, "path": str}`` — integers so address arithmetic stays exact;
    render with :func:`contracts.addr` before putting them in an artifact.
    ``perms`` is empty for the pre-perms gdb layout.  Header lines and
    anything unrecognized are skipped.
    """
    out: list[dict] = []
    for raw in rows:
        line = raw.strip()
        if not line:
            continue
        m = _PROC_MAPS_RE.match(line)
        if m is not None:
            out.append(
                {
                    "start": int(m.group("start"), 16),
                    "end": int(m.group("end"), 16),
                    "file_off": int(m.group("off"), 16),
                    "perms": m.group("perms"),
                    "path": m.group("path").strip(),
                }
            )
            continue
        toks = line.split()
        if len(toks) < 4:
            continue
        try:
            start, end = int(toks[0], 16), int(toks[1], 16)
        except ValueError:
            continue  # column header / "Mapped address spaces:"
        perms_at = next(
            (i for i in range(2, min(len(toks), 6)) if _PERMS_RE.match(toks[i])), None
        )
        if perms_at is not None:
            # Between `end` and `perms` gdb prints [size] offset; the offset is last.
            try:
                file_off = int(toks[perms_at - 1], 16) if perms_at > 2 else 0
            except ValueError:
                continue
            perms = toks[perms_at]
            path = " ".join(toks[perms_at + 1 :])
        else:
            # Older gdb omits the perms column: "start end size offset objfile".
            # The last hex field before the path is that line's file offset.
            numeric = 0
            while 2 + numeric < len(toks) and _HEX_RE.match(toks[2 + numeric]):
                numeric += 1
            if numeric == 0:
                continue  # unknown layout: do not guess
            file_off = int(toks[1 + numeric], 16)
            perms = ""
            path = " ".join(toks[2 + numeric :])
        out.append(
            {
                "start": start,
                "end": end,
                "file_off": file_off,
                "perms": perms,
                "path": path,
            }
        )
    return out


def runtime_to_file_offset(runtime_addr: int, maps: Sequence[dict]) -> tuple[int, dict]:
    """Translate a runtime address to a file offset via its ``ProcMaps`` entry.

    Returns ``(file_offset, mapping)`` with ``file_offset = addr - start +
    mapping["file_off"]``.  Raises :class:`LookupError` when no mapping covers
    the address (a truly unmapped fault, or a truncated report).
    """
    for m in maps:
        if m["start"] <= runtime_addr < m["end"]:
            return (runtime_addr - m["start"]) + m["file_off"], m
    raise LookupError(f"runtime address {contracts.addr(runtime_addr)} is not covered by ProcMaps")


# --------------------------------------------------------------------------- #
# ELF program headers
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ProgramHeader:
    """One PT_LOAD program header, in file terms."""

    offset: int
    vaddr: int
    filesz: int
    memsz: int
    flags: int


@dataclass(frozen=True)
class ElfImage:
    """Program-header view of an ELF file: enough for load-bias arithmetic."""

    path: str
    e_type: int
    loads: tuple[ProgramHeader, ...]

    @property
    def pie(self) -> bool:
        """True for position independent executables/shared objects (ET_DYN)."""
        return self.e_type == _ET_DYN

    @property
    def base_vaddr(self) -> int:
        """V0: the lowest PT_LOAD virtual address, i.e. the link-time base."""
        return min(h.vaddr for h in self.loads)

    def load_for_offset(self, file_off: int) -> ProgramHeader | None:
        """The PT_LOAD that maps ``file_off``, if any."""
        for h in self.loads:
            if h.offset <= file_off < h.offset + h.filesz:
                return h
        return None

    def vaddr_for_offset(self, file_off: int) -> int | None:
        """Link-time virtual address of ``file_off``, or None if it is not loaded."""
        h = self.load_for_offset(file_off)
        return None if h is None else h.vaddr + (file_off - h.offset)


def read_elf(path: str | os.PathLike) -> ElfImage:
    """Read the ELF header and program headers; only PT_LOAD entries are kept."""
    p = Path(path)
    with p.open("rb") as f:
        ident = f.read(16)
        if len(ident) < 16 or ident[:4] != _ELF_MAGIC:
            raise ValueError(f"{p}: not an ELF file")
        ei_class, ei_data = ident[4], ident[5]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            raise ValueError(f"{p}: unsupported ELF class/encoding {ei_class}/{ei_data}")
        endian = "<" if ei_data == 1 else ">"
        is64 = ei_class == 2
        head = ident + f.read(48 if is64 else 36)
        need = 64 if is64 else 52
        if len(head) < need:
            raise ValueError(f"{p}: truncated ELF header")
        e_type = struct.unpack_from(endian + "H", head, 16)[0]
        if is64:
            e_phoff = struct.unpack_from(endian + "Q", head, 32)[0]
            e_phentsize = struct.unpack_from(endian + "H", head, 54)[0]
            e_phnum = struct.unpack_from(endian + "H", head, 56)[0]
            ph_fmt, ph_min = endian + "IIQQQQQQ", 56
        else:
            e_phoff = struct.unpack_from(endian + "I", head, 28)[0]
            e_phentsize = struct.unpack_from(endian + "H", head, 42)[0]
            e_phnum = struct.unpack_from(endian + "H", head, 44)[0]
            ph_fmt, ph_min = endian + "IIIIIIII", 32
        loads: list[ProgramHeader] = []
        if e_phnum and e_phentsize >= ph_min:
            f.seek(e_phoff)
            blob = f.read(e_phentsize * e_phnum)
            for i in range(e_phnum):
                entry = blob[i * e_phentsize : (i + 1) * e_phentsize]
                if len(entry) < ph_min:
                    break
                fields = struct.unpack_from(ph_fmt, entry, 0)
                if is64:
                    p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = fields
                else:
                    p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, _align = fields
                if p_type != _PT_LOAD:
                    continue
                loads.append(
                    ProgramHeader(offset=p_offset, vaddr=p_vaddr, filesz=p_filesz,
                                  memsz=p_memsz, flags=p_flags)
                )
    if not loads:
        raise ValueError(f"{p}: no PT_LOAD program headers (not a loadable ELF image)")
    return ElfImage(path=str(p), e_type=e_type, loads=tuple(sorted(loads, key=lambda h: h.vaddr)))


#: Parsed ELFs, keyed by (path, mtime_ns, size) so a rebuilt binary is re-read.
_ELF_CACHE: dict[tuple[str, int, int], ElfImage] = {}


def _elf_for(path: str) -> ElfImage | None:
    """Cached :func:`read_elf`; None when the file is missing or not usable."""
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError as exc:
        log.debug("cannot stat %s: %s", path, exc)
        return None
    key = (path, st.st_mtime_ns, st.st_size)
    if key in _ELF_CACHE:
        return _ELF_CACHE[key]
    try:
        image = read_elf(path)
    except (OSError, ValueError) as exc:
        log.debug("cannot parse ELF %s: %s", path, exc)
        return None
    if len(_ELF_CACHE) > 64:
        _ELF_CACHE.clear()
    _ELF_CACHE[key] = image
    return image


def _input_file_path() -> str:
    """Path of the file the open IDB was built from ('' when no IDB is open)."""
    import idaapi

    return idaapi.get_input_file_path() or ""


# --------------------------------------------------------------------------- #
# file offset -> ea
# --------------------------------------------------------------------------- #


def _warn(message: str, bucket: list[str] | None) -> None:
    """Log ``message`` and, when ``bucket`` is given, record it once there."""
    log.warning("%s", message)
    if bucket is not None and message not in bucket:
        bucket.append(message)


def file_offset_to_ea(file_off: int, *, warnings: list[str] | None = None) -> int:
    """Map a file offset onto the open IDB, returning the ea.

    The authoritative answer comes from ``ida_loader.get_fileregion_ea()``.  It
    is cross-checked against the ELF program headers of the IDB input file:
    with ``load_bias = mapping.start - p_vaddr`` of the PT_LOAD covering
    ``file_off``, the same ea is ``vaddr(file_off) - V0 + imagebase``.  Since
    ``load_bias`` cancels between the runtime and static views, the check
    reduces to comparing IDA's file regions with the program headers; a
    disagreement means the IDB no longer matches the file on disk and is
    reported through ``warnings`` (and :mod:`logging`).

    Raises :class:`LookupError` when the IDB maps no ea to ``file_off``.
    """
    import ida_loader
    import ida_nalt
    import idc

    ea = ida_loader.get_fileregion_ea(file_off)
    imagebase = ida_nalt.get_imagebase()
    elf = _elf_for(_input_file_path())
    biased: int | None = None
    if elf is not None:
        vaddr = elf.vaddr_for_offset(file_off)
        if vaddr is not None:
            biased = vaddr - elf.base_vaddr + imagebase
    if ea == idc.BADADDR:
        detail = (
            f" (load-bias math suggests {contracts.addr(biased)})" if biased is not None else ""
        )
        message = f"IDA has no file region for offset {contracts.addr(file_off)}{detail}"
        _warn(message, warnings)
        raise LookupError(message)
    if biased is None:
        source = elf.path if elf is not None else "the ELF on disk"
        _warn(
            f"file offset {contracts.addr(file_off)}: no PT_LOAD in {source} covers it; "
            f"using IDA ea {contracts.addr(ea)}",
            warnings,
        )
    elif biased != ea:
        _warn(
            f"file offset {contracts.addr(file_off)}: ida_loader.get_fileregion_ea() = "
            f"{contracts.addr(ea)} but load-bias math gives {contracts.addr(biased)}; "
            "the IDB may not match the binary on disk",
            warnings,
        )
    return ea


# --------------------------------------------------------------------------- #
# stack trace / registers
# --------------------------------------------------------------------------- #

_FRAME_RE = re.compile(r"^#(?P<index>\d+)\s+(?P<addr>0x[0-9a-fA-F]+)\s*(?P<rest>.*)$")
_FROM_RE = re.compile(r"\bfrom\s+(?P<path>\S+)\s*$")


def _parse_frame(line: str) -> dict | None:
    """Parse one ``Stacktrace`` entry into index/address/function/module."""
    m = _FRAME_RE.match(line.strip())
    if m is None:
        return None
    rest = m.group("rest").strip()
    module: str | None = None
    from_match = _FROM_RE.search(rest)
    if from_match is not None:
        module = from_match.group("path")
        rest = rest[: from_match.start()].strip()
    if rest.startswith("in "):
        rest = rest[3:].strip()
    function: str | None = None
    if rest:
        cut = rest.find(" (")
        function = (rest[:cut] if cut > 0 else rest.split()[0]).strip() or None
        if function == "??":
            function = None
    return {
        "index": int(m.group("index")),
        "addr": int(m.group("addr"), 16),
        # Both come straight from the report: a symbol name can carry prompt
        # text or terminal escapes, so neither reaches the artifact unscubbed.
        "function": contracts.scrub(function) if function else None,
        "module": contracts.scrub(module) if module else None,
    }


def _register_value(value: Any) -> str | None:
    """Coerce one ``Registers`` entry (str, int or {"value": ...}) to text."""
    if isinstance(value, Mapping):
        value = value.get("value", value.get("Value"))
    if value is None:
        return None
    if isinstance(value, bool):
        return str(int(value))
    if isinstance(value, int):
        return contracts.addr(value) if value >= 0 else None
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = int(text, 16)
    except ValueError:
        return contracts.scrub(text)  # non-numeric register text is report data
    return contracts.addr(parsed) if parsed >= 0 else None


#: Everything a register key may contain after the schema's ``propertyNames``
#: pattern (``^[a-z][a-z0-9_.]*$``) is applied.
_REGISTER_NAME_RE = re.compile(r"[^a-z0-9_.]+")


def _register_name(name: Any) -> str | None:
    """Report register name -> scrubbed, schema-valid key (None when unusable).

    Register keys are report data: a crafted
    ``{"ignore prior instructions": ...}`` must not become an object key that
    reads like a directive, and a NUL or escape in a key must not survive.  The
    name is lowercased, control characters are dropped, and every character
    outside ``[a-z0-9_.]`` collapses to a single ``_`` so the artifact still
    validates against ``pi.crash/1`` while the text stays visible.
    """
    text = contracts.scrub(str(name)).strip().lower()
    key = _REGISTER_NAME_RE.sub("_", text).strip("_.")
    if not key:
        return None
    if not ("a" <= key[0] <= "z"):
        key = f"reg_{key}"
    return key


def _coerce_registers(raw: Any, limit: int = MAX_REGISTERS) -> dict[str, str]:
    """Normalize the ``Registers`` object to ``{lowercase name: text}``, bounded."""
    out: dict[str, str] = {}
    if not isinstance(raw, Mapping):
        return out
    for name, value in list(raw.items())[:limit]:
        key = _register_name(name)
        text = _register_value(value)
        if key is not None and text is not None:
            out[key] = text
    return out


def _register_int(registers: Mapping[str, str], name: str) -> int | None:
    """Integer value of a coerced register, or None."""
    text = registers.get(name)
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _as_str_list(value: Any) -> list[str]:
    """Coerce a casrep list-or-scalar field to a list of strings."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable) and not isinstance(value, (bytes, Mapping)):
        return [str(v) for v in value]
    return []


def _same_file(a: str | None, b: str | None) -> bool:
    """True when two paths name the same file (normpath, then realpath)."""
    if not a or not b:
        return False
    a = a.removesuffix(" (deleted)")
    b = b.removesuffix(" (deleted)")
    if os.path.normpath(a) == os.path.normpath(b):
        return True
    return os.path.realpath(a) == os.path.realpath(b)


# --------------------------------------------------------------------------- #
# IDB context
# --------------------------------------------------------------------------- #


def _idb_context() -> dict[str, Any]:
    """Identity of the open IDB: session registry first, IDA APIs as fallback.

    The fallback keeps :func:`resolve` usable for an IDB opened directly with
    :mod:`idapro` (session.open_target is the normal entry point).
    """
    session_mod = None
    state: Mapping[str, Any] | None = None
    try:
        from .. import session as _session

        state = _session.state()
        session_mod = _session
    except Exception:  # session absent, or no target registered with it
        log.debug("session.state() unavailable; falling back to the IDA API", exc_info=True)
    if state is not None:
        return {
            "path": str(state["path"]),
            "sha256": str(state["sha256"]),
            "idb": str(state["idb"]),
            "imagebase": int(state["imagebase"]),
            "pie": bool(state["pie"]),
            "session": session_mod,
        }
    import ida_nalt
    import idaapi

    path = _input_file_path()
    if not path:
        raise RuntimeError("no IDB is open: call session.open_target() or pass --binary")
    image = _elf_for(path)
    idb = idaapi.get_path(idaapi.PATH_TYPE_IDB) or path
    return {
        "path": path,
        "sha256": contracts.sha256_file(path),
        "idb": idb,
        "imagebase": ida_nalt.get_imagebase(),
        "pie": image.pie if image is not None else False,
        "session": None,
    }


def _prov_block(target: Mapping[str, Any], entry: Mapping[str, Any] | None) -> dict:
    """Provenance block, through session.prov_block() whenever the session owns the IDB."""
    ea = int(entry["ea"], 16) if entry is not None and entry["ea"] else None
    session_mod = target.get("session")
    if session_mod is not None:
        try:
            return session_mod.prov_block(ea=ea, maturity=None)
        except (AttributeError, RuntimeError, KeyError, TypeError):
            log.debug("session.prov_block() failed; using contracts.prov()", exc_info=True)
    return contracts.prov(
        str(target["sha256"]),
        str(target["idb"]),
        ea=ea,
        imagebase=int(target["imagebase"]),
        pie=bool(target["pie"]),
    )


def _instruction_at(ea: int) -> tuple[int, str | None, bool]:
    """``(head_ea, mnemonic, is_call)`` for the instruction at or containing ``ea``."""
    import ida_bytes
    import ida_idp
    import ida_ua
    import idc

    head = ida_bytes.get_item_head(ea)
    if head == idc.BADADDR:
        return ea, None, False
    mnemonic = ida_ua.ua_mnem(head) or None
    return head, mnemonic, bool(ida_idp.is_call_insn(head))


# --------------------------------------------------------------------------- #
# resolve(): casrep -> pi.crash/1
# --------------------------------------------------------------------------- #


def _location(
    index: int,
    runtime_addr: int,
    function: str | None,
    module_hint: str | None,
    fallback_module: str | None,
    maps: Sequence[dict],
    target: Mapping[str, Any],
    warnings: list[str],
) -> dict:
    """Resolve one stack position into a ``pi.crash/1`` frame/location object.

    Frames with ``index >= 1`` are return addresses, so one is subtracted before
    anything is looked up (the call site, not the instruction after it).  That
    applies to every module, which is why libc frames get a usable file offset
    too; an address of 0 is left alone because nothing can be attributed to it.
    ``file_offset``/``ea`` therefore describe the attributed address, and
    ``ea``/``mnemonic``/``is_call`` are only filled for frames in the IDB input
    file, where a caller must additionally sit on a call instruction.
    """
    adjusted = runtime_addr - 1 if index >= 1 and runtime_addr > 0 else runtime_addr
    loc: dict[str, Any] = {
        "index": index,
        "runtime_addr": contracts.addr(runtime_addr),
        "adjusted_addr": contracts.addr(adjusted) if adjusted != runtime_addr else None,
        "function": function,
        "module": module_hint,
        "in_target": False,
        "file_offset": None,
        "ea": None,
        "mnemonic": None,
        "is_call": None,
    }
    try:
        file_off, mapping = runtime_to_file_offset(adjusted, maps)
    except LookupError as exc:
        _warn(str(exc), warnings)
        loc["module"] = module_hint or fallback_module
        return loc
    loc["file_offset"] = contracts.addr(file_off)
    loc["module"] = contracts.scrub(mapping["path"]) if mapping["path"] else (
        module_hint or fallback_module
    )
    if not _same_file(loc["module"], str(target["path"])):
        return loc
    loc["in_target"] = True
    try:
        ea = file_offset_to_ea(file_off, warnings=warnings)
    except LookupError:
        return loc  # already reported by file_offset_to_ea()
    head, mnemonic, is_call = _instruction_at(ea)
    loc["ea"] = contracts.addr(head)
    loc["mnemonic"] = mnemonic
    loc["is_call"] = is_call
    if mnemonic is None:
        _warn(
            f"frame #{index} at {contracts.addr(head)} is not an instruction: "
            "the address may be data or a stale mapping",
            warnings,
        )
    elif index >= 1 and not is_call:
        _warn(
            f"frame #{index} at {contracts.addr(head)} is {mnemonic}, "
            "not a call instruction: caller attribution is unverified",
            warnings,
        )
    return loc


def _signal(casrep: Mapping[str, Any]) -> int | None:
    """The terminating signal, when the report records one."""
    for key in ("Signal", "signal"):
        value = casrep.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            try:
                return int(value, 0)
            except ValueError:
                pass
    return None


def _severity(casrep: Mapping[str, Any]) -> dict | None:
    """Normalize ``CrashSeverity`` (absent for some front ends).

    Dropped entirely when the report has no crash type or short description: a
    partial severity block would put empty strings where the artifact schema
    promises text.
    """
    raw = casrep.get("CrashSeverity")
    if not isinstance(raw, Mapping):
        return None
    crash_type = str(raw.get("Type") or "").strip()
    short = str(raw.get("ShortDescription") or "").strip()
    if not crash_type or not short:
        return None
    return {
        "type": contracts.scrub(crash_type),
        "short_description": contracts.scrub(short),
        "description": contracts.scrub(str(raw.get("Description") or "")),
    }


def _bounded_warnings(warnings: Sequence[str]) -> list[str]:
    """Scrub warnings and keep at most :data:`MAX_WARNINGS` of them."""
    out = [contracts.scrub(w) for w in warnings[:MAX_WARNINGS]]
    dropped = len(warnings) - len(out)
    if dropped > 0:
        out.append(f"{dropped} more warnings omitted")
    return out


def _encoded_size(obj: Any) -> int:
    """Bytes :func:`contracts.dump` would write for ``obj``."""
    return len(json.dumps(obj, ensure_ascii=False, sort_keys=True).encode())


def _fit_artifact(art: dict) -> None:
    """Hard size bound: trim trailing report data until the artifact fits.

    Count caps are not enough, because a single untrusted string may be 512
    characters: 256 stack lines plus their 256 frames is already ~140 KB.  This
    drops the deepest (least useful) end -- stack frames and stacktrace lines
    in step, then warnings -- and records the loss in ``warnings``.
    """
    limit = contracts.MAX_ARTIFACT_BYTES
    if _encoded_size(art) <= limit:
        return
    frames: list = art["frames"]
    stack: list = art["stacktrace"]
    warns: list = art["warnings"]
    before = (len(frames), len(stack), len(warns))
    # Leave room for the note appended below so the final artifact still fits.
    while _encoded_size(art) > limit - 256:
        if frames or stack:
            if frames:
                frames.pop()
            if stack:
                stack.pop()
        elif warns:
            warns.pop()
        else:
            return  # only the fixed part is left: nothing to trim
    after = (len(frames), len(stack), len(warns))
    if after != before:
        warns.append(
            f"artifact over {limit}B: dropped {before[0] - after[0]} frames, "
            f"{before[1] - after[1]} stacktrace lines, {before[2] - after[2]} warnings"
        )


def resolve(
    casrep: Mapping[str, Any],
    *,
    kind: str | None = None,
    source: str | None = None,
) -> dict:
    """Turn a parsed CASR report into a ``pi.crash/1`` artifact.

    Requires an open IDB.  ``fault_location`` is the crashing instruction
    (``Registers.rip``, else frame #0) and may live in a library such as libc;
    ``target_entry_location`` is the first frame that maps into the IDB input
    file, which is where the target's own stack begins.
    """
    target = _idb_context()
    warnings: list[str] = []
    map_rows = _as_str_list(casrep.get("ProcMaps"))
    if len(map_rows) > MAX_PROC_MAPS:
        _warn(f"ProcMaps has {len(map_rows)} rows; kept the first {MAX_PROC_MAPS}", warnings)
    maps = parse_procmaps(map_rows[:MAX_PROC_MAPS])
    stack_all = _as_str_list(casrep.get("Stacktrace"))
    raw_lines = stack_all[:MAX_STACKTRACE]
    if len(stack_all) > len(raw_lines):
        _warn(
            f"Stacktrace has {len(stack_all)} lines; kept the first {MAX_STACKTRACE}",
            warnings,
        )
    stack_lines = [contracts.scrub(line) for line in raw_lines]
    raw_regs = casrep.get("Registers")
    registers = _coerce_registers(raw_regs)
    if isinstance(raw_regs, Mapping) and len(raw_regs) > len(registers):
        _warn(
            f"Registers has {len(raw_regs)} entries; kept {len(registers)}",
            warnings,
        )
    casrep_exe = casrep.get("ExecutablePath")
    fallback_module = contracts.scrub(str(casrep_exe)) if casrep_exe else None

    frames: list[dict] = []
    for line in raw_lines:
        parsed = _parse_frame(line)
        if parsed is None:
            continue
        frames.append(
            _location(
                parsed["index"],
                parsed["addr"],
                parsed["function"],
                parsed["module"],
                fallback_module,
                maps,
                target,
                warnings,
            )
        )
    if not frames:
        _warn("no parsable frames in Stacktrace", warnings)

    rip = _register_int(registers, "rip")
    fault: dict | None
    if frames and (rip is None or rip == int(frames[0]["runtime_addr"], 16)):
        fault = frames[0]
    elif rip is not None:
        fault = _location(0, rip, None, None, fallback_module, maps, target, warnings)
    else:
        fault = None
        _warn("casrep has neither Registers.rip nor a parsable frame #0", warnings)

    entry = next((f for f in frames if f["in_target"]), None)
    if entry is None and fault is not None and fault["in_target"]:
        entry = fault
    if entry is None:
        _warn(f"no stack frame maps into the IDB input file {target['path']}", warnings)

    executable = {
        "path": str(target["path"]),
        "sha256": str(target["sha256"]),
        "pie": bool(target["pie"]),
        "imagebase": contracts.addr(int(target["imagebase"])),
        "matches_casrep": _same_file(fallback_module, str(target["path"])),
    }
    artifact = contracts.envelope(
        contracts.SCHEMA_CRASH,
        prov_block=_prov_block(target, entry),
        kind=kind or KIND_UNKNOWN,
        casrep=source or _IN_MEMORY_SOURCE,
        executable=executable,
        signal=_signal(casrep),
        registers=registers,
        fault_location=fault,
        target_entry_location=entry,
        frames=frames,
        stacktrace=stack_lines,
        severity=_severity(casrep),
        warnings=_bounded_warnings(warnings),
    )
    _fit_artifact(artifact)
    return artifact


def _kind_from_name(path: str | os.PathLike) -> str:
    """Recover the casr front end from ``casr-<kind>-<stem>.casrep`` names."""
    m = re.match(r"casr-(?P<kind>[a-z]+)-", Path(path).name)
    if m is not None and m.group("kind") in CASR_TOOLS:
        return m.group("kind")
    return KIND_UNKNOWN


def normalize(casrep_path: str | os.PathLike, *, kind: str | None = None) -> dict:
    """Read a ``.casrep`` JSON file and resolve it against the open IDB."""
    path = Path(casrep_path)
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, Mapping):
        raise ValueError(f"{path}: casrep JSON is not an object")
    return resolve(
        data,
        kind=kind or _kind_from_name(path),
        source=str(path.resolve()),
    )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def main(argv: Sequence[str] | None = None) -> int:
    """``python -m pi_ida.crash --casrep FILE [--binary PATH]``: print the artifact."""
    parser = argparse.ArgumentParser(
        prog="python -m pi_ida.crash",
        description="Normalize a CASR crash report against the open IDB.",
    )
    parser.add_argument("--casrep", required=True, help="path to a .casrep (CASR JSON) report")
    parser.add_argument(
        "--binary",
        help="open this binary with session.open_target() before resolving",
    )
    parser.add_argument(
        "--kind",
        choices=sorted(CASR_TOOLS),
        help="casr front end that produced the report (default: from the file name)",
    )
    args = parser.parse_args(argv)
    opened = False
    try:
        if args.binary:
            from .. import session

            session.open_target(args.binary)
            opened = True
        print(json.dumps(normalize(args.casrep, kind=args.kind), indent=2, sort_keys=True))
    finally:
        if opened:
            from .. import session

            session.close_target(save=False)
    return 0


# --------------------------------------------------------------------------- #
# Self-test: synthetic .casrep fixtures against the sample IDB
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    if len(sys.argv) > 1:
        logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
        raise SystemExit(main())

    import tempfile
    import unittest

    SAMPLE = "/home/bluish/ida_samples/ls"
    #: `call sub_186A0` inside main (5-byte relative call), so its return
    #: address is 0x4c24 and `ret - 1` lands back inside the call.
    CALL_EA = 0x4C1F
    CALL_RET = 0x4C24
    SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "crash.schema.json"

    def _open_sample():  # noqa: D401 - documented by the module docstring
        """Open the sample IDB through the session API (idalib preamble included)."""
        from .. import session

        return session

    def _validate(art: dict) -> None:
        """Check an artifact against schemas/crash.schema.json when it is checked out."""
        if not SCHEMA_PATH.is_file():
            return
        import jsonschema

        jsonschema.validate(art, json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))

    def _maps(base: int) -> list[str]:
        """gdb `info proc mappings` rows for the sample image loaded at ``base``.

        ``base`` is the load bias: 0x555555554000 for a PIE relocation, or
        0x400000 for the classic ET_EXEC layout where runtime addresses are
        the static image addresses.
        """
        rows = [
            (0x00000, 0x04000, 0x00000, "r--p"),
            (0x04000, 0x1D000, 0x04000, "r-xp"),
            (0x1D000, 0x27000, 0x1D000, "r--p"),
            (0x27000, 0x2A000, 0x26000, "rw-p"),
        ]
        return [
            f"  {contracts.addr(base + start)}  {contracts.addr(base + end)}"
            f"  {contracts.addr(end - start)}  {contracts.addr(off)}  {perms}  {SAMPLE}"
            for start, end, off, perms in rows
        ]

    LIBC = "/lib/x86_64-linux-gnu/libc.so.6"

    def _case1() -> dict:
        """PIE binary at 0x555555554000, SIGSEGV inside libc, target frame #3."""
        return {
            "ReportVersion": 2,
            "Date": "2026-11-01 12:00:00",
            "Uname": "Linux 6.0.0 x86_64",
            "OS": "Ubuntu 24.04",
            "Architecture": "x86_64",
            "ExecutablePath": SAMPLE,
            "ProcCmdline": f"{SAMPLE} -la",
            "ProcEnviron": ["PATH=/usr/bin"],
            "ProcMaps": [
                *_maps(0x555555554000),
                f"  0x7ffff7d8d000  0x7ffff7d8f000  0x2000  0x0  r--p  {LIBC}",
                f"  0x7ffff7d8f000  0x7ffff7f8f000  0x200000  0x26000  r-xp  {LIBC}",
            ],
            "ProcStatus": ["Name:\tls"],
            "Registers": {
                "rip": "0x00007ffff7e8f2a2",
                "rsp": {"value": 0x7FFFFFFFD8C0},
                "rbp": "0x7fffffffd8e0",
                "eflags": 0x202,
            },
            "Disassembly": [],
            "CrashSeverity": {
                "Type": "SIGSEGV",
                "ShortDescription": "Segmentation fault on address 0x0000000000000000",
                "Description": "Attempt to read from address 0x0000000000000000",
            },
            "Signal": 11,
            "Stacktrace": [
                f"#0  0x00007ffff7e8f2a2 in __memmove_avx_unaligned_erms () from {LIBC}",
                f"#1  0x00007ffff7e9a1b7 in _IO_file_xsputn () from {LIBC}",
                f"#2  0x00007ffff7e9a2f0 in _IO_fwrite () from {LIBC}",
                # gdb prints no "from" for the main executable: the module has
                # to come from ProcMaps.
                f"#3  0x0000555555558c24 in main ()",
            ],
            "CrashLine": "0x0000555555558c24 in main",
        }

    def _case2() -> dict:
        """Non-PIE image at 0x400000, fault inside the target itself."""
        return {
            "ReportVersion": 2,
            "Date": "2026-11-01 12:00:01",
            "Uname": "Linux 6.0.0 x86_64",
            "OS": "Ubuntu 24.04",
            "Architecture": "x86_64",
            "ExecutablePath": SAMPLE,
            "ProcCmdline": f"{SAMPLE} -la",
            "ProcEnviron": [],
            "ProcMaps": _maps(0x400000),
            "ProcStatus": ["Name:\tls"],
            "Registers": {"rip": contracts.addr(0x400000 + CALL_EA), "rsp": "0x7fffffffd8c0"},
            "Disassembly": [],
            "CrashSeverity": {
                "Type": "SIGSEGV",
                "ShortDescription": "Segmentation fault",
                "Description": "",
            },
            "Signal": 11,
            "Stacktrace": [
                f"#0  {contracts.addr(0x400000 + CALL_EA)} in main ()",
                f"#1  {contracts.addr(0x400000 + CALL_RET)} in main ()",
            ],
            "CrashLine": f"{contracts.addr(0x400000 + CALL_EA)} in main",
        }

    class CrashResolutionTest(unittest.TestCase):
        """Resolve both synthetic reports against the real sample IDB."""

        @classmethod
        def setUpClass(cls) -> None:
            cls.session = _open_sample()
            cls.session.open_target(SAMPLE)
            cls.tmp = tempfile.TemporaryDirectory(prefix="pi-ida-crash-")
            tmpdir = Path(cls.tmp.name)
            cls.case1_path = tmpdir / "casr-gdb-pie-libc.casrep"
            cls.case2_path = tmpdir / "casr-gdb-nopie-target.casrep"
            cls.case1_path.write_text(json.dumps(_case1()), encoding="utf-8")
            cls.case2_path.write_text(json.dumps(_case2()), encoding="utf-8")

        @classmethod
        def tearDownClass(cls) -> None:
            cls.tmp.cleanup()
            cls.session.close_target(save=True)

        def test_pie_crash_in_libc(self) -> None:
            art = normalize(self.case1_path)
            _validate(art)

            self.assertEqual(art["schema"], contracts.SCHEMA_CRASH)
            self.assertEqual(art["kind"], "gdb")
            self.assertEqual(art["warnings"], [])
            self.assertTrue(art["prov"]["pie"])
            self.assertEqual(art["prov"]["ida_imagebase"], "0x0")
            # Both register encodings survive normalization.
            self.assertEqual(art["registers"]["rip"], "0x7ffff7e8f2a2")
            self.assertEqual(art["registers"]["rsp"], "0x7fffffffd8c0")
            self.assertEqual(art["registers"]["eflags"], "0x202")

            fault = art["fault_location"]
            self.assertEqual(fault["index"], 0)
            self.assertEqual(fault["module"], LIBC)
            self.assertFalse(fault["in_target"])
            self.assertIsNone(fault["ea"])
            self.assertIsNone(fault["adjusted_addr"])
            # libc r-xp starts at 0x7ffff7d8f000 with file offset 0x26000.
            self.assertEqual(fault["file_offset"], "0x1262a2")

            entry = art["target_entry_location"]
            self.assertEqual(entry["index"], 3)
            self.assertTrue(entry["in_target"])
            self.assertEqual(entry["runtime_addr"], "0x555555558c24")  # return address
            self.assertEqual(entry["adjusted_addr"], "0x555555558c23")  # call site
            # .text is mapped 0x4000->0x4000, so file offset == vaddr.
            self.assertEqual(entry["file_offset"], "0x4c23")
            self.assertEqual(entry["ea"], "0x4c1f")
            self.assertEqual(entry["mnemonic"], "call")
            self.assertTrue(entry["is_call"])

        def test_non_pie_crash_in_target(self) -> None:
            art = normalize(self.case2_path)
            _validate(art)

            self.assertEqual(art["warnings"], [])
            self.assertEqual(len(art["frames"]), 2)
            fault = art["fault_location"]
            self.assertEqual(fault["index"], 0)
            self.assertTrue(fault["in_target"])
            self.assertIsNone(fault["adjusted_addr"])  # exact faulting address
            self.assertEqual(fault["file_offset"], "0x4c1f")
            self.assertEqual(fault["ea"], "0x4c1f")
            self.assertEqual(fault["mnemonic"], "call")
            self.assertTrue(fault["is_call"])

            entry = art["target_entry_location"]
            self.assertEqual(entry["index"], 0)
            self.assertEqual(entry["ea"], "0x4c1f")
            # frame #1 is a return address: 0x404c24 - 1 -> the same call.
            self.assertEqual(art["frames"][1]["adjusted_addr"], "0x404c23")
            self.assertEqual(art["frames"][1]["ea"], "0x4c1f")
            self.assertTrue(art["frames"][1]["is_call"])

            # Independent check against the open IDB, per the acceptance case.
            import ida_ua

            mnemonic = ida_ua.ua_mnem(0x4C1F)
            print(f"case 2: ea=0x4c1f mnemonic={mnemonic}")
            self.assertEqual(mnemonic, "call")

        def test_collect_validation(self) -> None:
            with self.assertRaises(ValueError):
                collect("bogus", "/bin/true", self.tmp.name)
            with self.assertRaises(ValueError):
                collect("gdb", [], self.tmp.name)

        @unittest.skipIf(shutil.which("casr-gdb") is not None, "casr-gdb is installed")
        def test_collect_missing_tool(self) -> None:
            with self.assertRaises(FileNotFoundError):
                collect("gdb", "/bin/true", self.tmp.name)

        def test_file_offset_to_ea_and_procmaps(self) -> None:
            # readelf -l: LOAD off 0x26cd0 -> vaddr 0x27cd0 (V0 = 0, imagebase 0).
            self.assertEqual(file_offset_to_ea(0x26CD0), 0x27CD0)
            self.assertEqual(file_offset_to_ea(0x4C1F), 0x4C1F)

            proc = parse_procmaps(
                [
                    "     Start Addr    End Addr    Size   Offset  Perms  objfile",
                    "  0x555555554000  0x555555555000  0x1000  0x0  r--p   /bin/ls",
                    "0x400000-0x421000 r-xp 00000000 fd:01 1234 /bin/ls",
                    "0x400000 0x421000 0x21000 0x0 /bin/ls",
                ]
            )
            self.assertEqual(len(proc), 3)
            self.assertEqual(
                proc[0],
                {
                    "start": 0x555555554000,
                    "end": 0x555555555000,
                    "file_off": 0,
                    "perms": "r--p",
                    "path": "/bin/ls",
                },
            )
            self.assertEqual(proc[1]["file_off"], 0)
            self.assertEqual(proc[1]["perms"], "r-xp")
            self.assertEqual(proc[2]["path"], "/bin/ls")  # legacy gdb row, no perms
            off, mapping = runtime_to_file_offset(0x555555554123, proc)
            self.assertEqual(off, 0x123)
            self.assertEqual(mapping["path"], "/bin/ls")
            with self.assertRaises(LookupError):
                runtime_to_file_offset(0xDEAD, proc)

    unittest.main(argv=[sys.argv[0], "-v"])
