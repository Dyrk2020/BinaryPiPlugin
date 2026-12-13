"""Pure-Python ELF64 metadata and ``.eh_frame_hdr`` FDE parser (no IDA dependency).

Centralizes binary header, section, PT_LOAD, PIE, PLT, and FDE table parsing
previously duplicated across ``session``, ``graph``, and ``crash``.
"""
from __future__ import annotations

import os
import struct
from bisect import bisect_right
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
ET_DYN = 3
PT_LOAD = 1
PLT_SECTIONS = (".plt", ".plt.sec", ".plt.got", ".plt.bnd", ".iplt")


def is_pie(path: str | os.PathLike[str]) -> bool:
    """True when the ELF header says ``ET_DYN`` (PIE executable / shared object)."""
    with open(path, "rb") as f:
        header = f.read(20)
    if len(header) < 18 or header[:4] != ELF_MAGIC:
        return False
    order = ">" if header[5] == 2 else "<"
    return struct.unpack_from(f"{order}H", header, 16)[0] == ET_DYN


def read_sections(path: str | os.PathLike[str]) -> dict[str, tuple[int, int, int]]:
    """Return ``name -> (addr, file_offset, size)`` from an ELF64 section table."""
    out: dict[str, tuple[int, int, int]] = {}
    with open(path, "rb") as fh:
        ehdr = fh.read(64)
        if len(ehdr) < 64 or ehdr[:4] != ELF_MAGIC or ehdr[4] != 2:
            return out
        (e_shoff,) = struct.unpack_from("<Q", ehdr, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", ehdr, 0x3A)
        if not e_shoff or not e_shnum:
            return out
        fh.seek(e_shoff)
        table = fh.read(e_shentsize * e_shnum)
        if len(table) < e_shentsize * e_shnum:
            return out
        headers = [
            struct.unpack_from("<IIQQQQIIQQ", table, i * e_shentsize)
            for i in range(e_shnum)
        ]
        if e_shstrndx >= len(headers):
            return out
        str_off, str_size = headers[e_shstrndx][4], headers[e_shstrndx][5]
        fh.seek(str_off)
        names = fh.read(str_size)
        for sh in headers:
            name_off, _type, _flags, addr, offset, size = (
                sh[0], sh[1], sh[2], sh[3], sh[4], sh[5]
            )
            end = names.find(b"\x00", name_off)
            if end < 0:
                continue
            name = names[name_off:end].decode("ascii", "replace")
            out[name] = (int(addr), int(offset), int(size))
    return out


def plt_ranges(path: str | os.PathLike[str]) -> list[tuple[int, int]]:
    """Sorted ``(start_ea, end_ea)`` ranges of linker call-stub sections."""
    try:
        sections = read_sections(path)
    except OSError:
        return []
    return sorted(
        (addr, addr + size)
        for name, (addr, _offset, size) in sections.items()
        if name in PLT_SECTIONS and size
    )


def pt_load_segments(path: str | os.PathLike[str]) -> list[dict[str, int]]:
    """Return ``PT_LOAD`` program headers as ``{offset, vaddr, filesz, memsz, flags}``."""
    out: list[dict[str, int]] = []
    with open(path, "rb") as fh:
        ehdr = fh.read(64)
        if len(ehdr) < 64 or ehdr[:4] != ELF_MAGIC or ehdr[4] != 2:
            return out
        (e_phoff,) = struct.unpack_from("<Q", ehdr, 0x20)
        e_phentsize, e_phnum = struct.unpack_from("<HH", ehdr, 0x36)
        if not e_phoff or not e_phnum:
            return out
        fh.seek(e_phoff)
        blob = fh.read(e_phentsize * e_phnum)
        for i in range(e_phnum):
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _align = (
                struct.unpack_from("<IIQQQQQQ", blob, i * e_phentsize)
            )
            if p_type == PT_LOAD:
                out.append(
                    {
                        "offset": int(p_offset),
                        "vaddr": int(p_vaddr),
                        "filesz": int(p_filesz),
                        "memsz": int(p_memsz),
                        "flags": int(p_flags),
                    }
                )
    return out


def _uleb(blob: bytes, off: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = blob[off]
        off += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            return value, off


def _sleb(blob: bytes, off: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = blob[off]
        off += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            if byte & 0x40:
                value -= 1 << shift
            return value, off


def _decode_eh_pe(blob: bytes, off: int, encoding: int, base: int) -> tuple[int, int]:
    fmt = encoding & 0x0F
    application = encoding & 0x70
    if fmt == 0x03:
        value, size = struct.unpack_from("<I", blob, off)[0], 4
    elif fmt == 0x0B:
        value, size = struct.unpack_from("<i", blob, off)[0], 4
    elif fmt == 0x04:
        value, size = struct.unpack_from("<Q", blob, off)[0], 8
    elif fmt == 0x0C:
        value, size = struct.unpack_from("<q", blob, off)[0], 8
    elif fmt == 0x02:
        value, size = struct.unpack_from("<H", blob, off)[0], 2
    elif fmt == 0x0A:
        value, size = struct.unpack_from("<h", blob, off)[0], 2
    elif fmt == 0x01:
        value, next_off = _uleb(blob, off)
        size = next_off - off
    elif fmt == 0x09:
        value, next_off = _sleb(blob, off)
        size = next_off - off
    else:
        raise ValueError(f"unsupported DW_EH_PE format 0x{fmt:x}")
    if application == 0x10:
        value += base + off
    elif application == 0x30:
        value += base
    return value, off + size


def parse_fde_table(path: str | os.PathLike[str]) -> tuple[list[int], list[int]]:
    """Return sorted ``(starts, ends)`` from ``.eh_frame_hdr``; empty when absent."""
    try:
        sections = read_sections(Path(path))
        addr, offset, size = sections[".eh_frame_hdr"]
    except Exception:  # noqa: BLE001
        return [], []
    if size < 4:
        return [], []
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            blob = fh.read(size)
        version, eh_enc, count_enc, table_enc = blob[0], blob[1], blob[2], blob[3]
        if version != 1:
            return [], []
        off = 4
        _eh_ptr, off = _decode_eh_pe(blob, off, eh_enc, addr)
        count, off = _decode_eh_pe(blob, off, count_enc, addr)
        starts: list[int] = []
        for _ in range(int(count)):
            location, off = _decode_eh_pe(blob, off, table_enc, addr)
            _fde, off = _decode_eh_pe(blob, off, table_enc, addr)
            starts.append(int(location))
    except Exception:  # noqa: BLE001
        return [], []
    starts = sorted({s for s in starts if s})
    if not starts:
        return [], []
    ends = starts[1:] + [starts[-1] + 0x1000]
    return starts, ends


def fde_containing(starts: list[int], ends: list[int], ea: int) -> int | None:
    """Start of the FDE covering ``ea``, or ``None``."""
    if not starts:
        return None
    idx = bisect_right(starts, ea) - 1
    if idx < 0:
        return None
    return starts[idx] if ea < ends[idx] else None
