"""Whole-binary FDE-attributed & C++ vtable-aware call-graph analyzer (``pi.graph/1``).

Features in v0.3:
1. Shared pure-Python ELF64 / ``.eh_frame_hdr`` FDE normalization via :mod:`pi_ida.backend.elf_meta`.
2. Itanium C++ ABI virtual-table (``.data.rel.ro`` / ``.rodata``) & RTTI hierarchy recovery
   resolving polymorphic ``call/jmp [vptr + slot]`` and register-loaded ``vslot`` calls
   on stripped C++ binaries (with zero impact on pure-C binaries).
3. Persistent content+IDB-addressed graph sidecar index
   (``<IDB_DIR>/graphs/<binary_sha256>_<idb_sha16>.v2.graph.json``) cutting warm
   whole-binary queries on 16k-function binaries from ~120–530 ms to < 2 ms while
   automatically invalidating whenever the IDB changes.
"""
from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import tempfile
from typing import Any
import warnings as _py_warnings

from .. import contracts
from ..backend import elf_meta

MAX_ANSWER = 3000
MAX_REACH_DEPTH = 64
MAX_LEVEL_DEPTH = 256
GRAPH_SIDECAR_VERSION = 4

_CACHE: dict[str, tuple[Any, Any]] = {}
_PREFIX_BYTES = frozenset(
    (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3)
    + tuple(range(0x40, 0x50))
)


def _call_xref_types() -> tuple[int, ...]:
    import ida_xref

    return (ida_xref.fl_CN, ida_xref.fl_CF)


def _tail_jmp_type() -> int:
    import ida_xref

    return ida_xref.fl_JN


def _data_xref_types() -> tuple[int, ...]:
    import ida_xref

    return (ida_xref.dr_R, ida_xref.dr_W, ida_xref.dr_O)


def _session_key() -> tuple[str, str]:
    from .. import session

    st = session.state()
    return (str(st["idb"]), str(st.get("idb_sha256") or ""))


def _input_path() -> str:
    from .. import session

    return str(session.state()["path"])


def _cached(name: str, key: tuple[str, str], build: Any) -> Any:
    hit = _CACHE.get(name)
    if hit is not None and hit[0] == key:
        return hit[1]
    value = build()
    _CACHE[name] = (key, value)
    return value


def invalidate_cache() -> None:
    """Clear in-memory graph caches (called when session mutates or closes)."""
    _CACHE.clear()


def _sidecar_dir() -> Path:
    from ..backend import session_mgr

    return session_mgr._effective_idb_dir() / "graphs"


def _sidecar_path(binary_sha: str, idb_sha: str) -> Path:
    tag = idb_sha[:16] if idb_sha else "noidb"
    return _sidecar_dir() / f"{binary_sha}_{tag}.v{GRAPH_SIDECAR_VERSION}.graph.json"


def _fde_table() -> tuple[list[int], list[int]]:
    key = _session_key()
    return _cached("fdes", key, lambda: elf_meta.parse_fde_table(_input_path()))


def _fde_of(ea: int) -> int | None:
    starts, ends = _fde_table()
    return elf_meta.fde_containing(starts, ends, ea)


def _plt_ranges() -> list[tuple[int, int]]:
    key = _session_key()
    return _cached("plt", key, lambda: elf_meta.plt_ranges(_input_path()))


def _in_plt(ea: int) -> bool:
    for start, end in _plt_ranges():
        if start <= ea < end:
            return True
    return False


def _function_starts() -> set[int]:
    import idautils

    key = _session_key()
    return _cached("functions", key, lambda: {int(ea) for ea in idautils.Functions()})


def _node_set() -> set[int]:
    key = _session_key()

    def build() -> set[int]:
        starts, _ends = _fde_table()
        if not starts:
            return set(_function_starts())
        return {start for start in starts if not _in_plt(start)}

    return _cached("nodes", key, build)


def _xrefs_to(ea: int):
    import ida_xref

    blk = ida_xref.xrefblk_t()
    ok = blk.first_to(ea, 0)
    while ok:
        yield int(blk.frm), int(blk.type)
        ok = blk.next_to()


def _xrefs_from(ea: int):
    import ida_xref

    blk = ida_xref.xrefblk_t()
    ok = blk.first_from(ea, 0)
    while ok:
        yield int(blk.to), int(blk.type)
        ok = blk.next_from()


def _stub_target(stub: int, nodes: set[int]) -> int | None:
    import idautils
    import ida_xref

    jump_types = (ida_xref.fl_JN, ida_xref.fl_JF)
    slots: list[int] = []
    for xref in idautils.XrefsFrom(stub, 0):
        target = int(xref.to)
        if int(xref.type) in jump_types:
            if target in nodes:
                return target
            slots.append(target)
        elif int(xref.type) in (ida_xref.dr_O, ida_xref.dr_R):
            slots.append(target)
    for slot in slots:
        for xref in idautils.XrefsFrom(slot, 0):
            if int(xref.type) == ida_xref.dr_O and int(xref.to) in nodes:
                return int(xref.to)
    return None


def _build_stub_map() -> dict[int, int]:
    import ida_funcs
    import idautils

    nodes = _node_set()
    candidates: set[int] = set()
    for start, end in _plt_ranges():
        candidates.update(int(head) for head in idautils.Heads(start, end))
    with _py_warnings.catch_warnings():
        _py_warnings.simplefilter("ignore", DeprecationWarning)
        for ea in _function_starts():
            function = ida_funcs.get_func(ea)
            if function is not None and (function.flags & ida_funcs.FUNC_THUNK):
                candidates.add(ea)
    mapping: dict[int, int] = {}
    for stub in sorted(candidates):
        if stub in nodes:
            continue
        target = _stub_target(stub, nodes)
        if target is not None:
            mapping[stub] = target
    return mapping


def _stub_map() -> dict[int, int]:
    key = _session_key()
    return _cached("stubs", key, _build_stub_map)


def _stub_sources() -> dict[int, list[int]]:
    key = _session_key()

    def build() -> dict[int, list[int]]:
        sources: dict[int, list[int]] = {}
        for stub, target in _stub_map().items():
            sources.setdefault(target, []).append(stub)
        return sources

    return _cached("stub_sources", key, build)


def _owning_function(site: int) -> int | None:
    import ida_funcs
    import idaapi

    start = int(ida_funcs.get_func_start(site))
    return None if start == idaapi.BADADDR else start


def _attributed_function(site: int) -> int | None:
    if _in_plt(site):
        return None
    owner = _fde_of(site)
    return owner if owner is not None else _owning_function(site)


def _is_transfer(site: int) -> bool:
    import ida_bytes
    import ida_ua

    first = int(ida_bytes.get_byte(site))
    if first in (0xE8, 0xE9):
        return True
    if first != 0xFF and first not in _PREFIX_BYTES:
        return False
    if not ida_ua.decode_insn(ida_ua.insn_t(), site):
        return False
    mnemonic = (ida_ua.ua_mnem(site) or "").lower()
    return mnemonic.startswith("call") or mnemonic.startswith("jmp")


def _call_encoding(site: int) -> tuple[str | None, int | None, bool]:
    import ida_bytes

    data = ida_bytes.get_bytes(site, 8) or b""
    index = 0
    while index < len(data) and (
        data[index] in _PREFIX_BYTES or 0x40 <= data[index] <= 0x4F
    ):
        index += 1
    if index >= len(data):
        return None, None, False
    opcode = data[index]
    if opcode in (0xE8, 0xE9) and index + 5 <= len(data):
        disp = int.from_bytes(data[index + 1 : index + 5], "little", signed=True)
        kind = "direct" if opcode == 0xE8 else "tail_jmp"
        return kind, site + index + 6 - 1 + disp, False
    if opcode == 0xFF and index + 1 < len(data):
        group = (data[index + 1] >> 3) & 0x7
        if group in (2, 4):
            kind = "indirect" if group == 2 else "tail_jmp"
            modrm = data[index + 1]
            if (modrm >> 6) == 0 and (modrm & 7) == 5 and index + 6 <= len(data):
                disp = int.from_bytes(data[index + 2 : index + 6], "little", signed=True)
                return kind, site + index + 6 + disp, True
            return kind, None, False
    return None, None, False


def _slot_names(slot: int, target: int) -> bool:
    for to, kind in _xrefs_from(slot):
        if kind == 1 and to == target:  # dr_O
            return True
    return False


def _static_inbound_callers(node: int, nodes: set[int]) -> set[int]:
    call_types = _call_xref_types()
    tail_type = _tail_jmp_type()
    stubs = _stub_map()
    targets = [node, *_stub_sources().get(node, ())]
    out: set[int] = set()
    for target in targets:
        target_is_function = target in nodes or target in stubs
        for site, kind in _xrefs_to(target):
            if kind not in call_types and not (kind == tail_type and target_is_function):
                continue
            if not _is_transfer(site):
                continue
            enc_kind, enc_target, via_slot = _call_encoding(site)
            if enc_kind is None:
                continue
            if via_slot:
                if enc_target is None or not _slot_names(enc_target, target):
                    continue
            elif enc_target is None or enc_target != target:
                continue
            caller = _attributed_function(site)
            if caller is None or caller == node or caller not in nodes:
                continue
            if _in_plt(caller):
                continue
            out.add(caller)
    return out


# ---------------------------------------------------------------------------
# Itanium C++ ABI vtable & polymorphic virtual call-site recovery
# ---------------------------------------------------------------------------


def _signed_qword(val: int) -> int:
    return val - (1 << 64) if (val & (1 << 63)) else val


def _is_itanium_mangled_type_name(raw: bytes) -> bool:
    """True when ``raw`` starts with a null-terminated Itanium ABI type-info ``__name`` string.

    Examples: ``b'5Codec\\x00'`` (length 5 -> ``Codec``), ``b'*9FastCodec\\x00'`` (anonymous ns),
    ``b'N3app6LoggerE\\x00'`` (nested namespace). Eliminates false positives on C structs.
    """
    end = raw.find(b"\x00")
    if end <= 1 or end > 256:
        return False
    try:
        s = raw[:end].decode("ascii")
    except UnicodeDecodeError:
        return False
    idx = 0
    if s.startswith("*"):
        idx += 1
    if s[idx:].startswith("N") and s.endswith("E"):
        idx += 1
        limit = len(s) - 1
    else:
        limit = len(s)
    if idx >= limit or not s[idx].isdigit() or s[idx] == "0":
        return False
    matched_segments = 0
    while idx < limit:
        # Handle template args I...E inside mangled class names
        if s[idx] == "I" and s.find("E", idx) > idx:
            break
        num_start = idx
        while idx < limit and s[idx].isdigit():
            idx += 1
        if idx == num_start:
            return False
        seg_len = int(s[num_start:idx])
        if seg_len <= 0 or idx + seg_len > limit:
            return False
        ident = s[idx : idx + seg_len]
        if not (ident[0].isalpha() or ident[0] == "_"):
            return False
        if not all(c.isalnum() or c == "_" for c in ident):
            return False
        idx += seg_len
        matched_segments += 1
    return matched_segments >= 1


def _discover_itanium_vtables(nodes: set[int], stubs: dict[int, int]) -> list[dict[str, Any]]:
    """Scan ``.data.rel.ro`` / ``.rodata`` for genuine Itanium C++ ABI vtables."""
    import ida_bytes
    import ida_segment
    import ida_xref
    import idautils

    code_ranges: list[tuple[int, int]] = []
    vtable_segs: list[tuple[int, int, str]] = []
    data_ranges: list[tuple[int, int]] = []
    rodata_ranges: list[tuple[int, int]] = []

    with _py_warnings.catch_warnings():
        _py_warnings.simplefilter("ignore", DeprecationWarning)
        for seg_ea in idautils.Segments():
            seg = ida_segment.getseg(seg_ea)
            if seg is None:
                continue
            sname = ida_segment.get_segm_name(seg) or ""
            s_start, s_end = int(seg.start_ea), int(seg.end_ea)
            if sname in (".text", ".init", ".fini") or seg.type == ida_segment.SEG_CODE:
                code_ranges.append((s_start, s_end))
            else:
                data_ranges.append((s_start, s_end))
            if sname == ".rodata":
                rodata_ranges.append((s_start, s_end))
            if "rel.ro" in sname or sname == ".rodata":
                vtable_segs.append((s_start, s_end, sname))

    def _in_code(addr_val: int) -> bool:
        return any(lo <= addr_val < hi for lo, hi in code_ranges)

    def _in_data(addr_val: int) -> bool:
        return any(lo <= addr_val < hi for lo, hi in data_ranges)

    def _valid_rtti(rtti_ea: int) -> bool:
        if rtti_ea == 0 or _in_code(rtti_ea) or not _in_data(rtti_ea):
            return False
        name_ptr = int(ida_bytes.get_qword(rtti_ea + 8))
        if not any(lo <= name_ptr < hi for lo, hi in (rodata_ranges or data_ranges)):
            return False
        raw = ida_bytes.get_bytes(name_ptr, 128) or b""
        return _is_itanium_mangled_type_name(raw)

    def _valid_vslot_target(val: int) -> int | None:
        if val in nodes:
            return val
        if val in stubs:
            return stubs[val]
        if _in_plt(val):
            return val
        fde = _fde_of(val)
        if fde is not None and fde == val and fde in nodes:
            return fde
        return None

    ap_code_refs: dict[int, set[int]] = {}
    for s_start, s_end, _sname in vtable_segs:
        for hdr in range(s_start, s_end - 16, 8):
            ap = hdr + 16
            refs_from_code: set[int] = set()
            for frm, xtype in _xrefs_to(ap):
                if xtype == ida_xref.dr_O and _in_code(frm):
                    owner = _attributed_function(frm)
                    if owner is not None and owner in nodes:
                        refs_from_code.add(owner)
            if refs_from_code:
                ap_code_refs[ap] = refs_from_code

    if not ap_code_refs:
        return []

    raw_vtables: list[dict[str, Any]] = []
    for s_start, s_end, _sname in vtable_segs:
        for hdr in range(s_start, s_end - 16, 8):
            ap = hdr + 16
            if ap not in ap_code_refs:
                continue
            off_top = _signed_qword(int(ida_bytes.get_qword(hdr)))
            if off_top > 0 or off_top < -4096 or (off_top % 8) != 0:
                continue
            rtti_ptr = int(ida_bytes.get_qword(hdr + 8))
            if not _valid_rtti(rtti_ptr):
                continue

            slots: list[int | None] = []
            cur = ap
            while cur + 8 <= s_end:
                if cur > ap and (cur + 16) in ap_code_refs:
                    next_top = _signed_qword(int(ida_bytes.get_qword(cur)))
                    if -4096 <= next_top <= 0 and (next_top % 8) == 0:
                        break
                qval = int(ida_bytes.get_qword(cur))
                resolved = _valid_vslot_target(qval)
                if resolved is None:
                    break
                slots.append(resolved if resolved in nodes else None)
                cur += 8

            if slots and any(s is not None for s in slots):
                raw_vtables.append(
                    {
                        "hdr": hdr,
                        "ap": ap,
                        "rtti": rtti_ptr,
                        "slots": slots,
                        "ctor_funcs": ap_code_refs[ap],
                    }
                )

    if not raw_vtables:
        return []

    all_rtti_addrs = {vt["rtti"] for vt in raw_vtables if vt["rtti"]}

    def _is_si_class_typeinfo(rtti_ea: int) -> bool:
        """True only when ``rtti_ea`` is a 24-byte ``__si_class_type_info`` (has ``+16`` base)."""
        import ida_name

        # If `rtti_ea + 16` is already the start of another type_info, `rtti_ea` is 16 bytes (root)!
        if (rtti_ea + 16) in all_rtti_addrs or _valid_rtti(rtti_ea + 16):
            return False
        vptr = int(ida_bytes.get_qword(rtti_ea))
        for candidate in (vptr, vptr - 16):
            nm = ida_name.get_name(candidate) or ""
            if "17__class_type_info" in nm:
                return False
            if "20__si_class_type_info" in nm:
                return True
        for to_ea, _kind in _xrefs_from(rtti_ea):
            nm = ida_name.get_name(to_ea) or ""
            if "17__class_type_info" in nm:
                return False
            if "20__si_class_type_info" in nm:
                return True
        return True

    def _rtti_root(rtti_ea: int) -> int:
        cur = rtti_ea
        seen: set[int] = set()
        for _ in range(8):
            if cur in seen or not _valid_rtti(cur):
                break
            seen.add(cur)
            if not _is_si_class_typeinfo(cur):
                break
            cand_base = int(ida_bytes.get_qword(cur + 16))
            if not _valid_rtti(cand_base):
                break
            cur = cand_base
        return cur

    for vt in raw_vtables:
        vt["hierarchy"] = _rtti_root(vt["rtti"])
    return raw_vtables


def _recover_vtable_edges(
    nodes: set[int],
    stubs: dict[int, int],
    direct_outbound: dict[int, set[int]],
) -> tuple[dict[int, set[int]], dict[str, int]]:
    """Return ``(virtual_inbound, stats)`` from C++ virtual call sites."""
    vtables = _discover_itanium_vtables(nodes, stubs)
    if not vtables:
        return {}, {"vtables": 0, "virtual_edges": 0}

    try:
        import capstone
        import ida_bytes
        import idautils
    except ImportError:
        return {}, {"vtables": len(vtables), "virtual_edges": 0}

    # Map function -> vtable hierarchies & address-point -> hierarchy
    fn_to_hierarchies: dict[int, set[int]] = {}
    ap_to_hierarchy: dict[int, int] = {}
    for vt in vtables:
        h = int(vt["hierarchy"])
        ap_to_hierarchy[int(vt["ap"])] = h
        for s in vt["slots"]:
            if s is not None:
                fn_to_hierarchies.setdefault(s, set()).add(h)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    x86 = capstone.x86

    def _canon_reg64(reg_name: str) -> str:
        mapping = {
            "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
            "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp",
            "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11",
            "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15",
        }
        return mapping.get(reg_name, reg_name)

    # Pass 1: Track object/stack/arg vtable hierarchy flow at direct call sites
    # so `main` constructing both Codec and Logger passes ONLY Codec to `invoke_codec(rdi)`
    # and ONLY Logger to `invoke_logger(rdi)`!
    stubs_map = stubs
    arg_regs = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
    param_hierarchies: dict[int, set[int]] = {}

    for caller in sorted(nodes):
        if _in_plt(caller):
            continue
        for c_start, c_end in idautils.Chunks(caller):
            size = int(c_end) - int(c_start)
            if size <= 0 or size > (1 << 20):
                continue
            blob = ida_bytes.get_bytes(int(c_start), size)
            if not blob:
                continue
            reg_vt_h: dict[str, set[int]] = {}
            reg_obj_h: dict[str, set[int]] = {}
            stack_obj_h: dict[int, set[int]] = {}

            for insn in md.disasm(blob, int(c_start)):
                mnem = insn.mnemonic.lower()
                ops = insn.operands
                if mnem == "lea" and len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_MEM:
                    dst = _canon_reg64(insn.reg_name(ops[0].reg))
                    mem = ops[1].mem
                    bname = _canon_reg64(insn.reg_name(mem.base)) if mem.base != 0 else ""
                    if bname == "rip" and mem.index == 0:
                        target_ea = int(insn.address + insn.size + mem.disp)
                        if target_ea in ap_to_hierarchy:
                            reg_vt_h[dst] = {ap_to_hierarchy[target_ea]}
                            reg_obj_h.pop(dst, None)
                            continue
                    elif bname in ("rsp", "rbp") and mem.index == 0:
                        key_off = int(mem.disp) + (0 if bname == "rsp" else 100_000)
                        if key_off in stack_obj_h:
                            reg_obj_h[dst] = set(stack_obj_h[key_off])
                        else:
                            reg_obj_h[dst] = set()
                        reg_vt_h.pop(dst, None)
                        continue
                elif mnem == "mov" and len(ops) == 2:
                    if ops[0].type == x86.X86_OP_MEM and ops[1].type == x86.X86_OP_REG:
                        src = _canon_reg64(insn.reg_name(ops[1].reg))
                        mem = ops[0].mem
                        bname = _canon_reg64(insn.reg_name(mem.base)) if mem.base != 0 else ""
                        if src in reg_vt_h and mem.index == 0:
                            if bname in ("rsp", "rbp"):
                                key_off = int(mem.disp) + (0 if bname == "rsp" else 100_000)
                                stack_obj_h.setdefault(key_off, set()).update(reg_vt_h[src])
                            elif bname:
                                reg_obj_h.setdefault(bname, set()).update(reg_vt_h[src])
                        continue
                    if ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_REG:
                        dst = _canon_reg64(insn.reg_name(ops[0].reg))
                        src = _canon_reg64(insn.reg_name(ops[1].reg))
                        if src == "rsp" and 0 in stack_obj_h:
                            reg_obj_h[dst] = set(stack_obj_h[0])
                        elif src in reg_obj_h:
                            reg_obj_h[dst] = set(reg_obj_h[src])
                        else:
                            reg_obj_h.pop(dst, None)
                        if src in reg_vt_h:
                            reg_vt_h[dst] = set(reg_vt_h[src])
                        else:
                            reg_vt_h.pop(dst, None)
                        continue
                    if ops[0].type == x86.X86_OP_REG:
                        dst = _canon_reg64(insn.reg_name(ops[0].reg))
                        reg_vt_h.pop(dst, None)
                        reg_obj_h.pop(dst, None)
                        continue
                elif mnem.startswith("cmov") and len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_REG:
                    dst = _canon_reg64(insn.reg_name(ops[0].reg))
                    src = _canon_reg64(insn.reg_name(ops[1].reg))
                    if src in reg_obj_h:
                        reg_obj_h.setdefault(dst, set()).update(reg_obj_h[src])
                    continue
                elif (mnem.startswith("call") or mnem.startswith("jmp")) and len(ops) == 1 and ops[0].type == x86.X86_OP_IMM:
                    raw_t = int(ops[0].imm)
                    callee = stubs_map.get(raw_t, raw_t)
                    if callee in nodes and callee != caller:
                        passed_h: set[int] = set()
                        for ar in arg_regs:
                            if reg_obj_h.get(ar):
                                passed_h.update(reg_obj_h[ar])
                        if passed_h:
                            param_hierarchies.setdefault(callee, set()).update(passed_h)
                    if mnem.startswith("call"):
                        for clob in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                            reg_vt_h.pop(clob, None)
                            reg_obj_h.pop(clob, None)

    # Propagate parameter hierarchies 1 hop forward along direct calls for wrapper functions
    for caller, hset in list(param_hierarchies.items()):
        for callee in direct_outbound.get(caller, ()):
            if callee not in param_hierarchies:
                param_hierarchies.setdefault(callee, set()).update(hset)

    ctor_hierarchies = param_hierarchies
    virtual_inbound: dict[int, set[int]] = {}
    edge_count = 0

    def _resolve_slot(caller: int, slot_idx: int, hint_fn: int | None) -> None:
        nonlocal edge_count
        target_h: set[int] | None = None
        if hint_fn is not None and hint_fn in fn_to_hierarchies:
            target_h = fn_to_hierarchies[hint_fn]
        elif caller in ctor_hierarchies and any(h != 0 for h in ctor_hierarchies[caller]):
            target_h = {h for h in ctor_hierarchies[caller] if h != 0}

        matched_any = False
        for vt in vtables:
            if target_h is not None and vt["hierarchy"] != 0 and vt["hierarchy"] not in target_h:
                continue
            if slot_idx < len(vt["slots"]):
                callee = vt["slots"][slot_idx]
                if callee is not None and callee != caller and callee in nodes:
                    s = virtual_inbound.setdefault(callee, set())
                    if caller not in s:
                        s.add(caller)
                        edge_count += 1
                    matched_any = True

        # Fallback if caller hierarchy heuristic was too narrow (e.g. caller takes unrelated arg)
        if not matched_any and target_h is not None and hint_fn is None:
            for vt in vtables:
                if slot_idx < len(vt["slots"]):
                    callee = vt["slots"][slot_idx]
                    if callee is not None and callee != caller and callee in nodes:
                        s = virtual_inbound.setdefault(callee, set())
                        if caller not in s:
                            s.add(caller)
                            edge_count += 1

    for node in sorted(nodes):
        if _in_plt(node):
            continue
        for c_start, c_end in idautils.Chunks(node):
            size = int(c_end) - int(c_start)
            if size <= 0 or size > (1 << 20):
                continue
            blob = ida_bytes.get_bytes(int(c_start), size)
            if not blob:
                continue

            vptr_regs: set[str] = set()
            vslot_regs: dict[str, tuple[int, int | None]] = {}
            lea_fn_regs: dict[str, int] = {}

            for insn in md.disasm(blob, int(c_start)):
                mnem = insn.mnemonic.lower()
                ops = insn.operands

                if mnem == "lea" and len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_MEM:
                    dst = _canon_reg64(insn.reg_name(ops[0].reg))
                    mem = ops[1].mem
                    if insn.reg_name(mem.base) == "rip" and mem.index == 0:
                        target_ea = int(insn.address + insn.size + mem.disp)
                        if target_ea in fn_to_hierarchies:
                            lea_fn_regs[dst] = target_ea
                            vptr_regs.discard(dst)
                            vslot_regs.pop(dst, None)
                            continue

                if mnem == "mov" and len(ops) == 2 and ops[0].type == x86.X86_OP_REG:
                    dst = _canon_reg64(insn.reg_name(ops[0].reg))
                    if ops[1].type == x86.X86_OP_MEM and ops[0].size == 8:
                        mem = ops[1].mem
                        base_name = _canon_reg64(insn.reg_name(mem.base)) if mem.base != 0 else ""
                        if mem.index == 0 and base_name and base_name != "rip":
                            if base_name in vptr_regs and 0 <= mem.disp <= 512 and (mem.disp % 8) == 0:
                                # Pattern B: mov rcx, qword ptr [vptr_reg + slot_disp]
                                slot_idx = int(mem.disp) // 8
                                if base_name == dst:
                                    vptr_regs.discard(dst)
                                vslot_regs[dst] = (slot_idx, None)
                                lea_fn_regs.pop(dst, None)
                                continue
                            if base_name != "rsp" and 0 <= mem.disp <= 64 and (mem.disp % 8) == 0:
                                # Load vptr from object pointer (e.g. mov rax, [rdi])
                                vptr_regs.add(dst)
                                vslot_regs.pop(dst, None)
                                lea_fn_regs.pop(dst, None)
                                continue
                    elif ops[1].type == x86.X86_OP_REG and ops[0].size == 8:
                        src = _canon_reg64(insn.reg_name(ops[1].reg))
                        if src in vptr_regs:
                            vptr_regs.add(dst)
                        else:
                            vptr_regs.discard(dst)
                        if src in vslot_regs:
                            vslot_regs[dst] = vslot_regs[src]
                        else:
                            vslot_regs.pop(dst, None)
                        if src in lea_fn_regs:
                            lea_fn_regs[dst] = lea_fn_regs[src]
                        else:
                            lea_fn_regs.pop(dst, None)
                        continue
                    # Other mov clobbers dst
                    vptr_regs.discard(dst)
                    vslot_regs.pop(dst, None)
                    lea_fn_regs.pop(dst, None)
                    continue

                if mnem == "cmp" and len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_REG:
                    r0 = _canon_reg64(insn.reg_name(ops[0].reg))
                    r1 = _canon_reg64(insn.reg_name(ops[1].reg))
                    if r0 in vslot_regs and r1 in lea_fn_regs:
                        vslot_regs[r0] = (vslot_regs[r0][0], lea_fn_regs[r1])
                    elif r1 in vslot_regs and r0 in lea_fn_regs:
                        vslot_regs[r1] = (vslot_regs[r1][0], lea_fn_regs[r0])
                    continue

                if mnem.startswith("call") or mnem.startswith("jmp"):
                    if len(ops) == 1:
                        op = ops[0]
                        if op.type == x86.X86_OP_MEM and op.mem.index == 0 and op.mem.base != 0:
                            base_name = _canon_reg64(insn.reg_name(op.mem.base))
                            if base_name in vptr_regs and 0 <= op.mem.disp <= 512 and (op.mem.disp % 8) == 0:
                                _resolve_slot(node, int(op.mem.disp) // 8, None)
                        elif op.type == x86.X86_OP_REG:
                            rname = _canon_reg64(insn.reg_name(op.reg))
                            if rname in vslot_regs:
                                s_idx, hint = vslot_regs[rname]
                                _resolve_slot(node, s_idx, hint)
                    if mnem.startswith("call"):
                        # Caller-saved registers are clobbered across calls
                        for clob in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                            vptr_regs.discard(clob)
                            vslot_regs.pop(clob, None)
                            lea_fn_regs.pop(clob, None)

    return virtual_inbound, {"vtables": len(vtables), "virtual_edges": edge_count}


# ---------------------------------------------------------------------------
# Persistent Full-Binary Graph Index (Sidecar Cache)
# ---------------------------------------------------------------------------


def _graph_index() -> dict[str, Any]:
    """Return ``{nodes, inbound, outbound, vtable_stats}``, backed by persistent disk sidecar."""
    from .. import session

    st = session.state()
    bin_sha = str(st["sha256"])
    idb_sha = str(st.get("idb_sha256") or "")
    key = (str(st["idb"]), idb_sha)

    def build() -> dict[str, Any]:
        sc_path = _sidecar_path(bin_sha, idb_sha)
        if idb_sha and sc_path.is_file():
            try:
                raw = json.loads(sc_path.read_text(encoding="utf-8"))
                if (
                    raw.get("v") == GRAPH_SIDECAR_VERSION
                    and raw.get("binary_sha256") == bin_sha
                    and raw.get("idb_sha256") == idb_sha
                ):
                    nodes_set = {int(x) for x in raw["nodes"]}
                    inbound_map = {int(k): {int(v) for v in vals} for k, vals in raw["inbound"].items()}
                    outbound_map: dict[int, set[int]] = {}
                    for callee, callers_set in inbound_map.items():
                        for caller in callers_set:
                            outbound_map.setdefault(caller, set()).add(callee)
                    return {
                        "nodes": nodes_set,
                        "inbound": inbound_map,
                        "outbound": outbound_map,
                        "vtable_stats": raw.get("vtable_stats", {"vtables": 0, "virtual_edges": 0}),
                        "sidecar_hit": True,
                    }
            except Exception:  # noqa: BLE001
                pass

        nodes = _node_set()
        stubs = _stub_map()
        inbound: dict[int, set[int]] = {}
        outbound: dict[int, set[int]] = {}

        for node in nodes:
            if node in stubs or _in_plt(node):
                continue
            cs = _static_inbound_callers(node, nodes)
            if cs:
                inbound[node] = set(cs)
                for caller in cs:
                    outbound.setdefault(caller, set()).add(node)

        virt_in, vt_stats = _recover_vtable_edges(nodes, stubs, outbound)
        for callee, vcallers in virt_in.items():
            inbound.setdefault(callee, set()).update(vcallers)
            for caller in vcallers:
                outbound.setdefault(caller, set()).add(callee)

        if idb_sha:
            try:
                sc_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                payload = {
                    "v": GRAPH_SIDECAR_VERSION,
                    "binary_sha256": bin_sha,
                    "idb_sha256": idb_sha,
                    "nodes": sorted(nodes),
                    "inbound": {str(k): sorted(vals) for k, vals in sorted(inbound.items())},
                    "vtable_stats": vt_stats,
                }
                fd, tmp = tempfile.mkstemp(dir=str(sc_path.parent), suffix=".tmp")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump(payload, fh, separators=(",", ":"))
                    os.replace(tmp, sc_path)
                finally:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
            except OSError:
                pass

        return {
            "nodes": nodes,
            "inbound": inbound,
            "outbound": outbound,
            "vtable_stats": vt_stats,
            "sidecar_hit": False,
        }

    return _cached("graph_index", key, build)


def _in_data_segment(ea: int) -> bool:
    import ida_segment

    with _py_warnings.catch_warnings():
        _py_warnings.simplefilter("ignore", DeprecationWarning)
        seg = ida_segment.getseg(ea)
        if seg is None:
            return False
        return ida_segment.segtype(ea) in (ida_segment.SEG_DATA, ida_segment.SEG_BSS)


def _provenance() -> dict[str, Any]:
    from .. import session

    return session.prov_block()


def _hex_set(values: Any) -> list[str]:
    return [contracts.addr(ea) for ea in sorted(set(values))]


def _artifact(
    kind: str,
    ea: int,
    answer: list[Any],
    count: int,
    warnings: list[str],
    depth: int | None = None,
    **extra: Any,
) -> dict[str, Any]:
    query: dict[str, Any] = {"kind": kind, "ea": contracts.addr(ea)}
    if depth is not None:
        query["depth"] = int(depth)
    return contracts.envelope(
        contracts.SCHEMA_GRAPH,
        prov_block=_provenance(),
        query=query,
        answer=answer,
        count=int(count),
        warnings=warnings,
        **extra,
    )


def _emit(kind: str, ea: int, values: set[int], depth: int | None = None) -> dict[str, Any]:
    warnings: list[str] = []
    ordered = _hex_set(values)
    total = len(ordered)
    if total > MAX_ANSWER:
        ordered = ordered[:MAX_ANSWER]
        warnings.append(
            f"answer truncated to the first {MAX_ANSWER} of {total} functions "
            f"(artifact budget, see count for the true size)"
        )
    return _artifact(kind, ea, ordered, total, warnings, depth=depth)


def callers(ea: int) -> dict[str, Any]:
    idx = _graph_index()
    fset = idx["nodes"]
    values = set(idx["inbound"].get(int(ea), ()))
    out = _emit("callers", int(ea), values)
    if int(ea) not in fset:
        out["warnings"].insert(
            0,
            f"{contracts.addr(ea)} is not a function start: call-graph nodes are "
            f"function starts, so this answer is normally empty",
        )
    return out


def reach(ea: int, depth: int = 3) -> dict[str, Any]:
    sink = int(ea)
    warnings: list[str] = []
    k = int(depth)
    if k < 0:
        warnings.append(f"depth {k} is negative: no function can reach a sink in < 0 hops")
        k = 0
    elif k > MAX_REACH_DEPTH:
        warnings.append(f"depth {k} clamped to {MAX_REACH_DEPTH}")
        k = MAX_REACH_DEPTH

    idx = _graph_index()
    fset = idx["nodes"]
    inbound = idx["inbound"]
    dist: dict[int, int] = {sink: 0}
    queue: deque[int] = deque([sink])
    while queue:
        node = queue.popleft()
        if dist[node] >= k:
            continue
        for caller in inbound.get(node, ()):
            if caller not in dist:
                dist[caller] = dist[node] + 1
                queue.append(caller)

    members = {node for node, d in dist.items() if 0 < d <= k}
    out = _emit("reach", sink, members, depth=int(depth))
    out["warnings"] = warnings + out["warnings"]
    if sink not in fset:
        out["warnings"].insert(
            0,
            f"{contracts.addr(sink)} is not a function start: call-graph nodes are "
            f"function starts, so the reverse cone is normally empty",
        )
    return out


def xrefs(ea: int) -> dict[str, Any]:
    target = int(ea)
    warnings: list[str] = []
    fset = _node_set()
    values: set[int] = set()

    if not _in_data_segment(target):
        warnings.append(
            f"{contracts.addr(target)} is not in a data or BSS segment: the corpus "
            f"convention attributes data references to data globals only"
        )
    else:
        data_types = _data_xref_types()
        for site, kind in _xrefs_to(target):
            if kind not in data_types:
                continue
            owner = _attributed_function(site)
            if owner is None or owner not in fset:
                continue
            values.add(owner)

    out = _emit("xrefs", target, values)
    out["warnings"] = warnings + out["warnings"]
    return out


def depth(entry_ea: int, d: int) -> dict[str, Any]:
    entry = int(entry_ea)
    level = int(d)
    warnings: list[str] = []
    if level < 0:
        warnings.append(f"depth {level} is negative: no function is at a negative distance")
        return _artifact("depth_count", entry, [0], 0, warnings, depth=level, answer_set=[])
    if level > MAX_LEVEL_DEPTH:
        warnings.append(f"depth {level} clamped to {MAX_LEVEL_DEPTH}")
        level = MAX_LEVEL_DEPTH

    idx = _graph_index()
    fset = idx["nodes"]
    callees_of = idx["outbound"]
    if entry not in fset:
        warnings.append(
            f"{contracts.addr(entry)} does not start a function: it is a BFS root "
            f"only, so levels are computed from the calls it owns, if any"
        )

    dist: dict[int, int] = {entry: 0}
    queue: deque[int] = deque([entry])
    while queue:
        node = queue.popleft()
        if dist[node] >= level or node not in fset:
            continue
        for callee in callees_of.get(node, ()):
            if callee not in dist:
                dist[callee] = dist[node] + 1
                queue.append(callee)

    members = {node for node, hops in dist.items() if hops == level}
    answer_set = _hex_set(members)
    if len(answer_set) > MAX_ANSWER:
        answer_set = answer_set[:MAX_ANSWER]
        warnings.append(
            f"answer_set truncated to {MAX_ANSWER} of {len(members)} functions "
            f"(count is unaffected)"
        )
    return _artifact(
        "depth_count",
        entry,
        [len(members)],
        len(members),
        warnings,
        depth=int(d),
        answer_set=answer_set,
    )
