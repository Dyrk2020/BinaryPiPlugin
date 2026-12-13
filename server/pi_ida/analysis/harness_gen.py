"""pi.harness/1: parameter map, init sequence, static gates and a compiling libFuzzer harness.

The module is deliberately split in two halves:

* IDA-facing analysis (:func:`param_specs`, :func:`calling_convention`,
  :func:`dependent_decls`, :func:`gates`, :func:`build_spec`) reads the open database.
  Parameter kinds come from the function prototype; roles are refined from how each
  argument is *used* (an integer that ends up in the ``size`` slot of ``memcpy`` is a
  ``byte_len``, not an opaque ``scalar``).  Usage evidence is taken from the ctree at
  ``CMAT_FINAL``: at ``MMAT_GLBOPT3`` arguments live in registers/stack slots with no
  variable identity, so call arguments cannot be attributed to parameters there.
  A stripped shared object exports no symbol for its internal entry and never calls
  it, so :func:`build_spec` creates the function at the requested address first
  (:func:`image_kind` reports what the image is) and the artifact carries
  ``harness_mode`` plus the rendered harness in ``code``.
* Pure code generation (:func:`emit_code`) needs no database at all: it consumes the
  ``pi.harness/1`` artifact and returns C text.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

from .. import contracts

__all__ = [
    "MODES",
    "HARNESS_MODES",
    "MATURITY",
    "build_spec",
    "calling_convention",
    "dependent_decls",
    "emit_code",
    "gates",
    "image_kind",
    "param_specs",
]

#: Harness strategies understood by :func:`emit_code`.
MODES = ("shared_lib", "pie_copy", "exec_env")
#: What the analysed image *is*: a shared object has to be ``dlopen()``ed and has no
#: entry point of its own, an executable can be run (or copied, then dlopen()ed).
HARNESS_MODES = ("shared-object", "executable")
#: Microcode maturity every static fact is read at (T0 requirement).
MATURITY = "MMAT_GLBOPT3"
#: Gate constants at or below this value are treated as sizes/bounds, not magics.
_SIZE_GATE_MAX = 0x10000

#: IDA calling-convention codes -> printable names.  ``CM_CC_MASK`` (0xF0) is used as a
#: fallback for the base convention when the exact code carries flag bits.
_CC_NAMES = {
    0x00: "invalid",
    0x10: "unknown",
    0x20: "voidarg",
    0x30: "__cdecl",
    0x40: "__cdecl",
    0x50: "__stdcall",
    0x60: "__pascal",
    0x70: "__fastcall",
    0x80: "__thiscall",
    0x90: "__swift",
    0xA0: "__spoiled",
    0xB0: "__golang",
    0xC0: "__reserve3",
    0xD0: "__usercall",
    0xE0: "__usercall",
    0xF0: "__userpurge",
    0x100: "__gostk",
    0x101: "__rust",
}

#: libc/libstdc++ argument positions that carry a *byte length*.  ``None`` is never
#: used here: every entry names explicit positions.
_SIZE_ARG: dict[str, frozenset[int]] = {
    "malloc": frozenset({0}),
    "calloc": frozenset({0, 1}),
    "realloc": frozenset({1}),
    "reallocarray": frozenset({1, 2}),
    "alloca": frozenset({0}),
    "valloc": frozenset({0}),
    "malloc_usable_size": frozenset({0}),
    "memcpy": frozenset({2}),
    "memmove": frozenset({2}),
    "memset": frozenset({2}),
    "memcmp": frozenset({2}),
    "bcopy": frozenset({2}),
    "bzero": frozenset({1}),
    "read": frozenset({2}),
    "write": frozenset({2}),
    "pread": frozenset({2}),
    "pwrite": frozenset({2}),
    "recv": frozenset({2}),
    "send": frozenset({2}),
    "recvfrom": frozenset({2}),
    "sendto": frozenset({2}),
    "fread": frozenset({1, 2}),
    "fwrite": frozenset({1, 2}),
    "fgets": frozenset({1}),
    "readlink": frozenset({2}),
    "getcwd": frozenset({1}),
    "strncpy": frozenset({2}),
    "strncat": frozenset({2}),
    "strncmp": frozenset({2}),
    "strnlen": frozenset({1}),
    "snprintf": frozenset({1}),
    "vsnprintf": frozenset({1}),
    "memmem": frozenset({2}),
    "mmap": frozenset({1}),
    "munmap": frozenset({1}),
    "mprotect": frozenset({1}),
    "brk": frozenset({0}),
    "sbrk": frozenset({0}),
    "ioctl": frozenset({2}),
    "fseek": frozenset({1}),
    "qsort": frozenset({1, 2}),
    "sysconf": frozenset({0}),
}

#: libc argument positions that hold a NUL-terminated string.  ``None`` means "any
#: position" (the printf/scanf family forwards strings through its variadics).
_STRING_ARG: dict[str, frozenset[int] | None] = {
    "strlen": frozenset({0}),
    "strnlen": frozenset({0}),
    "strcmp": frozenset({0, 1}),
    "strcasecmp": frozenset({0, 1}),
    "strncmp": frozenset({0, 1}),
    "strncasecmp": frozenset({0, 1}),
    "strcpy": frozenset({0, 1}),
    "stpcpy": frozenset({0, 1}),
    "strcat": frozenset({0, 1}),
    "strncat": frozenset({0, 1}),
    "strdup": frozenset({0}),
    "strndup": frozenset({0}),
    "strchr": frozenset({0, 1}),
    "strrchr": frozenset({0, 1}),
    "strstr": frozenset({0, 1}),
    "strpbrk": frozenset({0, 1}),
    "strspn": frozenset({0, 1}),
    "strcspn": frozenset({0, 1}),
    "strtok": frozenset({0, 1}),
    "strtok_r": frozenset({0, 1}),
    "strerror": frozenset({0}),
    "puts": frozenset({0}),
    "fputs": frozenset({0}),
    "printf": None,
    "fprintf": None,
    "sprintf": None,
    "snprintf": None,
    "vprintf": None,
    "vfprintf": None,
    "vsnprintf": None,
    "scanf": None,
    "fscanf": None,
    "sscanf": None,
    "fopen": frozenset({0, 1}),
    "fopen64": frozenset({0, 1}),
    "freopen": frozenset({0, 1}),
    "open": frozenset({0}),
    "open64": frozenset({0}),
    "openat": frozenset({1}),
    "creat": frozenset({0}),
    "access": frozenset({0}),
    "stat": frozenset({0}),
    "lstat": frozenset({0}),
    "stat64": frozenset({0}),
    "lstat64": frozenset({0}),
    "__xstat": frozenset({1}),
    "__lxstat": frozenset({1}),
    "getenv": frozenset({0}),
    "setenv": frozenset({0, 1}),
    "unsetenv": frozenset({0}),
    "atoi": frozenset({0}),
    "atol": frozenset({0}),
    "atoll": frozenset({0}),
    "strtol": frozenset({0}),
    "strtoul": frozenset({0}),
    "strtoll": frozenset({0}),
    "strtoull": frozenset({0}),
    "strtod": frozenset({0}),
    "realpath": frozenset({0, 1}),
    "dlopen": frozenset({0}),
    "dlsym": frozenset({0}),
    "unlink": frozenset({0}),
    "remove": frozenset({0}),
    "rename": frozenset({0, 1}),
    "mkdir": frozenset({0}),
    "rmdir": frozenset({0}),
    "chdir": frozenset({0}),
    "opendir": frozenset({0}),
    "readlink": frozenset({0, 1}),
    "basename": frozenset({0}),
    "dirname": frozenset({0}),
    "fnmatch": frozenset({0, 1}),
    "glob": frozenset({0}),
    "wordexp": frozenset({0}),
    "bindtextdomain": frozenset({0, 1}),
    "textdomain": frozenset({0}),
    "setlocale": frozenset({1}),
    "gettext": frozenset({0}),
    "dgettext": frozenset({1}),
    "iconv_open": frozenset({0, 1}),
    "system": frozenset({0}),
    "popen": frozenset({0, 1}),
    "strftime": frozenset({2}),
    "strptime": frozenset({0, 1}),
    "getopt": frozenset({0, 1}),
    "getopt_long": frozenset({0, 1, 3}),
    "xstrtol": frozenset({0}),
    "xstrtoumax": frozenset({0}),
    "execvp": frozenset({0, 1}),
    "execve": frozenset({0, 1}),
}

#: Opcode suffix -> comparison symbol, for the unconditional microcode jumps.
_JUMP_SYMS = {
    "m_jz": "==",
    "m_jnz": "!=",
    "m_jl": "<",
    "m_jle": "<=",
    "m_jg": ">",
    "m_jge": ">=",
    "m_jb": "<u",
    "m_jbe": "<=u",
    "m_ja": ">u",
    "m_jae": ">=u",
}

#: Opcode suffix -> comparison symbol, for the boolean ``m_set*`` instructions.
_SET_SYMS = {
    "m_setz": "==",
    "m_setnz": "!=",
    "m_setl": "<",
    "m_setle": "<=",
    "m_setg": ">",
    "m_setge": ">=",
    "m_setb": "<u",
    "m_setbe": "<=u",
    "m_seta": ">u",
    "m_setae": ">=u",
    "m_sets": "<s",
    "m_seto": "overflow",
    "m_setp": "parity",
}


# --------------------------------------------------------------------------------------
# prototype access
# --------------------------------------------------------------------------------------
def _func_type_data(cf: Any) -> Any:
    """Return the ``func_type_data_t`` of a cfunc's prototype.

    :raises RuntimeError: the prototype could not be described by IDA.
    """
    import ida_typeinf as ti

    ftd = ti.func_type_data_t()
    if not cf.type.get_func_details(ftd):
        raise RuntimeError(f"get_func_details failed for prototype {cf.type.dstr()!r}")
    return ftd


def calling_convention(cf: Any) -> dict:
    """Describe the prototype's calling convention.

    ``is_usercall`` mirrors :func:`ida_typeinf.func_type_data_t.is_user_cc`, i.e. it is
    true for ``CM_CC_SPECIAL``/``CM_CC_SPECIALE``/``CM_CC_SPECIALP`` only.
    """
    ftd = _func_type_data(cf)
    cc = int(ftd.get_cc())
    name = _CC_NAMES.get(cc)
    if name is None:
        name = _CC_NAMES.get(cc & 0xF0, f"__cc_0x{cc:x}")
    return {"cc_str": name, "is_usercall": bool(ftd.is_user_cc())}


# --------------------------------------------------------------------------------------
# argument-usage evidence from the decompiled ctree
# --------------------------------------------------------------------------------------
def _norm_callee(name: str) -> str:
    """Normalise an import/helper name so libc tables match (``.setlocale`` -> ``setlocale``)."""
    n = (name or "").strip().lower()
    prefixes = (".", "j_", "thunk_", "__isoc99_", "__isoc23_", "__gi_")
    changed = True
    while changed and n:
        changed = False
        for pre in prefixes:
            if n.startswith(pre) and len(n) > len(pre):
                n = n[len(pre):]
                changed = True
    return n


def _callee_name(callee: Any) -> str:
    """Best-effort callee name of a ``cot_call``'s callee expression ('' if indirect)."""
    import ida_hexrays as hx
    import ida_name

    e = callee
    depth = 0
    while e is not None and e.op in (hx.cot_cast, hx.cot_ref, hx.cot_ptr) and depth < 8:
        e = e.x
        depth += 1
    if e is None:
        return ""
    if e.op == hx.cot_obj:
        return ida_name.get_name(e.obj_ea) or ""
    if e.op == hx.cot_helper:
        helper = getattr(e, "helper", None)
        if helper:
            return str(helper)
    return ""


def _var_refs(e: Any, depth: int = 0) -> list[int]:
    """Local variable indices referenced by an argument expression, through casts,
    address-of, deref, member access, indexing and +/- offsets."""
    import ida_hexrays as hx

    out: list[int] = []
    if e is None or depth > 8:
        return out
    op = e.op
    if op == hx.cot_var:
        out.append(int(e.v.idx))
    elif op in (hx.cot_cast, hx.cot_ref, hx.cot_ptr, hx.cot_memref, hx.cot_bnot, hx.cot_neg):
        out += _var_refs(e.x, depth + 1)
    elif op in (hx.cot_add, hx.cot_sub, hx.cot_mul, hx.cot_idx, hx.cot_asg, hx.cot_band, hx.cot_bor):
        out += _var_refs(e.x, depth + 1)
        out += _var_refs(e.y, depth + 1)
    elif op == hx.cot_comma:
        out += _var_refs(e.y, depth + 1)
    return out


def _collect_call_uses(cf: Any) -> list[tuple[int, str, int]]:
    """Every ``(lvar_index, callee_name, argument_index)`` seen in the ctree."""
    import ida_hexrays as hx

    found: list[tuple[int, str, int]] = []

    class _Visitor(hx.ctree_visitor_t):
        def __init__(self) -> None:
            hx.ctree_visitor_t.__init__(self, hx.CV_FAST)

        def visit_expr(self, e: Any) -> int:
            if e.op == hx.cot_call:
                name = _callee_name(e.x)
                for pos, arg in enumerate(e.a):
                    for vidx in _var_refs(arg):
                        found.append((vidx, name, pos))
            return 0

    _Visitor().apply_to(cf.body, None)
    return found


def _arg_ordinals(cf: Any, ftd: Any) -> dict[int, int] | None:
    """Map ctree lvar index -> prototype parameter ordinal, or ``None`` if unmappable.

    ``var_ref_t.idx`` indexes the lvar vector returned by :meth:`cfunc_t.get_lvars`;
    in this IDA build ``lvar_t`` exposes no index of its own, so the position inside
    that vector is the key.
    """
    lvars = cf.get_lvars()
    positions = [i for i in range(len(lvars)) if lvars[i].is_arg_var]
    if len(positions) != ftd.size():
        return None
    return {position: ordinal for ordinal, position in enumerate(positions)}


def _arg_uses(cf: Any, ftd: Any) -> list[list[tuple[str, int]]]:
    """Per parameter: the ``(callee, arg_index)`` slots it is passed to."""
    uses: list[list[tuple[str, int]]] = [[] for _ in range(ftd.size())]
    mapping = _arg_ordinals(cf, ftd)
    if mapping is None:
        return uses
    for vidx, callee, pos in _collect_call_uses(cf):
        ordinal = mapping.get(vidx)
        if ordinal is not None:
            uses[ordinal].append((callee, pos))
    return uses


def _is_size_use(use: tuple[str, int]) -> bool:
    callee, pos = use
    positions = _SIZE_ARG.get(_norm_callee(callee))
    return positions is not None and pos in positions


def _is_string_use(use: tuple[str, int]) -> bool:
    callee, pos = use
    name = _norm_callee(callee)
    if name not in _STRING_ARG:
        return False
    positions = _STRING_ARG[name]
    return positions is None or pos in positions


# --------------------------------------------------------------------------------------
# parameters
# --------------------------------------------------------------------------------------
def _role(tinfo: Any, kind: str, uses: list[tuple[str, int]]) -> str:
    """Pick the harness role of one parameter."""
    if kind == "scalar":
        return "byte_len" if any(_is_size_use(u) for u in uses) else "scalar"
    elem = tinfo.get_pointed_object() if kind == "ptr" else tinfo.get_array_element()
    if elem is None or elem.empty():
        return "buffer_ptr"
    if elem.is_func():
        return "scalar"  # callback pointer: nothing to fill in
    if elem.is_ptr() or elem.is_array():
        # ``char **`` / ``char *argv[]``: an element of the parameter is itself a
        # pointer, so the callee would load the fuzz bytes as an address and follow
        # it.  Feed a scalar instead -- the emitter passes 0, i.e. an empty list.
        return "scalar"
    if elem.is_struct() or elem.is_union():
        return "struct_ptr"
    if elem.get_size() == 1 and not (elem.is_ptr() or elem.is_array()):
        return "c_string" if any(_is_string_use(u) for u in uses) else "buffer_ptr"
    return "buffer_ptr"


def _pointee_size(tif: Any, kind: str) -> int:
    """Size of the object a pointer parameter points at (0 when unknown)."""
    if kind != "ptr":
        return 0
    try:
        pointee = tif.get_pointed_object()
    except Exception:
        return 0
    if pointee is None:
        return 0
    try:
        return max(int(pointee.get_size()), 0)
    except Exception:
        return 0


_LENGTH_NAME = re.compile(r"^(n|len|length|size|sz|count|cnt|bytes|buflen|buf_len|datalen|num_\w*|nbytes)$", re.I)


def param_specs(cf: Any) -> list[dict]:
    """Describe every prototype parameter.

    Each entry is ``{i, name, ctype, size, kind, nelems, role}``.  ``kind`` is the
    declared shape (``array``/``ptr``/``scalar``); ``role`` is what the harness should
    feed it, refined by how the parameter is used in the decompiled ctree (an integer
    handed to ``malloc``/``memcpy`` is a ``byte_len``; a ``char *`` handed to
    ``strlen``/``fopen``/``printf`` is a ``c_string``).
    """
    ftd = _func_type_data(cf)
    lvar_names = [lv.name for lv in cf.get_lvars() if lv.is_arg_var]
    uses = _arg_uses(cf, ftd)
    out: list[dict] = []
    for i in range(ftd.size()):
        arg = ftd[i]
        tif = arg.type
        if tif.is_array():
            kind = "array"
        elif tif.is_ptr():
            kind = "ptr"
        else:
            kind = "scalar"
        name = (arg.name or "").strip()
        if not name and i < len(lvar_names):
            name = lvar_names[i]
        nelems = int(tif.get_array_nelems()) if kind == "array" else 0
        out.append(
            {
                "i": i,
                "name": name or f"arg{i}",
                "ctype": tif.dstr(),
                "size": max(int(tif.get_size()), 0),
                "elem_size": _pointee_size(tif, kind),
                "kind": kind,
                "nelems": max(nelems, 0),
                "role": _role(tif, kind, uses[i]),
            }
        )
    # The canonical libFuzzer signature is (buf, len); a length-looking scalar that sits next to a
    # buffer and is only ever compared (never passed to a size slot) would otherwise be fed 0 and
    # the harness could never reach the function body.
    if any(p["kind"] in ("ptr", "array") for p in out):
        for p in out:
            if p["role"] == "scalar" and _LENGTH_NAME.match(p["name"] or ""):
                p["role"] = "byte_len"
    return out


# --------------------------------------------------------------------------------------
# dependent type declarations
# --------------------------------------------------------------------------------------
def _print_decls(ordinals: list[int]) -> tuple[str, int]:
    """Print declarations (with dependencies) for type ordinals; returns (text, rc)."""
    import ida_typeinf as ti

    class _Sink(ti.text_sink_t):
        def __init__(self) -> None:
            super().__init__()
            self.parts: list[str] = []

        def _print(self, text: str) -> int:
            self.parts.append(text)
            return len(text)

    sink = _Sink()
    rc = ti.print_decls(sink, ti.get_idati(), ordinals, ti.PDF_INCL_DEPS)
    return "".join(sink.parts), int(rc)


def dependent_decls(ordinal: int) -> str:
    """C text for the UDTs referenced by type ``ordinal`` (dependencies included).

    :raises RuntimeError: nothing usable could be printed.  Partial output is never
        returned: a half-printed struct would not compile.
    """
    ordinal = int(ordinal)
    if ordinal <= 0:
        return ""
    text, rc = _print_decls([ordinal])
    if rc <= 0:
        raise RuntimeError(f"print_decls(ordinal={ordinal}) returned {rc}; no declarations emitted")
    return text


def _type_ordinals(tinfo: Any, depth: int = 0) -> list[int]:
    """Ordinals of a type and of the aggregate types reached through pointers/arrays."""
    import ida_typeinf as ti

    out: list[int] = []
    if tinfo is None or depth > 4:
        return out
    ordinal = int(tinfo.get_ordinal())
    if ordinal and ordinal != int(ti.BADORD):
        out.append(ordinal)
    if tinfo.is_ptr():
        out += _type_ordinals(tinfo.get_pointed_object(), depth + 1)
    elif tinfo.is_array():
        out += _type_ordinals(tinfo.get_array_element(), depth + 1)
    return out


def _proto_ordinals(ftd: Any) -> list[int]:
    """Unique ordinals referenced by the prototype (return type + parameters)."""
    out: list[int] = []
    for tinfo in [ftd.rettype] + [ftd[i].type for i in range(ftd.size())]:
        for ordinal in _type_ordinals(tinfo):
            if ordinal not in out:
                out.append(ordinal)
    return out


#: Aggregate tags that :data:`_C_INCLUDES` already defines.  IDA prints its own copy of
#: them among the dependent declarations, which redefines the type and breaks the build.
_HEADER_TAGS = frozenset({
    "timespec",
    "timeval",
    "itimerval",
    "tm",
    "stat",
    "dirent",
    "rusage",
    "sigaction",
    "siginfo",
    "stack_t",
    "lconv",
    "flock",
    "winsize",
})

_AGG_HEAD = re.compile(r"^(?:struct|union)\s+(\w+)\s*\{?\s*$")
_ORDINAL_LABEL = re.compile(r"^/\* \d+ \*/$")


_HEADER_TYPEDEFS = frozenset({
    "__mbstate_t", "mbstate_t", "__off_t", "__off64_t", "__time_t", "__suseconds_t",
    "__dev_t", "__ino_t", "__ino64_t", "__nlink_t", "__mode_t", "__uid_t", "__gid_t",
    "__blksize_t", "__blkcnt_t", "__blkcnt64_t", "__fsblkcnt_t", "__fsfilcnt_t", "wint_t",
})

_TYPEDEF_LINE = re.compile(r"^typedef\s+(?:struct|union)\s+\S+\s+(\w+)\s*;\s*$")


def _drop_header_aggregates(decls: str) -> str:
    """Remove the ``struct``/``union`` blocks the emitted headers already declare.

    IDA prints its own definition of libc aggregates (``struct timespec``,
    ``struct stat``, ``struct tm``, ...) next to the target's own types; including
    ``<time.h>``/``<sys/stat.h>`` and then redeclaring them does not compile.
    Typedefs, forward declarations and every aggregate the headers do not provide are
    kept verbatim.  Idempotent, so it is safe to apply both when building the artifact
    and when rendering C from a hand-written one.
    """
    if not decls:
        return decls
    lines = decls.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        # A stripped binary makes IDA print anonymous aggregates typedef'd to a libc name
        # ("typedef struct $E9F5FE92 __mbstate_t;"), which collides with the header's own
        # definition.  The header already provides it, so the line is dropped.
        alias = _TYPEDEF_LINE.match(lines[i].strip())
        if alias is not None and alias.group(1) in _HEADER_TYPEDEFS:
            i += 1
            continue
        match = _AGG_HEAD.match(lines[i])
        if match is None:
            out.append(lines[i])
            i += 1
            continue
        start = i
        depth = 0
        while i < len(lines):
            depth += lines[i].count("{") - lines[i].count("}")
            i += 1
            if depth <= 0 and lines[i - 1].rstrip().endswith("};"):
                break
        if match.group(1) not in _HEADER_TAGS:
            out.extend(lines[start:i])
            continue
        # Drop the "/* 16 */" ordinal label and the blank line that precede the block.
        while out and (not out[-1].strip() or _ORDINAL_LABEL.match(out[-1].strip())):
            out.pop()
        while i < len(lines) and not lines[i].strip():
            i += 1
    return "\n".join(out)


# --------------------------------------------------------------------------------------
# static gates
# --------------------------------------------------------------------------------------
def _iter_insns(mba: Any) -> Iterator[tuple[int, Any]]:
    """Iterate ``(block_index, minsn_t)`` over every instruction of an mba."""
    for block_index in range(int(mba.qty)):
        ins = mba.get_mblock(block_index).head
        while ins is not None:
            yield block_index, ins
            ins = ins.next


def _const_gate(ins: Any, symbol: str, ea: int) -> dict | None:
    """Build a gate from a comparison instruction that has one constant operand."""
    import ida_hexrays as hx

    lhs, rhs = ins.l, ins.r
    if rhs.t == hx.mop_n and lhs.t != hx.mop_n:
        const, other, const_size = int(rhs.nnn.value), lhs, int(rhs.size)
    elif lhs.t == hx.mop_n and rhs.t != hx.mop_n:
        const, other, const_size = int(lhs.nnn.value), rhs, int(lhs.size)
    else:
        return None
    width = int(other.size) or const_size
    return {
        "ea": contracts.addr(ea),
        "kind": "size_check" if const <= _SIZE_GATE_MAX else "magic_cmp",
        "width": width,
        "const": contracts.addr(const),
        "expr": f"{other.dstr().strip()} {symbol} {hex(const)}",
        "action": "satisfy",
    }


def gates(mba: Any) -> list[dict]:
    """Static input gates: comparisons against a constant, at ``MMAT_GLBOPT3``.

    Sources are the conditional jumps (``m_jz``/``m_jnz``/``m_jl``/...), the boolean
    ``m_set*`` family and ``m_jcnd`` whose condition wraps such a comparison.  Every
    gate is reported with ``action="satisfy"``: a harness must supply inputs that pass
    them, never patch the comparison out.
    """
    import ida_hexrays as hx

    jump_syms = {getattr(hx, n): s for n, s in _JUMP_SYMS.items() if hasattr(hx, n)}
    set_syms = {getattr(hx, n): s for n, s in _SET_SYMS.items() if hasattr(hx, n)}
    found: dict[tuple[str, str, str], dict] = {}
    for _, ins in _iter_insns(mba):
        gate = None
        opcode = ins.opcode
        if opcode in jump_syms:
            gate = _const_gate(ins, jump_syms[opcode], int(ins.ea))
        elif opcode in set_syms:
            gate = _const_gate(ins, set_syms[opcode], int(ins.ea))
        elif opcode == hx.m_jcnd and ins.l.t == hx.mop_d:
            nested = ins.l.d
            if nested is not None and nested.opcode in set_syms:
                gate = _const_gate(nested, set_syms[nested.opcode], int(ins.ea) or int(nested.ea))
            elif nested is not None and nested.opcode in jump_syms:
                gate = _const_gate(nested, jump_syms[nested.opcode], int(ins.ea) or int(nested.ea))
        if gate is not None:
            found[(gate["ea"], gate["const"], gate["expr"])] = gate
    return sorted(found.values(), key=lambda g: (int(g["ea"], 16), int(g["const"], 16), g["expr"]))


# --------------------------------------------------------------------------------------
# init calls
# --------------------------------------------------------------------------------------
def _entry_chain(mba: Any, limit: int = 64) -> list[Any]:
    """Blocks reachable from the entry block while control flow stays linear.

    Every block on this chain post-dominates the entry block by construction.
    """
    if int(mba.qty) == 0:
        return []
    chain = [mba.get_mblock(0)]
    seen = {0}
    while len(chain) < limit:
        block = chain[-1]
        if block.nsucc() != 1:
            break
        nxt = int(block.succ(0))
        if nxt in seen:
            break
        successor = mba.get_mblock(nxt)
        if successor is None or successor.npred() != 1:
            break
        chain.append(successor)
        seen.add(nxt)
    return chain


def _writes_memory(ins: Any) -> bool:
    """True when the instruction stores to memory that outlives the frame (or to a
    dereferenced pointer).  Stack slots (``mop_S``) are compiler bookkeeping and do not
    end the init sequence."""
    import ida_hexrays as hx

    if ins.opcode == hx.m_stx:
        return True
    dest = ins.d
    if dest.t == hx.mop_v:
        return True
    if dest.t == hx.mop_d:
        nested = dest.d
        return nested is not None and nested.opcode == hx.m_stx
    return False


def _callee_display(ea: int) -> str:
    import ida_funcs
    import ida_name

    if not ea:
        return "indirect"
    return ida_name.get_name(ea) or ida_funcs.get_func_name(ea) or f"sub_{int(ea):x}"


def _func_extent(ea: int) -> int:
    """Exact extent (``end_ea - start_ea``) of the function containing ``ea``.

    ``calc_func_size_ea`` pads past the last instruction, so the function chunk itself
    is measured instead.  ``get_func`` is the only accessor that hands back a
    ``func_t``; its deprecation warning is silenced so server logs stay clean.
    """
    import warnings

    import ida_funcs

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        fn = ida_funcs.get_func(ea)
    if fn is None:
        return 0
    return int(fn.end_ea) - int(fn.start_ea)


def _init_calls(mba: Any) -> list[dict]:
    """Calls on the entry chain that precede the first external memory write."""
    import ida_hexrays as hx

    out: list[dict] = []
    for block in _entry_chain(mba):
        ins = block.head
        while ins is not None:
            if ins.opcode == hx.m_call:
                callee = int(ins.d.f.callee)
                out.append({"ea": contracts.addr(callee), "name": _callee_display(callee)})
            elif _writes_memory(ins):
                return out
            ins = ins.next
    return out


# --------------------------------------------------------------------------------------
# the artifact
# --------------------------------------------------------------------------------------
_PT_INTERP = 3

_SHARED_OBJECT = "shared-object"
_EXECUTABLE = "executable"


def image_kind() -> str:
    """Classify the open database as ``shared-object`` or ``executable``.

    ``e_type`` cannot tell them apart -- a PIE executable and a shared object are
    both ``ET_DYN``, which is why ``prov["pie"]`` is true for both.  The loader
    format name recorded in the IDB does (``ELF64 for x86-64 (Shared object)`` vs
    ``(Executable)``), and ``inf_is_dll()`` is the image's own flag for an object
    that has no start address of its own and therefore has to be ``dlopen()``ed.
    """
    import ida_ida

    try:
        import ida_nalt

        name = str(ida_nalt.get_loader_format_name() or "").lower()
    except (AttributeError, ImportError):
        name = ""
    if "shared object" in name:
        return _SHARED_OBJECT
    if "executable" in name:
        return _EXECUTABLE
    return _SHARED_OBJECT if bool(ida_ida.inf_is_dll()) else _EXECUTABLE


def _func_at(ea: int) -> Any:
    """``ida_funcs.get_func(ea)`` without the deprecation warning in the server log."""
    import warnings

    import ida_funcs

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return ida_funcs.get_func(ea)


def _instruction_starts(ea: int) -> bool:
    """True when an instruction (not data) begins exactly at ``ea``."""
    import ida_bytes
    import ida_ua

    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return False
    return int(ida_ua.decode_insn(ida_ua.insn_t(), ea)) > 0


def _function_end_bound(ea: int) -> int:
    """Highest address a function created at ``ea`` may end at.

    The next already-known function starts there, and so does the next segment;
    whichever comes first bounds the new function so that it cannot swallow a
    neighbour.  ``idaapi.BADADDR`` means neither is known.
    """
    import ida_funcs
    import ida_segment
    import idaapi

    bad = int(idaapi.BADADDR)
    bound = bad
    info = ida_segment.segment_info_t()
    if ida_segment.get_segment_info(info, ea):
        bound = int(info.end_ea)
    nxt = int(ida_funcs.get_next_func_ea(ea))
    if nxt != bad:
        bound = min(bound, nxt)
    return bound


def _settle() -> None:
    """Wait for autoanalysis to consume a structural change.

    A function record created at run time is not liftable until IDA has rerun
    flow analysis over it; Hex-Rays reports ``positive sp`` on the unsettled
    intermediate state.
    """
    import ida_auto

    ida_auto.auto_wait()


def _lifts(ea: int) -> bool:
    """True when Hex-Rays can decompile the function at ``ea``.

    Used as a tie-breaker on function extents: an extent that lifts is the
    usable one, whichever heuristic produced it.
    """
    try:
        import ida_hexrays

        _settle()
        return ida_hexrays.decompile(ea) is not None
    except Exception:
        return False


def _ensure_function(ea: int) -> None:
    """Create the function at ``ea`` when IDA has no function record there.

    A stripped shared object exports no symbol for its internal validation entry
    and nothing in the image calls it, so autoanalysis never discovers it.  The
    instructions themselves are decoded; only the function record is missing.
    IDA's own flow analysis supplies the exact extent (it ends at the real
    terminator, including when the following function is still undiscovered), and
    the result is capped at :func:`_function_end_bound` so the new function cannot
    extend over its neighbour.

    :raises ValueError: no instruction starts at ``ea``, or IDA refuses to create
        a function with a sane extent.
    """
    import ida_bytes
    import ida_funcs
    import idaapi

    if not _instruction_starts(ea):
        raise ValueError(
            f"{contracts.addr(ea)} is not a function entry and no instruction starts there"
        )
    bad = int(idaapi.BADADDR)
    bound = _function_end_bound(ea)
    added = bool(ida_funcs.add_func(ea, bad))
    fn = _func_at(ea)
    if added and fn is not None and int(fn.start_ea) == ea:
        if bound == bad or int(fn.end_ea) <= bound:
            _settle()
            return
        # The flow analysis ran past the next function/segment.  That boundary
        # is sometimes an autoanalysis artifact: a shared error-return block
        # reached by a conditional jump gets recorded as its own function, and
        # capping at it splits the real function, after which Hex-Rays reports
        # "positive sp".  Keep the full extent when it actually lifts; cap it
        # only when lifting fails.
        if _lifts(ea):
            return
        ida_funcs.del_func(ea)
    elif fn is not None and int(fn.start_ea) == ea:
        ida_funcs.del_func(ea)
    if bound == bad:
        bound = int(ida_bytes.get_item_end(ea))
    if bound <= ea or not ida_funcs.add_func(ea, bound):
        raise ValueError(
            f"IDA could not create a function at {contracts.addr(ea)}"
            f" (extent {contracts.addr(bound)})"
        )
    fn = _func_at(ea)
    if fn is None or int(fn.start_ea) != ea:
        raise ValueError(f"IDA created no function at {contracts.addr(ea)}")
    _settle()


def _has_interp(path: str) -> bool:
    """True when the ELF at ``path`` carries a ``PT_INTERP`` program header.

    ``prov["pie"]`` only says ``e_type == ET_DYN``, which is equally true of a shared
    object.  A ``.so`` has no ``PT_INTERP`` and cannot be execve()d (control starts at
    the entry point before any relocation, so it dies immediately), while dlopen()
    handles it properly.  A PIE executable always has the header.
    """
    import struct

    try:
        with open(path, "rb") as fh:
            ehdr = fh.read(64)
            if len(ehdr) < 52 or ehdr[:4] != b"\x7fELF":
                return False
            is64 = ehdr[4] == 2
            endian = "<" if ehdr[5] == 1 else ">"
            if is64:
                if len(ehdr) < 64:
                    return False
                phoff = struct.unpack_from(endian + "Q", ehdr, 0x20)[0]
            else:
                phoff = struct.unpack_from(endian + "I", ehdr, 0x1C)[0]
            phentsize, phnum = struct.unpack_from(endian + "HH", ehdr, 0x36 if is64 else 0x2A)
            fh.seek(int(phoff))
            table = fh.read(int(phentsize) * int(phnum))
    except (OSError, struct.error):
        return False
    for i in range(int(phnum)):
        offset = i * int(phentsize)
        if offset + 4 > len(table):
            break
        if struct.unpack_from(endian + "I", table, offset)[0] == _PT_INTERP:
            return True
    return False


def build_spec(ea: int, mode: str | None = None, max_len: int = 4096) -> dict:
    """Assemble the ``pi.harness/1`` artifact for the function at ``ea``.

    ``prov`` comes from :func:`pi_ida.session.prov_block`; gates are read at
    ``MMAT_GLBOPT3`` (the only maturity where arguments are still in registers) and
    parameters from the decompiled ctree.  ``mode`` selects the emitted strategy:
    ``shared_lib`` (dlopen a .so), ``pie_copy`` (dlopen a DF_1_PIE-cleared copy of a
    PIE executable) or ``exec_env`` (fork/execve with the input in a temp file).

    ``mode=None`` derives the strategy from the image kind: an actual PIE
    *executable* (``prov["pie"]`` and a ``PT_INTERP`` program header) defaults to
    ``exec_env`` because glibc's loader refuses to dlopen it; a shared object, which is
    also ET_DYN but has no ``PT_INTERP``, and any non-ET_DYN image default to
    ``shared_lib``.  An explicit ``mode`` always wins for an executable image; a
    shared object can only be ``dlopen()``ed, so ``shared_lib`` is the only form
    that can be emitted for it.

    In a stripped shared object the internal entry point is neither exported nor
    called, so autoanalysis never turns it into a function.  When no function
    record exists at ``ea`` and the image *is* a shared object, one is created
    there first (see :func:`_ensure_function`); the artifact then reports
    ``harness_mode: "shared-object"`` and its ``code`` field holds the rendered
    ``LLVMFuzzerTestOneInput``.  Only an address at which no instruction starts is
    rejected.

    :raises ValueError: unknown ``mode``, non-positive ``max_len``, ``ea`` is not a
        function entry (and no instruction starts there, or the image is not a
        shared object).
    :raises RuntimeError: IDA cannot decompile or lift the function.
    """
    if mode is not None and mode not in MODES:
        raise ValueError(f"mode must be one of {MODES} or None, got {mode!r}")
    if int(max_len) <= 0:
        raise ValueError(f"max_len must be positive, got {max_len!r}")

    import ida_funcs
    import ida_hexrays as hx
    import idaapi

    from .. import micro, session

    ea = int(ea)
    kind = image_kind()
    start = int(ida_funcs.get_func_start(ea))
    if start != ea:
        if start != int(idaapi.BADADDR):
            raise ValueError(f"{contracts.addr(ea)} is not a function entry (entry is {contracts.addr(start)})")
        if kind != _SHARED_OBJECT:
            raise ValueError(f"{contracts.addr(ea)} is not a function entry (entry is {contracts.addr(start)})")
        _ensure_function(ea)

    prov = session.prov_block(ea=ea, maturity=MATURITY)
    if kind == _SHARED_OBJECT:
        # A shared object has no start address of its own: execve() dies before
        # relocation and only dlopen() maps it, so shared_lib is the one strategy
        # that can be emitted and the one the payload records.
        mode = "shared_lib"
    elif mode is None:
        # dlopen() cannot map a PIE executable ("cannot dynamically load
        # position-independent executable"), so the buffer-fed path would fail on
        # every input.  ``prov["pie"]`` alone is not enough: a shared object is also
        # ET_DYN, and execve() of one dies before relocation.  Require an image the
        # IDB calls an executable and PT_INTERP, which only such an image has.
        state_path = str(session.state().get("path") or "")
        if prov.get("pie") and _has_interp(state_path):
            mode = "exec_env"
        else:
            mode = "shared_lib"

    warnings: list[str] = []
    cf = hx.decompile(ea, None, hx.DECOMP_NO_CACHE)
    if cf is None:
        raise RuntimeError(f"Hex-Rays failed to decompile {contracts.addr(ea)}")
    mba = micro.mba_for(ea)

    ftd = _func_type_data(cf)
    params = param_specs(cf)
    if _arg_ordinals(cf, ftd) is None:
        warnings.append(
            "role inference skipped: argument lvars do not map 1:1 to the prototype "
            f"({len([lv for lv in cf.get_lvars() if lv.is_arg_var])} arg vars, "
            f"{ftd.size()} parameters); roles fall back to type shape only"
        )

    dependent = ""
    ordinals = _proto_ordinals(ftd)
    if ordinals:
        text, rc = _print_decls(ordinals)
        if rc <= 0:
            warnings.append(f"dependent_decls: print_decls returned {rc}; emitting no UDT declarations")
        else:
            dependent = _drop_header_aggregates(text)

    cc = calling_convention(cf)
    flags = int(ida_funcs.get_func_flags(ea))
    max_len = int(max_len)
    spec = contracts.envelope(
        contracts.SCHEMA_HARNESS,
        prov_block=prov,
        warnings=warnings,
        mode=mode,
        harness_mode=kind,
        target={
            "name": ida_funcs.get_func_name(ea) or f"sub_{ea:x}",
            "size": _func_extent(ea),
            "cc": cc["cc_str"],
            "frsize": int(cf.mba.frsize),
            "maturity": int(mba.maturity),
            "linkage": "static" if flags & int(ida_funcs.FUNC_STATICDEF) else "global",
        },
        params=params,
        dependent_type_decls=dependent,
        init_calls=_init_calls(mba),
        gates=gates(mba),
        input={
            "channel": "file" if kind == _EXECUTABLE and mode == "exec_env" else "buffer",
            "max_len": max_len,
        },
    )
    # The artifact carries its own harness: the MCP tool returns this dict as-is.
    spec["code"] = emit_code(spec)
    return spec


# --------------------------------------------------------------------------------------
# code generation
# --------------------------------------------------------------------------------------
_C_INCLUDES = (
    # ``struct link_map`` (the dlopen() handle) is a glibc extension: it needs
    # _GNU_SOURCE before the first system header, and <link.h> for the declaration.
    "#define _GNU_SOURCE 1",
    "#include <link.h>",
    "#include <dlfcn.h>",
    "#include <fcntl.h>",
    "#include <stdbool.h>",
    "#include <stddef.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <stdlib.h>",
    "#include <string.h>",
    "#include <uchar.h>",
    "#include <wchar.h>",
    "#include <dirent.h>",
    "#include <langinfo.h>",
    "#include <locale.h>",
    "#include <signal.h>",
    "#include <sys/ioctl.h>",
    "#include <sys/resource.h>",
    "#include <sys/stat.h>",
    "#include <sys/time.h>",
    "#include <sys/types.h>",
    "#include <time.h>",
    "#include <unistd.h>",
)

_C_SHIMS = """\
/* IDA-internal scalar and calling-convention spellings used by Hex-Rays types. */
#ifndef __int8
#define __int8 char
#endif
#ifndef __int16
#define __int16 short
#endif
#ifndef __int32
#define __int32 int
#endif
#ifndef __int64
#if defined(__LP64__) && !defined(_WIN32)
#define __int64 long          /* IDA's spelling of the LP64 integer type */
#else
#define __int64 long long
#endif
#endif
#ifndef _QWORD
#define _QWORD unsigned __int64
#endif
#ifndef _DWORD
#define _DWORD unsigned int
#endif
#ifndef _BYTE
#define _BYTE unsigned char
#endif
#ifndef _OWORD
typedef struct { unsigned __int64 v[2]; } _OWORD;
#endif
/* Vector types must be spelled as vectors, never as structs: SysV classifies the two
 * differently (a 16-byte struct of 4 floats travels in two GPRs, __m128 in one xmm),
 * so a struct stand-in would call the target with a different ABI. */
#ifndef __m128
typedef float __m128 __attribute__((vector_size(16), may_alias));
#endif
#ifndef __m128d
typedef double __m128d __attribute__((vector_size(16), may_alias));
#endif
#ifndef __m128i
typedef long long __m128i __attribute__((vector_size(16), may_alias));
#endif
#ifndef __m256
typedef float __m256 __attribute__((vector_size(32), may_alias));
#endif
#ifndef __m256d
typedef double __m256d __attribute__((vector_size(32), may_alias));
#endif
#ifndef __m256i
typedef long long __m256i __attribute__((vector_size(32), may_alias));
#endif
#ifndef __m512
typedef float __m512 __attribute__((vector_size(64), may_alias));
#endif
#ifndef __m512d
typedef double __m512d __attribute__((vector_size(64), may_alias));
#endif
#ifndef __m512i
typedef long long __m512i __attribute__((vector_size(64), may_alias));
#endif
/* IDA prints glibc's FILE as a bare _IO_FILE, without the struct tag. */
typedef FILE _IO_FILE;
#ifndef __cdecl
#define __cdecl
#endif
#ifndef __stdcall
#define __stdcall
#endif
#ifndef __fastcall
#define __fastcall
#endif
#ifndef __thiscall
#define __thiscall
#endif
#ifndef __vectorcall
#define __vectorcall
#endif
"""


def _c_str(text: str) -> str:
    """A C string literal for ``text``."""
    escaped = str(text).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return f'"{escaped}"'


def _comment_safe(text: str) -> str:
    """Neutralise text that would terminate a C comment."""
    return str(text).replace("*/", "* /").replace("\n", " ").replace("\r", " ")


def _plain_ctype(ctype: str) -> str:
    """Strip IDA-only decorations that no C compiler accepts as a parameter type."""
    text = str(ctype or "").strip()
    text = re.sub(r"\s*__attribute__\s*\(\(\s*__org_arrdim\([^)]*\)\s*\)\)", "", text)
    text = re.sub(r"__spoils<[^>]*>", "", text)
    return text.strip() or "int"


def _declared_type(param: dict, decls: str) -> str:
    """The C type to use for a parameter in the function-pointer typedef.

    A parameter the harness feeds a buffer is declared ``void *``: a pointer argument
    is ABI-neutral whatever it points at, and IDA may spell the pointee with a bare tag
    (``const hdr *``) that no compiler can use without the ``struct``/``union`` keyword.
    Array declarators become pointers (they decay at the call boundary anyway).  A
    by-value aggregate with no declaration is refused: a fabricated stand-in struct
    would be classified INTEGER where the target's real type is SSE (or vice versa), so
    the harness would call the target with the wrong ABI instead of failing loudly.

    :raises RuntimeError: a by-value aggregate has no declaration in ``decls``.
    """
    ctype = _plain_ctype(param.get("ctype"))
    if param.get("role") == "struct_ptr":
        return "void *"
    match = re.match(r"^(.*?)\s*\[[^\]]*\]$", ctype)
    if match and "(*" not in ctype:
        return f"{match.group(1).strip()} *"
    tag = re.search(r"\b(?:struct|union)\s+(\w+)", ctype)
    declared = tag is not None and (
        tag.group(1) in _HEADER_TAGS  # _C_INCLUDES already declares it
        or re.search(r"\b(?:struct|union)\s+%s\b" % re.escape(tag.group(1)), decls or "")
    )
    if tag and not declared:
        if "*" in ctype:
            return "void *"
        raise RuntimeError(
            f"no declaration for by-value {tag.group(0)} {tag.group(1)!r} "
            f"(parameter type {ctype!r}); a stand-in aggregate would change the "
            "SysV ABI class, so the harness cannot be emitted"
        )
    return ctype


def _pointer_vector(param: dict, ctype: str) -> bool:
    """True for a ``char **``-style parameter, whose element is itself a pointer.

    :func:`_role` marks these ``scalar`` because feeding them fuzz bytes would make the
    callee load and follow an attacker-chosen address.  They still get a real vector
    (``{pi_buf, NULL}``) instead of NULL: a callee that starts with ``*arg`` would
    otherwise fault on address 0 for every input.
    """
    if param.get("role") != "scalar" or param.get("kind") not in ("ptr", "array"):
        return False
    if "(*" in ctype:
        return False  # function pointer: nothing to iterate
    base = ctype.strip()
    is_array = base.endswith("]")
    if is_array:
        base = re.sub(r"\s*\[[^\]]*\]$", "", base)
    # ``char **`` is two indirections; so is the ``char *argv[]`` declarator that
    # ``_declared_type`` decays to it.  One indirection is a plain buffer.
    return base.count("*") + (1 if is_array else 0) >= 2


def _by_value_zero(param: dict, ctype: str) -> bool:
    """True when the parameter is passed by value (hence needs its own zero object)."""
    return param.get("kind") == "scalar" and "*" not in ctype and "[" not in ctype


#: SysV AMD64 integer argument registers in prototype order, 64- and 32-bit spellings.
_GP_ARG_REGS = {
    "rdi": 0, "edi": 0,
    "rsi": 1, "esi": 1,
    "rdx": 2, "edx": 2,
    "rcx": 3, "ecx": 3,
    "r8": 4, "r8d": 4,
    "r9": 5, "r9d": 5,
}

#: Substrings that mean a ``scalar`` parameter is not an integer the length can fill.
_NON_INTEGER = ("float", "double", "__m128", "__m256", "__m512", "struct", "union", "void", "(*")


def _is_integer_scalar(param: dict) -> bool:
    """True for a by-value integer parameter: the kind that can carry a byte count."""
    if param.get("kind") != "scalar":
        return False
    ctype = _plain_ctype(param.get("ctype")).lower()
    return bool(ctype) and "*" not in ctype and not any(hint in ctype for hint in _NON_INTEGER)


#: Comparison symbols that bound an input size rather than testing a magic value.
_SIZE_CMP_SYMS = frozenset({"<", "<=", ">", ">=", "<u", "<=u", ">u", ">=u"})


def _length_args(params: list[dict], gates: list[dict]) -> set[int]:
    """Parameter indices that have to receive the fuzz payload length.

    An ordering ``size_check`` gate compares an input-derived operand against a
    small constant, i.e. the body bounds how many input bytes it may read.  The
    only value a harness can supply that satisfies such a bound *and* stays inside
    its own buffer is the real payload length, so the parameter the gate names is
    fed ``pi_len`` instead of zero.  The gate's ``expr`` starts with the microcode
    operand whose register name identifies the SysV integer argument slot.

    When the operand cannot be attributed, the canonical ``(buffer, length)``
    shape is assumed: one by-value integer scalar next to a buffer parameter.
    """
    sized = [
        g
        for g in gates
        if g.get("kind") == "size_check"
        and _SIZE_CMP_SYMS & set(str(g.get("expr") or "").split())
    ]
    if not sized:
        return set()
    slots: list[int] = []
    for gate in sized:
        match = re.match(r"[a-z][a-z0-9]*", str(gate.get("expr") or "").strip().lower())
        slot = _GP_ARG_REGS.get(match.group(0)) if match else None
        if slot is not None:
            slots.append(slot)
    out: set[int] = set()
    if slots:
        # GP registers are handed out in declaration order to integer-class params.
        integer_params = [
            p for p in params if p.get("kind") in ("ptr", "array") or _is_integer_scalar(p)
        ]
        for slot in slots:
            if slot < len(integer_params):
                out.add(int(integer_params[slot]["i"]))
        if out:
            return out
    integers = [p for p in params if _is_integer_scalar(p)]
    buffers = [p for p in params if p.get("role") in ("buffer_ptr", "c_string", "struct_ptr")]
    if len(integers) == 1 and buffers:
        out.add(int(integers[0]["i"]))
    return out


def _arg_expr(param: dict, ctype: str, length_args: object = ()) -> str:
    """The expression passed for one parameter at the call site."""
    role = param.get("role")
    if _pointer_vector(param, ctype):
        return f"({ctype})pi_vec_{param['i']}"
    if role == "byte_len" or int(param["i"]) in length_args:
        return f"({ctype})(size_t)pi_len"
    if role in ("buffer_ptr", "c_string"):
        return f"({ctype})(void *)pi_buf"
    if role == "struct_ptr":
        return f"({ctype})pi_udt_{param['i']}"
    if _by_value_zero(param, ctype):
        return f"pi_zero_{param['i']}"
    return f"({ctype})0"


def _prov_addr(prov: dict, key: str) -> int | None:
    """Parse an address out of the provenance block; ``None`` when absent or malformed."""
    value = prov.get(key)
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text, 16) if "0x" in text.lower() else int(text, 0)
    except ValueError:
        return None


def emit_code(spec: dict) -> str:
    """Render a compiling libFuzzer harness for a ``pi.harness/1`` artifact.

    The target keeps its own checks: every gate is listed in the artifact's ``gates``
    array and inputs are only bounded by ``input.max_len``, so no comparison is bypassed.
    ``shared-object`` (the image is a shared library) dlopens ``./target.so`` and calls
    the entry at ``l_addr + (ea - imagebase)``; no symbol lookup is emitted, because a
    stripped object exports none for an internal entry.  For an ``executable`` image,
    ``shared_lib`` / ``pie_copy`` dlopen it and call it directly while ``exec_env``
    forks, execs it and passes the input through a temp file named by
    ``PI_FUZZ_INPUT``.

    :raises RuntimeError: a parameter is a by-value aggregate whose declaration is
        missing from ``dependent_type_decls``, or a shared-object artifact carries no
        ``prov.ea`` / ``prov.ida_imagebase`` to compute the load bias from.  Emitting
        a stand-in struct there would silently change the argument's SysV class, and
        calling without a bias cannot reach the entry, so no code is produced.
    """
    if not isinstance(spec, dict):
        raise TypeError("emit_code expects a pi.harness/1 dict")
    mode = spec.get("mode", "shared_lib")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
    # Artifacts written before ``harness_mode`` existed keep exactly the strategy
    # they recorded, i.e. their emission does not change.
    harness_mode = spec.get("harness_mode") or _EXECUTABLE
    if harness_mode not in HARNESS_MODES:
        raise ValueError(f"harness_mode must be one of {HARNESS_MODES}, got {harness_mode!r}")
    shared = harness_mode == _SHARED_OBJECT
    exec_env = mode == "exec_env" and not shared
    target = spec.get("target") or {}
    params = spec.get("params") or []
    gates = spec.get("gates") or []
    max_len = int((spec.get("input") or {}).get("max_len") or 4096)
    if max_len <= 0:
        raise ValueError(f"input.max_len must be positive, got {max_len}")
    # Older artifacts (and hand-written ones) may still carry IDA's copy of a libc
    # aggregate; the includes below define those, so drop them here too.
    decls = _drop_header_aggregates((spec.get("dependent_type_decls") or "").strip())
    staging = (spec.get("prov") or {}).get("runtime") or ""
    name = str(target.get("name") or "target")
    prov = spec.get("prov") or {}

    ctypes = [_declared_type(p, decls) for p in params]
    length_args = _length_args(params, gates)

    out: list[str] = []
    out.append("/* libFuzzer harness generated by pi-ida (schema pi.harness/1).")
    out.append(f" * target      : {_comment_safe(name)}")
    signature = ", ".join(f"[{p['i']}] {p.get('ctype', '?')} {p.get('role', '?')}" for p in params)
    out.append(" * prototype   : " + (signature or "(no parameters)"))
    out.append(
        " * metadata    : size={size} cc={cc} frsize={frsize} maturity={maturity} linkage={linkage}".format(
            size=target.get("size", "?"),
            cc=target.get("cc", "?"),
            frsize=target.get("frsize", "?"),
            maturity=target.get("maturity", "?"),
            linkage=target.get("linkage", "?"),
        )
    )
    out.append(f" * mode        : {mode}")
    out.append(f" * harness_mode: {harness_mode}")
    out.append(" * provenance  : idb=" + _comment_safe(str(prov.get("idb", ""))))
    out.append(
        " *               binary_sha256="
        + _comment_safe(str(prov.get("binary_sha256", "")))
        + " ea="
        + _comment_safe(str(prov.get("ea", "")))
        + " imagebase="
        + _comment_safe(str(prov.get("ida_imagebase", "")))
    )
    if staging:
        out.append(" * runtime     : " + _comment_safe(staging))
    out.append(" *")
    out.append(" * The target's own comparisons are left untouched: the gates below are")
    out.append(" * satisfied by the inputs, never bypassed.  Inputs are bounded by")
    out.append(" * PI_MAX_LEN, byte_len parameters -- and any scalar a size_check gate")
    out.append(" * bounds -- receive the true payload length, and c_string parameters are")
    out.append(" * NUL-terminated, so length gates hold by construction; nothing in the")
    out.append(" * target is patched or short-circuited.")
    out.append(" */")
    out.append("")
    out.extend(_C_INCLUDES)
    if exec_env:
        out.append("#include <errno.h>")
        out.append("#include <sys/wait.h>")
    out.append("")
    out.append(_C_SHIMS.rstrip())
    out.append("")

    if decls:
        out.append("/* ---- dependent type declarations (IDA type library, PDF_INCL_DEPS) ---- */")
        out.append(decls)
        out.append("")

    out.append("/* parameter table:")
    if params:
        for p in params:
            out.append(
                " *   [{}] {:<10s} {:<18s} size={:<3d} {}".format(
                    p["i"], str(p.get("kind", "?")), _comment_safe(str(p.get("ctype", "?"))),
                    int(p.get("size") or 0), _comment_safe(str(p.get("role", "?"))),
                )
            )
    else:
        out.append(" *   (no parameters)")
    out.append(" */")
    out.append("")
    out.append("/* The return value is discarded: a fuzzer only needs the call to happen. */")
    out.append(f"typedef void (*pi_target_fn)({', '.join(ctypes) if ctypes else 'void'});")
    out.append("")
    # IDA prefixes imported library functions with a dot; dlsym needs the real name.
    symbol = name[1:] if name.startswith(".") else name
    target_ea = _prov_addr(prov, "ea")
    imagebase = _prov_addr(prov, "ida_imagebase")
    if shared and (target_ea is None or imagebase is None):
        raise RuntimeError(
            "a shared-object harness needs prov.ea and prov.ida_imagebase to compute "
            "the load bias, but the artifact carries no usable address"
        )
    # IDA names internal (static, stripped) functions sub_<ea>; those are in no dynamic
    # symbol table, so dlsym() can never find them and the address has to come from the
    # load bias of the mapped object instead.  Exported names keep dlsym() first and use
    # the load bias only as a fallback.  A shared object is always resolved by bias.
    imagebase_ok = shared or (mode != "exec_env" and target_ea is not None and imagebase is not None)
    if not shared:
        out.append(f"#define PI_TARGET_SYMBOL {_c_str(symbol)}")
    out.append(f"#define PI_MAX_LEN {max_len}u")
    if imagebase_ok:
        out.append("")
        if shared:
            out.append("/* A stripped shared object exports no symbol for its internal entry,")
            out.append(" * and the dynamic symbol table carries no name for it.  The address")
            out.append(" * therefore comes from the loader's bias for the mapped object:")
            out.append(" *     link_map::l_addr + (PI_TARGET_EA - PI_IDA_IMAGEBASE)")
            out.append(" * where the parenthesised term is the entry's vaddr in the")
            out.append(" * library's own PT_LOAD space. */")
        else:
            out.append("/* Address of the target in the analysed image.  IDA reports addresses")
            out.append(" * rebased by the image base, so (PI_TARGET_EA - PI_IDA_IMAGEBASE) is the")
            out.append(" * offset the loader adds link_map::l_addr to at load time. */")
        out.append(f"#define PI_TARGET_EA 0x{target_ea:x}ULL")
        out.append(f"#define PI_IDA_IMAGEBASE 0x{imagebase:x}ULL")
        if not shared:
            # A sub_ name can never be found by dlsym(), so skip the doomed lookup.
            out.append(f"#define PI_SUB_SYMBOL {1 if symbol.startswith('sub_') else 0}")
    out.append("")
    out.append("/* The static gates read from the microcode at MMAT_GLBOPT3 live in the")
    out.append(f" * artifact's gates[] array ({len(gates)} entr{'y' if len(gates) == 1 else 'ies'}) - the JSON is the artifact.")
    out.append(" * They were also emitted here as pi_gates[] until they were found to be dead")
    out.append(" * code: nothing in LLVMFuzzerTestOneInput ever read them. */")
    out.append("")

    if mode == "pie_copy" and not shared:
        out.append("/* ---------------------------------------------------------------------")
        out.append(" * pie_copy: the analysed object is a PIE executable (ET_DYN with the")
        out.append(" * DF_1_PIE bit set in DT_FLAGS_1).  glibc's loader refuses to dlopen()")
        out.append(" * such an object (\"cannot dynamically load position-independent")
        out.append(" * executable\"), so work on a COPY of the binary - never the original:")
        out.append(" *   1. cp <binary> <binary>.copy")
        out.append(" *   2. clear DF_1_PIE (0x08000000) in the copy's DT_FLAGS_1 entry.")
        out.append(" *      patchelf has no option for this; patch the entry's 8-byte")
        out.append(" *      d_un.d_val (pyelftools, or a hex editor) and keep the ELF")
        out.append(" *      otherwise byte-identical.")
        out.append(" *   3. PI_IDA_TARGET=<binary>.copy ./fuzz_<name> corpus/")
        out.append(" * ------------------------------------------------------------------ */")
        out.append("")

    if shared:
        # The h1 contract stages the corpus library as ./target.so next to the
        # harness; PI_IDA_TARGET points at any other copy without a rebuild.
        out.append("/* The library under test is staged as ./target.so in the working directory;")
        out.append(" * set PI_IDA_TARGET to fuzz a differently named copy. */")
        default_path = "./target.so"
    else:
        default_suffix = {"shared_lib": ".so", "pie_copy": ".copy", "exec_env": ""}[mode]
        default_path = f"./{name}{default_suffix}"
    out.append("static const char *pi_target_path(void)")
    out.append("{")
    out.append('    const char *env = getenv("PI_IDA_TARGET");')
    out.append("    return (env && *env) ? env : " + _c_str(default_path) + ";")
    out.append("}")
    out.append("")

    if exec_env:
        out.append("extern char **environ;")
        out.append("")
        out.append("int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)")
        out.append("{")
        out.append("    char path[] = \"/tmp/pi-ida-input-XXXXXX\";")
        out.append("    size_t off = 0;")
        out.append("    int fd;")
        out.append("    pid_t pid;")
        out.append("")
        out.append("    if (Size > (size_t)PI_MAX_LEN)")
        out.append("        return 0;")
        out.append("    fd = mkstemp(path);")
        out.append("    if (fd < 0)")
        out.append("        return 0;")
        out.append("    while (off < Size) {")
        out.append("        ssize_t wrote = write(fd, Data + off, Size - off);")
        out.append("        if (wrote <= 0) {")
        out.append("            close(fd);")
        out.append("            unlink(path);")
        out.append("            return 0;")
        out.append("        }")
        out.append("        off += (size_t)wrote;")
        out.append("    }")
        out.append("    close(fd);")
        out.append('    if (setenv("PI_FUZZ_INPUT", path, 1) != 0) {')
        out.append("        unlink(path);")
        out.append("        return 0;")
        out.append("    }")
        out.append("    pid = fork();")
        out.append("    if (pid < 0) {")
        out.append("        unlink(path);")
        out.append("        return 0;")
        out.append("    }")
        out.append("    if (pid == 0) {")
        out.append("        char *argv[3];")
        out.append("        argv[0] = (char *)pi_target_path();")
        out.append("        argv[1] = path;")
        out.append("        argv[2] = 0;")
        out.append("        execve(pi_target_path(), argv, environ);")
        out.append("        _exit(127);")
        out.append("    }")
        out.append("    {")
        out.append("        int status = 0;")
        out.append("        pid_t done;")
        out.append("")
        out.append("        do {")
        out.append("            done = waitpid(pid, &status, 0);")
        out.append("        } while (done < 0 && errno == EINTR);")
        out.append("        /* A signal death in the child is the finding, not a clean run: re-raise")
        out.append("         * it in this process so libFuzzer records the crash like it would for")
        out.append("         * the in-process path, instead of reporting a successful exit. */")
        out.append("        if (done > 0 && WIFSIGNALED(status)) {")
        out.append("            unlink(path);")
        out.append("            raise(WTERMSIG(status));")
        out.append("        }")
        out.append("    }")
        out.append("    unlink(path);")
        out.append("    return 0;")
        out.append("}")
    else:
        out.append("/* Resolution is attempted once.  A harness that cannot map the")
        out.append(" * target never will, so failure prints the reason and exits(1) instead")
        out.append(" * of repeating the same message for every input.  It must not abort():")
        out.append(" * a missing or unmappable target is a configuration error, and a signal")
        out.append(" * death here would be recorded as a fuzz finding with a crash artifact. */")
        out.append("static pi_target_fn pi_resolve(void)")
        out.append("{")
        out.append("    void *handle = dlopen(pi_target_path(), RTLD_NOW | RTLD_LOCAL);")
        out.append("    pi_target_fn fn = 0;")
        out.append("")
        out.append("    if (!handle) {")
        out.append('        fprintf(stderr, "pi-ida: dlopen(%s): %s\\n", pi_target_path(), dlerror());')
        out.append("        _exit(1);")
        out.append("    }")
        if shared:
            out.append("    /* The object exports no symbol for the entry (it is internal and")
            out.append("     * stripped), and the dynamic symbol table has no name for it.  The")
            out.append("     * address therefore comes from the loader's bias for this object:")
            out.append("     *     link_map->l_addr + (PI_TARGET_EA - PI_IDA_IMAGEBASE) */")
            out.append("    fn = (pi_target_fn)((uintptr_t)((struct link_map *)handle)->l_addr")
            out.append("                        + (uintptr_t)(PI_TARGET_EA - PI_IDA_IMAGEBASE));")
            out.append("    if (!fn) {")
            out.append('        fprintf(stderr, "pi-ida: resolve: l_addr is 0, address unknown\\n");')
            out.append("        _exit(1);")
            out.append("    }")
        elif imagebase_ok:
            out.append("    /* dlsym() only sees the dynamic symbol table.  IDA names internal")
            out.append("     * (static, stripped) functions sub_<ea>, which no dlopen()ed object")
            out.append("     * exports, so the address comes from the load bias of the object the")
            out.append("     * handle names:")
            out.append("     *     link_map->l_addr + (PI_TARGET_EA - PI_IDA_IMAGEBASE)")
            out.append("     * An exported name is looked up with dlsym() first - it is portable")
            out.append("     * and survives a different layout - and only falls back to the bias")
            out.append("     * when the lookup comes back empty. */")
            out.append("#if !PI_SUB_SYMBOL")
            out.append("    {")
            out.append("        void *symbol = dlsym(handle, PI_TARGET_SYMBOL);")
            out.append("")
            out.append("        if (symbol) {")
            out.append("            memcpy(&fn, &symbol, sizeof(fn));")
            out.append("            return fn;")
            out.append("        }")
            out.append("    }")
            out.append("#endif")
            out.append("    fn = (pi_target_fn)((uintptr_t)((struct link_map *)handle)->l_addr")
            out.append("                        + (uintptr_t)(PI_TARGET_EA - PI_IDA_IMAGEBASE));")
            out.append("    if (!fn) {")
            out.append('        fprintf(stderr, "pi-ida: resolve(%s): l_addr is 0, address unknown\\n",')
            out.append("                PI_TARGET_SYMBOL);")
            out.append("        _exit(1);")
            out.append("    }")
        else:
            out.append("    {")
            out.append("        void *symbol = dlsym(handle, PI_TARGET_SYMBOL);")
            out.append("")
            out.append("        if (!symbol) {")
            out.append('            fprintf(stderr, "pi-ida: dlsym(%s): %s\\n", PI_TARGET_SYMBOL, dlerror());')
            out.append("            _exit(1);")
            out.append("        }")
            out.append("        memcpy(&fn, &symbol, sizeof(fn));")
            out.append("    }")
        out.append("    return fn;")
        out.append("}")
        out.append("")
        out.append("int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)")
        out.append("{")
        out.append("    static pi_target_fn fn = 0;")
        out.append("    static unsigned char pi_buf[PI_MAX_LEN + 1];")
        for p, ctype in zip(params, ctypes):
            if p.get("role") == "struct_ptr":
                udt = max(int(p.get("elem_size") or 0), int(p.get("size") or 0), 1)
                out.append(f"    static unsigned char pi_udt_{p['i']}[{udt}];")
            if _pointer_vector(p, ctype):
                out.append(f"    static char *pi_vec_{p['i']}[2];")
            if (
                _by_value_zero(p, ctype)
                and p.get("role") != "byte_len"
                and int(p["i"]) not in length_args
            ):
                out.append(f"    static {ctype} pi_zero_{p['i']};")
        out.append("    size_t pi_len;")
        out.append("")
        out.append("    if (Size > (size_t)PI_MAX_LEN)")
        out.append("        return 0;")
        out.append("    if (!fn)")
        out.append("        fn = pi_resolve(); /* exits on failure; never retried per input */")
        out.append("    pi_len = Size;")
        out.append("    memcpy(pi_buf, Data, pi_len);")
        out.append("    pi_buf[pi_len] = 0; /* NUL for c_string parameters */")
        for p, ctype in zip(params, ctypes):
            if _pointer_vector(p, ctype):
                out.append(f"    pi_vec_{p['i']}[0] = (char *)pi_buf;")
                out.append(f"    pi_vec_{p['i']}[1] = 0;")
        out.append(
            "    fn({});".format(
                ", ".join(
                    _arg_expr(p, c, length_args) for p, c in zip(params, ctypes)
                )
            )
        )
        out.append("    return 0;")
        out.append("}")
    out.append("")
    return "\n".join(out)
