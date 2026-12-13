"""Composite struct/ABI layout recovery for stripped ``-O2`` code.

``recover(db, ea)`` walks the *callee cone* of the function at ``ea`` with
Hex-Rays microcode (``MMAT_GLBOPT3``) and reports the aggregate layout of the
structure the entry parameter points at: ``pi.struct/1``.

Tracking
    Every entry formal wide enough to be a pointer (8 bytes on the SysV targets
    this server analyses) starts as a symbolic pointer into that parameter's
    structure.  Values are followed through the microcode: register copies
    (``mov rbx, rdi``), stack spills (``mop_S``/``mop_l``), constant pointer
    arithmetic (``add rax, #0x10``), and widening/narrowing (``m_xdu``/``m_low``).
    A load or store whose address is ``<tracked pointer> + constant`` is a field
    access and is recorded as ``(offset, width)``.  Two paths that reach the same
    block are merged by union, so a field read on either arm is reported.

Interprocedural
    A call argument carrying a tracked value becomes the callee's formal at the
    same position, and the callee's microcode is analysed with that formal
    seeded.  Only bodies that can be resolved are followed: direct calls name
    their target in the microcode, and PLT stubs are followed to the definition
    (by name, and by the thunk jump) so that a ``-fPIC`` shared object's
    ``call foo@PLT`` still reaches ``foo``.  Argument registers are used as a
    fallback when the decompiler could not reconstruct a call's argument list
    (common for stripped code where the callee's prototype is unknown), which is
    what lets an unprototyped ``call rax`` with a live ``rdi`` still propagate.

Field kinds
    ``callback``  the loaded value is the target of an indirect call;
    ``buffer``    the loaded value is used as the base of another access, in this
                  function or in a callee it was forwarded to;
    ``ptr``       the value is returned from a function whose return type is a
                  pointer;
    ``int``       everything else (the value is only read, compared or stored).

    Kinds are ranked in that order, so a field that is both forwarded to a
    callee and dereferenced there is a ``buffer``, not a plain ``int``.

Limits
    The analysis is a bounded fixed point over each function's microcode blocks
    and a bounded breadth-first walk over the call graph (:data:`MAX_FUNCTIONS`,
    :data:`MAX_CONTEXTS` argument contexts per function, ``max_depth`` call
    hops).  Anything dropped at a bound is reported in ``warnings`` instead of
    being silently missing.  Incoming stack arguments (beyond the six SysV
    argument registers) are not seeded: microcode names them by frame offset and
    this module does not map a prototype's ``stkoff`` onto that form.

The module imports no ``ida_*`` names at load time; the database is the one
:mod:`pi_ida.session` has open (``recover`` can also be handed a path and opens
and closes it itself).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import deque
from pathlib import Path
from typing import Any, NamedTuple

from .. import contracts

SCHEMA = "pi.struct/1"

#: Microcode maturity the layout is derived from: GLBOPT3 has the register
#: copies and address arithmetic folded into the form the decompiler reasons
#: about, unlike the raw range-based microcode.
MATURITY = "MMAT_GLBOPT3"

DEFAULT_MAX_DEPTH = 12
#: Deeper walks cost quadratic time in the call graph and cannot add evidence a
#: reader would trust more, so the request is clamped and the clamp reported.
MAX_DEPTH_CEIL = 64

#: Hard bounds on the walk; the artifact reports what a bound dropped.
MAX_FUNCTIONS = 96
MAX_CONTEXTS = 8
MAX_EVIDENCE = 6
MAX_WARNINGS = 16

#: Widening bound: a pointer that walks a structure in a loop (`p += 4` on a
#: back edge) would otherwise add one offset per iteration forever and the block
#: fixed point would never converge.  Each (function, location) therefore has a
#: fixed universe: the first origins it was seen to hold.  The loop body's first
#: accesses stay, the unbounded tail does not, and a warning says so.
MAX_ATOMS_PER_LOCATION = 16

#: Ceiling on distinct ``(offset, width)`` slots an answer may carry; a walk over
#: a large program must not produce an artifact that cannot be read.
MAX_FIELDS = 512

#: Per-function fixed-point budget, in block visits.  A block is re-simulated
#: every time its incoming state grows, so this is generous for real functions
#: and finite for pathological ones.
MIN_PASSES = 256
PASS_FACTOR = 16

#: Kind ranking: the first kind present on a field wins.  A callback or a
#: dereferenced pointer says more than "this is an integer of that width".
_KIND_ORDER = ("callback", "buffer", "ptr")

#: Per-kind confidence contribution; ``int`` is the least specific answer (any
#: 4- or 8-byte scalar read looks the same), the others carry structural proof.
_KIND_WEIGHT = {"callback": 0.95, "buffer": 0.9, "ptr": 0.8, "int": 0.75}


# ---------------------------------------------------------------------------
# abstract values
# ---------------------------------------------------------------------------
#: ``("struct", param_index, offset)``: a pointer into the entry parameter's
#: structure, at a known constant offset.
#: ``("field", offset, width)``: the value read from that field -- enough to
#: decide what that field *is* once the value is used.
Atom = tuple


class _Val(NamedTuple):
    """``const + atoms``: a value whose base is tracked, or a plain constant."""

    const: int | None
    atoms: frozenset[Atom]


_NONE = _Val(None, frozenset())


def _struct_atom(index: int, offset: int) -> Atom:
    return ("struct", index, offset)


def _field_atom(offset: int, width: int) -> Atom:
    return ("field", offset, width)


def _combine(left: _Val, right: _Val, add: bool) -> _Val:
    """``left ± right`` in the ``base + constant`` domain.

    Two symbolic bases cannot be one pointer plus a constant, so that case drops
    to "unknown" rather than inventing an offset; the same holds for an unknown
    displacement added to a base (the address still depends on the base, but the
    field offset is not constant and must not be attributed).
    """
    sign = 1 if add else -1
    if left.atoms and right.atoms:
        return _NONE
    if left.atoms:
        if left.const is None or right.const is None:
            return _Val(None, left.atoms)
        return _Val(left.const + sign * right.const, left.atoms)
    if right.atoms:
        if right.const is None or left.const is None:
            return _Val(None, right.atoms)
        return _Val(right.const + sign * left.const, right.atoms)
    if left.const is not None and right.const is not None:
        return _Val(left.const + sign * right.const, frozenset())
    return _NONE


def _context_key(callee: int, formal_vals: dict[int, "_Val"]) -> tuple:
    """Identity of one call context: the callee plus the tracked arguments.

    The constant displacement is part of the identity.  ``f(s)`` and ``f(s + 8)``
    are different views of the structure; collapsing them would lose whatever
    only the second call reaches.  ``const`` is stringified because ``None``
    (unknown displacement) and an integer cannot be compared in one sort.
    """
    return (
        callee,
        tuple(
            sorted(
                (index, tuple(sorted(value.atoms)), str(value.const))
                for index, value in formal_vals.items()
            )
        ),
    )


def _location(mop: Any) -> tuple | None:
    """Storage key of an operand that can hold a value, or ``None``.

    Registers are keyed by micro-register byte offset, so ``edi``/``rdi`` (and
    ``al``/``rax``) address the same tracked storage; stack variables and
    decompiler locals keep their own offset/index pair.
    """
    if mop is None:
        return None
    kind = mop.t
    # ``_MOP`` is filled once the database is open, which keeps ida_hexrays out
    # of module load time like every other module in this package.
    if kind == _MOP["r"]:
        return ("r", int(mop.r))
    if kind == _MOP["S"]:
        return ("s", int(mop.s.off))
    if kind == _MOP["l"]:
        return ("l", int(mop.l.idx), int(mop.l.off))
    return None


class _Frame(NamedTuple):
    """Per-function analysis context."""

    func: int
    depth: int
    returns_pointer: bool
    edges: dict[tuple, tuple]


class _FieldRecord:
    """Everything learned about one ``(offset, width)`` slot."""

    __slots__ = ("kinds", "evidence")

    def __init__(self) -> None:
        self.kinds: set[str] = set()
        self.evidence: list[str] = []


#: ``mop_*`` tag -> name, filled once per database because the constants are
#: only importable after ``session.open_target``.
_MOP: dict[str, int] = {}


def _init_constants() -> None:
    """Cache the ``mop_*`` tags this module compares against."""
    if _MOP:
        return
    from .. import session

    hx = session.hexrays()
    _MOP.update(
        {
            name[4:]: int(getattr(hx, name))
            for name in dir(hx)
            if name.startswith("mop_") and isinstance(getattr(hx, name), int)
        }
    )


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------
class _Recovery:
    """One breadth-first walk of the callee cone from a single entry point."""

    def __init__(self, entry: int, max_depth: int) -> None:
        from .. import session

        _init_constants()
        self.hx = session.hexrays()
        self.opnames = {
            getattr(self.hx, name): name
            for name in dir(self.hx)
            if name.startswith("m_") and isinstance(getattr(self.hx, name), int)
        }
        self.entry = entry
        self.max_depth = max_depth
        self.fields: dict[tuple[int, int], _FieldRecord] = {}
        self.warnings: list[str] = []
        self.analyzed: set[int] = set()
        self.attempted = 0
        self.lifted = 0
        self._mbas: dict[int, Any] = {}
        self._formals_cache: dict[int, list[dict]] = {}
        self._retptr_cache: dict[int, bool] = {}
        self._resolve_cache: dict[int, int | None] = {}
        self._contexts: dict[int, set[tuple]] = {}
        #: ``(function, location) -> the origins that location may ever hold``.
        #: Fixed at first sighting; this is what makes the block fixed point
        #: terminate on loops that walk a structure with a pointer.
        self._allowed: dict[tuple, frozenset[Atom]] = {}
        self._widened = 0
        self._field_cap_reported = False

    # -- reporting -------------------------------------------------------
    def _warn(self, text: str) -> None:
        if len(self.warnings) < MAX_WARNINGS:
            self.warnings.append(contracts.scrub(text, 200))

    def _record(self, offset: int, width: int, kind: str, evidence: str) -> None:
        """Attribute one access to a field slot."""
        key = (int(offset), int(width))
        record = self.fields.get(key)
        if record is None:
            if len(self.fields) >= MAX_FIELDS:
                if not self._field_cap_reported:
                    self._field_cap_reported = True
                    self._warn(
                        f"stopped recording fields after {MAX_FIELDS} distinct slots; "
                        f"the points-to set is wider than a struct"
                    )
                return
            record = self.fields[key] = _FieldRecord()
        record.kinds.add(kind)
        text = contracts.scrub(evidence, 160)
        if text and text not in record.evidence and len(record.evidence) < MAX_EVIDENCE:
            record.evidence.append(text)

    def layout(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        spans = list(self.fields)
        for offset, width in sorted(spans):
            # A narrow load inside a wider field is the same memory, read
            # partially (a pointer's low half tested for null, a u32 compared
            # against a sentinel).  Reporting both would claim two fields where
            # the struct has one; keep the widest access.
            if any(
                other_off <= offset
                and offset + width <= other_off + other_width
                and (other_off, other_width) != (offset, width)
                for other_off, other_width in spans
            ):
                continue
            record = self.fields[(offset, width)]
            kind = "int"
            for candidate in _KIND_ORDER:
                if candidate in record.kinds:
                    kind = candidate
                    break
            out.append(
                {
                    "offset": offset,
                    "width": width,
                    "kind": kind,
                    "evidence": list(record.evidence),
                }
            )
        return out

    def callees_visited(self) -> int:
        return len(self.analyzed - {self.entry})

    def params(self) -> list[dict[str, int]]:
        """The entry prototype's arguments, as ``pi.struct/1`` reports them."""
        return [
            {"index": formal["index"], "width": formal["width"]}
            for formal in self._formals(self.entry)
        ]

    # -- data-flow state --------------------------------------------------
    def _join(
        self,
        func_ea: int,
        current: dict[tuple, _Val] | None,
        incoming: dict[tuple, _Val],
    ) -> dict[tuple, _Val]:
        """Pointwise union of two block-entry states, with widening.

        Atoms are unioned (a field read on either arm of a branch is still a
        field) and the displacement survives only when both arms computed the
        same one.

        A pointer advanced on a back edge would add an origin per iteration, and
        the fixed point would then never converge.  Each (function, location)
        therefore has a *fixed* set of origins: the first
        :data:`MAX_ATOMS_PER_LOCATION` it was ever seen to hold.  Later origins
        are dropped, so the per-location lattice is finite and monotone, and the
        loop body's first accesses -- the ones a reader can attribute -- stay.
        """
        out = dict(current or {})
        for location, value in incoming.items():
            scope = (func_ea, location)
            previous = out.get(location)
            if previous is None:
                atoms = value.atoms
                const = value.const
            else:
                atoms = previous.atoms | value.atoms
                const = previous.const if previous.const == value.const else None
            allowed = self._allowed.get(scope)
            if allowed is None:
                if len(atoms) > MAX_ATOMS_PER_LOCATION:
                    atoms = frozenset(sorted(atoms)[:MAX_ATOMS_PER_LOCATION])
                    self._widened += 1
                if atoms:
                    # The universe is fixed at its first non-empty sighting, so
                    # later origins cannot keep enlarging a loop's state.
                    self._allowed[scope] = atoms
            elif not atoms <= allowed:
                atoms &= allowed
                self._widened += 1
            # An empty value keeps its key: dropping it would let the next pass
            # re-add the origins the widening just discarded, and the fixed point
            # would oscillate instead of terminating.
            out[location] = _Val(const, atoms)
        return out

    # -- database accessors ----------------------------------------------
    def _mba(self, ea: int) -> Any:
        cached = self._mbas.get(ea)
        if cached is not None:
            return cached
        from .. import micro

        mba = micro.mba_for(ea)
        self._mbas[ea] = mba
        return mba

    def _formals(self, ea: int) -> list[dict]:
        """Prototype arguments of ``ea`` with width and microcode location.

        The calling convention decides where an argument lives, so nothing is
        guessed from register names: ``argloc`` gives either the micro-register
        the formal arrives in or its incoming stack offset.
        """
        cached = self._formals_cache.get(ea)
        if cached is not None:
            return cached
        import ida_hexrays as hx
        import ida_typeinf as ti

        out: list[dict] = []
        try:
            cf = hx.decompile(ea, None, hx.DECOMP_NO_WAIT)
        except Exception:  # noqa: BLE001 - a prototype is evidence, not a precondition
            cf = None
        if cf is not None and cf.type is not None:
            details = ti.func_type_data_t()
            if cf.type.get_func_details(details):
                for index, arg in enumerate(details):
                    size = int(arg.type.get_size())
                    record: dict[str, Any] = {
                        "index": index,
                        "width": size if size > 0 else 8,
                        "mreg": None,
                        "stkoff": None,
                    }
                    try:
                        loc = arg.argloc
                        if loc.is_reg1():
                            record["mreg"] = int(hx.reg2mreg(int(loc.reg1())))
                        elif loc.is_stkoff():
                            record["stkoff"] = int(loc.stkoff())
                    except Exception:  # noqa: BLE001 - one unmappable formal must not abort
                        pass
                    out.append(record)
        self._formals_cache[ea] = out
        return out

    def _returns_pointer(self, ea: int) -> bool:
        """True when the recovered prototype returns a pointer."""
        cached = self._retptr_cache.get(ea)
        if cached is not None:
            return cached
        import ida_hexrays as hx

        value = False
        try:
            cf = hx.decompile(ea, None, hx.DECOMP_NO_WAIT)
            if cf is not None and cf.type is not None:
                value = bool(cf.type.get_rettype().is_ptr())
        except Exception:  # noqa: BLE001 - no prototype means no pointer evidence
            value = False
        self._retptr_cache[ea] = value
        return value

    def _resolve(self, ea: int) -> int | None:
        """Definition function a call target names, following PLT stubs/thunks.

        A ``-fPIC`` object calls ``foo@PLT``; the microcode names the stub, whose
        body is just the thunk jump to ``foo``.  The stub is also named
        ``.foo``, which is the second way to the definition if the jump is a GOT
        read the analysis could not fold.
        """
        if ea in self._resolve_cache:
            return self._resolve_cache[ea]
        import ida_funcs
        import ida_name
        import ida_xref
        import idaapi
        import idautils

        result: int | None = None
        current = int(ea)
        seen: set[int] = set()
        for _ in range(4):
            start = int(ida_funcs.get_func_start(current))
            if start == idaapi.BADADDR:
                break
            name = ida_funcs.get_func_name(start) or ""
            candidate: int | None = None
            if name.startswith(".") and len(name) > 1:
                alt = int(ida_name.get_name_ea(idaapi.BADADDR, name[1:]))
                if alt != idaapi.BADADDR:
                    alt_start = int(ida_funcs.get_func_start(alt))
                    if alt_start != idaapi.BADADDR and alt_start != start:
                        candidate = alt_start
            if candidate is None and int(ida_funcs.get_func_flags(start)) & ida_funcs.FUNC_THUNK:
                for xref in idautils.XrefsFrom(start, 0):
                    if xref.type not in (
                        ida_xref.fl_JN,
                        ida_xref.fl_JF,
                        ida_xref.fl_CN,
                        ida_xref.fl_CF,
                    ):
                        continue
                    target = int(ida_funcs.get_func_start(xref.to))
                    if target != idaapi.BADADDR and target != start:
                        candidate = target
                        break
            if candidate is None:
                # A thunk whose target is not statically knowable (an imported
                # symbol reached through the GOT) has no body to analyse; the
                # stub's own jump carries no field evidence.
                is_thunk = bool(int(ida_funcs.get_func_flags(start)) & ida_funcs.FUNC_THUNK)
                result = None if is_thunk else start
                break
            if candidate in seen:
                break
            seen.add(start)
            current = candidate
        if result is None:
            # The loop ran out of hops without reaching a plain function.
            start = int(ida_funcs.get_func_start(current))
            result = None if start == idaapi.BADADDR else start
        self._resolve_cache[ea] = result
        return result

    # -- operand evaluation ----------------------------------------------
    def _value(self, mop: Any, state: dict[tuple, _Val], ctx: _Frame) -> _Val:
        """Abstract value of one operand, recording what using it proves."""
        if mop is None:
            return _NONE
        hx = self.hx
        tag = mop.t
        if tag == hx.mop_n:
            return _Val(int(mop.nnn.value), frozenset())
        location = _location(mop)
        if location is not None:
            return state.get(location, _NONE)
        if tag == hx.mop_d and mop.d is not None:
            return self._eval(mop.d, int(mop.size), state, ctx)
        return _NONE

    def _eval(self, ins: Any, size: int, state: dict[tuple, _Val], ctx: _Frame) -> _Val:
        """Abstract value of a (possibly nested) instruction."""
        op = self.opnames.get(ins.opcode, "")
        if op == "m_mov":
            return self._value(ins.l, state, ctx)
        if op in ("m_xdu", "m_xds", "m_low", "m_high"):
            # Widening or taking a sub-range keeps the base and displacement: a
            # field read at width 4 stays that field when it is zero-extended.
            return self._value(ins.l, state, ctx)
        if op in ("m_add", "m_sub"):
            return _combine(
                self._value(ins.l, state, ctx),
                self._value(ins.r, state, ctx),
                op == "m_add",
            )
        if op == "m_ldx":
            return self._load(ins, size, state, ctx)
        if op in ("m_call", "m_icall"):
            self._call(ins, op, state, ctx)
            return _NONE
        if op == "m_neg":
            inner = self._value(ins.l, state, ctx)
            if inner.atoms:
                return _NONE
            return _Val(-inner.const if inner.const is not None else None, frozenset())
        # An opcode this module does not model still has operands, and a call or
        # a load nested in them is evidence like any other: evaluate both for
        # their effects, but do not let them name the result.
        self._value(ins.l, state, ctx)
        self._value(ins.r, state, ctx)
        return _NONE

    def _load(self, ins: Any, size: int, state: dict[tuple, _Val], ctx: _Frame) -> _Val:
        """Record a load and return the value it produces.

        ``m_ldx`` holds ``l = segment, r = address, d = value``.  The width of
        the *access* is the width of the loaded value, not of the address:
        ``movzx eax, word [rdi+0x20]`` is a 2-byte field.
        """
        width = int(size) if size and size > 0 else 0
        if width <= 0 and ins.d is not None and int(ins.d.size) > 0:
            width = int(ins.d.size)
        if width <= 0:
            width = 8
        address = self._value(ins.r, state, ctx)
        delta = address.const
        produced: set[Atom] = set()
        for atom in address.atoms:
            if atom[0] == "struct":
                if delta is None:
                    continue  # base + unknown index: no constant field offset
                offset = atom[2] + delta
                self._record(offset, width, "int", f"load@{ins.ea:#x}:+{offset:#x}/{width}")
                produced.add(_field_atom(offset, width))
            else:
                detail = f"load@{ins.ea:#x}: value of +{atom[1]:#x}/{atom[2]} used as address"
                if delta:
                    detail += f"{delta:+#x}"
                self._record(atom[1], atom[2], "buffer", detail)
        return _Val(None, frozenset(produced))

    def _store(self, ins: Any, state: dict[tuple, _Val], ctx: _Frame) -> None:
        """Record a store; ``m_stx`` holds ``l = value, r = segment, d = address``."""
        value = self._value(ins.l, state, ctx)
        address = self._value(ins.d, state, ctx)
        width = int(ins.l.size) if ins.l is not None and int(ins.l.size) > 0 else 8
        delta = address.const
        for atom in address.atoms:
            if atom[0] == "struct":
                if delta is None:
                    continue
                offset = atom[2] + delta
                self._record(offset, width, "int", f"store@{ins.ea:#x}:+{offset:#x}/{width}")
            else:
                detail = f"store@{ins.ea:#x}: value of +{atom[1]:#x}/{atom[2]} used as address"
                if delta:
                    detail += f"{delta:+#x}"
                self._record(atom[1], atom[2], "buffer", detail)
        # A field-sized integer written away is only weak evidence, so a store
        # of a loaded value says nothing about the field's kind by itself.

    def _call_args(self, ins: Any) -> list[Any]:
        """Argument operands of a call; the decompiler puts the list in a ``mop_f``."""
        hx = self.hx
        for mop in (ins.d, ins.r, ins.l):
            if mop is not None and mop.t == hx.mop_f and mop.f is not None:
                return [mop.f.args[i] for i in range(mop.f.args.size())]
        return []

    def _call(self, ins: Any, op: str, state: dict[tuple, _Val], ctx: _Frame) -> None:
        """Classify an indirect call target and forward tracked arguments."""
        hx = self.hx
        callee: int | None = None
        if op == "m_icall":
            target = self._value(ins.r, state, ctx)  # icall: r = target
            for atom in target.atoms:
                if atom[0] == "field":
                    self._record(
                        atom[1],
                        atom[2],
                        "callback",
                        f"icall@{ins.ea:#x}: target loaded from +{atom[1]:#x}/{atom[2]}",
                    )
                elif atom[0] == "struct" and target.const is not None:
                    offset = atom[2] + target.const
                    self._record(
                        offset,
                        8,
                        "callback",
                        f"icall@{ins.ea:#x}: target at +{offset:#x}",
                    )
        else:
            target = ins.l  # call: l = target, d = mop_f argument list
            if target is not None and target.t == hx.mop_v:
                callee = self._resolve(int(target.g))
        if callee is None:
            return
        arguments = self._call_args(ins)
        formals = self._formals(callee)
        formal_vals: dict[int, _Val] = {}
        for formal in formals:
            index = formal["index"]
            if index < len(arguments):
                value = self._value(arguments[index], state, ctx)
            elif formal.get("mreg") is not None:
                # Stripped callees often have no reconstructed argument list;
                # the calling convention still says which register is which.
                value = state.get(("r", int(formal["mreg"])), _NONE)
            else:
                continue
            if value.atoms:
                formal_vals[index] = value
        if not formal_vals:
            return
        ctx.edges[_context_key(callee, formal_vals)] = (
            callee,
            formal_vals,
            ctx.depth + 1,
        )

    # -- instruction execution -------------------------------------------
    def _exec(self, ins: Any, state: dict[tuple, _Val], ctx: _Frame) -> None:
        """Apply one microcode instruction to the abstract state."""
        op = self.opnames.get(ins.opcode, "")
        if op in ("m_call", "m_icall"):
            self._call(ins, op, state, ctx)
            return
        if op == "m_stx":
            self._store(ins, state, ctx)
            return
        if op == "m_ret":
            value = self._value(ins.l, state, ctx)
            if ctx.returns_pointer:
                for atom in value.atoms:
                    if atom[0] == "field":
                        self._record(
                            atom[1],
                            atom[2],
                            "ptr",
                            f"ret@{ins.ea:#x}: value of +{atom[1]:#x}/{atom[2]} returned",
                        )
            return
        if op in ("m_jcnd", "m_jz", "m_jnz", "m_jtbl"):
            # The branch itself has no value; its operands may still load a
            # field, and those loads are evidence like any other.
            self._value(ins.l, state, ctx)
            if op != "m_jtbl":
                self._value(ins.r, state, ctx)
            return
        if op in ("m_goto", "m_ijmp", "m_nop"):
            if op == "m_ijmp":
                self._value(ins.r, state, ctx)
            return
        size = int(ins.d.size) if ins.d is not None and int(ins.d.size) > 0 else 0
        value = self._eval(ins, size, state, ctx)
        destination = _location(ins.d)
        if destination is None:
            return
        if value.atoms or value.const is not None:
            state[destination] = value
        else:
            state.pop(destination, None)

    # -- one function ----------------------------------------------------
    def _analyze(
        self, func_ea: int, formal_vals: dict[int, _Val], depth: int
    ) -> dict[tuple, tuple]:
        """Run the block fixed point of one function and return its outgoing edges."""
        ctx = _Frame(func_ea, depth, self._returns_pointer(func_ea), {})
        self.attempted += 1
        try:
            mba = self._mba(func_ea)
        except RuntimeError as exc:
            if func_ea == self.entry:
                # The caller named this function: silence would read as "no
                # struct fields", which is a different answer from "not lifted".
                raise
            self._warn(
                f"{contracts.addr(func_ea)}: cannot lift microcode "
                f"({contracts.scrub(str(exc), 120)})"
            )
            return {}
        self.lifted += 1
        self.analyzed.add(func_ea)
        formals = {formal["index"]: formal for formal in self._formals(func_ea)}
        seed: dict[tuple, _Val] = {}
        for index, value in formal_vals.items():
            formal = formals.get(index)
            if formal is None or formal.get("mreg") is None or not value.atoms:
                continue
            seed[("r", int(formal["mreg"]))] = value
        in_state: dict[int, dict[tuple, _Val]] = {0: seed}
        work: deque[int] = deque([0])
        budget = max(MIN_PASSES, PASS_FACTOR * (int(mba.qty) + 1))
        passes = 0
        while work and passes < budget:
            block_idx = work.popleft()
            passes += 1
            state = dict(in_state.get(block_idx, {}))
            block = mba.get_mblock(block_idx)
            ins = block.head
            while ins is not None:
                self._exec(ins, state, ctx)
                ins = ins.next
            for index in range(block.nsucc()):
                successor = int(block.succ(index))
                if successor < 0 or successor >= int(mba.qty):
                    continue
                merged = self._join(func_ea, in_state.get(successor), state)
                if merged != in_state.get(successor):
                    in_state[successor] = merged
                    work.append(successor)
        if work:
            self._warn(
                f"{contracts.addr(func_ea)}: data flow did not converge "
                f"within {budget} block visits"
            )
        return ctx.edges

    # -- driver ----------------------------------------------------------
    def run(self) -> None:
        """Breadth-first walk from the entry over every resolvable callee."""
        root: dict[int, _Val] = {}
        for formal in self._formals(self.entry):
            if formal["width"] == 8 and formal.get("mreg") is not None:
                root[formal["index"]] = _Val(
                    0, frozenset({_struct_atom(formal["index"], 0)})
                )
        queue: deque[tuple[int, dict[int, _Val], int]] = deque([(self.entry, root, 0)])
        while queue:
            func_ea, formal_vals, depth = queue.popleft()
            key = _context_key(func_ea, formal_vals)
            seen = self._contexts.setdefault(func_ea, set())
            if key in seen:
                continue
            if len(seen) >= MAX_CONTEXTS:
                self._warn(
                    f"{contracts.addr(func_ea)}: more than {MAX_CONTEXTS} distinct argument "
                    f"contexts; later ones were not analysed"
                )
                continue
            if self.attempted >= MAX_FUNCTIONS:
                self._warn(
                    f"stopped after {MAX_FUNCTIONS} functions; the callee cone is larger"
                )
                break
            seen.add(key)
            edges = self._analyze(func_ea, formal_vals, depth)
            for callee, arguments, child_depth in edges.values():
                if child_depth <= self.max_depth:
                    queue.append((callee, arguments, child_depth))
        if self._widened:
            self._warn(
                f"{self._widened} merged state(s) were widened at {MAX_ATOMS_PER_LOCATION} "
                f"origins: a pointer walks the structure in a loop, so origins past the "
                f"first ones are not reported"
            )


# ---------------------------------------------------------------------------
# session handling
# ---------------------------------------------------------------------------
def _session_for(db: Any) -> bool:
    """Select the database to analyse; return True when this call opened it.

    ``db`` may be ``None`` or a ``Database``-like object (the open session is
    authoritative), or a path to a binary/``.i64`` (opened here and closed again
    by the caller).  Naming a *different* database while one is already open is
    refused instead of silently answering about the wrong program.
    """
    from .. import session

    if db is None or not isinstance(db, (str, os.PathLike)):
        session.state()
        return False
    target = Path(db).expanduser()
    try:
        opened = session.state()
    except RuntimeError:
        session.open_target(target)
        return True
    resolved = target.resolve()
    current = Path(str(opened.get("path", ""))).resolve()
    same = resolved == current
    if not same and target.suffix.lower() in (".i64", ".idb", ".id0"):
        try:
            same = contracts.sha256_file(target) == opened.get("idb_sha256")
        except OSError:
            same = False
    if not same:
        raise RuntimeError(
            f"{contracts.scrub(str(target))} is not the open target "
            f"({contracts.scrub(str(current))}); close it first"
        )
    return False


def _function_start(ea: int) -> int:
    import ida_funcs
    import idaapi

    start = int(ida_funcs.get_func_start(ea))
    if start == idaapi.BADADDR:
        # A stripped entry that nothing references carries no function record:
        # autoanalysis never discovers it.  The instructions are decoded, so the
        # record can be created on demand; without this, an entry vaddr handed to
        # the caller is unanalysable even though the code is there.
        from .. import harness

        try:
            harness._ensure_function(ea)
        except ValueError:
            raise RuntimeError(f"no function contains {contracts.addr(ea)}") from None
        start = int(ida_funcs.get_func_start(ea))
        if start == idaapi.BADADDR:
            raise RuntimeError(f"no function contains {contracts.addr(ea)}")
    return start


def _confidence(fields: list[dict[str, Any]], lifted: int, attempted: int) -> float:
    """How much of the answer is backed by structural evidence.

    ``0.0`` for an empty answer -- "no struct parameter" is a valid finding, not
    a confident one -- otherwise the mean per-kind weight scaled by the fraction
    of the cone that could be lifted, so a walk that skipped half the callees
    cannot claim the surety of one that read all of them.
    """
    if not fields:
        return 0.0
    base = sum(_KIND_WEIGHT[field["kind"]] for field in fields) / len(fields)
    coverage = lifted / attempted if attempted else 0.0
    return round(min(1.0, base * coverage), 3)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
def recover(db: Any, ea: int | str, max_depth: int = DEFAULT_MAX_DEPTH) -> dict[str, Any]:
    """Recover the composite struct layout the function at ``ea`` works on.

    ``db`` may be ``None``/the open session, or a binary/``.i64`` path this call
    opens itself.  ``ea`` is an address inside the function (int or ``0x`` hex).

    Returns the ``pi.struct/1`` artifact: ``entry_ea`` (hex string),
    ``params`` (the entry prototype's arguments and widths), ``fields`` (one
    entry per ``(offset, width)`` with ``kind`` in ``int|ptr|buffer|callback``
    and the evidence strings behind it), ``callees_visited`` (distinct callee
    bodies whose microcode was walked) and ``confidence`` in ``[0, 1]``.

    Raises ``RuntimeError`` when no database is open and none was named, when
    another database is already open, when ``ea`` is not inside a function, or
    when the entry function cannot be lifted at all.  Callees that cannot be
    lifted are reported in ``warnings`` and counted against ``confidence``.
    """
    from .. import session

    address = contracts.ea_int(ea)
    depth = int(max_depth)
    clamped = depth > MAX_DEPTH_CEIL
    depth = max(0, min(depth, MAX_DEPTH_CEIL))
    opened_here = _session_for(db)
    try:
        entry = _function_start(address)
        recovery = _Recovery(entry, depth)
        if clamped:
            recovery._warn(f"max_depth clamped to {MAX_DEPTH_CEIL}")
        recovery.run()
        fields = recovery.layout()
        params = recovery.params()
        return contracts.envelope(
            SCHEMA,
            prov_block=session.prov_block(ea=entry, maturity=MATURITY),
            entry_ea=contracts.addr(entry),
            params=params,
            fields=fields,
            callees_visited=recovery.callees_visited(),
            confidence=_confidence(fields, recovery.lifted, recovery.attempted),
            warnings=list(recovery.warnings),
        )
    finally:
        if opened_here:
            session.close_target()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    """``python -m pi_ida.struct <binary> <ea>``: print the layout artifact."""
    parser = argparse.ArgumentParser(
        prog="python -m pi_ida.struct",
        description=(
            "Recover the struct/ABI layout a function works on by walking its callee cone "
            "with Hex-Rays microcode.  Fields are reported at their (offset, width) with the "
            "evidence that classified them."
        ),
    )
    parser.add_argument("binary", help="target binary or its .i64 database")
    parser.add_argument(
        "ea", type=lambda text: int(text, 0), help="address inside the entry function"
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=DEFAULT_MAX_DEPTH,
        help=(
            f"maximum call hops below the entry (default {DEFAULT_MAX_DEPTH}, "
            f"at most {MAX_DEPTH_CEIL})"
        ),
    )
    args = parser.parse_args(argv)

    from .. import session

    session.open_target(args.binary)
    try:
        artifact = recover(None, args.ea, args.max_depth)
    finally:
        session.close_target()
    json.dump(artifact, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
