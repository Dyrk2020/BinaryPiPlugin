"""T0 static comparison constraints lifted from Hex-Rays microcode.

STATIC_ONLY: nothing is executed, emulated or debugged.  The microcode of the
function containing ``ea`` is generated once at MMAT_GLBOPT3 - the maturity where
operand-level values are still explicit (mop_r/mop_S, no mop_l) - and every
comparison instruction that is made against a constant is translated into a z3
QF_BV predicate.  The conjunction of those predicates is then checked by z3; the
result is reported in ``verified``.

Signedness always comes from the microcode opcode, never from the operand:

    m_jae / m_jb / m_ja / m_jbe   -> UGE / ULT / UGT / ULE
    m_jg  / m_jge / m_jl / m_jle  -> >   / >=  / <   / <=
    m_jz  / m_jnz                 -> ==  / !=
    m_xdu                         -> ZeroExt
    m_xds / m_sdiv / m_smod / m_sar -> SignExt / SDiv / SRem / arithmetic shift
    m_udiv / m_umod / m_shr       -> UDiv / URem / logical shift

Arithmetic and bitwise operations the decompiler kept in the operand tree are
translated instead of being replaced by one fresh variable, so a computed gate
such as ``(x*0x41)^0x7e == 0x1234`` lifts to a formula over ``x``.  Operands are
widened or truncated to the destination width before use, and a division whose
divisor could be zero is totalised with ``If``.

The m_set* family uses the same relations as the corresponding m_j* opcode.  A
comparison operand is turned into a variable named ``m<ea>_<side>`` (side ``l``
or ``r``) whose z3 sort is ``(_ BitVec <operand width in bits>)``; when one
address carries several microcode instructions that use the same side, the
second and later variables get a ``_2``, ``_3``, ... suffix so that distinct
site are never silently unified.  Comparisons whose operands have no
free variable left, and comparisons whose translated predicate simplifies to a
constant, are dropped and counted in ``warnings``: they are decidable
statically and a false one would poison the conjunction for no benefit.  A
sub-expression the translator cannot lift - no usable bit width, nested deeper
than ``_MAX_DEPTH``, or a literal zero divisor - becomes a fresh variable and is
reported in ``warnings`` too, so a weaker predicate is never mistaken for a
complete one.

Only some comparisons are instructions of their own: the ``setcc`` idiom wraps
the comparison in a ``mop_d`` operand of the instruction that consumes it
(``m_xdu`` over ``m_setle``, ``m_mov`` over ``m_setz``, ...).  Such sites are
reached by descending ``l``/``r``/``d`` operands recursively, up to
``_MAX_NEST_DEPTH`` levels; a site that shares its address with an enclosing
one keeps the same ``m<ea>_<side>`` base name and is disambiguated by the
usual ``_2``, ``_3``, ... suffix rather than merged with it.  Operands below the
depth cap are counted in ``warnings`` instead of being dropped silently.

CLI::

    python -m pi_ida.constr --binary PATH --ea 0x4be0 [--smt2]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any, Callable

from .. import contracts

__all__ = ["static_constraints", "verify", "smt2_script", "solve", "main"]

# relation key -> predicate over two same-width bit-vectors
_RELATIONS: dict[str, Callable[[Any, Any, Any], Any]] = {
    "eq": lambda z3, a, b: a == b,
    "ne": lambda z3, a, b: a != b,
    "uge": lambda z3, a, b: z3.UGE(a, b),
    "ult": lambda z3, a, b: z3.ULT(a, b),
    "ugt": lambda z3, a, b: z3.UGT(a, b),
    "ule": lambda z3, a, b: z3.ULE(a, b),
    "sgt": lambda z3, a, b: a > b,
    "sge": lambda z3, a, b: a >= b,
    "slt": lambda z3, a, b: a < b,
    "sle": lambda z3, a, b: a <= b,
}

# relations whose operands must be extended with SignExt on a width mismatch
_SIGNED = frozenset({"sgt", "sge", "slt", "sle"})

# binary comparison opcode name -> relation key (predicate: l <rel> r)
_CMP_OPS: dict[str, str] = {
    "m_setz": "eq", "m_setnz": "ne",
    "m_setae": "uge", "m_setb": "ult", "m_seta": "ugt", "m_setbe": "ule",
    "m_setg": "sgt", "m_setge": "sge", "m_setl": "slt", "m_setle": "sle",
    "m_jz": "eq", "m_jnz": "ne",
    "m_jae": "uge", "m_jb": "ult", "m_ja": "ugt", "m_jbe": "ule",
    "m_jg": "sgt", "m_jge": "sge", "m_jl": "slt", "m_jle": "sle",
}

# Unary opcode name -> relation key. Only branches: m_jcnd jumps when its condition is non-zero, so
# "condition != 0" is the taken predicate. m_lnot is deliberately absent: its value is an operand of
# something else (a jcnd that already asserts the predicate, or an arithmetic expression where
# nothing establishes the operand is zero), so lifting it would ship a false assertion.
_UNARY_OPS: dict[str, str] = {"m_jcnd": "ne"}

# Binary arithmetic/bitwise opcode -> z3 operator over two same-width bit-vectors.
# Signedness is the opcode's, never the operand's: ``/`` is z3's SDiv (rounding
# toward zero) and m_smod is SRem (the truncated remainder a C ``%`` produces),
# so a negative operand keeps its sign instead of being reinterpreted.
_BINARY_OPS: dict[str, Callable[[Any, Any, Any], Any]] = {
    "m_add": lambda z3, a, b: a + b,
    "m_sub": lambda z3, a, b: a - b,
    "m_mul": lambda z3, a, b: a * b,
    "m_and": lambda z3, a, b: a & b,
    "m_or": lambda z3, a, b: a | b,
    "m_xor": lambda z3, a, b: a ^ b,
    "m_udiv": lambda z3, a, b: z3.UDiv(a, b),
    "m_sdiv": lambda z3, a, b: a / b,
    "m_umod": lambda z3, a, b: z3.URem(a, b),
    "m_smod": lambda z3, a, b: z3.SRem(a, b),
}

# opcodes that read their operands as signed: a narrower operand is SignExt-ed
_SIGNED_OPS = frozenset({"m_sdiv", "m_smod"})

# Shift opcodes: ``l`` is the value, ``r`` the shift count.  m_shr is logical,
# m_sar arithmetic (z3py spells the latter ``>>``, i.e. bvashr).
_SHIFT_OPS: dict[str, Callable[[Any, Any, Any], Any]] = {
    "m_shl": lambda z3, a, b: a << b,
    "m_shr": lambda z3, a, b: z3.LShR(a, b),
    "m_sar": lambda z3, a, b: a >> b,
}

# opcodes whose result is undefined for a zero divisor: totalised with If
_DIVISION_OPS = frozenset({"m_udiv", "m_sdiv", "m_umod", "m_smod"})

# every opcode _Translator decomposes instead of treating as an opaque symbol
_EXPRESSION_OPS = frozenset(
    {"m_xdu", "m_xds", "m_low", "m_high", "m_mov", "m_neg", "m_bnot", "m_lnot"}
) | frozenset(_BINARY_OPS) | frozenset(_SHIFT_OPS)

# maximal nesting depth translated structurally; deeper sub-expressions become
# opaque symbolic values (they are still part of a sat-preserving model)
_MAX_DEPTH = 8

# maximal instruction nesting descended when looking for comparison sites; the
# setcc idiom hides the comparison one mop_d operand below the consuming
# instruction.  Operands below this cap are reported in ``warnings``.
_MAX_NEST_DEPTH = 8


def _z3() -> Any:
    """Import z3 lazily and never degrade silently when it is unavailable."""
    try:
        import z3  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "z3 is required for microcode constraint translation (pip install z3-solver)"
        ) from exc
    return z3


def _model_str(value: Any) -> str:
    """Render one model value as text; numeric values become lowercase 0x-hex."""
    z3 = _z3()
    if z3.is_bv_value(value):
        try:
            return hex(value.as_long())
        except z3.Z3Exception:
            return str(value)
    if z3.is_true(value):
        return "true"
    if z3.is_false(value):
        return "false"
    return str(value)


class _Translator:
    """Microcode operands -> z3 bit-vector expressions.

    Registers, stack variables, globals and opaque sub-instructions (calls,
    loads) become fresh symbolic bit-vectors: their value is unknown statically,
    which is exactly what a T0 constraint records.  Operations the decompiler
    kept in the operand tree are translated structurally instead, so the
    predicate keeps the original width and signedness: m_xdu/m_xds ->
    ZeroExt/SignExt, m_low/m_high -> Extract, m_mov/m_neg/m_bnot/m_lnot, and the
    arithmetic/bitwise families m_add, m_sub, m_mul, m_udiv/m_sdiv,
    m_umod/m_smod, m_and/m_or/m_xor, m_shl/m_shr/m_sar.

    An operand's sort need not match the destination: every operand is extended
    or truncated to the destination width with ZeroExt/SignExt/Extract, and only
    the opcodes that read their operands as signed (m_sdiv, m_smod, m_sar) sign
    extend.  Extending is uniform enough that a widening m_mul reads its
    operands as unsigned; microcode keeps the destination as wide as the
    operands, so only the exact low half is ever relied upon.  Division and
    modulo are totalised - a divisor that is not a known non-zero constant
    guards the quotient with ``If`` and the undefined case stays an unconstrained
    variable, never z3's division-by-zero value - and the site also asserts that
    the divisor is non-zero, because a zero divisor traps instead of reaching
    the branch.

    A sub-expression that cannot be translated (no usable bit width, or below
    ``_MAX_DEPTH``) becomes a fresh variable and appends to ``warnings`` instead
    of degrading silently.  Floating-point arithmetic (m_f*) and flag
    computation (m_cf*/m_of*) are not integer values and stay opaque.
    """

    def __init__(self, hx: Any, opnames: dict[int, str]) -> None:
        self.hx = hx
        self.opnames = opnames
        self.names: dict[str, int] = {}
        self.guards: list[Any] = []
        self.warnings: list[str] = []

    def fresh(self, base: str, bits: int) -> Any:
        """Allocate a uniquely named bit-vector of ``bits`` bits."""
        z3 = _z3()
        name, k = base, 1
        while name in self.names:
            k += 1
            name = f"{base}_{k}"
        self.names[name] = bits
        return z3.BitVec(name, bits)

    def fit(self, expr: Any, bits: int, *, signed: bool = False) -> Any:
        """Extend or truncate ``expr`` to ``bits`` bits."""
        z3 = _z3()
        have = expr.size()
        if have == bits:
            return expr
        if have < bits:
            return z3.SignExt(bits - have, expr) if signed else z3.ZeroExt(bits - have, expr)
        return z3.Extract(bits - 1, 0, expr)

    def value(self, mop: Any, base: str, depth: int = 0) -> Any:
        """Translate one microcode operand into a z3 bit-vector expression."""
        z3 = _z3()
        bits = mop.size * 8
        if bits <= 0:
            raise ValueError(f"operand has no usable bit width (size={mop.size})")
        if mop.t == self.hx.mop_n:
            raw = int(mop.nnn.value)
            return z3.BitVecVal(raw & ((1 << bits) - 1), bits)
        if mop.t != self.hx.mop_d:
            return self.fresh(base, bits)
        ins = mop.d
        op = self.opnames.get(ins.opcode, "")
        if depth >= _MAX_DEPTH:
            if op in _EXPRESSION_OPS:
                self.warnings.append(
                    f"sub-expression {contracts.addr(ins.ea)} ({op}) is nested deeper "
                    f"than depth {_MAX_DEPTH} and stays an opaque variable"
                )
            return self.fresh(base, bits)
        try:
            translated = self.expression(ins, op, bits, base, depth)
        except ValueError as exc:
            self.warnings.append(
                f"sub-expression {contracts.addr(ins.ea)} ({op or 'unknown opcode'}) "
                f"stays an opaque variable: {exc}"
            )
            return self.fresh(base, bits)
        return self.fresh(base, bits) if translated is None else translated

    def expression(self, ins: Any, op: str, bits: int, base: str, depth: int) -> Any | None:
        """Translate one structural/arithmetic sub-instruction; None when opaque."""
        z3 = _z3()
        if op in ("m_xdu", "m_xds"):
            inner = self.value(ins.l, base, depth + 1)
            return self.fit(inner, bits, signed=op == "m_xds")
        if op == "m_low":
            return self.fit(self.value(ins.l, base, depth + 1), bits)
        if op == "m_high":
            inner = self.value(ins.l, base, depth + 1)
            have = inner.size()
            if have <= bits:
                return self.fit(inner, bits)
            return z3.Extract(have - 1, have - bits, inner)
        if op == "m_mov":
            return self.fit(self.value(ins.l, base, depth + 1), bits)
        if op in ("m_neg", "m_bnot"):
            inner = self.fit(self.value(ins.l, base, depth + 1), bits)
            return -inner if op == "m_neg" else ~inner
        if op == "m_lnot":
            inner = self.value(ins.l, base, depth + 1)
            return z3.If(inner == 0, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))
        if op in _SHIFT_OPS:
            value = self.fit(self.value(ins.l, base, depth + 1), bits, signed=op == "m_sar")
            return _SHIFT_OPS[op](z3, value, self.count(ins.r, bits, base, depth))
        if op in _BINARY_OPS:
            return self.binary(ins, op, bits, base, depth)
        return None

    def count(self, mop: Any, bits: int, base: str, depth: int) -> Any:
        """Shift count as a ``bits``-wide unsigned value; a wider count saturates."""
        z3 = _z3()
        count = self.value(mop, base, depth + 1)
        have = count.size()
        if have <= bits:
            return self.fit(count, bits)
        # A non-zero high part means "shift by at least 2**bits", which is out of
        # range for a `bits`-wide result, so saturate to all-ones (a shift that
        # discards everything).  Truncating the count could turn a huge count
        # into a small, wrong one.
        saturated = z3.BitVecVal((1 << bits) - 1, bits)
        return z3.If(
            z3.Extract(have - 1, bits, count) != 0,
            saturated,
            z3.Extract(bits - 1, 0, count),
        )

    def binary(self, ins: Any, op: str, bits: int, base: str, depth: int) -> Any:
        """Translate a division/modulo/arithmetic/bitwise sub-instruction."""
        z3 = _z3()
        signed = op in _SIGNED_OPS
        left = self.fit(self.value(ins.l, base, depth + 1), bits, signed=signed)
        right = z3.simplify(
            self.fit(self.value(ins.r, base, depth + 1), bits, signed=signed)
        )
        if op in _DIVISION_OPS and not (z3.is_bv_value(right) and right.as_long() != 0):
            # The target's quotient is undefined for a zero divisor while z3's
            # bvudiv/bvsdiv are total: guard, and leave that case unconstrained.
            # The non-zero side condition is recorded too, so that no model
            # reaches the branch through a division that would have trapped.
            undefined = self.fresh(f"{base}_div0", bits)
            if z3.is_bv_value(right):
                # A literal zero divisor has no quotient at all: the site traps,
                # so record the degradation instead of inventing a value.
                self.warnings.append(
                    f"division {contracts.addr(ins.ea)} ({op}) divides by a literal zero; "
                    f"its result stays an unconstrained variable"
                )
                return undefined
            self.guards.append(right != 0)
            return z3.If(right == 0, undefined, _BINARY_OPS[op](z3, left, right))
        return _BINARY_OPS[op](z3, left, right)


def _opnames(hx: Any) -> dict[int, str]:
    """Map every microcode opcode constant to its m_* name."""
    return {
        getattr(hx, name): name
        for name in dir(hx)
        if name.startswith("m_") and isinstance(getattr(hx, name), int)
    }


def _nested_insns(hx: Any, ins: Any, depth: int = 0) -> tuple[list[Any], int]:
    """``ins`` plus every sub-instruction reachable through ``l``/``r``/``d`` ``mop_d`` operands.

    Returns ``(instructions, cut)`` in pre-order (an enclosing instruction comes
    before the ones nested in its operands) where ``cut`` counts operands whose
    sub-instruction was not inspected because ``_MAX_NEST_DEPTH`` was reached.
    """
    sites: list[Any] = [ins]
    cut = 0
    for mop in (ins.l, ins.r, ins.d):
        if mop.t != hx.mop_d:
            continue
        sub = mop.d
        if sub is None:
            continue
        if depth >= _MAX_NEST_DEPTH:
            cut += 1
            continue
        deeper, deeper_cut = _nested_insns(hx, sub, depth + 1)
        sites.extend(deeper)
        cut += deeper_cut
    return sites, cut


def _collect(mba: Any) -> tuple[list[dict], list[str]]:
    """Lift every constant comparison of ``mba`` to SMT-LIB; returns (constraints, warnings)."""
    import ida_hexrays as hx  # importable only after session.open_target()

    from .. import micro

    z3 = _z3()
    translator = _Translator(hx, _opnames(hx))
    constraints: list[dict] = []
    folded = 0
    unsupported = 0
    truncated = 0

    for _block, top in micro.iter_insns(mba):
        sites, cut = _nested_insns(hx, top)
        truncated += cut
        for ins in sites:
            name = translator.opnames.get(ins.opcode, "")
            if name not in _CMP_OPS and name not in _UNARY_OPS:
                continue
            if name in _CMP_OPS:
                const_l = ins.l.t == hx.mop_n
                const_r = ins.r.t == hx.mop_n
                if not const_l and not const_r:
                    continue  # no constant operand: not a T0 constant gate
            before = set(translator.names)
            guards_before = len(translator.guards)
            try:
                if name in _CMP_OPS:
                    left = translator.value(ins.l, f"m{ins.ea:x}_l")
                    right = translator.value(ins.r, f"m{ins.ea:x}_r")
                    if left.size() != right.size():
                        width = max(left.size(), right.size())
                        signed = _CMP_OPS[name] in _SIGNED
                        left = translator.fit(left, width, signed=signed)
                        right = translator.fit(right, width, signed=signed)
                    pred = _RELATIONS[_CMP_OPS[name]](z3, left, right)
                else:
                    operand = translator.value(ins.l, f"m{ins.ea:x}_l")
                    zero = z3.BitVecVal(0, operand.size())
                    pred = operand != zero if _UNARY_OPS[name] == "ne" else operand == zero
            except ValueError:
                unsupported += 1
                continue
            guards = translator.guards[guards_before:]
            if guards:
                pred = z3.And(pred, *guards)
            fresh_vars = {n: w for n, w in translator.names.items() if n not in before}
            simple = z3.simplify(pred)
            if not fresh_vars or z3.is_true(simple) or z3.is_false(simple):
                # Decided by folding alone (or no variable left): omitted so that a
                # statically false site cannot poison the conjunction.
                folded += 1
            else:
                # The translated tree is emitted as-is: running it through z3's
                # simplifier would bit-blast the operand structure away.
                declarations = "\n".join(
                    f"(declare-fun {var} () (_ BitVec {width}))" for var, width in fresh_vars.items()
                )
                constraints.append(
                    {
                        "id": f"c{len(constraints):04d}",
                        "at": contracts.addr(ins.ea),
                        "origin": "static-microcode",
                        "smt2": f"{declarations}\n(assert {pred.sexpr()})",
                        "expr": ins.dstr(),
                    }
                )

    warnings: list[str] = list(dict.fromkeys(translator.warnings))
    if folded:
        warnings.append(f"{folded} comparison(s) folded to a constant, omitted")
    if unsupported:
        warnings.append(f"{unsupported} comparison(s) skipped: operand has no usable bit width")
    if truncated:
        warnings.append(
            f"{truncated} nested operand(s) below depth {_MAX_NEST_DEPTH} were not inspected"
        )
    return constraints, warnings


def static_constraints(ea: int) -> dict:
    """Lift the constant comparisons of the function containing ``ea`` to z3.

    Returns the ``pi.constraints/1`` artifact; ``verified`` holds the result of
    re-parsing every emitted SMT-LIB snippet and checking the conjunction.
    Requires an open target (``session.open_target``) and z3.
    """
    from .. import micro, session

    mba = micro.mba_for(ea)
    constraints, warnings = _collect(mba)
    prov_block = session.prov_block(ea=ea, maturity=micro.MATURITY)
    artifact = contracts.envelope(
        contracts.SCHEMA_CONSTRAINT,
        prov_block=prov_block,
        tier="T0",
        solver="z3",
        constraints=constraints,
        model={},
        verified={},
        warnings=warnings,
    )
    checked = verify(artifact)
    artifact["verified"] = {
        "sat": checked["sat"],
        "checks": len(constraints),
        "scope": "per-site-independent",
        "is_path": False,
        "model_from_solver": checked["model_from_solver"],
    }
    return artifact


def verify(artifact: dict) -> dict:
    """Parse every constraint snippet with z3 and check the conjunction.

    Returns ``{"sat": bool, "model_from_solver": {name: "0x..."}}``.  A missing
    or broken z3 raises RuntimeError instead of silently reporting success.
    """
    z3 = _z3()
    items = artifact.get("constraints")
    if not isinstance(items, list):
        raise ValueError("artifact has no 'constraints' list")
    solver = z3.Solver()
    for item in items:
        try:
            snippet = item["smt2"]
        except (KeyError, TypeError) as exc:
            raise ValueError("constraint entry without 'smt2'") from exc
        solver.add(*z3.parse_smt2_string(snippet))
    result = solver.check()
    model: dict[str, str] = {}
    if result == z3.sat:
        solved = solver.model()
        for decl in solved.decls():
            model[decl.name()] = _model_str(solved[decl])
    return {"sat": result == z3.sat, "model_from_solver": model}


def smt2_script(artifact: dict) -> str:
    """Self-contained QF_BV SMT-LIB script for all constraints of ``artifact``."""
    z3 = _z3()
    solver = z3.Solver()
    for item in artifact.get("constraints", []):
        solver.add(*z3.parse_smt2_string(item["smt2"]))
    return "(set-logic QF_BV)\n" + solver.to_smt2()


# ---------------------------------------------------------------------------
# solve: one comparison -> concrete input bytes
# ---------------------------------------------------------------------------
#: Largest witness the solver emits.  The witness is hexadecimal inside the
#: artifact, so 4096 bytes cost 8 KiB of the 64 KiB budget.
MAX_WITNESS_BYTES = 4096

#: Most solver runs the input-length search performs.
MAX_LENGTH_CHECKS = 32

#: Wall-clock budget for the whole solve, in seconds.  A gate that is merely
#: hard rather than unsatisfiable must not block an MCP call for minutes: when
#: z3 gives up the artifact says so instead of claiming a witness.
SOLVE_BUDGET_S = 30.0

#: Instruction opcodes that produce no value the data flow can consume.
_SKIP_OPS = frozenset({"m_goto", "m_ijmp", "m_ret", "m_nop"})

#: Calling opcodes: their result is an unknown value.
_CALL_OPS = frozenset({"m_call", "m_icall"})

#: Hex-Rays helper -> (bit width, rotate left).  A rotate is compiled into a
#: call to one of these helpers, so without translating them a rotate chain
#: -- the whole point of the v4 gate algebra -- would stay symbolic.
_ROTATE_HELPERS: dict[str, tuple[int, bool]] = {
    "__ROL1__": (8, True),
    "__ROL2__": (16, True),
    "__ROL4__": (32, True),
    "__ROL8__": (64, True),
    "__ROR1__": (8, False),
    "__ROR2__": (16, False),
    "__ROR4__": (32, False),
    "__ROR8__": (64, False),
}

#: Hex-Rays helper -> bit width of the 64-bit concatenation ``(hi << w) | lo``.
_PAIR_HELPERS: dict[str, int] = {"__PAIR__": 32, "__SPAIR__": 32}


def _parameters(mba: Any) -> list[dict]:
    """Function parameters with their microcode register location, in ``argN`` order.

    The locations come from the prototype, so a parameter is identified by the
    register range the calling convention assigns it, not by name matching.
    """
    import ida_hexrays as hx
    import ida_typeinf as ti

    try:
        cf = hx.decompile(mba.entry_ea, None, hx.DECOMP_NO_WAIT)
    except Exception:  # noqa: BLE001 - a prototype is a bonus, never a precondition
        return []
    if cf is None:
        return []
    details = ti.func_type_data_t()
    if not cf.type.get_func_details(details):
        return []
    out: list[dict] = []
    for index, arg in enumerate(details):
        size = int(arg.type.get_size())
        record = {"arg": f"arg{index}", "size": size if size > 0 else 8}
        try:
            loc = arg.argloc
            if loc.is_reg1():
                record["mreg"] = int(hx.reg2mreg(int(loc.reg1())))
            elif loc.is_stkoff():
                record["stkoff"] = int(loc.stkoff())
            else:
                continue  # scattered/reg2 arguments are not modelled
        except Exception:  # noqa: BLE001 - one unmappable argument must not abort
            continue
        out.append(record)
    return out


def _contains_ea(hx: Any, ins: Any, ea: int, depth: int = 0) -> bool:
    """Whether ``ea`` is ``ins`` itself or one of the sub-instructions in its operands."""
    if int(ins.ea) == ea:
        return True
    if depth >= _MAX_NEST_DEPTH:
        return False
    for mop in (ins.l, ins.r, ins.d):
        if mop is not None and mop.t == hx.mop_d and mop.d is not None:
            if _contains_ea(hx, mop.d, ea, depth + 1):
                return True
    return False


def _numerals(hx: Any, ins: Any, depth: int = 0) -> set[int]:
    """Every integer literal of ``ins``' operand tree."""
    out: set[int] = set()
    if depth > _MAX_NEST_DEPTH:
        return out
    for mop in (ins.l, ins.r, ins.d):
        if mop is None:
            continue
        if mop.t == hx.mop_n:
            out.add(int(mop.nnn.value))
        elif mop.t == hx.mop_d and mop.d is not None:
            out |= _numerals(hx, mop.d, depth + 1)
    return out


def _writes_memory(
    mba: Any, hx: Any, opnames: dict[int, str], block_idx: int | None
) -> bool:
    """Whether block ``block_idx`` stores to memory (a store instruction or a global write).

    A gate body is where the target gives up: it writes the verdict to a global
    (``mov #1, $0x10``) or through a store.  That is what tells the two
    successors of a conditional branch apart.
    """
    if block_idx is None or block_idx < 0 or block_idx >= mba.qty:
        return False
    ins = mba.get_mblock(block_idx).head
    while ins is not None:
        dst = ins.d
        if opnames.get(ins.opcode, "") == "m_stx":
            return True
        if (
            dst is not None
            and dst.t == hx.mop_v
            and opnames.get(ins.opcode, "") in _EXPRESSION_OPS
        ):
            return True
        ins = ins.next
    return False


class _Solver(_Translator):
    """Microcode -> a predicate over the input bytes, plus the bytes of a model.

    ``_Translator`` names every operand occurrence separately, which is enough to
    describe a comparison but not to invert it: two reads of one stack slot, or
    of one register, must denote one value, and a load must be tied to the input
    byte it reads.  This subclass therefore

    * keeps byte-addressed cells for registers, stack slots and locals, so a
      4-byte read and a 1-byte read of the same slot share the low byte and a
      narrower register aliases the wider one (``edi`` is ``rdi``'s low half);
    * executes the instructions that precede the branch in block order, so a
      cell holds the value the branch actually sees;
    * turns an ``m_ldx`` whose address is ``<parameter> + constant`` into the
      input bytes at that offset, and records the offset in ``loads``.

    The first load relative to a parameter fixes which parameter is the input
    buffer; loads relative to another parameter are left symbolic and reported,
    so a model never silently mixes two buffers.
    """

    def __init__(self, hx: Any, opnames: dict[int, str], params: list[dict]) -> None:
        super().__init__(hx, opnames)
        self.z3 = _z3()
        self.params = params
        self.input_base: tuple[str, str] | None = None
        self.cells: dict[tuple[str, int], Any] = {}
        self.affine_cells: dict[tuple[str, int], Any] = {}
        self.input_bytes: dict[int, Any] = {}
        self.loads: list[dict] = []
        self.load_sites = 0
        self.calls = 0
        self.entry_pins: list[tuple[Any, int, str]] = []
        self.span = 0
        self.base_conflicts: set[str] = set()
        self.edge_note = ""
        self._mem: dict[tuple[int, int], Any] = {}
        self._opaque: dict[tuple[str, int], Any] = {}
        self.bind_params()

    def bind_params(self) -> None:
        """Seed every parameter register with its *entry* value, as a named variable.

        Cells hold expressions, not names, so a later copy (``mov r8, rsi``)
        carries this expression along and a comparison on the copy keeps the
        parameter identity.  The recorded pin is also this entry expression, not
        the cell it may later be overwritten with: a parameter register reused as
        scratch must not turn the length argument into the scratch value.
        """
        z3 = self.z3
        for param in self.params:
            mreg = param.get("mreg")
            if mreg is None:
                continue
            size = int(param["size"])
            name = f"arg_{param['arg']}"
            var = z3.BitVec(name, size * 8)
            self.write("r", int(mreg), var)
            self.affine_cells[("r", int(mreg))] = None
            for index in range(size):
                self.entry_pins.append(
                    (z3.Extract(8 * index + 7, 8 * index, var), index, param["arg"])
                )

    # -- storage ---------------------------------------------------------
    def cell(self, space: str, addr: int) -> Any:
        """The 8-bit cell holding byte ``addr`` of ``space`` (created on demand)."""
        key = (space, addr)
        value = self.cells.get(key)
        if value is None:
            value = self.z3.BitVec(f"{space}{addr:x}", 8)
            self.cells[key] = value
        return value

    def read(self, space: str, addr: int, size: int) -> Any:
        """Little-endian read of ``size`` bytes at ``addr``."""
        if size <= 0:
            raise ValueError(f"read of {size} bytes")
        if size == 1:
            return self.cell(space, addr)
        parts = [self.cell(space, addr + i) for i in range(size)]
        return self.z3.Concat(*reversed(parts))

    def write(self, space: str, addr: int, expr: Any) -> None:
        """Little-endian write of ``expr`` into the cells at ``addr``."""
        for i in range(expr.size() // 8):
            self.cells[(space, addr + i)] = self.z3.Extract(8 * i + 7, 8 * i, expr)

    def store(self, mop: Any, expr: Any, form: Any) -> None:
        """Write ``expr`` to the destination operand of an executed instruction."""
        hx = self.hx
        if mop.t == hx.mop_r:
            self.write("r", int(mop.r), expr)
            self.affine_cells[("r", int(mop.r))] = form
        elif mop.t == hx.mop_S:
            self.write("s", int(mop.s.off), expr)
            self.affine_cells[("s", int(mop.s.off))] = form
        elif mop.t == hx.mop_l:
            self.write(f"l{int(mop.l.idx)}", int(mop.l.off), expr)
            self.affine_cells[(f"l{int(mop.l.idx)}", int(mop.l.off))] = form
        elif mop.t == hx.mop_v:
            # A store to a global writes memory, not a register cell: nothing to
            # record, because the predicate never reads a written global back.
            return

    # -- addresses -------------------------------------------------------
    def combine(self, left: Any, right: Any, add: bool) -> Any:
        """``left ± right`` in the affine domain, or None when either side is unknown."""
        if left is None or right is None:
            return None
        (lbase, lconst), (rbase, rconst) = left, right
        if lbase is None and rbase is None:
            return (None, lconst + rconst if add else lconst - rconst)
        if lbase is None:
            return (rbase, lconst + rconst if add else lconst - rconst)
        if rbase is None:
            return (lbase, lconst + rconst if add else lconst - rconst)
        return None  # two symbolic bases: not a single <base>+<constant> form

    def affine_of_ins(self, ins: Any) -> Any:
        """Affine form of the value an instruction computes, or None."""
        op = self.opnames.get(ins.opcode, "")
        if op in ("m_mov", "m_xdu", "m_xds", "m_low"):
            return self.affine(ins.l)
        if op in ("m_add", "m_sub"):
            return self.combine(self.affine(ins.l), self.affine(ins.r), op == "m_add")
        return None

    def affine(self, mop: Any) -> Any:
        """``(base, constant)`` when the operand is ``base + constant``, else None.

        ``base`` is ``None`` for a pure constant, or an opaque tag: ``("arg", name)``
        for a parameter register, ``("glob", ea)`` for a global, ``("var", key)``
        for anything else known to hold a pointer plus an offset.
        """
        hx = self.hx
        if mop.t == hx.mop_n:
            return (None, int(mop.nnn.value))
        if mop.t == hx.mop_r:
            param = self._param(mop.r, mop.size)
            if param is not None:
                return (param, 0)
            return self.affine_cells.get(("r", int(mop.r)))
        if mop.t == hx.mop_S:
            return self.affine_cells.get(("s", int(mop.s.off)))
        if mop.t == hx.mop_l:
            return self.affine_cells.get((f"l{int(mop.l.idx)}", int(mop.l.off)))
        if mop.t == hx.mop_v:
            return (("glob", int(mop.g)), 0)
        if mop.t == hx.mop_d and mop.d is not None:
            return self.affine_of_ins(mop.d)
        return None

    def _param(self, reg: int, size: int) -> tuple[str, str] | None:
        for param in self.params:
            if param.get("mreg") == reg and int(param["size"]) == size:
                return ("arg", param["arg"])
        return None

    # -- operands --------------------------------------------------------
    def opaque(self, base: str, bits: int) -> Any:
        """A symbolic stand-in shared by every occurrence of the same site."""
        key = (base, bits)
        value = self._opaque.get(key)
        if value is None:
            value = self.z3.BitVec(f"u_{base}_{bits}", bits)
            self._opaque[key] = value
        return value

    def mem(self, addr: int, size: int) -> Any:
        """An unknown value read from an address outside the input buffer."""
        key = (addr, size)
        value = self._mem.get(key)
        if value is None:
            value = self.z3.BitVec(f"g{addr:x}_{size}", size * 8)
            self._mem[key] = value
        return value

    def input_byte(self, offset: int) -> Any:
        value = self.input_bytes.get(offset)
        if value is None:
            value = self.z3.BitVec(f"in_{offset}", 8)
            self.input_bytes[offset] = value
        return value

    def input_value(self, offset: int, size: int) -> Any:
        """The input bytes at ``offset``, little-endian."""
        if size == 1:
            return self.input_byte(offset)
        parts = [self.input_byte(offset + i) for i in range(size)]
        return self.z3.Concat(*reversed(parts))

    def load(self, ins: Any, size: int) -> Any:
        """Value of an ``m_ldx``: the input bytes at its offset, or an unknown."""
        hx = self.hx
        bits = size * 8
        site = contracts.addr(ins.ea)
        self.load_sites += 1
        if size <= 0:
            raise ValueError(f"load at {site} has no usable size")
        form = self.affine(ins.r)  # m_ldx: l = segment, r = address, d = value
        if form is None:
            self.warnings.append(
                f"load at {site}: address is not <base>+<constant>; "
                f"its {size} byte(s) stay symbolic"
            )
            return self.opaque(f"ld{ins.ea:x}", bits)
        base, constant = form
        if base is None:
            return self.mem(constant, size)
        if base[0] == "glob":
            return self.mem(base[1] + constant, size)
        if base[0] != "arg":
            return self.opaque(f"ld{ins.ea:x}", bits)
        if self.input_base is None:
            self.input_base = base
        if base != self.input_base:
            self.base_conflicts.add(base[1])
            return self.opaque(f"ld{ins.ea:x}", bits)
        if constant < 0:
            self.warnings.append(
                f"load at {site} reads {abs(constant)} byte(s) before the input buffer; "
                "it stays symbolic"
            )
            return self.opaque(f"ld{ins.ea:x}", bits)
        end = constant + size
        if end > MAX_WITNESS_BYTES:
            raise ValueError(
                f"load at {site} needs byte {end}, past the {MAX_WITNESS_BYTES}-byte witness cap"
            )
        self.loads.append({"at": site, "offset": constant, "size": size})
        self.span = max(self.span, end)
        return self.input_value(constant, size)

    def call_args(self, ins: Any) -> list[Any]:
        """Argument operands of a call, or ``[]`` when the call has no list."""
        hx = self.hx
        for mop in (ins.d, ins.r, ins.l):
            if mop is not None and mop.t == hx.mop_f and mop.f is not None:
                return [mop.f.args[i] for i in range(mop.f.args.size())]
        return []

    def rotate(self, value: Any, count: Any, left: bool) -> Any:
        """``value`` rotated by the (possibly symbolic) ``count``, modulo its width."""
        z3 = self.z3
        width = value.size()
        if count.size() != width:
            count = self.fit(count, width)
        folded = z3.simplify(count)
        if z3.is_bv_value(folded):
            # A constant count is a permutation of the lanes; z3's rotate is
            # far cheaper to bit-blast than a shift-or barrel shifter.
            amount = folded.as_long() % width
            return z3.RotateLeft(value, amount) if left else z3.RotateRight(value, amount)
        width_bv = z3.BitVecVal(width, width)
        count = count & (width_bv - z3.BitVecVal(1, width))
        if left:
            return (value << count) | z3.LShR(value, width_bv - count)
        return z3.LShR(value, count) | (value << (width_bv - count))

    def helper(self, ins: Any, bits: int, base: str, depth: int) -> Any:
        """Translate a Hex-Rays intrinsic helper call, or None when it is not one."""
        hx = self.hx
        if ins.l is None or ins.l.t != hx.mop_h:
            return None
        name = str(ins.l.helper or "")
        args = self.call_args(ins)
        if name in _ROTATE_HELPERS and len(args) >= 2:
            width, left = _ROTATE_HELPERS[name]
            value = self.fit(self.value(args[0], f"{base}_v", depth + 1), width)
            count = self.value(args[1], f"{base}_c", depth + 1)
            return self.fit(self.rotate(value, count, left), bits)
        if name in _PAIR_HELPERS and len(args) >= 2:
            half = _PAIR_HELPERS[name]
            high = self.fit(self.value(args[0], f"{base}_h", depth + 1), half)
            low = self.fit(self.value(args[1], f"{base}_l", depth + 1), half)
            return self.fit(self.z3.Concat(high, low), bits)
        self.warnings.append(
            f"helper call {name or '?'} at {contracts.addr(ins.ea)} stays symbolic"
        )
        return None

    def cmp(self, ins: Any) -> Any:
        """Boolean predicate of one comparison instruction (``l <rel> r``)."""
        z3 = self.z3
        name = self.opnames.get(ins.opcode, "")
        if name in _CMP_OPS:
            left = self.value(ins.l, f"m{ins.ea:x}_l")
            right = self.value(ins.r, f"m{ins.ea:x}_r")
            if left.size() != right.size():
                width = max(left.size(), right.size())
                signed = _CMP_OPS[name] in _SIGNED
                left = self.fit(left, width, signed=signed)
                right = self.fit(right, width, signed=signed)
            return _RELATIONS[_CMP_OPS[name]](z3, left, right)
        if name in _UNARY_OPS:
            operand = self.value(ins.l, f"m{ins.ea:x}_l")
            return operand != z3.BitVecVal(0, operand.size())
        raise ValueError(
            f"{contracts.addr(ins.ea)} is not a comparison ({name or 'unknown opcode'})"
        )

    def value(self, mop: Any, base: str, depth: int = 0) -> Any:
        """Translate one operand into a z3 value over the current cell state."""
        hx = self.hx
        z3 = self.z3
        bits = mop.size * 8
        if bits <= 0:
            raise ValueError(f"operand has no usable bit width (size={mop.size})")
        kind = mop.t
        if kind == hx.mop_n:
            return z3.BitVecVal(int(mop.nnn.value) & ((1 << bits) - 1), bits)
        if kind == hx.mop_r:
            return self.read("r", int(mop.r), mop.size)
        if kind == hx.mop_S:
            return self.read("s", int(mop.s.off), mop.size)
        if kind == hx.mop_l:
            return self.read(f"l{int(mop.l.idx)}", int(mop.l.off), mop.size)
        if kind == hx.mop_v:
            return self.mem(int(mop.g), mop.size)
        if kind != hx.mop_d or mop.d is None:
            return self.opaque(f"{base}", bits)
        ins = mop.d
        op = self.opnames.get(ins.opcode, "")
        if op in ("m_ldx", "m_ldr"):
            return self.load(ins, mop.size)
        if op in ("m_call", "m_icall"):
            self.calls += 1
            translated = self.helper(ins, bits, base, depth)
            if translated is not None:
                return translated
            return self.opaque(f"{base}_{depth}", bits)
        if op in _CMP_OPS or op in _UNARY_OPS:
            pred = self.cmp(ins)
            return z3.If(pred, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))
        if depth >= _MAX_DEPTH:
            if op in _EXPRESSION_OPS:
                self.warnings.append(
                    f"sub-expression {contracts.addr(ins.ea)} ({op}) is nested deeper "
                    f"than depth {_MAX_DEPTH} and stays an opaque variable"
                )
            return self.opaque(f"{base}_{depth}", bits)
        try:
            translated = self.expression(ins, op, bits, base, depth)
        except ValueError as exc:
            self.warnings.append(
                f"sub-expression {contracts.addr(ins.ea)} ({op or 'unknown opcode'}) "
                f"stays an opaque variable: {exc}"
            )
            return self.opaque(f"{base}_{depth}", bits)
        return self.opaque(f"{base}_{depth}", bits) if translated is None else translated

    # -- execution -------------------------------------------------------
    def exec(self, ins: Any) -> None:
        """Apply one instruction to the cell state."""
        hx = self.hx
        z3 = self.z3
        op = self.opnames.get(ins.opcode, "")
        dst = ins.d
        bits = max(dst.size, 1) * 8
        if op in _SKIP_OPS or op in _UNARY_OPS:
            return
        if op == "m_stx":
            self.warnings.append(
                f"store at {contracts.addr(ins.ea)} is not modelled; "
                "values read back from that memory stay symbolic"
            )
            return
        if op in _CALL_OPS:
            self.calls += 1
            translated = self.helper(ins, bits, f"call{ins.ea:x}", 0)
            if translated is None:
                self.warnings.append(
                    f"call at {contracts.addr(ins.ea)}: its result stays symbolic"
                )
                translated = self.opaque(f"call{ins.ea:x}", bits)
            self.store(dst, translated, None)
            return
        if op == "m_ldx":
            try:
                loaded = self.load(ins, max(dst.size, 1))
            except ValueError as exc:
                self.warnings.append(str(exc))
                loaded = None
            self.store(dst, loaded if loaded is not None else self.opaque(f"ld{ins.ea:x}", bits), None)
            return
        if op in _CMP_OPS:
            pred = self.cmp(ins)
            self.store(
                dst,
                z3.If(pred, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits)),
                None,
            )
            return
        try:
            computed = self.expression(ins, op, bits, f"m{ins.ea:x}", 0)
        except ValueError as exc:
            computed = None
            self.warnings.append(
                f"instruction {contracts.addr(ins.ea)} ({op or 'unknown opcode'}) "
                f"stays opaque: {exc}"
            )
        if computed is None:
            self.warnings.append(
                f"instruction {contracts.addr(ins.ea)} ({op or 'unknown opcode'}) stays opaque"
            )
            computed = self.opaque(f"m{ins.ea:x}", bits)
        self.store(dst, computed, self.affine_of_ins(ins))

    def run(self, mba: Any, target: Any) -> None:
        """Execute every instruction before ``target`` in block order."""
        from .. import micro

        for _block, ins in micro.iter_insns(mba):
            if ins is target or int(ins.ea) == int(target.ea):
                return
            self.exec(ins)

    def pin_bytes(self) -> list[tuple[Any, int, str]]:
        """``(entry byte, byte index, argN)`` for every non-input parameter byte.

        The input pointer's own value is not pinned: the data flow reaches the
        buffer through loads, which are tied to their offsets instead.  Only
        parameters whose entry value the predicate can read are constrained, so
        an unused decoy argument cannot make the solve fail.
        """
        return [
            (expr, index, name)
            for expr, index, name in self.entry_pins
            if ("arg", name) != self.input_base
        ]


def _successors(mba: Any, block_idx: int) -> list[int]:
    """Successor block indexes of ``block_idx`` (layout order first)."""
    block = mba.get_mblock(block_idx)
    out: list[int] = []
    if block.nextb is not None:
        out.append(int(block.nextb.serial))
    for i in range(block.nsucc()):
        index = int(block.succ(i))
        if index not in out:
            out.append(index)
    return out


def _back_edges(mba: Any) -> list[tuple[int, int]]:
    """``(target, source)`` for every edge that closes a cycle."""
    out: list[tuple[int, int]] = []
    for i in range(mba.qty):
        block = mba.get_mblock(i)
        for j in range(block.nsucc()):
            target = int(block.succ(j))
            if target <= i:
                out.append((target, i))
    return out


def _is_terminator(mba: Any, block_idx: int, ins: Any) -> bool:
    """Whether ``ins`` is the last instruction of its block."""
    tail = mba.get_mblock(block_idx).tail
    return tail is not None and int(tail.ea) == int(ins.ea)


def _gate_path(mba: Any, hx: Any, opnames: dict[int, str], gate_block: int) -> list[int] | None:
    """Shortest block path from the gate block to the first block that writes memory.

    The gate body is the successor that stores the verdict, so that block -- not
    the jump target -- is what the predicate has to reach.
    """
    from collections import deque

    parent: dict[int, int] = {}
    seen = {gate_block}
    queue = deque([gate_block])
    found: int | None = None
    while queue:
        cur = queue.popleft()
        if cur != gate_block and _writes_memory(mba, hx, opnames, cur):
            found = cur
            break
        for nxt in _successors(mba, cur):
            if nxt not in seen and len(seen) < 256:
                seen.add(nxt)
                parent[nxt] = cur
                queue.append(nxt)
    if found is None:
        return None
    path = [found]
    while path[-1] != gate_block:
        path.append(parent[path[-1]])
    path.reverse()
    return path


def _count_comparisons(hx: Any, opnames: dict[int, str], ins: Any, depth: int = 0) -> int:
    """Comparison instructions inside ``ins``' operand trees, ``ins`` included."""
    if depth > _MAX_NEST_DEPTH:
        return 0
    name = opnames.get(ins.opcode, "")
    total = 1 if name in _CMP_OPS or name in _UNARY_OPS else 0
    for mop in (ins.l, ins.r, ins.d):
        if mop is not None and mop.t == hx.mop_d and mop.d is not None:
            total += _count_comparisons(hx, opnames, mop.d, depth + 1)
    return total


def _merge_warnings(target: list[str], extra: list[str], limit: int = 24) -> None:
    """Append the lift's warnings to the artifact's, deduplicated and capped.

    A function with many opaque operands produces one warning each; the cap keeps
    the artifact inside its budget without dropping the first (usually causal)
    ones.
    """
    unique = list(dict.fromkeys(extra))
    room = max(limit - len(target), 0)
    target.extend(unique[:room])
    if len(unique) > room:
        target.append(f"{len(unique) - room} further warning(s) omitted")


def _monotone(path: list[int]) -> bool:
    """Whether the path advances in block order, i.e. linear execution follows it."""
    return all(left < right for left, right in zip(path, path[1:]))


def _single_site_predicate(
    solver: "_Solver", mba: Any, hx: Any, opnames: dict[int, str], gate_block: int, gate: Any
) -> Any:
    """The gate's own comparison, with the polarity guessed from the successor stores."""
    solver.run(mba, gate)
    try:
        pred = solver.cmp(gate)
    except ValueError as exc:
        solver.edge_note = str(exc)
        return None
    block = mba.get_mblock(gate_block)
    jump = int(gate.d.b) if gate.d is not None and gate.d.t == hx.mop_b else None
    fall = int(block.nextb.serial) if block.nextb is not None else None
    jump_store = jump is not None and _writes_memory(mba, hx, opnames, jump)
    fall_store = fall is not None and _writes_memory(mba, hx, opnames, fall)
    if jump_store and not fall_store:
        return pred
    return solver.z3.Not(pred)


def _execute_with_path(
    solver: "_Solver",
    mba: Any,
    hx: Any,
    opnames: dict[int, str],
    gate_block: int,
    gate: Any,
    path: list[int] | None,
) -> Any:
    """Run the data flow to the gate body and return the predicate that reaches it.

    Blocks up to the gate are executed in layout order (the same linear
    approximation the rest of this module makes); after the gate only the blocks
    on ``path`` are executed, and each of their conditional terminators
    contributes the condition of the edge the path takes.
    """
    if path is None:
        return _single_site_predicate(solver, mba, hx, opnames, gate_block, gate)

    z3 = solver.z3
    position = {block: i for i, block in enumerate(path)}
    conditions: list[Any] = []
    for i in range(path[-1] + 1):
        if i not in position and i > gate_block:
            continue
        block = mba.get_mblock(i)
        tail = block.tail
        tail_ea = int(tail.ea) if tail is not None else -1
        step = position.get(i)
        following = path[step + 1] if step is not None and step + 1 < len(path) else None
        if step is not None and following is None:
            continue  # the gate body itself: its effects are not part of the path
        ins = block.head
        while ins is not None:
            nxt = ins.next
            if int(ins.ea) == tail_ea and (step is None or following is not None):
                if step is None:
                    break  # a branch before the gate: its condition is not on the path
                name = opnames.get(ins.opcode, "")
                if name in _CMP_OPS or name in _UNARY_OPS:
                    cond = solver.cmp(ins)
                    jump = int(ins.d.b) if ins.d is not None and ins.d.t == hx.mop_b else None
                    fall = int(block.nextb.serial) if block.nextb is not None else None
                    if following == fall:
                        cond = z3.Not(cond)
                    elif following != jump:
                        solver.edge_note = (
                            f"{contracts.addr(ins.ea)} does not branch into block {following}"
                        )
                        return None
                    conditions.append(cond)
                break
            solver.exec(ins)
            ins = nxt
    if not conditions:
        solver.edge_note = "the gate body is not reached through a conditional edge"
        return None
    return conditions[0] if len(conditions) == 1 else z3.And(*conditions)


def solve(ea: int) -> dict:
    """Solve the gate comparison at ``ea`` and return the ``pi.solve/1`` artifact.

    The comparison is lifted from the same GLBOPT3 microcode
    :func:`static_constraints` uses, but the operands are tied to storage and to
    the input buffer (see :class:`_Solver`) so the z3 model is a concrete input.

    The witness is the bytes the predicate loads, in address order: every
    ``m_ldx`` whose address is ``<input parameter> + constant`` becomes an 8-bit
    variable at that constant, and the model's value for it is byte ``constant``
    of the witness.  Unconstrained holes inside the span read as ``0x00``.

    The length is not inferred from the algebra: the artifact the witness stands
    for is handed to the gate as ``(buffer, length)``, so the length has to
    satisfy the branch as well.  Therefore, for each candidate ``L`` = the loaded
    span, the span plus a few bytes, and every literal the comparison mentions
    (and that literal + 1, for a strict bound), the solver pins every other
    parameter to ``L`` and asks z3 again; the first satisfiable ``L`` is the
    witness length.  Raising the length beyond the span is safe because the
    bytes past the span are zero and the predicate is re-checked at the chosen
    ``L``.  When no candidate is satisfiable the tool reports ``sat: false`` --
    there is no length for which the emitted bytes could take the branch.

    Nothing is executed: this is static.  A failed lift (no comparison at ``ea``,
    an unsatisfiable predicate, a load beyond the cap) is reported as
    ``sat: false`` plus a warning, never as an exception.
    """
    from .. import session

    hx = session.hexrays()
    z3 = _z3()
    warnings: list[str] = []
    out = contracts.envelope(
        contracts.SCHEMA_SOLVE,
        prov_block=session.prov_block(ea=ea, maturity="MMAT_GLBOPT3"),
        gate_ea=contracts.addr(ea),
        sat=False,
        witness=None,
        bytes=0,
        constraints=0,
        checks=0,
        warnings=warnings,
    )

    from .. import micro

    try:
        mba = micro.mba_for(ea)
    except (RuntimeError, ValueError) as exc:
        warnings.append(f"cannot build microcode for {contracts.addr(ea)}: {exc}")
        return out

    opnames = _opnames(hx)
    site = None
    loose = None
    for block_idx, ins in micro.iter_insns(mba):
        name = opnames.get(ins.opcode, "")
        if name not in _CMP_OPS and name not in _UNARY_OPS:
            continue
        if int(ins.ea) == ea:
            site = (block_idx, ins)
            break
        if loose is None and _contains_ea(hx, ins, ea):
            loose = (block_idx, ins)
    site = site or loose
    if site is None:
        warnings.append(
            f"no comparison at {contracts.addr(ea)}: the instruction is neither a branch "
            "nor a comparison operand of one, so there is no gate to solve"
        )
        return out

    block_idx, gate = site
    loops = _back_edges(mba)
    if any(target <= block_idx for target, _source in loops):
        warnings.append(
            "the function loops before the gate; a linear lift would model one iteration "
            "only, so no witness is claimed"
        )
        return out

    solver = _Solver(hx, opnames, _parameters(mba))
    path = _gate_path(mba, hx, opnames, block_idx) if _is_terminator(mba, block_idx, gate) else None
    if path is not None and not _monotone(path):
        warnings.append(
            "the gate body is not laid out after the branch; the path predicate is not "
            "reconstructed and the branch polarity is a guess"
        )
        path = None

    if path is not None:
        counted = 0
        for edge_block in path[:-1]:
            tail = mba.get_mblock(edge_block).tail
            if tail is not None:
                counted += _count_comparisons(hx, opnames, tail)
        out["constraints"] = max(counted, 1)
    else:
        out["constraints"] = max(_count_comparisons(hx, opnames, gate), 1)

    pred = _execute_with_path(solver, mba, hx, opnames, block_idx, gate, path)
    _merge_warnings(warnings, solver.warnings)
    if pred is None:
        warnings.append(
            solver.edge_note or "the gate branch has no liftable condition"
        )
        return out
    if path is None:
        warnings.append(
            "no memory store was found beyond the branch: the gate body was not located, "
            "so the branch polarity is the fall-through and the witness may miss it"
        )

    span = solver.span
    for name in sorted(solver.base_conflicts):
        warnings.append(f"loads relative to {name} stay symbolic: {name} is not the input buffer")
    if solver.load_sites and not solver.loads:
        warnings.append(
            f"{solver.load_sites} load(s) were lifted but none could be tied to the input "
            "buffer, so no input byte is known to feed the gate"
        )
        return out
    if span == 0 and (solver.load_sites or solver.calls):
        warnings.append(
            "the gate condition does not depend on any recovered input byte "
            f"({solver.load_sites} load(s), {solver.calls} call(s) were lifted opaquely); "
            "a witness would be ungrounded"
        )
        return out
    if span == 0:
        warnings.append("the lifted predicate reads no input byte")

    pins = solver.pin_bytes()
    candidates = _length_candidates(span, _numerals(hx, gate), bool(pins))
    checks = 0
    model = None
    length = 0
    undecided = False
    deadline = time.monotonic() + SOLVE_BUDGET_S
    for candidate in candidates:
        budget = int((deadline - time.monotonic()) * 1000)
        if budget <= 0:
            undecided = True
            break
        probe = z3.Solver()
        probe.set("timeout", budget)
        probe.add(pred)
        for expr, index, _arg in pins:
            probe.add(expr == z3.BitVecVal((candidate >> (8 * index)) & 0xFF, 8))
        checks += 1
        result = probe.check()
        if result == z3.sat:
            model = probe.model()
            length = candidate
            break
        if result == z3.unknown:
            undecided = True
    out["checks"] = checks

    if model is None:
        if undecided:
            warnings.append(
                f"z3 did not decide the lifted predicate within the {SOLVE_BUDGET_S:g}s budget; "
                "no witness is claimed"
            )
        elif pins:
            warnings.append(
                "the branch is not satisfiable for any input length covering the loaded "
                f"bytes (span {span}, tried {len(candidates)} length(s))"
            )
        else:
            warnings.append("the lifted predicate is unsatisfiable")
        return out

    values: dict[int, int] = {}
    for offset, var in solver.input_bytes.items():
        value = model.eval(var, model_completion=True)
        if z3.is_bv_value(value):
            values[offset] = value.as_long() & 0xFF
        else:
            warnings.append(f"input byte {offset} has no model value; it is emitted as 0x00")
    witness = bytes(values.get(i, 0) for i in range(length))

    # Confirm the emitted bytes against the predicate at the emitted length
    # before calling them a witness: a model value that did not survive the
    # length search must not be handed out as satisfiable.
    confirm = z3.Solver()
    remaining = int((deadline - time.monotonic()) * 1000)
    confirm.set("timeout", remaining if remaining > 0 else 1)
    confirm.add(pred)
    for expr, index, _arg in pins:
        confirm.add(expr == z3.BitVecVal((length >> (8 * index)) & 0xFF, 8))
    for offset, var in solver.input_bytes.items():
        confirm.add(var == z3.BitVecVal(values.get(offset, 0), 8))
    checks += 1
    out["checks"] = checks
    verdict = confirm.check()
    if verdict != z3.sat:
        warnings.append(
            "the solver model does not satisfy the lifted predicate at the emitted length "
            f"({verdict}); no witness is reported"
        )
        return out

    out["sat"] = True
    out["witness"] = witness.hex()
    out["bytes"] = len(witness)
    if len(witness) < length:
        warnings.append(f"witness is {len(witness)}B but the length argument was {length}")
    return out


def _length_candidates(span: int, numerals: set[int], pinned: bool) -> list[int]:
    """Input lengths worth trying, smallest first.

    Without a pinned length argument the only length that matters is the loaded
    span.  With one, the smallest satisfying length is the span or a literal the
    comparison mentions (``len >= K``), or one more than it (``len > K``).
    """
    if not pinned:
        return [span]
    wanted = {span}
    wanted.update(range(0, 5))
    for literal in numerals:
        for value in (literal, literal + 1):
            if 0 <= value <= MAX_WITNESS_BYTES:
                wanted.add(value)
    return sorted(value for value in wanted if span <= value <= MAX_WITNESS_BYTES)[:MAX_LENGTH_CHECKS]


def main(argv: list[str] | None = None) -> int:
    """CLI: open ``--binary``, lift ``--ea``'s comparisons, print JSON or SMT-LIB."""
    parser = argparse.ArgumentParser(
        prog="python -m pi_ida.constr",
        description="Lift static microcode comparison constraints to z3 (pi.constraints/1).",
    )
    parser.add_argument("--binary", required=True, help="executable or library to analyse")
    parser.add_argument("--ea", required=True, help="address inside the target function (0x-hex or decimal)")
    parser.add_argument(
        "--smt2",
        action="store_true",
        help="print one self-contained QF_BV SMT-LIB script instead of the JSON artifact",
    )
    args = parser.parse_args(argv)
    try:
        ea = int(args.ea, 0)
    except ValueError:
        parser.error(f"--ea must be an integer address, got {args.ea!r}")

    from .. import session

    try:
        session.open_target(args.binary)
        try:
            artifact = static_constraints(ea)
        finally:
            session.close_target(save=False)
        if args.smt2:
            print(smt2_script(artifact))
        else:
            json.dump(artifact, sys.stdout, indent=2, sort_keys=True)
            print()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
