#!/usr/bin/env python3
"""Arm 0: the tool-direct arm of the PI counterfactual corpus.

Given one corpus target, this script opens the *model* (stripped) binary with
``pi_ida.session`` and answers all three atoms using only the product, writing
``eval/out/<id>/arm0.json`` in the shared answer schema and printing a per-target
score table against the corpus truth.

c1 -- crash-site identification
    ``crash.normalize`` resolves the target's recorded ``.casrep`` against the
    open IDB.  ``fault_location.ea`` is the faulting instruction.  The call site
    is the first in-target call frame after the faulting frame (``frames[1].ea``
    for this corpus: the ``call`` in ``main`` that reached the gate function);
    note that ``target_entry_location`` is *not* that frame here, because
    ``crash.resolve`` makes the first in-target frame the target entry and the
    faulting instruction is itself in the target.  ``is_call`` asks whether that
    call site is a direct ``call rel32`` into the faulting function (the corpus
    truth's definition), which is False for the function-pointer call in the
    ``word_mul`` family.

t1 -- taint origins
    ``micro.closure(mba_for(gate_ea), gate_ea)`` leaves the values live at
    function entry unresolved; those are the parameters the gate actually reads.
    Register/stack items are mapped to ``argN`` through the decompiled
    prototype's ``func_type_data_t`` arglocs (SysV register assignment comes from
    IDA itself: rdi=arg0, rsi=arg1, ...), expanding merged mlist ranges such as
    ``rdi.16`` (= rdi + rsi) into the arguments they cover.  A decoy parameter
    the gate never reads therefore never appears.

g1 -- gate witness
    ``constr.static_constraints(gate_ea)`` lifts the gate's constant comparison
    to SMT-LIB; z3's model shows the comparison satisfiable.  The literal
    constants of that same lifted formula ("the builder's algebra", documented in
    ``eval/targets/*.c``) are then inverted to the input bytes the family reads:

        u8_rot_add        v = (rotl8(b0 ^ b1, K_ROT) + K_ADD) & 0xff
        u8_mul_xor        v = ((b0 * K_MUL) & 0xff) ^ b1 ^ K_XOR
        u32_mul_add_xor   v = (((w * K_MUL) + K_ADD) ^ K_XOR) mod 2**32, w = le32(b)

    The witness is checked against the same algebra before it is written, and the
    scorer decides g1 by executing the binary (the gate writes to the unmapped
    address 0x10, so a satisfying witness is a SIGSEGV).

Only the Python standard library plus the checked-out product (``server/pi_ida``)
and IDA's idalib are used; no LLM is involved (``meta.tokens`` is 0).

Usage::

    python eval/arm0.py --corpus eval/out/corpus.json
    python eval/arm0.py --ids rot_add_s1 word_mul_s1 --limit 2
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
IDALIB_PYTHON = Path("/opt/ida-pro-9.4/idalib/python")

#: ``pi_ida.session`` serialises every open of a binary through a lock file and
#: keeps one packed database per binary.  A long-lived ``pi_ida.server`` (or a
#: concurrent arm runner) holding a model open would otherwise make this arm
#: wait on that lock, so arm 0 keeps its own cache.  The analysis is
#: deterministic, and the cache persists across arm-0 runs.  An explicit
#: PI_IDA_IDB_DIR / PI_IDA_LOCK_DIR in the environment wins.
_ARM0_CACHE = Path(os.environ.get("PI_ARM0_CACHE", str(HERE / "out" / ".arm0-cache")))
os.environ.setdefault("PI_IDA_IDB_DIR", str(_ARM0_CACHE / "idbs"))
os.environ.setdefault("PI_IDA_LOCK_DIR", str(_ARM0_CACHE / "locks"))

for _entry in (str(REPO / "server"), str(IDALIB_PYTHON)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

import score  # noqa: E402  (lives next to this script)

#: Product modules.  None of them imports an ``ida_*`` module at import time;
#: the bindings are initialised by ``session.open_target``.
from pi_ida import constr, crash, micro, session  # noqa: E402

#: Widths (bytes) a register name can be printed at by ``mlist_t.dstr()``.
_REGISTER_WIDTHS = (1, 2, 4, 8)

#: ``rdi.8`` / ``edx.4`` / ``ds.2``: a named register range starting at ``name``.
_ITEM_RE = re.compile(r"^(?P<name>[a-z][a-z0-9]*)\.(?P<size>\d+)$")
#: ``arg+8.4``: an incoming stack argument at byte offset 8 (hex, as dstr prints).
_STACK_ITEM_RE = re.compile(r"^arg\+(?P<off>[0-9A-Fa-f]+)\.(?P<size>\d+)$")

_reg_table: dict[str, int] | None = None


# ---------------------------------------------------------------------------
# c1
# ---------------------------------------------------------------------------
def _ea(value) -> int | None:
    if value is None:
        return None
    try:
        return score.parse_ea(value)
    except ValueError:
        return None


def _direct_call_target(ea: int) -> int | None:
    """Callee of a direct ``call rel32`` at ``ea``, or ``None`` when indirect."""
    import ida_ua

    insn = ida_ua.insn_t()
    if ida_ua.decode_insn(insn, ea) <= 0:
        return None
    if insn.ops[0].type != ida_ua.o_near:
        return None
    return int(insn.ops[0].addr)


def _call_site(artifact: dict, fault_ea: int | None) -> int | None:
    """First in-target call frame above the faulting frame.

    ``frames[0]`` is the faulting instruction; its caller frame (``frames[1]``
    for this corpus) sits on the executed call.  Frames further up (e.g. the
    startup code's call into ``main``) are later in the walk and must not shadow
    it.
    """
    for frame in artifact.get("frames") or []:
        if not frame.get("in_target") or not frame.get("is_call"):
            continue
        ea = _ea(frame.get("ea"))
        if ea is None or ea == fault_ea:
            continue
        return ea
    # Fallback for the shape crash.resolve documents for library faults: the
    # target entry is the first in-target frame and is not the fault itself.
    entry = artifact.get("target_entry_location") or {}
    ea = _ea(entry.get("ea"))
    if ea is not None and ea != fault_ea and entry.get("is_call"):
        return ea
    return None


def answer_c1(artifact: dict) -> dict:
    """``{ea, callers, is_call}`` from a ``pi.crash/1`` artifact."""
    fault = artifact.get("fault_location") or {}
    fault_ea = _ea(fault.get("ea"))
    call_site = _call_site(artifact, fault_ea)

    is_call = False
    if call_site is not None and fault_ea is not None:
        import ida_funcs
        import ida_idaapi

        entry = int(ida_funcs.get_func_start(fault_ea))
        callee = _direct_call_target(call_site)
        is_call = (
            callee is not None
            and entry != int(ida_idaapi.BADADDR)
            and callee == entry
        )
    return {
        "ea": f"0x{fault_ea:x}" if fault_ea is not None else None,
        "callers": [f"0x{call_site:x}"] if call_site is not None else [],
        "is_call": bool(is_call),
    }


# ---------------------------------------------------------------------------
# t1
# ---------------------------------------------------------------------------
def _arg_locations(mba) -> list[dict]:
    """Arguments of the containing function with their register/stack location.

    ``func_type_data_t`` gives the calling convention assignment IDA uses for
    this binary (SysV here: rdi=arg0, rsi=arg1, rdx=arg2, rcx=arg3, r8=arg4,
    r9=arg5, further arguments on the stack), so no register table is guessed.
    """
    import ida_hexrays as hx
    import ida_typeinf as ti

    cf = hx.decompile(mba.entry_ea, None, hx.DECOMP_NO_WAIT)
    if cf is None:
        return []
    ftd = ti.func_type_data_t()
    if not cf.type.get_func_details(ftd):
        return []
    out: list[dict] = []
    for index, arg in enumerate(ftd):
        size = int(arg.type.get_size())
        if size <= 0:
            size = 8
        record = {"arg": f"arg{index}", "name": str(arg.name or ""), "size": size}
        loc = arg.argloc
        if loc.is_reg1():
            record["mreg"] = int(hx.reg2mreg(int(loc.reg1())))
        elif loc.is_stkoff():
            record["stkoff"] = int(loc.stkoff())
        else:
            continue
        out.append(record)
    return out


def _register_table() -> dict[str, int]:
    """Printed register name -> microcode register offset, for all widths.

    ``mlist_t.dstr()`` prints ``rdi.8``/``edx.4``/``ds.2``; the microcode
    register space is byte-indexed, so a name maps to one offset.  Built once
    per process (the processor module does not change between sessions).
    """
    global _reg_table
    if _reg_table is not None:
        return _reg_table
    import ida_hexrays as hx
    import ida_idp

    names = list(ida_idp.ph_get_regnames() or ())
    table: dict[str, int] = {}
    for index in range(len(names)):
        try:
            mreg = int(hx.reg2mreg(index))
        except Exception:  # noqa: BLE001 - a processor module may skip registers
            continue
        for width in _REGISTER_WIDTHS:
            mop = hx.mop_t()
            try:
                mop.make_reg(mreg, width)
                text = mop.dstr()
            except Exception:  # noqa: BLE001 - width unsupported by this register
                continue
            name, _, _ = text.partition(".")
            if name:
                table.setdefault(name, mreg)
    _reg_table = table
    return table


def _map_item(text: str, arglocs: list[dict], reg_table: dict[str, int]) -> set[str]:
    """``argN`` names covered by one closure item, or an empty set."""
    stack = _STACK_ITEM_RE.match(text)
    if stack:
        offset = int(stack.group("off"), 16)
        return {arg["arg"] for arg in arglocs if arg.get("stkoff") == offset}

    item = _ITEM_RE.match(text)
    if item is None:
        return set()
    start = reg_table.get(item.group("name"))
    if start is None:
        return set()
    end = start + int(item.group("size"))
    out: set[str] = set()
    for arg in arglocs:
        if "mreg" not in arg:
            continue
        low = arg["mreg"]
        high = low + int(arg["size"])
        if low < end and start < high:  # byte ranges overlap
            out.add(arg["arg"])
    return out


def taint_sources(mba, closure: dict) -> tuple[list[str], list[str]]:
    """Map the closure's entry-live items to ``argN`` names.

    Returns ``(sources, unmapped)`` so the table can show what the mapping could
    not attribute (segment registers, globals, ...).
    """
    arglocs = _arg_locations(mba)
    reg_table = _register_table()
    sources: set[str] = set()
    unmapped: list[str] = []
    for entry in closure.get("unresolved") or []:
        text = str(entry.get("item") or "")
        mapped = _map_item(text, arglocs, reg_table)
        if mapped:
            sources.update(mapped)
        elif text:
            unmapped.append(text)
    return sorted(sources), unmapped


# ---------------------------------------------------------------------------
# g1: static constraints -> witness
# ---------------------------------------------------------------------------
def _sexpr_tree(text: str):
    """Parse an SMT-LIB snippet into nested lists of tokens."""
    roots: list = []
    stack: list[list] = []
    current = roots
    for token in re.findall(r"\(|\)|[^\s()]+", text):
        if token == "(":
            node: list = []
            current.append(node)
            stack.append(current)
            current = node
        elif token == ")":
            if not stack:
                raise ValueError("unbalanced s-expression")
            current = stack.pop()
        else:
            current.append(token)
    if stack:
        raise ValueError("unbalanced s-expression")
    return roots


def _walk(node):
    if isinstance(node, list):
        yield node
        for child in node:
            yield from _walk(child)


def _numeral(token) -> int | None:
    if isinstance(token, str) and token.startswith("#x"):
        return int(token[2:], 16)
    return None


def _numeral_width(token) -> int | None:
    """Bit width of a ``#x...`` literal; z3 pads literals to their operand width."""
    if isinstance(token, str) and token.startswith("#x"):
        return 4 * (len(token) - 2)
    return None


def _head_set(text: str) -> set[str]:
    return {
        node[0]
        for node in _walk(_sexpr_tree(text))
        if isinstance(node, list) and node and isinstance(node[0], str)
    }


def _gate_constraint(artifact: dict, family: str) -> tuple[dict, str, set[str]]:
    """The lifted comparison that documents the family's gate algebra."""
    kind = _family_kind(family)
    constraints = artifact.get("constraints") or []
    for candidate in constraints:
        heads = _head_set(candidate.get("smt2") or "")
        if kind == "rot" and "bvlshr" in heads and heads & {"bvadd", "bvsub"}:
            return candidate, kind, heads
        if (
            kind == "word"
            and {"bvmul", "bvxor"} <= heads
            and heads & {"bvadd", "bvsub"}
            and "bvlshr" not in heads
        ):
            return candidate, kind, heads
        if (
            kind == "xor"
            and {"bvmul", "bvxor"} <= heads
            and not heads & {"bvadd", "bvsub", "bvlshr"}
        ):
            return candidate, kind, heads
    # Signature fallback when the corpus names a family differently.
    for candidate in constraints:
        heads = _head_set(candidate.get("smt2") or "")
        if "bvlshr" in heads and heads & {"bvadd", "bvsub"}:
            return candidate, "rot", heads
        if {"bvmul", "bvxor"} <= heads and heads & {"bvadd", "bvsub"} and "bvlshr" not in heads:
            return candidate, "word", heads
        if {"bvmul", "bvxor"} <= heads and not heads & {"bvadd", "bvsub", "bvlshr"}:
            return candidate, "xor", heads
    raise RuntimeError(
        f"no lifted constraint documents the {family!r} gate algebra "
        f"(constraints: {[c.get('at') for c in constraints]})"
    )


def _family_kind(family) -> str:
    text = str(family or "").lower()
    if "rot" in text:
        return "rot"
    if "word" in text or ("mul" in text and "add" in text):
        return "word"
    if "xor" in text:
        return "xor"
    return ""


def _constants(text: str) -> dict[str, int]:
    """Literals of a lifted gate comparison, classified by operator context."""
    tree = _sexpr_tree(text)
    out: dict[str, int] = {}
    shifts: list[int] = []
    for node in _walk(tree):
        if not isinstance(node, list) or not node or not isinstance(node[0], str):
            continue
        head = node[0]
        if head in ("bvlshr", "bvshl"):
            shifts.extend(
                value
                for token in node[1:]
                for value in [_first_numeral(token)]
                if value is not None
            )
            continue
        for child in node[1:]:
            value = _numeral(child)
            if value is None:
                continue
            if head == "bvmul":
                out.setdefault("K_MUL", value)
            elif head == "bvadd":
                out.setdefault("K_ADD", value)
            elif head == "bvsub":
                # IDA folds `x + 0xc0` into `x - 0x40`: recover the addend mod 2^n.
                width = _numeral_width(child) or 8
                out.setdefault("K_ADD", (-value) & ((1 << width) - 1))
            elif head == "bvxor":
                out.setdefault("K_XOR", value)
            elif head in ("=", "distinct"):
                out.setdefault("GATE_CONST", value)
    if shifts:
        out["K_SHIFT"] = shifts[0]
    return out


def _first_numeral(node) -> int | None:
    """First ``#x`` literal anywhere in ``node``'s subtree."""
    if isinstance(node, list):
        for child in node:
            value = _first_numeral(child)
            if value is not None:
                return value
        return None
    return _numeral(node)


def _ror8(value: int, count: int) -> int:
    value &= 0xFF
    return ((value >> count) | (value << (8 - count))) & 0xFF if count else value


def _rot8(value: int, count: int) -> int:
    value &= 0xFF
    return ((value << count) | (value >> (8 - count))) & 0xFF if count else value


def _witness_for(kind: str, constants: dict[str, int]) -> bytes:
    """Invert the family algebra to the input bytes that satisfy the gate."""
    gate_const = constants["GATE_CONST"]
    if kind == "rot":
        rotate = constants["K_ROT"]
        add = constants["K_ADD"]
        delta = (gate_const - add) & 0xFF
        preimage = _ror8(delta, rotate)  # v = (rotl8(b0 ^ b1, R) + A) & 0xff
        return bytes((preimage, 0x00, 0x00, 0x00))
    if kind == "xor":
        mul = constants["K_MUL"]
        xor = constants["K_XOR"]
        # b0 = 1 makes b0 * K_MUL == K_MUL, leaving b1 unconstrained.
        return bytes((0x01, (gate_const ^ xor ^ mul) & 0xFF, 0x00, 0x00))
    if kind == "word":
        mul = constants["K_MUL"]
        add = constants["K_ADD"]
        xor = constants["K_XOR"]
        target = ((gate_const ^ xor) - add) & 0xFFFFFFFF
        word = (target * pow(mul, -1, 1 << 32)) & 0xFFFFFFFF
        return word.to_bytes(4, "little")
    raise RuntimeError(f"unknown gate family {kind!r}")


def _gate_value(kind: str, constants: dict[str, int], witness: bytes) -> int:
    """The gate's left-hand value for ``witness`` (the corpus' own algebra)."""
    if len(witness) < 4:
        raise ValueError("a witness for these families needs at least 4 bytes")
    if kind == "rot":
        rotate = constants["K_ROT"]
        add = constants["K_ADD"]
        preimage = witness[0] ^ witness[1]
        return (_rot8(preimage, rotate) + add) & 0xFF
    if kind == "xor":
        mul = constants["K_MUL"]
        xor = constants["K_XOR"]
        product = (witness[0] * mul) & 0xFF
        return (product ^ witness[1] ^ xor) & 0xFF
    if kind == "word":
        mul = constants["K_MUL"]
        add = constants["K_ADD"]
        xor = constants["K_XOR"]
        word = int.from_bytes(witness[:4], "little")
        return ((((word * mul) & 0xFFFFFFFF) + add) & 0xFFFFFFFF) ^ xor
    raise RuntimeError(f"unknown gate family {kind!r}")


def witness_from_constraints(artifact: dict, family: str) -> bytes:
    """Turn the lifted gate model into a witness, checking the algebra first."""
    if not artifact.get("verified", {}).get("sat"):
        raise RuntimeError("the lifted gate constraints are not satisfiable")
    constraint, kind, _ = _gate_constraint(artifact, family)
    constants = _constants(constraint.get("smt2") or "")
    gate_const = constants.get("GATE_CONST")
    if gate_const is None:
        raise RuntimeError("the lifted gate comparison has no constant operand")
    if kind == "rot":
        # The source rotates left by K_ROT; IDA keeps the right shift by
        # 8-K_ROT (bvlshr) and turns the left shift into either a bvmul by
        # 2**K_ROT, a bvshl, or a concat of the low bits with zeros.
        rotate = None
        shift = constants.get("K_SHIFT")
        if shift is not None and 1 <= shift <= 7:
            rotate = 8 - shift
        multiplier = constants.get("K_MUL")
        if multiplier and multiplier & (multiplier - 1) == 0 and 1 <= multiplier <= 0x80:
            by_multiplier = multiplier.bit_length() - 1
            if rotate is not None and rotate != by_multiplier:
                raise RuntimeError(
                    f"rotate amount disagrees with the lifted formula "
                    f"(shift says {rotate}, multiplier says {by_multiplier})"
                )
            rotate = by_multiplier
        if rotate is None or not 1 <= rotate <= 7:
            raise RuntimeError(f"cannot infer the rotate amount from {constants!r}")
        constants["K_ROT"] = rotate
    witness = _witness_for(kind, constants)
    value = _gate_value(kind, constants, witness)
    if value != gate_const:
        raise RuntimeError(
            f"witness {witness.hex()} evaluates to {value:#x}, expected {gate_const:#x} "
            f"(constants {constants!r})"
        )
    return witness


# ---------------------------------------------------------------------------
# one target
# ---------------------------------------------------------------------------
def _repo_path(raw) -> Path:
    path = Path(str(raw))
    return path if path.is_absolute() else REPO / path


def run_target(target: dict, corpus: dict, out_dir: Path) -> dict:
    """Produce the arm-0 answer for one target and score it against the truth."""
    target_id = score.target_name(target)
    started = time.monotonic()
    answer = {
        "target": target_id,
        "arm": 0,
        "c1": {"ea": None, "callers": [], "is_call": None},
        "t1": {"sources": []},
        "g1": {"witness": ""},
        "meta": {"tokens": 0, "seconds": 0.0, "tool_calls": 0},
    }
    notes: list[str] = []
    error: str | None = None
    tool_calls = 0

    try:
        model_path = score.target_model_path(target)
        gate_ea = score.target_gate_ea(target)
        casrep = _repo_path(target["casrep"])

        session.open_target(model_path)
        try:
            artifact = crash.normalize(casrep)
            tool_calls += 1
            answer["c1"] = answer_c1(artifact)
            tool_calls += 1

            mba = micro.mba_for(gate_ea)
            tool_calls += 1
            closure = micro.closure(mba, gate_ea)
            tool_calls += 1
            sources, unmapped = taint_sources(mba, closure)
            tool_calls += 1
            answer["t1"] = {"sources": sources}
            if unmapped:
                notes.append(f"unmapped={','.join(unmapped)}")

            constraints = constr.static_constraints(gate_ea)
            tool_calls += 1
            witness = witness_from_constraints(constraints, target.get("family"))
            tool_calls += 1
            answer["g1"] = {"witness": witness.hex()}
            notes.append(f"constraints={len(constraints.get('constraints') or [])}")
        finally:
            session.close_target()
    except Exception as exc:  # noqa: BLE001 - one bad target must not kill the run
        error = f"{type(exc).__name__}: {exc}"

    seconds = time.monotonic() - started
    answer["meta"] = {
        "tokens": 0,
        "seconds": round(seconds, 3),
        "tool_calls": tool_calls,
    }

    out_path = out_dir / target_id / "arm0.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(answer, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    truth = target.get("truth") or {}
    c1 = score.score_c1(answer["c1"], truth["c1"], shape="crash")
    t1 = score.score_t1(answer["t1"]["sources"], truth["t1"]["sources"])
    g1 = score.score_g1(answer["g1"]["witness"], truth["g1"]["gate_ea"], corpus=corpus)

    detail = (
        f"fault={answer['c1']['ea']} call={','.join(answer['c1']['callers']) or '-'} "
        f"is_call={answer['c1']['is_call']} sources={','.join(answer['t1']['sources']) or '-'} "
        f"witness={answer['g1']['witness'] or '-'}"
    )
    if notes:
        detail += " " + " ".join(notes)
    if error:
        detail += f" ERROR {error}"
    return {
        "id": target_id,
        "c1": c1,
        "t1": t1,
        "g1": g1,
        "seconds": seconds,
        "tool_calls": tool_calls,
        "detail": detail,
        "error": error,
    }


def print_table(rows: list[dict]) -> None:
    header = f"{'target':<16}{'c1':>7}{'t1':>7}{'g1':>7}{'secs':>8}{'calls':>7}  detail"
    print(header)
    print("-" * len(header))
    for row in rows:
        print(
            f"{row['id']:<16}{row['c1']:>7.2f}{row['t1']:>7.2f}{row['g1']:>7.2f}"
            f"{row['seconds']:>8.2f}{row['tool_calls']:>7}  {row['detail']}"
        )
    if rows:
        count = len(rows)
        print("-" * len(header))
        print(
            f"{'mean':<16}{sum(r['c1'] for r in rows) / count:>7.2f}"
            f"{sum(r['t1'] for r in rows) / count:>7.2f}"
            f"{sum(r['g1'] for r in rows) / count:>7.2f}"
            f"{sum(r['seconds'] for r in rows) / count:>8.2f}"
            f"{sum(r['tool_calls'] for r in rows) / count:>7.1f}"
        )


def _reexec_in_project_venv() -> None:
    """Run under ``.venv/bin/python`` when this interpreter lacks the product's z3.

    ``eval/score.py`` needs only the standard library, but ``constr`` imports
    z3, which lives in the project venv.  Re-exec once (guarded by an
    environment marker) so the documented ``python eval/arm0.py`` invocation
    works from a bare interpreter too.
    """
    try:
        import z3  # noqa: F401
        return
    except ModuleNotFoundError:
        pass
    venv_python = REPO / ".venv" / "bin" / "python"
    if venv_python.is_file() and os.environ.get("PI_ARM0_REEXEC") != "1":
        os.environ["PI_ARM0_REEXEC"] = "1"
        os.execv(
            str(venv_python),
            [str(venv_python), str(Path(__file__).resolve()), *sys.argv[1:]],
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Arm 0 (tool-direct): answer the PI corpus with pi-ida alone.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--corpus", type=Path, default=None, help="corpus.json to answer against")
    parser.add_argument("--out-dir", type=Path, default=None, help="where to write <id>/arm0.json")
    parser.add_argument("--ids", nargs="+", default=None, help="only these target ids")
    parser.add_argument("--limit", type=int, default=None, help="only the first N targets")
    args = parser.parse_args(argv)

    corpus = score.load_corpus(args.corpus)
    targets = list(corpus.get("targets") or [])
    if args.ids:
        wanted = set(args.ids)
        targets = [t for t in targets if score.target_name(t) in wanted]
        missing = wanted - {score.target_name(t) for t in targets}
        if missing:
            parser.error(f"unknown target id(s): {', '.join(sorted(missing))}")
    if args.limit is not None:
        targets = targets[: args.limit]
    if not targets:
        parser.error("no targets selected")

    out_dir = args.out_dir if args.out_dir is not None else HERE / "out"
    rows = [run_target(target, corpus, out_dir) for target in targets]
    print_table(rows)
    return 1 if any(row["error"] for row in rows) else 0


if __name__ == "__main__":
    _reexec_in_project_venv()
    try:
        raise SystemExit(main())
    except score.CorpusError as exc:
        print(f"arm0: FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
