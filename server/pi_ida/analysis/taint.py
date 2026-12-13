"""Hex-Rays microcode views used by the taint pipeline.

All analysis runs at ``MMAT_GLBOPT3``.  Lower maturities still contain the
high-level pseudo-registers plus explicit loads/stores we need for a backward
register/stack slice, while ``CMAT_FINAL`` has already rewritten them into
local variables (``mop_l``), which is why T0 deliberately stays at GLBOPT3.

Function parameters typed ``mba: Any`` are ``ida_hexrays.mba_t`` instances
produced by :func:`mba_for`; ``ida_hexrays`` is only imported after
:mod:`pi_ida.session` has opened a database.

:func:`histogram` counts *operand occurrences*, not instructions: the
``mop_visitor_t`` walk descends into nested operands, so every ``mop_d``
displacement wrapper and each of its children is counted separately.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from typing import Any, Iterator

from .. import contracts, session

MATURITY = "MMAT_GLBOPT3"
BLOCK_VISIT_FLOOR = 256
BLOCK_VISIT_CEIL = 2048

_MOP_NAMES: dict[int, str] | None = None


def _mop_names(hx: Any) -> dict[int, str]:
    """Map every ``mop_*`` value of the module to its symbolic name."""
    global _MOP_NAMES
    if _MOP_NAMES is None:
        _MOP_NAMES = {
            value: name
            for name in dir(hx)
            if name.startswith("mop_") and isinstance(value := getattr(hx, name), int)
        }
    return _MOP_NAMES


def _kind(ins: Any, hx: Any) -> str:
    """Coarse classification of a microcode instruction."""
    if ins.opcode in (hx.m_call, hx.m_icall, hx.m_ijmp):
        return "call"
    if ins.opcode == hx.m_ldx:
        return "load"
    if ins.opcode == hx.m_stx:
        return "store"
    if ins.opcode == hx.m_mov:
        return "mov"
    return "compute"


def mba_for(ea: int) -> Any:
    """Build the GLBOPT3 microcode of the function containing ``ea``."""
    session.state()
    hx = session.hexrays()
    failure = hx.hexrays_failure_t()
    mba = hx.gen_microcode(
        hx.decomp_ranges_t(ea), failure, None, 0, hx.MMAT_GLBOPT3
    )
    if mba is None:
        detail = failure.str or failure.desc()
        raise RuntimeError(
            f"Hex-Rays failed at {contracts.addr(ea)}: "
            f"code {failure.code} ({detail})"
        )
    return mba


def iter_insns(mba: Any) -> Iterator[tuple[int, Any]]:
    """Yield ``(block_index, minsn_t)`` for every instruction, in block order."""
    for block_idx in range(mba.qty):
        ins = mba.get_mblock(block_idx).head
        while ins is not None:
            yield block_idx, ins
            ins = ins.next


def histogram(mba: Any) -> dict[str, int]:
    """Count operand occurrences per ``mop_*`` kind, including nested operands.

    This is not an instruction census: ``for_all_ops`` recurses into nested
    operands, so a ``mop_d`` wrapper and the operands it holds are each
    counted, and a single instruction can add several entries to the same kind.
    """
    hx = session.hexrays()
    names = _mop_names(hx)
    counts: Counter[str] = Counter({name: 0 for name in names.values()})

    class _MopCounter(hx.mop_visitor_t):
        def visit_mop(self, op: Any, op_type: int, is_target: bool) -> int:
            counts[names.get(op.t, f"mop#{op.t}")] += 1
            return 0

    visitor = _MopCounter()
    for _, ins in iter_insns(mba):
        ins.for_all_ops(visitor)
    return {name: counts[name] for name in sorted(counts)}


def default_sink(mba: Any) -> int:
    """Sink for callers that name none: last call site, else last instruction.

    A call is where data leaves the function, so the highest-address call is the
    natural taint sink; functions without calls fall back to their last
    instruction in address order.
    """
    hx = session.hexrays()
    last: int | None = None
    last_call: int | None = None
    for _, ins in iter_insns(mba):
        if last is None or ins.ea >= last:
            last = ins.ea
        if ins.opcode in (hx.m_call, hx.m_icall, hx.m_ijmp):
            if last_call is None or ins.ea >= last_call:
                last_call = ins.ea
    if last_call is not None:
        return last_call
    if last is None:
        raise RuntimeError(
            f"function {contracts.addr(mba.entry_ea)} has no microcode instructions"
        )
    return last


def _copy_list(hx: Any, lst: Any) -> Any:
    """Copy an ``mlist_t``; the SWIG binding has no copy constructor."""
    out = hx.mlist_t()
    out.add(lst)
    return out


def _list_items(lst: Any) -> list[str]:
    """Split an ``mlist_t`` dstr into one string per location."""
    return [item.strip() for item in lst.dstr().split(",") if item.strip()]


_REGISTER_WIDTHS = (1, 2, 4, 8)
#: ``rdi.8`` / ``edx.4`` / ``ds.2``: a named register range starting at ``name``.
_ITEM_RE = re.compile(r"^(?P<name>[a-z][a-z0-9]*)\.(?P<size>\d+)$")
#: ``arg+8.4``: an incoming stack argument at byte offset 8 (hex, as dstr prints).
_STACK_ITEM_RE = re.compile(r"^arg\+(?P<off>[0-9A-Fa-f]+)\.(?P<size>\d+)$")
_reg_table: dict[str, int] | None = None


def _arg_locations(mba: Any) -> list[dict[str, Any]]:
    """Formals of the function with the register/stack location IDA gave them.

    ``func_type_data_t`` carries the calling convention IDA resolved for this
    binary (SysV here: rdi=arg0, rsi=arg1, ...), so nothing is guessed from
    register names.
    """
    import ida_hexrays as hx
    import ida_typeinf as ti

    cf = hx.decompile(mba.entry_ea, None, hx.DECOMP_NO_WAIT)
    if cf is None:
        return []
    ftd = ti.func_type_data_t()
    if not cf.type.get_func_details(ftd):
        return []
    out: list[dict[str, Any]] = []
    for index, arg in enumerate(ftd):
        size = int(arg.type.get_size())
        if size <= 0:
            size = 8
        record: dict[str, Any] = {"arg": f"arg{index}", "size": size}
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
    """Printed register name -> microcode register offset, for all widths."""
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


def _map_item(
    text: str,
    arglocs: list[dict[str, Any]],
    reg_table: dict[str, int],
    *,
    registers_only: bool = False,
) -> set[str]:
    """``argN`` names covered by one closure item, or an empty set.

    A merged mlist range such as ``rdi.16`` covers every argument whose
    register range it overlaps, which is what makes a coalesced
    ``rdi.8``+``rsi.8`` item name both ``arg0`` and ``arg1``.
    """
    stack = _STACK_ITEM_RE.match(text)
    if stack:
        if registers_only:
            return set()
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


def arg_origins(
    mba: Any,
    items: list[str],
    sink_items: list[str],
) -> list[dict[str, Any]]:
    """Parameter names carried by a closure, with the evidence that named them.

    ``items`` are the locations still live at function entry (data flow);
    ``sink_items`` are what the sink instruction itself reads, which is how a
    parameter that only *controls* the branch (a length check ANDed into the
    gate condition) is named even when no def-use path reaches it.  Evidence is
    tagged ``closure:<item>`` or ``sink-use:<item>`` so a reader can tell the
    two apart.
    """
    try:
        arglocs = _arg_locations(mba)
        reg_table = _register_table()
    except Exception:  # noqa: BLE001 - a missing prototype must not kill the closure
        return []
    if not arglocs:
        return []
    evidence: dict[str, list[str]] = {}
    for source, values, registers_only in (
        ("closure", items, False),
        ("sink-use", sink_items, True),
    ):
        for text in values:
            for name in _map_item(text, arglocs, reg_table, registers_only=registers_only):
                bucket = evidence.setdefault(name, [])
                tag = f"{source}:{text}"
                if tag not in bucket:
                    bucket.append(tag)
    return [
        {"arg": name, "evidence": evidence[name]}
        for name in sorted(evidence, key=lambda n: int(n[3:]))
    ]


def _address_taken_defs(hx: Any, block: Any, ins: Any) -> Any:
    """Locations a call may write through its address-taken arguments.

    ``build_def_list(ins, MUST_ACCESS)`` of a call is always empty: nothing is
    provably written by a callee whose body we do not look at.  An argument that
    is an address (``&local``/``&global``) is the one effect we can attribute to
    the call, and it is scoped to that pointee, unlike the whole-instruction
    ``MAY_ACCESS`` list, which adds the "all aliasable memory" wildcard.
    """
    out = hx.mlist_t()
    if ins.opcode not in (hx.m_call, hx.m_icall) or ins.d.t != hx.mop_f:
        return out
    args = ins.d.f.args
    for idx in range(args.size()):
        arg = args.at(idx)
        if arg.t == hx.mop_a and arg.a is not None:
            block.append_def_list(out, arg.a, hx.MAY_ACCESS)
    return out


def closure(mba: Any, sink_ea: int, max_depth: int = 64) -> dict[str, Any]:
    """Backward register/stack slice from ``sink_ea`` inside one function.

    The worklist starts at the sink block seeded with the sink's must-use list
    and scans each dequeued block backward; the surviving frontier is then
    pushed to every predecessor block, so loop bodies reached through a back
    edge are sliced with defs that sit at addresses *above* the sink.  A step is
    recorded only for an instruction with a *definite* (must) effect on a live
    location - or, for ``m_call``/``m_icall``, one that passes a live location by
    pointer, since a call's must-def list is always empty - so a call's argument
    uses join the frontier only when the call itself is a step.
    Steps are deduplicated by ``(block index, instruction address)``, the walk stops
    at ``max_depth`` steps or at the CFG-scaled block-visit budget
    (:data:`BLOCK_VISIT_FLOOR` .. :data:`BLOCK_VISIT_CEIL`), and whatever is
    still live then is reported as unresolved ("budget reached").
    ``rank`` is the fraction of slice locations resolved inside the function,
    ``resolved / (resolved + unresolved)``, clamped to [0, 1] and 0.0 when the sink
    uses no tracked locations at all (an empty slice is no evidence, not perfect evidence).
    """
    hx = session.hexrays()

    sink_ins = None
    sink_block_idx = None
    for block_idx, ins in iter_insns(mba):
        if ins.ea == sink_ea:
            sink_ins, sink_block_idx = ins, block_idx
            break
    if sink_ins is None or sink_block_idx is None:
        raise RuntimeError(
            f"sink {contracts.addr(sink_ea)} is not an instruction of function "
            f"{contracts.addr(mba.entry_ea)}"
        )

    steps: list[dict[str, Any]] = []
    seen: set[tuple[int, int]] = set()
    resolved: set[str] = set()
    leftover: list[Any] = []
    # Frontier already accounted for when a block was last dequeued; a revisit
    # carrying a subset of it cannot contribute anything new and is skipped,
    # which is what makes the loop-carried fixpoint terminate.
    accounted: dict[int, Any] = {}

    block = mba.get_mblock(sink_block_idx)
    # The sink's own must-use list names what the branch reads; keep an
    # untouched copy because the worklist item below is mutated in place.
    sink_uses = block.build_use_list(sink_ins, hx.MUST_ACCESS)
    # LIFO: predecessors are pushed onto the stack, so the first-discovered
    # predecessor chain is finished last and the deepest definition is the
    # final step of the slice.
    work: list[tuple[int, Any, Any]] = [
        (sink_block_idx, _copy_list(hx, sink_uses), sink_ins.prev)
    ]
    visits = 0
    budget_hit = False
    # Four visits per block is enough for a monotone fixpoint in practice, but a
    # fixed cap would starve large CFGs and an unbounded one would not be a
    # budget at all, so the per-call budget is scaled and clamped.
    visit_budget = max(BLOCK_VISIT_FLOOR, min(4 * mba.qty, BLOCK_VISIT_CEIL))

    while work and not budget_hit:
        block_idx, frontier, scan_from = work.pop()
        if visits >= visit_budget:
            budget_hit = True
            leftover.append(frontier)
            break
        known = accounted.get(block_idx)
        if known is None:
            known = hx.mlist_t()
            accounted[block_idx] = known
            known.add(frontier)
        elif frontier.is_subset_of(known):
            continue
        else:
            fresh = _copy_list(hx, frontier)
            fresh.sub(known)
            known.add(frontier)
            frontier = fresh

        visits += 1
        block = mba.get_mblock(block_idx)
        ins = scan_from
        while ins is not None:
            if ins.ea == sink_ea and block_idx == sink_block_idx:
                # Only re-entered through a back edge into the sink block; the
                # sink is never a step of its own slice.
                ins = ins.prev
                continue
            if len(steps) >= max_depth:
                budget_hit = True
                leftover.append(frontier)
                break
            key = (block_idx, ins.ea)
            # A step must have a *definite* effect on a live location.  Gating on the MAY list
            # instead makes every call and indirect store a step: their MAY def list carries the
            # "all aliasable memory" wildcard, so it intersects a frontier holding any stack slot
            # or global even though the instruction touches nothing live, and each such step then
            # unions its argument uses into the frontier until the depth budget is gone.
            definite = block.build_def_list(ins, hx.MUST_ACCESS)
            included = definite.has_common(frontier)
            if not included and ins.opcode in (hx.m_call, hx.m_icall):
                # A call's MUST def list is empty, so passing a live slot by pointer would be
                # invisible; keep the call only when the pointee of an address-taken argument is
                # live, which is the one write we can attribute to it.
                included = _address_taken_defs(hx, block, ins).has_common(frontier)
            if included:
                # Argument uses enter the frontier only for a call that is itself part of the
                # slice; otherwise the call is unrelated data leaving the function.
                uses = block.build_use_list(ins, hx.MUST_ACCESS)
                # Only definite kills advance the frontier, and only those locations count as
                # resolved: the MAY list would erase every stack slot and global at any call.
                killed = _copy_list(hx, frontier)
                killed.intersect(definite)
                resolved.update(_list_items(killed))
                # A revisit with a larger frontier must still propagate (kill/use), but the same
                # instruction is reported once: deduplicating the *step* is not the same as
                # deduplicating the *dataflow*.
                if key not in seen:
                    steps.append(
                        {
                            "ea": contracts.addr(ins.ea),
                            "block": block_idx,
                            "insn": ins.dstr(),
                            "kind": _kind(ins, hx),
                        }
                    )
                    seen.add(key)
                frontier.sub(definite)
                frontier.add(uses)
            ins = ins.prev
        if budget_hit:
            break
        if frontier.empty():
            continue
        preds = [block.pred(i) for i in range(block.npred())]
        if not preds:
            leftover.append(frontier)
            continue
        for pred in preds:
            work.append((pred, _copy_list(hx, frontier), mba.get_mblock(pred).tail))

    if budget_hit:
        leftover.extend(item[1] for item in work)

    reason = "budget reached" if budget_hit else "no definition inside function"
    unresolved: list[dict[str, str]] = []
    emitted: set[str] = set()
    for lst in leftover:
        for item in _list_items(lst):
            if item in emitted:
                continue
            emitted.add(item)
            unresolved.append({"item": item, "reason": reason})

    # A location still live on any path is unresolved even if some other path defined it:
    # the two sets must not overlap, and the pessimistic reading is the honest confidence.
    live_unresolved = {entry["item"] for entry in unresolved}
    resolved -= live_unresolved
    total = len(resolved) + len(live_unresolved)
    # An empty slice is "nothing was resolved", not "perfectly resolved": a confidence of 1.0 for a
    # sink that uses no tracked locations would be read as maximum evidence by any consumer.
    rank = round(len(resolved) / total, 3) if total else 0.0
    return {
        "steps": steps,
        "unresolved": unresolved,
        "args": arg_origins(mba, sorted(live_unresolved), _list_items(sink_uses)),
        "tier": "T0",
        "confidence": "static-defuse",
        "rank": rank,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI: microcode histogram + backward closure for one function."""
    parser = argparse.ArgumentParser(
        prog="python -m pi_ida.micro",
        description=(
            "Print the GLBOPT3 microcode histogram and the backward CFG taint closure of a "
            "function.  The histogram counts operand occurrences, not instructions: nested "
            "operands (mop_d displacement wrappers and their children) are counted too."
        ),
    )
    parser.add_argument("--binary", required=True, help="target binary to open in IDA")
    parser.add_argument("--ea", required=True, type=lambda s: int(s, 0), help="function address")
    parser.add_argument(
        "--sink",
        type=lambda s: int(s, 0),
        default=None,
        help="sink instruction address (default: highest-address call site)",
    )
    parser.add_argument("--max-depth", type=int, default=64, help="maximum closure steps")
    args = parser.parse_args(argv)

    session.open_target(args.binary)
    try:
        mba = mba_for(args.ea)
        sink = args.sink if args.sink is not None else default_sink(mba)
        artifact = contracts.envelope(
            contracts.SCHEMA_TAINT,
            prov_block=session.prov_block(ea=args.ea, maturity=MATURITY),
            histogram=histogram(mba),
            closure=closure(mba, sink, max_depth=args.max_depth),
            sink=contracts.addr(sink),
        )
    finally:
        session.close_target()
    json.dump(artifact, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
