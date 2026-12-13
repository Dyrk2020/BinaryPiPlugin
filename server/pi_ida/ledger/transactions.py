"""Transactional / speculative IDB annotation & type write-back (``pi.mutation/1``).

Solves the "LLM hallucination database pollution" defect common in naive IDA/Ghidra MCP
servers: mutations (``rename_func``, ``set_prototype``, ``set_comment``) execute against
a byte-exact pre-transaction ``.i64`` snapshot, must pass Hex-Rays microcode and caller
decompilation integrity gates (plus optional ``pi.claim/1`` replay), and atomically roll
back if ``mode='dry_run'`` or any verification gate fails.
"""
from __future__ import annotations

from collections.abc import Sequence
import gc
from pathlib import Path
import shutil
from typing import Any

from .. import contracts, schema_registry


def _current_func_name(ea: int) -> str:
    import ida_name

    return ida_name.get_name(ea) or ""


def _current_prototype(ea: int) -> str:
    import ida_nalt
    import ida_typeinf as ti

    tif = ti.tinfo_t()
    if ida_nalt.get_tinfo(tif, ea):
        return str(tif)
    return ""


def _current_comment(ea: int, repeatable: bool = False) -> str:
    import ida_bytes

    return ida_bytes.get_cmt(ea, bool(repeatable)) or ""


def _apply_single_mutation(spec: dict[str, Any]) -> tuple[bool, str, str, str | None]:
    """Apply one mutation inside IDA; return ``(ok, before_val, after_val, err_or_None)``."""
    import ida_bytes
    import ida_funcs
    import ida_name
    import ida_typeinf as ti

    op = str(spec.get("op") or "")
    ea = contracts.ea_int(spec["ea"])
    fn = ida_funcs.get_func(ea)

    if op == "rename_func":
        if fn is None or int(fn.start_ea) != ea:
            return False, "", "", f"{contracts.addr(ea)} is not a function entry"
        new_name, q_warns = contracts.scrub_untrusted(str(spec.get("name") or "").strip(), limit=128)
        if q_warns or not new_name or not all(c.isalnum() or c == "_" for c in new_name) or new_name[0].isdigit():
            return False, _current_func_name(ea), "", f"invalid or unsafe C identifier {new_name!r}"
        before = _current_func_name(ea)
        ok = bool(ida_name.set_name(ea, new_name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK))
        after = _current_func_name(ea)
        if not ok:
            return False, before, after, f"ida_name.set_name({new_name!r}) rejected"
        return True, before, after, None

    if op == "set_prototype":
        if fn is None or int(fn.start_ea) != ea:
            return False, "", "", f"{contracts.addr(ea)} is not a function entry"
        proto_raw = str(spec.get("prototype") or "").strip()
        proto_clean, q_warns = contracts.scrub_untrusted(proto_raw, limit=512)
        if q_warns or not proto_clean:
            return False, _current_prototype(ea), "", "empty or unsafe prototype declaration"
        if not proto_clean.endswith(";"):
            proto_clean = proto_clean + ";"
        before = _current_prototype(ea)
        tif = ti.tinfo_t()
        parsed_name = ti.parse_decl(tif, None, proto_clean, ti.PT_SIL)
        if parsed_name is None or not tif.is_func():
            return False, before, before, f"C declaration parse failed for {proto_clean!r}"
        applied = bool(ti.apply_tinfo(ea, tif, ti.TINFO_DEFINITE))
        after = _current_prototype(ea)
        if not applied:
            return False, before, after, f"apply_tinfo rejected {proto_clean!r}"
        return True, before, after, None

    if op == "set_comment":
        repeatable = bool(spec.get("repeatable", False))
        cmt_raw = str(spec.get("comment") or "")
        cmt_clean, q_warns = contracts.scrub_untrusted(cmt_raw, limit=400)
        if q_warns:
            return False, _current_comment(ea, repeatable), "", "comment matched prompt-injection quarantine"
        before = _current_comment(ea, repeatable)
        ok = bool(ida_bytes.set_cmt(ea, cmt_clean, repeatable))
        after = _current_comment(ea, repeatable)
        if not ok:
            return False, before, after, "set_cmt failed"
        return True, before, after, None

    return False, "", "", f"unsupported mutation op {op!r}"


def _verify_decompiler_integrity(target_eas: list[int]) -> tuple[bool, int, int, list[str]]:
    """Verify Hex-Rays decompiles all mutated functions and up to 8 direct callers cleanly."""
    from .. import graph, micro
    from ..backend import session_mgr

    hr = session_mgr.hexrays()
    errors: list[str] = []
    funcs_checked = 0
    callers_checked = 0

    for ea in target_eas:
        try:
            mba = micro.mba_for(ea)
            if int(mba.qty) <= 0:
                errors.append(f"{contracts.addr(ea)}: empty microcode block array after mutation")
            cfunc = hr.decompile(ea)
            if cfunc is None or not str(cfunc):
                errors.append(f"{contracts.addr(ea)}: Hex-Rays decompile returned empty pseudocode")
            else:
                funcs_checked += 1
            del mba
            del cfunc
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{contracts.addr(ea)}: decompile failed ({contracts.scrub(str(exc), 160)})")
            continue

        # Also verify direct callers still decompile without call-arg arity crashes
        caller_art = graph.callers(ea)
        for c_hex in caller_art.get("answer", [])[:8]:
            c_ea = contracts.ea_int(c_hex)
            try:
                c_fn = hr.decompile(c_ea)
                if c_fn is None:
                    errors.append(f"caller {c_hex} failed to decompile after mutating {contracts.addr(ea)}")
                else:
                    callers_checked += 1
                del c_fn
            except Exception as exc:  # noqa: BLE001
                errors.append(f"caller {c_hex}: {contracts.scrub(str(exc), 140)}")

    gc.collect()
    return (len(errors) == 0), funcs_checked, callers_checked, errors


def transact_mutations(
    mutations: Sequence[dict[str, Any]],
    *,
    commit: bool = False,
    claim_path: str = "",
) -> dict[str, Any]:
    """Execute ``mutations`` transactionally with byte-exact snapshot rollback."""
    from .. import graph, session
    from ..backend import session_mgr
    from . import claims

    if not mutations:
        raise ValueError("mutations list must contain at least 1 item")

    st0 = session.state()
    bin_path = str(st0["path"])
    private_idb = session_mgr.active_private_idb_path()
    if private_idb is None or not private_idb.is_file():
        raise RuntimeError("active private IDB file not found on disk")

    # Flush current state cleanly and create byte-exact snapshot of private .i64
    st0 = session_mgr.save_session()
    before_idb_sha = str(st0["idb_sha256"])
    snap_path = private_idb.with_name(f"{private_idb.name}.txsnap")
    shutil.copyfile(private_idb, snap_path)

    mode = "commit" if commit else "dry_run"
    mut_records: list[dict[str, Any]] = []
    rollback_spec: list[dict[str, Any]] = []
    touched_func_eas: list[int] = []
    any_apply_error = False

    try:
        for item in mutations:
            op = str(item.get("op") or "")
            ea = contracts.ea_int(item["ea"])
            session_mgr._epoch_cache.pop(ea, None)
            before_ep = session_mgr.func_epoch(ea)

            applied, before_val, after_val, err = _apply_single_mutation(item)
            session_mgr._epoch_cache.pop(ea, None)
            after_ep = session_mgr.func_epoch(ea)

            rec: dict[str, Any] = {
                "op": op,
                "ea": contracts.addr(ea),
                "applied": applied,
                "before_value": before_val,
                "after_value": after_val,
                "before_epoch": before_ep,
                "after_epoch": after_ep,
            }
            if err:
                rec["error"] = err
                any_apply_error = True
            mut_records.append(rec)

            if applied:
                rollback_spec.append(
                    {"op": op, "ea": contracts.addr(ea), "restore_value": before_val}
                )
                if before_ep is not None and ea not in touched_func_eas:
                    touched_func_eas.append(ea)

        gate_errors: list[str] = []
        if any_apply_error:
            gate_errors.extend(r["error"] for r in mut_records if "error" in r)

        dec_ok, n_funcs, n_callers, dec_errs = _verify_decompiler_integrity(touched_func_eas)
        if not dec_ok:
            gate_errors.extend(dec_errs)

        claim_ok: bool | None = None
        if claim_path:
            c_doc = claims.verify_claim_ledger(claim_path, binary_path=bin_path, use_sandbox=False)
            claim_ok = bool(c_doc["verification"]["verified"])
            if not claim_ok:
                gate_errors.append("claim_path replay verification failed")

        all_gates_passed = (not any_apply_error) and dec_ok and (claim_ok is not False)

        if commit and all_gates_passed:
            session_mgr.save_session(promote_canonical=True)
            graph.invalidate_cache()
            after_idb_sha = str(session.state()["idb_sha256"])
            status = "committed"
        else:
            # Deterministic byte-exact rollback from pre-transaction .i64 snapshot!
            gc.collect()
            idapro = session_mgr._idapro()
            idapro.close_database(save=False)
            session_mgr._drop_unpacked(private_idb)
            shutil.copyfile(snap_path, private_idb)
            rc = idapro.open_database(str(private_idb), run_auto_analysis=False)
            if rc != 0:
                raise RuntimeError(f"failed to reopen snapshot {private_idb} (rc={rc})")
            session_mgr._epoch_cache.clear()
            if session_mgr._state is not None:
                session_mgr._state["idb_sha256"] = contracts.sha256_file(private_idb)
            graph.invalidate_cache()
            after_idb_sha = str(session.state()["idb_sha256"])
            status = "dry_run_valid" if (not commit and all_gates_passed) else "rolled_back"

        warnings: list[str] = []
        if status == "rolled_back":
            warnings.append("transaction rolled back to byte-exact pre-mutation snapshot")

        out = contracts.envelope(
            contracts.SCHEMA_MUTATION,
            prov_block=session.prov_block(),
            mode=mode,
            status=status,
            before_idb_sha256=before_idb_sha,
            after_idb_sha256=after_idb_sha,
            mutations=mut_records,
            verification={
                "all_gates_passed": all_gates_passed,
                "functions_decompiled": n_funcs,
                "caller_sites_checked": n_callers,
                "claim_replay_verified": claim_ok,
                "gate_errors": gate_errors,
            },
            rollback_spec=rollback_spec,
            warnings=warnings,
        )
        schema_registry.assert_valid_artifact(out, expected_kind="mutation")
        return out
    finally:
        snap_path.unlink(missing_ok=True)
