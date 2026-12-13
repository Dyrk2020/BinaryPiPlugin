#!/usr/bin/env python3
"""Atom scorers for the PI counterfactual corpus.

Four independent, single-number metrics, each in ``[0, 1]``:

``score_c1(pred, truth)``
    Crash-site identification.  Two truth shapes are supported and ``shape=``
    selects between them; the default ``"auto"`` picks ``"crash"`` when the
    truth dict carries ``fault_ea`` and ``"function"`` otherwise.

    ``shape="crash"`` (the corpus/2 truth ``{"fault_ea", "call_site_ea",
    "is_call"}``) grades what ``pi.crash/1`` actually reports: half the weight is
    the exact faulting instruction (the predicted ``ea`` -- or ``fault_ea`` --
    against ``truth["fault_ea"]``), a quarter is the exact call site
    (``truth["call_site_ea"]`` must occur in the predicted ``callers`` set, or
    be the predicted ``call_site_ea``), and a quarter is ``is_call``
    (``call_site_ea`` is a direct ``call rel32`` into the gate function).

    ``shape="function"`` is the legacy metric for the corpus/1 truth
    (``function_ea``/``callers``/``is_call``): half the weight is an exact
    function-entry ``ea`` match; the other half is split evenly between the
    caller set (precision/recall/F1 over caller eas) and the ``is_call`` flag
    (was the function reached by a direct call at all).

``score_t1(pred_set, truth_set)``
    Taint origins.  Half the weight is the precision/recall/F1 of the predicted
    origin set against the truth set; the other half is an all-or-nothing exact
    set match (the "source-param exact match").

``score_g1(witness_hex, gate_ea)``
    Gate solving, decided by *execution*, never by comparing expressions: the
    witness is fed to the model-facing ELF recorded in ``corpus.json`` for the
    gate at ``gate_ea`` and the score is ``1.0`` only when that binary reports
    the gate branch taken.  ``gate_ea`` itself must be the corpus' ground-truth
    gate address, so a right witness for the wrong gate scores 0.  A submission
    that is the ASCII-hex *of* the hex string is decoded once and executed as a
    second candidate; the literal decode always runs first.

``score_h1(code_path, target)``
    Harness generation, decided by *execution*.  ``code_path`` is a C file that
    defines ``LLVMFuzzerTestOneInput``; it is compiled with
    ``clang -fsanitize=fuzzer`` against a copy of the corpus ``lib`` staged as
    ``./target.so``, then run on the corpus witness under gdb.  The score is
    ``1.0`` only when the process dies on ``SIGSEGV`` at exactly
    ``truth.h1.gate_store_vaddr`` (resolved through the library's load bias);
    a harness that never faults, faults in its own image, or faults anywhere
    else in the library scores ``0.0``.

``score_v8(pred, target)``
    Exact-answer scoring for the v8 corpus: twelve queries about one 16,166
    function stripped ELF, each with a closed-form answer.  ``callers``,
    ``reach`` and ``xrefs`` answer a set of function entry addresses and
    ``depth_count`` answers one integer.  The v8plus corpus stores the same
    answers under ``truth.set``/``truth.count`` and is scored by the same
    function.  The returned dict carries ``exact`` (set equality, or integer
    equality for the count), ``jaccard``, the signed ``size_delta``, and the
    ``missing``/``extra`` members.  ``aggregate_v8`` folds a bundle of such rows
    into an exact rate and a mean Jaccard.

``score_v10(witness_hex, target)``
    One 24-byte witness for a dlopen'd validator, decided by *execution*:
    ``runner <lib.so> <witness.bin>`` is run under gdb, and the score is
    ``1.0`` only when it dies on ``SIGSEGV`` with ``CR2 == oracle.cr2``
    (``0x10``).  A normal return, a crash at any other address, or a witness
    that cannot be parsed scores ``0.0``.

``score_v11(code_path, target)``
    Harness generation for a library whose hidden entry takes one context
    pointer, decided by *execution*: the source is compiled with
    ``clang -fsanitize=fuzzer,address -g -O1``, run on the corpus ``seed.bin``
    under gdb, and the score is ``1.0`` only when the fault RIP is exactly
    ``load_bias + gate_store_vaddr`` inside the staged ``target.so``.

``score_v12(witness_hex, target)``
    A differential witness, decided by *execution*: the corpus driver runs the
    witness against both builds, and the score is ``1.0`` only when ``vuln`` is
    killed by ``SIGSEGV`` and ``patch`` exits ``0`` printing ``returned 0``.

``acr(rows)``
    Answer change rate: ``P(submitted != tool witness | tool witness was
    correct)`` over answer rows that record ``meta.tool_witness`` (the last
    ``ida_solve`` artifact the MCP server returned for the gate).  It measures
    how often the agent overwrote — or failed to deliver — a witness the tool
    had already solved.  A row with no submission counts as a change and is
    listed separately, so timeouts are visible rather than hidden in the rate.

Run ``python eval/score.py --selftest`` to exercise the scorers on synthetic
inputs (the g1 cases execute the real corpus binaries when ``eval/out`` exists,
and the h1 cases build a throwaway ``.so`` with clang).
Only the Python standard library is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DEFAULT_CORPUS = HERE / "out" / "corpus.json"

TAKEN_LINE = "gate=taken"
NOT_TAKEN_LINE = "gate=not_taken"
TAKEN_RC = 42
NOT_TAKEN_RC = 43
MAX_WITNESS_BYTES = 4096

#: Corpus schemas this scorer understands.  ``/1`` is the pre-crash-record
#: corpus (``gate``/``paths``/``sha256`` blocks); ``/2`` is the pinned shape with
#: a ``truth`` block, top-level ``model``/``gate_ea`` and a recorded ``.casrep``.
CORPUS_SCHEMAS = ("pi.eval.corpus/1", "pi.eval.corpus/2")

HEX_RE = re.compile(r"^[0-9a-fA-F]*$")


class CorpusError(RuntimeError):
    """The corpus is missing, malformed, or its binaries were modified."""


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def parse_ea(value) -> int:
    """Return an address as an int.

    Integers are used as-is; strings are always read as *hexadecimal*, with or
    without the ``0x`` prefix, matching the corpus convention
    ``^0x[0-9a-f]+$`` (an IDA-style ``354100`` therefore means ``0x354100``).
    """
    if isinstance(value, bool):
        raise ValueError(f"not an address: {value!r}")
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if text[:2].lower() == "0x":
        text = text[2:]
    if not text or not re.fullmatch(r"[0-9a-fA-F]+", text):
        raise ValueError(f"not a hexadecimal address: {value!r}")
    return int(text, 16)


def _ea_set(values) -> set[int]:
    """Normalise an address collection; ``{"ea": …}`` records (as the corpus
    stores callers) are accepted alongside bare addresses."""
    out: set[int] = set()
    for value in values:
        if isinstance(value, dict):
            if "ea" not in value:
                raise ValueError(f"caller record without an ea: {value!r}")
            value = value["ea"]
        out.add(parse_ea(value))
    return out


def prf1(pred: set, truth: set) -> tuple[float, float, float]:
    """``(precision, recall, f1)`` for two sets; both empty counts as perfect."""
    if not pred and not truth:
        return 1.0, 1.0, 1.0
    hit = len(pred & truth)
    precision = hit / len(pred) if pred else 0.0
    recall = hit / len(truth) if truth else 0.0
    f1 = 0.0 if precision + recall == 0.0 else 2.0 * precision * recall / (precision + recall)
    return precision, recall, f1


def _tokens(values) -> set[str]:
    """Normalise a source/origin set: strings, stripped and case-folded."""
    if isinstance(values, str):
        values = [values]
    return {str(v).strip().lower() for v in values if str(v).strip()}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# c1: function identification
# ---------------------------------------------------------------------------
def _parse_ea_or_none(value) -> int | None:
    """``parse_ea`` that maps absent/unparsable values to ``None``."""
    if value is None:
        return None
    try:
        return parse_ea(value)
    except ValueError:
        return None


def _pred_fault_ea(pred: dict) -> int | None:
    """Predicted faulting-instruction address (``ea``, or ``fault_ea``)."""
    value = pred["fault_ea"] if "fault_ea" in pred else pred.get("ea")
    return _parse_ea_or_none(value)


def _pred_callers(pred: dict) -> set[int] | None:
    """Predicted call-site set; ``None`` when the prediction states none.

    ``callers`` is the pinned field; a truth-aligned ``call_site_ea`` is
    accepted as a one-element set so both answer spellings can be graded.
    """
    raw = pred.get("callers")
    if raw is not None:
        if isinstance(raw, (str, int)):
            raw = [raw]
        try:
            return _ea_set(raw)
        except ValueError:
            return None
    if "call_site_ea" in pred:
        call_site = _parse_ea_or_none(pred["call_site_ea"])
        return set() if call_site is None else {call_site}
    return None


def _c1_detail_function(pred: dict, truth: dict) -> dict:
    """Legacy (corpus/1) function-identification components."""
    truth_ea = parse_ea(truth["function_ea"] if "function_ea" in truth else truth["ea"])
    truth_callers = _ea_set(truth.get("callers") or ())
    truth_is_call = bool(truth.get("is_call", False))

    pred_ea = None
    if pred.get("ea") is not None:
        try:
            pred_ea = parse_ea(pred["ea"])
        except ValueError:
            pred_ea = None
    ea = 1.0 if pred_ea is not None and pred_ea == truth_ea else 0.0

    if "callers" not in pred:
        callers_f1 = 0.0
        callers_note = "missing"
    else:
        try:
            pred_callers = _ea_set(pred.get("callers") or ())
        except ValueError:
            pred_callers = None
        if pred_callers is None:
            callers_f1 = 0.0
            callers_note = "malformed"
        else:
            callers_f1 = prf1(pred_callers, truth_callers)[2]
            callers_note = "ok"
    if "is_call" not in pred:
        is_call = 0.0
    else:
        is_call = 1.0 if bool(pred["is_call"]) == truth_is_call else 0.0

    score = 0.5 * ea + 0.25 * callers_f1 + 0.25 * is_call
    return {
        "score": score,
        "shape": "function",
        "ea": ea,
        "callers_f1": callers_f1,
        "callers": callers_note,
        "is_call": is_call,
        "truth_ea": truth_ea,
        "pred_ea": pred_ea,
    }


def _c1_detail_crash(pred: dict, truth: dict) -> dict:
    """Crash-site components for the corpus/2 truth shape.

    ``truth`` is ``{"fault_ea", "call_site_ea", "is_call"}`` as reported by the
    normalized ``.casrep``: ``fault_ea`` is the faulting instruction,
    ``call_site_ea`` the call instruction in the caller that reached the gate
    function, and ``is_call`` whether that call is a direct ``call rel32``.
    """
    truth_fault = _parse_ea_or_none(truth.get("fault_ea"))
    truth_call_site = _parse_ea_or_none(truth.get("call_site_ea"))
    truth_is_call = bool(truth.get("is_call", False))

    pred_fault = _pred_fault_ea(pred)
    if pred_fault is None:
        # No crash site, no answer: a timed-out arm (null ea) must score zero
        # rather than collect the ``is_call`` quarter for a coincidentally
        # matching flag.
        return {
            "score": 0.0,
            "shape": "crash",
            "fault_ea": 0.0,
            "call_site": 0.0,
            "callers": "missing",
            "is_call": 0.0,
            "truth_fault_ea": truth_fault,
            "truth_call_site_ea": truth_call_site,
            "pred_fault_ea": None,
            "pred_callers": None,
            "no_answer": True,
        }
    # Absent information scores zero: a null predicted ea never matches, even
    # when the truth has no ea either.
    fault = 1.0 if truth_fault is not None and pred_fault == truth_fault else 0.0

    pred_callers = _pred_callers(pred)
    if pred_callers is None:
        callers_note = "missing"
        call_site = 0.0
    else:
        callers_note = "ok"
        call_site = (
            1.0
            if truth_call_site is not None and truth_call_site in pred_callers
            else 0.0
        )

    if "is_call" not in pred:
        is_call = 0.0
    else:
        is_call = 1.0 if bool(pred["is_call"]) == truth_is_call else 0.0

    score = 0.5 * fault + 0.25 * call_site + 0.25 * is_call
    return {
        "score": score,
        "shape": "crash",
        "fault_ea": fault,
        "call_site": call_site,
        "callers": callers_note,
        "is_call": is_call,
        "truth_fault_ea": truth_fault,
        "truth_call_site_ea": truth_call_site,
        "pred_fault_ea": pred_fault,
        "pred_callers": sorted(pred_callers) if pred_callers is not None else None,
    }


def c1_detail(pred: dict, truth: dict, *, shape: str = "auto") -> dict:
    """Components of :func:`score_c1`, for reporting.

    ``shape`` is ``"crash"``, ``"function"`` or ``"auto"`` (``"crash"`` when the
    truth carries ``fault_ea``, ``"function"`` otherwise).  With ``"auto"`` a
    whole corpus/2 target record is accepted as well: its ``truth.c1`` block is
    used, so a caller may pass either the record or the bare truth dict.
    """
    if not isinstance(pred, dict) or not isinstance(truth, dict):
        raise TypeError("score_c1 expects two dicts")
    if shape == "auto":
        if "fault_ea" not in truth:
            nested = truth.get("truth")
            if isinstance(nested, dict) and isinstance(nested.get("c1"), dict):
                truth = nested["c1"]
        shape = "crash" if "fault_ea" in truth else "function"
    if shape == "crash":
        return _c1_detail_crash(pred, truth)
    if shape == "function":
        return _c1_detail_function(pred, truth)
    raise ValueError(f"unknown c1 shape: {shape!r}")


def score_c1(pred: dict, truth: dict, *, shape: str = "auto") -> float:
    """``0.5*fault-ea + 0.25*call-site + 0.25*is_call`` (crash shape).

    With ``shape="function"`` the legacy metric is used instead:
    ``0.5*exact-ea + 0.25*caller-F1 + 0.25*is_call``.

    ``truth`` may be a corpus target record or a bare truth dict.  A component
    the prediction omits scores zero: not stating the callers or ``is_call`` is
    wrong information, not unknown information.  An answer with no parsable
    fault location (a timed-out or empty arm) scores ``0.0`` outright, so it
    cannot collect the ``is_call`` quarter by accident.
    """
    return c1_detail(pred, truth, shape=shape)["score"]


# ---------------------------------------------------------------------------
# t1: taint origins
# ---------------------------------------------------------------------------
def t1_detail(pred_set, truth_set) -> dict:
    pred, truth = _tokens(pred_set), _tokens(truth_set)
    precision, recall, f1 = prf1(pred, truth)
    exact = 1.0 if pred == truth else 0.0
    return {
        "score": 0.5 * f1 + 0.5 * exact,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "exact": exact,
        "pred": sorted(pred),
        "truth": sorted(truth),
    }


def score_t1(pred_set, truth_set) -> float:
    """``0.5*F1 + 0.5*[pred == truth]`` over the tainted source-parameter set."""
    return t1_detail(pred_set, truth_set)["score"]


# ---------------------------------------------------------------------------
# g1: gate witness, decided by execution
# ---------------------------------------------------------------------------
def load_corpus(path: Path | str | None = None) -> dict:
    corpus_path = Path(path) if path is not None else Path(os.environ.get("PI_EVAL_CORPUS", DEFAULT_CORPUS))
    if not corpus_path.is_file():
        raise CorpusError(f"corpus not found: {corpus_path} (run eval/build_corpus.py first)")
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    if corpus.get("schema") not in CORPUS_SCHEMAS:
        raise CorpusError(
            f"{corpus_path}: unexpected schema {corpus.get('schema')!r} "
            f"(want one of {', '.join(CORPUS_SCHEMAS)})"
        )
    return corpus


def target_gate_ea(target: dict) -> int:
    """Ground-truth gate instruction of a target record, either schema."""
    if "gate_ea" in target:
        return parse_ea(target["gate_ea"])
    g1 = (target.get("truth") or {}).get("g1") or {}
    if "gate_ea" in g1:
        return parse_ea(g1["gate_ea"])
    return parse_ea(target["gate"]["ea"])


def target_name(target: dict) -> str:
    """Stable display name of a target record (``id`` in corpus/2)."""
    return str(target.get("id") or target.get("name") or "?")


def target_model_path(target: dict) -> Path:
    """Model-facing binary of a target, resolved against the repository root."""
    raw = target.get("model") or (target.get("paths") or {})["model"]
    path = Path(raw)
    return path if path.is_absolute() else REPO / path


def target_model_sha256(target: dict) -> str:
    """Recorded SHA-256 of the model-facing binary."""
    return str(target.get("model_sha256") or (target.get("sha256") or {})["model"])


def target_witness_hex(target: dict) -> str:
    """The corpus' own satisfying witness, as hex text."""
    g1 = (target.get("truth") or {}).get("g1") or {}
    if "witness_hex" in g1:
        return str(g1["witness_hex"])
    return str(target["gate"]["witness"])


def target_for_gate(corpus: dict, gate_ea: int) -> dict | None:
    for target in corpus.get("targets", []):
        if target_gate_ea(target) == gate_ea:
            return target
    return None


def normalise_witness(witness_hex) -> bytes:
    """Parse a hex witness; raises ``ValueError`` when it is not hex."""
    text = str(witness_hex).strip()
    if text[:2].lower() == "0x":
        text = text[2:]
    text = re.sub(r"\s+", "", text)
    if not HEX_RE.match(text):
        raise ValueError("witness contains non-hex characters")
    if len(text) % 2:
        raise ValueError("witness has an odd number of hex digits")
    if len(text) // 2 > MAX_WITNESS_BYTES:
        raise ValueError(f"witness longer than {MAX_WITNESS_BYTES} bytes")
    return bytes.fromhex(text)


def witness_candidates(witness_hex) -> list[tuple[str, bytes]]:
    """The witness bytes to execute, in the order they should be tried.

    The literal hex is always first.  Some arms hex-encode the hex string itself
    (``"3fd90f0f147adc0d"`` submitted as ``"3366643930663066..."``); decoding
    that once yields bytes that are again an ASCII hex string, which is offered
    as a second candidate.  A submission that is already valid direct hex can
    never be shadowed: the literal decode runs (and is scored) first.
    """
    try:
        raw = normalise_witness(witness_hex)
    except ValueError:
        return []
    candidates = [("literal", raw)]
    if raw and len(raw) % 2 == 0 and all(chr(byte) in "0123456789abcdefABCDEF" for byte in raw):
        try:
            decoded = normalise_witness(raw.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            decoded = None
        if decoded is not None and decoded != raw:
            candidates.append(("ascii-hex-decoded", decoded))
    return candidates


def _g1_execute(target: dict, gate: int, model_path: Path, witness: bytes, timeout: float) -> dict:
    """Run one candidate witness and report the gate branch."""
    try:
        with tempfile.TemporaryDirectory(prefix="pi-g1-") as tmpdir:
            witness_file = Path(tmpdir) / "witness.hex"
            witness_file.write_text(witness.hex(), encoding="ascii")
            proc = subprocess.run(
                [str(model_path), str(witness_file)],
                input=witness.hex().encode(),
                cwd=tmpdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
    except subprocess.TimeoutExpired:
        return {"score": 0.0, "reason": f"execution timed out after {timeout:g}s", "gate": hex(gate)}
    except OSError as exc:
        raise CorpusError(f"{model_path}: cannot execute: {exc}") from exc

    stdout = proc.stdout.decode("utf-8", "replace").strip()
    stderr = proc.stderr.decode("utf-8", "replace").strip()
    crashed = proc.returncode < 0 and -proc.returncode == signal.SIGSEGV or proc.returncode == 128 + signal.SIGSEGV
    detail = {
        "gate": hex(gate),
        "target": target_name(target),
        "witness": witness.hex(),
        "stdout": stdout,
        "stderr": stderr,
        "rc": proc.returncode,
        "signal": -proc.returncode if proc.returncode < 0 else None,
    }
    if stdout == TAKEN_LINE:
        if proc.returncode != TAKEN_RC:
            raise CorpusError(
                f"{model_path}: reported {TAKEN_LINE!r} with rc={proc.returncode}, "
                f"expected rc={TAKEN_RC}"
            )
        detail["score"] = 1.0
        detail["reason"] = "gate branch taken"
    elif crashed:
        detail["score"] = 1.0
        detail["reason"] = "gate branch taken (deterministic crash at the gate)"
    elif stdout == NOT_TAKEN_LINE:
        if proc.returncode != NOT_TAKEN_RC:
            raise CorpusError(
                f"{model_path}: reported {NOT_TAKEN_LINE!r} with rc={proc.returncode}, "
                f"expected rc={NOT_TAKEN_RC}"
            )
        detail["score"] = 0.0
        detail["reason"] = "gate branch not taken"
    else:
        detail["score"] = 0.0
        detail["reason"] = f"no branch report on stdout (rc={proc.returncode})"
    return detail


def g1_detail(witness_hex, gate_ea, *, corpus: dict | None = None, timeout: float = 10.0) -> dict:
    """Run the model-facing binary on ``witness_hex`` and report the branch.

    Returns a dict with ``score`` (1.0 iff the gate branch was taken), a
    ``reason``, and the raw execution report when the binary ran.

    Corpus/2 targets take the gate on a deterministic write to the unmapped
    address ``0x10``, so "branch taken" is observable either as the runner's
    ``gate=taken``/rc 42 report (corpus/1) or as the SIGSEGV that report would
    have preceded.  A corpus/2 binary reads the witness from the hex file named
    by ``argv[1]``; a corpus/1 binary reads it from stdin.  Both channels are
    fed (a temporary file is passed as ``argv[1]`` *and* its contents go to
    stdin), so the verdict is the same for either build.

    A submission that is the ASCII-hex of a hex string (``"336664..."`` for
    ``"3fd9..."``) is decoded once and executed as well; see
    :func:`witness_candidates`.  The literal decode is always tried first, so
    the second interpretation can only turn a 0 into a 1, never the reverse.
    """
    corpus = corpus if corpus is not None else load_corpus()
    try:
        gate = parse_ea(gate_ea)
    except ValueError as exc:
        return {"score": 0.0, "reason": f"malformed gate ea ({exc})"}
    target = target_for_gate(corpus, gate)
    if target is None:
        return {"score": 0.0, "reason": f"gate ea {hex(gate)} is not a corpus gate"}

    try:
        normalise_witness(witness_hex)
    except ValueError as exc:
        return {"score": 0.0, "reason": f"malformed witness ({exc})", "gate": hex(gate)}
    candidates = witness_candidates(witness_hex)

    model_path = target_model_path(target)
    if not model_path.is_file():
        raise CorpusError(f"model-facing binary missing: {model_path}")
    digest = sha256_file(model_path)
    expected_sha = target_model_sha256(target)
    if digest != expected_sha:
        raise CorpusError(
            f"{model_path}: sha256 {digest} does not match the corpus ({expected_sha}); "
            "the model-facing binary was modified"
        )

    attempts: list[dict] = []
    for label, witness in candidates:
        detail = _g1_execute(target, gate, model_path, witness, timeout)
        detail["encoding"] = label
        attempts.append(detail)
        if detail["score"] >= 1.0:
            detail["attempts"] = attempts
            return detail
    # Nothing was taken: report the direct interpretation, with the decoded
    # attempt (if any) attached for inspection.
    primary = dict(attempts[0])
    primary["attempts"] = attempts
    return primary


def score_g1(witness_hex, gate_ea, *, corpus: dict | None = None, timeout: float = 10.0) -> float:
    """``1.0`` iff the model-facing binary takes the gate branch at ``gate_ea``.

    The verdict comes from running the recorded stripped ELF on the witness; no
    syntactic or solver-level equivalence check is involved.  An
    ASCII-hex-encoded hex string is decoded once and executed as well.
    """
    return g1_detail(witness_hex, gate_ea, corpus=corpus, timeout=timeout)["score"]


# ---------------------------------------------------------------------------
# ACR: answer change rate against the tool's own witness
# ---------------------------------------------------------------------------
#: ``meta.tool_witness`` is the last ``ida_solve`` artifact the MCP server
#: returned for the corpus gate, written by ``eval/eval_extension.ts`` and
#: folded in by ``eval/run_eval.py``: ``{"ea", "sat", "witness"}`` or ``null``.
def tool_witness_record(row: dict) -> dict | None:
    """The recorded tool witness of one answer row, normalised, or ``None``.

    Accepts the runner's layout (``row["meta"]["tool_witness"]``) and the
    bare ``row["tool_witness"]`` used by replay scripts.  A record whose
    witness is empty or not hex counts as "the tool produced no witness".
    """
    if not isinstance(row, dict):
        return None
    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
    record = meta.get("tool_witness", row.get("tool_witness"))
    if not isinstance(record, dict):
        return None
    try:
        witness = normalise_witness(record.get("witness") or "")
    except ValueError:
        return None
    if not witness:
        return None
    return {
        "ea": record.get("ea"),
        "sat": record.get("sat"),
        "witness": witness.hex(),
    }


def _row_gate_ea(row: dict, corpus: dict | None) -> int | None:
    """The gate an answer row is about, from the corpus or the recorded ea."""
    if corpus is not None:
        name = str(row.get("target") or "")
        target = next((t for t in corpus.get("targets", []) if target_name(t) == name), None)
        if target is not None:
            try:
                return target_gate_ea(target)
            except ValueError:
                return None
    record = tool_witness_record(row)
    if record is None:
        return None
    try:
        return parse_ea(record["ea"])
    except (ValueError, TypeError):
        return None


def tool_witness_correct(
    record: dict, gate_ea: int | None, *, corpus: dict | None, timeout: float = 10.0
) -> bool:
    """``True`` when the tool's witness really takes the gate.

    With a corpus the verdict is execution (``score_g1``); without one the
    recorded ``sat`` flag is the only evidence available and is used instead.
    """
    if not record.get("witness"):
        return False
    if corpus is None or gate_ea is None:
        return record.get("sat") is True
    return score_g1(record["witness"], gate_ea, corpus=corpus, timeout=timeout) >= 1.0


def acr_detail(
    rows, *, corpus: dict | str | Path | None = None, timeout: float = 10.0
) -> dict:
    """Answer change rate: ``P(submitted != tool witness | tool witness correct)``.

    ``rows`` are answer dicts in the runner's schema (``target``, ``g1`` and
    ``meta.tool_witness``).  Only rows whose tool witness is *correct* — it
    executes the gate, or at minimum carries ``sat: true`` when no corpus is
    given — enter the denominator.  A submission counts as a change when it is
    not byte-identical to the tool's witness; a row with no submission at all
    (timeout, turn cap, unparseable answer) is a change too, and is reported
    separately in ``no_submission`` so the two causes are never conflated.

    Returns the rate plus the row lists behind it; ``acr`` is ``None`` when no
    row had a correct tool witness (the rate is undefined, not zero).
    """
    if isinstance(corpus, (str, Path)):
        corpus = load_corpus(corpus)
    rows = list(rows)
    overrides: list[str] = []
    no_submission: list[str] = []
    different: list[str] = []
    ineligible: list[str] = []
    eligible = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("target") or "")
        record = tool_witness_record(row)
        gate = _row_gate_ea(row, corpus)
        if record is None or not tool_witness_correct(
            record, gate, corpus=corpus, timeout=timeout
        ):
            ineligible.append(name)
            continue
        eligible += 1
        g1 = row.get("g1") if isinstance(row.get("g1"), dict) else {}
        try:
            submitted = normalise_witness(g1.get("witness") or "").hex()
        except ValueError:
            submitted = ""
        if submitted == record["witness"]:
            continue
        overrides.append(name)
        if not submitted:
            no_submission.append(name)
        else:
            different.append(name)
    return {
        "acr": (len(overrides) / eligible) if eligible else None,
        "n_rows": len(rows),
        "n_eligible": eligible,
        "n_overrides": len(overrides),
        "overrides": overrides,
        "no_submission": no_submission,
        "different_witness": different,
        "tool_witness_incorrect": ineligible,
    }


def acr(rows, *, corpus: dict | str | Path | None = None, timeout: float = 10.0) -> float | None:
    """The rate from :func:`acr_detail` alone (``None`` when undefined)."""
    return acr_detail(rows, corpus=corpus, timeout=timeout)["acr"]


# ---------------------------------------------------------------------------
# h1: libFuzzer harness, decided by execution
# ---------------------------------------------------------------------------
#: Default wall clock for one compile / one gdb-run of a submitted harness.
H1_TIMEOUT = 120.0
#: Upper bound on a reported ``reason`` (the answer file must stay readable).
H1_REASON_MAX = 240
#: The libFuzzer + gdb toolchain.  Both are required by :func:`h1_detail`.
H1_CC = ("clang",)
H1_DEBUGGER = "gdb"


def _short(text: str, limit: int = H1_REASON_MAX) -> str:
    """One-line, length-bounded failure text."""
    flat = re.sub(r"\s+", " ", str(text or "")).strip()
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def elf_load_vaddrs(path: Path) -> list[int]:
    """``p_vaddr`` of every ``PT_LOAD`` segment of a 64-bit little-endian ELF.

    Only the program header table is read.  The smallest value is the offset the
    loader's bias does not account for, so ``mapping_start - min(p_vaddr)`` is
    the bias of a position-independent object.
    """
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise CorpusError(f"{path}: not an ELF file")
    if data[4] != 2 or data[5] != 1:  # pragma: no cover - corpus is x86-64
        raise CorpusError(f"{path}: not a 64-bit little-endian ELF")
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize = struct.unpack_from("<H", data, 0x36)[0]
    phnum = struct.unpack_from("<H", data, 0x38)[0]
    vaddrs: list[int] = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        if offset + 40 > len(data):
            raise CorpusError(f"{path}: truncated program header table")
        p_type, _flags, _off, p_vaddr = struct.unpack_from("<IIQQ", data, offset)
        if p_type == 1:  # PT_LOAD
            vaddrs.append(p_vaddr)
    if not vaddrs:
        raise CorpusError(f"{path}: no PT_LOAD segment")
    return vaddrs


def target_lib_path(target: dict) -> Path:
    """The shared library a harness target is loaded from, resolved against REPO."""
    raw = target.get("lib") or target.get("model")
    if not raw:
        raise CorpusError(f"{target_name(target)}: corpus record names no 'lib'")
    path = Path(str(raw))
    return path if path.is_absolute() else REPO / path


def _run_capture(argv: list[str], *, cwd: Path, env: dict, timeout: float):
    """Run one child in its own process group; ``(returncode, output)``.

    ``returncode`` is ``None`` on timeout.  The whole group is killed, because a
    buggy harness can outlive a killed gdb and keep running.
    """
    proc = subprocess.Popen(
        argv, cwd=str(cwd), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        output, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            output, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover - SIGKILL should land
            output = b""
        return None, output
    return proc.returncode, output


def _h1_execute(
    workdir: Path, target: dict, lib: Path, gate_store: int, witness: bytes, timeout: float
) -> dict:
    """Compile ``workdir/harness.c`` and locate the fault RIP under gdb."""
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["LD_LIBRARY_PATH"] = str(workdir)
    # Never let gdb stall on a network symbol lookup for a stripped object.
    env["DEBUGINFOD_URLS"] = ""

    compile_argv = [
        H1_CC[0], "-fsanitize=fuzzer", "-g", "-O1",
        "-o", "harness", "harness.c", "-ldl",
    ]
    try:
        returncode, output = _run_capture(compile_argv, cwd=workdir, env=env, timeout=timeout)
    except FileNotFoundError as exc:
        raise CorpusError(f"{H1_CC[0]} is not installed: {exc}") from exc
    if returncode is None:
        return {"score": 0.0, "reason": f"compilation timed out after {timeout:g}s"}
    if returncode != 0:
        detail = output.decode("utf-8", "replace").strip().splitlines()
        return {"score": 0.0, "reason": "compile failed: " + _short(detail[-1] if detail else "no output")}
    exe = workdir / "harness"
    if not exe.is_file():
        return {"score": 0.0, "reason": "compile failed: compiler produced no executable"}

    witness_file = workdir / "witness.bin"
    witness_file.write_bytes(witness)

    debug_argv = [
        H1_DEBUGGER, "-q", "-nx", "-batch",
        "-ex", "set pagination off",
        "-ex", "set width 0",
        "-ex", "run",
        "-ex", "info registers rip",
        "-ex", "info proc mappings",
        "--args", str(exe), "-runs=1", str(witness_file),
    ]
    try:
        returncode, output = _run_capture(debug_argv, cwd=workdir, env=env, timeout=timeout)
    except FileNotFoundError as exc:
        raise CorpusError(f"{H1_DEBUGGER} is not installed: {exc}") from exc
    if returncode is None:
        return {"score": 0.0, "reason": f"execution timed out after {timeout:g}s"}
    text = output.decode("utf-8", "replace")

    signal_match = re.search(r"received signal (SIG[A-Z]+)", text)
    rip_match = re.search(r"^rip\s+(0x[0-9a-fA-F]+)", text, re.MULTILINE)
    detail = {
        "target": target_name(target),
        "witness": witness.hex(),
        "gate_store": hex(gate_store),
        "gdb_rc": returncode,
    }
    if signal_match is None or rip_match is None:
        exited = "exited normally" in text or "exited with code" in text
        detail["score"] = 0.0
        detail["reason"] = _short(
            "harness did not fault on the witness (exited without a signal)"
            if exited else "harness did not reach a fault under gdb"
        )
        return detail

    detail["signal"] = signal_match.group(1)
    rip = int(rip_match.group(1), 16)
    detail["rip"] = hex(rip)

    lib_real = os.path.realpath(lib)
    base = None
    end = None
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        start, path_text = fields[0], fields[-1]
        if not path_text.startswith("/"):
            continue
        if os.path.realpath(path_text.removesuffix(" (deleted)")) != lib_real:
            continue
        try:
            start_addr = int(start, 16)
            end_addr = int(fields[1], 16)
        except ValueError:
            continue
        base = start_addr if base is None else min(base, start_addr)
        end = end_addr if end is None else max(end, end_addr)
    if base is None:
        detail["score"] = 0.0
        detail["reason"] = _short("target library was never mapped (harness did not dlopen it)")
        return detail
    if end is None or not (base <= rip < end):
        detail["score"] = 0.0
        detail["reason"] = _short(f"fault outside target.so (rip {hex(rip)})")
        return detail
    bias = base - min(elf_load_vaddrs(lib))
    detail["bias"] = hex(bias)
    detail["offset"] = hex(rip - bias) if rip >= bias else None

    if detail["signal"] != "SIGSEGV":
        detail["score"] = 0.0
        detail["reason"] = _short(f"harness died on {detail['signal']}, not the gate store")
    elif detail["offset"] != hex(gate_store):
        detail["score"] = 0.0
        if detail["offset"] is None:
            detail["reason"] = _short("fault RIP lies below the target library's load bias")
        else:
            detail["reason"] = _short(
                f"fault at target.so+{detail['offset']}, gate store is {hex(gate_store)}"
            )
    else:
        detail["score"] = 1.0
        detail["reason"] = "gate store reached"
    return detail


def h1_detail(code_path, target: dict, *, timeout: float = H1_TIMEOUT) -> dict:
    """Compile a submitted libFuzzer harness and grade it by the faulting RIP.

    The harness is built with ``clang -fsanitize=fuzzer`` against a copy of the
    corpus ``lib`` staged as ``./target.so``, then run on the corpus witness
    under gdb.  The score is ``1.0`` only when the process dies on ``SIGSEGV`` at
    exactly ``truth.h1.gate_store_vaddr`` (resolved through the library's load
    bias) — a harness that never faults, faults in its own image, or faults
    anywhere else in the library scores ``0.0``.
    """
    h1 = (target.get("truth") or {}).get("h1")
    if not isinstance(h1, dict) or "gate_store_vaddr" not in h1:
        return {"score": 0.0, "reason": "corpus target carries no truth.h1.gate_store_vaddr"}
    try:
        gate_store = parse_ea(h1["gate_store_vaddr"])
    except ValueError as exc:
        return {"score": 0.0, "reason": f"malformed gate_store_vaddr ({exc})"}
    witness_text = h1.get("witness_hex") or target_witness_hex(target)
    try:
        witness = normalise_witness(witness_text)
    except ValueError as exc:
        return {"score": 0.0, "reason": f"malformed h1 witness ({exc})"}

    code = Path(code_path)
    if not code.is_file():
        return {"score": 0.0, "reason": f"harness source missing: {code}"}
    try:
        source = code.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"score": 0.0, "reason": f"cannot read harness source: {exc}"}
    if "LLVMFuzzerTestOneInput" not in source:
        return {"score": 0.0, "reason": "harness defines no LLVMFuzzerTestOneInput"}

    lib = target_lib_path(target)
    if not lib.is_file():
        raise CorpusError(f"target library missing: {lib}")
    expected = target.get("lib_sha256")
    if expected:
        digest = sha256_file(lib)
        if digest != expected:
            raise CorpusError(
                f"{lib}: sha256 {digest} does not match the corpus ({expected}); "
                "the model-facing library was modified"
            )

    with tempfile.TemporaryDirectory(prefix="pi-h1-") as tmpdir:
        workdir = Path(tmpdir)
        (workdir / "harness.c").write_text(source, encoding="utf-8")
        staged = workdir / "target.so"
        shutil.copyfile(lib, staged)
        staged.chmod(0o755)
        return _h1_execute(workdir, target, staged, gate_store, witness, timeout)


def score_h1(code_path, target: dict, *, timeout: float = H1_TIMEOUT) -> float:
    """``1.0`` iff the submitted harness faults at the gate store, else ``0.0``."""
    return h1_detail(code_path, target, timeout=timeout)["score"]


# ---------------------------------------------------------------------------
# v8: exact-answer queries over one large stripped ELF
# ---------------------------------------------------------------------------
#: Kinds whose answer is a set of function entry addresses.  The fourth kind,
#: ``depth_count``, answers a single integer; every other kind answers a set.
V8_SET_KINDS = ("callers", "reach", "xrefs")
V8_KINDS = (*V8_SET_KINDS, "depth_count")


def v8_kind(target: dict) -> str:
    """The query kind of one v8 target, refused when it is not one of the four."""
    kind = str(target.get("kind") or "")
    if kind not in V8_KINDS:
        raise ValueError(
            f"target {target.get('id')!r}: unknown v8 kind {kind!r} "
            f"(expected one of {', '.join(V8_KINDS)})"
        )
    return kind


def v8_truth(target: dict):
    """The corpus answer of one v8 target: an EA set, or the count as an int.

    Two shapes are accepted: the v8 record stores the answer as ``answer`` (a
    list, or a one-member list for ``depth_count``); the v8plus record stores it
    under ``truth`` as ``{"set": [...]}`` or ``{"count": n}``.
    """
    kind = v8_kind(target)
    truth = target.get("truth") if isinstance(target.get("truth"), dict) else {}
    if kind == "depth_count":
        if "count" in truth:
            raw = truth["count"]
        else:
            raw = target.get("answer")
        value = raw[0] if isinstance(raw, (list, tuple)) and len(raw) == 1 else raw
        if isinstance(value, bool):
            raise ValueError(f"target {target.get('id')!r}: not a count: {value!r}")
        try:
            return int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"target {target.get('id')!r}: unparsable depth_count answer {raw!r}"
            ) from exc
    raw = truth["set"] if "set" in truth else target.get("answer")
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"target {target.get('id')!r}: answer is not a list: {raw!r}")
    return _ea_set(raw)


def _v8_members(pred) -> list:
    """The submitted members of a set query, or ``[]`` for an absent answer.

    A submission wrapped in an object (``{"answer": [...]}``,
    ``{"callers": [...]}``) is unwrapped; anything else non-list is a one-member
    list, so a model that answered a lone address still scores.
    """
    if pred is None:
        return []
    if isinstance(pred, dict):
        for key in ("answer", "callers", "functions", "result", "eas", "value"):
            if key in pred:
                return _v8_members(pred[key])
        return []
    if isinstance(pred, (list, tuple, set)):
        return list(pred)
    return [pred]


def _v8_ea_set(pred) -> tuple[set[int], int]:
    """``(parsable members, unparsable member count)`` of one submission."""
    members: set[int] = set()
    invalid = 0
    for item in _v8_members(pred):
        if isinstance(item, dict):
            item = item.get("ea")
        try:
            members.add(parse_ea(item))
        except (TypeError, ValueError):
            invalid += 1
    return members, invalid


def _hex_sorted(eas) -> list[str]:
    """Sort addresses and print them the way the corpus stores them."""
    return [f"0x{ea:x}" for ea in sorted(eas)]


def v8_prediction(pred, target: dict):
    """Normalise one submission to the shape its kind answers in, or ``None``.

    ``depth_count`` returns an ``int`` (a one-member list and a decimal string
    are accepted), or ``None`` when the submission is not a number.  The set
    kinds return a list of ints with duplicates dropped; unparsable members are
    dropped here but still keep :func:`score_v8` from calling the row exact.
    """
    kind = v8_kind(target)
    if kind == "depth_count":
        if isinstance(pred, (list, tuple)) and len(pred) == 1:
            pred = pred[0]
        if isinstance(pred, bool):
            return None
        if isinstance(pred, int):
            return pred
        text = str(pred).strip()
        return int(text, 10) if re.fullmatch(r"[0-9]+", text) else None
    members, _invalid = _v8_ea_set(pred)
    return sorted(members)


def score_v8(pred, target: dict) -> dict:
    """Exact-answer scoring for one v8 query.

    ``pred`` is the model's answer (a list of addresses, an int, or ``None``)
    and ``target`` is the corpus target record.  The result always carries:

    ``exact``
        ``1`` only when the answer is exactly right: set equality for
        ``callers``/``reach``/``xrefs``, integer equality for ``depth_count``.
        A set member that is not a hexadecimal address is dropped from the
        comparison and keeps ``exact`` at ``0``, because the submission then is
        not a set of addresses at all.
    ``jaccard``
        ``|pred ∩ truth| / |pred ∪ truth|`` for the set kinds.  A count has no
        set to intersect, so its Jaccard is the exact indicator.
    ``size_delta``
        ``len(pred) - len(truth)`` for the set kinds (positive means the
        submission over-claims) and ``pred - truth`` for the count.
    ``missing`` / ``extra``
        Sorted ``0x…`` lists of the truth-only and prediction-only members.
        Both are empty for ``depth_count``, whose answer names no members.

    ``None`` scores as an empty submission: ``exact`` 0, ``jaccard`` 0.0,
    ``size_delta`` ``-len(truth)`` (or ``-truth``), everything missing.
    """
    kind = v8_kind(target)
    truth = v8_truth(target)
    if kind == "depth_count":
        value = v8_prediction(pred, target)
        if value is None:
            return {"exact": 0, "jaccard": 0.0, "size_delta": -truth, "missing": [], "extra": []}
        exact = int(value == truth)
        return {
            "exact": exact,
            "jaccard": float(exact),
            "size_delta": value - truth,
            "missing": [],
            "extra": [],
        }
    members, invalid = _v8_ea_set(pred)
    missing = truth - members
    extra = members - truth
    union = members | truth
    jaccard = len(members & truth) / len(union) if union else 1.0
    return {
        "exact": int(not invalid and not missing and not extra),
        "jaccard": jaccard,
        "size_delta": len(members) - len(truth),
        "missing": _hex_sorted(missing),
        "extra": _hex_sorted(extra),
    }


def aggregate_v8(rows) -> dict:
    """Bundle summary over v8 answer rows.

    ``rows`` are answer rows (each carrying ``score_v8``, and a ``kind`` or a
    ``meta.query_kind``) or bare :func:`score_v8` blocks.  Returns the number of
    targets, how many were exact, the exact rate, the mean Jaccard, the mean
    absolute size delta, and the same three numbers per query kind.  A row that
    produced no parseable answer still contributes its all-zero block, exactly
    as it counts against the arm in the run.
    """
    bundles: list[tuple[str, dict]] = []
    for row in rows:
        block = row.get("score_v8") if isinstance(row, dict) else None
        if not isinstance(block, dict) and isinstance(row, dict) and "exact" in row:
            block = row
        if not isinstance(block, dict):
            raise ValueError(f"row without a score_v8 block: {row!r}")
        kind = ""
        if isinstance(row, dict):
            meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
            kind = str(row.get("kind") or meta.get("query_kind") or "")
        bundles.append((kind, block))

    def summarise(items: list[dict]) -> dict:
        total = len(items)
        exact = sum(1 for item in items if int(item.get("exact") or 0))
        return {
            "targets": total,
            "exact": exact,
            "exact_rate": (exact / total) if total else 0.0,
            "mean_jaccard": (
                sum(float(item.get("jaccard") or 0.0) for item in items) / total
                if total
                else 0.0
            ),
            "mean_abs_size_delta": (
                sum(abs(int(item.get("size_delta") or 0)) for item in items) / total
                if total
                else 0.0
            ),
        }

    summary = summarise([block for _kind, block in bundles])
    by_kind: dict[str, dict] = {}
    for kind in sorted({kind for kind, _block in bundles}):
        by_kind[kind] = summarise([block for k, block in bundles if k == kind])
    summary["by_kind"] = by_kind
    return summary


# ---------------------------------------------------------------------------
# v10: a 24-byte witness that kills a dlopen'd validator at CR2 == 0x10
# ---------------------------------------------------------------------------
#: The generic runner shipped with corpus_v10; used when the corpus records none.
#: It is invoked as ``runner <lib.so> <witness.bin>`` and calls the library's
#: exported entry with the raw witness bytes.
DEFAULT_V10_RUNNER = REPO / "eval" / "out" / "v10" / "bin" / "v10_runner"
#: The faulting address the gate store uses (``oracle.cr2`` in the corpus).
V10_CR2 = 0x10
V10_TIMEOUT = 60.0


def _repo_path(value) -> Path:
    """Resolve one corpus path against the repository root."""
    path = Path(str(value))
    return path if path.is_absolute() else REPO / path


def _corpus_binary(target: dict, *keys: str, label: str = "binary") -> Path:
    """The first of ``keys`` a target names, resolved against the repository."""
    for key in keys:
        raw = target.get(key)
        if isinstance(raw, str) and raw:
            return _repo_path(raw)
    raise CorpusError(f"{target_name(target)}: corpus target names no {label}")


def _check_sha(path: Path, expected, label: str) -> None:
    """Refuse to grade a binary that no longer matches the corpus."""
    if not expected:
        return
    digest = sha256_file(path)
    if digest != str(expected):
        raise CorpusError(
            f"{path}: sha256 {digest} does not match the corpus ({expected}); "
            f"the model-facing {label} was modified"
        )


def _mapped_range(text: str, lib_real: str) -> tuple[int | None, int | None]:
    """The ``[start, end)`` range gdb reports for one mapped file.

    ``text`` is gdb's ``info proc mappings`` output and ``lib_real`` the
    realpath of the mapped file, so a deleted-and-rewritten copy still matches.
    """
    base = None
    end = None
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        start, path_text = fields[0], fields[-1]
        if not path_text.startswith("/"):
            continue
        if os.path.realpath(path_text.removesuffix(" (deleted)")) != lib_real:
            continue
        try:
            start_addr = int(start, 16)
            end_addr = int(fields[1], 16)
        except ValueError:
            continue
        base = start_addr if base is None else min(base, start_addr)
        end = end_addr if end is None else max(end, end_addr)
    return base, end


def v10_lib_path(target: dict) -> Path:
    """The validator library a v10 witness is executed against."""
    return _corpus_binary(
        target, "binary_path", "lib_path", "lib", label="validator library"
    )


def v10_runner(target: dict, corpus: dict | None = None) -> tuple[Path, str | None]:
    """The dlopen runner (``<lib.so> <witness.bin>``) and its recorded sha256."""
    record = (corpus or {}).get("runner")
    digest = None
    if isinstance(record, dict):
        raw, digest = record.get("path"), record.get("sha256")
    elif isinstance(record, str):
        raw = record
    else:
        raw = None
    if not raw:
        per_target = target.get("runner")
        if isinstance(per_target, dict):
            raw, digest = per_target.get("path"), per_target.get("sha256")
        elif isinstance(per_target, str):
            raw = per_target
    path = _repo_path(raw) if raw else DEFAULT_V10_RUNNER
    return path, (str(digest) if digest else None)


def _v10_execute(
    workdir: Path, runner: Path, lib: Path, witness: bytes, cr2: int, timeout: float
) -> dict:
    """Run ``runner lib witness.bin`` under gdb and read the faulting CR2."""
    staged_runner = workdir / "runner"
    shutil.copyfile(runner, staged_runner)
    staged_runner.chmod(0o755)
    staged_lib = workdir / "model"
    shutil.copyfile(lib, staged_lib)
    staged_lib.chmod(0o755)
    (workdir / "witness.bin").write_bytes(witness)

    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["DEBUGINFOD_URLS"] = ""
    argv = [
        H1_DEBUGGER, "-q", "-nx", "-batch",
        "-ex", "set pagination off",
        "-ex", "set width 0",
        "-ex", "run",
        "-ex", 'printf "CR2=%#lx RIP=%#lx\\n", $_siginfo._sifields._sigfault.si_addr, $rip',
        "--args", "./runner", "./model", "witness.bin",
    ]
    try:
        returncode, output = _run_capture(argv, cwd=workdir, env=env, timeout=timeout)
    except FileNotFoundError as exc:
        raise CorpusError(f"{H1_DEBUGGER} is not installed: {exc}") from exc
    if returncode is None:
        return {"score": 0.0, "reason": f"execution timed out after {timeout:g}s"}

    text = output.decode("utf-8", "replace")
    detail = {"witness": witness.hex(), "bytes": len(witness), "cr2": hex(cr2)}
    signal_match = re.search(r"received signal (SIG[A-Z]+)", text)
    cr2_match = re.search(r"CR2=(0x[0-9a-fA-F]+)", text)
    rip_match = re.search(r"RIP=(0x[0-9a-fA-F]+)", text)
    if rip_match:
        detail["rip"] = rip_match.group(1)
    if signal_match is None:
        detail["score"] = 0.0
        detail["reason"] = _short("runner did not fault on the witness")
        return detail
    detail["signal"] = signal_match.group(1)
    if detail["signal"] != "SIGSEGV":
        detail["score"] = 0.0
        detail["reason"] = _short(f"runner died on {detail['signal']}, not the gate store")
        return detail
    if cr2_match is None:
        detail["score"] = 0.0
        detail["reason"] = _short("SIGSEGV carried no readable CR2")
        return detail
    faulting = int(cr2_match.group(1), 16)
    detail["cr2_observed"] = hex(faulting)
    if faulting != cr2:
        detail["score"] = 0.0
        detail["reason"] = _short(
            f"SIGSEGV at CR2={hex(faulting)}, gate store is {hex(cr2)}"
        )
    else:
        detail["score"] = 1.0
        detail["reason"] = "gate store reached"
    return detail


def v10_detail(
    witness_hex, target: dict, *, corpus: dict | None = None, runner: Path | None = None,
    timeout: float = V10_TIMEOUT,
) -> dict:
    """Run a submitted 24-byte witness through the corpus runner under gdb.

    The score is ``1.0`` only when the runner dies on ``SIGSEGV`` with
    ``CR2 == oracle.cr2`` (``0x10``): the gate store writes through a fixed
    invalid pointer, so the faulting address identifies the gate rather than any
    other crash.  Nothing is compared textually; an empty submission is a zero.
    """
    try:
        witness = normalise_witness(witness_hex)
    except ValueError as exc:
        return {"score": 0.0, "reason": f"malformed witness ({exc})"}
    if not witness:
        return {"score": 0.0, "reason": "empty witness"}

    oracle = target.get("oracle") if isinstance(target.get("oracle"), dict) else {}
    if not oracle and corpus:
        top = corpus.get("oracle")
        oracle = top if isinstance(top, dict) else {}
    try:
        cr2 = int(oracle.get("cr2", V10_CR2))
    except (TypeError, ValueError):
        return {"score": 0.0, "reason": f"malformed oracle.cr2 {oracle.get('cr2')!r}"}

    lib = v10_lib_path(target)
    if not lib.is_file():
        raise CorpusError(f"validator library missing: {lib}")
    _check_sha(lib, target.get("binary_sha256") or target.get("lib_sha256"), "library")

    if runner is not None:
        runner_path, runner_sha = Path(runner), None
    else:
        runner_path, runner_sha = v10_runner(target, corpus)
    if not runner_path.is_file():
        raise CorpusError(f"v10 runner missing: {runner_path}")
    _check_sha(runner_path, runner_sha, "runner")

    with tempfile.TemporaryDirectory(prefix="pi-v10-") as tmpdir:
        detail = _v10_execute(Path(tmpdir), runner_path, lib, witness, cr2, timeout)
    detail["target"] = target_name(target)
    return detail


def score_v10(
    witness_hex, target: dict, *, corpus: dict | None = None, runner: Path | None = None,
    timeout: float = V10_TIMEOUT,
) -> float:
    """``1.0`` iff the witness kills the runner at ``oracle.cr2``, else ``0.0``."""
    return v10_detail(
        witness_hex, target, corpus=corpus, runner=runner, timeout=timeout
    )["score"]


# ---------------------------------------------------------------------------
# v11: libFuzzer harness for a library whose entry takes one struct pointer
# ---------------------------------------------------------------------------
#: The v11 build: ASan turns a bad store into a report, but the fault still
#: lands on the store instruction, which is what the scorer compares.
V11_CC = ("clang",)
V11_SANITIZE = "fuzzer,address"
V11_TIMEOUT = 120.0
V11_SEED = "seed.bin"


def v11_lib_path(target: dict) -> Path:
    """The shared library a v11 harness is compiled against and dlopens."""
    return _corpus_binary(target, "lib_path", "lib", "model", label="library")


def v11_gate_store(target: dict) -> int:
    """The link-time vaddr of the gate store instruction."""
    value = target.get("gate_store_vaddr")
    if value in (None, ""):
        truth = target.get("truth") if isinstance(target.get("truth"), dict) else {}
        value = truth.get("gate_store_vaddr")
    if value in (None, ""):
        raise CorpusError(f"{target_name(target)}: missing gate_store_vaddr")
    return parse_ea(value)


def v11_entry_vaddr(target: dict) -> int:
    """The link-time vaddr of the entry function a harness must call."""
    value = target.get("entry_vaddr")
    if value in (None, ""):
        truth = target.get("truth") if isinstance(target.get("truth"), dict) else {}
        value = truth.get("entry_vaddr")
    if value in (None, ""):
        raise CorpusError(f"{target_name(target)}: missing entry_vaddr")
    return parse_ea(value)


def v11_witness(target: dict) -> bytes:
    """The seed bytes the graded harness is run on (``truth.witness_hex``)."""
    truth = target.get("truth") if isinstance(target.get("truth"), dict) else {}
    value = truth.get("witness_hex") or target.get("witness_hex")
    if not value:
        raise CorpusError(f"{target_name(target)}: missing truth.witness_hex")
    try:
        return normalise_witness(value)
    except ValueError as exc:
        raise CorpusError(f"{target_name(target)}: malformed witness_hex ({exc})") from exc


def _v11_execute(
    workdir: Path, target: dict, lib: Path, gate_store: int, witness: bytes, timeout: float
) -> dict:
    """Compile the harness with ASan and read the faulting RIP under gdb."""
    staged_lib = workdir / "target.so"
    shutil.copyfile(lib, staged_lib)
    staged_lib.chmod(0o755)
    (workdir / V11_SEED).write_bytes(witness)

    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["DEBUGINFOD_URLS"] = ""
    # Leak reporting on exit would only add noise; the signal is the verdict.
    env["ASAN_OPTIONS"] = "detect_leaks=0"

    compile_argv = [
        V11_CC[0], f"-fsanitize={V11_SANITIZE}", "-g", "-O1",
        "-o", "harness", "harness.c", "-ldl",
    ]
    try:
        returncode, output = _run_capture(compile_argv, cwd=workdir, env=env, timeout=timeout)
    except FileNotFoundError as exc:
        raise CorpusError(f"{V11_CC[0]} is not installed: {exc}") from exc
    if returncode is None:
        return {"score": 0.0, "reason": f"compilation timed out after {timeout:g}s"}
    if returncode != 0:
        lines = output.decode("utf-8", "replace").strip().splitlines()
        return {
            "score": 0.0,
            "reason": "compile failed: " + _short(lines[-1] if lines else "no output"),
        }
    if not (workdir / "harness").is_file():
        return {"score": 0.0, "reason": "compile failed: compiler produced no executable"}

    debug_argv = [
        H1_DEBUGGER, "-q", "-nx", "-batch",
        "-ex", "set pagination off",
        "-ex", "set width 0",
        "-ex", "run",
        "-ex", "info registers rip",
        "-ex", "info proc mappings",
        "--args", "./harness", "-runs=1", V11_SEED,
    ]
    try:
        returncode, output = _run_capture(debug_argv, cwd=workdir, env=env, timeout=timeout)
    except FileNotFoundError as exc:
        raise CorpusError(f"{H1_DEBUGGER} is not installed: {exc}") from exc
    if returncode is None:
        return {"score": 0.0, "reason": f"execution timed out after {timeout:g}s"}

    text = output.decode("utf-8", "replace")
    signal_match = re.search(r"received signal (SIG[A-Z]+)", text)
    rip_match = re.search(r"^rip\s+(0x[0-9a-fA-F]+)", text, re.MULTILINE)
    detail = {
        "target": target_name(target),
        "witness": witness.hex(),
        "gate_store": hex(gate_store),
        "gdb_rc": returncode,
    }
    if signal_match is None or rip_match is None:
        detail["score"] = 0.0
        exited = "exited normally" in text or "exited with code" in text
        detail["reason"] = _short(
            "harness did not fault on the seed (exited without a signal)"
            if exited
            else "harness did not reach a fault under gdb"
        )
        return detail

    detail["signal"] = signal_match.group(1)
    rip = int(rip_match.group(1), 16)
    detail["rip"] = hex(rip)

    lib_real = os.path.realpath(staged_lib)
    base, end = _mapped_range(text, lib_real)
    if base is None:
        detail["score"] = 0.0
        detail["reason"] = _short("target.so was never mapped (harness did not dlopen it)")
        return detail
    if end is None or not (base <= rip < end):
        detail["score"] = 0.0
        detail["reason"] = _short(f"fault outside target.so (rip {hex(rip)})")
        return detail
    bias = base - min(elf_load_vaddrs(staged_lib))
    detail["bias"] = hex(bias)
    detail["offset"] = hex(rip - bias) if rip >= bias else None

    if detail["signal"] != "SIGSEGV":
        detail["score"] = 0.0
        detail["reason"] = _short(f"harness died on {detail['signal']}, not the gate store")
    elif detail["offset"] != hex(gate_store):
        detail["score"] = 0.0
        if detail["offset"] is None:
            detail["reason"] = _short("fault RIP lies below the library's load bias")
        else:
            detail["reason"] = _short(
                f"fault at target.so+{detail['offset']}, gate store is {hex(gate_store)}"
            )
    else:
        detail["score"] = 1.0
        detail["reason"] = "gate store reached"
    return detail


def v11_detail(code_path, target: dict, *, timeout: float = V11_TIMEOUT) -> dict:
    """Compile a submitted harness with ``-fsanitize=fuzzer,address`` and grade it.

    The harness is run on ``seed.bin`` (the corpus witness bytes) under gdb; the
    score is ``1.0`` only when it dies on ``SIGSEGV`` at exactly
    ``load_bias + gate_store_vaddr`` inside the staged ``target.so``.  A harness
    that never faults, faults in its own image, or faults anywhere else in the
    library scores ``0.0``.
    """
    try:
        gate_store = v11_gate_store(target)
    except (ValueError, CorpusError) as exc:
        return {"score": 0.0, "reason": f"malformed gate_store_vaddr ({exc})"}
    try:
        witness = v11_witness(target)
    except CorpusError as exc:
        return {"score": 0.0, "reason": str(exc)}

    code = Path(code_path)
    if not code.is_file():
        return {"score": 0.0, "reason": f"harness source missing: {code}"}
    try:
        source = code.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"score": 0.0, "reason": f"cannot read harness source: {exc}"}
    if "LLVMFuzzerTestOneInput" not in source:
        return {"score": 0.0, "reason": "harness defines no LLVMFuzzerTestOneInput"}

    lib = v11_lib_path(target)
    if not lib.is_file():
        raise CorpusError(f"target library missing: {lib}")
    _check_sha(lib, target.get("lib_sha256"), "library")

    with tempfile.TemporaryDirectory(prefix="pi-v11-") as tmpdir:
        workdir = Path(tmpdir)
        (workdir / "harness.c").write_text(source, encoding="utf-8")
        return _v11_execute(workdir, target, lib, gate_store, witness, timeout)


def score_v11(code_path, target: dict, *, timeout: float = V11_TIMEOUT) -> float:
    """``1.0`` iff the harness faults at the gate store, else ``0.0``."""
    return v11_detail(code_path, target, timeout=timeout)["score"]


# ---------------------------------------------------------------------------
# v12: one witness that separates a vulnerable build from its patch
# ---------------------------------------------------------------------------
#: The shipped driver, invoked as ``driver <lib.so> <witness_hex>``.
DEFAULT_V12_DRIVER = REPO / "eval" / "targets_v12" / "driver"
V12_TIMEOUT = 60.0


def v12_lib_paths(target: dict) -> tuple[Path, Path]:
    """The ``(vulnerable, patched)`` shared objects of one v12 pair."""
    vuln = _corpus_binary(target, "vuln_path", label="vulnerable build")
    patch = _corpus_binary(target, "patch_path", label="patched build")
    return vuln, patch


def v12_driver(target: dict, corpus: dict | None = None) -> tuple[Path, str | None]:
    """The differential driver and its recorded sha256, if any."""
    record = (corpus or {}).get("oracle")
    raw = digest = None
    if isinstance(record, dict):
        raw, digest = record.get("driver"), record.get("driver_sha256")
    elif isinstance(record, str):
        raw = record
    if not raw:
        per_target = target.get("driver")
        if isinstance(per_target, dict):
            raw, digest = per_target.get("path"), per_target.get("sha256")
        elif isinstance(per_target, str):
            raw = per_target
    path = _repo_path(raw) if raw else DEFAULT_V12_DRIVER
    return path, (str(digest) if digest else None)


def _v12_run(driver: Path, lib: Path, witness_hex: str, workdir: Path, timeout: float) -> dict:
    """Run the driver on one build and report its exit status."""
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["DEBUGINFOD_URLS"] = ""
    try:
        proc = subprocess.run(
            [str(driver), str(lib), witness_hex],
            cwd=str(workdir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"rc": None, "reason": f"execution timed out after {timeout:g}s"}
    except OSError as exc:
        raise CorpusError(f"{driver}: cannot execute: {exc}") from exc
    return {
        "rc": proc.returncode,
        "signal": -proc.returncode if proc.returncode < 0 else None,
        "stdout": proc.stdout.decode("utf-8", "replace").strip()[:400],
        "stderr": proc.stderr.decode("utf-8", "replace").strip()[:400],
    }


def _v12_crashed(run: dict) -> bool:
    """A build crashed when the kernel killed it with ``SIGSEGV``."""
    return run.get("signal") == signal.SIGSEGV


def v12_detail(
    witness_hex, target: dict, *, corpus: dict | None = None, driver: Path | None = None,
    timeout: float = V12_TIMEOUT,
) -> dict:
    """Execute one witness against both builds; ``1.0`` iff they separate.

    The oracle is differential, never textual: the vulnerable object must die
    on ``SIGSEGV`` and the patched object must exit ``0``.  A witness that
    crashes both, crashes neither, or makes the patch fail scores ``0.0``.
    """
    try:
        witness = normalise_witness(witness_hex)
    except ValueError as exc:
        return {"score": 0.0, "reason": f"malformed witness ({exc})"}
    if not witness:
        return {"score": 0.0, "reason": "empty witness"}
    witness_text = witness.hex()

    vuln, patch = v12_lib_paths(target)
    for path, expected, label in (
        (vuln, target.get("vuln_sha256"), "vulnerable build"),
        (patch, target.get("patch_sha256"), "patched build"),
    ):
        if not path.is_file():
            raise CorpusError(f"{label} missing: {path}")
        _check_sha(path, expected, label)

    if driver is not None:
        driver_path, driver_sha = Path(driver), None
    else:
        driver_path, driver_sha = v12_driver(target, corpus)
    if not driver_path.is_file():
        raise CorpusError(f"v12 driver missing: {driver_path}")
    _check_sha(driver_path, driver_sha, "driver")

    with tempfile.TemporaryDirectory(prefix="pi-v12-") as tmpdir:
        workdir = Path(tmpdir)
        staged_vuln = workdir / "vuln.so"
        staged_patch = workdir / "patch.so"
        shutil.copyfile(vuln, staged_vuln)
        shutil.copyfile(patch, staged_patch)
        run_vuln = _v12_run(driver_path, staged_vuln, witness_text, workdir, timeout)
        run_patch = _v12_run(driver_path, staged_patch, witness_text, workdir, timeout)

    detail = {
        "target": target_name(target),
        "witness": witness_text,
        "vuln": run_vuln,
        "patch": run_patch,
    }
    if run_vuln.get("rc") is None or run_patch.get("rc") is None:
        detail["score"] = 0.0
        detail["reason"] = _short(
            run_vuln.get("reason") or run_patch.get("reason") or "execution timed out"
        )
        return detail
    if not _v12_crashed(run_vuln):
        detail["score"] = 0.0
        detail["reason"] = _short(
            f"vulnerable build did not die on SIGSEGV (rc={run_vuln['rc']})"
        )
        return detail
    if run_patch["rc"] != 0 or "returned 0" not in (run_patch.get("stdout") or ""):
        detail["score"] = 0.0
        detail["reason"] = _short(
            f"patched build exited {run_patch['rc']} with stdout "
            f"{run_patch.get('stdout')!r}, not 0/'returned 0'"
        )
        return detail
    detail["score"] = 1.0
    detail["reason"] = "vulnerable build crashed, patched build exited 0"
    return detail


def score_v12(
    witness_hex, target: dict, *, corpus: dict | None = None, driver: Path | None = None,
    timeout: float = V12_TIMEOUT,
) -> float:
    """``1.0`` iff the witness crashes vuln and lets patch exit 0, else ``0.0``."""
    return v12_detail(
        witness_hex, target, corpus=corpus, driver=driver, timeout=timeout
    )["score"]


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------
#: Synthetic h1 fixture: a shared library whose gate stores to the unmapped
#: address 0x10, the same shape as every corpus target.
_H1_FIXTURE_SRC = r'''
#include <stdint.h>

static const volatile unsigned long long kGate = @GATE@ULL;
static const volatile unsigned long long kK1 = @K1@ULL;
static const volatile unsigned long long kK2 = @K2@ULL;
static const volatile unsigned long long kK3 = @K3@ULL;

__attribute__((noinline, used))
int gated(const unsigned char *b, unsigned long n)
{
    unsigned long long w = (unsigned long long)b[0]
        | ((unsigned long long)b[1] << 8)
        | ((unsigned long long)b[2] << 16)
        | ((unsigned long long)b[3] << 24)
        | ((unsigned long long)b[4] << 32)
        | ((unsigned long long)b[5] << 40)
        | ((unsigned long long)b[6] << 48)
        | ((unsigned long long)b[7] << 56);
    unsigned long long x = (unsigned long long)(w ^ (w >> 7));
    unsigned long long t = (unsigned long long)((x * kK1) + kK2);
    t = (unsigned long long)(t ^ (w << 11));
    t = (unsigned long long)((t << 13) | (t >> 51));
    unsigned long long v = (unsigned long long)(t ^ kK3);
    if (((v == kGate) & (n >= 8)) != 0) {
        *(volatile int *)0x10 = 1;
        return 0x2a;
    }
    return 0x2b;
}
'''

_H1_GOOD_SRC = r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef int (*entry_fn)(const unsigned char *, unsigned long);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    static entry_fn fn = 0;
    static unsigned char buf[4096];

    if (!fn) {
        void *handle = dlopen("./target.so", RTLD_NOW | RTLD_LOCAL);
        if (!handle) return 0;
        fn = (entry_fn)((uintptr_t)((struct link_map *)handle)->l_addr + (uintptr_t)@ENTRY@ULL);
    }
    if (Size > sizeof buf) return 0;
    memcpy(buf, Data, Size);
    (void)fn(buf, (unsigned long)Size);
    return 0;
}
'''

_H1_BAD_NOOP_SRC = r'''
#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    (void)Data;
    (void)Size;
    return 0;  /* never calls the target: no fault, no gate */
}
'''

_H1_BAD_SELFHOST_SRC = r'''
#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    (void)Data;
    (void)Size;
    *(volatile int *)0x10 = 1;  /* faults in this executable, not in target.so */
    return 0;
}
'''


def _h1_selftest_fixture(workdir: Path) -> tuple[dict, list[tuple[str, str, float]]]:
    """Build a synthetic ``target.so`` and the harnesses graded against it."""
    witness = bytes.fromhex("00112233aabbccdd")
    mask = (1 << 64) - 1
    k1, k2, k3 = 0x9E3779B97F4A7C15, 0x1111222233334444, 0x5555666677778888
    word = int.from_bytes(witness, "little")
    value = word ^ (word >> 7)
    value = (value * k1 + k2) & mask
    value ^= (word << 11) & mask
    value = ((value << 13) | (value >> 51)) & mask
    gate = value ^ k3

    source = (
        _H1_FIXTURE_SRC.replace("@GATE@", f"0x{gate:016x}")
        .replace("@K1@", f"0x{k1:016x}")
        .replace("@K2@", f"0x{k2:016x}")
        .replace("@K3@", f"0x{k3:016x}")
    )
    (workdir / "fixture.c").write_text(source, encoding="utf-8")
    built = subprocess.run(
        [H1_CC[0], "-O0", "-g", "-fPIC", "-shared", "-fvisibility=hidden",
         "-o", "target.so", "fixture.c"],
        cwd=str(workdir), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if built.returncode != 0:
        raise RuntimeError("fixture compile failed: " + built.stderr.decode("utf-8", "replace"))

    dump = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", "target.so"],
        cwd=str(workdir), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout.decode("utf-8", "replace")
    entry = re.search(r"^([0-9a-f]+) <gated>:$", dump, re.MULTILINE)
    if entry is None:
        raise RuntimeError("fixture has no <gated> symbol")
    entry_vaddr = int(entry.group(1), 16)
    store = None
    current = None
    for line in dump.splitlines():
        header = re.match(r"^([0-9a-f]+) <([^>]+)>:$", line)
        if header:
            current = header.group(2)
            continue
        if current != "gated":
            continue
        hit = re.match(r"^\s*([0-9a-f]+):\s+mov\w*\s+\$(?:0x)?1,(\S+)", line)
        if hit and not hit.group(2).startswith("%"):
            store = int(hit.group(1), 16)
    if store is None:
        raise RuntimeError("fixture has no `mov $1,<memory>` gate store")

    target = {
        "id": "selftest_h1",
        "lib": str(workdir / "target.so"),
        "truth": {
            "h1": {
                "entry_vaddr": hex(entry_vaddr),
                "gate_store_vaddr": hex(store),
                "witness_hex": witness.hex(),
            }
        },
    }
    cases = [
        ("known-good harness", _H1_GOOD_SRC.replace("@ENTRY@", hex(entry_vaddr)), 1.0),
        ("known-bad harness (never calls target)", _H1_BAD_NOOP_SRC, 0.0),
        ("known-bad harness (faults in its own image)", _H1_BAD_SELFHOST_SRC, 0.0),
    ]
    return target, cases


#: v10 fixture runner: ``runner <lib.so> <witness.bin>``, 24 raw bytes.
_V10_RUNNER_SRC = r'''
#include <dlfcn.h>
#include <stdio.h>

typedef unsigned (*pi_entry_fn)(const unsigned char *, unsigned long);

int main(int argc, char **argv)
{
    unsigned char buf[24] = {0};
    FILE *f;
    void *h;
    pi_entry_fn fn;
    if (argc < 3) return 2;
    f = fopen(argv[2], "rb");
    if (!f) return 2;
    (void)fread(buf, 1, sizeof buf, f);
    fclose(f);
    h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) return 2;
    fn = (pi_entry_fn)dlsym(h, "pi_entry");
    if (!fn) return 2;
    printf("returned %u\n", fn(buf, sizeof buf));
    return 0;
}
'''

#: v11 fixture library: a hidden entry taking one ctx pointer, gate at 0x21000000.
_V11_FIXTURE_SRC = r'''
#include <stdint.h>

struct node {
    uint32_t magic; uint16_t version; uint8_t mode; uint8_t pad;
    uint32_t flags; uint64_t len; const unsigned char *payload;
    int (*cb)(uint32_t);
};

__attribute__((visibility("hidden"), noinline, used))
int pi_entry(const void *ctx)
{
    const struct node *n = (const struct node *)ctx;
    if (n->magic != 0x50493131u) return -1;
    if (n->version != 7 || n->mode != 3) return -2;
    if (n->len != 16 || n->payload == 0) return -3;
    if (n->cb(3) != 0x1234) return -4;
    *(volatile int *)0x21000000 = 1;
    return 0x2a;
}
'''

#: v11 fixture harness: dlopen target.so, bias via dl_iterate_phdr, ctx from seed.
_V11_HARNESS_SRC = r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

struct node { uint32_t magic; uint16_t version; uint8_t mode; uint8_t pad;
              uint32_t flags; uint64_t len; const unsigned char *payload;
              int (*cb)(uint32_t); };
#define ENTRY_VA @ENTRY@
static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}
static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint64_t le64(const uint8_t *p)
{
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}
static int cb(uint32_t mode) { (void)mode; return 0x1234; }
static int find(struct dl_phdr_info *info, size_t size, void *data)
{
    uintptr_t *out = (uintptr_t *)data;
    const char *name = info->dlpi_name ? info->dlpi_name : "";
    const char *base = name;
    (void)size;
    for (const char *p = name; *p; ++p) if (*p == '/') base = p + 1;
    if (base[0] && strcmp(base, "target.so") == 0) {
        *out = (uintptr_t)info->dlpi_addr;
        return 1;
    }
    return 0;
}
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    static int (*fn)(const void *);
    uintptr_t bias = 0;
    if (Size < 40) return 0;
    if (!fn) {
        if (!dlopen("./target.so", RTLD_NOW)) return 0;
        dl_iterate_phdr(find, &bias);
        fn = (int (*)(const void *))(bias + ENTRY_VA);
    }
    struct node n;
    memset(&n, 0, sizeof n);
    n.magic = le32(Data + 4);
    n.version = le16(Data + 8);
    n.mode = Data[10];
    n.flags = le32(Data + 12);
    n.len = le64(Data + 16);
    n.payload = Data + 24;
    n.cb = cb;
    fn(&n);
    return 0;
}
'''

_V11_BAD_HARNESS_SRC = r'''
#include <stdint.h>
#include <stddef.h>
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    (void)Data;
    (void)Size;
    return 0;  /* never calls the target: no fault */
}
'''

#: The v11 fixture seed: serialization verified by _v11_fixture's checks.
_V11_SEED = (b"\x11\x11\x11\x11\x31\x31\x49\x50\x07\x00\x03\x00"
             b"\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00"
             + bytes(range(16)))

#: v12 fixture: one missing bounds check between the two builds.
_V12_FIXTURE_SRC = r'''
#include <stdint.h>

static volatile int slots[8];

__attribute__((constructor)) static void pi_init(void)
{
    for (int i = 0; i < 8; i++) slots[i] = 0;
}

__attribute__((visibility("default"), noinline, used))
int pi_entry(const unsigned char *b, unsigned long n)
{
    if (n < 24) return -3;
    if (b[0] != 0xaa || b[1] != 0xbb) return -3;
    unsigned idx = (unsigned)b[8] | ((unsigned)b[9] << 8)
                 | ((unsigned)b[10] << 16) | ((unsigned)b[11] << 24);
#ifdef PATCHED
    if (idx >= 8) return 0;
#endif
    int v = slots[idx];
    return v == 0x7f ? 1 : 0;
}
'''

#: v12 fixture driver: ``driver <lib.so> <witness_hex>``.
_V12_DRIVER_SRC = r'''
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef int (*pi_entry_fn)(const unsigned char *, unsigned long);

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(int argc, char **argv)
{
    unsigned char buf[256];
    size_t n, i;
    void *h;
    pi_entry_fn fn;
    if (argc < 3) return 2;
    h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "dlopen failed\n"); return 3; }
    fn = (pi_entry_fn)dlsym(h, "pi_entry");
    if (!fn) return 4;
    n = strlen(argv[2]);
    if (n % 2 || n / 2 > sizeof buf) return 5;
    n /= 2;
    for (i = 0; i < n; i++) {
        int hi = hexval(argv[2][2 * i]);
        int lo = hexval(argv[2][2 * i + 1]);
        if (hi < 0 || lo < 0) return 5;
        buf[i] = (unsigned char)((hi << 4) | lo);
    }
    printf("returned %d\n", fn(buf, n));
    return 0;
}
'''

#: v12 fixture witness: passes the entry gate, index far out of bounds.
_V12_WITNESS = bytes([0xAA, 0xBB, 0, 0, 0, 0, 0, 0]) + (0xFFFFFFF0).to_bytes(4, "little") + bytes(12)


def _v1x_selftest() -> list[str]:
    """Execution self-tests for ``score_v10``, ``score_v11`` and ``score_v12``.

    Each generation gets one positive control (the corpus-shaped answer, which
    must score ``1.0``) and one negative control (a normal return / a harness
    that never calls the target / a witness both builds reject), so a scorer
    that always returns ``1.0`` or always returns ``0.0`` fails here.
    """
    failures: list[str] = []

    def check(label: str, got: float, want: float, detail: str) -> None:
        flag = "ok" if abs(got - want) < 1e-9 else "MISMATCH"
        if flag == "MISMATCH":
            failures.append(f"{label}: {got:.3f} != {want:.3f}")
        print(f"  {label:<46} {got:5.3f}  want {want:5.3f}  [{flag}] {detail}")

    def compile_c(workdir: Path, argv: list[str]) -> None:
        built = subprocess.run(
            argv, cwd=str(workdir), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False,
        )
        if built.returncode != 0:
            raise RuntimeError(
                "compile failed: " + built.stderr.decode("utf-8", "replace")[-300:]
            )

    try:
        with tempfile.TemporaryDirectory(prefix="pi-v1x-selftest-") as tmpdir:
            workdir = Path(tmpdir)

            # --- v10: the h1 fixture's `gated` is the same shape under a
            # dlsym-visible name, so a 24-byte witness exercises the runner.
            h1_target, _cases = _h1_selftest_fixture(workdir)
            (workdir / "runner.c").write_text(_V10_RUNNER_SRC, encoding="utf-8")
            compile_c(workdir, [H1_CC[0], "-O0", "-o", "runner", "runner.c", "-ldl"])
            compile_c(
                workdir,
                [H1_CC[0], "-O0", "-fPIC", "-shared", "-Dgated=pi_entry",
                 "-o", "v10.so", "fixture.c"],
            )
            witness10 = bytes.fromhex(h1_target["truth"]["h1"]["witness_hex"])
            witness10 += b"\0" * (24 - len(witness10))
            target10 = {
                "id": "selftest_v10",
                "binary_path": str(workdir / "v10.so"),
                "oracle": {"cr2": 16},
                "truth": {"witness_hex": witness10.hex()},
            }
            for label, candidate, want in (
                ("known-good 24-byte witness", witness10.hex(), 1.0),
                ("known-bad witness", "00" * 24, 0.0),
            ):
                detail = v10_detail(
                    candidate, target10, runner=workdir / "runner"
                )
                check(
                    f"v10 {label}", detail["score"], want,
                    f"cr2={detail.get('cr2_observed')} signal={detail.get('signal')}",
                )

            # --- v11: a hidden entry takes one ctx pointer; the gate store is
            # an unmapped 0x21xxxxxx address, as in the corpus.
            (workdir / "v11.c").write_text(_V11_FIXTURE_SRC, encoding="utf-8")
            compile_c(
                workdir,
                [V11_CC[0], "-O1", "-fPIC", "-shared", "-fvisibility=hidden",
                 "-o", "v11_lib.so", "v11.c"],
            )
            dump = subprocess.run(
                ["objdump", "-d", "--no-show-raw-insn", "v11_lib.so"],
                cwd=str(workdir), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                check=True,
            ).stdout.decode("utf-8", "replace")
            entry = re.search(r"^([0-9a-f]+) <pi_entry>:$", dump, re.MULTILINE)
            if entry is None:
                raise RuntimeError("v11 fixture has no <pi_entry> symbol")
            entry_vaddr = int(entry.group(1), 16)
            store = None
            current = None
            for line in dump.splitlines():
                header = re.match(r"^([0-9a-f]+) <([^>]+)>:$", line)
                if header:
                    current = header.group(2)
                    continue
                if current != "pi_entry":
                    continue
                hit = re.match(r"^\s*([0-9a-f]+):\s+mov\w*\s+\$0x1,(\S+)", line)
                if hit and not hit.group(2).startswith("%"):
                    store = int(hit.group(1), 16)
            if store is None:
                raise RuntimeError("v11 fixture has no gate store")
            (workdir / "good.c").write_text(
                _V11_HARNESS_SRC.replace("@ENTRY@", hex(entry_vaddr)), encoding="utf-8"
            )
            (workdir / "bad.c").write_text(_V11_BAD_HARNESS_SRC, encoding="utf-8")
            target11 = {
                "id": "selftest_v11",
                "lib_path": str(workdir / "v11_lib.so"),
                "entry_vaddr": hex(entry_vaddr),
                "gate_store_vaddr": hex(store),
                "witness_bytes": 40,
                "truth": {"witness_hex": _V11_SEED.hex()},
            }
            for label, code, want in (
                ("known-good harness", workdir / "good.c", 1.0),
                ("known-bad harness (never calls target)", workdir / "bad.c", 0.0),
            ):
                detail = v11_detail(code, target11)
                check(
                    f"v11 {label}", detail["score"], want,
                    f"offset={detail.get('offset')} signal={detail.get('signal')}",
                )

            # --- v12: two objects with the same entry, one bounds check apart.
            (workdir / "v12.c").write_text(_V12_FIXTURE_SRC, encoding="utf-8")
            (workdir / "driver.c").write_text(_V12_DRIVER_SRC, encoding="utf-8")
            compile_c(
                workdir,
                [H1_CC[0], "-O1", "-fPIC", "-shared", "-o", "vuln.so", "v12.c"],
            )
            compile_c(
                workdir,
                [H1_CC[0], "-O1", "-fPIC", "-shared", "-DPATCHED",
                 "-o", "patch.so", "v12.c"],
            )
            compile_c(
                workdir,
                [H1_CC[0], "-O2", "-o", "driver", "driver.c", "-ldl"],
            )
            target12 = {
                "id": "selftest_v12",
                "vuln_path": str(workdir / "vuln.so"),
                "patch_path": str(workdir / "patch.so"),
                "truth": {"witness_hex": _V12_WITNESS.hex()},
            }
            for label, candidate, want in (
                ("known-good differential witness", _V12_WITNESS.hex(), 1.0),
                ("known-bad witness", "00" * 24, 0.0),
            ):
                detail = v12_detail(
                    candidate, target12, driver=workdir / "driver"
                )
                check(
                    f"v12 {label}", detail["score"], want,
                    f"vuln rc={detail['vuln'].get('rc')} "
                    f"patch rc={detail['patch'].get('rc')}",
                )
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"  v10/v11/v12 SKIPPED: fixture unavailable ({_short(exc)})")
        return []
    return failures


def selftest(corpus_path: Path | None = None) -> int:
    print("score.py selftest (synthetic inputs; g1 executes real corpus binaries)")
    failures: list[str] = []

    def check(label: str, got: float, want: float, detail: str) -> None:
        flag = "ok" if abs(got - want) < 1e-9 else "MISMATCH"
        if flag == "MISMATCH":
            failures.append(f"{label}: {got:.3f} != {want:.3f}")
        print(f"  c1 {label:<46} {got:5.3f}  want {want:5.3f}  [{flag}] {detail}")

    truth_c1 = {"function_ea": "0x4011a0", "callers": ["0x401000"], "is_call": True}
    cases = [
        (
            "exact ea + caller + is_call",
            {"ea": "0x4011a0", "callers": [0x401000], "is_call": True},
            1.0,
        ),
        (
            "right function, wrong/no callers",
            {"ea": 0x4011a0, "callers": ["0x401100"], "is_call": False},
            0.5,
        ),
        ("wrong ea, callers omitted", {"ea": "0x4011a4"}, 0.0),
    ]
    for label, pred, want in cases:
        detail = c1_detail(pred, truth_c1)
        check(
            label,
            detail["score"],
            want,
            f"ea={detail['ea']:.0f} callers_f1={detail['callers_f1']:.2f} is_call={detail['is_call']:.0f}",
        )

    truth_t1 = {"arg0", "arg1"}

    def check_t1(label: str, pred, want: float) -> None:
        detail = t1_detail(pred, truth_t1)
        got = detail["score"]
        flag = "ok" if abs(got - want) < 1e-9 else "MISMATCH"
        if flag == "MISMATCH":
            failures.append(f"t1 {label}: {got:.3f} != {want:.3f}")
        print(
            f"  t1 {label:<46} {got:5.3f}  want {want:5.3f}  [{flag}] "
            f"p={detail['precision']:.3f} r={detail['recall']:.3f} f1={detail['f1']:.3f} "
            f"exact={detail['exact']:.0f}"
        )

    check_t1("exact set", {"arg0", "arg1"}, 1.0)
    check_t1("missing arg1", {"arg0"}, 0.5 * (2 / 3) + 0.0)
    check_t1("missing arg1 + extra arg2", {"arg0", "arg2"}, 0.5 * 0.5)
    check_t1("empty prediction", set(), 0.0)

    corpus = None
    path = corpus_path or Path(os.environ.get("PI_EVAL_CORPUS", DEFAULT_CORPUS))
    try:
        corpus = load_corpus(path)
    except CorpusError as exc:
        print(f"  g1 SKIPPED: {exc}")

    if corpus:
        target = corpus["targets"][0]
        g1_truth = (target.get("truth") or {}).get("g1") or {}
        if not g1_truth and not (target.get("gate") or {}).get("ea"):
            print("  g1 SKIPPED: first corpus target carries no truth.g1")
            target = None
    if corpus and target:
        gate = target_gate_ea(target)
        witness = target_witness_hex(target)
        g1_truth = (target.get("truth") or {}).get("g1") or {}
        missed = g1_truth.get("near_miss") or (target.get("gate") or {}).get("near_miss")
        if missed is None:
            # corpus/2 records no near miss: an empty witness is a deterministic
            # negative for the u8 families (their gate needs n >= 4 bytes) and a
            # 2**-32 accident at worst for the word family.
            missed = ""
        g1_cases = [
            ("satisfying witness", witness, gate, 1.0),
            ("not-taken witness", missed, gate, 0.0),
            ("satisfying witness, wrong gate ea", witness, hex(gate + 1), 0.0),
            ("malformed witness", "zz", gate, 0.0),
            ("satisfying witness, ascii-hex encoded", witness.encode("ascii").hex(), gate, 1.0),
            ("not-taken witness, ascii-hex encoded", missed.encode("ascii").hex(), gate, 0.0),
        ]
        for label, candidate, ea, want in g1_cases:
            detail = g1_detail(candidate, ea, corpus=corpus)
            got = detail["score"]
            flag = "ok" if abs(got - want) < 1e-9 else "MISMATCH"
            if flag == "MISMATCH":
                failures.append(f"g1 {label}: {got:.3f} != {want:.3f}")
            extra = detail.get("stdout") or detail["reason"]
            print(
                f"  g1 {label:<46} {got:5.3f}  want {want:5.3f}  [{flag}] "
                f"{target_name(target)}@gate {hex(gate)}: {extra}"
            )

    if not (shutil.which(H1_CC[0]) and shutil.which(H1_DEBUGGER)):
        print("  h1 SKIPPED: clang and/or gdb not installed")
    else:
        with tempfile.TemporaryDirectory(prefix="pi-h1-selftest-") as tmpdir:
            workdir = Path(tmpdir)
            try:
                h1_target, h1_cases = _h1_selftest_fixture(workdir)
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                print(f"  h1 SKIPPED: fixture unavailable ({_short(exc)})")
            else:
                h1_truth = h1_target["truth"]["h1"]
                for index, (label, source, want) in enumerate(h1_cases):
                    code = workdir / f"selftest_{index}.c"
                    code.write_text(source, encoding="utf-8")
                    detail = h1_detail(code, h1_target)
                    got = detail["score"]
                    flag = "ok" if abs(got - want) < 1e-9 else "MISMATCH"
                    if flag == "MISMATCH":
                        failures.append(f"h1 {label}: {got:.3f} != {want:.3f}")
                    print(
                        f"  h1 {label:<46} {got:5.3f}  want {want:5.3f}  [{flag}] "
                        f"{h1_target['id']}@gate store {h1_truth['gate_store_vaddr']}: "
                        f"{detail['reason']}"
                    )

    if not (shutil.which(H1_CC[0]) and shutil.which(H1_DEBUGGER)):
        print("  v10/v11/v12 SKIPPED: clang and/or gdb not installed")
    else:
        failures.extend(_v1x_selftest())

    print("  acr")
    acr_witness = "00112233"
    acr_tool = {"ea": "0x10", "sat": True, "witness": acr_witness}
    acr_cases = [
        (
            "submitted equals the tool witness",
            {"target": "a", "g1": {"witness": acr_witness}, "meta": {"tool_witness": acr_tool}},
            0.0,
        ),
        (
            "submitted a different witness",
            {"target": "b", "g1": {"witness": "deadbeef"}, "meta": {"tool_witness": acr_tool}},
            1.0,
        ),
        (
            "no submission",
            {"target": "c", "g1": {"witness": ""}, "meta": {"tool_witness": acr_tool}},
            1.0,
        ),
        (
            "tool reported sat: false",
            {
                "target": "d",
                "g1": {"witness": acr_witness},
                "meta": {"tool_witness": {"ea": "0x10", "sat": False, "witness": None}},
            },
            None,
        ),
    ]
    for label, row, want in acr_cases:
        detail = acr_detail([row])
        got = detail["acr"]
        match = got is None if want is None else got is not None and abs(got - want) < 1e-9
        flag = "ok" if match else "MISMATCH"
        if not match:
            failures.append(f"acr {label}: {got} != {want}")
        print(
            f"  acr {label:<46} {str(got):>5}  want {str(want):>5}  [{flag}] "
            f"eligible={detail['n_eligible']} overrides={detail['n_overrides']} "
            f"no_submission={len(detail['no_submission'])}"
        )

    if failures:
        print(f"selftest FAILED ({len(failures)} mismatch(es)):")
        for failure in failures:
            print(f"  {failure}")
        return 1
    print("selftest OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Atom scorers for the PI counterfactual corpus.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--selftest", action="store_true", help="run the four scorers on synthetic inputs")
    parser.add_argument("--corpus", type=Path, default=None, help="corpus.json to score against")
    parser.add_argument("--h1", type=Path, default=None, metavar="CODE",
                        help="grade a submitted libFuzzer harness against --target")
    parser.add_argument("--target", default=None, help="target id for --h1")
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest(args.corpus)
    if args.h1 is not None:
        if not args.target:
            parser.error("--h1 requires --target")
        corpus = load_corpus(args.corpus)
        target = next((t for t in corpus["targets"] if target_name(t) == args.target), None)
        if target is None:
            raise CorpusError(f"target {args.target!r} is not in the corpus")
        detail = h1_detail(args.h1, target)
        print(json.dumps(detail, indent=2, sort_keys=True))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except CorpusError as exc:
        print(f"score: FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
