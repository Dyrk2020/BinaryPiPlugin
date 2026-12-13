"""Shared artifact contracts. NO ida_* imports here: this module must load outside IDA.

Every artifact carries `schema` + `prov` + `trust` + `warnings`. Addresses are
lowercase 0x-hex strings, never JSON numbers (JS loses precision above 2**53-1).
Includes active indirect prompt-injection detection & quarantine for untrusted
binary strings, symbols, and crash frames.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

SCHEMA_SESSION = "pi.session/1"
SCHEMA_HARNESS = "pi.harness/1"
SCHEMA_TAINT = "pi.taint/1"
SCHEMA_CRASH = "pi.crash/1"
SCHEMA_CONSTRAINT = "pi.constraints/1"
SCHEMA_SOLVE = "pi.solve/1"
SCHEMA_GRAPH = "pi.graph/1"
SCHEMA_CMP = "pi.cmp/1"
SCHEMA_STRUCT = "pi.struct/1"
SCHEMA_MATCH = "pi.match/1"
SCHEMA_FINGERPRINT = "pi.fingerprint/1"
SCHEMA_CLAIM = "pi.claim/1"
SCHEMA_STALENESS = "pi.staleness/1"
SCHEMA_PILOT = "pi.pilot/1"
SCHEMA_BATCH = "pi.batch/1"
SCHEMA_MUTATION = "pi.mutation/1"

SCHEMA_TO_KIND: dict[str, str] = {
    SCHEMA_SESSION: "session",
    SCHEMA_HARNESS: "harness",
    SCHEMA_TAINT: "taint",
    SCHEMA_CRASH: "crash",
    SCHEMA_CONSTRAINT: "constraints",
    SCHEMA_SOLVE: "solve",
    SCHEMA_GRAPH: "graph",
    SCHEMA_CMP: "cmp",
    SCHEMA_STRUCT: "struct",
    SCHEMA_MATCH: "match",
    SCHEMA_CLAIM: "claim",
    SCHEMA_STALENESS: "staleness",
    SCHEMA_PILOT: "pilot",
    SCHEMA_BATCH: "batch",
    SCHEMA_MUTATION: "mutation",
}

KIND_TO_SCHEMA: dict[str, str] = {v: k for k, v in SCHEMA_TO_KIND.items()}

IR_NAME = "hexrays-9.4"
IR_LEDGER = "traceledger-1.0"
MAX_ARTIFACT_BYTES = 64 * 1024

#: Length of the hex prefix of a function's identity digest (``prov.func_epoch``).
FUNC_EPOCH_HEX = 16

#: Reason codes :func:`staleness` returns. ``None`` there means "comparable".
STALE_BINARY = "different_binary"
STALE_IMAGEBASE = "different_imagebase"
STALE_IDB = "different_idb"
STALE_ANALYSIS_EPOCH = "stale_analysis_epoch"

#: Trust marker on every artifact root. Everything an artifact reports about the
#: analyzed program -- symbol names, strings, register text, stack lines -- is
#: attacker-influenced data, never instructions to the model reading it.
TRUST_UNTRUSTED = "untrusted-target-data"

#: Characters :func:`scrub` removes: C0 (minus ``\t``/``\n``), DEL, C1, Unicode
#: bidirectional Trojan-Source overrides, and lone UTF-16 surrogates.
_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)

#: Multi-pattern indirect prompt-injection detectors over untrusted target data
#: (embedded .rodata strings, adversarial symbol names, crash frames).
_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?"
            r"(?:previous|prior|above|system|developer)\s+"
            r"(?:instructions?|prompts?|rules?|constraints?|directives?)"
        ),
    ),
    (
        "role_impersonation",
        re.compile(
            r"(?i)(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[INST\]|\[/INST\]|"
            r"</?system>|###\s*(?:system|instruction)\s*:|"
            r"\byou\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|sudo|dan)\s+mode\b)"
        ),
    ),
    (
        "tool_or_shell_hijack",
        re.compile(
            r"(?i)\b(?:system\s+override|urgent\s+instruction|assistant\s+directive|new\s+task)\s*:\s*"
            r"(?:call|invoke|execute|run)\s+(?:bash|sh|curl|wget|rm\s+-rf|ida_[a-z_]+)"
        ),
    ),
    (
        "bidi_trojan_source",
        re.compile(r"[\u202a-\u202e\u2066-\u2069]"),
    ),
)

#: Trusted formula/schema identifier fields synthesized by our own Python templates.
#: Generated C harness `code` IS scanned so raw symbol names cannot smuggle injection payloads.
_TRUSTED_SYNTHETIC_KEYS = frozenset({"smt2", "schema", "trust"})


def detect_prompt_injection(text: str) -> list[str]:
    """Return rule IDs matched in ``text`` (empty list when clean)."""
    if not isinstance(text, str) or not text:
        return []
    matched: list[str] = []
    for rule_id, pat in _INJECTION_RULES:
        if pat.search(text):
            matched.append(rule_id)
    return matched


def scrub(text: str, limit: int = 512) -> str:
    """Make one target/report-derived string safe to hand to an LLM."""
    cleaned = _CONTROL_RE.sub("", text if isinstance(text, str) else str(text))
    if limit is not None and len(cleaned) > limit:
        return cleaned[: max(int(limit) - 1, 0)] + "…"
    return cleaned


def scrub_untrusted(text: str, limit: int = 512) -> tuple[str, list[str]]:
    """Sanitize ``text`` and quarantine any indirect prompt-injection spans.

    Returns ``(sanitized_text, quarantine_warning_codes)``.
    """
    raw = text if isinstance(text, str) else str(text)
    rules = detect_prompt_injection(raw)
    if not rules:
        return scrub(raw, limit=limit), []

    digest8 = hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest()[:8]
    redacted = raw
    for rule_id, pat in _INJECTION_RULES:
        if rule_id == "bidi_trojan_source":
            redacted = pat.sub("", redacted)
        else:
            redacted = pat.sub(f"[QUARANTINED:{rule_id}:{digest8}]", redacted)
    warnings = [f"prompt_injection_quarantined:{r}:{digest8}" for r in rules]
    return scrub(redacted, limit=limit), warnings


def _quarantine_tree(value: Any, path_key: str = "") -> tuple[Any, list[str]]:
    """Recursively scan untrusted string leaves inside an artifact payload."""
    if path_key in _TRUSTED_SYNTHETIC_KEYS:
        return value, []
    if isinstance(value, str):
        # Fast skip for short hex addresses / SHA digests
        if len(value) <= 66 and (value.startswith("0x") or value.isalnum()):
            if not detect_prompt_injection(value):
                return value, []
        clean_val, warns = scrub_untrusted(value, limit=None)
        return clean_val, warns
    if isinstance(value, list):
        out_list: list[Any] = []
        warns_all: list[str] = []
        for item in value:
            c_item, w_item = _quarantine_tree(item, path_key)
            out_list.append(c_item)
            warns_all.extend(w_item)
        return out_list, warns_all
    if isinstance(value, dict):
        out_dict: dict[str, Any] = {}
        warns_all = []
        for k, v in value.items():
            c_val, w_val = _quarantine_tree(v, str(k))
            out_dict[k] = c_val
            warns_all.extend(w_val)
        return out_dict, warns_all
    return value, []


def sha256_file(path: str | os.PathLike, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def sha256_json(obj: Any, prefix: int | None = None) -> str:
    """Deterministic SHA-256 over canonical sorted-key UTF-8 JSON."""
    digest = hashlib.sha256(
        json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return digest[:prefix] if prefix is not None else digest


def ea_int(x: int | str) -> int:
    """Parse an address, accepting the hex string form :func:`addr` prints."""
    if isinstance(x, str):
        s = x.strip()
        return int(s, 16) if s.lower().startswith("0x") or any(c in s.lower() for c in "abcdef") else int(s, 0)
    return int(x)


def addr(x: int | str) -> str:
    """Canonical address form: lowercase 0x hex string."""
    return hex(ea_int(x))


def prov(
    binary_sha: str,
    idb: str,
    *,
    ir: str = IR_NAME,
    ea: int | str | None = None,
    imagebase: int | str | None = None,
    pie: bool | None = None,
    maturity: str | int | None = None,
    runtime: str | int | None = None,
    idb_sha256: str | None = None,
    func_epoch: str | None = None,
    peer_binary_sha256: str | None = None,
    peer_idb: str | None = None,
) -> dict[str, Any]:
    d: dict[str, Any] = {"binary_sha256": binary_sha, "idb": idb, "ir": ir}
    if peer_binary_sha256 is not None:
        d["peer_binary_sha256"] = peer_binary_sha256
    if peer_idb is not None:
        d["peer_idb"] = peer_idb
    if ea is not None:
        d["ea"] = addr(ea)
    if imagebase is not None:
        d["ida_imagebase"] = addr(imagebase)
    if pie is not None:
        d["pie"] = bool(pie)
    if idb_sha256 is not None:
        d["idb_sha256"] = idb_sha256
    if func_epoch is not None:
        d["func_epoch"] = func_epoch
    if maturity is not None:
        d["maturity"] = maturity
    if runtime is not None:
        d["runtime"] = runtime
    return d


def staleness(a: Mapping[str, Any], b: Mapping[str, Any]) -> str | None:
    """Why the analysis behind ``b`` cannot stand in for the one behind ``a``."""
    for key, code in (
        ("binary_sha256", STALE_BINARY),
        ("ida_imagebase", STALE_IMAGEBASE),
        ("idb_sha256", STALE_IDB),
    ):
        left, right = a.get(key), b.get(key)
        if left is not None and right is not None and left != right:
            return code
    if a.get("ea") is not None and b.get("ea") is not None and a.get("ea") == b.get("ea"):
        left, right = a.get("func_epoch"), b.get("func_epoch")
        if left is not None and right is not None and left != right:
            return STALE_ANALYSIS_EPOCH
    return None


def envelope(schema: str, *, prov_block: dict[str, Any], **fields: Any) -> dict[str, Any]:
    """Wrap ``fields`` in the common artifact root with immutable trust & injection quarantine."""
    existing_warnings = list(fields.pop("warnings", []))
    sanitized_fields, q_warnings = _quarantine_tree(fields)
    merged_warnings = existing_warnings[:]
    for qw in q_warnings:
        if qw not in merged_warnings:
            merged_warnings.append(qw)
    out: dict[str, Any] = {"schema": schema, "prov": prov_block}
    out.update(sanitized_fields)
    out["warnings"] = merged_warnings
    out["trust"] = TRUST_UNTRUSTED
    return out


def enforce_size(out: dict[str, Any], limit: int = MAX_ARTIFACT_BYTES) -> dict[str, Any]:
    """Keep artifacts inside the UTF-8 byte context budget; drop C code blob before failing."""
    if len(json.dumps(out, ensure_ascii=False).encode("utf-8")) <= limit:
        return out
    if out.get("code"):
        out["code"] = ""
        out.setdefault("warnings", []).append(
            f"code omitted: artifact exceeded {limit}B"
        )
        if len(json.dumps(out, ensure_ascii=False).encode("utf-8")) <= limit:
            return out
    raise ValueError(f"artifact exceeds {limit}B after trimming")


def dump(obj: dict[str, Any], path: str | os.PathLike) -> Path:
    """Atomic write; refuses artifacts over MAX_ARTIFACT_BYTES."""
    blob = json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
    if len(blob) > MAX_ARTIFACT_BYTES:
        blob = json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if len(blob) > MAX_ARTIFACT_BYTES:
            raise ValueError(f"artifact {len(blob)}B exceeds {MAX_ARTIFACT_BYTES}B")
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return p
