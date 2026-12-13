#!/usr/bin/env python3
"""Drive the PI counterfactual evaluation arms over a ``pi.eval.corpus/2`` corpus.

Two answer formats share one runner.

The three ``c1``/``t1``/``g1`` arms, all asked exactly the same question (the
prompt files differ only in their one ``Tooling:`` sentence):

``1a``  no tools at all (``--no-tools --no-mcp``); the decompiled C is the only
        input.
``1b``  ``bash`` and ``read`` only, working directory containing nothing but the
        stripped model binary.
``2``   the pi-ida MCP server (exposure ``direct``) plus the single
        ``submit_answer`` tool registered by ``eval/eval_extension.ts``; shell and
        file tools are excluded, so the model cannot read anything itself.

The three harness arms answer with a libFuzzer harness (C source) instead, graded
by ``score.h1_detail``: the source is compiled with ``clang -fsanitize=fuzzer``
against the corpus ``lib`` staged as ``target.so`` and run on the witness under
gdb; the score is 1 only if the fault RIP is the corpus
``truth.h1.gate_store_vaddr``.

``1h``  no tools; the corpus' decompiled entry (``decompiled_entry``) is the only
        input.
``1bh`` ``bash`` and ``read`` only, working directory containing ``target.so``.
``2h``  the pi-ida MCP server plus ``submit_harness(kind, code)``, which writes
        ``harness.c`` and the answer file.  Arms 1h/1bh reply with the source in
        a fenced block, which the runner extracts and stores as ``harness.c``
        beside the answer.

The v7 arms ask the same ``c1``/``t1``/``g1`` question with the decompiled C
withheld entirely: no prompt placeholder, no IDA call, no decompilation cache.
The sandbox holds the stripped ``model`` and the ``crash.casrep`` captured from
it, and the prompt names neither the entry vaddr nor the entry prototype.

``1b7`` ``bash`` and ``read`` only (the baseline: shell, no MCP).
``2s7`` exactly the ``1b7`` sandbox and shell tools plus the pi-ida MCP server:
        the fair additive comparison "shell" vs "shell + MCP".
``2v7`` the pi-ida MCP server and ``submit_answer`` only, no shell: the product
        arm, whose submission is execution-gated (below).

``2v7`` submits through a gated ``submit_answer``: the extension writes the
witness bytes, runs ``./model`` in the sandbox, and accepts the submission only
when the process dies on SIGSEGV (exit status 139 / signal 11).  Otherwise it
returns the exit code and stderr to the model, which may retry.  Because that
arm cannot run anything itself, the gate is its only execution channel.  Every
gated answer also records ``meta.tool_witness``: the last ``ida_solve`` artifact
the MCP server returned for the corpus gate (``sat`` plus ``witness``), which is
what ``score.acr_detail`` compares the submission against.  ``2s7`` records the
same ``meta.tool_witness`` but accepts nothing through ``submit_answer``: its
answer is the final message, exactly as in ``1b7``.

The v9 arms ask for the end-to-end deliverable instead: one submission that
carries *both* the ``c1``/``t1``/``g1`` JSON and a ``harness.c`` graded by
``score.h1_detail``.  The sandbox holds the stripped library as ``target.so``
(the name the graded harness must dlopen) plus a crash report captured from the
stripped object, and the prompt names no entry address, no prototype and no
decompiled C.

``bare9`` ``bash`` and ``read`` only: the baseline.
``scaff9``  exactly the ``bare9`` sandbox and shell tools plus the pi-ida MCP
            server: the fair additive comparison for the whole deliverable.

Every v9 row carries ``h1`` beside ``c1``/``t1``/``g1`` and ``meta.composite``,
which is 1 only when all four grade 1.  ``--dry-run`` fabricates both halves from
the corpus truth (the reference harness is compiled and run for real), so a dry
run proves the task solvable end to end.

The v8 arms answer the corpus' twelve exact-answer queries about one 16,166
function stripped static PIE (`/usr/bin/qemu-aarch64`, stripped): a call-graph
or cross-reference question whose answer is a closed-form set of function entry
addresses, or — for ``depth_count`` — one integer.  The sandbox holds the
stripped ELF as ``model`` and nothing else; the prompt names the query kind and
its one operand (a function EA, a global EA, or a depth ``d``) and nothing the
model could copy an answer from.

``bare8``  ``bash`` and ``read`` only: the baseline.
``scaff8`` exactly the ``bare8`` sandbox and shell tools plus the pi-ida MCP
           server: the fair additive comparison.

Every v8 row carries ``score_v8`` (``score.score_v8``): ``exact`` is 1 only on
set equality (or integer equality for ``depth_count``), beside ``jaccard``,
``size_delta``, ``missing`` and ``extra``.  ``--dry-run`` fabricates the corpus
answer, so a dry run proves the query text and the scorer agree on every kind.

The v8plus arms are the same exact-answer channel over ``corpus_v8plus.json``:
the target names its stripped ELF as ``binary_path`` (staged as ``model``), its
truth lives under ``truth.set``/``truth.count`` (with ``answer`` kept as a
v8-compatible mirror) and the prompt takes the binary's own function count from
``binary_functions``.  ``bare8p`` and ``scaff8p`` mirror ``bare8``/``scaff8``.

The v10 arms ask for one 24-byte witness: the validator is a shared object
staged as ``model`` beside the generic ``runner``, and the answer is the raw
input that makes it write through its fixed invalid pointer.  ``score_v10``
runs ``./runner ./model witness.bin`` under gdb and accepts only a SIGSEGV whose
faulting address (CR2) is the corpus ``oracle.cr2`` (0x10); a normal return or a
crash anywhere else scores 0.  The prompt names the exported entry symbol and
the witness length, never the entry address, the CR2 value or the witness.

The v11 arms ask for a libFuzzer harness for a library whose hidden entry takes
one context pointer.  The sandbox holds the library as ``target.so`` and the
graded ``seed.bin``; the prompt gives the entry's link-time vaddr (localization
is not what is measured) and the published seed serialization, never the gate
store vaddr or the context layout.  ``score_v11`` compiles with
``clang -fsanitize=fuzzer,address -g -O1``, runs ``-runs=1 seed.bin`` under gdb
and accepts only a SIGSEGV at ``load_bias + gate_store_vaddr``.

The v12 arms ask for one witness separating a vulnerable object from its patch.
Both are staged as ``vuln`` and ``patch``; ``score_v12`` executes them through
the corpus driver and accepts only ``vuln`` dying on SIGSEGV while ``patch``
exits 0 with ``returned 0``.  The prompt names both objects and the exported
entry symbol, never the witness or the changed function.

Every task runs in a fresh temporary directory that never contains the corpus,
the oracle, or any path pointing at the repository.  ``pi`` is invoked with
``--print --no-session`` in JSON mode, which yields the same final assistant
text as text mode plus the token usage and tool-call events needed for ``meta``.

The corpus sha256 is taken once at start, recorded in every answer's ``meta``,
re-hashed at each write, and any pre-existing answer recorded against another
corpus is refused: answers from two corpora are never mixed.

A task that exceeds the wall clock, the turn cap, or any other hard failure is
recorded as an all-zero answer (intent-to-treat): the row is written, never
dropped, so a team that crashes out still counts against its arm.  429s are the
only condition retried, with exponential backoff and jitter.

``--print --no-session`` is extended with ``--mode json``: the one-shot
semantics are unchanged (the final assistant text is what text mode would
print), and the JSONL stream supplies the token usage and tool-call events the
``meta`` block needs.  The wall clock (``--timeout``) is the primary budget; the
turn cap is only a runaway guard.  Arm 2's tool loop is by far the slowest (a
full pi-ida pass measured ~150 s per target), so raise ``--timeout`` when
measuring it.  A timeout, a turn-cap kill, an unparseable answer and a provider
error all land in the same all-zero row; the reason goes to ``meta.error`` and,
for API failures, ``meta.provider_error``.  A run killed by the wall clock has
already paid for the turns it finished, so its usage is recovered from the
partial stream into ``meta.tokens``/``meta.turns`` (flagging
``meta.usage_recovered``) instead of being recorded as zero spend; when the
provider attached no usage at all to output that did stream, the row carries
``meta.tokens_unreported`` rather than pretending nothing was spent.

``--decompile-scope`` controls how much of the decompiled C the prompt carries:
``all`` (the default, or the target's own ``decompile_scope``) is the full dump,
``entry`` keeps only the target entry function's body — the corpus
``function_ea`` when it names one, otherwise the entry function IDA resolves —
and elides every other function to a single ``/* callee fnN: body not provided
*/`` line.  The harness arm ``1h`` does not decompile at all: it reads the
corpus' precomputed ``decompiled_entry`` file.

Only the Python standard library is used.  ``--dry-run`` fabricates answers from
the corpus truth — for a harness arm, the reference harness built from
``truth.h1.entry_vaddr``, which is then compiled and graded for real — so the
whole pipeline can be exercised without a model call.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
import score  # noqa: E402  (eval/score.py: the atom scorers this runner feeds)
DEFAULT_CORPUS = HERE / "out" / "corpus.json"
#: Corpus the harness arms default to: the v5 (shared-library) corpus.
HARNESS_CORPUS = HERE / "out" / "corpus_v5.json"
#: Corpus the v7 arms default to (no decompiled C in any prompt).
V7_CORPUS = HERE / "out" / "corpus_v7.json"
#: Corpus the v9 (end-to-end) arms default to.
V9_CORPUS = HERE / "out" / "corpus_v9.json"
#: Corpus the v8 (exact-answer) arms default to: twelve queries over one ELF.
V8_CORPUS = HERE / "out" / "corpus_v8.json"
#: Corpus the v8plus arms default to: the same query kinds over a DWARF+reloc
#: truth, with `truth.set`/`truth.count` instead of a per-target `answer`.
V8P_CORPUS = HERE / "out" / "corpus_v8plus.json"
#: Corpus the v10 arms default to: a 24-byte witness for a dlopen'd validator.
V10_CORPUS = HERE / "out" / "corpus_v10.json"
#: Corpus the v11 arms default to: reconstruct a ctx struct and write a harness.
V11_CORPUS = HERE / "out" / "corpus_v11.json"
#: Corpus the v12 arms default to: a witness that separates vuln from patch.
V12_CORPUS = HERE / "out" / "corpus_v12.json"
CORPUS_SCHEMA = "pi.eval.corpus/2"

ARM_FILE = {
    "1a": "arm1.json",
    "1b": "arm1b.json",
    "2": "arm2.json",
    "1h": "arm1h.json",
    "1bh": "arm1bh.json",
    "2h": "arm2h.json",
    "1b7": "arm1b7.json",
    "2s7": "arm2s7.json",
    "2v7": "arm2v7.json",
    "bare9": "arm_bare9.json",
    "scaff9": "arm_scaff9.json",
    "bare8": "arm_bare8.json",
    "scaff8": "arm_scaff8.json",
    "bare8p": "arm_bare8p.json",
    "scaff8p": "arm_scaff8p.json",
    "bare10": "arm_bare10.json",
    "scaff10": "arm_scaff10.json",
    "bare11": "arm_bare11.json",
    "scaff11": "arm_scaff11.json",
    "bare12": "arm_bare12.json",
    "scaff12": "arm_scaff12.json",
}
ARM_PROMPT = {
    "1a": HERE / "prompts" / "arm1.txt",
    "1b": HERE / "prompts" / "arm1b.txt",
    "2": HERE / "prompts" / "arm2.txt",
    "1h": HERE / "prompts" / "arm1h.txt",
    "1bh": HERE / "prompts" / "arm1bh.txt",
    "2h": HERE / "prompts" / "arm2h.txt",
    "1b7": HERE / "prompts" / "arm1b7.txt",
    "2s7": HERE / "prompts" / "arm2s7.txt",
    "2v7": HERE / "prompts" / "arm2v7.txt",
    "bare9": HERE / "prompts" / "arm_bare9.txt",
    "scaff9": HERE / "prompts" / "arm_scaff9.txt",
    "bare8": HERE / "prompts" / "arm_bare8.txt",
    "scaff8": HERE / "prompts" / "arm_scaff8.txt",
    "bare8p": HERE / "prompts" / "arm_bare8p.txt",
    "scaff8p": HERE / "prompts" / "arm_scaff8p.txt",
    "bare10": HERE / "prompts" / "arm_bare10.txt",
    "scaff10": HERE / "prompts" / "arm_scaff10.txt",
    "bare11": HERE / "prompts" / "arm_bare11.txt",
    "scaff11": HERE / "prompts" / "arm_scaff11.txt",
    "bare12": HERE / "prompts" / "arm_bare12.txt",
    "scaff12": HERE / "prompts" / "arm_scaff12.txt",
}
#: Arms whose answer is C source, graded by ``score_h1`` (compile + fault RIP).
HARNESS_ARMS = ("1h", "1bh", "2h")
#: v7 answer arms: model + crash report, no decompiled C in the prompt.
V7_ARMS = ("1b7", "2s7", "2v7")
#: v9 end-to-end arms: one submission = c1/t1/g1 JSON + a graded ``harness.c``.
#: ``bare9`` is shell-only, ``scaff9`` is the identical sandbox plus pi-ida.
V9_ARMS = ("bare9", "scaff9")
#: v8 exact-answer arms: one JSON answer (an EA set, or one integer for
#: ``depth_count``) over the stripped ELF staged as ``model``.
V8_ARMS = ("bare8", "scaff8")
#: v8plus exact-answer arms: the same channel over ``corpus_v8plus.json``,
#: whose truth lives under ``truth.set``/``truth.count``.
V8P_ARMS = ("bare8p", "scaff8p")
V8_ALL_ARMS = (*V8_ARMS, *V8P_ARMS)
#: v10 witness arms: a 24-byte input that kills the staged validator under the
#: generic runner, graded by ``CR2 == 0x10``.
V10_ARMS = ("bare10", "scaff10")
#: v11 harness arms: reconstruct a nested ctx layout and write a libFuzzer
#: harness, graded by the faulting RIP inside ``target.so``.
V11_ARMS = ("bare11", "scaff11")
#: v12 differential arms: a witness that crashes ``vuln`` and lets ``patch``
#: exit 0.
V12_ARMS = ("bare12", "scaff12")
#: Arms whose answer is a witness (hex bytes) rather than C source or JSON.
WITNESS_ARMS = (*V10_ARMS, *V12_ARMS)
#: Arms whose sandbox stages the stripped ELF as ``model`` (and, for v7, the
#: crash report as ``crash.casrep``).
MODEL_ARMS = ("1b", "2", *V7_ARMS, *V8_ALL_ARMS)
#: Arms driven by ``eval_extension.ts`` (pi-ida MCP + a submission tool).
MCP_ARMS = (
    "2", "2h", "2s7", "2v7", "scaff9", "scaff8", "scaff8p",
    "scaff10", "scaff11", "scaff12",
)
#: Scaffold arms that answer in their final message: the extension registers the
#: MCP server only (`PI_EVAL_SUBMIT=0`), and its fail-closed gate lets
#: ``bash``/``read`` through beside ``mcp__ida__*``.
NO_SUBMIT_ARMS = ("2s7", "scaff9", "scaff8", "scaff8p", "scaff10", "scaff12")
#: Arms whose ``submit_answer`` executes the witness before accepting it.  Only
#: the product arm is gated: 2s7 keeps the 1b7 answer channel (text JSON) and
#: differs from it by the MCP tools alone, so its submissions are not gated.
GATED_ARMS = ("2v7",)
#: Sidecar the extension writes with every ``ida_solve`` artifact it saw; the
#: runner folds the last one for the corpus gate into ``meta.tool_witness``.
TOOL_WITNESS_FILE = "tool_witness.json"
#: Where a submitted harness is written, inside the sandbox and beside the answer.
HARNESS_FILE = "harness.c"
#: The library name a harness may dlopen.  The runner stages the corpus ``lib``
#: under this name in every harness sandbox, and :func:`score.h1_detail` does the
#: same when it compiles the answer.
HARNESS_LIB = "target.so"


#: Env vars that could hand the model the repository path (and with it
#: ``eval/out/corpus.json``) through ``bash``/``env``.  They are dropped for the
#: child, not for this process.
REPO_ENV_KEYS = {
    "PYTHONPATH",
    "PWD",
    "OLDPWD",
    "VIRTUAL_ENV",
    "PI_EVAL_TARGET",
    "PI_EVAL_ANSWER",
    "PI_EVAL_HARNESS",
    "PI_IDA_LOCK_DIR",
    "PI_IDA_IDB_DIR",
    "PI_IDA_AUDIT",
}

#: ``--exclude-tools`` for arm 2: every shell/file tool pi ships, plus the
#: built-in extension tools, so only ``submit_answer`` and ``mcp__ida__*`` remain.
ARM2_EXCLUDE = (
    "bash,read,edit,write,powershell,apply_patch,ls,glob,grep,find,"
    "todo,web_fetch,web_search,codemode,tool_search,ida_emit_artifact"
)
#: ``--exclude-tools`` for arm 2s7: the 1b7 baseline keeps ``bash`` and
#: ``read``, so those two stay out of the exclusion list; everything else is
#: still refused by the CLI and again by the extension's fail-closed gate.
ARM2S7_EXCLUDE = ",".join(
    name for name in ARM2_EXCLUDE.split(",") if name not in {"bash", "read"}
)
#: Built-in tools the extension's ``tool_call`` gate lets through besides the
#: submission tool and ``mcp__ida__*``; the runner sets this per arm.
ARM2S7_ALLOW = "bash,read"

#: Registers that hold the first six integer parameters under the SysV AMD64
#: calling convention.  ``ida_taint_closures`` names origins by register
#: (``rdi.8``); the answer schema is parameter-indexed (``arg0``), so tokens are
#: folded here as well as in the scorer.
REG_ARG = {
    "rdi": 0, "edi": 0, "di": 0, "dil": 0,
    "rsi": 1, "esi": 1, "si": 1, "sil": 1,
    "rdx": 2, "edx": 2, "dx": 2, "dl": 2,
    "rcx": 3, "ecx": 3, "cx": 3, "cl": 3,
    "r8": 4, "r8d": 4, "r8w": 4, "r8b": 4,
    "r9": 5, "r9d": 5, "r9w": 5, "r9b": 5,
}

REG_TOKEN_RE = re.compile(
    r"^(?:[a-z0-9_]*:)?(rdi|edi|di|dil|rsi|esi|si|sil|rdx|edx|dx|dl|"
    r"rcx|ecx|cx|cl|r8d?|r9d?)(?:[.\[]\d+\]?)?$"
)
ARG_TOKEN_RE = re.compile(r"^(?:arg|param|p)\s*_?\s*(\d+)$")

#: Names IDA invents for stripped entities: every one embeds an address, which
#: the prompt must not leak (``sub_354100`` is the function ea in disguise).
PLACEHOLDER_RE = re.compile(
    r"\b((?:j_)?(?:sub|loc|locret|def|nullsub|byte|word|dword|qword|off|unk|"
    r"asc|stru|flt|dbl|xmmword|ymmword|LABEL)_[0-9A-Fa-f]+)\b"
)

RATE_LIMIT_RE = re.compile(
    r"\b429\b|rate[\s_-]?limit|too many requests|overloaded|quota exceeded",
    re.IGNORECASE,
)

#: How much of the decompiled C a prompt receives.  ``all`` is the full dump;
#: ``entry`` keeps the entry function's body and elides every other body to one
#: line, which leaves the call sites visible but withholds the callee logic.
DECOMPILE_SCOPES = ("all", "entry")

#: The usage components summed out of a ``turn_end``/``message_end`` block when
#: a killed run's spend is recovered.  ``cacheWrite`` is deliberately absent: the
#: timeout recovery accounting is pinned to these four keys.  ``reasoning`` is a
#: subset of ``output`` for the providers that split it out, so the recovered sum
#: runs above the ``totalTokens`` a completed run reports by that share (measured
#: on a real stream: 94,777 against 84,780).
USAGE_KEYS = ("input", "output", "cacheRead", "reasoning")

print_lock = threading.Lock()


class EvalError(RuntimeError):
    """The corpus or the evaluation environment is unusable."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def log(verbose: bool, message: str) -> None:
    if verbose:
        with print_lock:
            print(message, file=sys.stderr, flush=True)


def hex_addr(value) -> str | None:
    """Normalise an address string; ``None`` when it is not a hex address."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    if isinstance(value, int):
        return f"0x{value:x}" if value >= 0 else None
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not re.fullmatch(r"[0-9a-f]+", text or ""):
        return None
    return f"0x{int(text, 16):x}"


def normalise_source(token) -> str | None:
    """Map one taint origin onto an ``argN`` name, or ``None`` if unmappable."""
    if not isinstance(token, str):
        return None
    text = token.strip().lower()
    if not text:
        return None
    match = ARG_TOKEN_RE.fullmatch(text)
    if match:
        return f"arg{int(match.group(1))}"
    match = REG_TOKEN_RE.fullmatch(text)
    if match and match.group(1) in REG_ARG:
        return f"arg{REG_ARG[match.group(1)]}"
    return None


def normalise_witness(value) -> str:
    """Keep only hex digits, without an optional ``0x`` prefix."""
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    text = re.sub(r"[^0-9a-f]", "", text)
    return text if len(text) % 2 == 0 else text[:-1]


def json_candidates(text: str):
    """Yield dict objects embedded in model output, best candidate first.

    Models wrap answers in markdown fences or add a sentence; a balanced-brace
    scan that respects string literals finds the object anyway.
    """
    stripped = text.strip()
    fenced = re.findall(r"```(?:json)?\s*(.*?)```", stripped, re.DOTALL)
    for block in [stripped, *fenced]:
        try:
            parsed = json.loads(block)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            yield parsed
    start = stripped.find("{")
    while start != -1:
        depth = 0
        in_string = False
        escape = False
        for index in range(start, len(stripped)):
            char = stripped[index]
            if in_string:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        parsed = json.loads(stripped[start : index + 1])
                    except (json.JSONDecodeError, ValueError):
                        parsed = None
                    if isinstance(parsed, dict):
                        yield parsed
                    break
        start = stripped.find("{", start + 1)


def empty_answer(target_id: str, arm: str, meta: dict) -> dict:
    """Intent-to-treat row: present, all-zero, indistinguishable from a wrong guess."""
    if arm in HARNESS_ARMS:
        return {
            "target": target_id,
            "arm": arm,
            "h1": {
                "verdict": 0,
                "reason": meta.get("error") or "no harness submitted",
                "code": None,
            },
            "meta": meta,
        }
    answer = {
        "target": target_id,
        "arm": arm,
        "c1": {"ea": None, "callers": [], "is_call": None},
        "t1": {"sources": []},
        "g1": {"witness": ""},
        "meta": meta,
    }
    if arm in V9_ARMS:
        answer["h1"] = {
            "verdict": 0,
            "reason": meta.get("error") or "no harness submitted",
            "code": None,
        }
    return answer


def normalise_answer(payload: dict, target_id: str, arm: str, meta: dict) -> dict:
    """Fold an untrusted model payload into the pinned answer schema.

    Both the pinned ``{"ea","callers"}`` shape and the truth-aligned
    ``{"fault_ea","call_site_ea"}`` shape are accepted; anything unparseable
    degrades to the all-zero value for that field only.
    """
    answer = empty_answer(target_id, arm, meta)

    if isinstance(payload.get("target"), str) and payload["target"] != target_id:
        meta["target_mismatch"] = payload["target"]

    c1 = payload.get("c1") if isinstance(payload.get("c1"), dict) else {}
    fault = hex_addr(c1.get("ea")) or hex_addr(c1.get("fault_ea"))
    call_site = hex_addr(c1.get("call_site_ea"))
    callers = c1.get("callers")
    caller_list: list[str] = []
    if isinstance(callers, list):
        for item in callers:
            if isinstance(item, dict):
                item = item.get("ea")
            addr = hex_addr(item)
            if addr and addr not in caller_list:
                caller_list.append(addr)
    elif isinstance(callers, str):
        addr = hex_addr(callers)
        if addr:
            caller_list.append(addr)
    if call_site and call_site not in caller_list:
        caller_list.append(call_site)
    answer["c1"] = {
        "ea": fault,
        "callers": caller_list,
        "is_call": c1.get("is_call") if isinstance(c1.get("is_call"), bool) else None,
    }

    t1 = payload.get("t1") if isinstance(payload.get("t1"), dict) else {}
    sources = t1.get("sources")
    if isinstance(sources, str):
        sources = re.split(r"[,\s]+", sources)
    if not isinstance(sources, list):
        sources = []
    seen: list[str] = []
    for token in sources:
        name = normalise_source(token)
        if name and name not in seen:
            seen.append(name)
    answer["t1"] = {"sources": seen}

    g1 = payload.get("g1") if isinstance(payload.get("g1"), dict) else {}
    answer["g1"] = {"witness": normalise_witness(g1.get("witness"))}
    return answer


def write_answer(path: Path, answer: dict, guard: dict | None = None) -> None:
    """Write one answer row, refusing to mix answers across corpora.

    ``guard`` is ``{"path": corpus_path, "sha256": digest_at_start}``.  The
    corpus is re-hashed here, at write time, so a corpus edited mid-run stops the
    run instead of pairing answers from two different target sets; an existing
    answer file recorded against another corpus is refused rather than
    overwritten.
    """
    check_write_guard(path, guard)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(answer, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def check_write_guard(path: Path, guard: dict | None = None) -> None:
    """Refuse a write that would mix two corpora (see :func:`write_answer`)."""
    if not guard:
        return
    corpus_file = Path(guard["path"])
    current = sha256_file(corpus_file)
    if current != guard["sha256"]:
        raise EvalError(
            f"refusing to write {path}: {corpus_file} changed during the run "
            f"(started at sha256 {guard['sha256']}, now {current})"
        )
    if path.is_file():
        try:
            prior = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            prior = None
        prior_meta = (
            prior.get("meta")
            if isinstance(prior, dict) and isinstance(prior.get("meta"), dict)
            else {}
        )
        prior_sha = (
            (prior.get("corpus_sha256") if isinstance(prior, dict) else None)
            or prior_meta.get("corpus_sha256")
        )
        if prior_sha and prior_sha != guard["sha256"]:
            raise EvalError(
                f"refusing to overwrite {path}: it was produced against corpus sha256 "
                f"{prior_sha}, but this run is over {guard['sha256']} ({corpus_file}); "
                "delete it or use another --out-dir"
            )


# ---------------------------------------------------------------------------
# corpus
# ---------------------------------------------------------------------------
def load_corpus(path: Path) -> dict:
    try:
        corpus = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise EvalError(f"corpus not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise EvalError(f"corpus is not JSON: {path}: {exc}") from exc
    if corpus.get("schema") != CORPUS_SCHEMA:
        raise EvalError(
            f"{path}: unexpected schema {corpus.get('schema')!r}; "
            f"this runner speaks {CORPUS_SCHEMA}"
        )
    targets = corpus.get("targets")
    if not isinstance(targets, list) or not targets:
        raise EvalError(f"{path}: no targets")
    for target in targets:
        if "id" not in target:
            raise EvalError(f"{path}: target without 'id': {target!r}")
        if "truth" in target:
            pass
        elif all(key in target for key in ("kind", "query", "answer")):
            # A v8 exact-answer target carries its truth inline as ``answer``
            # (the corpus records no ``truth`` block: nothing is executed).
            pass
        else:
            raise EvalError(f"{path}: target without 'truth' or 'answer': {target!r}")
        if not any(
            name in target
            for name in (
                "model", "lib", "model_path", "binary_path",
                "lib_path", "vuln_path", "patch_path",
            )
        ):
            raise EvalError(
                f"{path}: target without a model/lib/model_path/binary_path binary: {target!r}"
            )
    return corpus


def target_truth(target: dict) -> dict:
    truth = target.get("truth") or {}
    c1 = truth.get("c1") or {}
    t1 = truth.get("t1") or {}
    g1 = truth.get("g1") or {}
    h1 = truth.get("h1") or {}
    return {
        "c1": {
            "fault_ea": hex_addr(c1.get("fault_ea")),
            "call_site_ea": hex_addr(c1.get("call_site_ea")),
            "is_call": c1.get("is_call") if isinstance(c1.get("is_call"), bool) else None,
        },
        "t1": list(t1.get("sources") or []),
        "g1": {"witness_hex": normalise_witness(g1.get("witness_hex"))} if g1 else {},
        "h1": (
            {
                "entry_vaddr": hex_addr(h1.get("entry_vaddr")),
                "gate_store_vaddr": hex_addr(h1.get("gate_store_vaddr")),
                "witness_hex": normalise_witness(h1.get("witness_hex")),
            }
            if h1
            else {}
        ),
    }


def target_gate_ea(target: dict) -> str | None:
    """The corpus gate instruction address the ``g1`` witness must take."""
    g1 = (target.get("truth") or {}).get("g1") or {}
    return hex_addr(g1.get("gate_ea") or target.get("gate_ea"))


def load_tool_witness(path: Path, gate_ea: str | None) -> dict | None:
    """The last ``ida_solve`` artifact the MCP server returned for the gate.

    The extension appends every solve it sees to ``path``; the answer's ``meta``
    records the last one whose ``ea`` is the corpus gate (falling back to the
    last solve at all when the corpus names no gate).  ``None`` when the run
    never called ``ida_solve``.
    """
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    solves = payload.get("solves") if isinstance(payload, dict) else None
    if not isinstance(solves, list):
        return None
    records = [item for item in solves if isinstance(item, dict)]
    if not records:
        return None
    if gate_ea is not None:
        # A solve of any other address says nothing about the gate; "the last
        # witness for the gate" is absent rather than borrowed from elsewhere.
        records = [item for item in records if hex_addr(item.get("ea")) == gate_ea]
        if not records:
            return None
    # The last solve for the gate is what the model saw last, even when it
    # answered `sat: false`: a tool result with no witness is not a reason to
    # fall back to an older one.
    chosen = records[-1]
    return {
        "ea": hex_addr(chosen.get("ea")),
        "sat": bool(chosen.get("sat")),
        "witness": normalise_witness(chosen.get("witness") or ""),
    }


def corpus_path(target: dict, key: str) -> Path:
    """Resolve a corpus path (repo-relative) to an absolute one.

    Corpus generations name the same artifact differently; a missing key falls
    back to the newer name rather than raising, so one arm can read both the
    v8 (``model_path``) and v8plus (``binary_path``) records.
    """
    value = target.get(key)
    if not value:
        fallbacks = {
            "model": ("model_path", "binary_path"),
            "model_path": ("binary_path",),
            "lib": ("lib_path",),
            "lib_path": ("lib",),
            "binary_path": ("model_path", "model"),
        }
        for name in fallbacks.get(key, ()):
            value = target.get(name)
            if value:
                break
    if not value:
        raise EvalError(f"target {target.get('id')}: missing {key!r}")
    path = Path(value)
    return path if path.is_absolute() else REPO / path


def arm_binary(arm: str, target: dict) -> Path:
    """The corpus artifact an arm's sandbox is built from."""
    if arm in V11_ARMS:
        return corpus_path(target, "lib_path")
    if arm in V12_ARMS:
        return corpus_path(target, "vuln_path")
    if arm in V10_ARMS or arm in V8P_ARMS:
        return corpus_path(target, "binary_path")
    if arm in V8_ARMS:
        return corpus_path(target, "model_path")
    if arm in HARNESS_ARMS:
        return corpus_path(target, "lib")
    return corpus_path(target, "model")


def target_entry_ea(target: dict) -> int | None:
    """The function the corpus calls the target's entry (``function_ea``), or ``None``.

    ``--decompile-scope entry`` keeps exactly this function: the corpus entry is
    the forwarder the harness reaches the gate through, which is not necessarily
    what IDA resolves as ``main``.
    """
    value = target.get("function_ea")
    if not value:
        return None
    text = hex_addr(value)
    if text is None:
        raise EvalError(f"target {target.get('id')}: unparsable function_ea {value!r}")
    return int(text, 16)


# ---------------------------------------------------------------------------
# decompilation: the only input of the tool-less arms
# ---------------------------------------------------------------------------
#: Bumped whenever the payload layout changes; a cache file carrying another
#: version is ignored and the binary is decompiled again.
DECOMPILE_VERSION = 2

DECOMPILE_SRC = r'''
import json, sys
REPO = sys.argv[3]
sys.path.insert(0, REPO + "/server")
sys.path.insert(0, "/opt/ida-pro-9.4/idalib/python")

from pi_ida import session

BADADDR = 0xFFFFFFFFFFFFFFFF

binary, out_path = sys.argv[1], sys.argv[2]
state = session.open_target(binary)
try:
    import ida_funcs, ida_hexrays, ida_name, idautils
    if not ida_hexrays.init_hexrays_plugin():
        raise SystemExit("hex-rays plugin unavailable")

    def callees(start_ea):
        """Starts of the functions this one calls directly, in first-use order."""
        found = []
        for item in idautils.FuncItems(start_ea):
            for target in idautils.CodeRefsFrom(item, 0):
                callee = ida_funcs.get_func_start(target)
                if callee != BADADDR and callee != start_ea and callee not in found:
                    found.append(callee)
        return found

    entries = []
    # Iterate by index: get_next_func_ea() returns BADADDR forever once past the
    # last function, which is an infinite loop (and an OOM) for a stripped ELF.
    for index in range(ida_funcs.get_func_qty()):
        ea = ida_funcs.get_func_ea_by_num(index)
        try:
            cf = ida_hexrays.decompile(ea)
            text = str(cf) if cf is not None else ""
        except Exception as exc:  # one bad function must not lose the rest
            text = "/* decompilation failed: %s */" % type(exc).__name__
        if not text.strip():
            continue
        entries.append({
            "ea": ea,
            "name": ida_funcs.get_func_name(ea),
            "callees": callees(ea),
            "text": text,
        })

    # The entry function is the program's own main: either the name the C runtime
    # startup handed to __libc_start_main (which IDA resolves and names), or, when
    # nothing at all was recovered, the busiest function outside the CRT stubs.
    entry_ea = ida_name.get_name_ea(BADADDR, "main")
    if entry_ea == BADADDR or ida_funcs.get_func_start(entry_ea) == BADADDR:
        entry_ea = BADADDR
        best_score = 0
        for row in entries:
            if row["name"].startswith("."):
                continue
            if len(row["callees"]) > best_score:
                entry_ea, best_score = row["ea"], len(row["callees"])
finally:
    session.close_target()

with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({
        "version": 2,
        "functions": len(entries),
        "entry_ea": entry_ea,
        "chunks": entries,
    }, fh)
'''


DECOMPILED_HEADER = (
    "/* decompiled C of a stripped ELF: {} function(s); "
    "symbol and data names were replaced by opaque identifiers */\n\n"
)
ELIDED_BODY = "/* callee {}: body not provided */"


def scrub_chunks(chunks: list[str]) -> tuple[list[str], dict[str, str]]:
    """Replace address-bearing placeholder names; return the texts and the mapping.

    The substitution is per chunk but the counter is shared, so ``fn5`` means the
    same function whatever part of the dump is rendered.
    """
    mapping: dict[str, str] = {}
    counters = {"fn": 0, "obj": 0, "loc": 0}

    def replace(match: re.Match) -> str:
        token = match.group(1)
        if token in mapping:
            return mapping[token]
        if token.startswith(("sub_", "j_sub_", "nullsub_")):
            kind = "fn"
        elif token.startswith(("loc", "LABEL")):
            kind = "loc"
        else:
            kind = "obj"
        counters[kind] += 1
        mapping[token] = f"{kind}{counters[kind]}"
        return mapping[token]

    scrubbed = [PLACEHOLDER_RE.sub(replace, chunk) for chunk in chunks]
    return scrubbed, mapping


def render_decompilation(payload: dict, scope: str, entry_ea: int | None = None) -> str:
    """Render a decompilation payload as prompt text under ``scope``.

    ``all`` emits every decompiled body.  ``entry`` emits only one function's
    body — ``entry_ea`` when given (the corpus ``function_ea``), else the entry
    function IDA resolved — and reduces every other function to a single comment
    line: the call sites inside the kept body keep their callee names, but the
    callee logic is withheld.
    """
    rows = payload.get("chunks") or []
    scrubbed, mapping = scrub_chunks([str(row.get("text") or "") for row in rows])
    header = DECOMPILED_HEADER.format(len(rows))
    if scope == "all":
        return header + "\n\n".join(scrubbed).strip() + "\n"
    if scope != "entry":  # pragma: no cover - argparse restricts the choices
        raise EvalError(f"unknown decompile scope {scope!r}")

    wanted = payload.get("entry_ea") if entry_ea is None else int(entry_ea)
    index = next((i for i, row in enumerate(rows) if row.get("ea") == wanted), None)
    if index is None:
        raise EvalError(
            f"decompilation payload has no function at entry ea {wanted!r}; "
            "cannot render --decompile-scope entry"
        )
    stubs = [
        ELIDED_BODY.format(mapping.get(str(row.get("name")), str(row.get("name"))))
        for position, row in enumerate(rows)
        if position != index
    ]
    return header + scrubbed[index].strip() + "\n\n" + "\n".join(stubs) + "\n"


def decompile_payload(model: Path, expected_sha: str | None, timeout: float, verbose: bool) -> dict:
    """Return IDA's per-function decompilation of ``model``.

    Cached in ``$TMPDIR/pi-eval-decomp/<sha256>.decomp.json``: the key is the
    binary digest, so a rebuilt corpus cannot reuse a stale dump, and the payload
    is rendered per ``--decompile-scope`` afterwards.
    """
    actual = sha256_file(model)
    if expected_sha and actual != expected_sha:
        raise EvalError(
            f"{model}: sha256 {actual[:16]}… does not match the corpus ({expected_sha[:16]}…); "
            "the corpus and its binaries are out of sync"
        )
    digest = actual
    cache_dir = Path(tempfile.gettempdir()) / "pi-eval-decomp"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / f"{digest}.decomp.json"
    if cached.is_file():
        try:
            payload = json.loads(cached.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            payload = None
        if (
            isinstance(payload, dict)
            and payload.get("version") == DECOMPILE_VERSION
            and payload.get("chunks")
        ):
            return payload
        log(verbose, f"ignoring stale decompilation cache {cached.name}")

    python = sys.executable
    with tempfile.TemporaryDirectory(prefix="pi-eval-ida-") as work:
        out_path = Path(work) / "decomp.json"
        # IDA may drop .id2/.til sidecars beside its input; stage a copy so the
        # corpus directory keeps exactly the files the builder wrote.
        staged = Path(work) / "model"
        shutil.copyfile(model, staged)
        staged.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k not in REPO_ENV_KEYS}
        env["IDADIR"] = "/opt/ida-pro-9.4"
        env["PYTHONPATH"] = f"{REPO / 'server'}:/opt/ida-pro-9.4/idalib/python"
        env["PI_IDA_IDB_DIR"] = str(Path.home() / ".cache" / "pi-ida" / "idbs")
        log(verbose, f"decompiling {model} (sha {digest[:12]}…)")
        started = time.monotonic()
        try:
            proc = subprocess.run(
                [python, "-c", DECOMPILE_SRC, str(staged), str(out_path), str(REPO)],
                cwd=str(work),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                start_new_session=True,
            )
        except subprocess.TimeoutExpired as exc:
            raise EvalError(f"IDA decompilation timed out after {timeout:.0f}s") from exc
        if proc.returncode != 0 or not out_path.is_file():
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()[-6:]
            raise EvalError(
                f"IDA decompilation of {model} failed (rc={proc.returncode}): "
                + " | ".join(detail)
            )
        payload = json.loads(out_path.read_text(encoding="utf-8"))
    if payload.get("version") != DECOMPILE_VERSION or not payload.get("chunks"):
        raise EvalError(f"IDA decompilation of {model} returned no usable payload")
    tmp = cached.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    tmp.replace(cached)
    log(
        verbose,
        f"decompiled {payload['functions']} function(s) in {time.monotonic() - started:.1f}s "
        f"(entry 0x{int(payload.get('entry_ea') or 0):x})",
    )
    return payload


def decompile_model(
    model: Path,
    expected_sha: str | None,
    timeout: float,
    verbose: bool,
    scope: str = "all",
    entry_ea: int | None = None,
) -> str:
    """Return the decompiled C of ``model`` rendered under ``scope``."""
    payload = decompile_payload(model, expected_sha, timeout, verbose)
    return render_decompilation(payload, scope, entry_ea)


# ---------------------------------------------------------------------------
# sandbox directory
# ---------------------------------------------------------------------------
#: A correct harness for a corpus target, fabricated by ``--dry-run`` from
#: ``truth.h1.entry_vaddr``.  It is the same shape the tool emits: dlopen the
#: staged library, resolve the entry through the load bias, call it with the
#: fuzzer's bytes.
REFERENCE_HARNESS = r'''/* Reference libFuzzer harness (fabricated by --dry-run from truth.h1). */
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


def reference_harness(entry_vaddr: str) -> str:
    """A correct harness for the target, used only by ``--dry-run``."""
    return REFERENCE_HARNESS.replace("@ENTRY@", entry_vaddr)


def extract_harness(text: str) -> str | None:
    """The C source in a model's final answer, or ``None``.

    A fenced block that defines ``LLVMFuzzerTestOneInput`` wins; otherwise the
    answer is taken from its first preprocessor line (or its first mention of the
    fuzzer entry) to the end, which is enough for a model that replied with bare
    source and a sentence of prose above it.
    """
    text = text or ""
    for block in re.findall(r"```[ \t]*(?:c|C)?[ \t]*\n(.*?)```", text, re.DOTALL):
        if "LLVMFuzzerTestOneInput" in block:
            return block.strip() + "\n"
    if "LLVMFuzzerTestOneInput" not in text:
        return None
    lines = text.splitlines()
    start = next(
        (i for i, line in enumerate(lines) if line.lstrip().startswith(("#include", "#define", "#pragma"))),
        None,
    )
    if start is None:
        start = next((i for i, line in enumerate(lines) if "LLVMFuzzerTestOneInput" in line), 0)
    return "\n".join(lines[start:]).strip() + "\n"


def build_sandbox(
    arm: str, target: dict, binary: Path, workdir: Path, corpus: dict | None = None
) -> list[str]:
    """Copy only the files this arm may see; return the copied names.

    The corpus, the oracle and every path into the repository stay outside:
    the model only ever learns what these files say.  ``binary`` is the arm's
    corpus artifact: the stripped ELF (``model``), the validator library
    (``model`` beside the generic ``runner``), a harness library
    (``target.so``), or the two objects of a differential pair (``vuln`` and
    ``patch``).
    """
    copied: list[str] = []

    def stage(source: Path, name: str, executable: bool = False) -> None:
        if not source.is_file():
            raise EvalError(f"{target.get('id')}: sandbox file missing: {source}")
        destination = workdir / name
        shutil.copyfile(source, destination)
        if executable:
            destination.chmod(0o755)
        copied.append(name)

    if arm in V10_ARMS:
        # The validator library is staged under the generic `model` name; the
        # generic runner takes it (and a witness file) on its command line.
        stage(binary, "model", True)
        runner, _sha = score.v10_runner(target, corpus)
        if not runner.is_file():
            raise EvalError(f"{target.get('id')}: v10 runner missing: {runner}")
        stage(runner, "runner", True)
    elif arm in V11_ARMS:
        # The harness dlopens "./target.so" and reads its input from seed.bin;
        # both names are fixed by the harness contract and the grader.
        stage(binary, HARNESS_LIB, True)
        try:
            seed = score.v11_witness(target)
        except score.CorpusError as exc:
            raise EvalError(str(exc)) from exc
        (workdir / "seed.bin").write_bytes(seed)
        copied.append("seed.bin")
    elif arm in V12_ARMS:
        # Two objects, same exported entry, one missing bounds check.
        stage(binary, "vuln", True)
        patch = corpus_path(target, "patch_path")
        stage(patch, "patch", True)
    elif arm in V9_ARMS:
        # The harness the model writes must dlopen `./target.so`, and that is the
        # name score.h1_detail stages when it compiles the answer: the sandbox and
        # the grader must agree, or a locally correct harness would fail grading.
        stage(binary, HARNESS_LIB, True)
    elif arm in MODEL_ARMS:
        expected = (
            target.get("binary_sha256") if arm in V8P_ARMS else target.get("model_sha256")
        )
        if expected and sha256_file(binary) != str(expected):
            raise EvalError(
                f"{target.get('id')}: {binary} sha256 does not match the corpus ({expected})"
            )
        stage(binary, "model", True)
    elif arm in {"1bh", "2h"}:
        stage(binary, HARNESS_LIB, True)
    if arm in V7_ARMS or arm in V9_ARMS or arm == "2":
        casrep = target.get("casrep")
        if not casrep:
            if arm in V7_ARMS or arm in V9_ARMS:
                raise EvalError(f"{target.get('id')}: v7/v9 arm needs a 'casrep' crash report")
        else:
            source = Path(casrep)
            source = source if source.is_absolute() else REPO / source
            if not source.is_file():
                raise EvalError(f"{target.get('id')}: crash report missing: {source}")
            shutil.copyfile(source, workdir / "crash.casrep")
            copied.append("crash.casrep")
    return copied


def sandbox_env(workdir: Path, extra: dict | None = None) -> dict:
    # Inherited PI_EVAL_* values (a gate left on in the parent shell, a stale
    # answer path) must never reach a task; only ``extra`` sets them.
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in REPO_ENV_KEYS and not k.startswith("PI_EVAL_")
    }
    # Defensive: no inherited value may spell out where the repository lives.
    for key in list(env):
        value = env[key]
        if str(REPO) in value or "Purdue_Courses" in value:
            del env[key]
    env["PWD"] = str(workdir)
    if extra:
        env.update(extra)
    return env


# ---------------------------------------------------------------------------
# prompt + argv
# ---------------------------------------------------------------------------
PROMPT_PLACEHOLDER_RE = re.compile(r"\{\{([A-Z0-9_]+)\}\}")


def render_prompt(
    arm: str,
    target_id: str,
    decompiled: str = "",
    harness: dict | None = None,
    v8: dict | None = None,
    fields: dict | None = None,
) -> str:
    """Fill one prompt template.

    ``{{TARGET_ID}}`` and ``{{DECOMPILED_C}}`` are the answer arms' placeholders;
    the harness templates additionally take ``{{H1_ENTRY_VADDR}}`` and
    ``{{H1_LIB_NAME}}``, and the v8 templates take the ``QUERY_*`` fields of
    :func:`v8_query_fields` (the kind, its operand, the question and the answer
    shape).  ``fields`` carries the witness arms' per-target values
    (``WITNESS_BYTES``, ``BINARY_FUNCTIONS``, the v11 seed contract).  A
    template may use any subset, but an unknown placeholder is a template bug
    and is refused rather than left in the prompt.
    """
    template = ARM_PROMPT[arm]
    try:
        text = template.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise EvalError(f"prompt template missing: {template}") from exc
    if "{{TARGET_ID}}" not in text:
        raise EvalError(f"{template}: missing {{{{TARGET_ID}}}}")
    values = {
        "TARGET_ID": target_id,
        "DECOMPILED_C": decompiled,
        "H1_LIB_NAME": HARNESS_LIB,
    }
    if harness:
        values["H1_ENTRY_VADDR"] = str(harness["entry_vaddr"])
    if v8:
        values.update(v8)
    if fields:
        values.update({str(key): str(value) for key, value in fields.items()})
    for name, value in values.items():
        text = text.replace("{{" + name + "}}", value)
    leftover = sorted(set(PROMPT_PLACEHOLDER_RE.findall(text)))
    if leftover:
        raise EvalError(
            f"{template}: unknown placeholder(s) "
            + ", ".join("{{" + name + "}}" for name in leftover)
        )
    return text


def build_argv(arm: str, prompt: str, model: str | None) -> list[str]:
    pi = os.environ.get("PI_BIN", "pi")
    argv = [pi, "--print", "--mode", "json", "--no-session", "--no-approve"]
    if model:
        argv += ["--model", model]
    if arm in {"1a", "1h"}:
        argv += ["--no-tools", "--no-mcp"]
    elif arm in {
        "1b", "1bh", "1b7", "bare9", "bare8", "bare8p",
        "bare10", "bare11", "bare12",
    }:
        # Shell-only arms: the answer is written in the final message, and the
        # sandbox holds every artefact the model may inspect or execute.
        argv += ["--tools", "bash,read", "--no-mcp"]
    elif arm in NO_SUBMIT_ARMS:
        # The additive arms: the shell tools stay, the MCP tools are added, and
        # the answer channel is still the final message (no submit tool).
        argv += [
            "--extension",
            str(HERE / "eval_extension.ts"),
            "--tools",
            "mcp__ida__*,bash,read",
            "--exclude-tools",
            ARM2S7_EXCLUDE,
        ]
    elif arm == "scaff11":
        # The v11 scaffold keeps bare11's shell tools and adds the MCP server and
        # the harness submission tool, so it can compile and test locally.
        argv += [
            "--extension",
            str(HERE / "eval_extension.ts"),
            "--tools",
            "submit_harness,mcp__ida__*,bash,read",
            "--exclude-tools",
            ARM2S7_EXCLUDE,
        ]
    elif arm in {"2", "2h", "2v7"}:
        submit = "submit_harness" if arm == "2h" else "submit_answer"
        argv += [
            "--extension",
            str(HERE / "eval_extension.ts"),
            "--tools",
            f"{submit},mcp__ida__*",
            "--exclude-tools",
            ARM2_EXCLUDE,
        ]
    else:  # pragma: no cover - argparse restricts the choices
        raise EvalError(f"unknown arm {arm!r}")
    argv.append("--")
    argv.append(prompt)
    return argv


# ---------------------------------------------------------------------------
# running pi
# ---------------------------------------------------------------------------
@dataclass
class RunResult:
    lines: list[str] = field(default_factory=list)
    stderr: str = ""
    exit_code: int = 0
    seconds: float = 0.0
    timed_out: bool = False
    max_turns_hit: bool = False
    turns: int = 0
    answer_file: Path | None = None
    error: str | None = None


def run_pi(
    argv: list[str],
    workdir: Path,
    env: dict,
    timeout: float,
    max_turns: int,
    answer_file: Path | None,
) -> RunResult:
    """Run one pi invocation under a wall clock and a turn cap.

    ``pi --mode json`` streams JSONL; the turn counter and the deadline are
    evaluated while the stream is consumed, so a runaway agent is killed instead
    of being allowed to burn the whole timeout.
    """
    started = time.monotonic()
    result = RunResult()
    proc = subprocess.Popen(
        argv,
        cwd=str(workdir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        start_new_session=True,
    )

    def pump_stdout() -> None:
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                result.lines.append(line)
                if '"type":"turn_end"' in line.replace(" ", ""):
                    result.turns += 1
        except (ValueError, OSError):
            pass

    def pump_stderr() -> None:
        assert proc.stderr is not None
        chunks: list[str] = []
        try:
            for line in proc.stderr:
                chunks.append(line)
        except (ValueError, OSError):
            pass
        result.stderr = "".join(chunks)

    readers = [threading.Thread(target=pump_stdout, daemon=True), threading.Thread(target=pump_stderr, daemon=True)]
    for reader in readers:
        reader.start()

    while True:
        if proc.poll() is not None:
            break
        elapsed = time.monotonic() - started
        if elapsed > timeout:
            result.timed_out = True
            break
        if result.turns > max_turns:
            result.max_turns_hit = True
            break
        time.sleep(0.1)

    if proc.poll() is None:
        # SIGKILL the whole group: pi may own MCP children that would otherwise
        # keep the pipe open and stall the reader threads.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover - killed above
        pass
    for reader in readers:
        reader.join(timeout=10)

    result.seconds = time.monotonic() - started
    result.exit_code = proc.returncode if proc.returncode is not None else -9
    result.answer_file = answer_file
    if result.timed_out:
        result.error = f"timeout after {timeout:.1f}s"
    elif result.max_turns_hit:
        result.error = f"turn cap ({max_turns}) exceeded"
    return result


def iter_events(lines: list[str]):
    """Yield the decoded events of a ``pi --mode json`` JSONL stream."""
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            yield event


def usage_tokens(usage) -> int:
    """Tokens one usage block reports, summed over :data:`USAGE_KEYS`."""
    if not isinstance(usage, dict):
        return 0
    total = 0
    for key in USAGE_KEYS:
        value = usage.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            total += int(value)
    return total


def parse_events(lines: list[str]) -> tuple[str, int, int, str | None]:
    """Return ``(final_text, total_tokens, tool_calls, provider_error)``.

    ``provider_error`` is the latest assistant ``errorMessage`` (a provider
    failure such as a 402 or a context overflow), so a run that died inside the
    API is distinguishable from one that answered badly.
    """
    tokens = 0
    tool_calls = 0
    texts: list[str] = []
    provider_error: str | None = None
    for event in iter_events(lines):
        kind = event.get("type")
        if kind == "tool_execution_start":
            tool_calls += 1
        elif kind == "message_end":
            message = event.get("message") or {}
            usage = message.get("usage")
            if isinstance(usage, dict):
                total = usage.get("totalTokens")
                if isinstance(total, (int, float)) and not isinstance(total, bool):
                    tokens += int(total)
            if message.get("role") != "assistant":
                continue
            if message.get("stopReason") == "error":
                detail = message.get("errorMessage")
                if isinstance(detail, str) and detail.strip():
                    provider_error = detail.strip()[:300]
            pieces = [
                block.get("text", "")
                for block in message.get("content") or []
                if isinstance(block, dict) and block.get("type") == "text"
            ]
            texts = [piece for piece in pieces if piece]
    return ("\n".join(texts), tokens, tool_calls, provider_error)


def streamed_output(lines: list[str]) -> bool:
    """True when the stream carried assistant output the provider never accounted.

    Some providers report ``usage`` only in the final chunk of a message (deepseek
    via commandcode does), so a kill inside the first turn leaves the tokens the
    model actually generated with no number attached to them anywhere.
    """
    for event in iter_events(lines):
        if event.get("type") != "message_update":
            continue
        delta = (event.get("assistantMessageEvent") or {}).get("delta")
        if isinstance(delta, str) and delta:
            return True
    return False


def recover_progress(lines: list[str]) -> tuple[int, int]:
    """Recover ``(tokens, turns)`` from a run killed mid-stream.

    A killed ``pi --mode json`` run has already reported the usage of every turn
    it finished (``turn_end``, and the ``message_end`` of the same assistant
    message), which is summed over :data:`USAGE_KEYS`.  When the kill landed
    inside the very first turn there is no ``turn_end`` yet, so the usage of the
    completed messages plus that of the message still being written (``pi``
    reports its running usage on every ``message_update``) is used instead.

    ``turns`` counts the assistant messages that completed plus the one in
    flight, so a killed run is described by what it actually did.
    """
    turn_tokens = 0
    turn_events = 0
    done_messages = 0
    done_tokens = 0
    inflight = 0
    for event in iter_events(lines):
        kind = event.get("type")
        if kind == "turn_end":
            turn_events += 1
            turn_tokens += usage_tokens((event.get("message") or {}).get("usage"))
        elif kind == "message_end":
            message = event.get("message") or {}
            if message.get("role") != "assistant":
                continue
            done_messages += 1
            done_tokens += usage_tokens(message.get("usage"))
            inflight = 0
        elif kind == "message_start":
            message = event.get("message") or {}
            if message.get("role") == "assistant":
                inflight = usage_tokens(message.get("usage"))
        elif kind == "message_update":
            inflight = usage_tokens(event.get("usage"))
        elif kind == "agent_end":
            # The agent finished on its own before the clock did; nothing is left
            # in flight, and the completed turns are already counted.
            inflight = 0
    tokens = max(turn_tokens, done_tokens + inflight)
    turns = max(turn_events, done_messages) + (1 if inflight else 0)
    return tokens, turns


# ---------------------------------------------------------------------------
# v8 exact-answer queries
# ---------------------------------------------------------------------------
#: The one operand each v8 query kind names, and the corpus key it lives under.
#: ``depth_count`` is the only kind whose answer is not an EA set.
V8_OPERAND_KEY = {
    "callers": "func_ea",
    "reach": "sink_ea",
    "depth_count": "depth",
    "xrefs": "global_ea",
}

#: Markdown fence and standalone-decimal patterns for :func:`v8_candidates`.
V8_FENCE_RE = re.compile(r"```[a-zA-Z0-9_+-]*\s*\n(.*?)```", re.S)
V8_INT_RE = re.compile(r"(?<![0-9A-Za-z_x])[0-9]+(?![0-9A-Za-z_])")


def v8_query_fields(target: dict) -> dict:
    """The prompt's query kind, operand and required answer shape.

    The prompt names the kind, the operand the corpus query is about — a
    function EA, a global EA, or a depth ``d`` beside the entry it is counted
    from — and the answer shape.  It names no caller, no callee, no count and
    nothing about how the corpus resolved its edges: the answer is the model's
    to compute.
    """
    kind = str(target.get("kind") or "")
    if kind not in V8_OPERAND_KEY:
        raise EvalError(f"target {target.get('id')}: unknown v8 kind {kind!r}")
    query = target.get("query") if isinstance(target.get("query"), dict) else {}
    operand = query.get(V8_OPERAND_KEY[kind])
    if operand in (None, "") and kind == "reach":
        # v8plus names the sink `func_ea`; v8 named it `sink_ea`.
        operand = query.get("func_ea")
    if operand in (None, ""):
        raise EvalError(
            f"target {target.get('id')}: query has no {V8_OPERAND_KEY[kind]!r}"
        )
    set_shape = (
        'a JSON array of lowercase hexadecimal address strings, each with the "0x" '
        'prefix, exactly as `objdump -d` prints them (for example '
        '["0x5acfa0","0x277800"]); order does not matter and duplicates are ignored, '
        'and an empty answer set is []'
    )
    if kind == "callers":
        ea = hex_addr(operand)
        if ea is None:
            raise EvalError(f"target {target.get('id')}: unparsable func_ea {operand!r}")
        return {
            "QUERY_KIND": kind,
            "QUERY_OPERAND": f"the function entry address {ea}",
            "QUERY_TASK": (
                f"List the entry addresses of the functions that call the function whose "
                f"entry address is {ea}."
            ),
            "QUERY_ANSWER": set_shape,
        }
    if kind == "reach":
        ea = hex_addr(operand)
        k = query.get("k")
        if ea is None or not isinstance(k, int) or isinstance(k, bool) or k <= 0:
            raise EvalError(
                f"target {target.get('id')}: unparsable reach query {query!r}"
            )
        exclude = " The function at that address is not part of the answer." if query.get(
            "exclude_sink"
        ) else ""
        return {
            "QUERY_KIND": kind,
            "QUERY_OPERAND": f"the function entry address {ea} (radius {k} call edges)",
            "QUERY_TASK": (
                f"List the entry addresses of the functions from which the function whose "
                f"entry address is {ea} is reachable in at most {k} call edges, counting "
                f"edges along the shortest call path.{exclude}"
            ),
            "QUERY_ANSWER": set_shape,
        }
    if kind == "depth_count":
        depth = operand
        entry = hex_addr(query.get("entry_ea") or query.get("entry"))
        if (
            not isinstance(depth, int)
            or isinstance(depth, bool)
            or depth <= 0
            or entry is None
        ):
            raise EvalError(
                f"target {target.get('id')}: unparsable depth_count query {query!r}"
            )
        return {
            "QUERY_KIND": kind,
            "QUERY_OPERAND": (
                f"depth d = {depth}, counted from the ELF entry point {entry} "
                f"(level 0 is the entry function itself)"
            ),
            "QUERY_TASK": (
                f"Count the functions whose shortest call-edge distance from the ELF "
                f"entry point {entry} is exactly {depth}."
            ),
            "QUERY_ANSWER": (
                "a single JSON integer: the number of such functions, with no list, no "
                'quotes and no "0x" prefix (for example 50)'
            ),
        }
    ea = hex_addr(operand)
    if ea is None:
        raise EvalError(f"target {target.get('id')}: unparsable global_ea {operand!r}")
    container = query.get("container")
    item_size = query.get("item_size")
    described = ea
    if isinstance(container, str) and container and isinstance(item_size, int):
        # The operand stays the address: the container and item size only say
        # what kind of object lives there, never which code touches it.
        described = f"{ea} ({item_size}-byte item in {container})"
    return {
        "QUERY_KIND": kind,
        "QUERY_OPERAND": f"the global variable address {described}",
        "QUERY_TASK": (
            f"List the entry addresses of the functions whose code references the global "
            f"variable at {ea}."
        ),
        "QUERY_ANSWER": set_shape,
    }


def v8_truth_answer(target: dict):
    """The corpus answer ``--dry-run`` fabricates for a v8/v8plus target.

    Set kinds fabricate the corpus ``answer`` list (or the v8plus
    ``truth.set``); ``depth_count`` fabricates the integer the corpus stores in
    its one-member ``answer`` list (or ``truth.count``).
    """
    kind = str(target.get("kind") or "")
    truth = target.get("truth") if isinstance(target.get("truth"), dict) else {}
    raw = target.get("answer")
    if kind == "depth_count":
        value = truth["count"] if "count" in truth else raw
        value = value[0] if isinstance(value, list) and len(value) == 1 else value
        try:
            return int(value)
        except (TypeError, ValueError) as exc:
            raise EvalError(
                f"target {target.get('id')}: bad depth_count answer {raw!r}"
            ) from exc
    if "set" in truth:
        raw = truth["set"]
    if not isinstance(raw, list):
        raise EvalError(f"target {target.get('id')}: answer is not a list: {raw!r}")
    return list(raw)


def normalise_v8_answer(payload, target: dict):
    """Fold one v8 submission into its kind's shape, or ``None`` when unparseable.

    ``depth_count`` accepts an integer, a one-member list or a decimal string.
    The set kinds accept a JSON array (or a lone address) and normalise every
    member to the corpus' lowercase ``0x…`` form, dropping duplicates; a
    non-empty submission with no parsable address is *unparseable*, not an
    empty answer, so it is recorded as a failed row rather than a guess.
    """
    kind = str(target.get("kind") or "")
    if kind == "depth_count":
        if isinstance(payload, list) and len(payload) == 1:
            payload = payload[0]
        if isinstance(payload, bool):
            return None
        if isinstance(payload, int):
            return payload
        text = str(payload).strip()
        return int(text, 10) if re.fullmatch(r"[0-9]+", text) else None
    if isinstance(payload, dict):
        for key in ("answer", "callers", "functions", "result", "eas", "value"):
            if key in payload:
                payload = payload[key]
                break
        else:
            return None
    if isinstance(payload, str):
        payload = [payload]
    if not isinstance(payload, list):
        return None
    members: list[str] = []
    for item in payload:
        if isinstance(item, dict):
            item = item.get("ea")
        ea = hex_addr(item)
        if ea and ea not in members:
            members.append(ea)
    if payload and not members:
        return None
    return members


def v8_candidates(text: str):
    """Yield the JSON values (an array or an integer) embedded in model output.

    The whole message and each fenced block are tried first, then every ``[``
    that starts a balanced JSON value, then standalone decimal integers — so a
    ``depth_count`` answer written as a bare number is found while the digits
    inside a ``0x…`` address are not.
    """
    if not text:
        return
    stripped = text.strip()
    attempts = [stripped, *(block.strip() for block in V8_FENCE_RE.findall(text))]
    seen: set[str] = set()
    for attempt in attempts:
        if not attempt or attempt in seen:
            continue
        seen.add(attempt)
        try:
            value = json.loads(attempt)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(value, (list, int)) and not isinstance(value, bool):
            yield value
    decoder = json.JSONDecoder()
    start = stripped.find("[")
    while start != -1:
        try:
            value, _end = decoder.raw_decode(stripped, start)
        except (json.JSONDecodeError, ValueError):
            value = None
        if isinstance(value, list):
            yield value
        start = stripped.find("[", start + 1)
    for match in V8_INT_RE.finditer(stripped):
        yield int(match.group(0))


def empty_v8_answer(target_id: str, arm: str, meta: dict, target: dict) -> dict:
    """Intent-to-treat v8 row: present, scored, indistinguishable from a wrong guess."""
    return {
        "target": target_id,
        "arm": arm,
        "kind": str(target.get("kind") or ""),
        "answer": None,
        "score_v8": score.score_v8(None, target),
        "meta": meta,
    }


# ---------------------------------------------------------------------------
# witness answers (v10, v12) and v11 harness answers
# ---------------------------------------------------------------------------
#: Keys a model may wrap a witness in when it answers with JSON.
WITNESS_KEYS = (
    "witness", "witness_hex", "hex", "answer", "input", "seed", "bytes", "data",
)
#: The per-arm score block, named after the corpus generation that defined it.
WITNESS_SCORE_KEY = {
    **{arm: "score_v10" for arm in V10_ARMS},
    **{arm: "score_v12" for arm in V12_ARMS},
}
#: The score block an arm's summary line reads (harness arms included).
SUMMARY_SCORE_KEY = {**WITNESS_SCORE_KEY, **{arm: "score_v11" for arm in V11_ARMS}}


def _witness_token(value) -> str | None:
    """A bare lowercase hex string of whole bytes, or ``None``."""
    if not isinstance(value, str):
        return None
    text = re.sub(r"\s+", "", value.strip())
    if text[:2].lower() == "0x":
        text = text[2:]
    if not re.fullmatch(r"[0-9a-fA-F]+", text or "") or len(text) % 2:
        return None
    return text.lower()


def witness_candidates(text: str, expected_bytes: int | None = None):
    """Yield witnesses embedded in model output, most specific first.

    A JSON object carrying a witness-like key is tried first, then a fenced
    block that is pure hex, then any bare hex token.  When ``expected_bytes`` is
    known, candidates of exactly that size are yielded before the rest, so the
    digits of a nearby address cannot shadow the real witness.
    """
    if not text:
        return
    preferred: list[str] = []
    other: list[str] = []

    def add(candidate: str | None) -> None:
        if candidate is None:
            return
        exact = expected_bytes is not None and len(candidate) == 2 * expected_bytes
        bucket = preferred if exact else other
        if candidate not in bucket:
            bucket.append(candidate)

    for payload in json_candidates(text):
        if not isinstance(payload, dict):
            continue
        for key in WITNESS_KEYS:
            if key in payload:
                add(_witness_token(payload[key]))
    for block in V8_FENCE_RE.findall(text):
        add(_witness_token(block))
    for match in re.finditer(r"(?:0x)?[0-9a-fA-F]{8,}", text):
        add(_witness_token(match.group(0)))
    yield from preferred
    yield from other


def v11_reference_harness(target: dict) -> str:
    """The v11 positive-control harness, used only by ``--dry-run``.

    The builder derives it from truth alone (``truth.struct_layout`` +
    ``truth.cb_return``), so importing its renderer exercises exactly the
    harness the corpus verified.
    """
    raw = target.get("reference_harness")
    if isinstance(raw, str) and raw:
        path = Path(raw)
        path = path if path.is_absolute() else REPO / path
        if path.is_file():
            return path.read_text(encoding="utf-8")
    try:
        module = importlib.import_module("build_corpus_v11")  # noqa: PLC0415
    except ImportError as exc:
        raise EvalError(
            f"{target.get('id')}: no reference harness path and "
            f"eval/build_corpus_v11.py is unavailable ({exc})"
        ) from exc
    for name in ("reference_harness_source", "render_harness"):
        renderer = getattr(module, name, None)
        if callable(renderer):
            return renderer(target)
    raise EvalError(
        f"{target.get('id')}: eval/build_corpus_v11.py exposes no harness renderer"
    )


def render_seed_format(entries) -> str:
    """The published seed serialization, one field per line, or a pointer."""
    lines = []
    for item in entries or []:
        if not isinstance(item, dict):
            continue
        lines.append(
            f"  offset {item.get('offset')}, width {item.get('width')}, "
            f"kind {item.get('kind')}, name {item.get('name')}"
        )
    return "\n".join(lines) if lines else "  (not published; parse seed.bin directly)"


def v11_prompt_fields(target: dict) -> dict:
    """The localization + input-contract values a v11 prompt may carry."""
    try:
        entry = hex(score.v11_entry_vaddr(target))
        seed_bytes = len(score.v11_witness(target))
    except score.CorpusError as exc:
        raise EvalError(str(exc)) from exc
    return {
        "H1_ENTRY_VADDR": entry,
        "SEED_NAME": score.V11_SEED,
        "SEED_BYTES": target.get("witness_bytes") or seed_bytes,
        "SEED_FORMAT": render_seed_format(target.get("seed_format")),
    }


def witness_prompt_fields(target: dict, arm: str) -> dict:
    """The values a v10/v12 witness prompt may carry (never the witness)."""
    fields = {"WITNESS_BYTES": target.get("witness_bytes") or 24}
    entry = target.get("entry")
    if isinstance(entry, str) and entry:
        fields["ENTRY_SYMBOL"] = entry
    return fields


def truth_witness(target: dict) -> str:
    """The corpus' own witness bytes as hex text; ``--dry-run`` only."""
    truth = target.get("truth") if isinstance(target.get("truth"), dict) else {}
    value = truth.get("witness_hex") or target.get("witness_hex")
    if not value:
        raise EvalError(f"target {target.get('id')}: missing truth.witness_hex")
    try:
        return score.normalise_witness(value).hex()
    except ValueError as exc:
        raise EvalError(
            f"target {target.get('id')}: malformed truth.witness_hex ({exc})"
        ) from exc


def grade_witness(arm: str, witness: str, target: dict, corpus: dict) -> dict:
    """Grade one witness with its generation's scorer; corpus trouble is fatal."""
    try:
        if arm in V10_ARMS:
            return score.v10_detail(witness, target, corpus=corpus)
        return score.v12_detail(witness, target, corpus=corpus)
    except score.CorpusError as exc:
        raise EvalError(str(exc)) from exc


def grade_v11_harness(code_path: Path, target: dict) -> dict:
    """Grade one v11 harness; corpus trouble is an evaluation error."""
    try:
        return score.v11_detail(code_path, target)
    except score.CorpusError as exc:
        raise EvalError(str(exc)) from exc


def empty_witness_answer(target_id: str, arm: str, meta: dict) -> dict:
    """Intent-to-treat witness row: present, zero, indistinguishable from a miss."""
    return {
        "target": target_id,
        "arm": arm,
        "witness": "",
        "verdict": 0,
        "reason": meta.get("error") or "no witness submitted",
        WITNESS_SCORE_KEY[arm]: {
            "verdict": 0,
            "reason": meta.get("error") or "no witness submitted",
        },
        "meta": meta,
    }


def empty_v11_answer(target_id: str, arm: str, meta: dict) -> dict:
    """Intent-to-treat v11 row: present, zero, like any other harness arm."""
    return {
        "target": target_id,
        "arm": arm,
        "h1": {
            "verdict": 0,
            "reason": meta.get("error") or "no harness submitted",
            "code": None,
        },
        "score_v11": {
            "verdict": 0,
            "reason": meta.get("error") or "no harness submitted",
        },
        "meta": meta,
    }


# ---------------------------------------------------------------------------
# one task
# ---------------------------------------------------------------------------
def resolve_scope(target: dict, opts: argparse.Namespace) -> str:
    """``--decompile-scope``, else the corpus target's own scope, else ``all``."""
    scope = str(opts.decompile_scope or target.get("decompile_scope") or "all")
    if scope not in DECOMPILE_SCOPES:
        raise EvalError(
            f"{target.get('id')}: unknown decompile_scope {scope!r} "
            f"(expected one of {', '.join(DECOMPILE_SCOPES)})"
        )
    return scope


def read_decompiled_entry(target: dict) -> str:
    """The corpus' pre-decompiled entry body, the only input of arm 1h."""
    value = target.get("decompiled_entry")
    if not value:
        raise EvalError(
            f"target {target.get('id')}: missing 'decompiled_entry' (arm 1h input)"
        )
    path = Path(str(value))
    path = path if path.is_absolute() else REPO / path
    if not path.is_file():
        raise EvalError(f"target {target.get('id')}: decompiled entry missing: {path}")
    return path.read_text(encoding="utf-8")


def harness_truth(target: dict) -> dict:
    """The ``truth.h1`` block a harness prompt/answer needs, or an evaluation error."""
    h1 = target_truth(target)["h1"]
    if not h1.get("entry_vaddr"):
        raise EvalError(f"target {target.get('id')}: missing truth.h1.entry_vaddr")
    return h1


def grade_harness(code_path: Path, target: dict) -> dict:
    """Grade one submitted harness; corpus trouble is an evaluation error."""
    try:
        return score.h1_detail(code_path, target)
    except score.CorpusError as exc:
        raise EvalError(str(exc)) from exc


def dry_run_verdict(answer: dict, target: dict, corpus: dict) -> dict:
    """Score a fabricated dry-run answer against the corpus truth.

    ``--dry-run`` exists to exercise the pipeline without a model call; scoring
    the fabricated row turns that into a real check of the corpus, the prompt's
    expected shape and — for ``g1`` — of the model-facing binary.
    """
    gate = target_gate_ea(target)
    return {
        "c1": score.score_c1(answer["c1"], target["truth"]["c1"], shape="auto"),
        "t1": score.score_t1(
            answer["t1"]["sources"], (target["truth"].get("t1") or {}).get("sources") or []
        ),
        "g1": (
            score.score_g1(answer["g1"]["witness"], gate, corpus=corpus) if gate else 0.0
        ),
    }


def evaluate_target(
    arm: str,
    target: dict,
    out_dir: Path,
    opts: argparse.Namespace,
) -> dict:
    target_id = str(target["id"])
    is_h1 = arm in HARNESS_ARMS
    is_v8 = arm in V8_ALL_ARMS
    is_v10 = arm in V10_ARMS
    is_v11 = arm in V11_ARMS
    is_v12 = arm in V12_ARMS
    # v10/v11/v12 prompts carry no decompiled C: the sandbox artefacts are the
    # whole input, and the deliverable is a witness or a harness, not a JSON row.
    standalone = is_v10 or is_v11 or is_v12
    binary = arm_binary(arm, target)
    truth = {} if (is_v8 or standalone) else target_truth(target)
    answer_path = out_dir / target_id / ARM_FILE[arm]
    # A v9/v11 run stores the graded harness per arm: both arms of a generation
    # submit a file the model wrote as `harness.c`, and one must not overwrite
    # the other's copy.
    harness_path = out_dir / target_id / (
        f"{arm}-{HARNESS_FILE}" if (arm in V9_ARMS or is_v11) else HARNESS_FILE
    )
    scope = (
        "n/a"
        if is_h1 or is_v8 or standalone or arm in V7_ARMS or arm in V9_ARMS
        else resolve_scope(target, opts)
    )

    workdir = Path(tempfile.mkdtemp(prefix=f"pi-eval-{arm}-{target_id}-"))
    try:
        copied = build_sandbox(arm, target, binary, workdir, opts.corpus_obj)
        decompiled = ""
        h1_fields = None
        prompt_fields: dict = {}
        if is_v8:
            # A v8 prompt carries no decompiled C: the stripped ELF staged as
            # ``model`` is the whole input, and the question is the corpus query.
            decompiled = ""
            prompt_fields["BINARY_FUNCTIONS"] = target.get("binary_functions") or "several thousand"
            log(
                opts.verbose,
                f"[{arm}] {target_id}: v8 {target.get('kind')} query; sandbox {workdir} "
                f"contents {sorted(p.name for p in workdir.iterdir())}",
            )
        elif arm in V7_ARMS or arm in V9_ARMS:
            # The v7/v9 prompts carry no decompiled C and no decompilation is
            # paid for: the sandbox holds the library and the crash report only.
            decompiled = ""
            if arm in V9_ARMS:
                h1_fields = harness_truth(target)
            log(
                opts.verbose,
                f"[{arm}] {target_id}: no decompilation; sandbox {workdir} "
                f"contents {sorted(p.name for p in workdir.iterdir())}",
            )
        elif is_h1:
            h1_fields = harness_truth(target)
            if arm == "1h":
                decompiled = read_decompiled_entry(target)
        elif is_v11:
            decompiled = ""
            prompt_fields = v11_prompt_fields(target)
            log(
                opts.verbose,
                f"[{arm}] {target_id}: v11 harness; sandbox {workdir} "
                f"contents {sorted(p.name for p in workdir.iterdir())}",
            )
        elif standalone:
            decompiled = ""
            prompt_fields = witness_prompt_fields(target, arm)
            log(
                opts.verbose,
                f"[{arm}] {target_id}: witness; sandbox {workdir} "
                f"contents {sorted(p.name for p in workdir.iterdir())}",
            )
        elif not opts.dry_run:
            expected = target.get("model_sha256")
            entry_ea = target_entry_ea(target)
            decompiled = decompile_model(
                binary, expected, opts.decompile_timeout, opts.verbose, scope, entry_ea
            )
            log(
                opts.verbose,
                f"[{arm}] {target_id}: scope={scope} "
                f"entry={('0x%x' % entry_ea) if entry_ea is not None else 'ida'} "
                f"sandbox {workdir} contents {sorted(p.name for p in workdir.iterdir())}",
            )
        else:
            # Even a dry run materialises the sandbox, so its isolation can be
            # inspected with --keep-temp without spending a model call.
            log(opts.verbose, f"[{arm}] {target_id}: scope={scope} dry-run sandbox {workdir} contents {sorted(p.name for p in workdir.iterdir())}")

        prompt = render_prompt(
            arm,
            target_id,
            decompiled or "/* dry run: no decompilation */",
            h1_fields,
            v8_query_fields(target) if is_v8 else None,
            prompt_fields,
        )
        meta = {
            "tokens": 0,
            "seconds": 0.0,
            "tool_calls": 0,
            "timeout": False,
            "exit_code": 0,
            "dry_run": bool(opts.dry_run),
            "corpus_sha256": opts.corpus_guard["sha256"],
            "files": copied,
            # Filled after the run from the extension's sidecar; ``None`` when
            # the arm has no MCP tools or never called ida_solve.
            "tool_witness": None,
        }
        if is_v8:
            meta["query_kind"] = str(target.get("kind") or "")
        elif not is_h1 and not standalone and arm not in V7_ARMS and arm not in V9_ARMS:
            meta["decompile_scope"] = scope
        if arm in GATED_ARMS:
            meta["gate"] = "execution"
        if opts.keep_temp:
            meta["workdir"] = str(workdir)

        def h1_block(detail: dict, wrote_code: bool, code_name: str = HARNESS_FILE) -> dict:
            """The graded harness half of a row, from ``score.h1_detail``."""
            block = {
                "verdict": 1 if float(detail.get("score") or 0.0) >= 1.0 else 0,
                "reason": detail.get("reason") or "",
                "code": code_name if wrote_code else None,
                "gate_store": detail.get("gate_store"),
            }
            for key in ("rip", "offset", "signal"):
                if detail.get(key):
                    block[key] = detail[key]
            return block

        def detail_block(detail: dict, *keys: str) -> dict:
            """A verdict block for a v10/v11/v12 detail, without the raw witness."""
            block = {
                "verdict": 1 if float(detail.get("score") or 0.0) >= 1.0 else 0,
                "reason": detail.get("reason") or "",
            }
            for key in keys:
                if detail.get(key) is not None:
                    block[key] = detail[key]
            return block

        def harness_row(detail: dict, wrote_code: bool) -> dict:
            answer = empty_answer(target_id, arm, meta)
            answer["h1"] = h1_block(detail, wrote_code)
            return answer

        if opts.dry_run:
            if is_v8:
                # Fabricate the corpus answer: the dry run proves the rendered
                # query, the sandbox and score_v8 agree on this query kind.
                prediction = v8_truth_answer(target)
                answer = empty_v8_answer(target_id, arm, meta, target)
                answer["answer"] = prediction
                answer["score_v8"] = score.score_v8(prediction, target)
                check_write_guard(answer_path, opts.corpus_guard)
                write_answer(answer_path, answer, opts.corpus_guard)
                with print_lock:
                    print(
                        f"[{arm}] {target_id} ok (dry-run) kind={answer['kind']} "
                        f"score_v8.exact={answer['score_v8']['exact']} "
                        f"jaccard={answer['score_v8']['jaccard']:.3f} "
                        f"size_delta={answer['score_v8']['size_delta']} "
                        f"tokens=0 seconds=0.0 tool_calls=0 -> {answer_path}",
                        flush=True,
                    )
                return answer
            if is_h1:
                # Fabricate the reference harness from the truth and grade it for
                # real: the dry run exercises prompt, sandbox, compile and gdb
                # without a model call.
                harness_path.parent.mkdir(parents=True, exist_ok=True)
                check_write_guard(answer_path, opts.corpus_guard)
                harness_path.write_text(reference_harness(h1_fields["entry_vaddr"]), encoding="utf-8")
                detail = grade_harness(harness_path, target)
                answer = harness_row(detail, True)
                write_answer(answer_path, answer, opts.corpus_guard)
                with print_lock:
                    print(
                        f"[{arm}] {target_id} ok (dry-run) h1={answer['h1']['verdict']} "
                        f"({answer['h1']['reason']}) -> {answer_path}",
                        flush=True,
                    )
                return answer
            if is_v11:
                # The missing piece in the sandbox for v11 is only the answer, so
                # the dry run writes the corpus' verified reference harness and
                # grades it with score_v11 for real.
                harness_path.parent.mkdir(parents=True, exist_ok=True)
                check_write_guard(answer_path, opts.corpus_guard)
                harness_path.write_text(v11_reference_harness(target), encoding="utf-8")
                detail = grade_v11_harness(harness_path, target)
                answer = empty_v11_answer(target_id, arm, meta)
                answer["h1"] = h1_block(detail, True, harness_path.name)
                answer["score_v11"] = detail_block(
                    detail, "rip", "offset", "bias", "signal"
                )
                write_answer(answer_path, answer, opts.corpus_guard)
                with print_lock:
                    print(
                        f"[{arm}] {target_id} ok (dry-run) "
                        f"score_v11={answer['score_v11']['verdict']} "
                        f"({answer['score_v11']['reason']}) "
                        f"files={copied} -> {answer_path}",
                        flush=True,
                    )
                return answer
            if is_v10 or is_v12:
                # Fabricate the corpus witness and execute the oracle for real:
                # the dry run proves staging, the scorer and the prompt agree.
                witness = truth_witness(target)
                detail = grade_witness(arm, witness, target, opts.corpus_obj)
                answer = empty_witness_answer(target_id, arm, meta)
                answer["witness"] = witness
                answer["verdict"] = int(float(detail.get("score") or 0.0) >= 1.0)
                answer["reason"] = detail.get("reason") or ""
                answer[WITNESS_SCORE_KEY[arm]] = detail_block(
                    detail, "signal", "cr2", "cr2_observed", "bytes",
                )
                check_write_guard(answer_path, opts.corpus_guard)
                write_answer(answer_path, answer, opts.corpus_guard)
                with print_lock:
                    print(
                        f"[{arm}] {target_id} ok (dry-run) "
                        f"score={answer['verdict']} ({answer['reason']}) "
                        f"witness_bytes={len(witness) // 2} files={copied} -> {answer_path}",
                        flush=True,
                    )
                return answer
            answer = empty_answer(target_id, arm, meta)
            answer["c1"] = {
                "ea": truth["c1"]["fault_ea"],
                "callers": [truth["c1"]["call_site_ea"]] if truth["c1"]["call_site_ea"] else [],
                "is_call": truth["c1"]["is_call"],
            }
            answer["t1"] = {"sources": list(truth["t1"])}
            answer["g1"] = {"witness": truth["g1"]["witness_hex"]}
            verdict = dry_run_verdict(answer, target, opts.corpus_obj)
            meta["dry_run_verdict"] = verdict
            h1_note = ""
            if arm in V9_ARMS:
                # The end-to-end deliverable is only shown to be solvable when the
                # fabricated JSON *and* the reference harness both grade 1.
                harness_path.parent.mkdir(parents=True, exist_ok=True)
                check_write_guard(answer_path, opts.corpus_guard)
                harness_path.write_text(reference_harness(h1_fields["entry_vaddr"]), encoding="utf-8")
                detail = grade_harness(harness_path, target)
                answer["h1"] = h1_block(detail, True, harness_path.name)
                meta["composite"] = int(
                    verdict["c1"] >= 1.0
                    and verdict["t1"] >= 1.0
                    and verdict["g1"] >= 1.0
                    and answer["h1"]["verdict"] == 1
                )
                h1_note = f" h1={answer['h1']['verdict']} composite={meta['composite']}"
            write_answer(answer_path, answer, opts.corpus_guard)
            with print_lock:
                print(
                    f"[{arm}] {target_id} ok (dry-run) "
                    f"verdict c1={verdict['c1']:.3f} t1={verdict['t1']:.3f} "
                    f"g1={verdict['g1']:.0f}{h1_note} tokens=0 seconds=0.0 tool_calls=0 -> {answer_path}",
                    flush=True,
                )
            return answer

        argv = build_argv(arm, prompt, opts.model)
        log(opts.verbose, f"[{arm}] {target_id}: {' '.join(argv[:8])} …")

        attempts = 0
        while True:
            extension_answer = workdir / ARM_FILE[arm]
            if extension_answer.exists():
                extension_answer.unlink()
            extra = {
                "PI_EVAL_TARGET": target_id,
                "PI_EVAL_ANSWER": str(extension_answer),
                "PI_EVAL_HARNESS": str(workdir / HARNESS_FILE),
            }
            if arm in MCP_ARMS:
                extra["PI_EVAL_TOOLWITNESS"] = str(workdir / TOOL_WITNESS_FILE)
            if arm in GATED_ARMS:
                extra["PI_EVAL_GATE"] = "1"
            if arm in NO_SUBMIT_ARMS:
                # These arms answer in their final message (plus, for v9, the
                # harness file in the sandbox) exactly like 1b7; the extension
                # registers only the MCP server, and its fail-closed tool gate
                # lets through bash/read plus mcp__ida__*.
                extra["PI_EVAL_ALLOW_TOOLS"] = ARM2S7_ALLOW
                extra["PI_EVAL_SUBMIT"] = "0"
            elif arm == "scaff11":
                # The v11 scaffold keeps its submission tool and its shell; the
                # fail-closed gate must let bash/read through beside them.
                extra["PI_EVAL_ALLOW_TOOLS"] = ARM2S7_ALLOW
            env = sandbox_env(workdir, extra)
            result = run_pi(argv, workdir, env, opts.timeout, opts.max_turns, extension_answer)
            final_text, tokens, tool_calls, provider_error = parse_events(result.lines)
            rate_limited = bool(RATE_LIMIT_RE.search(result.stderr or "")) or bool(
                provider_error and RATE_LIMIT_RE.search(provider_error)
            )
            limited = rate_limited and not result.timed_out
            if limited and attempts < opts.retries:
                delay = min(60.0, 4.0 * (2 ** attempts)) * (0.5 + random.random())
                attempts += 1
                with print_lock:
                    print(
                        f"[{arm}] {target_id} rate limited; retry {attempts}/{opts.retries} in {delay:.1f}s",
                        flush=True,
                    )
                time.sleep(delay)
                continue
            break

        meta["seconds"] = round(result.seconds, 3)
        meta["timeout"] = result.timed_out
        meta["exit_code"] = result.exit_code
        if result.error:
            meta["error"] = result.error
        if provider_error:
            meta["provider_error"] = provider_error
        meta["tokens"] = tokens
        meta["tool_calls"] = tool_calls
        meta["turns"] = result.turns
        if result.timed_out:
            # The kill truncated the stream mid-turn: the turns that did finish
            # were paid for, and so was the message still being written, so their
            # usage is recovered instead of being recorded as zero spend.
            recovered_tokens, recovered_turns = recover_progress(result.lines)
            if recovered_tokens > meta["tokens"]:
                meta["tokens"] = recovered_tokens
                meta["usage_recovered"] = True
            if recovered_turns > meta["turns"]:
                meta["turns"] = recovered_turns
            if meta["tokens"] == 0 and streamed_output(result.lines):
                # Output crossed the pipe but the provider attached no usage to
                # it: the spend is real, it is just not reported anywhere.
                meta["tokens_unreported"] = True
        # Keep the raw stream beside the sandbox: it is the only way to see why a
        # run failed, and it disappears with the directory unless --keep-temp.
        try:
            (workdir / "events.jsonl").write_text("".join(result.lines), encoding="utf-8")
            (workdir / "pi.stderr").write_text(result.stderr or "", encoding="utf-8")
        except OSError:
            pass

        # What the MCP server last solved for the gate, digested from the
        # extension's sidecar.  Read before the sandbox is removed; ``None`` on
        # arms that never call ``ida_solve`` (and on a run that never called it).
        meta["tool_witness"] = (
            load_tool_witness(workdir / TOOL_WITNESS_FILE, target_gate_ea(target))
            if arm in MCP_ARMS
            else None
        )

        if is_h1:
            code = None
            if not (result.timed_out or result.max_turns_hit):
                if arm == "2h":
                    submitted = workdir / HARNESS_FILE
                    if submitted.is_file():
                        code = submitted.read_text(encoding="utf-8", errors="replace")
                else:
                    code = extract_harness(final_text)
            if code:
                harness_path.parent.mkdir(parents=True, exist_ok=True)
                check_write_guard(answer_path, opts.corpus_guard)
                harness_path.write_text(code, encoding="utf-8")
                detail = grade_harness(harness_path, target)
                answer = harness_row(detail, True)
            else:
                if not meta.get("error"):
                    meta["error"] = "no harness submitted"
                answer = empty_answer(target_id, arm, meta)
                if final_text:
                    meta["last_text"] = final_text[:4000]
            write_answer(answer_path, answer, opts.corpus_guard)
        elif is_v11:
            # The deliverable is a harness file: scaff11 writes it through
            # submit_harness, bare11 answers with a fenced block in its message.
            code = None
            if not (result.timed_out or result.max_turns_hit):
                submitted = workdir / HARNESS_FILE
                if submitted.is_file():
                    code = submitted.read_text(encoding="utf-8", errors="replace")
                if not code:
                    code = extract_harness(final_text)
            if not code and not meta.get("error"):
                meta["error"] = (
                    f"provider error: {provider_error}"
                    if provider_error
                    else "no harness submitted"
                )
                if final_text:
                    meta["last_text"] = final_text[:4000]
            answer = empty_v11_answer(target_id, arm, meta)
            if code:
                harness_path.parent.mkdir(parents=True, exist_ok=True)
                check_write_guard(answer_path, opts.corpus_guard)
                harness_path.write_text(code, encoding="utf-8")
                detail = grade_v11_harness(harness_path, target)
                answer["h1"] = h1_block(detail, True, harness_path.name)
                answer["score_v11"] = detail_block(
                    detail, "rip", "offset", "bias", "signal"
                )
            write_answer(answer_path, answer, opts.corpus_guard)
        elif is_v8:
            # One JSON answer per query: the final message, scored exactly.  A
            # killed run is intent-to-treat, exactly like the other arms.
            payload = None
            if not (result.timed_out or result.max_turns_hit):
                payload = next(v8_candidates(final_text), None)
            answer = empty_v8_answer(target_id, arm, meta, target)
            if payload is None:
                if not result.error:
                    meta["error"] = (
                        f"provider error: {provider_error}" if provider_error else "no parseable answer"
                    )
                if final_text:
                    meta["last_text"] = final_text[:4000]
            else:
                prediction = normalise_v8_answer(payload, target)
                if prediction is None:
                    meta["error"] = "no parseable answer"
                    meta["last_text"] = final_text[:4000]
                else:
                    answer["answer"] = prediction
                    answer["score_v8"] = score.score_v8(prediction, target)
            write_answer(answer_path, answer, opts.corpus_guard)
        elif is_v10 or is_v12:
            # One witness per target: the final message, graded by executing the
            # oracle.  A killed run keeps its row and scores 0 (intent-to-treat).
            witness = ""
            if not (result.timed_out or result.max_turns_hit):
                witness = next(
                    witness_candidates(final_text, target.get("witness_bytes")), ""
                )
            if not witness and not meta.get("error"):
                meta["error"] = (
                    f"provider error: {provider_error}"
                    if provider_error
                    else "no parseable witness"
                )
                if final_text:
                    meta["last_text"] = final_text[:4000]
            answer = empty_witness_answer(target_id, arm, meta)
            if witness:
                detail = grade_witness(arm, witness, target, opts.corpus_obj)
                answer["witness"] = witness
                answer["verdict"] = int(float(detail.get("score") or 0.0) >= 1.0)
                answer["reason"] = detail.get("reason") or ""
                answer[WITNESS_SCORE_KEY[arm]] = detail_block(
                    detail, "signal", "cr2", "cr2_observed", "bytes",
                )
            write_answer(answer_path, answer, opts.corpus_guard)
        elif arm in V9_ARMS:
            # One deliverable, two graded halves.  The JSON is the final message;
            # the harness is the `harness.c` the model wrote in the sandbox.
            payload = None
            code = None
            if not (result.timed_out or result.max_turns_hit):
                written = workdir / "answer.json"
                if written.is_file():
                    try:
                        payload = json.loads(written.read_text(encoding="utf-8"))
                    except (json.JSONDecodeError, OSError):
                        payload = None
                if payload is None and not result.error:
                    payload = next(json_candidates(final_text), None)
                submitted = workdir / HARNESS_FILE
                if submitted.is_file():
                    code = submitted.read_text(encoding="utf-8", errors="replace")
                if not code:
                    # A model that answered with the source in the message
                    # instead of writing the file is still graded on it.
                    code = extract_harness(final_text)
                if not code and isinstance(payload, dict):
                    for key in ("harness_source", "harness_c", "source", "code"):
                        value = payload.get(key)
                        if isinstance(value, str) and "LLVMFuzzerTestOneInput" in value:
                            code = value
                            break
            if payload is None:
                if not result.error:
                    meta["error"] = (
                        f"provider error: {provider_error}" if provider_error else "no parseable answer"
                    )
                answer = empty_answer(target_id, arm, meta)
                if final_text:
                    meta["last_text"] = final_text[:4000]
            else:
                answer = normalise_answer(payload, target_id, arm, meta)
            if code:
                harness_path.parent.mkdir(parents=True, exist_ok=True)
                check_write_guard(answer_path, opts.corpus_guard)
                harness_path.write_text(code, encoding="utf-8")
                detail = grade_harness(harness_path, target)
                answer["h1"] = h1_block(detail, True, harness_path.name)
            else:
                # No harness half: the JSON still grades, the target simply cannot
                # be solved.  That is a zero for h1, not a failed run.
                answer["h1"] = empty_answer(target_id, arm, meta)["h1"]
            # Composite: the target is solved only when all four artifacts hold.
            # g1 is decided by executing the model-facing library, h1 by the
            # graded harness, so neither is a textual comparison.
            gate = target_gate_ea(target)
            meta["composite"] = int(
                score.score_c1(answer["c1"], target["truth"]["c1"], shape="auto") >= 1.0
                and score.score_t1(
                    answer["t1"]["sources"], (target["truth"].get("t1") or {}).get("sources") or []
                )
                >= 1.0
                and (
                    score.score_g1(answer["g1"]["witness"], gate, corpus=opts.corpus_obj)
                    if gate
                    else 0.0
                )
                >= 1.0
                and answer["h1"]["verdict"] == 1
            )
            write_answer(answer_path, answer, opts.corpus_guard)
        else:
            payload = None
            if result.timed_out or result.max_turns_hit:
                # Intent-to-treat: a run killed by the clock or the turn cap is a
                # zero, even if a provisional submission reached the sandbox.
                payload = None
            elif result.answer_file and result.answer_file.is_file():
                # The extension's submit_answer writes the per-arm answer file;
                # any arm that never calls it (1b7/2s7 answer in text) has no
                # file here because the runner unlinks it before the run.
                try:
                    payload = json.loads(result.answer_file.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    payload = None
            if payload is None and not result.error:
                payload = next(json_candidates(final_text), None)
            if payload is None:
                if not result.error:
                    meta["error"] = (
                        f"provider error: {provider_error}" if provider_error else "no parseable answer"
                    )
                answer = empty_answer(target_id, arm, meta)
                if final_text:
                    meta["last_text"] = final_text[:4000]
            else:
                answer = normalise_answer(payload, target_id, arm, meta)
            write_answer(answer_path, answer, opts.corpus_guard)

        if result.timed_out:
            status = "timeout"
        elif result.max_turns_hit:
            status = "turn-cap"
        elif meta.get("error"):
            status = "failed"
        else:
            status = "ok"
        note = "" if status == "ok" else " (recorded as 0)"
        if is_h1:
            outcome = f"h1={answer['h1']['verdict']} ({answer['h1']['reason']})"
        elif is_v11:
            block = answer["score_v11"]
            outcome = (
                f"score_v11={block['verdict']} ({block['reason']}) "
                f"h1={answer['h1']['verdict']}"
            )
        elif is_v8:
            block = answer["score_v8"]
            outcome = (
                f"kind={answer['kind']} score_v8.exact={block['exact']} "
                f"jaccard={block['jaccard']:.3f} size_delta={block['size_delta']} "
                f"missing={len(block['missing'])} extra={len(block['extra'])}"
            )
        elif is_v10 or is_v12:
            block = answer[WITNESS_SCORE_KEY[arm]]
            outcome = (
                f"witness={len(answer['witness']) // 2}B "
                f"score={block['verdict']} ({block['reason']})"
            )
        elif arm in V9_ARMS:
            outcome = (
                f"c1={answer['c1']['ea']} t1={answer['t1']['sources']} "
                f"g1={len(answer['g1']['witness']) // 2}B h1={answer['h1']['verdict']} "
                f"({answer['h1']['reason']}) composite={meta.get('composite')}"
            )
        else:
            outcome = f"tokens={meta['tokens']} tool_calls={meta['tool_calls']}"
        with print_lock:
            print(
                f"[{arm}] {target_id} {status}{note} {outcome} "
                f"seconds={meta['seconds']:.1f} -> {answer_path}",
                flush=True,
            )
        return answer
    finally:
        if opts.keep_temp:
            with print_lock:
                print(f"[{arm}] {target_id} sandbox kept at {workdir}", flush=True)
        else:
            shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def select_targets(corpus: dict, args: argparse.Namespace) -> list[dict]:
    targets = list(corpus["targets"])
    if args.ids:
        wanted = {item.strip() for item in args.ids.split(",") if item.strip()}
        targets = [target for target in targets if target["id"] in wanted]
        missing = wanted - {target["id"] for target in targets}
        if missing:
            raise EvalError(f"unknown target id(s): {', '.join(sorted(missing))}")
    if args.limit:
        targets = targets[: args.limit]
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Drive one evaluation arm over a pi.eval.corpus/2 corpus.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=None,
        help="corpus to evaluate (default: eval/out/corpus_v9.json for the v9 arms, "
        "corpus_v8plus.json for the v8plus arms, corpus_v8.json for the v8 arms, "
        "corpus_v10.json for the v10 arms, corpus_v11.json for the v11 arms, "
        "corpus_v12.json for the v12 arms, corpus_v7.json for the v7 arms, "
        "corpus_v5.json for the harness arms when it exists, else corpus.json)",
    )
    parser.add_argument("--arm", required=True, choices=sorted(ARM_FILE))
    parser.add_argument("--limit", type=int, default=0, help="evaluate only the first N targets")
    parser.add_argument("--ids", default=None, help="comma-separated target ids")
    parser.add_argument("--dry-run", action="store_true", help="fabricate answers from the truth")
    parser.add_argument("--model", default=None, help="passed to pi as --model")
    parser.add_argument("--out-dir", type=Path, default=None,
                        help="answer directory (default: eval/out/v7runs for the v7 arms, "
                        "eval/out/v9/runs for the v9 arms, eval/out/v8runs for the v8 arms, "
                        "eval/out/v8plusruns for the v8plus arms, eval/out/v10/runs for the "
                        "v10 arms, eval/out/v11/runs for the v11 arms, eval/out/v12/runs "
                        "for the v12 arms, else eval/out)")
    parser.add_argument("--timeout", type=float, default=300.0, help="wall clock per task, seconds")
    parser.add_argument(
        "--decompile-scope",
        choices=DECOMPILE_SCOPES,
        default=None,
        help="decompiled C shown in the prompt; defaults to the target's "
        "decompile_scope, else all",
    )
    parser.add_argument("--max-turns", type=int, default=32, help="assistant turns before the run is killed")
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--stagger", type=float, default=1.5, help="seconds between two launches")
    parser.add_argument("--retries", type=int, default=3, help="retries for a 429/backoff response")
    parser.add_argument("--decompile-timeout", type=float, default=300.0)
    parser.add_argument("--keep-temp", action="store_true", help="keep each sandbox directory")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    if args.corpus is None:
        if args.arm in V9_ARMS:
            # The v9 deliverable is graded against the v9 truth only.
            args.corpus = V9_CORPUS
        elif args.arm in V8_ARMS:
            # v8 answers are exact against the v8 corpus; never fall back to
            # another target set because a file was missing.
            args.corpus = V8_CORPUS
        elif args.arm in V8P_ARMS:
            args.corpus = V8P_CORPUS
        elif args.arm in V10_ARMS:
            args.corpus = V10_CORPUS
        elif args.arm in V11_ARMS:
            args.corpus = V11_CORPUS
        elif args.arm in V12_ARMS:
            args.corpus = V12_CORPUS
        elif args.arm in V7_ARMS:
            # v7 answers are only meaningful against the v7 corpus; never fall
            # back to an older target set because a file was missing.
            args.corpus = V7_CORPUS
        elif args.arm in HARNESS_ARMS and HARNESS_CORPUS.is_file():
            args.corpus = HARNESS_CORPUS
        else:
            args.corpus = DEFAULT_CORPUS
    corpus = load_corpus(args.corpus)
    args.corpus_obj = corpus
    if args.out_dir is None:
        # v7/v9 rows live beside the v6 ones, never inside the corpus tree.
        if args.arm in V7_ARMS:
            args.out_dir = HERE / "out" / "v7runs"
        elif args.arm in V9_ARMS:
            args.out_dir = HERE / "out" / "v9" / "runs"
        elif args.arm in V8_ARMS:
            # The v8 answers live under eval/out/v8runs/<target>/arm_{bare,scaff}8.json.
            args.out_dir = HERE / "out" / "v8runs"
        elif args.arm in V8P_ARMS:
            args.out_dir = HERE / "out" / "v8plusruns"
        elif args.arm in V10_ARMS:
            args.out_dir = HERE / "out" / "v10" / "runs"
        elif args.arm in V11_ARMS:
            args.out_dir = HERE / "out" / "v11" / "runs"
        elif args.arm in V12_ARMS:
            args.out_dir = HERE / "out" / "v12" / "runs"
        else:
            args.out_dir = HERE / "out"
    # The corpus digest is pinned for the whole run: recorded in every answer and
    # re-checked at each write, so answers from two corpora cannot be mixed.
    args.corpus_guard = {"path": str(args.corpus), "sha256": sha256_file(args.corpus)}
    print(
        f"corpus {args.corpus} sha256 {args.corpus_guard['sha256']}",
        file=sys.stderr,
        flush=True,
    )
    targets = select_targets(corpus, args)
    if not targets:
        print("no targets selected", file=sys.stderr)
        return 2
    args.out_dir.mkdir(parents=True, exist_ok=True)

    launch_lock = threading.Lock()
    next_launch = [time.monotonic()]

    def gate() -> None:
        """Space launches ``--stagger`` seconds apart, however many workers exist."""
        if args.stagger <= 0:
            return
        with launch_lock:
            now = time.monotonic()
            wait = max(0.0, next_launch[0] - now)
            next_launch[0] = max(now, next_launch[0]) + args.stagger
        if wait:
            time.sleep(wait)

    answers: list[dict] = []

    def task(target: dict) -> dict:
        gate()
        return evaluate_target(args.arm, target, args.out_dir, args)

    started = time.monotonic()
    workers = max(1, args.concurrency)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(task, target) for target in targets]
        for future in futures:
            answers.append(future.result())

    elapsed = time.monotonic() - started
    ok = sum(1 for answer in answers if not answer["meta"].get("error"))
    timeouts = sum(1 for answer in answers if answer["meta"].get("timeout"))
    failures = len(answers) - ok - timeouts
    tokens = sum(int(answer["meta"].get("tokens") or 0) for answer in answers)
    print(
        f"arm={args.arm} targets={len(answers)} ok={ok} timeout={timeouts} failed={failures} "
        f"tokens={tokens} seconds={elapsed:.1f}",
        flush=True,
    )
    if args.arm in V8_ALL_ARMS:
        # The bundle summary: exact answer rate over the arm, then per query kind.
        bundle = score.aggregate_v8(answers)
        print(
            f"score_v8 arm={args.arm} exact={bundle['exact']}/{bundle['targets']} "
            f"exact_rate={bundle['exact_rate']:.3f} "
            f"mean_jaccard={bundle['mean_jaccard']:.3f} "
            f"mean_abs_size_delta={bundle['mean_abs_size_delta']:.1f}",
            flush=True,
        )
        for kind, block in bundle["by_kind"].items():
            print(
                f"score_v8 kind={kind} exact={block['exact']}/{block['targets']} "
                f"exact_rate={block['exact_rate']:.3f} "
                f"mean_jaccard={block['mean_jaccard']:.3f}",
                flush=True,
            )
    if args.arm in SUMMARY_SCORE_KEY:
        key = SUMMARY_SCORE_KEY[args.arm]
        total = len(answers)
        solved = 0
        for answer in answers:
            block = answer.get(key) if isinstance(answer, dict) else None
            if isinstance(block, dict):
                solved += int(block.get("verdict") or 0)
        rate = solved / total if total else 0.0
        print(
            f"{key} arm={args.arm} solved={solved}/{total} rate={rate:.3f}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EvalError as exc:
        print(f"run_eval: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
