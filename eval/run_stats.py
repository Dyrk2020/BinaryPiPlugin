#!/usr/bin/env python3
"""Paired statistics for the PI counterfactual eval.

Reads a scored bundle (``pi.eval.results/1``) plus the corpus that produced
it, and reports per atom (``c1``/``t1``/``g1`` answer arms, ``h1`` harness
arms) and per arm pair:

* binary exact-match: the paired 2x2 table (a=both correct, b=A only,
  c=B only, d=neither), the exact McNemar test (``scipy.stats.binomtest``
  on ``b`` out of ``b+c``), and the risk difference ``p_A - p_B`` with
  Newcombe's paired MOVER interval (Newcombe 1998; Wilson marginals and
  Newcombe's correlation correction, i.e. ratesci's ``moverpairci(...,
  type="wilson", corc=TRUE)``).
* continuous score: the Wilcoxon signed-rank test (``zero_method="zsplit"``),
  an exact sign-flip permutation test (all ``2^n`` patterns when the number
  of nonzero differences is <= 20, otherwise 100k seeded random draws), the
  Hodges-Lehmann median difference with a distribution-free CI obtained by
  inverting the exact signed-rank distribution, and the matched-pairs
  rank-biserial correlation.
* Holm-Bonferroni correction across the atom families (all non-degenerate
  atom x pair tests of the same kind).

Nothing is invented for degenerate cells.  If ``b+c == 0`` there is no
McNemar test to run: the table prints the counts and says so.  If every
paired difference is zero there is no rank evidence, and the Wilcoxon
p-value is left empty instead of being replaced by 1.0.  A distribution-free
Hodges-Lehmann interval does not exist for very small n (the minimum
two-sided signed-rank p exceeds alpha); the table says ``unbounded`` rather
than printing a fake finite interval.

``--strict`` refuses to compare arms that disagree on the corpus sha256 they
were produced against or on the model id, instead of silently pairing them.

``--manifest`` records provenance: corpus sha256, per-target oracle/model
sha256 (recorded and observed), IDA database sha256s, model id, pi version,
temperature, prompt-template sha256, and the git commit when the tree has
one.

Everything on top of the standard library needs ``scipy``/``numpy`` (present
in the repo venv).  IDA is not used here.

Usage::

    python eval/run_stats.py --selftest
    python eval/run_stats.py --results eval/out/results.json \
        --corpus eval/out/corpus.json
    python eval/run_stats.py --manifest --model claude-sonnet-4.5 \
        --temperature 0.2 --prompt-template eval/prompts/pi.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile
import warnings
from datetime import datetime, timezone
from pathlib import Path

try:
    import numpy as np
    from scipy.stats import binomtest, rankdata, wilcoxon
except ImportError as exc:  # pragma: no cover - environment problem
    raise SystemExit(
        "run_stats.py needs scipy and numpy (use the repository venv: "
        "PYTHONPATH=server:/opt/ida-pro-9.4/idalib/python .venv/bin/python eval/run_stats.py ...)"
    ) from exc

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DEFAULT_CORPUS = HERE / "out" / "corpus.json"
DEFAULT_RESULTS = HERE / "out" / "results.json"
DEFAULT_TABLE = HERE / "out" / "table.md"
DEFAULT_MANIFEST = HERE / "out" / "manifest.json"

SCHEMA_RESULTS = "pi.eval.results/1"
SCHEMA_MANIFEST = "pi.eval.manifest/1"

ATOMS = (("c1", "C1 function identification"),
         ("t1", "T1 taint sources"),
         ("g1", "G1 gate witness"),
         ("h1", "H1 harness generation"))

EXACT_TOL = 1e-9
SEED = 20261101
SIGNFLIP_EXACT_LIMIT = 20
SIGNFLIP_DRAWS = 100_000

WILCOXON_CRIT = {}


class StatsError(RuntimeError):
    """Missing or malformed input bundle."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def natural_key(label):
    """Sort arm labels (``1a`` < ``1b`` < ``2`` < ``10``) naturally."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", str(label))]


def fmt(value, digits: int = 4) -> str:
    if value is None:
        return "—"
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return "—"
    return f"{value:.{digits}f}"


def fmt_p(p) -> str:
    if p is None:
        return "—"
    if p < 1e-4:
        return f"{p:.2e}"
    return f"{p:.6g}"


def fmt_ci(lo, hi, digits: int = 4) -> str:
    if lo is None or hi is None:
        return "unbounded"
    return f"[{lo:+.{digits}f}, {hi:+.{digits}f}]"


def fmt_signed(value, digits: int = 4) -> str:
    if value is None:
        return "—"
    return f"{value:+.{digits}f}"


# ---------------------------------------------------------------------------
# inputs
# ---------------------------------------------------------------------------
def load_json(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise StatsError(f"not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise StatsError(f"{path}: invalid JSON ({exc})") from exc


def load_results(path: Path) -> tuple[dict, list[dict], list[str]]:
    data = load_json(path)
    notes: list[str] = []
    if isinstance(data, list):
        rows = data
        blob = {"schema": SCHEMA_RESULTS, "rows": rows}
    elif isinstance(data, dict):
        blob = data
        rows = data.get("rows")
        if rows is None:
            rows = data.get("results")
        if rows is None and isinstance(data.get("targets"), list):
            rows = data["targets"]
        if not isinstance(rows, list):
            raise StatsError(f"{path}: expected a 'rows' list in the results bundle")
        schema = data.get("schema")
        if schema and schema != SCHEMA_RESULTS:
            notes.append(f"results schema is {schema!r}, expected {SCHEMA_RESULTS!r}; continuing")
    else:
        raise StatsError(f"{path}: expected a JSON object or list")
    return blob, rows, notes


def atom_value(row: dict, atom: str):
    """Return ``(score, exact)`` for one row/atom.

    ``None`` means the bundle carries no usable value for that atom.  Exact
    match comes from an explicit ``<atom>_exact`` flag, then from a
    ``{"score": ..., "exact": ...}`` object, and otherwise is defined as
    ``score >= 1 - 1e-9`` (the scorers return exactly 1.0 only for an exact
    match, so this is the contract EvalRunner and EvalScore2 agreed on).
    """
    raw = row.get(atom)
    explicit = row.get(f"{atom}_exact")
    if raw is None:
        return None, None
    exact = None
    if isinstance(raw, dict):
        raw_score = raw.get("score")
        raw_exact = raw.get("exact")
        if raw_exact is not None:
            exact = bool(raw_exact)
        raw = raw_score
    if raw is None:
        return None, None
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return None, None
    if explicit is not None:
        exact = bool(explicit)
    if exact is None:
        exact = score >= 1.0 - EXACT_TOL
    return score, exact


def normalise_rows(rows: list[dict]) -> tuple[dict, list[str]]:
    """Index ``(target, arm) -> {atom: (score, exact)}``; warn on collisions."""
    notes: list[str] = []
    table: dict[tuple[str, str], dict] = {}
    seen: set[tuple[str, str]] = set()
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            notes.append(f"row {index} is not an object; ignored")
            continue
        target = row.get("id") or row.get("target") or row.get("target_id")
        arm = row.get("arm")
        if target is None or arm is None:
            notes.append(f"row {index} lacks id/arm; ignored")
            continue
        key = (str(target), str(arm))
        if key in seen:
            notes.append(f"duplicate row for target={key[0]} arm={key[1]}; last one wins")
        seen.add(key)
        table.setdefault(key, {})
        for atom, _ in ATOMS:
            table[key][atom] = atom_value(row, atom)
    return table, notes


def row_provenance(row: dict) -> tuple[str | None, str | None]:
    """Return ``(corpus_sha256, model id)`` recorded for one results row."""
    meta = row.get("meta")
    if not isinstance(meta, dict):
        meta = {}
    corpus_sha = row.get("corpus_sha256") or meta.get("corpus_sha256")
    corpus = meta.get("corpus")
    if not corpus_sha and isinstance(corpus, dict):
        corpus_sha = corpus.get("sha256")
    model = (row.get("model_id") or row.get("model")
             or meta.get("model_id") or meta.get("model"))
    return (str(corpus_sha) if corpus_sha else None,
            str(model) if model else None)


def check_provenance(blob: dict, rows: list[dict], arms: list[str],
                     corpus_path: Path | None, notes: list[str]) -> None:
    """Refuse to compare arms that disagree on corpus sha256 or model id.

    Only recorded values are compared: an arm that records nothing (e.g. the
    zero-token tool-direct arm) yields a note, never a spurious conflict.
    A bundle-level ``corpus_sha256`` is also checked against the corpus file
    on disk, because that is the sha the rows were scored against.
    """
    per_arm: dict[str, dict[str, set[str]]] = {"corpus sha256": {}, "model id": {}}
    for row in rows:
        if not isinstance(row, dict) or row.get("arm") is None:
            continue
        arm = str(row["arm"])
        corpus_sha, model = row_provenance(row)
        if corpus_sha:
            per_arm["corpus sha256"].setdefault(arm, set()).add(corpus_sha)
        if model:
            per_arm["model id"].setdefault(arm, set()).add(model)

    problems: list[str] = []
    for label, mapping in per_arm.items():
        values = sorted({value for entry in mapping.values() for value in entry})
        if len(values) > 1:
            detail = "; ".join(f"arm `{arm}`: {', '.join(sorted(entry))}"
                               for arm, entry in sorted(mapping.items()))
            problems.append(f"arms disagree on {label}: {detail}")
        split = sorted(arm for arm, entry in mapping.items() if len(entry) > 1)
        if split:
            problems.append(f"arm(s) mix several {label} values: {', '.join(split)}")
        absent = [arm for arm in arms if arm not in mapping]
        if absent:
            notes.append(f"strict provenance: no {label} recorded for arm(s) "
                         f"{', '.join(absent)}; nothing to compare")

    bundle_sha = blob.get("corpus_sha256") if isinstance(blob, dict) else None
    if bundle_sha and corpus_path is not None and Path(corpus_path).is_file():
        on_disk = sha256_file(Path(corpus_path))
        if str(bundle_sha) != on_disk:
            problems.append(f"bundle was scored against corpus sha256 {bundle_sha} "
                            f"but {corpus_path} is {on_disk}")

    if problems:
        raise StatsError("--strict: refusing to compare arms:\n  " + "\n  ".join(problems))


# ---------------------------------------------------------------------------
# exact tests and intervals
# ---------------------------------------------------------------------------
def mcnemar_exact(b: int, c: int):
    """Two-sided exact McNemar p for ``b`` wins against ``c`` losses."""
    n = b + c
    if n == 0:
        return None
    return float(binomtest(b, n, 0.5).pvalue)


def wilson_interval(x: int, n: int, z: float) -> tuple[float, float]:
    """Wilson score interval without continuity correction."""
    if n == 0:
        return 0.0, 1.0
    p = x / n
    denom = 2.0 * (n + z * z)
    centre = 2.0 * x + z * z
    half = z * math.sqrt(z * z + 4.0 * x * (n - x) / n)
    return max(0.0, (centre - half) / denom), min(1.0, (centre + half) / denom)


def newcombe_paired_rd(a: int, b: int, c: int, d: int, level: float = 0.95):
    """Paired risk difference and Newcombe's MOVER interval.

    Reproduces ``ratesci::moverpairci(c(a,b,c,d), contrast="RD",
    type="wilson", corc=TRUE)``: Wilson intervals for the two marginal
    rates, Newcombe's ``(ad - bc - N/2)`` correlation correction when
    ``ad > bc``, and the MOVER lower/upper formulas.
    """
    n = a + b + c + d
    if n == 0:
        return None
    z = statistics.NormalDist().inv_cdf(1.0 - (1.0 - level) / 2.0)
    x1, x2 = a + b, a + c
    p1, p2 = x1 / n, x2 / n
    l1, u1 = wilson_interval(x1, n, z)
    l2, u2 = wilson_interval(x2, n, z)

    cross = a * d - b * c
    denom = math.sqrt(x1 * (n - x1) * x2 * (n - x2))
    corr = cross / denom if denom > 0 else 0.0
    if cross > 0 and denom > 0:
        corr = max(cross - n / 2.0, 0.0) / denom
    if math.isnan(corr) or math.isinf(corr):
        corr = 0.0

    estimate = p1 - p2
    lower = estimate - math.sqrt(max(
        0.0, (p1 - l1) ** 2 + (u2 - p2) ** 2 - 2.0 * (p1 - l1) * (u2 - p2) * corr))
    upper = estimate + math.sqrt(max(
        0.0, (u1 - p1) ** 2 + (p2 - l2) ** 2 - 2.0 * (u1 - p1) * (p2 - l2) * corr))
    return {
        "estimate": estimate,
        "lower": lower,
        "upper": upper,
        "correlation": corr,
        "p1": p1,
        "p2": p2,
        "level": level,
    }


def sign_flip_permutation(diffs, seed: int = SEED, n_pairs: int | None = None,
                          exact_limit: int = SIGNFLIP_EXACT_LIMIT,
                          draws: int = SIGNFLIP_DRAWS):
    """Two-sided sign-flip permutation p for a mean/median shift.

    Exact enumeration of every sign pattern when there are at most
    ``exact_limit`` paired targets (``2^n`` patterns), else ``draws`` seeded
    random sign flips with the usual ``(1 + #) / (B + 1)`` correction.
    Differences exactly equal to zero are invariant under sign flips, so only
    the nonzero differences are summed; the returned p is identical to the
    exhaustive ``2^n`` result (the zero dimensions just multiply both the hit
    count and the denominator by ``2^(n-m)``).
    """
    values = np.asarray([float(v) for v in diffs], dtype=float)
    if n_pairs is None:
        n_pairs = int(values.size)
    nonzero = values[values != 0.0]
    m = int(nonzero.size)
    if m == 0:
        return {
            "p": None,
            "mode": "degenerate",
            "reason": "all paired differences are zero (no sign evidence)",
            "n_nonzero": 0,
            "observed": 0.0,
        }
    observed = abs(float(nonzero.sum()))
    scale = max(1.0, observed)
    if n_pairs <= exact_limit:
        sums = np.zeros(1, dtype=float)
        for value in nonzero:
            sums = np.concatenate((sums + value, sums - value))
        hits = int(np.count_nonzero(np.abs(sums) >= observed - 1e-12 * scale))
        return {
            "p": hits / float(1 << m),
            "mode": "exact",
            "patterns": int(1 << n_pairs),
            "hits": hits << (n_pairs - m),
            "n_nonzero": m,
            "observed": observed,
        }
    rng = np.random.default_rng(seed)
    hits = 0
    remaining = draws
    chunk = min(20_000, draws)
    while remaining > 0:
        take = min(chunk, remaining)
        signs = rng.integers(0, 2, size=(take, m), dtype=np.int8) * 2 - 1
        sums = signs.astype(float) @ nonzero
        hits += int(np.count_nonzero(np.abs(sums) >= observed - 1e-12 * scale))
        remaining -= take
    return {
        "p": (1.0 + hits) / (draws + 1.0),
        "mode": "monte-carlo",
        "draws": draws,
        "hits": hits,
        "n_nonzero": m,
        "observed": observed,
    }


def wilcoxon_critical(m: int, alpha: float):
    """Largest ``c`` with ``P(W+ <= c) <= alpha/2`` for ``m`` nonzero pairs.

    Returns ``(c, achieved_two_sided)``; ``c = -1`` means no rank interval of
    the requested level exists (the smallest attainable two-sided p exceeds
    ``alpha``), so the Hodges-Lehmann interval is unbounded.
    """
    key = (m, alpha)
    if key in WILCOXON_CRIT:
        return WILCOXON_CRIT[key]
    max_sum = m * (m + 1) // 2
    counts = [0] * (max_sum + 1)
    counts[0] = 1
    total = 0
    for rank in range(1, m + 1):
        for value in range(total, -1, -1):
            if counts[value]:
                counts[value + rank] += counts[value]
        total += rank
    denom = 1 << m
    cumulative = 0
    best = -1
    achieved = None
    for c in range(0, max_sum):
        cumulative += counts[c]
        if 2 * cumulative <= alpha * denom + 1e-12:
            best = c
            achieved = 1.0 - 2.0 * cumulative / denom
        elif c > max_sum // 2:
            break
    WILCOXON_CRIT[key] = (best, achieved)
    return best, achieved


def hodges_lehmann(values):
    """Median of Walsh averages plus its distribution-free CI."""
    data = np.asarray([float(v) for v in values if float(v) != 0.0], dtype=float)
    m = int(data.size)
    if m == 0:
        return {
            "estimate": 0.0,
            "lower": None,
            "upper": None,
            "n_nonzero": 0,
            "reason": "all paired differences are zero",
            "ci_level": None,
        }
    averages = np.array(sorted((x + y) / 2.0 for i, x in enumerate(data) for y in data[i:]))
    estimate = float(np.median(averages))
    critical, achieved = wilcoxon_critical(m, 0.05)
    if critical < 0:
        lower = upper = None
        reason = f"n={m} nonzero pairs: no {100 * (1 - 0.05):.0f}% distribution-free CI exists"
    else:
        total = m * (m + 1) // 2
        lower = float(averages[critical])
        upper = float(averages[total - critical - 1])
        reason = f"exact signed-rank inversion, c={critical}"
    return {
        "estimate": estimate,
        "lower": lower,
        "upper": upper,
        "n_nonzero": m,
        "critical": critical,
        "ci_level": achieved,
        "reason": reason,
    }


def rank_biserial(diffs):
    """Matched-pairs rank-biserial correlation, ``(W+ - W-)/(W+ + W-)``."""
    data = np.asarray([float(v) for v in diffs if float(v) != 0.0], dtype=float)
    if data.size == 0:
        return None
    ranks = rankdata(np.abs(data), method="average")
    positive = float(ranks[data > 0].sum())
    negative = float(ranks[data < 0].sum())
    total = positive + negative
    if total == 0:
        return None
    return (positive - negative) / total


def holm(pvalues: dict) -> dict:
    """Holm-Bonferroni adjusted p-values; ``None`` entries are excluded."""
    keys = [key for key, value in pvalues.items() if value is not None]
    keys.sort(key=lambda key: pvalues[key])
    m = len(keys)
    adjusted: dict = {}
    running = 0.0
    for index, key in enumerate(keys):
        value = min(1.0, (m - index) * pvalues[key])
        running = max(running, value)
        adjusted[key] = running
    for key, value in pvalues.items():
        if value is None:
            adjusted[key] = None
    return adjusted


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------
def continuous_stats(diffs, alpha: float, seed: int) -> dict:
    """Wilcoxon, sign-flip, HL and rank-biserial for one paired cell."""
    values = [float(value) for value in diffs]
    n = len(values)
    out = {
        "n": n,
        "wilcoxon": {"p": None, "statistic": None, "reason": None},
        "signflip": {"p": None},
        "hl": None,
        "rank_biserial": None,
    }
    if n == 0:
        out["wilcoxon"]["reason"] = "no paired targets"
        out["signflip"]["reason"] = "no paired targets"
        out["hl"] = {"estimate": None, "lower": None, "upper": None, "reason": "no paired targets"}
        return out

    nonzero = [value for value in values if value != 0.0]
    if not nonzero:
        out["wilcoxon"]["reason"] = "all paired differences are zero (no rank evidence)"
        out["signflip"] = {
            "p": None,
            "mode": "degenerate",
            "reason": "all paired differences are zero (no sign evidence)",
        }
        out["hl"] = {
            "estimate": 0.0,
            "lower": None,
            "upper": None,
            "reason": "all paired differences are zero",
        }
        out["rank_biserial"] = None
        return out

    if n >= 2:
        try:
            with warnings.catch_warnings(record=True):
                warnings.simplefilter("ignore")
                result = wilcoxon(values, zero_method="zsplit", alternative="two-sided",
                                  method="auto")
            out["wilcoxon"] = {
                "p": float(result.pvalue),
                "statistic": float(result.statistic),
                "reason": None,
            }
        except ValueError as exc:
            out["wilcoxon"]["reason"] = f"scipy refused: {exc}"
    else:
        out["wilcoxon"]["reason"] = "n=1: signed-rank test undefined"

    out["signflip"] = sign_flip_permutation(values, seed=seed, n_pairs=n)
    out["hl"] = hodges_lehmann(values)
    out["rank_biserial"] = rank_biserial(values)
    return out


def build_cells(table: dict, pairs: list[tuple[str, str]], alpha: float, seed: int):
    """Compute one cell per (atom, pair) plus the shared target universe."""
    cells = []
    for atom_index, (atom, _) in enumerate(ATOMS):
        for pair_index, (a_arm, b_arm) in enumerate(pairs):
            paired = sorted(
                target for (target, arm), _ in table.items()
                if arm == a_arm and (target, b_arm) in table
                and table[(target, arm)].get(atom, (None, None))[0] is not None
                and table[(target, b_arm)].get(atom, (None, None))[0] is not None
            )
            a_values = [table[(target, a_arm)][atom][0] for target in paired]
            b_values = [table[(target, b_arm)][atom][0] for target in paired]
            diffs = [a - b for a, b in zip(a_values, b_values)]

            binary = {"a": 0, "b": 0, "c": 0, "d": 0, "n": 0, "skipped": 0}
            for target in paired:
                a_exact = table[(target, a_arm)][atom][1]
                b_exact = table[(target, b_arm)][atom][1]
                if a_exact is None or b_exact is None:
                    binary["skipped"] += 1
                    continue
                if a_exact and b_exact:
                    binary["a"] += 1
                elif a_exact and not b_exact:
                    binary["b"] += 1
                elif not a_exact and b_exact:
                    binary["c"] += 1
                else:
                    binary["d"] += 1
            binary["n"] = binary["a"] + binary["b"] + binary["c"] + binary["d"]

            mcnemar = None
            mcnemar_reason = None
            if binary["b"] + binary["c"] == 0:
                mcnemar_reason = "b+c=0: no discordant pairs, exact McNemar undefined"
            else:
                mcnemar = mcnemar_exact(binary["b"], binary["c"])

            rd = None
            team = "—"
            if binary["n"] > 0:
                rd = newcombe_paired_rd(binary["a"], binary["b"], binary["c"], binary["d"])
                if rd is not None:
                    team = fmt_ci(rd["lower"], rd["upper"], 4)

            continuous = continuous_stats(diffs, alpha, seed + 1000 * atom_index + pair_index)
            cell = {
                "atom": atom,
                "arm_a": a_arm,
                "arm_b": b_arm,
                "n_paired": len(paired),
                "targets": paired,
                "binary": binary,
                "mcnemar": {"p": mcnemar, "reason": mcnemar_reason},
                "risk_difference": rd,
                "rd_ci": team,
                "median_a": statistics.median(a_values) if a_values else None,
                "median_b": statistics.median(b_values) if b_values else None,
                "mean_diff": (sum(diffs) / len(diffs)) if diffs else None,
                "continuous": continuous,
            }
            cells.append(cell)
    return cells


def apply_holm(cells) -> tuple[dict, list[dict]]:
    """Holm across all atom families, within each arm pair and test kind.

    The family is every atom (``c1``, ``t1``, ``g1``, ``h1``) for one arm pair
    and one test kind; a cell whose test is degenerate contributes no p-value
    and is not counted in ``m`` (it is never assigned a fabricated p).
    """
    getters = (
        ("mcnemar", lambda cell: cell["mcnemar"]["p"]),
        ("wilcoxon", lambda cell: cell["continuous"]["wilcoxon"]["p"]),
        ("signflip", lambda cell: cell["continuous"]["signflip"]["p"]),
    )
    adjusted = {kind: {} for kind, _ in getters}
    family_rows = []
    for kind, getter in getters:
        groups: dict[tuple[str, str], dict] = {}
        for cell in cells:
            groups.setdefault((cell["arm_a"], cell["arm_b"]), {})[id(cell)] = getter(cell)
        for (arm_a, arm_b), raw in groups.items():
            adjusted[kind].update(holm(raw))
            family_rows.append({
                "kind": kind,
                "arm_a": arm_a,
                "arm_b": arm_b,
                "m": sum(1 for value in raw.values() if value is not None),
            })
    family_rows.sort(key=lambda row: (natural_key(row["arm_a"]), natural_key(row["arm_b"]), row["kind"]))
    return adjusted, family_rows


def cost_table(rows: list[dict]) -> dict:
    """Per-arm medians of tokens/seconds/tool calls from row ``meta``."""
    collected: dict[str, dict[str, list[float]]] = {}
    counts: dict[str, int] = {}
    missing: dict[str, dict[str, int]] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("arm") is None:
            continue
        arm = str(row["arm"])
        meta = row.get("meta") or {}
        if not isinstance(meta, dict):
            meta = {}
        counts[arm] = counts.get(arm, 0) + 1
        bucket = collected.setdefault(arm, {"tokens": [], "seconds": [], "tool_calls": []})
        miss = missing.setdefault(arm, {"tokens": 0, "seconds": 0, "tool_calls": 0})
        for field in ("tokens", "seconds", "tool_calls"):
            value = meta.get(field, row.get(field))
            if value is None:
                miss[field] += 1
                continue
            try:
                bucket[field].append(float(value))
            except (TypeError, ValueError):
                miss[field] += 1
    summary = {}
    for arm, bucket in collected.items():
        summary[arm] = {}
        for field, values in bucket.items():
            summary[arm][field] = {
                "median": statistics.median(values) if values else None,
                "n": len(values),
                "missing": missing[arm][field],
            }
        summary[arm]["rows"] = counts[arm]
    return summary


def select_pairs(arms: list[str], baseline: str | None, pair_spec: str | None):
    """Return ``(pairs, baseline_label, note)``.

    Default: every other arm against ``--baseline``, or against arm ``2`` when
    present (the pinned bundle's treatment arm), else the last arm naturally.
    ``--pairs A:B,C:D`` overrides the derivation.
    """
    if pair_spec:
        pairs = []
        for token in re.split(r"[,\s]+", pair_spec.strip()):
            if not token:
                continue
            if ":" in token:
                left, right = token.split(":", 1)
            elif "vs" in token:
                left, right = token.split("vs", 1)
            else:
                raise StatsError(f"--pairs: cannot parse {token!r} (use A:B,C:D)")
            left, right = left.strip(), right.strip()
            if left not in arms or right not in arms:
                raise StatsError(f"--pairs: unknown arm in {token!r} (arms: {', '.join(arms)})")
            pairs.append((left, right))
        if not pairs:
            raise StatsError("--pairs is empty")
        baseline_label = pairs[0][1]
        return pairs, baseline_label, None

    base = baseline
    if base is None:
        if "2" in arms:
            base = "2"
        elif "baseline" in arms:
            base = "baseline"
        elif "control" in arms:
            base = "control"
        else:
            base = arms[-1]
    if base not in arms:
        raise StatsError(f"baseline arm {base!r} is not present (arms: {', '.join(arms)})")
    pairs = [(arm, base) for arm in arms if arm != base]
    note = None
    if not pairs:
        note = f"only one arm present ({arms[0]!r}); no paired tests"
    return pairs, base, note


def analyse(results_path: Path, corpus_path: Path | None, alpha: float, seed: int,
            baseline: str | None = None, pair_spec: str | None = None,
            strict: bool = False) -> dict:
    blob, rows, notes = load_results(results_path)
    table, row_notes = normalise_rows(rows)
    notes.extend(row_notes)
    corpus = None
    if corpus_path is not None and Path(corpus_path).is_file():
        try:
            corpus = load_json(corpus_path)
        except StatsError as exc:
            notes.append(f"corpus ignored: {exc}")
    elif corpus_path is not None:
        notes.append(f"corpus not found: {corpus_path}")

    arms = sorted({arm for _, arm in table}, key=natural_key)
    if not arms:
        raise StatsError(f"{results_path}: no usable rows")
    pairs, base, pair_note = select_pairs(arms, baseline, pair_spec)
    if pair_note:
        notes.append(pair_note)

    if strict:
        check_provenance(blob, rows, arms, corpus_path, notes)

    cells = build_cells(table, pairs, alpha, seed)
    holm_adjusted, holm_families = apply_holm(cells)

    if corpus is not None:
        truth_targets = corpus_target_ids(corpus)
        result_targets = {target for target, _ in table}
        unknown = sorted(result_targets - truth_targets) if truth_targets else []
        absent = sorted(truth_targets - result_targets) if truth_targets else []
        if unknown:
            notes.append(f"results contain {len(unknown)} target(s) not in the corpus: {', '.join(unknown[:5])}"
                         + (" ..." if len(unknown) > 5 else ""))
        if absent:
            notes.append(f"{len(absent)} corpus target(s) have no results: {', '.join(absent[:5])}"
                         + (" ..." if len(absent) > 5 else ""))

    return {
        "results_path": results_path,
        "results_sha256": sha256_file(results_path),
        "results_schema": blob.get("schema"),
        "corpus_path": corpus_path,
        "corpus": corpus,
        "arms": arms,
        "baseline": base,
        "pairs": pairs,
        "cells": cells,
        "holm": holm_adjusted,
        "holm_families": holm_families,
        "cost": cost_table(rows),
        "notes": notes,
        "alpha": alpha,
        "seed": seed,
        "strict": strict,
    }


def corpus_target_ids(corpus: dict) -> set[str]:
    ids = set()
    for target in corpus.get("targets", []):
        if isinstance(target, dict):
            identifier = target.get("id") or target.get("name")
            if identifier is not None:
                ids.add(str(identifier))
    return ids


# ---------------------------------------------------------------------------
# markdown
# ---------------------------------------------------------------------------
def render_markdown(result: dict) -> str:
    lines: list[str] = []
    alpha = result["alpha"]
    lines.append("# PI counterfactual eval — paired statistics")
    lines.append("")
    lines.append(f"- results: `{result['results_path']}` (sha256 `{result['results_sha256'][:16]}…`, "
                 f"schema `{result['results_schema']}`)")
    if result["corpus"] is not None:
        lines.append(f"- corpus: `{result['corpus_path']}` (schema `{result['corpus'].get('schema')}`, "
                     f"seed `{result['corpus'].get('seed')}`)")
    else:
        lines.append(f"- corpus: `{result['corpus_path']}` (not loaded)")
    lines.append(f"- alpha = {alpha}; baseline arm = `{result['baseline']}`; "
                 f"paired direction is **A − baseline**")
    lines.append(f"- exact match = atom score ≥ 1 − {EXACT_TOL:g} (or an explicit `*_exact` flag)")
    if result.get("strict"):
        lines.append("- strict provenance: arms are compared only when they agree on "
                     "corpus sha256 and model id (checked before any test ran)")
    lines.append(f"- sign-flip seed = {result['seed']}; exact enumeration when the paired "
                 f"target count n ≤ {SIGNFLIP_EXACT_LIMIT}, else {SIGNFLIP_DRAWS:,} draws "
                 f"(zero differences are sign-invariant)")
    lines.append("")

    if result["notes"]:
        lines.append("## Notes")
        for note in result["notes"]:
            lines.append(f"- {note}")
        lines.append("")

    lines.append("## Cost per arm (medians)")
    lines.append("")
    lines.append("| arm | rows | tokens (median) | seconds (median) | tool calls (median) | missing meta |")
    lines.append("|---|---|---|---|---|---|")
    for arm in sorted(result["cost"], key=natural_key):
        entry = result["cost"][arm]
        missing = sum(entry[field]["missing"] for field in ("tokens", "seconds", "tool_calls"))
        lines.append(
            f"| `{arm}` | {entry['rows']} | {fmt(entry['tokens']['median'], 0)} | "
            f"{fmt(entry['seconds']['median'], 2)} | {fmt(entry['tool_calls']['median'], 2)} | {missing} |"
        )
    lines.append("")

    if not result["cells"]:
        lines.append("_No paired cells: the bundle contains fewer than two arms._")
        lines.append("")
        return "\n".join(lines)

    for atom, title in ATOMS:
        atom_cells = [cell for cell in result["cells"] if cell["atom"] == atom]
        if not atom_cells:
            continue
        lines.append(f"## {atom} — {title}")
        lines.append("")
        lines.append("### Binary exact match")
        lines.append("")
        lines.append("| pair (A vs baseline) | n | a (both) | b (A only) | c (baseline only) | "
                     "d (neither) | RD [95% Newcombe CI] | McNemar exact p | Holm p |")
        lines.append("|---|---|---|---|---|---|---|---|---|")
        for cell in atom_cells:
            binary = cell["binary"]
            stat = cell["mcnemar"]
            holm_p = result["holm"]["mcnemar"][id(cell)]
            lines.append(
                f"| `{cell['arm_a']}` vs `{cell['arm_b']}` | {binary['n']} | {binary['a']} | "
                f"{binary['b']} | {binary['c']} | {binary['d']} | "
                f"{fmt_signed(cell['risk_difference']['estimate'] if cell['risk_difference'] else None, 3) if cell['risk_difference'] else '—'} "
                f"{cell['rd_ci']} | {fmt_p(stat['p'])} | {fmt_p(holm_p)} |"
            )
        lines.append("")
        degenerate = [cell for cell in atom_cells if cell["mcnemar"]["p"] is None]
        if degenerate:
            for cell in degenerate:
                lines.append(f"- **`{cell['arm_a']}` vs `{cell['arm_b']}`**: b+c=0 "
                             f"({cell['binary']['b']} wins / {cell['binary']['c']} losses, "
                             f"n={cell['binary']['n']}); {cell['mcnemar']['reason']}.")
            lines.append("")
        skipped = [cell for cell in atom_cells if cell["binary"]["skipped"]]
        for cell in skipped:
            lines.append(f"- `{cell['arm_a']}` vs `{cell['arm_b']}`: "
                         f"{cell['binary']['skipped']} row(s) had no exact-match value and were excluded from the 2x2.")
        if skipped:
            lines.append("")

        lines.append("### Continuous atom score")
        lines.append("")
        lines.append("| pair (A vs baseline) | n | median A | median B | HL diff [95% CI] | "
                     "Wilcoxon W | Wilcoxon p | Holm p | sign-flip p | Holm p | r_rb |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
        for cell in atom_cells:
            cont = cell["continuous"]
            hl = cont["hl"] or {}
            wil = cont["wilcoxon"]
            flip = cont["signflip"]
            lines.append(
                f"| `{cell['arm_a']}` vs `{cell['arm_b']}` | {cont['n']} | "
                f"{fmt(cell['median_a'])} | {fmt(cell['median_b'])} | "
                f"{fmt_signed(hl.get('estimate'))} {fmt_ci(hl.get('lower'), hl.get('upper'))} | "
                f"{fmt(wil.get('statistic'), 2)} | {fmt_p(wil.get('p'))} | "
                f"{fmt_p(result['holm']['wilcoxon'][id(cell)])} | "
                f"{fmt_p(flip.get('p'))}"
                f"{' (' + str(flip.get('mode', '')) + ')' if flip.get('p') is not None else ''} | "
                f"{fmt_p(result['holm']['signflip'][id(cell)])} | "
                f"{fmt_signed(cont.get('rank_biserial'), 3)} |"
            )
        lines.append("")
        for cell in atom_cells:
            cont = cell["continuous"]
            wil = cont["wilcoxon"]
            hl = cont["hl"] or {}
            if wil["p"] is None:
                lines.append(f"- **`{cell['arm_a']}` vs `{cell['arm_b']}`**: Wilcoxon p not reported — "
                             f"{wil['reason']}.")
            if hl.get("lower") is None:
                lines.append(f"- **`{cell['arm_a']}` vs `{cell['arm_b']}`**: HL CI "
                             f"{hl.get('reason')}.")
            if hl.get("ci_level") is not None and hl.get("lower") is not None:
                level = hl["ci_level"]
                if abs(level - (1 - alpha)) > 1e-9:
                    lines.append(f"- **`{cell['arm_a']}` vs `{cell['arm_b']}`**: HL interval has "
                                 f"{100 * level:.2f}% coverage (closest attainable to "
                                 f"{100 * (1 - alpha):.0f}% for n={hl['n_nonzero']}).")
        lines.append("")

    lines.append("## Holm–Bonferroni families")
    lines.append("")
    lines.append("One family per arm pair and test kind over the atoms "
                 "(`c1`, `t1`, `g1`, `h1`). Degenerate cells are excluded from `m`, not "
                 "assigned a p-value.")
    lines.append("")
    lines.append("| pair | test kind | m |")
    lines.append("|---|---|---|")
    for family in result["holm_families"]:
        lines.append(f"| `{family['arm_a']}` vs `{family['arm_b']}` | {family['kind']} | {family['m']} |")
    lines.append("")
    return "\n".join(lines)


def write_table(result: dict, out_path: Path) -> str:
    markdown = render_markdown(result)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(markdown + "\n", encoding="utf-8")
    return markdown


# ---------------------------------------------------------------------------
# manifest
# ---------------------------------------------------------------------------
def _resolve(path_value) -> Path | None:
    if not path_value:
        return None
    path = Path(str(path_value))
    if not path.is_absolute():
        path = REPO / path
    return path


def _sha_or_notes(path: Path | None, label: str, notes: list[str]):
    if path is None:
        notes.append(f"{label}: path unavailable")
        return None
    if not path.is_file():
        notes.append(f"{label}: file missing ({path})")
        return None
    return sha256_file(path)


def _git_commit() -> str | None:
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    commit = done.stdout.strip()
    return commit or None


def _pi_version() -> str | None:
    try:
        done = subprocess.run(["pi", "--version"], capture_output=True, text=True,
                              timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    text = (done.stdout or done.stderr).strip()
    return text.splitlines()[0] if text else None


def _corpus_target_files(target: dict):
    identifier = target.get("id") or target.get("name")
    paths = target.get("paths") or {}
    oracle = target.get("oracle") or paths.get("oracle")
    model = target.get("model") or paths.get("model")
    recorded_oracle = target.get("oracle_sha256") or (target.get("sha256") or {}).get("oracle")
    recorded_model = target.get("model_sha256") or (target.get("sha256") or {}).get("model")
    return identifier, oracle, model, recorded_oracle, recorded_model


def _rows_from_results(path: Path, notes: list[str]) -> list[dict]:
    if not path.is_file():
        return []
    try:
        _blob, rows, row_notes = load_results(path)
    except StatsError as exc:
        notes.append(f"results unreadable for manifest: {exc}")
        return []
    notes.extend(row_notes)
    return rows


def build_manifest(args, results_path: Path) -> dict:
    notes: list[str] = []
    corpus_path = Path(args.corpus)
    corpus = None
    corpus_sha = None
    if corpus_path.is_file():
        corpus_sha = sha256_file(corpus_path)
        try:
            corpus = load_json(corpus_path)
        except StatsError as exc:
            notes.append(f"corpus unreadable for manifest: {exc}")
    else:
        notes.append(f"corpus: file missing ({corpus_path})")

    results_sha = None
    if results_path.is_file():
        results_sha = sha256_file(results_path)
    else:
        notes.append(f"results: file missing ({results_path})")
    rows = _rows_from_results(results_path, notes)

    targets = []
    if corpus is not None:
        for target in corpus.get("targets", []):
            if not isinstance(target, dict):
                continue
            identifier, oracle, model, recorded_oracle, recorded_model = _corpus_target_files(target)
            oracle_path = _resolve(oracle)
            model_path = _resolve(model)
            observed_oracle = _sha_or_notes(oracle_path, f"target {identifier} oracle", notes)
            observed_model = _sha_or_notes(model_path, f"target {identifier} model", notes)
            if recorded_oracle and observed_oracle and recorded_oracle != observed_oracle:
                notes.append(f"target {identifier}: recorded oracle sha256 differs from disk")
            if recorded_model and observed_model and recorded_model != observed_model:
                notes.append(f"target {identifier}: recorded model sha256 differs from disk")
            targets.append({
                "id": identifier,
                "oracle": str(oracle) if oracle else None,
                "model": str(model) if model else None,
                "oracle_sha256_recorded": recorded_oracle,
                "oracle_sha256_observed": observed_oracle,
                "model_sha256_recorded": recorded_model,
                "model_sha256_observed": observed_model,
            })

    idb_map: dict[str, str] = {}
    sidecar_map: dict[str, str] = {}
    idb_dir = Path(args.idb_dir)
    if idb_dir.is_dir():
        for path in sorted(idb_dir.rglob("*")):
            if not path.is_file():
                continue
            suffix = path.suffix.lower()
            if suffix in (".i64", ".idb"):
                idb_map[str(path.relative_to(REPO) if path.is_relative_to(REPO) else path)] = sha256_file(path)
            elif suffix in (".til", ".id2", ".id0", ".nam"):
                sidecar_map[str(path.relative_to(REPO) if path.is_relative_to(REPO) else path)] = sha256_file(path)
        if not idb_map:
            notes.append(f"idb: no .i64/.idb under {idb_dir}")
    else:
        notes.append(f"idb: directory missing ({idb_dir})")

    campaign = corpus.get("campaign") if isinstance(corpus, dict) else None
    campaign = campaign if isinstance(campaign, dict) else {}
    model_id = (args.model or os.environ.get("PI_EVAL_MODEL")
                or campaign.get("model_id") or campaign.get("model")
                or (corpus or {}).get("model_id") or (corpus or {}).get("model"))
    if model_id is None:
        recorded_models = sorted({model for _sha, model in
                                  (row_provenance(row) for row in rows if isinstance(row, dict))
                                  if model})
        if recorded_models:
            model_id = recorded_models[0]
            if len(recorded_models) > 1:
                notes.append(f"rows record {len(recorded_models)} different model ids: "
                             f"{', '.join(recorded_models)}")
    if model_id is None:
        notes.append("campaign.model_id: no --model/PI_EVAL_MODEL and no corpus campaign metadata")

    temperature = args.temperature
    if temperature is None:
        env_temp = os.environ.get("PI_EVAL_TEMPERATURE")
        if env_temp not in (None, ""):
            try:
                temperature = float(env_temp)
            except ValueError:
                notes.append(f"PI_EVAL_TEMPERATURE={env_temp!r} is not a number")
        elif campaign.get("temperature") is not None:
            try:
                temperature = float(campaign["temperature"])
            except (TypeError, ValueError):
                notes.append(f"campaign.temperature={campaign.get('temperature')!r} is not a number")
        else:
            notes.append("campaign.temperature: no --temperature/PI_EVAL_TEMPERATURE and no corpus metadata")
    else:
        try:
            temperature = float(temperature)
        except ValueError:
            notes.append(f"--temperature={temperature!r} is not a number")
            temperature = None

    prompt_path = _resolve(args.prompt_template) if args.prompt_template else None
    prompt_sha = None
    if prompt_path is not None:
        prompt_sha = _sha_or_notes(prompt_path, "prompt_template", notes)
    else:
        recorded_prompt = (campaign.get("prompt_template_sha256")
                           or campaign.get("prompt_template_sha")
                           or (corpus or {}).get("prompt_template_sha256"))
        if isinstance(campaign.get("prompt_template"), dict):
            recorded_prompt = recorded_prompt or campaign["prompt_template"].get("sha256")
        if recorded_prompt:
            prompt_sha = recorded_prompt
        else:
            notes.append("campaign.prompt_template_sha256: no --prompt-template given "
                         "and no corpus campaign metadata")

    pi_version = _pi_version()
    if pi_version is None:
        notes.append("campaign.pi_version: `pi --version` unavailable")

    commit = _git_commit()
    if commit is None:
        notes.append("git_commit: not a git work tree (or git unavailable)")

    row_shas = sorted({corpus_sha_row for corpus_sha_row, _model in
                       (row_provenance(row) for row in rows if isinstance(row, dict))
                       if corpus_sha_row})
    if len(row_shas) > 1:
        notes.append(f"rows record {len(row_shas)} different corpus sha256 values: "
                     f"{', '.join(value[:16] + '…' for value in row_shas)}")
    elif row_shas and corpus_sha and row_shas[0] != corpus_sha:
        notes.append(f"rows were scored against corpus sha256 {row_shas[0][:16]}… "
                     f"but {corpus_path} is {corpus_sha[:16]}…")

    manifest = {
        "schema": SCHEMA_MANIFEST,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "results": {
            "path": str(results_path),
            "present": results_path.is_file(),
            "sha256": results_sha,
            "rows": len(rows),
        },
        "corpus": {
            "path": str(corpus_path),
            "present": corpus_path.is_file(),
            "sha256": corpus_sha,
            "schema": (corpus or {}).get("schema"),
            "seed": (corpus or {}).get("seed"),
        },
        "corpus_sha256": corpus_sha,
        "results_sha256": results_sha,
        "row_count": len(rows),
        "model_id": model_id,
        "prompt_sha256": prompt_sha,
        "targets": targets,
        "oracle_sha256": {
            item["id"]: item["oracle_sha256_observed"] for item in targets if item["id"] is not None
        },
        "model_sha256": {
            item["id"]: item["model_sha256_observed"] for item in targets if item["id"] is not None
        },
        "idb_sha256": idb_map,
        "ida_sidecar_sha256": sidecar_map,
        "campaign": {
            "model_id": model_id,
            "pi_version": pi_version,
            "temperature": temperature,
            "prompt_template": {
                "path": str(prompt_path) if prompt_path is not None else None,
                "sha256": prompt_sha,
            },
        },
        "git_commit": commit,
        "unavailable": notes,
    }
    return manifest


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------
def _check(checks: list[tuple[str, bool, str]], label: str, got, want, tol=0.0) -> None:
    if isinstance(want, (int, float)) and isinstance(got, (int, float)):
        ok = abs(float(got) - float(want)) <= tol
        detail = f"got {got!r}, want {want!r} (±{tol:g})"
    else:
        ok = got == want
        detail = f"got {got!r}, want {want!r}"
    checks.append((label, ok, detail))


def synthetic_bundle(directory: Path) -> tuple[Path, Path]:
    """Write a 12-target synthetic corpus + results with known effects.

    ``c1`` arm 1a beats the baseline on exactly six targets and loses on none
    (b=6, c=0), which is the McNemar example the ticket asks about.
    """
    targets = [f"syn{index:02d}" for index in range(12)]
    corpus = {
        "schema": "pi.eval.corpus/2",
        "seed": 424242,
        "toolchain": {"cc": "synthetic", "strip": "synthetic"},
        "invariant": {"ok": True, "statement": "synthetic selftest data"},
        "targets": [
            {
                "id": target,
                "family": "synthetic",
                "seed": 424242,
                "oracle": f"synthetic/{target}/oracle",
                "model": f"synthetic/{target}/model",
                "oracle_sha256": sha256_text(f"oracle:{target}"),
                "model_sha256": sha256_text(f"model:{target}"),
            }
            for target in targets
        ],
    }

    pass_sets = {
        "c1": {
            "1a": set(range(0, 8)),
            "1b": {0, 1, 2, 3, 6, 7},
            "2": {6, 7},
        },
        "t1": {
            "1a": {0, 1, 2, 3, 5, 6, 7},
            "1b": {5, 6, 7},
            "2": {5, 6, 7},
        },
        "g1": {
            "1a": {0, 1, 2, 3, 4, 8, 9},
            "1b": {0, 1, 8, 9},
            "2": {7, 8, 9},
        },
    }
    rows = []
    for arm in ("1a", "1b", "2"):
        for index, target in enumerate(targets):
            row = {
                "target": target,
                "arm": arm,
                "c1": 1.0 if index in pass_sets["c1"][arm] else 0.0,
                "t1": 1.0 if index in pass_sets["t1"][arm] else 0.0,
                "g1": 1.0 if index in pass_sets["g1"][arm] else 0.0,
                "meta": {
                    "model": "synthetic-model",
                    "tokens": 1000 + 10 * index + {"1a": 0, "1b": 100, "2": 200}[arm],
                    "seconds": 1.0 + 0.1 * index,
                    "tool_calls": 2 + (index % 3),
                },
            }
            rows.append(row)

    corpus_path = directory / "corpus.json"
    results_path = directory / "results.json"
    corpus_path.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    corpus_sha = sha256_file(corpus_path)
    for row in rows:
        row["corpus_sha256"] = corpus_sha
    results = {
        "schema": SCHEMA_RESULTS,
        "corpus_sha256": corpus_sha,
        "rows": rows,
        "summary": {},
    }
    results_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return corpus_path, results_path


def selftest(args) -> int:
    print("run_stats.py selftest — synthetic inputs with known effects")
    print()
    checks: list[tuple[str, bool, str]] = []

    # -- exact unit checks ---------------------------------------------------
    _check(checks, "McNemar exact p for 6 wins / 0 losses",
           float(binomtest(6, 6, 0.5).pvalue), 0.03125)
    _check(checks, "McNemar exact p for 0 wins / 6 losses",
           float(binomtest(0, 6, 0.5).pvalue), 0.03125)
    _check(checks, "McNemar degenerate b+c=0 has no p", mcnemar_exact(0, 0), None)

    reference = newcombe_paired_rd(1, 1, 7, 12)
    _check(checks, "Newcombe MOVER-W RD estimate (ratesci reference)",
           reference["estimate"], -0.2857142857142857, 1e-12)
    _check(checks, "Newcombe MOVER-W lower (ratesci: -0.5069)",
           reference["lower"], -0.5069, 5e-5)
    _check(checks, "Newcombe MOVER-W upper (ratesci: -0.0256)",
           reference["upper"], -0.0256, 5e-5)
    _check(checks, "Newcombe corr = 0 when ad-bc <= N/2",
           reference["correlation"], 0.0)
    ref2 = newcombe_paired_rd(20, 12, 2, 16)
    _check(checks, "Newcombe method 10 lower, x=(20,12,2,16)",
           ref2["lower"], 0.0562, 5e-5)
    _check(checks, "Newcombe method 10 upper, x=(20,12,2,16)",
           ref2["upper"], 0.3292, 5e-5)
    ref3 = newcombe_paired_rd(8, 3, 1, 2)
    _check(checks, "Newcombe method 10 lower, x=(8,3,1,2)",
           ref3["lower"], -0.1574, 5e-5)
    _check(checks, "Newcombe method 10 upper, x=(8,3,1,2)",
           ref3["upper"], 0.4136, 5e-5)

    flip = sign_flip_permutation([1, 2, 3, 4])
    _check(checks, "sign-flip exact p for [1,2,3,4] (2 of 16 patterns: all + and all -)",
           flip["p"], 0.125)
    _check(checks, "sign-flip degenerate all-zero differences",
           sign_flip_permutation([0, 0, 0])["p"], None)
    mc = sign_flip_permutation([1.0] * 21)
    _check(checks, "sign-flip switches to Monte-Carlo at n=21", mc["mode"], "monte-carlo")
    _check(checks, "sign-flip Monte-Carlo draw count", mc["draws"], 100000)
    _check(checks, "sign-flip Monte-Carlo p in (0,1]", 0.0 < mc["p"] <= 1.0, True)

    hl = hodges_lehmann([1, 2, 3, 4])
    _check(checks, "Hodges-Lehmann estimate for [1,2,3,4]", hl["estimate"], 2.5)
    _check(checks, "HL CI unbounded at n=4 (min p=0.125 > 0.05)", hl["lower"], None)
    _check(checks, "matched-pairs rank-biserial for [1,2,3,4]",
           rank_biserial([1, 2, 3, 4]), 1.0)
    hl6 = hodges_lehmann([1, 1, 1, 1, 1, 1])
    _check(checks, "HL CI for six equal +1 differences", (hl6["lower"], hl6["upper"]), (1.0, 1.0))

    adjusted = holm({"a": 0.01, "b": 0.03, "c": 0.04})
    _check(checks, "Holm adjusted p-values",
           (adjusted["a"], adjusted["b"], adjusted["c"]), (0.03, 0.06, 0.06), 1e-12)

    # -- end-to-end on synthetic files --------------------------------------
    directory = Path(tempfile.mkdtemp(prefix="pi_stats_selftest_"))
    corpus_path, results_path = synthetic_bundle(directory)
    result = analyse(results_path, corpus_path, alpha=0.05, seed=SEED)
    out_path = Path(args.out) if args.out is not None else directory / "table.md"
    markdown = write_table(result, out_path)
    print(f"synthetic corpus:  {corpus_path}")
    print(f"synthetic results: {results_path}")
    print(f"markdown table:    {out_path}")
    print()

    cell = next(item for item in result["cells"]
                if item["atom"] == "c1" and item["arm_a"] == "1a")
    _check(checks, "synthetic c1 1a-vs-2 b count", cell["binary"]["b"], 6)
    _check(checks, "synthetic c1 1a-vs-2 c count", cell["binary"]["c"], 0)
    _check(checks, "synthetic c1 1a-vs-2 McNemar p",
           cell["mcnemar"]["p"], 0.03125)
    _check(checks, "synthetic c1 1a-vs-2 RD", cell["risk_difference"]["estimate"], 0.5)
    _check(checks, "synthetic c1 1a-vs-2 HL estimate",
           cell["continuous"]["hl"]["estimate"], 1.0)
    _check(checks, "synthetic c1 1a-vs-2 Wilcoxon p",
           cell["continuous"]["wilcoxon"]["p"], 0.03125)
    _check(checks, "synthetic c1 1a-vs-2 sign-flip p",
           cell["continuous"]["signflip"]["p"], 0.03125)
    degenerate = next(item for item in result["cells"]
                      if item["atom"] == "t1" and item["arm_a"] == "1b")
    _check(checks, "synthetic t1 1b-vs-2 degenerate McNemar p",
           degenerate["mcnemar"]["p"], None)
    _check(checks, "synthetic t1 1b-vs-2 degenerate reason present",
           bool(degenerate["mcnemar"]["reason"]), True)
    _check(checks, "table.md written", out_path.is_file(), True)

    # -- strict provenance ---------------------------------------------------
    strict_result = analyse(results_path, corpus_path, alpha=0.05, seed=SEED, strict=True)
    _check(checks, "strict accepts one corpus sha256 and one model id",
           len(strict_result["cells"]) > 0, True)

    def _tamper(label, mutate):
        data = json.loads(results_path.read_text())
        mutate(data["rows"])
        path = directory / f"results_{label}.json"
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        try:
            analyse(path, corpus_path, alpha=0.05, seed=SEED, strict=True)
        except StatsError as exc:
            return str(exc)
        return ""

    sha_message = _tamper("tainted_corpus",
                          lambda rows: [row.update(corpus_sha256="0" * 64)
                                        for row in rows if row["arm"] == "1a"])
    _check(checks, "strict refuses an arm from another corpus sha256",
           "arms disagree on corpus sha256" in sha_message, True)
    model_message = _tamper("tainted_model",
                            lambda rows: [row["meta"].update(model="other-model")
                                          for row in rows if row["arm"] == "1b"])
    _check(checks, "strict refuses an arm run under another model id",
           "arms disagree on model id" in model_message, True)
    relaxed = analyse(directory / "results_tainted_corpus.json", corpus_path, 0.05, SEED)
    _check(checks, "non-strict analysis still compares the tainted bundle",
           len(relaxed["cells"]) > 0, True)


    print(markdown)
    print()
    failures = [item for item in checks if not item[1]]
    for label, ok, detail in checks:
        print(f"  [{'ok' if ok else 'MISMATCH'}] {label}: {detail}")
    print()
    if failures:
        print(f"selftest FAILED ({len(failures)} mismatch(es))")
        return 1
    print(f"selftest OK ({len(checks)} checks)")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Paired statistics for the PI counterfactual eval.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--results", type=Path, default=None,
                        help="scored bundle (defaults to eval/out/results.json)")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS,
                        help="corpus.json")
    parser.add_argument("--out", type=Path, default=None,
                        help="markdown output path (defaults to eval/out/table.md; selftest uses its temp dir)")
    parser.add_argument("--alpha", type=float, default=0.05,
                        help="two-sided significance level")
    parser.add_argument("--seed", type=int, default=SEED,
                        help="seed for the Monte-Carlo sign-flip draws")
    parser.add_argument("--baseline", default=None,
                        help="baseline arm label (default: '2' when present, else last arm)")
    parser.add_argument("--pairs", default=None,
                        help="explicit pairs, e.g. '1a:2,1b:2' (overrides --baseline)")
    parser.add_argument("--strict", action="store_true",
                        help="refuse to compare arms whose corpus sha256 or model id differ")
    parser.add_argument("--selftest", action="store_true",
                        help="run synthetic checks with known numbers and print their table")
    parser.add_argument("--manifest", action="store_true",
                        help="write the provenance manifest")
    parser.add_argument("--manifest-out", type=Path, default=DEFAULT_MANIFEST,
                        help="manifest output path")
    parser.add_argument("--model", default=None,
                        help="model id for the manifest (default PI_EVAL_MODEL or corpus campaign)")
    parser.add_argument("--temperature", default=None,
                        help="sampling temperature for the manifest")
    parser.add_argument("--prompt-template", type=Path, default=None,
                        help="prompt template file to hash into the manifest")
    parser.add_argument("--idb-dir", type=Path, default=HERE / "out",
                        help="directory scanned for .i64/.idb files")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest(args)

    results_path = Path(args.results) if args.results is not None else DEFAULT_RESULTS

    if args.manifest:
        manifest = build_manifest(args, results_path)
        out_path = Path(args.manifest_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(manifest, indent=2))
        if args.results is not None:
            # Explicit results request alongside --manifest: also render the table.
            result = analyse(results_path, args.corpus, args.alpha, args.seed,
                             baseline=args.baseline, pair_spec=args.pairs,
                             strict=args.strict)
            write_table(result, args.out if args.out is not None else DEFAULT_TABLE)
            print()
            print(render_markdown(result))
        return 0

    if not results_path.is_file():
        raise StatsError(
            f"results bundle not found: {results_path}\n"
            f"run eval/run_eval.py first, or try: python eval/run_stats.py --selftest"
        )
    result = analyse(results_path, args.corpus, args.alpha, args.seed,
                     baseline=args.baseline, pair_spec=args.pairs, strict=args.strict)
    write_table(result, args.out if args.out is not None else DEFAULT_TABLE)
    print(render_markdown(result))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except StatsError as exc:
        print(f"run_stats: FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
