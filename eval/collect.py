#!/usr/bin/env python3
"""Bundle per-arm answers into the scored results file consumed by run_stats.py.

Reads ``<out-dir>/<id>/arm{0,1,1b,2,1h,1bh,2h}.json``, scores each against the
corpus truth with score.py, and writes ``pi.eval.results/1``.  Missing arm files
are skipped, never imputed.  Rows whose ``meta.dry_run`` is set are dropped.

Answer arms contribute the ``c1``/``t1``/``g1`` atoms; harness arms contribute
``h1``, the 0/1 verdict the runner computed (and re-derivable from the stored
``harness.c`` with ``score.py --h1``).

Every answer is pinned to the corpus it was produced against: the sha256 that
the runner records in the answer's ``meta`` (``corpus_sha256``, or
``meta.corpus.sha256`` / ``meta.corpus.path``) when present, otherwise the
sha256 of the ``--corpus`` file used for scoring.  Answers produced against a
different corpus are refused outright: mixing them would silently pair arms
that never saw the same targets.  The pinned sha is copied onto every row as
``corpus_sha256`` so ``run_stats.py --strict`` can re-check it later.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score  # noqa: E402

ARMS = (
    ("0", "arm0.json"),
    ("1a", "arm1.json"),
    ("1b", "arm1b.json"),
    ("2", "arm2.json"),
    ("1h", "arm1h.json"),
    ("1bh", "arm1bh.json"),
    ("2h", "arm2h.json"),
)
HARNESS_ARMS = {"1h", "1bh", "2h"}
ATOMS = ("c1", "t1", "g1", "h1")


def natural_key(label):
    """Sort arm labels (``1a`` < ``1b`` < ``2`` < ``10``) naturally."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", str(label))]


def _sha_from_path(recorded_path, answer_path: Path):
    """sha256 of a corpus path recorded inside an answer, or ``None``."""
    if not recorded_path:
        return None
    candidate = Path(str(recorded_path))
    if candidate.is_absolute():
        options = [candidate]
    else:
        options = [Path.cwd() / candidate, answer_path.parent / candidate]
        options.extend(parent / candidate for parent in answer_path.parents[:5])
    for option in options:
        if option.is_file():
            return score.sha256_file(option)
    return None


def answer_corpus_sha256(ans: dict, meta: dict, answer_path: Path):
    """Corpus sha256 the runner recorded for one answer, or ``None``."""
    for source in (ans, meta):
        if isinstance(source, dict) and source.get("corpus_sha256"):
            return str(source["corpus_sha256"])
    for source in (ans, meta):
        corpus = source.get("corpus") if isinstance(source, dict) else None
        if not isinstance(corpus, dict):
            continue
        if corpus.get("sha256"):
            return str(corpus["sha256"])
        digest = _sha_from_path(corpus.get("path"), answer_path)
        if digest:
            return digest
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", default="eval/out/corpus.json")
    ap.add_argument("--out-dir", default=None,
                    help="directory holding <target>/arm*.json (default: the corpus directory)")
    ap.add_argument("--results", default="eval/out/results.json",
                    help="scored bundle to write")
    ap.add_argument("--out", default=None,
                    help="deprecated alias for --results")
    a = ap.parse_args()

    corpus_path = Path(a.corpus)
    corpus = json.loads(corpus_path.read_text())
    corpus_sha = score.sha256_file(corpus_path)
    base = Path(a.out_dir) if a.out_dir else corpus_path.parent
    out_path = Path(a.out) if a.out else Path(a.results)

    pending, refusals, skipped_dry = [], [], 0
    for t in corpus["targets"]:
        tid = t["id"]
        for arm, fname in ARMS:
            p = base / tid / fname
            if not p.is_file():
                continue
            ans = json.loads(p.read_text())
            meta = ans.get("meta") if isinstance(ans.get("meta"), dict) else {}
            if meta.get("dry_run") or ans.get("dry_run"):
                skipped_dry += 1
                continue  # fabricated answers must never enter a scored bundle
            recorded = answer_corpus_sha256(ans, meta, p) or corpus_sha
            if recorded != corpus_sha:
                refusals.append(f"{p}: produced against corpus sha256 {recorded} "
                                f"but --corpus {corpus_path} is {corpus_sha}")
                continue
            pending.append((tid, arm, ans, meta, recorded))

    if refusals:
        print("collect: refusing to mix rows from different corpora:", file=sys.stderr)
        for line in refusals:
            print(f"  {line}", file=sys.stderr)
        print(f"collect: {len(refusals)} answer(s) rejected; {out_path} not written", file=sys.stderr)
        return 2

    rows, counts = [], {}
    for tid, arm, ans, meta, recorded in pending:
        t = next(item for item in corpus["targets"] if item["id"] == tid)
        row = {"id": tid, "arm": arm, "corpus_sha256": recorded, "meta": meta}
        if arm in HARNESS_ARMS:
            h1 = ans.get("h1") if isinstance(ans.get("h1"), dict) else {}
            row["h1"] = 1.0 if h1.get("verdict") == 1 else 0.0
            row["h1_reason"] = str(h1.get("reason") or "")
        else:
            row["c1"] = score.score_c1(ans.get("c1") or {}, t, shape="auto")
            row["t1"] = score.score_t1(
                (ans.get("t1") or {}).get("sources") or [], t["truth"]["t1"]["sources"]
            )
            row["g1"] = score.score_g1(
                (ans.get("g1") or {}).get("witness") or "",
                t["truth"]["g1"]["gate_ea"],
                corpus={"targets": [t]},
            )
        rows.append(row)
        counts[arm] = counts.get(arm, 0) + 1

    summary = {}
    for arm, n in counts.items():
        summary[arm] = {"n": n}
        for atom in ATOMS:
            values = [
                r[atom]
                for r in rows
                if r["arm"] == arm and isinstance(r.get(atom), (int, float))
            ]
            if values:
                summary[arm][atom] = round(sum(values) / len(values), 3)

    out = {"schema": "pi.eval.results/1",
           "corpus_sha256": corpus_sha,
           "rows": rows, "summary": summary}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")

    print(f"{'arm':>4} {'n':>3} " + " ".join(f"{atom:>6}" for atom in ATOMS))
    for arm in sorted(summary, key=natural_key):
        s = summary[arm]
        cells = " ".join(
            f"{s[atom]:6.3f}" if atom in s else f"{'-':>6}" for atom in ATOMS
        )
        print(f"{arm:>4} {s['n']:3d} {cells}")
    if skipped_dry:
        print(f"skipped {skipped_dry} dry-run answer(s)")
    print(f"wrote {out_path} ({len(rows)} rows, corpus sha256 {corpus_sha[:16]}…)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
