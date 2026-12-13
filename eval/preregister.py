#!/usr/bin/env python3
"""Freeze a benchmark design before any result is seen.

Writes ``eval/BENCHMARK_PREREG.json``: corpus hashes, target ids, arms,
endpoints, multiplicity control and the per-family hypothesis.  Refuses to
overwrite unless ``--force`` is given, because a pre-registration that can be
edited after the fact is not one.

Usage::

    .venv/bin/python eval/preregister.py \
        --family v8plus --corpus eval/out/corpus_v8plus.json \
        --arms bare8p scaff8p --hypothesis "..." \
        --model commandcode/deepseek/deepseek-v4.1-flash \
        [--second-model commandcode/deepseek/deepseek-v4-pro]

Families may be added in one call by repeating ``--family``/``--corpus``
(one hypothesis applies per family, given in the same order).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "BENCHMARK_PREREG.json"

PRIMARY = "itt_exact: timeouts and turn-cap kills score 0.0, never dropped"
SECONDARY = [
    "jaccard: paired Wilcoxon signed-rank, zero_method=zsplit",
    "median_token_ratio: arm token median / baseline token median",
    "median_wallclock_ratio: arm seconds median / baseline seconds median",
]


def corpus_digest(path: Path) -> tuple[str, list[str], int, str]:
    raw = path.read_bytes()
    doc = json.loads(raw)
    targets = doc.get("targets") or []
    ids = [str(t.get("id")) for t in targets]
    schema = str(doc.get("schema") or "")
    return hashlib.sha256(raw).hexdigest(), ids, len(targets), schema


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--family", action="append", required=True)
    ap.add_argument("--corpus", action="append", required=True)
    ap.add_argument("--arms", action="append", required=True, help="comma-separated arm list, once per family")
    ap.add_argument("--hypothesis", action="append", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--second-model", default=None)
    ap.add_argument("--budget-min", type=int, default=30)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)

    if not (len(args.family) == len(args.corpus) == len(args.hypothesis) == len(args.arms)):
        ap.error("--family, --corpus, --hypothesis and --arms must be given the same number of times")

    families = []
    for family, corpus, hypothesis, arms in zip(args.family, args.corpus, args.hypothesis, args.arms):
        path = Path(corpus)
        if not path.is_file():
            ap.error(f"corpus not found: {path}")
        sha, ids, n, schema = corpus_digest(path)
        if len(set(ids)) != n:
            ap.error(f"{path}: duplicate target ids")
        families.append(
            {
                "family": family,
                "corpus": str(path),
                "corpus_sha256": sha,
                "corpus_schema": schema,
                "n_targets": n,
                "target_ids": ids,
                "arms": [a.strip() for a in arms.split(",") if a.strip()],
                "hypothesis": hypothesis,
            }
        )

    doc = {
        "schema": "pi.prereg/1",
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": args.model,
        "second_model": args.second_model,
        "budget_minutes_per_run": args.budget_min,
        "pairing": "within-target; every target is run by every arm with the same prompt and timeout",
        "blocking": "by binary where a family spans more than one; report pooled exact McNemar and per-block CMH",
        "primary_endpoint": PRIMARY,
        "secondary_endpoints": SECONDARY,
        "multiplicity": "Holm-Bonferroni across primary and secondary endpoints",
        "stop_rule": "no arm may be dropped for slow or wrong answers; a timeout is a 0.0",
        "families": families,
    }

    if OUT.exists() and not args.force:
        print(f"refusing to overwrite {OUT} (pre-registration is immutable); use --force", file=sys.stderr)
        return 2
    OUT.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {OUT}")
    for fam in families:
        print(f"  {fam['family']}: {fam['n_targets']} targets, sha {fam['corpus_sha256'][:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
