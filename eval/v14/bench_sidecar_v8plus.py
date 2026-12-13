#!/usr/bin/env python3
"""Reproducible cold-vs-warm v4.graph.json sidecar benchmark on the 24 real v8plus queries.

Measures:
  1. Cold in-memory call-graph index build + query execution (deleting any existing
     `.v4.graph.json` sidecar first)
  2. Warm sidecar reload + query execution (clearing in-process RAM cache, loading
     from `.v4.graph.json` on disk)
  3. Exact-match verification against pre-registered compiler-derived ground truth
     (`eval/out/corpus_v8plus.json`).

Writes unedited JSON to `eval/out/v14_cpp_vtable/sidecar_latency_bench.json`.
"""
from __future__ import annotations

import json
from pathlib import Path
import statistics
import sys
import time

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "server") not in sys.path:
    sys.path.insert(0, str(REPO / "server"))

from pi_ida import graph, session  # noqa: E402
from pi_ida.analysis import callgraph  # noqa: E402


def _run_query(t: dict) -> tuple[bool, int]:
    kind = t["kind"]
    q = t["query"]
    if kind == "callers":
        res = graph.callers(int(q["func_ea"], 16))
        got = sorted(res["answer"])
        return got == sorted(t["answer"]), len(got)
    if kind == "xrefs":
        res = graph.xrefs(int(q["global_ea"], 16))
        got = sorted(res["answer"])
        return got == sorted(t["answer"]), len(got)
    if kind == "reach":
        res = graph.reach(int(q["func_ea"], 16), int(q["k"]))
        got = sorted(res["answer"])
        return got == sorted(t["answer"]), len(got)
    if kind == "depth_count":
        res = graph.depth(int(q["entry_ea"], 16), int(q["depth"]))
        want = int(t["truth"]["count"]) if isinstance(t.get("truth"), dict) and "count" in t["truth"] else len(t["answer"])
        return int(res["count"]) == want, int(res["count"])
    raise ValueError(f"unknown kind: {kind}")


def main() -> int:
    corpus_path = REPO / "eval" / "out" / "corpus_v8plus.json"
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    by_bin: dict[str, list[dict]] = {}
    for t in corpus["targets"]:
        by_bin.setdefault(t["binary_path"], []).append(t)

    per_binary: list[dict] = []
    per_query: list[dict] = []
    all_exact = 0
    total_q = 0

    for bin_rel, targets in by_bin.items():
        bin_path = (REPO / bin_rel).resolve()
        st = session.open_target(bin_path)
        try:
            # 1. Remove any pre-existing sidecar so the first build is truly cold
            sidecar = callgraph._sidecar_path(str(st["sha256"]), str(st.get("idb_sha256") or ""))
            if sidecar is not None and sidecar.exists():
                sidecar.unlink()
            callgraph.invalidate_cache()

            t_cold0 = time.perf_counter()
            idx_cold = callgraph._graph_index()
            cold_build_ms = round((time.perf_counter() - t_cold0) * 1000.0, 2)
            assert idx_cold.get("sidecar_hit") is False

            # 2. Clear RAM cache and reload from `.v4.graph.json` sidecar on disk
            callgraph.invalidate_cache()
            t_warm0 = time.perf_counter()
            idx_warm = callgraph._graph_index()
            warm_load_ms = round((time.perf_counter() - t_warm0) * 1000.0, 2)
            assert idx_warm.get("sidecar_hit") is True

            per_binary.append({
                "binary": bin_path.name,
                "n_funcs": len(idx_warm["nodes"]),
                "vtables_detected": int((idx_warm.get("vtable_stats") or {}).get("vtables", 0)),
                "virtual_edges_inferred": int((idx_warm.get("vtable_stats") or {}).get("virtual_edges", 0)),
                "cold_index_build_ms": cold_build_ms,
                "warm_sidecar_load_ms": warm_load_ms,
                "sidecar_bytes": sidecar.stat().st_size if (sidecar is not None and sidecar.exists()) else 0,
            })

            # 3. Time every query against the warm in-memory index loaded from sidecar
            for t in targets:
                tq0 = time.perf_counter()
                ok, n_out = _run_query(t)
                q_ms = round((time.perf_counter() - tq0) * 1000.0, 3)
                all_exact += int(ok)
                total_q += 1
                per_query.append({
                    "id": t["id"],
                    "binary": bin_path.name,
                    "kind": t["kind"],
                    "exact": ok,
                    "result_size": n_out,
                    "warm_query_ms": q_ms,
                })
        finally:
            session.close_target(save=False)

    qemu_multi = [
        q["warm_query_ms"]
        for q in per_query
        if q["binary"] == "qemu_aarch64.stripped" and q["kind"] in ("reach", "depth_count")
    ]
    all_q_ms = [q["warm_query_ms"] for q in per_query]

    summary = {
        "benchmark": "v4_graph_sidecar_v8plus",
        "corpus": "eval/out/corpus_v8plus.json",
        "exact_match": f"{all_exact}/{total_q}",
        "all_pure_c_vtables_zero": all(b["vtables_detected"] == 0 for b in per_binary),
        "warm_query_ms_min": round(min(all_q_ms), 3),
        "warm_query_ms_median": round(statistics.median(all_q_ms), 3),
        "warm_query_ms_mean": round(statistics.mean(all_q_ms), 3),
        "warm_query_ms_max": round(max(all_q_ms), 3),
        "qemu_multihop_warm_query_ms": qemu_multi,
        "per_binary": per_binary,
        "per_query": per_query,
    }
    out_path = REPO / "eval" / "out" / "v14_cpp_vtable" / "sidecar_latency_bench.json"
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "per_query"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
