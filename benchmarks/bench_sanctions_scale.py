"""Reproducible 10,000-entry Sanctions/PEP scale benchmark: Brute-Force vs Trigram Index."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from triageledger.compliance.sanctions import (
    IndexedSanctionsScreener,
    generate_synthetic_watchlist,
    screen_counterparty,
)

_POSITIVE_QUERIES: tuple[tuple[str, str], ...] = (
    ("Mulе Аgrеgаtоr Ltd", "CY"),  # Cyrillic homoglyph + typo
    ("Mule Aggregator Holdings", "CY"),
    ("Vektor Maritim Logistics", "PA"),  # Typo
    ("Nordic Shel Clearing", "LV"),  # Typo
    ("Kovalenko, Viktor", "UA"),  # Token swap
    ("Demirsoy Aylin", "TR"),  # Token swap
    ("Vector Maritime", "PA"),
    ("Aylin Demirsöy", "TR"),  # Diacritic
)

_BENIGN_QUERIES: tuple[str, ...] = (
    "Nordic Bakery GmbH",
    "Acme Cloud Software Inc",
    "Berlin Coffee Roasters",
    "Istanbul Textile Retail",
    "Munich Precision Optics",
    "Amsterdam Bike Mobility",
    "Vienna Classical Books",
    "Zurich Alpine Pharmacy",
    "Madrid Solar Panels",
    "Lisbon Ceramic Studio",
    "Prague Craft Furniture",
    "Warsaw Organic Foods",
)


def _pct(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, round(q * (len(sorted_vals) - 1)))
    return round(sorted_vals[idx], 3)


def run_sanctions_scale_benchmark(watchlist_size: int = 10_000) -> dict[str, Any]:
    watchlist = generate_synthetic_watchlist(size=watchlist_size, seed=42)

    t_build0 = time.perf_counter()
    indexed = IndexedSanctionsScreener(watchlist, max_candidates=64)
    index_build_ms = round((time.perf_counter() - t_build0) * 1000.0, 2)

    # 1. Measure Brute-Force O(N) on sample of queries
    brute_lats: list[float] = []
    brute_tp = 0
    for q, cc in _POSITIVE_QUERIES:
        t0 = time.perf_counter()
        res = screen_counterparty(q, country_code=cc, watchlist=watchlist)
        brute_lats.append((time.perf_counter() - t0) * 1000.0)
        if res.matched:
            brute_tp += 1

    # 2. Measure Trigram-Indexed on positive + benign queries (5 rounds for stable p95)
    idx_lats: list[float] = []
    idx_tp = 0
    idx_fp = 0
    for _ in range(5):
        for q, cc in _POSITIVE_QUERIES:
            t0 = time.perf_counter()
            res = indexed.screen(q, country_code=cc)
            idx_lats.append((time.perf_counter() - t0) * 1000.0)
            if res.matched:
                idx_tp += 1
        for q in _BENIGN_QUERIES:
            t0 = time.perf_counter()
            res = indexed.screen(q)
            idx_lats.append((time.perf_counter() - t0) * 1000.0)
            if res.matched:
                idx_fp += 1

    brute_lats.sort()
    idx_lats.sort()
    speedup = round(_pct(brute_lats, 0.50) / max(_pct(idx_lats, 0.50), 1e-6), 2)

    return {
        "benchmark": "triageledger_sanctions_10k_scale",
        "watchlist_size": watchlist_size,
        "index_build_ms": index_build_ms,
        "brute_force_o_n": {
            "p50_ms": _pct(brute_lats, 0.50),
            "p95_ms": _pct(brute_lats, 0.95),
            "recall": round(brute_tp / len(_POSITIVE_QUERIES), 4),
        },
        "trigram_indexed": {
            "p50_ms": _pct(idx_lats, 0.50),
            "p95_ms": _pct(idx_lats, 0.95),
            "recall": round(idx_tp / (5 * len(_POSITIVE_QUERIES)), 4),
            "benign_fpr": round(idx_fp / (5 * len(_BENIGN_QUERIES)), 4),
        },
        "median_speedup_x": speedup,
    }


def main() -> None:
    report = run_sanctions_scale_benchmark(watchlist_size=10_000)
    out = Path("benchmarks/results/sanctions_scale_benchmark.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
