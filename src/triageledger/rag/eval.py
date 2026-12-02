"""4-way RAG ablation evaluator over the 60-query EUR-Lex golden dataset."""

import json
import time
from pathlib import Path
from typing import Any

from triageledger.rag.corpus import load_eu_corpus
from triageledger.rag.embeddings import Embedder, FastEmbedder, FastReranker
from triageledger.rag.retriever import InMemoryHybridRetriever


def load_golden_queries(
    golden_path: Path = Path("evals/rag/golden_60.jsonl"),
) -> list[dict[str, Any]]:
    """Load golden RAG evaluation queries from JSONL."""
    lines = [
        line.strip()
        for line in golden_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return [json.loads(line) for line in lines]


def run_rag_ablation(
    *,
    corpus_dir: Path = Path("data/regulations/eu"),
    golden_path: Path = Path("evals/rag/golden_60.jsonl"),
    embedder: Embedder | None = None,
    reranker: FastReranker | None = None,
) -> dict[str, Any]:
    """Benchmark lexical, dense, hybrid RRF, and hybrid RRF + ONNX rerank modes."""
    chunks = load_eu_corpus(corpus_dir)
    queries = load_golden_queries(golden_path)
    resolved_embedder = embedder or FastEmbedder()
    resolved_reranker = reranker or FastReranker()
    retriever = InMemoryHybridRetriever(chunks, resolved_embedder, resolved_reranker)

    modes = ("lexical_only", "dense_only", "hybrid_rrf", "hybrid_rrf_rerank")
    results: list[dict[str, Any]] = []

    for mode in modes:
        recall_hits = 0
        recall_total = 0
        mrr_sum = 0.0
        citation_prec_sum = 0.0
        citation_denom = 0
        abstention_correct = 0
        latencies_ms: list[float] = []

        for item in queries:
            q_text = str(item["query"])
            answerable = bool(item["answerable"])
            expected = set(item["expected_uids"])

            t0 = time.perf_counter()
            out = retriever.search(q_text, mode=mode, top_k=5, expand_cross_refs=True)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

            abstained = bool(out["abstained"])
            if answerable:
                recall_total += 1
                if not abstained:
                    retrieved = list(out["expanded_uids"])
                    top5_plus_refs = set(retrieved)
                    # Recall@5 (with 1-hop cross-reference support)
                    matched = len(expected & top5_plus_refs)
                    if matched == len(expected):
                        recall_hits += 1

                    # MRR@10 over primary + expanded ranking
                    rr = 0.0
                    for rank_idx, uid in enumerate(retrieved[:10], start=1):
                        if uid in expected:
                            rr = 1.0 / rank_idx
                            break
                    mrr_sum += rr

                    # Citation precision on top-2 primary results
                    primary_top2 = list(out["uids"])[:2]
                    if primary_top2:
                        citation_prec_sum += sum(1 for u in primary_top2 if u in expected) / len(
                            primary_top2
                        )
                    citation_denom += 1
            else:
                if abstained:
                    abstention_correct += 1

        unanswerable_total = sum(1 for q in queries if not q["answerable"])
        latencies_ms.sort()
        p95_idx = min(len(latencies_ms) - 1, int(round(0.95 * (len(latencies_ms) - 1))))

        results.append(
            {
                "mode": mode,
                "recall_at_5": round(recall_hits / max(recall_total, 1), 4),
                "mrr_at_10": round(mrr_sum / max(recall_total, 1), 4),
                "citation_precision_top2": round(
                    citation_prec_sum / max(citation_denom, 1),
                    4,
                ),
                "abstention_accuracy": round(
                    abstention_correct / max(unanswerable_total, 1),
                    4,
                ),
                "p95_latency_ms": round(latencies_ms[p95_idx], 2) if latencies_ms else 0.0,
            }
        )

    return {
        "corpus_chunks": len(chunks),
        "golden_queries": len(queries),
        "answerable_queries": sum(1 for q in queries if q["answerable"]),
        "unanswerable_queries": sum(1 for q in queries if not q["answerable"]),
        "modes": results,
    }
