"""Unit tests for EUR-Lex corpus cross-references, RRF fusion, and 60-query integrity."""

from triageledger.rag.corpus import load_eu_corpus
from triageledger.rag.embeddings import HashEmbedder
from triageledger.rag.eval import load_golden_queries
from triageledger.rag.retriever import InMemoryHybridRetriever, rrf_fuse


def test_eu_corpus_loads_and_extracts_cross_references() -> None:
    chunks = load_eu_corpus()
    assert len(chunks) == 64
    by_uid = {c.chunk_uid: c for c in chunks}

    assert "32024R1689:Annex-III-5b" in by_uid["32024R1689:Art-6"].referenced_articles
    assert "32015L2366:Art-98" in by_uid["32015L2366:Art-97"].referenced_articles
    assert "32024R1624:Art-71" in by_uid["32024R1624:Art-69"].referenced_articles
    assert "32022R2554:Art-19" in by_uid["32022R2554:Art-18"].referenced_articles
    assert "32023R1113:Art-5" in by_uid["32023R1113:Art-4"].referenced_articles
    assert "32024R0886:Art-5c" in by_uid
    assert "32024R0886:Art-5d" in by_uid


def test_rrf_fusion_and_abstention_gate() -> None:
    fused = rrf_fuse(
        ["doc_a", "doc_b", "doc_c"],
        ["doc_b", "doc_d", "doc_a"],
        k=60,
    )
    ranked_uids = [uid for uid, _ in fused]
    assert ranked_uids[0] in {"doc_a", "doc_b"}
    assert set(ranked_uids[:2]) == {"doc_a", "doc_b"}

    chunks = load_eu_corpus()
    retriever = InMemoryHybridRetriever(chunks, HashEmbedder(), reranker=None)
    hit = retriever.search(
        "EU AI Act Annex III creditworthiness financial fraud exception",
        mode="hybrid_rrf",
        top_k=5,
        expand_cross_refs=True,
    )
    assert hit["abstained"] is False
    assert "32024R1689:Annex-III-5b" in hit["expanded_uids"]

    abstained = retriever.search(
        "sourdough rye bread fermentation temperature",
        mode="hybrid_rrf",
        top_k=5,
    )
    assert abstained["abstained"] is True


def test_golden_60_jsonl_integrity() -> None:
    chunks = load_eu_corpus()
    valid_uids = {c.chunk_uid for c in chunks}
    queries = load_golden_queries()

    assert len(queries) == 60
    answerable = [q for q in queries if q["answerable"]]
    unanswerable = [q for q in queries if not q["answerable"]]
    assert len(answerable) == 45
    assert len(unanswerable) == 15

    for q in answerable:
        expected = q["expected_uids"]
        assert len(expected) >= 1
        for uid in expected:
            assert uid in valid_uids

    for q in unanswerable:
        assert q["expected_uids"] == []
