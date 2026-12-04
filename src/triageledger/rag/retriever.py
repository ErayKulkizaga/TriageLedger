"""Hybrid pgvector + tsvector RRF retrieval, cross-reference expansion, and abstention gate."""

import math
import re
from collections import Counter, defaultdict
from typing import Any

import numpy as np
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncEngine

from triageledger.rag.corpus import RegulationChunkInput
from triageledger.rag.embeddings import Embedder, FastReranker
from triageledger.rag.models import RegulationChunk

_WORD_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text_val: str) -> list[str]:
    return _WORD_RE.findall(text_val.lower())


def rrf_fuse(
    lexical_ranks: list[str],
    dense_ranks: list[str],
    k: int = 60,
) -> list[tuple[str, float]]:
    """Fuse lexical and dense ranked UID lists using Reciprocal Rank Fusion."""
    scores: dict[str, float] = defaultdict(float)
    for rank_idx, uid in enumerate(lexical_ranks, start=1):
        scores[uid] += 1.0 / (k + rank_idx)
    for rank_idx, uid in enumerate(dense_ranks, start=1):
        scores[uid] += 1.0 / (k + rank_idx)
    return sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))


def _vector_literal(vec: np.ndarray) -> str:
    return "[" + ",".join(f"{float(v):.6f}" for v in vec.tolist()) + "]"


async def ingest_chunks_pg(
    engine: AsyncEngine,
    chunks: list[RegulationChunkInput],
    embedder: Embedder,
) -> int:
    """Idempotently upsert regulation chunks and dense embeddings into PostgreSQL."""
    if not chunks:
        return 0
    texts = [f"{c.regulation_name} {c.article_ref} {c.title}\n{c.body_text}" for c in chunks]
    vectors = embedder.embed_documents(texts)

    rows = [
        {
            "chunk_uid": c.chunk_uid,
            "celex_id": c.celex_id,
            "regulation_name": c.regulation_name,
            "jurisdiction": c.jurisdiction,
            "article_ref": c.article_ref,
            "title": c.title,
            "body_text": c.body_text,
            "source_url": c.source_url,
            "referenced_articles": c.referenced_articles,
            "embedding": vectors[idx].tolist(),
        }
        for idx, c in enumerate(chunks)
    ]

    stmt = pg_insert(RegulationChunk).values(rows)
    upsert_stmt = stmt.on_conflict_do_update(
        index_elements=[RegulationChunk.chunk_uid],
        set_={
            "celex_id": stmt.excluded.celex_id,
            "regulation_name": stmt.excluded.regulation_name,
            "jurisdiction": stmt.excluded.jurisdiction,
            "article_ref": stmt.excluded.article_ref,
            "title": stmt.excluded.title,
            "body_text": stmt.excluded.body_text,
            "source_url": stmt.excluded.source_url,
            "referenced_articles": stmt.excluded.referenced_articles,
            "embedding": stmt.excluded.embedding,
        },
    )
    async with engine.begin() as conn:
        await conn.execute(upsert_stmt)
    return len(rows)


async def search_regulations_pg(
    ro_engine: AsyncEngine,
    query: str,
    embedder: Embedder,
    *,
    jurisdiction: str = "EU",
    top_k: int = 5,
    expand_cross_refs: bool = True,
) -> dict[str, Any]:
    """Run hybrid tsvector + pgvector HNSW RRF search strictly via the read-only `agent_ro` role."""
    q_vec = embedder.embed_query(query)
    q_vec_lit = _vector_literal(q_vec)

    async with ro_engine.connect() as conn:
        lex_rows = (
            (
                await conn.execute(
                    text(
                        "SELECT chunk_uid, "
                        "  ts_rank_cd(tsv, websearch_to_tsquery('english', :q)) AS lex_score "
                        "FROM regulation_chunks "
                        "WHERE jurisdiction = :jur "
                        "  AND tsv @@ websearch_to_tsquery('english', :q) "
                        "ORDER BY lex_score DESC LIMIT 20"
                    ),
                    {"q": query, "jur": jurisdiction},
                )
            )
            .mappings()
            .all()
        )

        dense_rows = (
            (
                await conn.execute(
                    text(
                        "SELECT chunk_uid, "
                        "  1.0 - (embedding <=> CAST(:q_vec AS vector)) AS cosine_sim "
                        "FROM regulation_chunks "
                        "WHERE jurisdiction = :jur "
                        "ORDER BY embedding <=> CAST(:q_vec AS vector) ASC LIMIT 20"
                    ),
                    {"q_vec": q_vec_lit, "jur": jurisdiction},
                )
            )
            .mappings()
            .all()
        )

        lexical_ranks = [str(r["chunk_uid"]) for r in lex_rows]
        dense_ranks = [str(r["chunk_uid"]) for r in dense_rows]
        top_lex = float(lex_rows[0]["lex_score"]) if lex_rows else 0.0
        top_dense = float(dense_rows[0]["cosine_sim"]) if dense_rows else 0.0

        fused = rrf_fuse(lexical_ranks, dense_ranks, k=60)[:top_k]
        selected_uids = [uid for uid, _ in fused]
        if not selected_uids:
            return {"query": query, "abstained": True, "hits": [], "cross_referenced_uids": []}

        hit_rows = (
            (
                await conn.execute(
                    text(
                        "SELECT chunk_uid, celex_id, regulation_name, jurisdiction, "
                        "article_ref, title, body_text, source_url, referenced_articles "
                        "FROM regulation_chunks WHERE chunk_uid = ANY(:uids)"
                    ),
                    {"uids": selected_uids},
                )
            )
            .mappings()
            .all()
        )
        by_uid = {str(r["chunk_uid"]): dict(r) for r in hit_rows}

        cross_ref_uids: list[str] = []
        if expand_cross_refs:
            for uid in selected_uids:
                item = by_uid.get(uid)
                if not item:
                    continue
                for ref_uid in item.get("referenced_articles", []):
                    if ref_uid not in by_uid and ref_uid not in cross_ref_uids:
                        cross_ref_uids.append(str(ref_uid))

            if cross_ref_uids:
                ref_rows = (
                    (
                        await conn.execute(
                            text(
                                "SELECT chunk_uid, celex_id, regulation_name, jurisdiction, "
                                "article_ref, title, body_text, source_url, referenced_articles "
                                "FROM regulation_chunks WHERE chunk_uid = ANY(:uids)"
                            ),
                            {"uids": cross_ref_uids},
                        )
                    )
                    .mappings()
                    .all()
                )
                for r in ref_rows:
                    by_uid[str(r["chunk_uid"])] = dict(r)

    ordered_hits: list[dict[str, Any]] = []
    for uid, rrf_score in fused:
        if uid in by_uid:
            entry = dict(by_uid[uid])
            entry["rrf_score"] = round(rrf_score, 6)
            entry["expanded_from_cross_ref"] = False
            ordered_hits.append(entry)
    for ref_uid in cross_ref_uids:
        if ref_uid in by_uid:
            entry = dict(by_uid[ref_uid])
            entry["rrf_score"] = 0.0
            entry["expanded_from_cross_ref"] = True
            ordered_hits.append(entry)

    abstained = top_lex <= 0.0 and top_dense < 0.35
    return {
        "query": query,
        "abstained": abstained,
        "hits": ordered_hits,
        "cross_referenced_uids": cross_ref_uids,
    }


class InMemoryHybridRetriever:
    """In-memory BM25 + dense vector + RRF + ONNX cross-encoder retriever for fast ablation."""

    def __init__(
        self,
        chunks: list[RegulationChunkInput],
        embedder: Embedder,
        reranker: FastReranker | None = None,
    ) -> None:
        self.chunks = chunks
        self.by_uid = {c.chunk_uid: c for c in chunks}
        self.embedder = embedder
        self.reranker = reranker

        texts = [f"{c.regulation_name} {c.article_ref} {c.title}\n{c.body_text}" for c in chunks]
        self.doc_texts = texts
        self.doc_vectors = embedder.embed_documents(texts)

        # Precompute BM25 statistics
        self.doc_tokens = [_tokenize(t) for t in texts]
        self.doc_tfs = [Counter(toks) for toks in self.doc_tokens]
        self.doc_lens = [len(toks) for toks in self.doc_tokens]
        self.avg_dl = sum(self.doc_lens) / max(len(self.doc_lens), 1)
        df_counts: Counter[str] = Counter()
        for tf in self.doc_tfs:
            for tok in tf:
                df_counts[tok] += 1
        n_docs = len(chunks)
        self.idf = {
            tok: math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5)) for tok, df in df_counts.items()
        }

    def _bm25_scores(self, query: str) -> list[float]:
        q_tokens = _tokenize(query)
        k1 = 1.5
        b = 0.75
        scores: list[float] = []
        for idx, tf in enumerate(self.doc_tfs):
            dl = self.doc_lens[idx]
            s = 0.0
            for q_tok in q_tokens:
                freq = tf.get(q_tok, 0)
                if freq == 0:
                    continue
                idf = self.idf.get(q_tok, 0.0)
                denom = freq + k1 * (1.0 - b + b * (dl / max(self.avg_dl, 1.0)))
                s += idf * ((freq * (k1 + 1.0)) / denom)
            scores.append(s)
        return scores

    def search(
        self,
        query: str,
        *,
        mode: str = "hybrid_rrf_rerank",
        top_k: int = 5,
        expand_cross_refs: bool = True,
    ) -> dict[str, Any]:
        """Run one of `lexical_only`, `dense_only`, `hybrid_rrf`, `hybrid_rrf_rerank`."""
        lex_scores = self._bm25_scores(query)
        lex_ranked_idx = sorted(range(len(self.chunks)), key=lambda i: (-lex_scores[i], i))
        lex_ranks = [self.chunks[i].chunk_uid for i in lex_ranked_idx if lex_scores[i] > 0.0][:20]
        top_lex = max(lex_scores) if lex_scores else 0.0

        q_vec = self.embedder.embed_query(query)
        dense_sims = (self.doc_vectors @ q_vec).tolist()
        dense_ranked_idx = sorted(range(len(self.chunks)), key=lambda i: (-dense_sims[i], i))
        dense_ranks = [self.chunks[i].chunk_uid for i in dense_ranked_idx][:20]
        top_dense = max(dense_sims) if dense_sims else 0.0

        if mode == "lexical_only":
            ordered_uids = lex_ranks[:top_k]
            abstained = top_lex < 4.5
        elif mode == "dense_only":
            ordered_uids = dense_ranks[:top_k]
            abstained = top_dense < 0.60
        elif mode == "hybrid_rrf":
            fused = rrf_fuse(lex_ranks, dense_ranks, k=60)[:top_k]
            ordered_uids = [uid for uid, _ in fused]
            abstained = top_lex < 4.5 and top_dense < 0.60
        elif mode == "hybrid_rrf_rerank":
            fused = rrf_fuse(lex_ranks, dense_ranks, k=60)[:6]
            candidate_uids = [uid for uid, _ in fused]
            if self.reranker is not None and candidate_uids:
                cand_docs = [
                    f"{self.by_uid[u].article_ref} {self.by_uid[u].title}: "
                    f"{self.by_uid[u].body_text[:360]}"
                    for u in candidate_uids
                ]
                ce_scores = self.reranker.score(query, cand_docs)
                reranked = sorted(
                    zip(candidate_uids, ce_scores, strict=True),
                    key=lambda pair: -pair[1],
                )
                ordered_uids = [u for u, _ in reranked[:top_k]]
                top_ce = reranked[0][1]
                abstained = top_ce < -4.5
            else:
                ordered_uids = candidate_uids[:top_k]
                abstained = top_lex < 4.5 and top_dense < 0.60
        else:
            raise ValueError(f"Unsupported retrieval mode: {mode}")

        if abstained:
            return {"query": query, "abstained": True, "uids": [], "expanded_uids": []}

        expanded_uids = list(ordered_uids)
        if expand_cross_refs:
            for uid in ordered_uids[:3]:
                for ref_uid in self.by_uid[uid].referenced_articles:
                    if ref_uid not in expanded_uids:
                        expanded_uids.append(ref_uid)

        return {
            "query": query,
            "abstained": False,
            "uids": ordered_uids,
            "expanded_uids": expanded_uids,
        }
