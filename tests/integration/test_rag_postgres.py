"""Live PostgreSQL pgvector + tsvector RRF integration tests over agent_ro."""

import os

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from triageledger.config import Settings
from triageledger.db import create_ro_engine, create_rw_engine
from triageledger.main import create_app
from triageledger.rag.corpus import load_eu_corpus
from triageledger.rag.embeddings import HashEmbedder
from triageledger.rag.retriever import ingest_chunks_pg, search_regulations_pg

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("RUN_DB_INTEGRATION_TESTS") != "1",
        reason="Set RUN_DB_INTEGRATION_TESTS=1 to run live PostgreSQL integration tests.",
    ),
]


async def test_pgvector_hybrid_rag_and_cross_reference_over_agent_ro() -> None:
    settings = Settings(embedding_provider="hash")
    rw_engine = create_rw_engine(settings.database_url)
    ro_engine = create_ro_engine(settings.agent_ro_database_url)
    embedder = HashEmbedder()
    chunks = load_eu_corpus()

    try:
        count = await ingest_chunks_pg(rw_engine, chunks, embedder)
        assert count == 34

        res = await search_regulations_pg(
            ro_engine,
            "Classification Rules for High-Risk AI Systems Annex III creditworthiness",
            embedder,
            jurisdiction="EU",
            top_k=3,
            expand_cross_refs=True,
        )
        assert res["abstained"] is False
        all_uids = [h["chunk_uid"] for h in res["hits"]]
        assert "32024R1689:Art-6" in all_uids
        assert "32024R1689:Annex-III-5b" in all_uids

        # Test HTTP endpoint using agent_ro internally
        app = create_app(settings)
        async with app.router.lifespan_context(app):
            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                http_res = await client.get(
                    "/v1/regulations/search",
                    params={
                        "q": "Strong Customer Authentication SCA exemptions",
                        "top_k": 3,
                    },
                )
                assert http_res.status_code == 200
                body = http_res.json()
                uids = [h["chunk_uid"] for h in body["hits"]]
                assert "32015L2366:Art-97" in uids
                assert "32015L2366:Art-98" in uids

        # Verify agent_ro cannot mutate regulation_chunks
        with pytest.raises(DBAPIError):
            async with ro_engine.begin() as conn:
                await conn.execute(text("DELETE FROM regulation_chunks"))
    finally:
        await rw_engine.dispose()
        await ro_engine.dispose()
