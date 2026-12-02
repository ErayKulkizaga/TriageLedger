"""FastAPI router exposing read-only hybrid regulatory search over agent_ro."""

from typing import Any

from fastapi import APIRouter, Query, Request

from triageledger.rag.embeddings import Embedder, FastEmbedder, HashEmbedder
from triageledger.rag.retriever import search_regulations_pg

router = APIRouter(prefix="/v1", tags=["rag"])


def _resolve_embedder(provider: str, model_name: str) -> Embedder:
    if provider == "hash":
        return HashEmbedder()
    return FastEmbedder(model_name=model_name)


@router.get("/regulations/search")
async def search_regulations_endpoint(
    request: Request,
    q: str = Query(..., min_length=2, max_length=256),
    jurisdiction: str = Query(default="EU", min_length=2, max_length=8),
    top_k: int = Query(default=5, ge=1, le=10),
) -> dict[str, Any]:
    settings = request.app.state.settings
    embedder = _resolve_embedder(settings.embedding_provider, settings.embedding_model)
    return await search_regulations_pg(
        request.app.state.ro_engine,
        q,
        embedder,
        jurisdiction=jurisdiction,
        top_k=top_k,
        expand_cross_refs=True,
    )
