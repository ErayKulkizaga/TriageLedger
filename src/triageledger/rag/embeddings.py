"""Lightweight ONNX embeddings/reranking (fastembed) and deterministic test embedder."""

import hashlib
import re
from typing import Protocol

import numpy as np

_TOKEN_RE = re.compile(r"[a-z0-9]+")


class Embedder(Protocol):
    """Protocol for 384-dimensional dense document and query embedders."""

    def embed_documents(self, texts: list[str]) -> np.ndarray:
        """Embed a batch of documents into L2-normalized vectors `(N, 384)`."""
        ...

    def embed_query(self, query: str) -> np.ndarray:
        """Embed a single query string into an L2-normalized `(384,)` vector."""
        ...


class FastEmbedder:
    """CPU-light ONNX dense embedder (`BAAI/bge-small-en-v1.5`, MIT, zero PyTorch)."""

    def __init__(self, model_name: str = "BAAI/bge-small-en-v1.5") -> None:
        self.model_name = model_name
        self._model: object | None = None

    def _get_model(self) -> object:
        if self._model is None:
            from fastembed import TextEmbedding

            self._model = TextEmbedding(model_name=self.model_name)
        return self._model

    def embed_documents(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, 384), dtype=np.float32)
        model = self._get_model()
        vectors = np.asarray(list(model.embed(texts)), dtype=np.float32)  # type: ignore[attr-defined]
        norms = np.linalg.norm(vectors, axis=1, keepdims=True)
        return vectors / np.clip(norms, 1e-12, None)

    def embed_query(self, query: str) -> np.ndarray:
        return self.embed_documents([query])[0]


class FastReranker:
    """CPU-light ONNX cross-encoder reranker (`Xenova/ms-marco-MiniLM-L-6-v2`, Apache-2.0)."""

    def __init__(self, model_name: str = "Xenova/ms-marco-MiniLM-L-6-v2") -> None:
        self.model_name = model_name
        self._model: object | None = None

    def _get_model(self) -> object:
        if self._model is None:
            from fastembed.rerank.cross_encoder import TextCrossEncoder

            self._model = TextCrossEncoder(model_name=self.model_name)
        return self._model

    def score(self, query: str, documents: list[str]) -> list[float]:
        if not documents:
            return []
        model = self._get_model()
        return [float(s) for s in model.rerank(query, documents)]  # type: ignore[attr-defined]


class HashEmbedder:
    """Zero-download deterministic 384-dim feature-hashing embedder for offline CI tests."""

    def __init__(self, dim: int = 384) -> None:
        self.dim = dim

    def _embed_one(self, text: str) -> np.ndarray:
        vec = np.zeros(self.dim, dtype=np.float32)
        tokens = _TOKEN_RE.findall(text.lower())
        bigrams = [f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)]
        for tok in [*tokens, *bigrams]:
            digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % self.dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign
        norm = float(np.linalg.norm(vec))
        return vec / max(norm, 1e-12)

    def embed_documents(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        return np.vstack([self._embed_one(t) for t in texts])

    def embed_query(self, query: str) -> np.ndarray:
        return self._embed_one(query)
