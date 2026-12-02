"""SQLAlchemy 2.0 ORM model for EUR-Lex regulatory chunks with pgvector and FTS."""

from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import BigInteger, Computed, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR
from sqlalchemy.orm import Mapped, mapped_column

from triageledger.db import Base


class RegulationChunk(Base):
    """Hierarchical article/annex chunk with 384-dim dense vector and English tsvector."""

    __tablename__ = "regulation_chunks"
    __table_args__ = (
        Index("ix_regulation_chunks_jurisdiction_celex", "jurisdiction", "celex_id"),
        Index(
            "ix_regulation_chunks_embedding_hnsw",
            "embedding",
            postgresql_using="hnsw",
            postgresql_ops={"embedding": "vector_cosine_ops"},
        ),
        Index("ix_regulation_chunks_tsv_gin", "tsv", postgresql_using="gin"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    chunk_uid: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    celex_id: Mapped[str] = mapped_column(String(32), nullable=False)
    regulation_name: Mapped[str] = mapped_column(String(64), nullable=False)
    jurisdiction: Mapped[str] = mapped_column(String(8), nullable=False, default="EU")
    article_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    body_text: Mapped[str] = mapped_column(Text, nullable=False)
    source_url: Mapped[str] = mapped_column(String(256), nullable=False)
    referenced_articles: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )
    embedding: Mapped[list[float]] = mapped_column(Vector(384), nullable=False)
    tsv: Mapped[Any] = mapped_column(
        TSVECTOR,
        Computed(
            "to_tsvector('english', coalesce(article_ref, '') || ' ' || "
            "coalesce(title, '') || ' ' || coalesce(body_text, ''))",
            persisted=True,
        ),
        nullable=False,
    )
