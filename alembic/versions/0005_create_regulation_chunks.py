"""Create regulation_chunks table with pgvector HNSW and English tsvector GIN indexes.

Revision ID: 0005_create_regulation_chunks
Revises: 0004_create_compliance_alerts
Create Date: 2026-12-02 22:54:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0005_create_regulation_chunks"
down_revision: str | Sequence[str] | None = "0004_create_compliance_alerts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "regulation_chunks",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("chunk_uid", sa.String(length=128), nullable=False),
        sa.Column("celex_id", sa.String(length=32), nullable=False),
        sa.Column("regulation_name", sa.String(length=64), nullable=False),
        sa.Column("jurisdiction", sa.String(length=8), nullable=False),
        sa.Column("article_ref", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("body_text", sa.Text(), nullable=False),
        sa.Column("source_url", sa.String(length=256), nullable=False),
        sa.Column(
            "referenced_articles",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("embedding", Vector(384), nullable=False),
        sa.Column(
            "tsv",
            postgresql.TSVECTOR(),
            sa.Computed(
                "to_tsvector('english', coalesce(article_ref, '') || ' ' || "
                "coalesce(title, '') || ' ' || coalesce(body_text, ''))",
                persisted=True,
            ),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regulation_chunks")),
        sa.UniqueConstraint("chunk_uid", name=op.f("uq_regulation_chunks_chunk_uid")),
    )
    op.create_index(
        "ix_regulation_chunks_jurisdiction_celex",
        "regulation_chunks",
        ["jurisdiction", "celex_id"],
        unique=False,
    )
    op.create_index(
        "ix_regulation_chunks_embedding_hnsw",
        "regulation_chunks",
        ["embedding"],
        unique=False,
        postgresql_using="hnsw",
        postgresql_ops={"embedding": "vector_cosine_ops"},
    )
    op.create_index(
        "ix_regulation_chunks_tsv_gin",
        "regulation_chunks",
        ["tsv"],
        unique=False,
        postgresql_using="gin",
    )


def downgrade() -> None:
    op.drop_index("ix_regulation_chunks_tsv_gin", table_name="regulation_chunks")
    op.drop_index("ix_regulation_chunks_embedding_hnsw", table_name="regulation_chunks")
    op.drop_index("ix_regulation_chunks_jurisdiction_celex", table_name="regulation_chunks")
    op.drop_table("regulation_chunks")
