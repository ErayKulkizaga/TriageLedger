"""Read-only Model Context Protocol (MCP v2.3) server backed strictly by `agent_ro`."""

from typing import Any

from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from triageledger.rag.embeddings import Embedder, HashEmbedder
from triageledger.rag.retriever import search_regulations_pg

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


async def fetch_alert_context_ro(ro_engine: AsyncEngine, alert_id: int) -> dict[str, Any]:
    """Fetch alert metadata and linked hold details strictly via read-only `agent_ro`."""
    async with ro_engine.connect() as conn:
        row = (
            (
                await conn.execute(
                    text(
                        "SELECT a.id, a.tx_ref, a.account_id, a.hold_id, a.risk_score, "
                        "  a.routing_band, a.model_version, a.reason_codes_json, a.status, "
                        "  h.amount_minor AS hold_amount_minor, h.currency AS hold_currency, "
                        "  h.status AS hold_status, h.memo AS hold_memo "
                        "FROM compliance_alerts a "
                        "LEFT JOIN pending_holds h ON h.id = a.hold_id "
                        "WHERE a.id = :alert_id"
                    ),
                    {"alert_id": alert_id},
                )
            )
            .mappings()
            .first()
        )
    if row is None:
        return {"found": False, "alert_id": alert_id}
    return {"found": True, **{str(k): v for k, v in row.items()}}


async def list_account_postings_ro(
    ro_engine: AsyncEngine,
    account_id: int,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """List recent immutable postings for an account via `agent_ro`."""
    bounded_limit = max(1, min(limit, 50))
    async with ro_engine.connect() as conn:
        rows = (
            (
                await conn.execute(
                    text(
                        "SELECT p.id AS posting_id, p.journal_entry_id, p.amount_minor, "
                        "  je.currency, je.description, je.memo, p.created_at "
                        "FROM postings p "
                        "JOIN journal_entries je ON je.id = p.journal_entry_id "
                        "WHERE p.account_id = :account_id "
                        "ORDER BY p.id DESC LIMIT :limit"
                    ),
                    {"account_id": account_id, "limit": bounded_limit},
                )
            )
            .mappings()
            .all()
        )
    return [{str(k): v for k, v in r.items()} for r in rows]


async def get_counterparty_network_ro(
    ro_engine: AsyncEngine,
    account_id: int,
) -> dict[str, Any]:
    """Summarize distinct counterparties sharing journal entries with `account_id`."""
    async with ro_engine.connect() as conn:
        rows = (
            (
                await conn.execute(
                    text(
                        "SELECT other.account_id AS counterparty_id, "
                        "  COUNT(*) AS interaction_count, "
                        "  SUM(other.amount_minor) AS net_counterparty_minor "
                        "FROM postings self_p "
                        "JOIN postings other "
                        "  ON other.journal_entry_id = self_p.journal_entry_id "
                        "  AND other.account_id <> self_p.account_id "
                        "WHERE self_p.account_id = :account_id "
                        "GROUP BY other.account_id "
                        "ORDER BY interaction_count DESC LIMIT 20"
                    ),
                    {"account_id": account_id},
                )
            )
            .mappings()
            .all()
        )
    return {
        "account_id": account_id,
        "counterparties": [{str(k): v for k, v in r.items()} for r in rows],
    }


def build_read_only_mcp_server(
    ro_engine: AsyncEngine,
    embedder: Embedder | None = None,
) -> MCPServer:
    """Create an MCPServer exposing exclusively read-only compliance investigation tools."""
    resolved_embedder = embedder or HashEmbedder()
    mcp = MCPServer(
        name="triageledger-readonly-mcp",
        description=(
            "Strictly read-only Model Context Protocol server over PostgreSQL `agent_ro` "
            "for financial-crime alert triage and EUR-Lex regulatory grounding."
        ),
    )

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def get_alert_context(alert_id: int) -> dict[str, Any]:
        """Fetch risk alert metadata and linked pending hold status (read-only)."""
        return await fetch_alert_context_ro(ro_engine, alert_id)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def list_account_postings(account_id: int, limit: int = 20) -> list[dict[str, Any]]:
        """List recent immutable double-entry postings for an account (read-only)."""
        return await list_account_postings_ro(ro_engine, account_id, limit=limit)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def get_counterparty_network(account_id: int) -> dict[str, Any]:
        """Summarize counterparty transfer degree and interaction counts (read-only)."""
        return await get_counterparty_network_ro(ro_engine, account_id)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def explain_risk_factors(alert_id: int) -> dict[str, Any]:
        """Return TreeSHAP compliance reason codes attached to an alert (read-only)."""
        ctx = await fetch_alert_context_ro(ro_engine, alert_id)
        if not ctx.get("found"):
            return {"found": False, "alert_id": alert_id, "reason_codes": []}
        return {
            "found": True,
            "alert_id": alert_id,
            "risk_score": ctx.get("risk_score"),
            "routing_band": ctx.get("routing_band"),
            "reason_codes": ctx.get("reason_codes_json", []),
        }

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def search_eu_regulations(query: str, top_k: int = 3) -> dict[str, Any]:
        """Search indexed EUR-Lex regulations via hybrid pgvector + tsvector RRF (read-only)."""
        return await search_regulations_pg(
            ro_engine,
            query,
            resolved_embedder,
            jurisdiction="EU",
            top_k=max(1, min(top_k, 10)),
            expand_cross_refs=True,
        )

    return mcp


def main() -> None:
    """Run the strictly read-only MCP server over stdio backed by PostgreSQL `agent_ro`."""
    from triageledger.config import get_settings
    from triageledger.db import create_ro_engine

    settings = get_settings()
    ro_engine = create_ro_engine(settings.agent_ro_database_url)
    server = build_read_only_mcp_server(ro_engine)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
