"""One-command sandbox seeder validating synthetic economy, EUR-Lex RAG, and `/workbench`."""

import asyncio
import json
from typing import Any

from triageledger.data.generator import EconomyConfig, generate_economy
from triageledger.rag.corpus import load_eu_corpus
from triageledger.workbench.service import WorkbenchService


async def seed_demo_async() -> dict[str, Any]:
    """Generate 55k ledger summary, load EUR-Lex corpus, and warm `/workbench` queue."""
    accounts_df, tx_df, summary = generate_economy(
        EconomyConfig(seed=42, num_days=90, num_accounts=1_500, target_transactions=55_000)
    )
    corpus = load_eu_corpus()
    workbench = WorkbenchService()
    cases = await workbench.list_cases()
    return {
        "accounts_generated": len(accounts_df),
        "transactions_generated": len(tx_df),
        "fraud_rate": round(float(summary.get("fraud_rate", 0.0)), 4),
        "eur_lex_chunks_loaded": len(corpus),
        "workbench_cases_ready": len(cases),
        "endpoints": {
            "workbench_ui": "http://127.0.0.1:8000/workbench",
            "openapi_docs": "http://127.0.0.1:8000/docs",
            "prometheus_metrics": "http://127.0.0.1:8000/metrics",
            "audit_verify": "http://127.0.0.1:8000/v1/audit/verify",
        },
    }


def main() -> None:
    """CLI entrypoint for `make seed-demo`."""
    print(json.dumps(asyncio.run(seed_demo_async()), indent=2))


if __name__ == "__main__":
    main()
