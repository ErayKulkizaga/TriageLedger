"""Live PostgreSQL integration tests for compliance_alerts queue and agent_ro isolation."""

import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import insert, text
from sqlalchemy.exc import DBAPIError

from triageledger.config import Settings
from triageledger.db import create_ro_engine
from triageledger.main import create_app
from triageledger.risk.models import ComplianceAlert

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("RUN_DB_INTEGRATION_TESTS") != "1",
        reason="Set RUN_DB_INTEGRATION_TESTS=1 to run live PostgreSQL integration tests.",
    ),
]


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


async def test_compliance_alerts_api_and_ro_isolation() -> None:
    settings = Settings()
    app = create_app(settings)
    ro_engine = create_ro_engine(settings.agent_ro_database_url)
    try:
        async with app.router.lifespan_context(app):
            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                sys_id = (
                    await client.post(
                        "/v1/accounts",
                        json={
                            "external_ref": _uid("sys-al"),
                            "currency": "EUR",
                            "account_type": "system",
                        },
                    )
                ).json()["id"]
                acc_a = (
                    await client.post(
                        "/v1/accounts",
                        json={
                            "external_ref": _uid("cust-ala"),
                            "currency": "EUR",
                            "account_type": "customer",
                        },
                    )
                ).json()["id"]
                acc_b = (
                    await client.post(
                        "/v1/accounts",
                        json={
                            "external_ref": _uid("cust-alb"),
                            "currency": "EUR",
                            "account_type": "customer",
                        },
                    )
                ).json()["id"]

                await client.post(
                    "/v1/transfers",
                    headers={"Idempotency-Key": _uid("seed-al")},
                    json={
                        "source_account_id": sys_id,
                        "dest_account_id": acc_a,
                        "currency": "EUR",
                        "amount_minor": 20_000,
                    },
                )
                hold_id = (
                    await client.post(
                        "/v1/holds",
                        headers={"Idempotency-Key": _uid("hold-al")},
                        json={
                            "source_account_id": acc_a,
                            "dest_account_id": acc_b,
                            "currency": "EUR",
                            "amount_minor": 9_500,
                            "reason": "mule_passthrough",
                        },
                    )
                ).json()["hold_id"]

                tx_ref = _uid("alert-tx")
                async with app.state.rw_engine.begin() as conn:
                    await conn.execute(
                        insert(ComplianceAlert).values(
                            tx_ref=tx_ref,
                            account_id=acc_a,
                            hold_id=hold_id,
                            risk_score=0.92,
                            routing_band="HOLD_FOR_TRIAGE",
                            model_version="lgbm_cal_v1",
                            reason_codes_json=[
                                {
                                    "reason_code": "RC_01_RAPID_MULE_PASSTHROUGH",
                                    "feature": "pass_through_ratio_1h",
                                    "shap_value": 2.41,
                                }
                            ],
                            status="open",
                        )
                    )

                resp = await client.get("/v1/alerts?status=open&limit=20")
                assert resp.status_code == 200
                alerts = resp.json()
                matched = [a for a in alerts if a["tx_ref"] == tx_ref]
                assert len(matched) == 1
                assert matched[0]["hold_id"] == hold_id
                assert matched[0]["routing_band"] == "HOLD_FOR_TRIAGE"

        # Verify agent_ro can read compliance_alerts but cannot mutate them
        async with ro_engine.connect() as conn:
            res = await conn.execute(
                text("SELECT routing_band FROM compliance_alerts WHERE tx_ref = :ref"),
                {"ref": tx_ref},
            )
            assert res.scalar_one() == "HOLD_FOR_TRIAGE"

        with pytest.raises(DBAPIError):
            async with ro_engine.begin() as conn:
                await conn.execute(
                    text("UPDATE compliance_alerts SET status = 'approved_release'"),
                )
    finally:
        await ro_engine.dispose()
