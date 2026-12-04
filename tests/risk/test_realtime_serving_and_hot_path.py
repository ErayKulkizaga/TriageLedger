"""Unit tests for real-time `<5 ms` ML + Sanctions risk serving and `/v1/risk/score`."""

from pathlib import Path

import httpx
import lightgbm as lgb
import numpy as np
import pytest

from triageledger.main import create_app
from triageledger.risk.serving import (
    RealTimeRiskScorer,
    ScoreTransactionRequest,
    save_serving_artifact,
)


def test_realtime_risk_scorer_routes_benign_sanctions_and_mule_cases() -> None:
    scorer = RealTimeRiskScorer(
        booster_path=Path("nonexistent_model.txt"),
        meta_path=Path("nonexistent_meta.json"),
    )

    # 1. Clean low-value retail payment -> AUTO_APPROVE
    clean = scorer.score(
        ScoreTransactionRequest(
            amount_minor=4_500,
            counterparty_name="Nordic Bakery GmbH",
        )
    )
    assert clean.routing_band == "AUTO_APPROVE"
    assert clean.sanctions_tier == "CLEAR"
    assert clean.risk_score < 0.075
    assert clean.scoring_latency_ms < 50.0

    # 2. High pass-through mule ring -> HOLD_FOR_TRIAGE with reason codes
    mule = scorer.score(
        ScoreTransactionRequest(
            amount_minor=910_000,
            near_threshold_flag=1,
            pass_through_ratio_1h=0.96,
            shared_device_account_degree=6,
            amount_zscore_30d=4.1,
            is_new_beneficiary=1,
            is_new_device=1,
        )
    )
    assert mule.routing_band == "HOLD_FOR_TRIAGE"
    codes = {r.reason_code for r in mule.reason_codes}
    assert "RC_01_RAPID_MULE_PASSTHROUGH" in codes
    assert "RC_02_SHARED_DEVICE_RING" in codes

    # 3. Sanctions hit overrides even a tiny amount -> HOLD_FOR_TRIAGE + RC_00
    sanctions = scorer.score(
        ScoreTransactionRequest(
            amount_minor=1_000,
            counterparty_name="Mule Agregator Ltd",
        )
    )
    assert sanctions.sanctions_tier == "BLOCK_SANCTIONS"
    assert sanctions.routing_band == "HOLD_FOR_TRIAGE"
    assert sanctions.risk_score >= 0.99
    assert any(r.reason_code == "RC_00_SANCTIONS_WATCHLIST_HIT" for r in sanctions.reason_codes)


def test_zero_pickle_lgbm_booster_save_and_load_roundtrip(tmp_path: Path) -> None:
    rng = np.random.default_rng(42)
    x = rng.normal(size=(120, 19))
    y = (x[:, 0] + x[:, 17] > 0.5).astype(int)
    clf = lgb.LGBMClassifier(n_estimators=15, random_state=42, verbose=-1)
    clf.fit(x, y)

    booster_path = tmp_path / "lgbm.txt"
    meta_path = tmp_path / "lgbm.meta.json"
    save_serving_artifact(
        clf.booster_,
        platt_coef=1.1,
        platt_intercept=-0.2,
        sca_threshold=0.075,
        hold_threshold=0.15,
        model_version="lgbm_test_v1",
        booster_path=booster_path,
        meta_path=meta_path,
    )

    loaded = RealTimeRiskScorer(booster_path=booster_path, meta_path=meta_path)
    assert loaded.model_version == "lgbm_test_v1"
    res = loaded.score(ScoreTransactionRequest(amount_minor=50_000))
    assert 0.0 <= res.risk_score <= 1.0
    assert res.scoring_latency_ms < 50.0


@pytest.mark.asyncio
async def test_post_v1_risk_score_http_endpoint() -> None:
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test.local") as client:
        resp = await client.post(
            "/v1/risk/score",
            json={
                "amount_minor": 880_000,
                "pass_through_ratio_1h": 0.95,
                "shared_device_account_degree": 5,
                "counterparty_name": "Mule Agregator Ltd",
            },
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["routing_band"] == "HOLD_FOR_TRIAGE"
    assert body["sanctions_tier"] == "BLOCK_SANCTIONS"
    assert body["risk_score"] >= 0.99
