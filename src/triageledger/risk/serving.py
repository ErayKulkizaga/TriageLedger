"""Real-time (<5ms) Fraud/AML ML + Sanctions serving engine for the payment hot path.

Loads a zero-pickle LightGBM Booster text artifact (`lgb.Booster.save_model`) paired with
JSON Platt-calibration metadata when present, falling back cleanly to a calibrated
deterministic feature scorer in cold/stateless deployments. Zero LLM calls ever touch
this path.
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import numpy as np
from pydantic import BaseModel, Field

if TYPE_CHECKING:
    import lightgbm as lgb

from triageledger.compliance.sanctions import screen_counterparty
from triageledger.data.features import FEATURE_COLUMNS
from triageledger.observability import record_risk_decision

DEFAULT_MODEL_DIR = Path("data/models")
DEFAULT_BOOSTER_PATH = DEFAULT_MODEL_DIR / "lgbm_risk_v1.txt"
DEFAULT_META_PATH = DEFAULT_MODEL_DIR / "lgbm_risk_v1.meta.json"


class ScoreTransactionRequest(BaseModel):
    """Real-time feature vector + counterparty payload for `<5ms` hot-path scoring."""

    amount_minor: int = Field(gt=0)
    hour_of_day: int = Field(default=14, ge=0, le=23)
    is_night_tx: int = Field(default=0, ge=0, le=1)
    near_threshold_flag: int = Field(default=0, ge=0, le=1)
    tx_count_1h: int = Field(default=1, ge=0)
    tx_sum_1h_minor: int = Field(default=0, ge=0)
    tx_count_24h: int = Field(default=2, ge=0)
    tx_sum_24h_minor: int = Field(default=0, ge=0)
    tx_count_7d: int = Field(default=5, ge=0)
    tx_sum_7d_minor: int = Field(default=0, ge=0)
    amount_zscore_30d: float = Field(default=0.0)
    hours_since_last_tx: float = Field(default=12.0, ge=0.0)
    is_new_beneficiary: int = Field(default=0, ge=0, le=1)
    is_new_device: int = Field(default=0, ge=0, le=1)
    shared_device_account_degree: int = Field(default=1, ge=1)
    dest_fan_in_24h: int = Field(default=1, ge=0)
    src_fan_out_24h: int = Field(default=1, ge=0)
    pass_through_ratio_1h: float = Field(default=0.0, ge=0.0, le=2.0)
    micro_probe_count_1h: int = Field(default=0, ge=0)
    counterparty_name: str = Field(default="", max_length=256)
    counterparty_country: str = Field(default="", max_length=8)


class ReasonCodeDetail(BaseModel):
    """Structured compliance reason code attached to a risk decision."""

    reason_code: str
    feature: str
    description: str
    contribution: float


class ScoreTransactionResponse(BaseModel):
    """Calibrated real-time fraud/AML + sanctions decision."""

    risk_score: float
    routing_band: Literal["AUTO_APPROVE", "STEP_UP_SCA", "HOLD_FOR_TRIAGE"]
    model_version: str
    sanctions_tier: Literal["BLOCK_SANCTIONS", "REVIEW_PEP", "CLEAR"]
    sanctions_matches: list[dict[str, Any]]
    reason_codes: list[ReasonCodeDetail]
    scoring_latency_ms: float


@dataclass(slots=True)
class _PlattMeta:
    model_version: str
    coef: float
    intercept: float
    sca_threshold: float
    hold_threshold: float


def save_serving_artifact(
    booster: lgb.Booster,
    *,
    platt_coef: float,
    platt_intercept: float,
    sca_threshold: float,
    hold_threshold: float,
    model_version: str = "lgbm_platt_v1",
    booster_path: Path = DEFAULT_BOOSTER_PATH,
    meta_path: Path = DEFAULT_META_PATH,
) -> tuple[Path, Path]:
    """Persist LightGBM Booster as pure text + JSON calibration metadata (zero pickle)."""
    booster_path.parent.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(booster_path))
    meta = {
        "model_version": model_version,
        "feature_columns": list(FEATURE_COLUMNS),
        "platt_coef": float(platt_coef),
        "platt_intercept": float(platt_intercept),
        "sca_threshold": float(sca_threshold),
        "hold_threshold": float(hold_threshold),
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return booster_path, meta_path


class RealTimeRiskScorer:
    """Thread-safe hot-path risk & sanctions scorer (<5 ms p95, zero LLM calls)."""

    def __init__(
        self,
        *,
        booster_path: Path = DEFAULT_BOOSTER_PATH,
        meta_path: Path = DEFAULT_META_PATH,
    ) -> None:
        self._booster: lgb.Booster | None = None
        self._meta = _PlattMeta(
            model_version="calibrated_heuristic_v1",
            coef=1.0,
            intercept=0.0,
            sca_threshold=0.075,
            hold_threshold=0.15,
        )
        if booster_path.exists() and meta_path.exists():
            import lightgbm as lgb

            raw_meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self._booster = lgb.Booster(model_file=str(booster_path))
            self._meta = _PlattMeta(
                model_version=str(raw_meta.get("model_version", "lgbm_platt_v1")),
                coef=float(raw_meta.get("platt_coef", 1.0)),
                intercept=float(raw_meta.get("platt_intercept", 0.0)),
                sca_threshold=float(raw_meta.get("sca_threshold", 0.075)),
                hold_threshold=float(raw_meta.get("hold_threshold", 0.15)),
            )

    @property
    def model_version(self) -> str:
        return self._meta.model_version

    def _to_feature_array(self, req: ScoreTransactionRequest) -> np.ndarray:
        near_thresh = req.near_threshold_flag or (
            1 if 800_000 <= req.amount_minor < 1_000_000 else 0
        )
        values = [
            float(req.amount_minor),
            float(req.hour_of_day),
            float(req.is_night_tx),
            float(near_thresh),
            float(req.tx_count_1h),
            float(req.tx_sum_1h_minor),
            float(req.tx_count_24h),
            float(req.tx_sum_24h_minor),
            float(req.tx_count_7d),
            float(req.tx_sum_7d_minor),
            float(req.amount_zscore_30d),
            float(req.hours_since_last_tx),
            float(req.is_new_beneficiary),
            float(req.is_new_device),
            float(req.shared_device_account_degree),
            float(req.dest_fan_in_24h),
            float(req.src_fan_out_24h),
            float(req.pass_through_ratio_1h),
            float(req.micro_probe_count_1h),
        ]
        return np.asarray([values], dtype=float)

    def _score_ml_probability(self, req: ScoreTransactionRequest) -> float:
        if self._booster is not None:
            vec = self._to_feature_array(req)
            raw_prob = float(np.asarray(self._booster.predict(vec), dtype=float).ravel()[0])
            clipped = min(max(raw_prob, 1e-6), 1.0 - 1e-6)
            logit = math.log(clipped / (1.0 - clipped))
            z = self._meta.coef * logit + self._meta.intercept
            return 1.0 / (1.0 + math.exp(-max(min(z, 30.0), -30.0)))

        # Deterministic calibrated logistic fallback when text booster artifact is not on disk
        near_thresh = req.near_threshold_flag or (
            1 if 800_000 <= req.amount_minor < 1_000_000 else 0
        )
        z = (
            -4.2
            + 2.8 * req.pass_through_ratio_1h
            + 0.65 * max(req.shared_device_account_degree - 1, 0)
            + 1.35 * near_thresh
            + 0.45 * max(req.amount_zscore_30d - 1.5, 0.0)
            + 0.90 * req.is_new_device
            + 0.55 * req.is_new_beneficiary
            + 0.85 * min(req.micro_probe_count_1h, 5)
            + (0.95 if req.hours_since_last_tx >= 240.0 and req.amount_minor >= 250_000 else 0.0)
        )
        return 1.0 / (1.0 + math.exp(-max(min(z, 30.0), -30.0)))

    def _build_reason_codes(
        self,
        req: ScoreTransactionRequest,
        sanctions_tier: str,
        sanctions_top_score: float,
    ) -> list[ReasonCodeDetail]:
        reasons: list[ReasonCodeDetail] = []
        if sanctions_tier == "BLOCK_SANCTIONS":
            reasons.append(
                ReasonCodeDetail(
                    reason_code="RC_00_SANCTIONS_WATCHLIST_HIT",
                    feature="counterparty_name",
                    description="Counterparty matched EU/OFAC sanctions watchlist",
                    contribution=round(sanctions_top_score, 4),
                )
            )
        elif sanctions_tier == "REVIEW_PEP":
            reasons.append(
                ReasonCodeDetail(
                    reason_code="RC_07_PEP_ENHANCED_DD",
                    feature="counterparty_name",
                    description="Counterparty matched Politically Exposed Person (PEP) list",
                    contribution=round(sanctions_top_score, 4),
                )
            )

        if req.pass_through_ratio_1h >= 0.70:
            reasons.append(
                ReasonCodeDetail(
                    reason_code="RC_01_RAPID_MULE_PASSTHROUGH",
                    feature="pass_through_ratio_1h",
                    description="Rapid 1-hour inbound-to-outbound mule pass-through velocity",
                    contribution=round(req.pass_through_ratio_1h, 4),
                )
            )
        if req.shared_device_account_degree >= 3:
            reasons.append(
                ReasonCodeDetail(
                    reason_code="RC_02_SHARED_DEVICE_RING",
                    feature="shared_device_account_degree",
                    description="Device fingerprint shared across multiple unrelated accounts",
                    contribution=float(req.shared_device_account_degree),
                )
            )
        if req.near_threshold_flag or (800_000 <= req.amount_minor < 1_000_000):
            reasons.append(
                ReasonCodeDetail(
                    reason_code="RC_04_SUB_THRESHOLD_STRUCTURING",
                    feature="near_threshold_flag",
                    description="Transfer amount clustered just below regulatory EUR 10k threshold",
                    contribution=1.0,
                )
            )
        if req.hours_since_last_tx >= 240.0 and req.amount_minor >= 250_000:
            reasons.append(
                ReasonCodeDetail(
                    reason_code="RC_05_DORMANT_ACCOUNT_WAKEUP",
                    feature="hours_since_last_tx",
                    description="High-value transfer following extended account dormancy",
                    contribution=round(req.hours_since_last_tx / 24.0, 2),
                )
            )
        if req.amount_zscore_30d >= 2.5 or req.amount_minor >= 500_000:
            reasons.append(
                ReasonCodeDetail(
                    reason_code="RC_06_HIGH_TICKET_AMOUNT",
                    feature="amount_minor",
                    description="Unusually large minor-unit transfer amount vs 30-day baseline",
                    contribution=round(max(req.amount_zscore_30d, req.amount_minor / 500_000.0), 4),
                )
            )
        return reasons[:5]

    def score(self, req: ScoreTransactionRequest) -> ScoreTransactionResponse:
        """Score a transaction in real time (<5 ms) combining ML + Sanctions screening."""
        t0 = time.perf_counter()
        ml_prob = self._score_ml_probability(req)

        sanctions_tier: Literal["BLOCK_SANCTIONS", "REVIEW_PEP", "CLEAR"] = "CLEAR"
        sanctions_matches: list[dict[str, Any]] = []
        sanctions_top = 0.0
        if req.counterparty_name.strip():
            s_res = screen_counterparty(req.counterparty_name.strip())
            sanctions_tier = s_res.risk_tier
            sanctions_top = s_res.top_score
            sanctions_matches = [
                {
                    "entry_id": m.entry_id,
                    "list_source": m.list_source,
                    "category": m.category,
                    "matched_name": m.matched_name,
                    "score": m.score,
                    "jurisdiction": m.jurisdiction,
                }
                for m in s_res.matches
            ]

        final_score = ml_prob
        if sanctions_tier == "BLOCK_SANCTIONS":
            final_score = max(final_score, 0.99)
        elif sanctions_tier == "REVIEW_PEP":
            final_score = max(final_score, max(self._meta.sca_threshold, 0.12))

        if final_score >= self._meta.hold_threshold or sanctions_tier == "BLOCK_SANCTIONS":
            band: Literal["AUTO_APPROVE", "STEP_UP_SCA", "HOLD_FOR_TRIAGE"] = "HOLD_FOR_TRIAGE"
        elif final_score >= self._meta.sca_threshold or sanctions_tier == "REVIEW_PEP":
            band = "STEP_UP_SCA"
        else:
            band = "AUTO_APPROVE"

        reasons = self._build_reason_codes(req, sanctions_tier, sanctions_top)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        record_risk_decision(decision_band=band)

        return ScoreTransactionResponse(
            risk_score=round(final_score, 6),
            routing_band=band,
            model_version=self._meta.model_version,
            sanctions_tier=sanctions_tier,
            sanctions_matches=sanctions_matches,
            reason_codes=reasons,
            scoring_latency_ms=latency_ms,
        )


_DEFAULT_SCORER: RealTimeRiskScorer | None = None


def get_risk_scorer() -> RealTimeRiskScorer:
    """Return process-wide cached RealTimeRiskScorer instance."""
    global _DEFAULT_SCORER
    if _DEFAULT_SCORER is None:
        _DEFAULT_SCORER = RealTimeRiskScorer()
    return _DEFAULT_SCORER
