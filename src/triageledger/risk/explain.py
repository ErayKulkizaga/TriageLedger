"""Exact TreeSHAP explanations mapped to standardized compliance reason codes."""

from typing import Any

import lightgbm as lgb
import numpy as np

from triageledger.data.features import FEATURE_COLUMNS

FEATURE_TO_REASON_CODE: dict[str, tuple[str, str]] = {
    "amount_minor": ("RC_06_HIGH_TICKET_AMOUNT", "Unusually large minor-unit transfer amount"),
    "hour_of_day": ("RC_07_OFF_HOURS_ACTIVITY", "Transaction occurred during atypical hour"),
    "is_night_tx": ("RC_07_OFF_HOURS_ACTIVITY", "Late-night activity outside circadian norm"),
    "near_threshold_flag": (
        "RC_04_SUB_THRESHOLD_STRUCTURING",
        "Transfer amount clustered just below regulatory EUR 10k threshold",
    ),
    "tx_count_1h": ("RC_08_VELOCITY_BURST_1H", "High short-window outbound transaction velocity"),
    "tx_sum_1h_minor": (
        "RC_08_VELOCITY_BURST_1H",
        "Elevated cumulative outbound volume within 1 hour",
    ),
    "tx_count_24h": ("RC_09_VELOCITY_BURST_24H", "Elevated 24-hour transaction count"),
    "tx_sum_24h_minor": ("RC_09_VELOCITY_BURST_24H", "Elevated 24-hour cumulative outflow"),
    "tx_count_7d": ("RC_10_WEEKLY_VOLUME_SHIFT", "7-day transaction frequency deviation"),
    "tx_sum_7d_minor": ("RC_10_WEEKLY_VOLUME_SHIFT", "7-day cumulative volume deviation"),
    "amount_zscore_30d": (
        "RC_06_BEHAVIORAL_AMOUNT_SPIKE",
        "Amount deviates sharply from customer 30-day rolling baseline",
    ),
    "hours_since_last_tx": (
        "RC_05_DORMANT_ACCOUNT_WAKEUP",
        "Sudden activity following extended account dormancy or rapid burst",
    ),
    "is_new_beneficiary": (
        "RC_11_FIRST_TIME_BENEFICIARY",
        "Funds routed to previously unseen counterparty",
    ),
    "is_new_device": ("RC_02_NEW_OR_SHARED_DEVICE", "Session originated from unfamiliar device"),
    "shared_device_account_degree": (
        "RC_02_SHARED_DEVICE_RING",
        "Device identifier shared across multiple distinct customer accounts",
    ),
    "dest_fan_in_24h": (
        "RC_01_MULE_FAN_IN_AGGREGATOR",
        "Beneficiary received funds from unusually many senders in 24h",
    ),
    "src_fan_out_24h": (
        "RC_04_MULTI_BENEFICIARY_FAN_OUT",
        "Sender dispersed funds across many distinct beneficiaries in 24h",
    ),
    "pass_through_ratio_1h": (
        "RC_01_RAPID_MULE_PASSTHROUGH",
        "Inbound funds rapidly forwarded outbound within 1 hour",
    ),
    "micro_probe_count_1h": (
        "RC_03_CARD_TESTING_PROBES",
        "Preceded by multiple sub-EUR 5 micro-probe transactions",
    ),
}


def explain_prediction_reasons(
    booster: lgb.Booster,
    feature_row: np.ndarray,
    top_k: int = 3,
) -> list[dict[str, Any]]:
    """Compute exact TreeSHAP values via LightGBM and map top positive drivers."""
    row_2d = np.asarray(feature_row, dtype=float).reshape(1, -1)
    contribs = np.asarray(booster.predict(row_2d, pred_contrib=True), dtype=float)[0]
    feature_contribs = contribs[: len(FEATURE_COLUMNS)]

    ranked_indices = np.argsort(feature_contribs)[::-1]
    reasons: list[dict[str, Any]] = []
    seen_codes: set[str] = set()

    for idx in ranked_indices:
        val = float(feature_contribs[int(idx)])
        if val <= 0.0:
            continue
        feat_name = FEATURE_COLUMNS[int(idx)]
        code, desc = FEATURE_TO_REASON_CODE[feat_name]
        if code in seen_codes:
            continue
        seen_codes.add(code)
        reasons.append(
            {
                "reason_code": code,
                "feature": feat_name,
                "description": desc,
                "shap_value": round(val, 6),
            }
        )
        if len(reasons) >= top_k:
            break

    return reasons
