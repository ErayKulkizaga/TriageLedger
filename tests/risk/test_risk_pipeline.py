"""Unit and Out-of-Time evaluation tests for fraud/AML risk scoring."""

from datetime import UTC, datetime, timedelta

import lightgbm as lgb
import numpy as np
import pandas as pd

from triageledger.data.features import FEATURE_COLUMNS
from triageledger.risk.explain import explain_prediction_reasons
from triageledger.risk.metrics import (
    compute_brier_and_ece,
    compute_daily_alert_budget_metrics,
    compute_pr_auc,
    compute_psi,
    compute_recall_at_fpr,
    select_cost_sensitive_thresholds,
)
from triageledger.risk.pipeline import run_oot_benchmark


def test_metrics_and_psi_correctness() -> None:
    y_true = np.array([0, 0, 0, 0, 0, 0, 1, 1, 0, 1])
    y_score = np.array([0.05, 0.10, 0.12, 0.15, 0.20, 0.25, 0.80, 0.90, 0.30, 0.95])

    pr_auc = compute_pr_auc(y_true, y_score)
    assert pr_auc > 0.95

    recall, thr = compute_recall_at_fpr(y_true, y_score, max_fpr=0.2)
    assert 0.0 <= recall <= 1.0
    assert 0.0 <= thr <= 1.0

    brier, ece = compute_brier_and_ece(y_true, y_score)
    assert 0.0 <= brier <= 1.0
    assert 0.0 <= ece <= 1.0

    t0 = datetime(2026, 9, 1, 10, 0, 0, tzinfo=UTC)
    tx_ts = pd.Series([t0 + timedelta(hours=i) for i in range(len(y_true))])
    budget = compute_daily_alert_budget_metrics(tx_ts, y_true, y_score, daily_budget_k=3)
    assert budget["precision_at_k"] == 1.0
    assert budget["recall_at_k"] == 1.0

    psi_identical = compute_psi(y_score, y_score)
    assert psi_identical < 0.01
    psi_shifted = compute_psi(y_score, y_score + 0.6)
    assert psi_shifted > psi_identical

    sca_thr, hold_thr = select_cost_sensitive_thresholds(y_true, y_score)
    assert sca_thr <= hold_thr


def test_treeshap_reason_codes_valid() -> None:
    rng = np.random.default_rng(42)
    n_features = len(FEATURE_COLUMNS)
    x = rng.normal(size=(200, n_features))
    # Strongly tie pass_through_ratio_1h (index -2) to fraud label
    pass_idx = FEATURE_COLUMNS.index("pass_through_ratio_1h")
    x[:30, pass_idx] = 5.0
    y = np.zeros(200, dtype=int)
    y[:30] = 1

    clf = lgb.LGBMClassifier(n_estimators=25, random_state=42, verbose=-1)
    clf.fit(x, y)

    reasons = explain_prediction_reasons(clf.booster_, x[0], top_k=3)
    assert len(reasons) >= 1
    assert reasons[0]["reason_code"].startswith("RC_")
    assert reasons[0]["shap_value"] > 0.0


def test_oot_benchmark_beats_rule_baseline_with_zero_holdout_training() -> None:
    report = run_oot_benchmark(seed=42, num_transactions=12_000, num_accounts=350)
    models = {m["model"]: m for m in report["models"]}

    rule = models["rule_baseline"]
    cal = models["lightgbm_calibrated_ensemble"]

    assert cal["pr_auc"] > rule["pr_auc"]
    assert np.isfinite(cal["brier_score"])
    assert np.isfinite(cal["ece"])
    assert np.isfinite(cal["score_psi_vs_val"])
    assert report["single_row_p95_latency_ms"] < 50.0
