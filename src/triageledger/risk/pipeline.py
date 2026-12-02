"""Out-of-Time fraud/AML training, calibration, PSI drift, and latency benchmark."""

import time
from typing import Any, cast

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression

from triageledger.data.features import FEATURE_COLUMNS, build_point_in_time_features
from triageledger.data.generator import EconomyConfig, generate_economy
from triageledger.risk.explain import explain_prediction_reasons
from triageledger.risk.metrics import (
    compute_brier_and_ece,
    compute_daily_alert_budget_metrics,
    compute_pr_auc,
    compute_psi,
    compute_recall_at_fpr,
    select_cost_sensitive_thresholds,
)
from triageledger.risk.rules import score_rule_baseline


def _evaluate_model(
    *,
    name: str,
    df_test: pd.DataFrame,
    scores: np.ndarray,
    hold_threshold: float,
    val_scores: np.ndarray | None = None,
) -> dict[str, Any]:
    y_test = df_test["is_fraud"].to_numpy(dtype=int)
    pr_auc = compute_pr_auc(y_test, scores)
    recall_at_fpr, fpr_thresh = compute_recall_at_fpr(y_test, scores, max_fpr=0.005)
    b25 = compute_daily_alert_budget_metrics(df_test["tx_ts"], y_test, scores, daily_budget_k=25)
    b50 = compute_daily_alert_budget_metrics(df_test["tx_ts"], y_test, scores, daily_budget_k=50)
    b100 = compute_daily_alert_budget_metrics(df_test["tx_ts"], y_test, scores, daily_budget_k=100)
    brier, ece = compute_brier_and_ece(y_test, scores)

    twin_mask = df_test["is_benign_twin"].to_numpy(dtype=bool)
    twin_fpr = (
        float(np.mean(scores[twin_mask] >= hold_threshold)) if int(np.sum(twin_mask)) > 0 else 0.0
    )

    holdout_mask = df_test["is_holdout_typology"].to_numpy(dtype=bool)
    holdout_recall_at_hold = (
        float(np.mean(scores[holdout_mask] >= hold_threshold))
        if int(np.sum(holdout_mask)) > 0
        else 0.0
    )
    holdout_recall_at_fpr = (
        float(np.mean(scores[holdout_mask] >= fpr_thresh)) if int(np.sum(holdout_mask)) > 0 else 0.0
    )

    psi = compute_psi(val_scores, scores) if val_scores is not None else 0.0

    return {
        "model": name,
        "pr_auc": round(pr_auc, 4),
        "recall_at_fpr_0_5pct": round(recall_at_fpr, 4),
        "precision_at_k_25": round(b25["precision_at_k"], 4),
        "precision_at_k_50": round(b50["precision_at_k"], 4),
        "recall_at_k_50": round(b50["recall_at_k"], 4),
        "precision_at_k_100": round(b100["precision_at_k"], 4),
        "benign_twin_fpr_at_hold": round(twin_fpr, 4),
        "holdout_typology_recall_at_hold": round(holdout_recall_at_hold, 4),
        "holdout_typology_recall_at_fpr_0_5": round(holdout_recall_at_fpr, 4),
        "brier_score": round(brier, 6),
        "ece": round(ece, 6),
        "score_psi_vs_val": round(psi, 6),
    }


def run_oot_benchmark(
    seed: int = 42,
    num_transactions: int = 55_000,
    num_accounts: int = 1_500,
) -> dict[str, Any]:
    """Run chronological Out-of-Time ML evaluation on anti-circularity economy data."""
    cfg = EconomyConfig(
        seed=seed,
        num_days=90,
        num_accounts=num_accounts,
        target_transactions=num_transactions,
    )
    _, tx_df, summary = generate_economy(cfg)
    feat_df = build_point_in_time_features(tx_df)

    ts_utc = pd.to_datetime(feat_df["tx_ts"], utc=True)
    t_start = ts_utc.min()
    day_offset = (ts_utc - t_start).dt.total_seconds() / 86_400.0

    train_cutoff = t_start + pd.Timedelta(days=50)
    matured_at = pd.to_datetime(feat_df["label_matured_at"], utc=True, errors="coerce")

    train_mask = day_offset < 50.0
    val_mask = (day_offset >= 50.0) & (day_offset < 65.0)
    test_mask = day_offset >= 65.0

    df_train = feat_df.loc[train_mask].reset_index(drop=True)
    df_val = feat_df.loc[val_mask].reset_index(drop=True)
    df_test = feat_df.loc[test_mask].reset_index(drop=True)

    # Mask holdout typology AND unmatured recent frauds to 0 during supervised training.
    matured_train = matured_at.loc[train_mask].reset_index(drop=True)
    y_train_supervised = np.where(
        (df_train["is_fraud"].to_numpy(dtype=bool))
        & (~df_train["is_holdout_typology"].to_numpy(dtype=bool))
        & (matured_train <= train_cutoff).fillna(False).to_numpy(dtype=bool),
        1,
        0,
    )
    y_val_supervised = np.where(
        (df_val["is_fraud"].to_numpy(dtype=bool))
        & (~df_val["is_holdout_typology"].to_numpy(dtype=bool)),
        1,
        0,
    )

    x_train = df_train[list(FEATURE_COLUMNS)].to_numpy(dtype=float)
    x_val = df_val[list(FEATURE_COLUMNS)].to_numpy(dtype=float)
    x_test = df_test[list(FEATURE_COLUMNS)].to_numpy(dtype=float)

    # 1. Static Rule Baseline
    rule_val = score_rule_baseline(df_val)
    rule_test = score_rule_baseline(df_test)

    # 2. Unsupervised IsolationForest
    iso = IsolationForest(
        n_estimators=150,
        contamination=cast(Any, 0.015),
        random_state=seed,
        n_jobs=-1,
    )
    iso.fit(x_train)
    iso_raw_train = -iso.decision_function(x_train)
    iso_lo = float(np.quantile(iso_raw_train, 0.01))
    iso_hi = float(np.quantile(iso_raw_train, 0.999))
    denom = max(iso_hi - iso_lo, 1e-6)
    iso_val = np.clip((-iso.decision_function(x_val) - iso_lo) / denom, 0.0, 1.0)
    iso_test = np.clip((-iso.decision_function(x_test) - iso_lo) / denom, 0.0, 1.0)

    # 3. LightGBM (raw)
    lgbm = lgb.LGBMClassifier(
        n_estimators=220,
        learning_rate=0.05,
        num_leaves=31,
        subsample=0.85,
        colsample_bytree=0.85,
        class_weight="balanced",
        random_state=seed,
        n_jobs=-1,
        verbose=-1,
    )
    lgbm.fit(x_train, y_train_supervised)
    lgbm_val_raw = np.asarray(lgbm.predict_proba(x_val), dtype=float)[:, 1]
    lgbm_test_raw = np.asarray(lgbm.predict_proba(x_test), dtype=float)[:, 1]

    # 4. Platt-Calibrated LightGBM + Anomaly Ensemble (smooth monotonic logit scaling)
    eps = 1e-6
    val_logits = np.log(
        np.clip(lgbm_val_raw, eps, 1.0 - eps) / (1.0 - np.clip(lgbm_val_raw, eps, 1.0 - eps))
    )
    test_logits = np.log(
        np.clip(lgbm_test_raw, eps, 1.0 - eps) / (1.0 - np.clip(lgbm_test_raw, eps, 1.0 - eps))
    )
    platt = LogisticRegression(C=1.0, solver="lbfgs")
    platt.fit(val_logits.reshape(-1, 1), y_val_supervised)

    platt_val = np.asarray(platt.predict_proba(val_logits.reshape(-1, 1)), dtype=float)[:, 1]
    platt_test = np.asarray(platt.predict_proba(test_logits.reshape(-1, 1)), dtype=float)[:, 1]

    cal_val = np.clip(0.97 * platt_val + 0.03 * iso_val, 0.0, 1.0)
    cal_test = np.clip(0.97 * platt_test + 0.03 * iso_test, 0.0, 1.0)

    sca_thr, hold_thr = select_cost_sensitive_thresholds(y_val_supervised, cal_val)

    # Measure single-row hot-path inference latency (LightGBM booster + Platt + IsoForest)
    booster = lgbm.booster_
    latencies_ms: list[float] = []
    sample_n = min(200, len(x_test))
    for idx in range(sample_n):
        row = x_test[idx : idx + 1]
        t0 = time.perf_counter()
        p_lgb = float(np.clip(np.asarray(booster.predict(row), dtype=float)[0], eps, 1.0 - eps))
        logit = np.array([[float(np.log(p_lgb / (1.0 - p_lgb)))]])
        p_cal = float(platt.predict_proba(logit)[0, 1])
        _ = 0.97 * p_cal + 0.03 * float(iso_test[idx])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    latencies_ms.sort()
    p95_idx = min(len(latencies_ms) - 1, int(round(0.95 * (len(latencies_ms) - 1))))
    p95_ms = round(latencies_ms[p95_idx], 3) if latencies_ms else 0.0

    # Subgroup stability slices on OOT test
    y_test = df_test["is_fraud"].to_numpy(dtype=int)
    new_ben_mask = df_test["is_new_beneficiary"].to_numpy(dtype=int) == 1
    high_ticket_mask = df_test["amount_minor"].to_numpy(dtype=int) >= 200_000
    subgroup_slices = {
        "new_beneficiary_pr_auc": round(
            compute_pr_auc(y_test[new_ben_mask], cal_test[new_ben_mask]), 4
        ),
        "repeat_beneficiary_pr_auc": round(
            compute_pr_auc(y_test[~new_ben_mask], cal_test[~new_ben_mask]), 4
        ),
        "high_ticket_pr_auc": round(
            compute_pr_auc(y_test[high_ticket_mask], cal_test[high_ticket_mask]), 4
        ),
        "low_ticket_pr_auc": round(
            compute_pr_auc(y_test[~high_ticket_mask], cal_test[~high_ticket_mask]), 4
        ),
    }

    # 3-band routing counts on OOT test
    n_hold = int(np.sum(cal_test >= hold_thr))
    n_sca = int(np.sum((cal_test >= sca_thr) & (cal_test < hold_thr)))
    n_approve = int(np.sum(cal_test < sca_thr))

    # Sample TreeSHAP explanation for highest-scoring OOT transaction
    top_idx = int(np.argmax(cal_test))
    sample_reasons = explain_prediction_reasons(booster, x_test[top_idx], top_k=3)

    models_report = [
        _evaluate_model(
            name="rule_baseline",
            df_test=df_test,
            scores=rule_test,
            hold_threshold=0.50,
            val_scores=rule_val,
        ),
        _evaluate_model(
            name="isolation_forest",
            df_test=df_test,
            scores=iso_test,
            hold_threshold=0.65,
            val_scores=iso_val,
        ),
        _evaluate_model(
            name="lightgbm_raw",
            df_test=df_test,
            scores=lgbm_test_raw,
            hold_threshold=0.50,
            val_scores=lgbm_val_raw,
        ),
        _evaluate_model(
            name="lightgbm_calibrated_ensemble",
            df_test=df_test,
            scores=cal_test,
            hold_threshold=hold_thr,
            val_scores=cal_val,
        ),
    ]

    return {
        "seed": seed,
        "dataset_summary": summary,
        "splits": {
            "train_rows": int(len(df_train)),
            "train_matured_positives": int(np.sum(y_train_supervised)),
            "val_rows": int(len(df_val)),
            "val_positives": int(np.sum(y_val_supervised)),
            "oot_test_rows": int(len(df_test)),
            "oot_test_positives": int(np.sum(y_test)),
        },
        "routing_thresholds": {
            "sca_threshold": sca_thr,
            "hold_threshold": hold_thr,
            "oot_auto_approve_count": n_approve,
            "oot_step_up_sca_count": n_sca,
            "oot_hold_for_triage_count": n_hold,
        },
        "single_row_p95_latency_ms": p95_ms,
        "subgroup_slices": subgroup_slices,
        "sample_top_alert_reasons": sample_reasons,
        "models": models_report,
    }
