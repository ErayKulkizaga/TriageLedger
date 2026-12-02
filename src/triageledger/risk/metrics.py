"""Operational fraud/AML evaluation metrics, calibration, PSI drift, and cost thresholds."""

from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, brier_score_loss, roc_curve


def compute_pr_auc(y_true: np.ndarray, y_score: np.ndarray) -> float:
    """Compute Precision-Recall AUC (Average Precision) for imbalanced data."""
    if int(np.sum(y_true)) == 0:
        return 0.0
    return float(average_precision_score(y_true, y_score))


def compute_recall_at_fpr(
    y_true: np.ndarray,
    y_score: np.ndarray,
    max_fpr: float = 0.005,
) -> tuple[float, float]:
    """Return highest recall achievable under `FPR <= max_fpr` and its score threshold."""
    if int(np.sum(y_true)) == 0 or int(np.sum(1 - y_true)) == 0:
        return 0.0, 1.0
    fpr, tpr, thresholds = roc_curve(y_true, y_score)
    eligible = np.where(fpr <= max_fpr)[0]
    if len(eligible) == 0:
        return 0.0, 1.0
    best_idx = int(eligible[-1])
    thresh = float(thresholds[best_idx])
    if not np.isfinite(thresh):
        thresh = 1.0
    return float(tpr[best_idx]), thresh


def compute_daily_alert_budget_metrics(
    tx_ts: Any,
    y_true: np.ndarray,
    y_score: np.ndarray,
    daily_budget_k: int = 50,
) -> dict[str, float]:
    """Measure Precision@K and Recall@K when compliance reviews top-K alerts per day."""
    if len(y_true) == 0:
        return {"precision_at_k": 0.0, "recall_at_k": 0.0, "alerts_reviewed": 0.0}

    frame = pd.DataFrame(
        {
            "day": pd.to_datetime(tx_ts, utc=True).dt.floor("D"),
            "y": y_true.astype(int),
            "score": y_score.astype(float),
        }
    )

    total_positives = int(np.sum(frame["y"]))
    reviewed_total = 0
    captured_total = 0

    for _, group in frame.groupby("day", sort=True):
        top_k = group.sort_values(by="score", ascending=False).head(daily_budget_k)
        reviewed_total += len(top_k)
        captured_total += int(np.sum(top_k["y"]))

    precision_at_k = captured_total / reviewed_total if reviewed_total > 0 else 0.0
    recall_at_k = captured_total / total_positives if total_positives > 0 else 0.0
    return {
        "precision_at_k": round(precision_at_k, 6),
        "recall_at_k": round(recall_at_k, 6),
        "alerts_reviewed": float(reviewed_total),
    }


def compute_brier_and_ece(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    n_bins: int = 10,
) -> tuple[float, float]:
    """Compute Brier score and Expected Calibration Error (ECE)."""
    clipped = np.clip(y_prob.astype(float), 0.0, 1.0)
    brier = float(brier_score_loss(y_true, clipped))

    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    total = len(y_true)
    if total == 0:
        return brier, 0.0

    for idx in range(n_bins):
        low = bin_edges[idx]
        high = bin_edges[idx + 1]
        if idx == n_bins - 1:
            mask = (clipped >= low) & (clipped <= high)
        else:
            mask = (clipped >= low) & (clipped < high)
        count = int(np.sum(mask))
        if count == 0:
            continue
        acc = float(np.mean(y_true[mask]))
        conf = float(np.mean(clipped[mask]))
        ece += abs(acc - conf) * (count / total)

    return brier, float(ece)


def compute_psi(expected: np.ndarray, actual: np.ndarray, bins: int = 10) -> float:
    """Compute Population Stability Index (PSI) between validation and OOT distributions."""
    if len(expected) == 0 or len(actual) == 0:
        return 0.0

    quantiles = np.linspace(0.0, 1.0, bins + 1)
    edges = np.unique(np.quantile(expected, quantiles))
    if len(edges) < 3:
        return 0.0
    edges[0] = -np.inf
    edges[-1] = np.inf

    exp_counts, _ = np.histogram(expected, bins=edges)
    act_counts, _ = np.histogram(actual, bins=edges)

    exp_pct = np.clip(exp_counts / max(len(expected), 1), 1e-6, 1.0)
    act_pct = np.clip(act_counts / max(len(actual), 1), 1e-6, 1.0)
    psi = float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))
    return max(0.0, psi)


def select_cost_sensitive_thresholds(
    y_val: np.ndarray,
    p_val: np.ndarray,
    cost_fn: float = 500.0,
    cost_fp_hold: float = 25.0,
) -> tuple[float, float]:
    """Select `(sca_threshold, hold_threshold)` minimizing expected financial & triage cost."""
    candidates = np.linspace(0.05, 0.90, 35)
    best_hold = 0.50
    best_cost = float("inf")

    for thr in candidates:
        preds = p_val >= thr
        fn = int(np.sum((y_val == 1) & (~preds)))
        fp = int(np.sum((y_val == 0) & preds))
        total_cost = (fn * cost_fn) + (fp * cost_fp_hold)
        if total_cost < best_cost:
            best_cost = total_cost
            best_hold = float(thr)

    hold_threshold = round(min(max(best_hold, 0.10), 0.95), 4)
    sca_threshold = round(max(0.03, hold_threshold * 0.5), 4)
    return sca_threshold, hold_threshold
