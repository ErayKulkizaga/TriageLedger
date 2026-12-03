"""External public AML dataset adapters (IBM AML & Elliptic) and V1-vs-V2 graph OOT ablation."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression

from triageledger.data.features import FEATURE_COLUMNS
from triageledger.data.generator import EconomyConfig, generate_economy
from triageledger.data.graph_features import (
    ENRICHED_FEATURE_COLUMNS,
    build_enriched_features,
)
from triageledger.risk.metrics import (
    compute_brier_and_ece,
    compute_pr_auc,
    compute_recall_at_fpr,
    select_cost_sensitive_thresholds,
)


def _stable_id(key: str) -> int:
    digest = hashlib.blake2b(key.encode("utf-8"), digest_size=8).digest()
    return (int.from_bytes(digest, "big") % 8_000_000_000_000) + 1


def load_ibm_aml_csv(csv_path: Path, *, max_rows: int | None = None) -> pd.DataFrame:
    """Parse IBM Transactions for Anti Money Laundering (`HI-Small_Trans.csv` / `LI-Small`)."""
    raw = pd.read_csv(csv_path, nrows=max_rows)
    dest_acct_col = "Account.1" if "Account.1" in raw.columns else "To Account"
    from_bank_col = "From Bank" if "From Bank" in raw.columns else "From_Bank"
    to_bank_col = "To Bank" if "To Bank" in raw.columns else "To_Bank"
    amt_col = "Amount Paid" if "Amount Paid" in raw.columns else "Amount"
    fmt_col = "Payment Format" if "Payment Format" in raw.columns else "Payment_Format"
    label_col = "Is Laundering" if "Is Laundering" in raw.columns else "Is_Laundering"

    src_keys = (raw[from_bank_col].astype(str) + ":" + raw["Account"].astype(str)).tolist()
    dst_keys = (raw[to_bank_col].astype(str) + ":" + raw[dest_acct_col].astype(str)).tolist()

    tx_ts = pd.to_datetime(raw["Timestamp"], utc=True)
    amt_vals = np.nan_to_num(
        np.asarray(pd.to_numeric(raw[amt_col], errors="coerce"), dtype=float),
        nan=0.0,
    )
    amt_minor = np.round(amt_vals * 100.0).astype("int64")
    labels = np.nan_to_num(
        np.asarray(pd.to_numeric(raw[label_col], errors="coerce"), dtype=float),
        nan=0.0,
    ).astype(int)

    df = pd.DataFrame(
        {
            "tx_ts": tx_ts,
            "src_account_id": [_stable_id(k) for k in src_keys],
            "dest_account_id": [_stable_id(k) for k in dst_keys],
            "amount_minor": amt_minor,
            "device_id": ("fmt_" + raw[fmt_col].astype(str)),
            "is_fraud": labels,
            "typology": np.where(labels == 1, "ibm_aml_laundering", "normal"),
            "is_holdout_typology": np.zeros(len(raw), dtype=int),
            "is_benign_twin": np.zeros(len(raw), dtype=int),
            "label_matured_at": tx_ts,
        }
    )
    df = df.sort_values("tx_ts", kind="mergesort").reset_index(drop=True)
    df["tx_id"] = np.arange(1, len(df) + 1, dtype="int64")
    return df


def load_elliptic_tables(
    edgelist_csv: Path,
    classes_csv: Path,
    *,
    max_rows: int | None = None,
) -> pd.DataFrame:
    """Map Elliptic transaction graph edgelist + classes into canonical TriageLedger columns."""
    edges = pd.read_csv(edgelist_csv, nrows=max_rows)
    classes = pd.read_csv(classes_csv)
    class_map: dict[int, int] = {}
    for tx_val, cls_val in zip(classes["txId"], classes["class"], strict=False):
        cls_str = str(cls_val).strip().lower()
        if cls_str in {"1", "illicit"}:
            class_map[int(tx_val)] = 1
        elif cls_str in {"2", "licit"}:
            class_map[int(tx_val)] = 0

    known_mask = edges["txId1"].astype(int).isin(class_map)
    filtered = edges.loc[known_mask].reset_index(drop=True)
    base_ts = pd.Timestamp("2024-01-01T00:00:00Z")
    ts_series = [base_ts + pd.Timedelta(minutes=5 * i) for i in range(len(filtered))]
    labels = [class_map[int(tx)] for tx in filtered["txId1"].astype(int)]

    return pd.DataFrame(
        {
            "tx_id": np.arange(1, len(filtered) + 1, dtype="int64"),
            "tx_ts": ts_series,
            "src_account_id": filtered["txId1"].astype("int64"),
            "dest_account_id": filtered["txId2"].astype("int64"),
            "amount_minor": np.full(len(filtered), 100_000, dtype="int64"),
            "device_id": np.full(len(filtered), "btc_utxo", dtype=object),
            "is_fraud": np.asarray(labels, dtype=int),
            "typology": np.where(np.asarray(labels) == 1, "elliptic_illicit", "elliptic_licit"),
            "is_holdout_typology": np.zeros(len(filtered), dtype=int),
            "is_benign_twin": np.zeros(len(filtered), dtype=int),
            "label_matured_at": ts_series,
        }
    )


def _train_and_eval_lgbm(
    *,
    label: str,
    feat_cols: tuple[str, ...],
    df_train: pd.DataFrame,
    df_val: pd.DataFrame,
    df_test: pd.DataFrame,
    y_train: np.ndarray,
    y_val: np.ndarray,
    seed: int,
) -> dict[str, Any]:
    x_train = df_train[list(feat_cols)].to_numpy(dtype=float)
    x_val = df_val[list(feat_cols)].to_numpy(dtype=float)
    x_test = df_test[list(feat_cols)].to_numpy(dtype=float)

    positives = max(int(y_train.sum()), 1)
    negatives = max(int((y_train == 0).sum()), 1)
    scale_pos = min(negatives / positives, 50.0)

    clf = lgb.LGBMClassifier(
        n_estimators=180,
        learning_rate=0.05,
        num_leaves=31,
        subsample_for_bin=50_000,
        scale_pos_weight=scale_pos,
        random_state=seed,
        verbose=-1,
        n_jobs=-1,
    )
    clf.fit(x_train, y_train)
    eps = 1e-6
    raw_val = np.clip(np.asarray(clf.predict_proba(x_val), dtype=float)[:, 1], eps, 1.0 - eps)
    raw_test = np.clip(np.asarray(clf.predict_proba(x_test), dtype=float)[:, 1], eps, 1.0 - eps)
    val_logits = np.log(raw_val / (1.0 - raw_val)).reshape(-1, 1)
    test_logits = np.log(raw_test / (1.0 - raw_test)).reshape(-1, 1)

    cal = LogisticRegression(C=1.0, solver="lbfgs", random_state=seed)
    cal.fit(val_logits, y_val)
    cal_val = np.asarray(cal.predict_proba(val_logits), dtype=float)[:, 1]
    cal_test = np.asarray(cal.predict_proba(test_logits), dtype=float)[:, 1]

    _, hold_thr = select_cost_sensitive_thresholds(y_val, cal_val)
    y_test = df_test["is_fraud"].to_numpy(dtype=int)
    pr_auc = compute_pr_auc(y_test, cal_test)
    recall_at_fpr, fpr_thresh = compute_recall_at_fpr(y_test, cal_test, max_fpr=0.005)
    brier, ece = compute_brier_and_ece(y_test, cal_test)

    holdout_mask = df_test["is_holdout_typology"].to_numpy(dtype=bool)
    holdout_recall_fpr = (
        float(np.mean(cal_test[holdout_mask] >= fpr_thresh)) if int(holdout_mask.sum()) > 0 else 0.0
    )
    holdout_recall_hold = (
        float(np.mean(cal_test[holdout_mask] >= hold_thr)) if int(holdout_mask.sum()) > 0 else 0.0
    )

    return {
        "variant": label,
        "feature_count": len(feat_cols),
        "pr_auc": round(pr_auc, 4),
        "recall_at_fpr_0_5pct": round(recall_at_fpr, 4),
        "holdout_typology_recall_at_hold": round(holdout_recall_hold, 4),
        "holdout_typology_recall_at_fpr_0_5": round(holdout_recall_fpr, 4),
        "brier_score": round(brier, 6),
        "ece": round(ece, 6),
    }


def run_graph_ablation_oot(
    tx_df: pd.DataFrame,
    *,
    dataset_name: str,
    seed: int = 42,
    snapshot_interval_hours: int = 6,
) -> dict[str, Any]:
    """Compare V1 (19 PIT features) vs V2 (23 PIT + NetworkX Graph features) strictly OOT."""
    feat_df, feat_elapsed_s = build_enriched_features(
        tx_df,
        snapshot_interval_hours=snapshot_interval_hours,
    )
    ts_utc = pd.to_datetime(feat_df["tx_ts"], utc=True)
    t_start = ts_utc.min()
    span_days = float((ts_utc.max() - t_start).total_seconds() / 86_400.0)

    if span_days >= 80.0 and int(np.sum(feat_df["is_holdout_typology"].to_numpy(dtype=int))) > 0:
        day_offset = (ts_utc - t_start).dt.total_seconds() / 86_400.0
        train_cutoff = t_start + pd.Timedelta(days=50)
        train_mask = day_offset < 50.0
        val_mask = (day_offset >= 50.0) & (day_offset < 65.0)
        test_mask = day_offset >= 65.0
    else:
        n = len(feat_df)
        idx_train_end = max(int(n * 0.55), 1)
        idx_val_end = max(int(n * 0.70), idx_train_end + 1)
        train_cutoff = ts_utc.iloc[idx_train_end - 1]
        train_mask = feat_df.index < idx_train_end
        val_mask = (feat_df.index >= idx_train_end) & (feat_df.index < idx_val_end)
        test_mask = feat_df.index >= idx_val_end

    df_train = feat_df.loc[train_mask].reset_index(drop=True)
    df_val = feat_df.loc[val_mask].reset_index(drop=True)
    df_test = feat_df.loc[test_mask].reset_index(drop=True)

    matured_at = pd.to_datetime(feat_df["label_matured_at"], utc=True, errors="coerce")
    matured_train = matured_at.loc[train_mask].reset_index(drop=True)
    y_train = np.where(
        (df_train["is_fraud"].to_numpy(dtype=bool))
        & (~df_train["is_holdout_typology"].to_numpy(dtype=bool))
        & (matured_train <= train_cutoff).fillna(True).to_numpy(dtype=bool),
        1,
        0,
    )
    y_val = np.where(
        (df_val["is_fraud"].to_numpy(dtype=bool))
        & (~df_val["is_holdout_typology"].to_numpy(dtype=bool)),
        1,
        0,
    )

    v1_metrics = _train_and_eval_lgbm(
        label="V1 LightGBM (19 PIT Features)",
        feat_cols=FEATURE_COLUMNS,
        df_train=df_train,
        df_val=df_val,
        df_test=df_test,
        y_train=y_train,
        y_val=y_val,
        seed=seed,
    )
    v2_metrics = _train_and_eval_lgbm(
        label="V2 LightGBM + NetworkX Graph (23 Features)",
        feat_cols=ENRICHED_FEATURE_COLUMNS,
        df_train=df_train,
        df_val=df_val,
        df_test=df_test,
        y_train=y_train,
        y_val=y_val,
        seed=seed,
    )

    cycle_hits = int(np.sum(feat_df["closes_cycle_2_to_5_hops_7d"].to_numpy(dtype=int) > 0))
    max_scc = int(np.max(feat_df["scc_size_7d"].to_numpy(dtype=int))) if not feat_df.empty else 0

    return {
        "dataset": dataset_name,
        "total_transactions": len(feat_df),
        "oot_test_transactions": len(df_test),
        "oot_test_positives": int(np.sum(df_test["is_fraud"].to_numpy(dtype=int))),
        "feature_build_seconds": feat_elapsed_s,
        "graph_diagnostics": {
            "cycle_closures_detected": cycle_hits,
            "max_scc_size_7d": max_scc,
            "snapshot_interval_hours": snapshot_interval_hours,
        },
        "models": [v1_metrics, v2_metrics],
        "deltas": {
            "delta_pr_auc": round(v2_metrics["pr_auc"] - v1_metrics["pr_auc"], 4),
            "delta_recall_at_fpr_0_5pct": round(
                v2_metrics["recall_at_fpr_0_5pct"] - v1_metrics["recall_at_fpr_0_5pct"], 4
            ),
            "delta_holdout_recall_at_fpr_0_5": round(
                v2_metrics["holdout_typology_recall_at_fpr_0_5"]
                - v1_metrics["holdout_typology_recall_at_fpr_0_5"],
                4,
            ),
        },
    }


def main() -> None:
    """CLI entrypoint for Phase 7 V1-vs-V2 graph ablation and IBM AML CSV OOT benchmark."""
    parser = argparse.ArgumentParser(
        description="Run NetworkX graph feature ablation on 55k economy or external IBM AML CSV."
    )
    parser.add_argument(
        "--ibm-csv",
        type=Path,
        default=None,
        help="Optional path to external IBM AML CSV (`HI-Small_Trans.csv` or `LI-Small`).",
    )
    parser.add_argument("--max-rows", type=int, default=100_000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--snapshot-hours", type=int, default=6)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("evals/results/graph_ablation.json"),
    )
    args = parser.parse_args()

    if args.ibm_csv is not None:
        tx_df = load_ibm_aml_csv(args.ibm_csv, max_rows=args.max_rows)
        dataset_name = f"ibm_aml:{args.ibm_csv.name}"
    else:
        _, tx_df, _ = generate_economy(
            EconomyConfig(
                seed=args.seed, num_days=90, num_accounts=1_500, target_transactions=55_000
            )
        )
        dataset_name = "triageledger_55k_economy"

    result = run_graph_ablation_oot(
        tx_df,
        dataset_name=dataset_name,
        seed=args.seed,
        snapshot_interval_hours=args.snapshot_hours,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
