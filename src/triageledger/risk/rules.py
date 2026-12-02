"""Static heuristic rule baseline for fraud and AML detection benchmarking."""

import numpy as np
import pandas as pd


def score_rule_baseline(features_df: pd.DataFrame) -> np.ndarray:
    """Compute a [0, 1] heuristic risk score mimicking legacy static bank rules."""
    if features_df.empty:
        return np.zeros(0, dtype=float)

    score = np.zeros(len(features_df), dtype=float)

    near_thresh = features_df["near_threshold_flag"].to_numpy(dtype=float)
    tx_1h = features_df["tx_count_1h"].to_numpy(dtype=float)
    night_new_ben = features_df["is_night_tx"].to_numpy(dtype=float) * features_df[
        "is_new_beneficiary"
    ].to_numpy(dtype=float)
    zscore = features_df["amount_zscore_30d"].to_numpy(dtype=float)
    pass_through = features_df["pass_through_ratio_1h"].to_numpy(dtype=float)
    shared_dev = features_df["shared_device_account_degree"].to_numpy(dtype=float)
    micro_probes = features_df["micro_probe_count_1h"].to_numpy(dtype=float)

    score += 0.22 * near_thresh
    score += 0.18 * (tx_1h >= 3.0)
    score += 0.20 * night_new_ben
    score += 0.18 * (zscore >= 3.0)
    score += 0.24 * (pass_through >= 0.75)
    score += 0.22 * (shared_dev >= 2.0)
    score += 0.25 * (micro_probes >= 2.0)

    return np.clip(score, 0.0, 1.0)
