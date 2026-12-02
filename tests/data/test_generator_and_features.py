"""Tests for determinism, anti-circularity realism, and zero future leakage."""

from datetime import UTC, datetime, timedelta

import numpy as np
import pandas as pd

from triageledger.data.features import FEATURE_COLUMNS, build_point_in_time_features
from triageledger.data.generator import (
    BENIGN_TWINS,
    FRAUD_TYPOLOGIES,
    EconomyConfig,
    generate_economy,
)


def test_generator_is_strictly_deterministic() -> None:
    cfg = EconomyConfig(seed=42, num_days=90, num_accounts=200, target_transactions=4_000)
    acc1, tx1, sum1 = generate_economy(cfg)
    acc2, tx2, sum2 = generate_economy(cfg)

    assert sum1["dataset_sha256"] == sum2["dataset_sha256"]
    assert len(acc1) == len(acc2)
    assert len(tx1) == len(tx2)
    assert tx1["amount_minor"].tolist() == tx2["amount_minor"].tolist()


def test_generator_contains_benign_twins_drift_and_holdout() -> None:
    cfg = EconomyConfig(seed=7, num_days=90, num_accounts=300, target_transactions=8_000)
    _, tx_df, summary = generate_economy(cfg)

    assert tx_df["tx_ts"].is_monotonic_increasing
    assert 0.003 <= float(summary["fraud_rate"]) <= 0.04

    typologies = set(tx_df["typology"].unique())
    for twin in BENIGN_TWINS:
        assert twin in typologies
    for fraud_typ in FRAUD_TYPOLOGIES:
        assert fraud_typ in typologies

    holdout_rows = tx_df[tx_df["is_holdout_typology"]]
    assert not holdout_rows.empty
    assert set(holdout_rows["typology"].tolist()) == {"holdout_dormant_drain"}

    # Verify positive concept drift on benign retail tickets (Days 61-90 vs Days 1-60)
    retail = tx_df[tx_df["typology"] == "benign_retail"]
    cutoff = pd.Timestamp(datetime(2026, 7, 1, 0, 0, 0, tzinfo=UTC) + timedelta(days=60))
    early_mean = float(np.mean(retail[retail["tx_ts"] < cutoff]["amount_minor"]))
    late_mean = float(np.mean(retail[retail["tx_ts"] >= cutoff]["amount_minor"]))
    assert late_mean > early_mean * 1.10


def test_point_in_time_zero_future_leakage() -> None:
    cfg = EconomyConfig(seed=99, num_days=90, num_accounts=150, target_transactions=3_000)
    _, tx_df, _ = generate_economy(cfg)

    features_original = build_point_in_time_features(tx_df)

    midpoint = len(tx_df) // 2
    mutated_df = tx_df.copy()
    mutated_df.loc[midpoint + 1 :, "amount_minor"] = (
        mutated_df.loc[midpoint + 1 :, "amount_minor"] * 100
    )
    mutated_df.loc[midpoint + 1 :, "device_id"] = "dev-mutated-future"
    mutated_df.loc[midpoint + 1 :, "dest_account_id"] = 99_999

    features_mutated = build_point_in_time_features(mutated_df)

    left = features_original.iloc[: midpoint + 1][list(FEATURE_COLUMNS)].reset_index(drop=True)
    right = features_mutated.iloc[: midpoint + 1][list(FEATURE_COLUMNS)].reset_index(drop=True)
    pd.testing.assert_frame_equal(left, right)


def test_graph_and_pass_through_features_exact_values() -> None:
    t0 = datetime(2026, 8, 1, 10, 0, 0, tzinfo=UTC)
    tx_df = pd.DataFrame(
        [
            # tx 1: Account 10 -> Mule 99 (€100.00) on dev-a
            {
                "tx_id": 1,
                "src_account_id": 10,
                "dest_account_id": 99,
                "tx_ts": pd.Timestamp(t0),
                "amount_minor": 10_000,
                "device_id": "dev-a",
                "is_fraud": False,
                "typology": "benign_retail",
                "is_holdout_typology": False,
                "is_benign_twin": False,
                "label_matured_at": pd.NaT,
            },
            # tx 2: Account 11 -> Mule 99 (€200.00) on dev-shared
            {
                "tx_id": 2,
                "src_account_id": 11,
                "dest_account_id": 99,
                "tx_ts": pd.Timestamp(t0 + timedelta(minutes=5)),
                "amount_minor": 20_000,
                "device_id": "dev-shared",
                "is_fraud": False,
                "typology": "benign_retail",
                "is_holdout_typology": False,
                "is_benign_twin": False,
                "label_matured_at": pd.NaT,
            },
            # tx 3: Account 12 -> Account 50 (€2.50 micro probe) on dev-shared
            {
                "tx_id": 3,
                "src_account_id": 12,
                "dest_account_id": 50,
                "tx_ts": pd.Timestamp(t0 + timedelta(minutes=10)),
                "amount_minor": 250,
                "device_id": "dev-shared",
                "is_fraud": True,
                "typology": "card_testing_probe",
                "is_holdout_typology": False,
                "is_benign_twin": False,
                "label_matured_at": pd.Timestamp(t0 + timedelta(days=15)),
            },
            # tx 4: Mule 99 -> Cashout 77 (€285.00 pass-through 15 min later)
            {
                "tx_id": 4,
                "src_account_id": 99,
                "dest_account_id": 77,
                "tx_ts": pd.Timestamp(t0 + timedelta(minutes=15)),
                "amount_minor": 28_500,
                "device_id": "dev-shared",
                "is_fraud": True,
                "typology": "mule_rapid_passthrough",
                "is_holdout_typology": False,
                "is_benign_twin": False,
                "label_matured_at": pd.Timestamp(t0 + timedelta(days=15)),
            },
            # tx 5: Account 12 -> Account 50 (€100.00 after 1 micro probe)
            {
                "tx_id": 5,
                "src_account_id": 12,
                "dest_account_id": 50,
                "tx_ts": pd.Timestamp(t0 + timedelta(minutes=40)),
                "amount_minor": 10_000,
                "device_id": "dev-shared",
                "is_fraud": True,
                "typology": "card_testing_probe",
                "is_holdout_typology": False,
                "is_benign_twin": False,
                "label_matured_at": pd.Timestamp(t0 + timedelta(days=15)),
            },
            # tx 6: Account 10 -> Mule 99 again (tests dest_fan_in_24h distinct senders == 2)
            {
                "tx_id": 6,
                "src_account_id": 10,
                "dest_account_id": 99,
                "tx_ts": pd.Timestamp(t0 + timedelta(minutes=50)),
                "amount_minor": 5_000,
                "device_id": "dev-a",
                "is_fraud": False,
                "typology": "benign_retail",
                "is_holdout_typology": False,
                "is_benign_twin": False,
                "label_matured_at": pd.NaT,
            },
        ]
    )

    feats = build_point_in_time_features(tx_df)

    # tx 4: Mule 99 on dev-shared (3rd account: 11, 12, 99), ratio = 28500 / 30000 = 0.95
    row4 = feats.iloc[3]
    assert int(row4["shared_device_account_degree"]) == 3
    assert float(row4["pass_through_ratio_1h"]) == 0.95
    assert int(row4["is_new_beneficiary"]) == 1

    # tx 5: Account 12 sending 30 min after tx 3 -> hours=0.5, micro_probe_count_1h=1
    row5 = feats.iloc[4]
    assert float(row5["hours_since_last_tx"]) == 0.5
    assert int(row5["micro_probe_count_1h"]) == 1
    assert int(row5["is_new_beneficiary"]) == 0
    assert int(row5["is_new_device"]) == 0

    # tx 6: Mule 99 received from 2 distinct senders (10 and 11) in prior 24h
    row6 = feats.iloc[5]
    assert int(row6["dest_fan_in_24h"]) == 2


def test_full_scale_55k_economy_and_features() -> None:
    cfg = EconomyConfig(seed=42)
    _, tx_df, summary = generate_economy(cfg)
    assert len(tx_df) >= 50_000
    assert summary["num_transactions"] >= 50_000

    feats = build_point_in_time_features(tx_df)
    assert len(feats) == len(tx_df)
    numeric = feats[list(FEATURE_COLUMNS)].to_numpy(dtype=float)
    assert np.isfinite(numeric).all()
