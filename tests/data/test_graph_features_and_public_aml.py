"""Unit tests for Phase 7 NetworkX Tarjan SCC/PageRank features & IBM AML / Elliptic adapters."""

from pathlib import Path

import numpy as np
import pandas as pd

from triageledger.data.generator import EconomyConfig, generate_economy
from triageledger.data.graph_features import (
    GRAPH_FEATURE_COLUMNS,
    build_temporal_graph_features,
)
from triageledger.data.public_aml import (
    load_elliptic_tables,
    load_ibm_aml_csv,
    run_graph_ablation_oot,
)


def test_tarjan_scc_and_cycle_closure_exact_detection() -> None:
    """Directed 3-hop cycle A->B->C->A must trigger cycle closure, SCC size=3, and 2-hop fanout."""
    t0 = pd.Timestamp("2025-01-01T00:00:00Z")
    df = pd.DataFrame(
        [
            {
                "tx_id": 1,
                "tx_ts": t0,
                "src_account_id": 101,
                "dest_account_id": 102,
                "amount_minor": 10_000,
            },
            {
                "tx_id": 2,
                "tx_ts": t0 + pd.Timedelta(hours=1),
                "src_account_id": 102,
                "dest_account_id": 103,
                "amount_minor": 10_000,
            },
            {
                "tx_id": 3,
                "tx_ts": t0 + pd.Timedelta(hours=2),
                "src_account_id": 103,
                "dest_account_id": 101,
                "amount_minor": 10_000,
            },
            {
                "tx_id": 4,
                "tx_ts": t0 + pd.Timedelta(hours=7),
                "src_account_id": 103,
                "dest_account_id": 104,
                "amount_minor": 10_000,
            },
        ]
    )
    gf = build_temporal_graph_features(df, snapshot_interval_hours=6)

    assert gf.loc[0, "closes_cycle_2_to_5_hops_7d"] == 0
    assert gf.loc[1, "closes_cycle_2_to_5_hops_7d"] == 0
    # Tx 3 (103 -> 101) closes 101 -> 102 -> 103 -> 101
    assert gf.loc[2, "closes_cycle_2_to_5_hops_7d"] == 1
    # At t0 + 7h snapshot runs Tarjan SCC over {101->102, 102->103, 103->101}
    assert gf.loc[3, "scc_size_7d"] == 3
    assert float(gf.loc[3, "temporal_pagerank_7d"]) > 0.0
    # From 103 in past 24h: 1-hop {101}, 2-hop {102} -> 2 distinct reachable accounts
    assert gf.loc[3, "two_hop_fan_out_24h"] == 2


def test_graph_features_strict_zero_future_leakage() -> None:
    """Mutating future transactions must never alter earlier graph feature values."""
    _, tx_df, _ = generate_economy(
        EconomyConfig(seed=7, num_days=90, num_accounts=150, target_transactions=1_500)
    )
    tx_sorted = tx_df.sort_values(["tx_ts", "tx_id"], kind="mergesort").reset_index(drop=True)
    baseline = build_temporal_graph_features(tx_sorted, snapshot_interval_hours=6)

    midpoint = len(tx_sorted) // 2
    mutated = tx_sorted.copy()
    mutated.loc[midpoint:, "amount_minor"] = 999_999
    mutated.loc[midpoint:, "src_account_id"] = 999
    mutated.loc[midpoint:, "dest_account_id"] = 998
    mutated_gf = build_temporal_graph_features(mutated, snapshot_interval_hours=6)

    cols = list(GRAPH_FEATURE_COLUMNS)
    pd.testing.assert_frame_equal(
        baseline.iloc[:midpoint][cols],
        mutated_gf.iloc[:midpoint][cols],
    )


def test_ibm_aml_csv_adapter_parses_official_schema_and_runs_oot(tmp_path: Path) -> None:
    """IBM AML adapter must parse duplicate Account headers and execute OOT graph ablation."""
    csv_path = tmp_path / "HI-Small_Sample.csv"
    header = (
        "Timestamp,From Bank,Account,To Bank,Account,"
        "Amount Received,Receiving Currency,Amount Paid,"
        "Payment Currency,Payment Format,Is Laundering"
    )
    lines = [header]
    rng = np.random.default_rng(123)
    base_ts = pd.Timestamp("2022-09-01 00:00:00")
    for i in range(240):
        ts_str = (base_ts + pd.Timedelta(hours=i)).strftime("%Y/%m/%d %H:%M")
        if i % 15 == 12:
            # Inject 3-hop laundering ring every 15 steps
            a1, a2, a3 = f"M{i}", f"M{i + 1}", f"M{i + 2}"
            lines.append(f"{ts_str},001,{a1},002,{a2},5000.00,Euro,5000.00,Euro,ACH,1")
            lines.append(f"{ts_str},002,{a2},003,{a3},4950.00,Euro,4950.00,Euro,ACH,1")
            lines.append(f"{ts_str},003,{a3},001,{a1},4900.00,Euro,4900.00,Euro,ACH,1")
        else:
            s_acc = f"C{int(rng.integers(1, 35))}"
            d_acc = f"C{int(rng.integers(1, 35))}"
            amt = float(rng.integers(50, 900))
            lines.append(f"{ts_str},001,{s_acc},001,{d_acc},{amt:.2f},Euro,{amt:.2f},Euro,Cheque,0")

    csv_path.write_text("\n".join(lines), encoding="utf-8")
    parsed = load_ibm_aml_csv(csv_path)
    assert len(parsed) > 240
    assert {"tx_id", "tx_ts", "src_account_id", "dest_account_id", "is_fraud"} <= set(
        parsed.columns
    )
    assert int(np.sum(parsed["is_fraud"].to_numpy(dtype=int))) >= 20

    ablation = run_graph_ablation_oot(
        parsed,
        dataset_name="ibm_aml_sample",
        seed=42,
        snapshot_interval_hours=6,
    )
    assert len(ablation["models"]) == 2
    assert ablation["models"][1]["feature_count"] == 23
    assert ablation["graph_diagnostics"]["cycle_closures_detected"] >= 1


def test_elliptic_adapter_maps_graph_tables(tmp_path: Path) -> None:
    """Elliptic adapter must join edgelist and classes tables cleanly."""
    edges_csv = tmp_path / "elliptic_txs_edgelist.csv"
    classes_csv = tmp_path / "elliptic_txs_classes.csv"

    edges_csv.write_text("txId1,txId2\n100,200\n200,300\n400,500\n", encoding="utf-8")
    classes_csv.write_text("txId,class\n100,1\n200,2\n400,unknown\n", encoding="utf-8")

    df = load_elliptic_tables(edges_csv, classes_csv)
    assert len(df) == 2
    assert df["is_fraud"].tolist() == [1, 0]
