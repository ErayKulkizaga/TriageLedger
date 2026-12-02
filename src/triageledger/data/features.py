"""Strictly backward-looking Point-in-Time (zero-leakage) feature engine."""

import math
from collections import Counter, defaultdict, deque
from typing import Any

import pandas as pd

FEATURE_COLUMNS: tuple[str, ...] = (
    "amount_minor",
    "hour_of_day",
    "is_night_tx",
    "near_threshold_flag",
    "tx_count_1h",
    "tx_sum_1h_minor",
    "tx_count_24h",
    "tx_sum_24h_minor",
    "tx_count_7d",
    "tx_sum_7d_minor",
    "amount_zscore_30d",
    "hours_since_last_tx",
    "is_new_beneficiary",
    "is_new_device",
    "shared_device_account_degree",
    "dest_fan_in_24h",
    "src_fan_out_24h",
    "pass_through_ratio_1h",
    "micro_probe_count_1h",
)

_ONE_HOUR = 3_600
_ONE_DAY = 86_400
_SEVEN_DAYS = 7 * _ONE_DAY
_THIRTY_DAYS = 30 * _ONE_DAY


def build_point_in_time_features(transactions_df: pd.DataFrame) -> pd.DataFrame:
    """Compute 19 strictly backward-looking (`prev_ts < curr_ts`) features in O(N) time."""
    if transactions_df.empty:
        cols = [
            "tx_id",
            "tx_ts",
            "src_account_id",
            "dest_account_id",
            "is_fraud",
            "typology",
            "is_holdout_typology",
            "is_benign_twin",
            "label_matured_at",
            *FEATURE_COLUMNS,
        ]
        return pd.DataFrame(columns=pd.Index(cols))

    df = transactions_df.sort_values(
        by=["tx_ts", "tx_id"] if "tx_id" in transactions_df.columns else ["tx_ts"],
        kind="mergesort",
    ).reset_index(drop=True)

    ts_series = pd.to_datetime(df["tx_ts"], utc=True)
    ts_secs = (
        (ts_series - pd.Timestamp("1970-01-01", tz="UTC")) // pd.Timedelta(seconds=1)
    ).tolist()
    hours = ts_series.dt.hour.tolist()

    src_list = df["src_account_id"].astype(int).tolist()
    dst_list = df["dest_account_id"].astype(int).tolist()
    amt_list = df["amount_minor"].astype(int).tolist()
    dev_list = df["device_id"].astype(str).tolist()

    # Per-account sliding windows (ts_sec, amount_minor)
    q_1h: dict[int, deque[tuple[int, int]]] = defaultdict(deque)
    sum_1h: dict[int, int] = defaultdict(int)
    micro_1h: dict[int, int] = defaultdict(int)

    q_24h: dict[int, deque[tuple[int, int]]] = defaultdict(deque)
    sum_24h: dict[int, int] = defaultdict(int)

    q_7d: dict[int, deque[tuple[int, int]]] = defaultdict(deque)
    sum_7d: dict[int, int] = defaultdict(int)

    q_30d: dict[int, deque[tuple[int, int]]] = defaultdict(deque)
    sum_30d: dict[int, float] = defaultdict(float)
    sum_sq_30d: dict[int, float] = defaultdict(float)

    inflow_q_1h: dict[int, deque[tuple[int, int]]] = defaultdict(deque)
    inflow_sum_1h: dict[int, int] = defaultdict(int)

    dest_in_q_24h: dict[int, deque[tuple[int, int]]] = defaultdict(deque)
    dest_in_counts: dict[int, Counter[int]] = defaultdict(Counter)

    src_out_q_24h: dict[int, deque[tuple[int, int]]] = defaultdict(deque)
    src_out_counts: dict[int, Counter[int]] = defaultdict(Counter)

    last_src_ts: dict[int, int] = {}
    seen_beneficiaries: dict[int, set[int]] = defaultdict(set)
    seen_devices: dict[int, set[str]] = defaultdict(set)
    device_accounts: dict[str, set[int]] = defaultdict(set)

    out_rows: list[dict[str, Any]] = []

    for i in range(len(df)):
        ts = int(ts_secs[i])
        hour = int(hours[i])
        src = src_list[i]
        dst = dst_list[i]
        amt = amt_list[i]
        dev = dev_list[i]

        # 1. Evict expired entries strictly older than each lookback horizon.
        dq1 = q_1h[src]
        cutoff_1h = ts - _ONE_HOUR
        while dq1 and dq1[0][0] < cutoff_1h:
            _, old_amt = dq1.popleft()
            sum_1h[src] -= old_amt
            if old_amt <= 500:
                micro_1h[src] -= 1

        dq24 = q_24h[src]
        cutoff_24h = ts - _ONE_DAY
        while dq24 and dq24[0][0] < cutoff_24h:
            _, old_amt = dq24.popleft()
            sum_24h[src] -= old_amt

        dq7 = q_7d[src]
        cutoff_7d = ts - _SEVEN_DAYS
        while dq7 and dq7[0][0] < cutoff_7d:
            _, old_amt = dq7.popleft()
            sum_7d[src] -= old_amt

        dq30 = q_30d[src]
        cutoff_30d = ts - _THIRTY_DAYS
        while dq30 and dq30[0][0] < cutoff_30d:
            _, old_amt = dq30.popleft()
            sum_30d[src] -= float(old_amt)
            sum_sq_30d[src] -= float(old_amt) * float(old_amt)

        iq1 = inflow_q_1h[src]
        while iq1 and iq1[0][0] < cutoff_1h:
            _, old_in = iq1.popleft()
            inflow_sum_1h[src] -= old_in

        diq = dest_in_q_24h[dst]
        dcnt = dest_in_counts[dst]
        while diq and diq[0][0] < cutoff_24h:
            _, old_src = diq.popleft()
            dcnt[old_src] -= 1
            if dcnt[old_src] <= 0:
                del dcnt[old_src]

        soq = src_out_q_24h[src]
        scnt = src_out_counts[src]
        while soq and soq[0][0] < cutoff_24h:
            _, old_dst = soq.popleft()
            scnt[old_dst] -= 1
            if scnt[old_dst] <= 0:
                del scnt[old_dst]

        # 2. Compute strictly backward-looking features (zero future data).
        n30 = len(dq30)
        if n30 >= 2:
            mean30 = sum_30d[src] / n30
            var30 = max(0.0, (sum_sq_30d[src] / n30) - (mean30 * mean30))
            std30 = math.sqrt(var30)
            zscore_30d = (amt - mean30) / std30 if std30 > 1e-9 else 0.0
        else:
            zscore_30d = 0.0

        hours_since_last = (ts - last_src_ts[src]) / 3600.0 if src in last_src_ts else 720.0
        prior_inflow_1h = inflow_sum_1h[src]
        pass_through_ratio = (
            min((sum_1h[src] + amt) / prior_inflow_1h, 10.0) if prior_inflow_1h > 0 else 0.0
        )

        out_rows.append(
            {
                "amount_minor": amt,
                "hour_of_day": hour,
                "is_night_tx": 1 if 0 <= hour <= 5 else 0,
                "near_threshold_flag": 1 if 600_000 <= amt < 1_000_000 else 0,
                "tx_count_1h": len(dq1),
                "tx_sum_1h_minor": sum_1h[src],
                "tx_count_24h": len(dq24),
                "tx_sum_24h_minor": sum_24h[src],
                "tx_count_7d": len(dq7),
                "tx_sum_7d_minor": sum_7d[src],
                "amount_zscore_30d": round(zscore_30d, 6),
                "hours_since_last_tx": round(hours_since_last, 6),
                "is_new_beneficiary": 0 if dst in seen_beneficiaries[src] else 1,
                "is_new_device": 0 if dev in seen_devices[src] else 1,
                "shared_device_account_degree": len(device_accounts[dev] | {src}),
                "dest_fan_in_24h": len(dcnt),
                "src_fan_out_24h": len(scnt),
                "pass_through_ratio_1h": round(pass_through_ratio, 6),
                "micro_probe_count_1h": micro_1h[src],
            }
        )

        # 3. Push current row into historical state AFTER feature computation.
        dq1.append((ts, amt))
        sum_1h[src] += amt
        if amt <= 500:
            micro_1h[src] += 1

        dq24.append((ts, amt))
        sum_24h[src] += amt

        dq7.append((ts, amt))
        sum_7d[src] += amt

        dq30.append((ts, amt))
        sum_30d[src] += float(amt)
        sum_sq_30d[src] += float(amt) * float(amt)

        inflow_q_1h[dst].append((ts, amt))
        inflow_sum_1h[dst] += amt

        dest_in_q_24h[dst].append((ts, src))
        dcnt[src] += 1

        src_out_q_24h[src].append((ts, dst))
        scnt[dst] += 1

        last_src_ts[src] = ts
        seen_beneficiaries[src].add(dst)
        seen_devices[src].add(dev)
        device_accounts[dev].add(src)

    feat_df = pd.DataFrame(out_rows)
    meta_cols = [
        col
        for col in (
            "tx_id",
            "tx_ts",
            "src_account_id",
            "dest_account_id",
            "is_fraud",
            "typology",
            "is_holdout_typology",
            "is_benign_twin",
            "label_matured_at",
        )
        if col in df.columns
    ]
    return pd.concat([df[meta_cols], feat_df], axis=1)
