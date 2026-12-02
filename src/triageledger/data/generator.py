"""Multi-agent anti-circularity synthetic transaction economy generator.

Design goals to defeat synthetic-data circularity:
1. Confounding benign twins (payroll batching, marketplace escrow hubs, rent-split hosts)
   that trigger naive threshold/velocity rules.
2. Concept drift in Days 61-90 (ticket inflation + attacker parameter shift).
3. Delayed label maturation (14-30 days) for realistic training label lag.
4. Five injected typologies including one unseen holdout typology (`holdout_dormant_drain`)
   excluded from supervised LightGBM training.
"""

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd
from faker import Faker

BENIGN_TWINS = (
    "benign_payroll_employer",
    "benign_marketplace_hub",
    "benign_rent_split_host",
)

FRAUD_TYPOLOGIES = (
    "ato_takeover",
    "mule_rapid_passthrough",
    "structuring_smurfing",
    "card_testing_probe",
    "holdout_dormant_drain",
)

_CIRCADIAN_WEIGHTS = np.array(
    [
        0.008,
        0.005,
        0.004,
        0.004,
        0.006,
        0.012,
        0.025,
        0.042,
        0.062,
        0.075,
        0.078,
        0.076,
        0.074,
        0.072,
        0.071,
        0.069,
        0.067,
        0.065,
        0.058,
        0.047,
        0.035,
        0.024,
        0.014,
        0.007,
    ],
    dtype=float,
)
_CIRCADIAN_WEIGHTS /= _CIRCADIAN_WEIGHTS.sum()


@dataclass(frozen=True)
class EconomyConfig:
    """Configuration for deterministic multi-agent economy synthesis."""

    seed: int = 42
    num_days: int = 90
    num_accounts: int = 1_500
    target_transactions: int = 55_000
    drift_start_day: int = 60
    label_maturation_days: int = 14
    currency: str = "EUR"


def _reserved_test_iban(rng: np.random.Generator, country: str = "DE") -> str:
    digits = "".join(str(int(d)) for d in rng.integers(0, 10, size=18))
    return f"{country}00{digits}"


def generate_economy(
    config: EconomyConfig | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Generate deterministic accounts, chronological transactions, and summary metadata."""
    cfg = config or EconomyConfig()
    rng = np.random.default_rng(cfg.seed)
    faker = Faker("en_GB")
    faker.seed_instance(cfg.seed)

    start_dt = datetime(2026, 7, 1, 0, 0, 0, tzinfo=UTC)

    # Allocate account archetypes proportionally so small test configs still include all classes.
    n_payroll = max(2, round(cfg.num_accounts * 0.012))
    n_marketplace = max(2, round(cfg.num_accounts * 0.012))
    n_rent_host = max(2, round(cfg.num_accounts * 0.020))
    n_dormant = max(4, round(cfg.num_accounts * 0.025))
    n_retail = max(10, cfg.num_accounts - (n_payroll + n_marketplace + n_rent_host + n_dormant))
    total_accounts = n_payroll + n_marketplace + n_rent_host + n_dormant + n_retail

    archetypes = (
        ["benign_payroll_employer"] * n_payroll
        + ["benign_marketplace_hub"] * n_marketplace
        + ["benign_rent_split_host"] * n_rent_host
        + ["dormant_candidate"] * n_dormant
        + ["retail"] * n_retail
    )

    account_rows: list[dict[str, Any]] = []
    home_devices: dict[int, str] = {}
    avg_ticket_minor: dict[int, int] = {}

    for idx in range(total_accounts):
        acc_id = idx + 1
        arch = archetypes[idx]
        country = "TR" if idx % 5 == 0 else "DE"
        device_id = f"dev-home-{acc_id:05d}"
        home_devices[acc_id] = device_id
        avg_ticket_minor[acc_id] = int(rng.integers(2_500, 35_000))
        account_rows.append(
            {
                "account_id": acc_id,
                "external_ref": f"acc-{acc_id:05d}",
                "holder_name": faker.name(),
                "iban": _reserved_test_iban(rng, country),
                "archetype": arch,
                "home_device_id": device_id,
                "currency": cfg.currency,
                "created_day": 0,
            }
        )

    payroll_ids = list(range(1, n_payroll + 1))
    marketplace_ids = list(range(n_payroll + 1, n_payroll + n_marketplace + 1))
    rent_host_ids = list(
        range(n_payroll + n_marketplace + 1, n_payroll + n_marketplace + n_rent_host + 1)
    )
    dormant_ids = list(
        range(
            n_payroll + n_marketplace + n_rent_host + 1,
            n_payroll + n_marketplace + n_rent_host + n_dormant + 1,
        )
    )
    retail_ids = list(
        range(n_payroll + n_marketplace + n_rent_host + n_dormant + 1, total_accounts + 1)
    )

    # Pre-assign stable trusted beneficiaries per retail account.
    trusted_peers: dict[int, list[int]] = {}
    for acc_id in retail_ids:
        peers = rng.choice(retail_ids, size=min(6, len(retail_ids)), replace=False).tolist()
        trusted_peers[acc_id] = [int(p) for p in peers if int(p) != acc_id] or [retail_ids[0]]

    raw_txs: list[dict[str, Any]] = []

    def _add_tx(
        *,
        src_id: int,
        dst_id: int,
        ts: datetime,
        amount_minor: int,
        device_id: str,
        is_fraud: bool,
        typology: str,
        is_holdout: bool = False,
        is_benign_twin: bool = False,
        memo: str = "payment",
    ) -> None:
        matured_at: Any = pd.NaT
        if is_fraud:
            lag_days = int(rng.integers(cfg.label_maturation_days, 31))
            matured_at = pd.Timestamp(ts + timedelta(days=lag_days))
        raw_txs.append(
            {
                "src_account_id": int(src_id),
                "dest_account_id": int(dst_id),
                "tx_ts": pd.Timestamp(ts),
                "amount_minor": max(100, int(amount_minor)),
                "currency": cfg.currency,
                "device_id": device_id,
                "memo": memo,
                "is_fraud": bool(is_fraud),
                "typology": typology,
                "is_holdout_typology": bool(is_holdout),
                "is_benign_twin": bool(is_benign_twin),
                "label_matured_at": matured_at,
            }
        )

    # 1. Confounding Benign Twins (~6-8% of total volume)
    # 1a. Payroll employers: monthly/biweekly bursts of 8-15 sub-€10k payouts from single device
    pay_days = sorted({1, 15, 30, 45, 60, 75} & set(range(cfg.num_days)))
    for day in pay_days:
        drift_mult = 1.18 if day >= cfg.drift_start_day else 1.0
        for emp_id in payroll_ids:
            batch_size = min(len(retail_ids), int(rng.integers(8, 16)))
            recipients = rng.choice(retail_ids, size=batch_size, replace=False)
            base_ts = start_dt + timedelta(days=int(day), hours=9, minutes=int(rng.integers(0, 45)))
            for offset_idx, dst in enumerate(recipients):
                # Mix routine salaries and occasional €7k-€9.6k bonus payouts
                amt = (
                    int(rng.integers(700_000, 960_000))
                    if offset_idx % 5 == 0
                    else int(rng.integers(180_000, 460_000) * drift_mult)
                )
                _add_tx(
                    src_id=emp_id,
                    dst_id=int(dst),
                    ts=base_ts
                    + timedelta(minutes=offset_idx * 2, seconds=int(rng.integers(0, 45))),
                    amount_minor=amt,
                    device_id=home_devices[emp_id],
                    is_fraud=False,
                    typology="benign_payroll_employer",
                    is_benign_twin=True,
                    memo="monthly payroll batch",
                )

    # 1b. Marketplace escrow hubs: receive buyer fan-in then disburse within 12-40 minutes
    n_market_cycles = max(12, int(cfg.target_transactions * 0.015) // 6)
    for _ in range(n_market_cycles):
        hub_id = int(rng.choice(marketplace_ids))
        day = int(rng.integers(1, cfg.num_days))
        drift_mult = 1.18 if day >= cfg.drift_start_day else 1.0
        hour = int(rng.integers(10, 20))
        window_start = start_dt + timedelta(days=day, hours=hour, minutes=int(rng.integers(0, 30)))
        buyers = rng.choice(retail_ids, size=min(len(retail_ids), 4), replace=False)
        inflow_sum = 0
        for b_idx, buyer in enumerate(buyers):
            amt = int(rng.integers(12_000, 85_000) * drift_mult)
            inflow_sum += amt
            _add_tx(
                src_id=int(buyer),
                dst_id=hub_id,
                ts=window_start + timedelta(minutes=b_idx * 3),
                amount_minor=amt,
                device_id=home_devices[int(buyer)],
                is_fraud=False,
                typology="benign_marketplace_hub",
                is_benign_twin=True,
                memo="marketplace escrow order",
            )
        seller = int(rng.choice(retail_ids))
        _add_tx(
            src_id=hub_id,
            dst_id=seller,
            ts=window_start + timedelta(minutes=int(rng.integers(15, 42))),
            amount_minor=int(inflow_sum * 0.92),
            device_id=home_devices[hub_id],
            is_fraud=False,
            typology="benign_marketplace_hub",
            is_benign_twin=True,
            memo="marketplace merchant settlement",
        )

    # 1c. Rent-split hosts: early-month P2P collection + outbound rent
    for month_day in (2, 3, 32, 33, 62, 63):
        if month_day >= cfg.num_days:
            continue
        for host_id in rent_host_ids:
            base_ts = start_dt + timedelta(days=month_day, hours=int(rng.integers(18, 22)))
            mates = rng.choice(retail_ids, size=min(len(retail_ids), 3), replace=False)
            collected = 0
            for m_idx, mate in enumerate(mates):
                share = int(rng.integers(45_000, 85_000))
                collected += share
                _add_tx(
                    src_id=int(mate),
                    dst_id=host_id,
                    ts=base_ts + timedelta(minutes=m_idx * 10),
                    amount_minor=share,
                    device_id=home_devices[int(mate)],
                    is_fraud=False,
                    typology="benign_rent_split_host",
                    is_benign_twin=True,
                    memo="shared flat rent transfer",
                )
            landlord = int(rng.choice(retail_ids))
            _add_tx(
                src_id=host_id,
                dst_id=landlord,
                ts=base_ts + timedelta(minutes=45),
                amount_minor=collected,
                device_id=home_devices[host_id],
                is_fraud=False,
                typology="benign_rent_split_host",
                is_benign_twin=True,
                memo="monthly apartment rent",
            )

    # 2. Inject Fraud / AML Typologies (~0.8% - 1.4% of target volume)
    # 2a. ATO Takeover
    n_ato = max(4, round(cfg.target_transactions * 0.0025))
    attacker_devices = [f"dev-atk-{i:03d}" for i in range(max(4, n_ato // 6))]
    for _ in range(n_ato):
        victim = int(rng.choice(retail_ids))
        beneficiary = int(rng.choice(retail_ids))
        while beneficiary == victim:
            beneficiary = int(rng.choice(retail_ids))
        day = int(rng.integers(5, cfg.num_days))
        hour = int(rng.choice([1, 2, 3, 4, 23]))
        ts = start_dt + timedelta(days=day, hours=hour, minutes=int(rng.integers(0, 59)))
        spike = int(avg_ticket_minor[victim] * float(rng.uniform(4.5, 9.5)))
        _add_tx(
            src_id=victim,
            dst_id=beneficiary,
            ts=ts,
            amount_minor=spike,
            device_id=str(rng.choice(attacker_devices)),
            is_fraud=True,
            typology="ato_takeover",
            memo="urgent invoice settlement",
        )

    # 2b. Mule Rapid Pass-Through (fan-in burst followed by quick drain)
    n_mule_rings = max(3, round((cfg.target_transactions * 0.0030) / 5))
    for ring_idx in range(n_mule_rings):
        mule = int(rng.choice(retail_ids))
        cashout = int(rng.choice(retail_ids))
        while cashout == mule:
            cashout = int(rng.choice(retail_ids))
        day = int(rng.integers(5, cfg.num_days))
        is_post_drift = day >= cfg.drift_start_day
        base_ts = start_dt + timedelta(
            days=day,
            hours=int(rng.integers(0, 22)),
            minutes=int(rng.integers(0, 50)),
        )
        senders = rng.choice(retail_ids, size=min(len(retail_ids), 4), replace=False)
        total_mule_in = 0
        for s_idx, sender in enumerate(senders):
            if int(sender) == mule:
                continue
            amt = int(rng.integers(120_000, 320_000))
            total_mule_in += amt
            _add_tx(
                src_id=int(sender),
                dst_id=mule,
                ts=base_ts + timedelta(minutes=s_idx * 4),
                amount_minor=amt,
                device_id=attacker_devices[ring_idx % len(attacker_devices)],
                is_fraud=True,
                typology="mule_rapid_passthrough",
                memo="consulting fee",
            )
        dwell_mins = int(rng.integers(12, 42)) if is_post_drift else int(rng.integers(6, 22))
        _add_tx(
            src_id=mule,
            dst_id=cashout,
            ts=base_ts + timedelta(minutes=16 + dwell_mins),
            amount_minor=int(total_mule_in * float(rng.uniform(0.92, 0.98))),
            device_id=attacker_devices[ring_idx % len(attacker_devices)],
            is_fraud=True,
            typology="mule_rapid_passthrough",
            memo="equipment transfer",
        )

    # 2c. Structuring / Smurfing (sub-€10k splitting, shifting lower during drift)
    n_struct_groups = max(3, round((cfg.target_transactions * 0.0025) / 4))
    for _ in range(n_struct_groups):
        src = int(rng.choice(retail_ids))
        day = int(rng.integers(4, cfg.num_days))
        is_post_drift = day >= cfg.drift_start_day
        base_ts = start_dt + timedelta(days=day, hours=int(rng.integers(8, 20)))
        for leg in range(4):
            dst = int(rng.choice(retail_ids))
            while dst == src:
                dst = int(rng.choice(retail_ids))
            amt = (
                int(rng.integers(620_000, 890_000))
                if is_post_drift
                else int(rng.integers(850_000, 995_000))
            )
            _add_tx(
                src_id=src,
                dst_id=dst,
                ts=base_ts + timedelta(minutes=leg * int(rng.integers(12, 35))),
                amount_minor=amt,
                device_id=home_devices[src],
                is_fraud=True,
                typology="structuring_smurfing",
                memo=f"invoice split #{leg + 1}",
            )

    # 2d. Card Testing / Micro-Probes followed by cashout
    n_probe_groups = max(3, round((cfg.target_transactions * 0.0020) / 4))
    for _ in range(n_probe_groups):
        src = int(rng.choice(retail_ids))
        dst = int(rng.choice(retail_ids))
        while dst == src:
            dst = int(rng.choice(retail_ids))
        day = int(rng.integers(3, cfg.num_days))
        base_ts = start_dt + timedelta(days=day, hours=int(rng.integers(0, 23)))
        atk_dev = str(rng.choice(attacker_devices))
        for p_idx in range(3):
            _add_tx(
                src_id=src,
                dst_id=dst,
                ts=base_ts + timedelta(minutes=p_idx * 2),
                amount_minor=int(rng.integers(100, 490)),
                device_id=atk_dev,
                is_fraud=True,
                typology="card_testing_probe",
                memo="verification micro charge",
            )
        _add_tx(
            src_id=src,
            dst_id=dst,
            ts=base_ts + timedelta(minutes=9),
            amount_minor=int(rng.integers(250_000, 650_000)),
            device_id=atk_dev,
            is_fraud=True,
            typology="card_testing_probe",
            memo="digital goods payout",
        )

    # 2e. Holdout Unseen Typology: Dormant Account Coordinated Drain (excluded from train)
    # Dormant accounts have 1 early benign tx on Day 1-2, stay silent >=25 days, then drain.
    for d_acc in dormant_ids:
        _add_tx(
            src_id=d_acc,
            dst_id=int(rng.choice(retail_ids)),
            ts=start_dt + timedelta(days=int(rng.integers(0, 3)), hours=12),
            amount_minor=5_000,
            device_id=home_devices[d_acc],
            is_fraud=False,
            typology="benign_retail",
            memo="account activation",
        )
    holdout_targets = dormant_ids[: max(2, len(dormant_ids) // 2)]
    for idx, d_acc in enumerate(holdout_targets):
        drain_day = int(rng.integers(max(30, cfg.drift_start_day + 5), cfg.num_days - 1))
        base_ts = start_dt + timedelta(days=drain_day, hours=int(rng.integers(1, 5)))
        atk_dev = attacker_devices[idx % len(attacker_devices)]
        for leg in range(3):
            dst = int(rng.choice(retail_ids))
            _add_tx(
                src_id=d_acc,
                dst_id=dst,
                ts=base_ts + timedelta(minutes=leg * 5),
                amount_minor=int(rng.integers(220_000, 540_000)),
                device_id=atk_dev,
                is_fraud=True,
                typology="holdout_dormant_drain",
                is_holdout=True,
                memo="dormant balance transfer",
            )

    # 3. Fill remaining target_transactions with normal retail activity
    remaining = max(0, cfg.target_transactions - len(raw_txs))
    days_arr = rng.integers(0, cfg.num_days, size=remaining)
    hours_arr = rng.choice(24, size=remaining, p=_CIRCADIAN_WEIGHTS)
    mins_arr = rng.integers(0, 60, size=remaining)
    secs_arr = rng.integers(0, 60, size=remaining)
    src_indices = rng.integers(0, len(retail_ids), size=remaining)
    novel_flags = rng.random(size=remaining) < 0.08
    scale_factors = rng.lognormal(mean=0.0, sigma=0.45, size=remaining)

    for i in range(remaining):
        src_id = retail_ids[int(src_indices[i])]
        if novel_flags[i]:
            dst_id = retail_ids[int(rng.integers(0, len(retail_ids)))]
            if dst_id == src_id:
                dst_id = trusted_peers[src_id][0]
        else:
            peers = trusted_peers[src_id]
            dst_id = peers[i % len(peers)]

        day = int(days_arr[i])
        drift_mult = 1.18 if day >= cfg.drift_start_day else 1.0
        amt = int(avg_ticket_minor[src_id] * float(scale_factors[i]) * drift_mult)
        ts = start_dt + timedelta(
            days=day,
            hours=int(hours_arr[i]),
            minutes=int(mins_arr[i]),
            seconds=int(secs_arr[i]),
        )
        _add_tx(
            src_id=src_id,
            dst_id=dst_id,
            ts=ts,
            amount_minor=amt,
            device_id=home_devices[src_id],
            is_fraud=False,
            typology="benign_retail",
            memo="retail payment",
        )

    accounts_df = pd.DataFrame(account_rows)
    tx_df = pd.DataFrame(raw_txs)
    tx_df = tx_df.sort_values(
        by=["tx_ts", "src_account_id", "dest_account_id", "amount_minor", "typology"],
        kind="mergesort",
    ).reset_index(drop=True)
    tx_df.insert(0, "tx_id", np.arange(1, len(tx_df) + 1, dtype=np.int64))

    hasher = hashlib.sha256()
    for row in zip(
        tx_df["tx_id"],
        tx_df["src_account_id"],
        tx_df["dest_account_id"],
        tx_df["amount_minor"],
        tx_df["typology"],
        strict=True,
    ):
        hasher.update(f"{row[0]}|{row[1]}|{row[2]}|{row[3]}|{row[4]}\n".encode())
    dataset_sha256 = hasher.hexdigest()

    fraud_count = int(tx_df["is_fraud"].to_numpy().sum())
    twin_count = int(tx_df["is_benign_twin"].to_numpy().sum())
    holdout_count = int(tx_df["is_holdout_typology"].to_numpy().sum())
    typology_counts = {str(k): int(v) for k, v in tx_df["typology"].value_counts().items()}

    summary: dict[str, Any] = {
        "seed": cfg.seed,
        "num_accounts": int(len(accounts_df)),
        "num_transactions": int(len(tx_df)),
        "fraud_count": fraud_count,
        "fraud_rate": round(fraud_count / max(len(tx_df), 1), 6),
        "benign_twin_count": twin_count,
        "holdout_typology_count": holdout_count,
        "typology_counts": typology_counts,
        "dataset_sha256": dataset_sha256,
    }
    return accounts_df, tx_df, summary
