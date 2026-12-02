"""CLI entrypoint to generate synthetic economy Parquet datasets and PIT features."""

import argparse
import json
from pathlib import Path

from triageledger.data.features import build_point_in_time_features
from triageledger.data.generator import EconomyConfig, generate_economy


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate synthetic TriageLedger economy & features."
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--accounts", type=int, default=1_500)
    parser.add_argument("--transactions", type=int, default=55_000)
    parser.add_argument("--output-dir", type=Path, default=Path("data/generated"))
    args = parser.parse_args()

    cfg = EconomyConfig(
        seed=args.seed,
        num_days=args.days,
        num_accounts=args.accounts,
        target_transactions=args.transactions,
    )
    accounts_df, tx_df, summary = generate_economy(cfg)
    features_df = build_point_in_time_features(tx_df)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    accounts_df.to_parquet(args.output_dir / "accounts.parquet", index=False)
    tx_df.to_parquet(args.output_dir / "transactions.parquet", index=False)
    features_df.to_parquet(args.output_dir / "features.parquet", index=False)
    (args.output_dir / "summary.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
