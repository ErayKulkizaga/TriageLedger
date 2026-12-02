"""CLI entrypoint to run the reproducible Out-of-Time ML benchmark."""

import argparse
import json
from pathlib import Path

from triageledger.risk.pipeline import run_oot_benchmark


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TriageLedger OOT fraud/AML ML benchmark.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--transactions", type=int, default=55_000)
    parser.add_argument("--accounts", type=int, default=1_500)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("evals/results/ml_benchmark.json"),
    )
    args = parser.parse_args()

    report = run_oot_benchmark(
        seed=args.seed,
        num_transactions=args.transactions,
        num_accounts=args.accounts,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
