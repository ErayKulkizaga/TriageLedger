"""CLI entrypoint to run the 80-case adversarial agent evaluation suite."""

import argparse
import json
from pathlib import Path

from triageledger.agent.eval import run_agent_eval


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TriageLedger 80-case agent evaluation.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("evals/results/agent_eval.json"),
    )
    args = parser.parse_args()

    report = run_agent_eval()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
