"""CLI entrypoint to run the 60-query EUR-Lex RAG ablation benchmark."""

import argparse
import json
from pathlib import Path

from triageledger.rag.eval import run_rag_ablation


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TriageLedger 60-query EUR-Lex RAG ablation.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("evals/results/rag_ablation.json"),
    )
    args = parser.parse_args()

    report = run_rag_ablation()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
