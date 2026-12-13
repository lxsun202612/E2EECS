"""Command line entry point for Ours/E2EECS benchmarks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.benchmark.ours_benchmark import (  # noqa: E402
    run_communication_by_lambda,
    run_computation_by_lambda,
    run_index_build_by_dataset,
    run_smoke_test,
    write_records_csv,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Ours/E2EECS benchmark utilities.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("smoke", help="Run a small synthetic end-to-end smoke test.")

    by_lambda = subparsers.add_parser("by-lambda", help="Measure costs by security parameter.")
    by_lambda.add_argument("--output-dir", default="results")
    by_lambda.add_argument("--repetitions", type=int, default=5)
    by_lambda.add_argument("--warmup-rounds", type=int, default=1)

    index_build = subparsers.add_parser("index-build", help="Measure BuildEncIndex over limited pairs.")
    index_build.add_argument("--datasets", default="DB1")
    index_build.add_argument("--processed-dir", default="data/processed")
    index_build.add_argument("--security-parameter", type=int, default=128)
    index_build.add_argument("--b", type=int, default=16)
    index_build.add_argument("--B", type=int, default=64)
    index_build.add_argument("--max-pairs", type=int, default=2000)
    index_build.add_argument("--repetitions", type=int, default=3)
    index_build.add_argument("--warmup-rounds", type=int, default=1)
    index_build.add_argument("--output-dir", default="results")

    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.command == "smoke":
        print(json.dumps(run_smoke_test(), ensure_ascii=False, sort_keys=True, indent=2))
        return

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.command == "by-lambda":
        computation_records = run_computation_by_lambda(
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
        )
        communication_records = run_communication_by_lambda()
        write_records_csv(computation_records, output_dir / "ours_computation_by_lambda.csv")
        write_records_csv(communication_records, output_dir / "ours_communication_by_lambda.csv")
        return

    if args.command == "index-build":
        datasets = [dataset.strip() for dataset in args.datasets.split(",") if dataset.strip()]
        max_pairs = None if args.max_pairs == 0 else args.max_pairs
        records = run_index_build_by_dataset(
            dataset_names=datasets,
            processed_dir=Path(args.processed_dir),
            security_parameter=args.security_parameter,
            b=args.b,
            B=args.B,
            max_pairs=max_pairs,
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
        )
        write_records_csv(records, output_dir / "ours_index_build_by_dataset.csv")
        return

    raise ValueError(f"unsupported command: {args.command}")


if __name__ == "__main__":
    main()
