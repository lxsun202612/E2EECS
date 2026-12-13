"""Analyze real keyword result sizes for the unified search benchmarks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.benchmark.search_query_analysis import run_keyword_frequency_analysis  # noqa: E402


def _parse_positive_ints(value: str, option_name: str) -> list[int]:
    values = [int(item.strip()) for item in value.split(",") if item.strip()]
    if not values or any(item <= 0 for item in values):
        raise ValueError(f"{option_name} must contain positive comma-separated integers.")
    return values


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stream pair CSV files and select real search benchmark keywords."
    )
    parser.add_argument("--datasets", default="DB1,DB2,DB3,DB4,Enron")
    parser.add_argument("--processed-dir", type=Path, default=Path("data/processed"))
    parser.add_argument("--targets", default="500,1000,1500,2000,2500")
    parser.add_argument("--queries-per-target", type=int, default=1)
    parser.add_argument("--progress", action="store_true")
    parser.add_argument("--progress-update-every", type=int, default=10_000)
    parser.add_argument("--output-dir", type=Path, default=Path("results_local/search_query_selection"))
    parser.add_argument(
        "--max-pairs",
        type=int,
        help="Testing-only limit applied independently to each selected dataset.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    manifest = run_keyword_frequency_analysis(
        dataset_names=[item.strip() for item in args.datasets.split(",") if item.strip()],
        processed_dir=args.processed_dir,
        targets=_parse_positive_ints(args.targets, "--targets"),
        queries_per_target=args.queries_per_target,
        output_dir=args.output_dir,
        progress=args.progress,
        progress_update_every=args.progress_update_every,
        max_pairs=args.max_pairs,
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
