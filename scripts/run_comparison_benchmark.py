"""Command line entry point for comparison benchmarks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.benchmark.comparison_benchmark import (  # noqa: E402
    parse_pair_count_overrides,
    run_comparison_smoke_test,
    run_index_build_comparison,
    run_index_build_size_series,
    write_comparison_records_csv,
    write_index_build_size_series_manifest,
)
from src.benchmark.search_benchmark import (  # noqa: E402
    run_search_db3_figures,
    run_search_dataset_sizes,
    run_search_result_sizes,
)


def _parse_positive_ints(value: str, option_name: str) -> list[int]:
    values = [int(item.strip()) for item in value.split(",") if item.strip()]
    if not values or any(item <= 0 for item in values):
        raise ValueError(f"{option_name} must contain positive comma-separated integers.")
    return values


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run unified comparison benchmarks.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("smoke", help="Run comparison smoke tests for implemented schemes.")

    index_build = subparsers.add_parser("index-build", help="Run limited index-build comparison.")
    index_build.add_argument(
        "--schemes",
        default="Ours",
        help="Comma-separated schemes, e.g. Ours,Hexie2025,Jianding2025,Guo2024.",
    )
    index_build.add_argument("--datasets", default="DB1")
    index_build.add_argument("--processed-dir", default="data/processed")
    index_build.add_argument("--security-parameter", type=int, default=128)
    index_build.add_argument("--b", type=int, default=16)
    index_build.add_argument("--B", type=int, default=64)
    index_build.add_argument("--max-pairs", type=int, default=2000)
    index_build.add_argument("--allow-full-enron", action="store_true")
    index_build.add_argument("--repetitions", type=int, default=3)
    index_build.add_argument("--warmup-rounds", type=int, default=1)
    index_build.add_argument("--output-dir", default="results")

    index_build_sizes = subparsers.add_parser(
        "index-build-sizes",
        help="Run formal index-build size-series comparison with safe defaults.",
    )
    index_build_sizes.add_argument(
        "--schemes",
        default="Ours,Hexie2025,Jianding2025,Guo2024",
        help="Comma-separated schemes, e.g. Ours,Hexie2025,Jianding2025,Guo2024.",
    )
    index_build_sizes.add_argument("--datasets", default="DB1")
    index_build_sizes.add_argument("--processed-dir", default="data/processed")
    index_build_sizes.add_argument("--security-parameter", type=int, default=128)
    index_build_sizes.add_argument("--b", type=int, default=16)
    index_build_sizes.add_argument("--B", type=int, default=64)
    index_build_sizes.add_argument(
        "--pair-counts",
        default="",
        help=(
            "Comma-separated pair count overrides, e.g. "
            "DB1:5000,DB2:50000,DB3:500000,DB4:5000000,Enron:23478160."
        ),
    )
    index_build_sizes.add_argument("--repetitions", type=int, default=3)
    index_build_sizes.add_argument("--warmup-rounds", type=int, default=1)
    index_build_sizes.add_argument("--allow-large", action="store_true")
    index_build_sizes.add_argument("--allow-very-large", action="store_true")
    index_build_sizes.add_argument("--allow-full-enron", action="store_true")
    index_build_sizes.add_argument("--progress", action="store_true")
    index_build_sizes.add_argument("--progress-update-every", type=int, default=10000)
    index_build_sizes.add_argument("--output-dir", default="results_final")

    search_result_sizes = subparsers.add_parser(
        "search-result-sizes",
        help="Measure search cost versus real matched-document count on one shared index.",
    )
    search_result_sizes.add_argument(
        "--schemes",
        default="Ours,Guo2024,Hexie2025,Jianding2025",
    )
    search_result_sizes.add_argument("--dataset", default="DB4")
    search_result_sizes.add_argument("--processed-dir", default="data/processed")
    search_result_sizes.add_argument("--security-parameter", type=int, default=128)
    search_result_sizes.add_argument("--b", type=int, default=16)
    search_result_sizes.add_argument("--B", type=int, default=64)
    search_result_sizes.add_argument(
        "--target-result-sizes",
        default="500,1000,1500,2000,2500",
    )
    search_result_sizes.add_argument("--queries-per-target", type=int, default=1)
    search_result_sizes.add_argument("--repetitions", type=int, default=30)
    search_result_sizes.add_argument("--warmup-rounds", type=int, default=5)
    search_result_sizes.add_argument("--progress", action="store_true")
    search_result_sizes.add_argument("--progress-update-every", type=int, default=10000)
    search_result_sizes.add_argument("--output-dir", default="results_local/search_result_sizes")
    search_result_sizes.add_argument(
        "--max-pairs",
        type=int,
        help="Testing-only pair limit; omit for a formal run.",
    )

    search_dataset_sizes = subparsers.add_parser(
        "search-dataset-sizes",
        help="Measure search cost versus dataset size using exact 10,000-result queries.",
    )
    search_dataset_sizes.add_argument(
        "--schemes",
        default="Ours,Guo2024,Hexie2025,Jianding2025",
    )
    search_dataset_sizes.add_argument("--datasets", default="DB1,DB2,DB3,DB4,Enron")
    search_dataset_sizes.add_argument("--processed-dir", default="data/processed")
    search_dataset_sizes.add_argument("--security-parameter", type=int, default=128)
    search_dataset_sizes.add_argument("--b", type=int, default=16)
    search_dataset_sizes.add_argument("--B", type=int, default=64)
    search_dataset_sizes.add_argument("--fixed-result-size", type=int, default=10000)
    search_dataset_sizes.add_argument("--repetitions", type=int, default=30)
    search_dataset_sizes.add_argument("--warmup-rounds", type=int, default=5)
    search_dataset_sizes.add_argument("--progress", action="store_true")
    search_dataset_sizes.add_argument("--progress-update-every", type=int, default=10000)
    search_dataset_sizes.add_argument("--output-dir", default="results_local/search_dataset_sizes")
    search_dataset_sizes.add_argument(
        "--analysis-dir",
        default="results_local/search_query_selection",
    )
    search_dataset_sizes.add_argument(
        "--max-pairs",
        type=int,
        help="Testing-only pair limit; omit for a formal run.",
    )

    search_db3_figures = subparsers.add_parser(
        "search-db3-figures",
        help="Generate both DB3 publication search datasets with one index per scheme.",
    )
    search_db3_figures.add_argument(
        "--schemes",
        default="Ours,Guo2024,Hexie2025,Jianding2025",
    )
    search_db3_figures.add_argument(
        "--pairs-file",
        default="data/processed/search_controlled/DB3_search_fig5_fig6_pairs.csv",
    )
    search_db3_figures.add_argument("--dataset", default="DB3")
    search_db3_figures.add_argument("--security-parameter", type=int, default=128)
    search_db3_figures.add_argument("--b", type=int, default=16)
    search_db3_figures.add_argument("--B", type=int, default=64)
    search_db3_figures.add_argument("--repetitions", type=int, default=30)
    search_db3_figures.add_argument("--warmup-rounds", type=int, default=5)
    search_db3_figures.add_argument("--progress", action="store_true")
    search_db3_figures.add_argument("--progress-update-every", type=int, default=10000)
    search_db3_figures.add_argument("--output-dir", default="results_local/search_db3_figures")
    search_db3_figures.add_argument(
        "--fig5-result-sizes",
        default="500,1000,1500,2000,2500",
        help="Testing override; formal Figure 5 uses 500,1000,1500,2000,2500.",
    )
    search_db3_figures.add_argument(
        "--fig6-result-sizes",
        default="10,100,1000,2000,4000,6000,8000,10000",
        help=(
            "Testing override; formal Figure 6 uses "
            "10,100,1000,2000,4000,6000,8000,10000."
        ),
    )
    search_db3_figures.add_argument(
        "--expected-pair-count",
        type=int,
        default=500000,
        help="Testing override; the formal controlled DB3 workload contains 500000 pairs.",
    )

    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.command == "smoke":
        print(json.dumps(run_comparison_smoke_test(), ensure_ascii=False, indent=2, sort_keys=True))
        return

    if args.command == "index-build":
        schemes = [scheme.strip() for scheme in args.schemes.split(",") if scheme.strip()]
        datasets = [dataset.strip() for dataset in args.datasets.split(",") if dataset.strip()]
        max_pairs = None if args.max_pairs == 0 else args.max_pairs
        records = run_index_build_comparison(
            scheme_names=schemes,
            dataset_names=datasets,
            processed_dir=Path(args.processed_dir),
            security_parameter=args.security_parameter,
            b=args.b,
            B=args.B,
            max_pairs=max_pairs,
            allow_full_enron=args.allow_full_enron,
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
        )
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        write_comparison_records_csv(records, output_dir / "comparison_index_build_by_dataset.csv")
        return

    if args.command == "index-build-sizes":
        schemes = [scheme.strip() for scheme in args.schemes.split(",") if scheme.strip()]
        datasets = [dataset.strip() for dataset in args.datasets.split(",") if dataset.strip()]
        records = run_index_build_size_series(
            scheme_names=schemes,
            dataset_names=datasets,
            processed_dir=Path(args.processed_dir),
            security_parameter=args.security_parameter,
            b=args.b,
            B=args.B,
            pair_count_overrides=parse_pair_count_overrides(args.pair_counts),
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
            allow_large=args.allow_large,
            allow_very_large=args.allow_very_large,
            allow_full_enron=args.allow_full_enron,
            progress=args.progress,
            progress_update_every=args.progress_update_every,
        )
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        write_comparison_records_csv(records, output_dir / "comparison_index_build_by_size.csv")
        write_index_build_size_series_manifest(
            records,
            output_dir / "comparison_index_build_by_size_manifest.json",
        )
        return

    if args.command == "search-result-sizes":
        result = run_search_result_sizes(
            scheme_names=[item.strip() for item in args.schemes.split(",") if item.strip()],
            dataset_name=args.dataset,
            processed_dir=Path(args.processed_dir),
            security_parameter=args.security_parameter,
            b=args.b,
            B=args.B,
            target_result_sizes=_parse_positive_ints(
                args.target_result_sizes,
                "--target-result-sizes",
            ),
            queries_per_target=args.queries_per_target,
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
            progress=args.progress,
            progress_update_every=args.progress_update_every,
            output_dir=Path(args.output_dir),
            max_pairs=args.max_pairs,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return

    if args.command == "search-dataset-sizes":
        result = run_search_dataset_sizes(
            scheme_names=[item.strip() for item in args.schemes.split(",") if item.strip()],
            dataset_names=[item.strip() for item in args.datasets.split(",") if item.strip()],
            processed_dir=Path(args.processed_dir),
            security_parameter=args.security_parameter,
            b=args.b,
            B=args.B,
            fixed_result_size=args.fixed_result_size,
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
            progress=args.progress,
            progress_update_every=args.progress_update_every,
            output_dir=Path(args.output_dir),
            analysis_dir=Path(args.analysis_dir),
            max_pairs=args.max_pairs,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return

    if args.command == "search-db3-figures":
        result = run_search_db3_figures(
            scheme_names=[item.strip() for item in args.schemes.split(",") if item.strip()],
            pairs_file=Path(args.pairs_file),
            dataset_name=args.dataset,
            security_parameter=args.security_parameter,
            b=args.b,
            B=args.B,
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
            progress=args.progress,
            progress_update_every=args.progress_update_every,
            output_dir=Path(args.output_dir),
            fig5_result_sizes=_parse_positive_ints(
                args.fig5_result_sizes,
                "--fig5-result-sizes",
            ),
            fig6_result_sizes=_parse_positive_ints(
                args.fig6_result_sizes,
                "--fig6-result-sizes",
            ),
            expected_pair_count=args.expected_pair_count,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return

    raise ValueError(f"unsupported command: {args.command}")


if __name__ == "__main__":
    main()
