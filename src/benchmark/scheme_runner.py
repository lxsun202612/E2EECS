"""Unified runner for comparable local scheme benchmarks."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from pathlib import Path
from typing import Dict, List, Type

from src.benchmark.experiment_config import ExperimentConfig
from src.related_work import (
    BenchmarkDataset,
    BenchmarkResult,
    ComparableScheme,
    Guo2024Scheme,
    Hexie2025Scheme,
    Jianding2025Scheme,
    OursE2EECSScheme,
)


def get_scheme_registry() -> Dict[str, Type[ComparableScheme]]:
    """Return the scheme classes supported by the shared benchmark runner."""

    return {
        "Guo2024": Guo2024Scheme,
        "Hexie2025": Hexie2025Scheme,
        "Jianding2025": Jianding2025Scheme,
        "Ours": OursE2EECSScheme,
    }


def load_dataset_statistics(path: Path) -> List[BenchmarkDataset]:
    """Load Database,n,m,N rows into BenchmarkDataset objects."""

    datasets: List[BenchmarkDataset] = []
    base_dir = path.parent
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required_columns = {"Database", "n", "m", "N"}
        if reader.fieldnames is None or not required_columns.issubset(reader.fieldnames):
            raise ValueError("dataset_statistics.csv must contain Database,n,m,N columns.")

        for row in reader:
            name = row["Database"]
            datasets.append(
                BenchmarkDataset(
                    name=name,
                    n_files=int(row["n"]),
                    n_keywords=int(row["m"]),
                    n_pairs=int(row["N"]),
                    documents_keywords_path=base_dir / "documents_keywords.jsonl",
                    db_mapping_path=base_dir / "db_mapping.json",
                    pairs_path=base_dir / f"{name}_pairs.csv",
                )
            )
    return datasets


def run_build_index_benchmark(config: ExperimentConfig) -> List[BenchmarkResult]:
    """Run build-index benchmarks for implemented schemes without auto-executing."""

    registry = get_scheme_registry()
    datasets = load_dataset_statistics(config.dataset_statistics_path)
    results: List[BenchmarkResult] = []

    for scheme_name in config.scheme_names:
        scheme_cls = registry.get(scheme_name)
        if scheme_cls is None:
            print(f"warning: scheme '{scheme_name}' is not registered; skipping.")
            continue

        for security_parameter in config.security_parameters:
            scheme = scheme_cls()
            try:
                scheme.setup(security_parameter)
            except NotImplementedError as exc:
                print(f"not implemented: {scheme_name}.setup({security_parameter}) skipped: {exc}")

            for dataset in datasets:
                try:
                    results.append(scheme.build_index(dataset))
                except NotImplementedError as exc:
                    print(f"not implemented: {scheme_name}.build_index({dataset.name}) skipped: {exc}")

    return results


def write_results_csv(results: List[BenchmarkResult], output_path: Path) -> None:
    """Write benchmark results with JSON-serialized extra metadata."""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "scheme",
        "module",
        "dataset",
        "security_parameter",
        "elapsed_seconds",
        "communication_bytes",
        "extra",
    ]
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            row = asdict(result)
            row["extra"] = json.dumps(result.extra, ensure_ascii=False, sort_keys=True)
            writer.writerow(row)
