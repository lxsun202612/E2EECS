"""Streaming keyword-frequency analysis for search benchmark query selection."""

from __future__ import annotations

import csv
import heapq
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from tqdm import tqdm


DATASET_PAIR_COUNTS = {
    "DB1": 5_000,
    "DB2": 50_000,
    "DB3": 500_000,
    "DB4": 5_000_000,
    "Enron": 23_478_160,
}
DATASET_ORDER = ("DB1", "DB2", "DB3", "DB4", "Enron")
ANALYSIS_OUTPUT_FILES = (
    "keyword_frequency_summary.csv",
    "selected_queries_for_result_sizes.csv",
    "search_10000_support_by_dataset.csv",
    "search_10000_keyword_candidates.csv",
    "analysis_manifest.json",
)


@dataclass(frozen=True)
class DatasetFrequencyAnalysis:
    """Exact streaming frequency counts for one processed pair CSV."""

    dataset: str
    pair_count: int
    keyword_counts: Dict[str, Tuple[int, int]]
    max_distinct_identifier_count: int
    keyword_with_max_count: str


def normalize_dataset_name(dataset_name: str) -> str:
    """Normalize supported dataset aliases to their CSV names."""

    normalized = dataset_name.strip()
    upper_name = normalized.upper()
    if upper_name in {"ENRON", "FULL", "FULLENRON"}:
        return "Enron"
    if upper_name in {"DB1", "DB2", "DB3", "DB4"}:
        return upper_name
    raise ValueError(f"unsupported dataset: {dataset_name}")


def normalize_dataset_names(dataset_names: Iterable[str]) -> List[str]:
    """Return unique requested datasets in the fixed publication order."""

    requested = {normalize_dataset_name(name) for name in dataset_names}
    if not requested:
        raise ValueError("at least one dataset is required.")
    return [dataset for dataset in DATASET_ORDER if dataset in requested]


def _pair_csv_path(processed_dir: Path, dataset: str) -> Path:
    return processed_dir / f"{dataset}_pairs.csv"


def analyze_pair_csv(
    dataset: str,
    pairs_path: Path,
    progress: bool = False,
    progress_update_every: int = 10_000,
    max_pairs: Optional[int] = None,
) -> DatasetFrequencyAnalysis:
    """Count raw pairs and distinct identifiers without retaining pair rows."""

    if not pairs_path.exists():
        raise FileNotFoundError(f"pairs CSV does not exist: {pairs_path}")
    if progress_update_every <= 0:
        raise ValueError("progress_update_every must be positive.")
    if max_pairs is not None and max_pairs <= 0:
        raise ValueError("max_pairs must be positive when provided.")

    expected_total = DATASET_PAIR_COUNTS[dataset]
    progress_total = min(expected_total, max_pairs) if max_pairs is not None else expected_total
    counts: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    completed_identifiers: set[str] = set()
    current_identifier: Optional[str] = None
    current_keywords: set[str] = set()
    pair_count = 0
    pending_progress = 0

    progress_bar = tqdm(
        total=progress_total,
        desc=f"Analyzing {dataset} CSV",
        unit="pair",
        dynamic_ncols=True,
        ascii=True,
        disable=not progress,
    )
    try:
        with pairs_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None or not {"keyword", "identifier"}.issubset(reader.fieldnames):
                raise ValueError("pairs CSV must contain keyword and identifier columns.")

            for row in reader:
                if max_pairs is not None and pair_count >= max_pairs:
                    break
                keyword = row["keyword"]
                identifier = row["identifier"]
                if not keyword or not identifier:
                    raise ValueError(f"{dataset} contains an empty keyword or identifier.")

                if identifier != current_identifier:
                    if current_identifier is not None:
                        completed_identifiers.add(current_identifier)
                    if identifier in completed_identifiers:
                        raise ValueError(
                            f"{dataset} identifiers are not grouped; exact streaming distinct counts are unavailable."
                        )
                    current_identifier = identifier
                    current_keywords = set()

                counts[keyword][0] += 1
                if keyword not in current_keywords:
                    counts[keyword][1] += 1
                    current_keywords.add(keyword)

                pair_count += 1
                pending_progress += 1
                if pending_progress >= progress_update_every:
                    progress_bar.update(pending_progress)
                    pending_progress = 0
    finally:
        if pending_progress:
            progress_bar.update(pending_progress)
        progress_bar.close()

    if not counts:
        raise ValueError(f"no pairs were read from {pairs_path}")

    max_keyword = ""
    max_distinct = -1
    frozen_counts: Dict[str, Tuple[int, int]] = {}
    for keyword, (raw_count, distinct_count) in counts.items():
        frozen_counts[keyword] = (raw_count, distinct_count)
        if distinct_count > max_distinct or (
            distinct_count == max_distinct and (not max_keyword or keyword < max_keyword)
        ):
            max_keyword = keyword
            max_distinct = distinct_count

    return DatasetFrequencyAnalysis(
        dataset=dataset,
        pair_count=pair_count,
        keyword_counts=frozen_counts,
        max_distinct_identifier_count=max_distinct,
        keyword_with_max_count=max_keyword,
    )


def _select_nearest_keywords(
    counts: Dict[str, Tuple[int, int]],
    target: int,
    limit: int,
) -> List[Tuple[str, int, int]]:
    """Select real keywords deterministically by distance then lexical order."""

    return heapq.nsmallest(
        limit,
        (
            (keyword, raw_count, distinct_count)
            for keyword, (raw_count, distinct_count) in counts.items()
        ),
        key=lambda item: (abs(item[2] - target), item[0]),
    )


def _ensure_new_outputs(output_dir: Path) -> None:
    existing = [output_dir / name for name in ANALYSIS_OUTPUT_FILES if (output_dir / name).exists()]
    if existing:
        formatted = ", ".join(str(path) for path in existing)
        raise FileExistsError(f"analysis outputs already exist; refusing to overwrite: {formatted}")
    output_dir.mkdir(parents=True, exist_ok=True)


def _open_csv_writer(path: Path, fieldnames: Sequence[str]) -> tuple[object, csv.DictWriter]:
    handle = path.open("w", encoding="utf-8", newline="")
    writer = csv.DictWriter(handle, fieldnames=list(fieldnames))
    writer.writeheader()
    return handle, writer


def run_keyword_frequency_analysis(
    dataset_names: Iterable[str],
    processed_dir: Path,
    targets: Sequence[int],
    queries_per_target: int,
    output_dir: Path,
    progress: bool = False,
    progress_update_every: int = 10_000,
    max_pairs: Optional[int] = None,
) -> Dict[str, object]:
    """Analyze datasets and write deterministic query-selection artifacts."""

    datasets = normalize_dataset_names(dataset_names)
    if not targets or any(target <= 0 for target in targets):
        raise ValueError("targets must contain positive integers.")
    if queries_per_target <= 0:
        raise ValueError("queries_per_target must be positive.")
    _ensure_new_outputs(output_dir)

    frequency_handle, frequency_writer = _open_csv_writer(
        output_dir / "keyword_frequency_summary.csv",
        ("dataset", "keyword", "raw_pair_count", "distinct_identifier_count"),
    )
    selected_handle, selected_writer = _open_csv_writer(
        output_dir / "selected_queries_for_result_sizes.csv",
        (
            "dataset",
            "keyword",
            "target_result_size",
            "actual_result_size",
            "absolute_difference",
            "raw_pair_count",
            "distinct_identifier_count",
            "selection_rank",
            "exact_match",
        ),
    )
    support_handle, support_writer = _open_csv_writer(
        output_dir / "search_10000_support_by_dataset.csv",
        (
            "dataset",
            "pair_count",
            "max_distinct_identifier_count",
            "keyword_with_max_count",
            "supports_10000_results",
        ),
    )
    candidates_handle, candidates_writer = _open_csv_writer(
        output_dir / "search_10000_keyword_candidates.csv",
        (
            "dataset",
            "keyword",
            "distinct_identifier_count",
            "difference_from_10000",
            "exact_match",
            "rank",
        ),
    )

    dataset_summaries: List[Dict[str, object]] = []
    try:
        for dataset in datasets:
            analysis = analyze_pair_csv(
                dataset=dataset,
                pairs_path=_pair_csv_path(processed_dir, dataset),
                progress=progress,
                progress_update_every=progress_update_every,
                max_pairs=max_pairs,
            )
            for keyword in sorted(analysis.keyword_counts):
                raw_count, distinct_count = analysis.keyword_counts[keyword]
                frequency_writer.writerow(
                    {
                        "dataset": dataset,
                        "keyword": keyword,
                        "raw_pair_count": raw_count,
                        "distinct_identifier_count": distinct_count,
                    }
                )

            for target in targets:
                selected = _select_nearest_keywords(
                    analysis.keyword_counts,
                    target,
                    queries_per_target,
                )
                for rank, (keyword, raw_count, distinct_count) in enumerate(selected, start=1):
                    selected_writer.writerow(
                        {
                            "dataset": dataset,
                            "keyword": keyword,
                            "target_result_size": target,
                            "actual_result_size": distinct_count,
                            "absolute_difference": abs(distinct_count - target),
                            "raw_pair_count": raw_count,
                            "distinct_identifier_count": distinct_count,
                            "selection_rank": rank,
                            "exact_match": distinct_count == target,
                        }
                    )

            supports_10000 = analysis.max_distinct_identifier_count >= 10_000
            support_writer.writerow(
                {
                    "dataset": dataset,
                    "pair_count": analysis.pair_count,
                    "max_distinct_identifier_count": analysis.max_distinct_identifier_count,
                    "keyword_with_max_count": analysis.keyword_with_max_count,
                    "supports_10000_results": supports_10000,
                }
            )
            candidates = _select_nearest_keywords(
                analysis.keyword_counts,
                10_000,
                queries_per_target,
            )
            for rank, (keyword, _raw_count, distinct_count) in enumerate(candidates, start=1):
                candidates_writer.writerow(
                    {
                        "dataset": dataset,
                        "keyword": keyword,
                        "distinct_identifier_count": distinct_count,
                        "difference_from_10000": abs(distinct_count - 10_000),
                        "exact_match": distinct_count == 10_000,
                        "rank": rank,
                    }
                )

            dataset_summaries.append(
                {
                    "dataset": dataset,
                    "source": str(_pair_csv_path(processed_dir, dataset)),
                    "pair_count": analysis.pair_count,
                    "max_distinct_identifier_count": analysis.max_distinct_identifier_count,
                    "keyword_with_max_count": analysis.keyword_with_max_count,
                    "supports_10000_results": supports_10000,
                }
            )
    finally:
        frequency_handle.close()
        selected_handle.close()
        support_handle.close()
        candidates_handle.close()

    manifest = {
        "created_at": datetime.now().astimezone().isoformat(),
        "datasets": dataset_summaries,
        "targets": list(targets),
        "queries_per_target": queries_per_target,
        "result_size_definition": "len(set(document_identifiers_for_keyword))",
        "query_selection_rule": "minimum absolute difference, then keyword lexical order",
        "streaming_method": "identifier-grouped CSV with per-identifier keyword deduplication",
        "max_pairs_per_dataset": max_pairs,
    }
    (output_dir / "analysis_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return manifest
