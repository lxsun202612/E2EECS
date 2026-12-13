"""Unified comparison benchmark framework for Ours and related schemes."""

from __future__ import annotations

import csv
import json
import time
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Type

from src.benchmark.communication import bytes_to_kb
from src.benchmark.ours_benchmark import (
    load_db_mapping_json,
    load_pairs_csv_as_db_mapping,
)
from src.benchmark.timer import measure_time
from src.related_work import (
    Guo2024Scheme,
    Hexie2025Scheme,
    Jianding2025Scheme,
    OursE2EECSScheme,
    SearchableEncryptionScheme,
)
from tqdm import tqdm


DEFAULT_INDEX_BUILD_TARGETS = {
    "DB1": 5000,
    "DB2": 50000,
    "DB3": 500000,
    "DB4": 5000000,
    "Enron": 23_478_160,
}
FULL_ENRON_PAIR_COUNT = 23_478_160
SIZE_SERIES_DATASET_ORDER = ("DB1", "DB2", "DB3", "DB4", "Enron")
SIZE_SERIES_PAIR_FILES = {
    "DB1": "DB1_pairs.csv",
    "DB2": "DB2_pairs.csv",
    "DB3": "DB3_pairs.csv",
    "DB4": "DB4_pairs.csv",
    "Enron": "Enron_pairs.csv",
}

ETA_HISTORY_WINDOW = 4
TOTAL_PROGRESS_BAR_FORMAT = (
    "{desc}: {percentage:3.0f}%|{bar}| {n_fmt}/{total_fmt} runs "
    "[elapsed={elapsed}, remaining={remaining}, rate={rate_fmt}] {postfix}"
)
PAIR_PROGRESS_BAR_FORMAT = (
    "{desc}: {percentage:3.0f}%|{bar}| {n_fmt}/{total_fmt} pairs "
    "[elapsed={elapsed}, remaining={remaining}, rate={rate_fmt}] {postfix}"
)


@dataclass
class ComparisonBenchmarkRecord:
    """One comparison benchmark record."""

    scheme: str
    module: str
    security_parameter: int
    dataset: str
    b: int
    B: int
    repetitions: int
    warmup_rounds: int
    elapsed_seconds: float
    communication_bytes: int
    communication_kb: float
    extra: Dict[str, Any]


def parse_pair_count_overrides(value: Optional[str]) -> Dict[str, int]:
    """Parse per-dataset pair-count overrides such as DB1:5000,DB2:50000."""

    if value is None or not value.strip():
        return {}

    overrides: Dict[str, int] = {}
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError("pair count overrides must use Dataset:Count entries.")
        dataset_name, count_text = (part.strip() for part in item.split(":", 1))
        if not dataset_name:
            raise ValueError("pair count override dataset name must not be empty.")
        try:
            count = int(count_text)
        except ValueError as exc:
            raise ValueError(f"pair count for {dataset_name} must be a positive integer.") from exc
        if count <= 0:
            raise ValueError(f"pair count for {dataset_name} must be a positive integer.")
        overrides[dataset_name] = count
    return overrides


def _normalize_size_series_dataset_name(dataset_name: str) -> str:
    """Return the canonical index-build-size-series dataset name."""

    normalized = dataset_name.strip()
    upper_name = normalized.upper()
    if upper_name in {"ENRON", "FULL", "FULLENRON"}:
        return "Enron"
    if upper_name in {"DB1", "DB2", "DB3", "DB4"}:
        return upper_name
    raise ValueError(
        "index-build-sizes datasets must be DB1, DB2, DB3, DB4, Enron, Full, or FullEnron."
    )


def _normalize_size_series_dataset_names(dataset_names: Iterable[str]) -> List[str]:
    """Normalize aliases and return the fixed size-series dataset order."""

    requested_datasets = set()
    for dataset_name in dataset_names:
        canonical_name = _normalize_size_series_dataset_name(dataset_name)
        if canonical_name in requested_datasets:
            raise ValueError(f"duplicate index-build-sizes dataset: {canonical_name}")
        requested_datasets.add(canonical_name)
    if not requested_datasets:
        raise ValueError("at least one index-build-sizes dataset is required.")
    return [
        dataset_name
        for dataset_name in SIZE_SERIES_DATASET_ORDER
        if dataset_name in requested_datasets
    ]


def _normalize_size_series_pair_count_overrides(
    pair_count_overrides: Dict[str, int],
) -> Dict[str, int]:
    """Normalize dataset aliases used by --pair-counts."""

    normalized_overrides: Dict[str, int] = {}
    for dataset_name, pair_count in pair_count_overrides.items():
        canonical_name = _normalize_size_series_dataset_name(dataset_name)
        if canonical_name in normalized_overrides:
            raise ValueError(f"duplicate index-build-sizes pair count: {canonical_name}")
        normalized_overrides[canonical_name] = pair_count
    return normalized_overrides


def get_available_schemes(include_unimplemented: bool = False) -> Dict[str, Type[SearchableEncryptionScheme]]:
    """Return schemes available to the comparison runner."""

    schemes: Dict[str, Type[SearchableEncryptionScheme]] = {
        "Ours": OursE2EECSScheme,
        "Hexie2025": Hexie2025Scheme,
        "Jianding2025": Jianding2025Scheme,
        "Guo2024": Guo2024Scheme,
    }
    if include_unimplemented:
        return dict(schemes)
    return schemes


def _instantiate_scheme(
    scheme_name: str,
    scheme_class: Type[SearchableEncryptionScheme],
    security_parameter: int,
    b: int,
    B: int,
) -> SearchableEncryptionScheme:
    if scheme_name == "Ours":
        return scheme_class(security_parameter=security_parameter, b=b, B=B)
    return scheme_class(security_parameter=security_parameter)


def _actual_pair_count(db_mapping: Dict[str, List[str]]) -> int:
    return sum(len(set(identifiers)) for identifiers in db_mapping.values())


def format_duration(seconds: Optional[float]) -> str:
    """Format a duration for terminal-only progress messages."""

    if seconds is None:
        return "estimating"
    if seconds < 0:
        seconds = 0

    total_seconds = int(round(seconds))
    days, remainder = divmod(total_seconds, 24 * 60 * 60)
    hours, remainder = divmod(remainder, 60 * 60)
    minutes, seconds = divmod(remainder, 60)
    clock = f"{hours:02d}:{minutes:02d}:{seconds:02d}"
    if days:
        return f"{days}d {clock}"
    return clock


def format_finish_time(seconds: Optional[float]) -> str:
    """Format an estimated local finish time for terminal-only progress."""

    if seconds is None:
        return "estimating"
    if seconds < 0:
        seconds = 0
    return (datetime.now() + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def _mean(values: Iterable[float]) -> Optional[float]:
    values_list = list(values)
    if not values_list:
        return None
    return sum(values_list) / len(values_list)


class ProgressTracker:
    """Track terminal-only ETA state for progress-enabled index-build runs."""

    def __init__(self, total_runs: int, eta_window: int = ETA_HISTORY_WINDOW):
        self.total_runs = total_runs
        self.completed_runs = 0
        self.run_durations: Deque[float] = deque(maxlen=eta_window)
        self.started_at = time.perf_counter()
        self.current_dataset: Optional[str] = None
        self.current_scheme: Optional[str] = None
        self.current_stage: Optional[str] = None
        self.current_scheme_key: Optional[tuple[str, str]] = None
        self.current_scheme_completed_runs = 0
        self.current_scheme_total_runs = 0
        self.current_scheme_durations: List[float] = []
        self.current_run_start: Optional[float] = None

    def average_run_seconds(self) -> Optional[float]:
        return _mean(self.run_durations)

    def current_scheme_average_seconds(self) -> Optional[float]:
        return _mean(self.current_scheme_durations) or self.average_run_seconds()

    def estimate_total_remaining(self, current_run_remaining: Optional[float] = None) -> Optional[float]:
        avg_run = self.average_run_seconds()
        if avg_run is None:
            return None
        remaining_runs = max(self.total_runs - self.completed_runs, 0)
        if current_run_remaining is not None and remaining_runs > 0:
            return current_run_remaining + avg_run * max(remaining_runs - 1, 0)
        return avg_run * remaining_runs

    def estimate_current_scheme_remaining(self, current_run_remaining: Optional[float] = None) -> Optional[float]:
        avg_run = self.current_scheme_average_seconds()
        if avg_run is None:
            return None
        remaining_runs = max(self.current_scheme_total_runs - self.current_scheme_completed_runs, 0)
        if current_run_remaining is not None and remaining_runs > 0:
            return current_run_remaining + avg_run * max(remaining_runs - 1, 0)
        return avg_run * remaining_runs

    def start_run(
        self,
        dataset_name: str,
        scheme_name: str,
        stage: str,
        scheme_round_index: int,
        scheme_total_runs: int,
        total_bar: "tqdm",
    ) -> int:
        scheme_key = (dataset_name, scheme_name)
        if self.current_scheme_key != scheme_key:
            self.current_scheme_key = scheme_key
            self.current_scheme_durations = []

        self.current_dataset = dataset_name
        self.current_scheme = scheme_name
        self.current_stage = stage
        self.current_scheme_completed_runs = scheme_round_index - 1
        self.current_scheme_total_runs = scheme_total_runs
        self.current_run_start = time.perf_counter()
        self.update_total_bar_postfix(total_bar)
        return self.completed_runs + 1

    def finish_run(self, elapsed_seconds: float, total_bar: "tqdm") -> None:
        self.completed_runs += 1
        self.current_scheme_completed_runs += 1
        self.run_durations.append(elapsed_seconds)
        self.current_scheme_durations.append(elapsed_seconds)
        self.current_run_start = None
        self.update_total_bar_postfix(total_bar)

    def update_total_bar_postfix(
        self,
        total_bar: "tqdm",
        current_run_remaining: Optional[float] = None,
    ) -> None:
        avg_run = self.average_run_seconds()
        total_remaining = self.estimate_total_remaining(current_run_remaining)
        total_bar.set_postfix(
            {
                "completed_runs": f"{self.completed_runs}/{self.total_runs}",
                "remaining_runs": max(self.total_runs - self.completed_runs, 0),
                "avg_run": format_duration(avg_run),
                "eta_total": format_duration(total_remaining),
                "finish_at": format_finish_time(total_remaining),
                "dataset": self.current_dataset or "-",
                "scheme": self.current_scheme or "-",
                "scheme_runs": f"{self.current_scheme_completed_runs}/{self.current_scheme_total_runs}",
                "stage": self.current_stage or "-",
            },
            refresh=True,
        )


def _run_encrypt_database_with_progress(
    scheme: SearchableEncryptionScheme,
    db_mapping: Dict[str, List[str]],
    b: int,
    B: int,
    dataset_name: str,
    scheme_name: str,
    scheme_index: int,
    scheme_count: int,
    stage: str,
    pair_total: int,
    progress_update_every: int,
    total_bar: "tqdm",
    tracker: ProgressTracker,
    scheme_round_index: int,
    scheme_total_runs: int,
) -> tuple[SchemeOperationResult, float]:
    """Run one encrypt_database call with terminal-only tqdm progress."""

    description = f"{dataset_name} | Scheme {scheme_index}/{scheme_count} {scheme_name} | {stage}"
    total_run_index = tracker.start_run(
        dataset_name=dataset_name,
        scheme_name=scheme_name,
        stage=stage,
        scheme_round_index=scheme_round_index,
        scheme_total_runs=scheme_total_runs,
        total_bar=total_bar,
    )
    tqdm.write(
        f"[START] dataset={dataset_name} scheme={scheme_name} "
        f"scheme_index={scheme_index}/{scheme_count} stage={stage} pairs={pair_total} "
        f"total_run={total_run_index}/{tracker.total_runs} "
        f"time={datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    if tracker.average_run_seconds() is None:
        tqdm.write("[ETA] estimating after first completed run...")
    started_at = time.perf_counter()
    processed_pairs = 0

    with tqdm(
        total=pair_total,
        desc=description,
        leave=False,
        unit="pair",
        dynamic_ncols=True,
        position=1,
        bar_format=PAIR_PROGRESS_BAR_FORMAT,
        ascii=True,
    ) as pair_bar:

        pair_bar.set_postfix(
            {
                "pairs_left": pair_total,
                "pairs_s": "estimating",
                "eta_run": "estimating",
                "finish_run": "estimating",
                "scheme_eta": format_duration(tracker.estimate_current_scheme_remaining()),
                "total_eta": format_duration(tracker.estimate_total_remaining()),
            },
            refresh=True,
        )

        def update_pair_progress(delta: int) -> None:
            nonlocal processed_pairs
            if delta <= 0:
                return
            processed_pairs += delta
            pair_bar.update(delta)
            remaining = max(pair_total - processed_pairs, 0)
            run_elapsed = time.perf_counter() - started_at
            pair_rate = processed_pairs / run_elapsed if run_elapsed > 0 and processed_pairs > 0 else None
            run_remaining = remaining / pair_rate if pair_rate and pair_rate > 0 else None
            tracker.update_total_bar_postfix(total_bar, current_run_remaining=run_remaining)
            pair_bar.set_postfix(
                {
                    "pairs_left": remaining,
                    "pairs_s": f"{pair_rate:.2f}" if pair_rate else "estimating",
                    "eta_run": format_duration(run_remaining),
                    "finish_run": format_finish_time(run_remaining),
                    "scheme_eta": format_duration(tracker.estimate_current_scheme_remaining(run_remaining)),
                    "total_eta": format_duration(tracker.estimate_total_remaining(run_remaining)),
                },
                refresh=True,
            )

        try:
            result = scheme.encrypt_database(
                db_mapping,
                b=b,
                B=B,
                progress_callback=update_pair_progress,
                progress_update_every=progress_update_every,
            )
        except Exception as exc:
            elapsed = time.perf_counter() - started_at
            tqdm.write(
                f"[FAILED] dataset={dataset_name} scheme={scheme_name} "
                f"stage={stage} elapsed={elapsed:.2f}s error={exc}"
            )
            total_bar.update(1)
            raise

        if processed_pairs < pair_total:
            update_pair_progress(pair_total - processed_pairs)

    elapsed = time.perf_counter() - started_at
    tracker.finish_run(elapsed, total_bar)
    avg_run = tracker.average_run_seconds()
    total_remaining = tracker.estimate_total_remaining()
    scheme_remaining = tracker.estimate_current_scheme_remaining()
    tqdm.write(
        f"[DONE] dataset={dataset_name} scheme={scheme_name} "
        f"stage={stage} elapsed={elapsed:.2f}s "
        f"avg_run={format_duration(avg_run)} "
        f"scheme_round={tracker.current_scheme_completed_runs}/{tracker.current_scheme_total_runs} "
        f"scheme_remaining={format_duration(scheme_remaining)} "
        f"total_remaining={format_duration(total_remaining)} "
        f"finish_at={format_finish_time(total_remaining)}"
    )
    total_bar.update(1)
    return result, elapsed


def write_comparison_records_csv(records: List[ComparisonBenchmarkRecord], output_path: Path) -> None:
    """Write comparison benchmark records to CSV."""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "scheme",
        "module",
        "security_parameter",
        "dataset",
        "b",
        "B",
        "repetitions",
        "warmup_rounds",
        "elapsed_seconds",
        "communication_bytes",
        "communication_kb",
        "extra",
    ]
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for record in records:
            row = asdict(record)
            row["extra"] = json.dumps(record.extra, ensure_ascii=False, sort_keys=True)
            writer.writerow(row)


def write_index_build_size_series_manifest(
    records: List[ComparisonBenchmarkRecord],
    output_path: Path,
) -> None:
    """Write the final pair counts used by an index-build size-series run."""

    dataset_pair_counts: Dict[str, Dict[str, int]] = {}
    for record in records:
        if record.dataset in dataset_pair_counts:
            continue
        dataset_pair_counts[record.dataset] = {
            "requested_pairs": int(record.extra["requested_pairs"]),
            "actual_pairs_used": int(record.extra["actual_pairs_used"]),
        }

    manifest = {
        "experiment": "index-build-size-series",
        "dataset_pair_counts": [
            {"dataset": dataset_name, **dataset_pair_counts[dataset_name]}
            for dataset_name in SIZE_SERIES_DATASET_ORDER
            if dataset_name in dataset_pair_counts
        ],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def run_comparison_smoke_test() -> Dict[str, Any]:
    """Run a small comparison smoke test for implemented schemes."""

    db_mapping = {
        "cloud": ["file1.txt"],
        "encryption": ["file1.txt", "file2.txt"],
        "search": ["file2.txt"],
    }

    ours = OursE2EECSScheme(security_parameter=128, b=16, B=64)
    ours_setup_result = ours.setup(128)
    ours_keygen_result = ours.keygen()
    ours.upload_synthetic_files_for_db(db_mapping)
    ours_encrypt_result = ours.encrypt_database(db_mapping, b=16, B=64)
    ours_search_result = ours.search("encryption")

    hexie = Hexie2025Scheme(security_parameter=128)
    hexie_setup_result = hexie.setup(128)
    hexie_keygen_result = hexie.keygen()
    hexie_encrypt_result = hexie.encrypt_database(db_mapping, b=16, B=64)
    hexie_search_result = hexie.search("encryption")

    jianding = Jianding2025Scheme(security_parameter=128)
    jianding_setup_result = jianding.setup(128)
    jianding_keygen_result = jianding.keygen()
    jianding_encrypt_result = jianding.encrypt_database(db_mapping, b=16, B=64)
    jianding_search_result = jianding.search("encryption")

    guo = Guo2024Scheme(security_parameter=128)
    guo_setup_result = guo.setup(128)
    guo_keygen_result = guo.keygen()
    guo_encrypt_result = guo.encrypt_database(db_mapping, b=16, B=64)
    guo_search_result = guo.search("encryption")

    return {
        "schemes_tested": ["Ours", "Hexie2025", "Jianding2025", "Guo2024"],
        "ours_setup_ok": ours_setup_result.module == "Setup+AccountRegister",
        "ours_keygen_ok": ours_keygen_result.module == "PRFKeyRec+KeyGenerate",
        "ours_encrypt_ok": ours_encrypt_result.module == "BuildEncIndex",
        "ours_search_ok": ours_search_result.extra.get("verified") is True,
        "result_count": ours_search_result.extra.get("result_count"),
        "hexie_setup_ok": hexie_setup_result.module == "Setup",
        "hexie_keygen_ok": hexie_keygen_result.module == "KeyGen",
        "hexie_encrypt_ok": hexie_encrypt_result.module == "IndexBuild",
        "hexie_search_ok": hexie_search_result.extra.get("result_count") == 2
        and hexie_search_result.extra.get("result_identifiers") == ["file1.txt", "file2.txt"],
        "hexie_result_count": hexie_search_result.extra.get("result_count"),
        "jianding_setup_ok": jianding_setup_result.module == "Setup",
        "jianding_keygen_ok": jianding_keygen_result.module == "KeyGen",
        "jianding_encrypt_ok": jianding_encrypt_result.module == "IndexBuild",
        "jianding_search_ok": jianding_search_result.extra.get("result_count") == 2
        and jianding_search_result.extra.get("verified") is True
        and jianding_search_result.extra.get("result_identifiers") == ["file1.txt", "file2.txt"],
        "jianding_verified": jianding_search_result.extra.get("verified"),
        "jianding_result_count": jianding_search_result.extra.get("result_count"),
        "guo_setup_ok": guo_setup_result.module == "Setup",
        "guo_keygen_ok": guo_keygen_result.module == "KeyGen",
        "guo_encrypt_ok": guo_encrypt_result.module == "IndexBuild",
        "guo_search_ok": guo_search_result.extra.get("result_count") == 2
        and guo_search_result.extra.get("verified") is True
        and guo_search_result.extra.get("result_identifiers") == ["file1.txt", "file2.txt"],
        "guo_verified": guo_search_result.extra.get("verified"),
        "guo_result_count": guo_search_result.extra.get("result_count"),
    }


def _reject_unimplemented_scheme(scheme_name: str) -> None:
    if scheme_name not in {"Ours", "Hexie2025", "Jianding2025", "Guo2024"}:
        raise NotImplementedError(
            f"{scheme_name} is not implemented yet. Implement the scheme locally before running comparison experiments."
        )


def run_index_build_comparison(
    scheme_names: Iterable[str],
    dataset_names: Iterable[str],
    processed_dir: Path = Path("data/processed"),
    security_parameter: int = 128,
    b: int = 16,
    B: int = 64,
    max_pairs: Optional[int] = 2000,
    allow_full_enron: bool = False,
    repetitions: int = 3,
    warmup_rounds: int = 1,
) -> List[ComparisonBenchmarkRecord]:
    """Measure encrypted-index build cost for implemented schemes only.

    Comparison index-build measures only encrypted-index construction, not file upload.
    """

    records: List[ComparisonBenchmarkRecord] = []
    schemes = get_available_schemes(include_unimplemented=True)

    for scheme_name in scheme_names:
        _reject_unimplemented_scheme(scheme_name)
        if scheme_name not in schemes:
            raise KeyError(f"unknown scheme: {scheme_name}")

        for dataset_name in dataset_names:
            normalized_dataset = dataset_name.strip()
            is_full_enron = normalized_dataset.lower() in {"enron", "full"}
            if is_full_enron:
                if not allow_full_enron:
                    raise ValueError("Full Enron requires explicit --allow-full-enron.")
                if max_pairs is None:
                    raise ValueError("Full Enron requires an explicit --max-pairs limit.")
            if max_pairs is None and normalized_dataset != "DB1":
                raise ValueError("max_pairs is required for datasets other than DB1.")

            if is_full_enron:
                db_mapping = load_db_mapping_json(
                    processed_dir / "db_mapping.json",
                    max_pairs=max_pairs,
                )
                if (
                    max_pairs == FULL_ENRON_PAIR_COUNT
                    and _actual_pair_count(db_mapping) != FULL_ENRON_PAIR_COUNT
                ):
                    raise ValueError(
                        f"Full Enron must contain exactly {FULL_ENRON_PAIR_COUNT} keyword/document pairs."
                    )
            else:
                db_mapping = load_pairs_csv_as_db_mapping(
                    processed_dir / f"{normalized_dataset}_pairs.csv",
                    max_pairs=max_pairs,
                )
            scheme_class = schemes[scheme_name]
            scheme = _instantiate_scheme(scheme_name, scheme_class, security_parameter, b, B)
            scheme.setup(security_parameter)
            scheme.keygen()
            timing = measure_time(
                "IndexBuild",
                lambda: scheme.encrypt_database(db_mapping, b=b, B=B),
                repetitions=repetitions,
                warmup_rounds=warmup_rounds,
            )
            measured_result = scheme.encrypt_database(db_mapping, b=b, B=B)
            records.append(
                ComparisonBenchmarkRecord(
                    scheme=scheme_name,
                    module=measured_result.module,
                    security_parameter=security_parameter,
                    dataset=normalized_dataset,
                    b=b,
                    B=B,
                    repetitions=repetitions,
                    warmup_rounds=warmup_rounds,
                    elapsed_seconds=timing.elapsed_seconds,
                    communication_bytes=measured_result.communication_bytes,
                    communication_kb=bytes_to_kb(measured_result.communication_bytes),
                    extra=measured_result.extra,
                )
            )

    return records


def run_index_build_size_series(
    scheme_names: Iterable[str],
    dataset_names: Iterable[str],
    processed_dir: Path = Path("data/processed"),
    security_parameter: int = 128,
    b: int = 16,
    B: int = 64,
    pair_count_overrides: Optional[Dict[str, int]] = None,
    repetitions: int = 3,
    warmup_rounds: int = 1,
    allow_large: bool = False,
    allow_very_large: bool = False,
    allow_full_enron: bool = False,
    progress: bool = False,
    progress_update_every: int = 10_000,
) -> List[ComparisonBenchmarkRecord]:
    """Measure formal index-build size series with safe default limits.

    This entry streams all datasets from their processed pair CSV files and
    measures encrypted-index construction, excluding file upload.
    """

    if repetitions <= 0:
        raise ValueError("repetitions must be positive.")
    if warmup_rounds < 0:
        raise ValueError("warmup_rounds must be non-negative.")
    if progress_update_every <= 0:
        raise ValueError("progress_update_every must be positive.")

    records: List[ComparisonBenchmarkRecord] = []
    schemes = get_available_schemes(include_unimplemented=True)
    overrides = _normalize_size_series_pair_count_overrides(pair_count_overrides or {})
    scheme_name_list = [scheme_name for scheme_name in scheme_names]
    dataset_name_list = _normalize_size_series_dataset_names(dataset_names)
    actual_runs_per_scheme = warmup_rounds + repetitions + 1
    total_run_count = len(dataset_name_list) * len(scheme_name_list) * actual_runs_per_scheme
    progress_tracker = ProgressTracker(total_run_count) if progress else None
    total_bar_context = (
        tqdm(
            total=total_run_count,
            desc="IndexBuild total",
            unit="run",
            dynamic_ncols=True,
            position=0,
            leave=True,
            bar_format=TOTAL_PROGRESS_BAR_FORMAT,
            ascii=True,
        )
        if progress
        else None
    )

    try:
        for dataset_name in dataset_name_list:
            normalized_dataset = dataset_name
            if normalized_dataset == "DB3" and not allow_large:
                raise ValueError("DB3 size-series requires explicit --allow-large.")
            if normalized_dataset == "DB4" and not allow_very_large:
                raise ValueError("DB4 size-series requires explicit --allow-very-large.")
            if normalized_dataset == "Enron":
                if not allow_full_enron:
                    raise ValueError("Full Enron size-series requires explicit --allow-full-enron.")
                if not allow_very_large:
                    raise ValueError("Full Enron size-series requires explicit --allow-very-large.")
            if normalized_dataset in overrides:
                requested_pairs = overrides[normalized_dataset]
            elif normalized_dataset in DEFAULT_INDEX_BUILD_TARGETS:
                requested_pairs = DEFAULT_INDEX_BUILD_TARGETS[normalized_dataset]
            else:
                raise ValueError(
                    f"no default pair target for {normalized_dataset}; provide one with --pair-counts."
                )
            if normalized_dataset == "Enron" and requested_pairs != FULL_ENRON_PAIR_COUNT:
                raise ValueError(
                    f"Full Enron size-series requires exactly {FULL_ENRON_PAIR_COUNT} keyword/document pairs."
                )

            db_mapping = load_pairs_csv_as_db_mapping(
                processed_dir / SIZE_SERIES_PAIR_FILES[normalized_dataset],
                max_pairs=requested_pairs,
                progress=progress,
                progress_description=f"Loading {normalized_dataset} CSV",
                progress_total=requested_pairs,
                progress_update_every=progress_update_every,
            )
            actual_pairs_used = _actual_pair_count(db_mapping)
            if normalized_dataset == "Enron" and actual_pairs_used != FULL_ENRON_PAIR_COUNT:
                raise ValueError(
                    f"Full Enron CSV must contain exactly {FULL_ENRON_PAIR_COUNT} keyword/document pairs."
                )

            for scheme_position, scheme_name in enumerate(scheme_name_list, start=1):
                _reject_unimplemented_scheme(scheme_name)
                if scheme_name not in schemes:
                    raise KeyError(f"unknown scheme: {scheme_name}")

                scheme_class = schemes[scheme_name]
                scheme = _instantiate_scheme(scheme_name, scheme_class, security_parameter, b, B)
                scheme.setup(security_parameter)
                scheme.keygen()

                if progress:
                    assert total_bar_context is not None
                    assert progress_tracker is not None
                    total_seconds = 0.0
                    for warmup_index in range(1, warmup_rounds + 1):
                        _run_encrypt_database_with_progress(
                            scheme=scheme,
                            db_mapping=db_mapping,
                            b=b,
                            B=B,
                            dataset_name=normalized_dataset,
                            scheme_name=scheme_name,
                            scheme_index=scheme_position,
                            scheme_count=len(scheme_name_list),
                            stage=f"warmup {warmup_index}/{warmup_rounds}",
                            pair_total=actual_pairs_used,
                            progress_update_every=progress_update_every,
                            total_bar=total_bar_context,
                            tracker=progress_tracker,
                            scheme_round_index=warmup_index,
                            scheme_total_runs=actual_runs_per_scheme,
                        )

                    for repetition_index in range(1, repetitions + 1):
                        _result, elapsed_seconds = _run_encrypt_database_with_progress(
                            scheme=scheme,
                            db_mapping=db_mapping,
                            b=b,
                            B=B,
                            dataset_name=normalized_dataset,
                            scheme_name=scheme_name,
                            scheme_index=scheme_position,
                            scheme_count=len(scheme_name_list),
                            stage=f"repetition {repetition_index}/{repetitions}",
                            pair_total=actual_pairs_used,
                            progress_update_every=progress_update_every,
                            total_bar=total_bar_context,
                            tracker=progress_tracker,
                            scheme_round_index=warmup_rounds + repetition_index,
                            scheme_total_runs=actual_runs_per_scheme,
                        )
                        total_seconds += elapsed_seconds

                    measured_result, _elapsed = _run_encrypt_database_with_progress(
                        scheme=scheme,
                        db_mapping=db_mapping,
                        b=b,
                        B=B,
                        dataset_name=normalized_dataset,
                        scheme_name=scheme_name,
                        scheme_index=scheme_position,
                        scheme_count=len(scheme_name_list),
                        stage="collect-result 1/1",
                        pair_total=actual_pairs_used,
                        progress_update_every=progress_update_every,
                        total_bar=total_bar_context,
                        tracker=progress_tracker,
                        scheme_round_index=actual_runs_per_scheme,
                        scheme_total_runs=actual_runs_per_scheme,
                    )
                    elapsed_average = total_seconds / repetitions
                else:
                    timing = measure_time(
                        "IndexBuildSizeSeries",
                        lambda: scheme.encrypt_database(db_mapping, b=b, B=B),
                        repetitions=repetitions,
                        warmup_rounds=warmup_rounds,
                    )
                    measured_result = scheme.encrypt_database(db_mapping, b=b, B=B)
                    elapsed_average = timing.elapsed_seconds

                extra = dict(measured_result.extra)
                extra.update(
                    {
                        "requested_pairs": requested_pairs,
                        "actual_pairs_used": actual_pairs_used,
                        "experiment": "index-build-size-series",
                    }
                )
                if progress:
                    extra["progress_enabled"] = True
                    extra["progress_update_every"] = progress_update_every
                records.append(
                    ComparisonBenchmarkRecord(
                        scheme=scheme_name,
                        module=measured_result.module,
                        security_parameter=security_parameter,
                        dataset=normalized_dataset,
                        b=b,
                        B=B,
                        repetitions=repetitions,
                        warmup_rounds=warmup_rounds,
                        elapsed_seconds=elapsed_average,
                        communication_bytes=measured_result.communication_bytes,
                        communication_kb=bytes_to_kb(measured_result.communication_bytes),
                        extra=extra,
                    )
                )
    finally:
        if total_bar_context is not None:
            total_bar_context.close()

    return records
