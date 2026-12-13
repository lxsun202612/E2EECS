"""Build a deterministic DB3 workload with exact search-result sizes."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, Optional, Sequence

from tqdm import tqdm


DEFAULT_SOURCE = Path("data/processed/DB3_pairs.csv")
DEFAULT_OUTPUT = Path("data/processed/search_controlled/DB3_search_fig5_fig6_pairs.csv")
DEFAULT_MANIFEST = Path("data/processed/search_controlled/DB3_search_fig5_fig6_manifest.json")
DEFAULT_RESULT_SIZES = (
    10,
    100,
    500,
    1000,
    1500,
    2000,
    2500,
    4000,
    6000,
    8000,
    10000,
)
DEFAULT_EXPECTED_PAIRS = 500_000


def reserved_keyword(result_size: int) -> str:
    """Return the reserved keyword for one exact result size."""

    if result_size <= 0:
        raise ValueError("result_size must be positive.")
    return f"__search_result_{result_size}__"


def _parse_result_sizes(value: str) -> tuple[int, ...]:
    values = tuple(int(item.strip()) for item in value.split(",") if item.strip())
    if not values or any(value <= 0 for value in values):
        raise ValueError("--result-sizes must contain positive comma-separated integers.")
    if len(set(values)) != len(values):
        raise ValueError("--result-sizes must not contain duplicates.")
    return tuple(sorted(values))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build an exact-result-size controlled search workload without changing pair count."
    )
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--result-sizes",
        default=",".join(str(value) for value in DEFAULT_RESULT_SIZES),
    )
    parser.add_argument("--expected-pairs", type=int, default=DEFAULT_EXPECTED_PAIRS)
    parser.add_argument(
        "--max-pairs",
        type=int,
        help="Testing-only source prefix limit; must equal --expected-pairs.",
    )
    parser.add_argument("--progress", action="store_true")
    parser.add_argument("--progress-update-every", type=int, default=10_000)
    parser.add_argument("--force", action="store_true")
    return parser.parse_args()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _git_commit_id() -> str:
    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _progress_bar(enabled: bool, total: int, description: str) -> tqdm:
    return tqdm(
        total=total,
        desc=description,
        unit="pair",
        dynamic_ncols=True,
        ascii=True,
        disable=not enabled,
    )


def _update_progress(bar: tqdm, pending: int, update_every: int) -> int:
    if pending >= update_every:
        bar.update(pending)
        return 0
    return pending


def select_replacement_rows(
    source: Path,
    result_sizes: Sequence[int],
    expected_pairs: int,
    progress: bool,
    progress_update_every: int,
    max_pairs: Optional[int] = None,
) -> tuple[Dict[int, str], Dict[int, set[str]]]:
    """Select unique source rows and per-keyword identifiers deterministically."""

    assignments: Dict[int, str] = {}
    assigned_identifiers = {size: set() for size in result_sizes}
    rows_by_identifier: Dict[str, list[int]] = {}
    reserved_keywords = {reserved_keyword(size) for size in result_sizes}
    pair_count = 0
    pending = 0
    bar = _progress_bar(progress, expected_pairs, "Selecting controlled DB3 rows")
    try:
        with source.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None or not {"keyword", "identifier"}.issubset(reader.fieldnames):
                raise ValueError("source CSV must contain keyword and identifier columns.")
            for row_index, row in enumerate(reader):
                if max_pairs is not None and pair_count >= max_pairs:
                    break
                keyword = row["keyword"]
                identifier = row["identifier"]
                if not keyword or not identifier:
                    raise ValueError(f"source row {row_index + 2} has an empty field.")
                if keyword in reserved_keywords:
                    raise ValueError(f"source already contains reserved keyword: {keyword}")

                rows_by_identifier.setdefault(identifier, []).append(row_index)

                pair_count += 1
                pending += 1
                pending = _update_progress(bar, pending, progress_update_every)
    finally:
        if pending:
            bar.update(pending)
        bar.close()

    if pair_count != expected_pairs:
        raise ValueError(f"source contains {pair_count} pairs; expected {expected_pairs}.")
    used_rows_by_identifier: Dict[str, int] = {}
    for size in sorted(result_sizes, reverse=True):
        identifiers = assigned_identifiers[size]
        for identifier, row_indices in rows_by_identifier.items():
            used_count = used_rows_by_identifier.get(identifier, 0)
            if used_count >= len(row_indices):
                continue
            assignments[row_indices[used_count]] = reserved_keyword(size)
            used_rows_by_identifier[identifier] = used_count + 1
            identifiers.add(identifier)
            if len(identifiers) == size:
                break

    incomplete = {
        size: len(assigned_identifiers[size])
        for size in result_sizes
        if len(assigned_identifiers[size]) != size
    }
    if incomplete:
        raise ValueError(f"unable to allocate all exact result sizes: {incomplete}")
    expected_replacements = sum(result_sizes)
    if len(assignments) != expected_replacements:
        raise RuntimeError(
            f"selected {len(assignments)} rows; expected {expected_replacements}."
        )
    return assignments, assigned_identifiers


def write_controlled_csv(
    source: Path,
    temporary_output: Path,
    assignments: Dict[int, str],
    expected_pairs: int,
    progress: bool,
    progress_update_every: int,
    max_pairs: Optional[int] = None,
) -> None:
    """Stream the source CSV and replace only selected keyword fields."""

    pair_count = 0
    replacement_count = 0
    pending = 0
    bar = _progress_bar(progress, expected_pairs, "Writing controlled DB3 CSV")
    try:
        with source.open("r", encoding="utf-8", newline="") as source_handle, temporary_output.open(
            "w", encoding="utf-8", newline=""
        ) as output_handle:
            reader = csv.DictReader(source_handle)
            if reader.fieldnames is None:
                raise ValueError("source CSV header is missing.")
            writer = csv.DictWriter(output_handle, fieldnames=reader.fieldnames)
            writer.writeheader()
            for row_index, row in enumerate(reader):
                if max_pairs is not None and pair_count >= max_pairs:
                    break
                if row_index in assignments:
                    row["keyword"] = assignments[row_index]
                    replacement_count += 1
                writer.writerow(row)
                pair_count += 1
                pending += 1
                pending = _update_progress(bar, pending, progress_update_every)
    finally:
        if pending:
            bar.update(pending)
        bar.close()

    if pair_count != expected_pairs:
        raise ValueError(f"controlled CSV contains {pair_count} pairs; expected {expected_pairs}.")
    if replacement_count != len(assignments):
        raise RuntimeError(
            f"wrote {replacement_count} replacements; expected {len(assignments)}."
        )


def validate_controlled_csv(
    controlled_path: Path,
    result_sizes: Sequence[int],
    expected_pairs: int,
    progress: bool,
    progress_update_every: int,
) -> Dict[int, int]:
    """Validate total rows and exact distinct identifiers per reserved keyword."""

    keyword_to_size = {reserved_keyword(size): size for size in result_sizes}
    identifiers = {size: set() for size in result_sizes}
    raw_counts = {size: 0 for size in result_sizes}
    pair_count = 0
    pending = 0
    bar = _progress_bar(progress, expected_pairs, "Validating controlled DB3 CSV")
    try:
        with controlled_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None or not {"keyword", "identifier"}.issubset(reader.fieldnames):
                raise ValueError("controlled CSV must contain keyword and identifier columns.")
            for row in reader:
                keyword = row["keyword"]
                identifier = row["identifier"]
                if keyword in keyword_to_size:
                    size = keyword_to_size[keyword]
                    raw_counts[size] += 1
                    identifiers[size].add(identifier)
                pair_count += 1
                pending += 1
                pending = _update_progress(bar, pending, progress_update_every)
    finally:
        if pending:
            bar.update(pending)
        bar.close()

    if pair_count != expected_pairs:
        raise ValueError(f"controlled CSV contains {pair_count} pairs; expected {expected_pairs}.")
    actual_counts = {size: len(identifiers[size]) for size in result_sizes}
    for size in result_sizes:
        if raw_counts[size] != size or actual_counts[size] != size:
            raise ValueError(
                f"{reserved_keyword(size)} has raw={raw_counts[size]}, "
                f"distinct={actual_counts[size]}, expected={size}."
            )
    return actual_counts


def build_controlled_workload(
    source: Path,
    output: Path,
    manifest_path: Path,
    result_sizes: Sequence[int],
    expected_pairs: int,
    progress: bool,
    progress_update_every: int,
    force: bool,
    max_pairs: Optional[int] = None,
) -> Dict[str, object]:
    """Build, validate, and atomically publish one controlled workload."""

    if not source.exists():
        raise FileNotFoundError(f"source CSV does not exist: {source}")
    if expected_pairs <= 0:
        raise ValueError("expected_pairs must be positive.")
    if progress_update_every <= 0:
        raise ValueError("progress_update_every must be positive.")
    if max_pairs is not None and max_pairs != expected_pairs:
        raise ValueError("testing --max-pairs must equal --expected-pairs.")
    if not result_sizes or any(size <= 0 for size in result_sizes):
        raise ValueError("result_sizes must contain positive integers.")

    output.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_output = output.with_name(output.name + ".tmp")
    temporary_manifest = manifest_path.with_name(manifest_path.name + ".tmp")
    protected_paths = (output, manifest_path, temporary_output, temporary_manifest)
    if not force:
        existing = [path for path in protected_paths if path.exists()]
        if existing:
            raise FileExistsError(
                "controlled workload output already exists; use --force to replace it: "
                + ", ".join(str(path) for path in existing)
            )
    else:
        for temporary_path in (temporary_output, temporary_manifest):
            if temporary_path.exists():
                temporary_path.unlink()

    source_sha256 = _sha256(source)
    source_size = source.stat().st_size
    assignments, assigned_identifiers = select_replacement_rows(
        source,
        result_sizes,
        expected_pairs,
        progress,
        progress_update_every,
        max_pairs,
    )
    write_controlled_csv(
        source,
        temporary_output,
        assignments,
        expected_pairs,
        progress,
        progress_update_every,
        max_pairs,
    )
    actual_counts = validate_controlled_csv(
        temporary_output,
        result_sizes,
        expected_pairs,
        progress,
        progress_update_every,
    )
    if _sha256(source) != source_sha256 or source.stat().st_size != source_size:
        raise RuntimeError("source CSV changed while building the controlled workload.")

    controlled_sha256 = _sha256(temporary_output)
    manifest = {
        "format_version": 1,
        "workload_type": "controlled_exact_search_result_sizes",
        "source_csv": str(source),
        "source_csv_size": source_size,
        "source_csv_sha256": source_sha256,
        "controlled_csv": str(output),
        "controlled_csv_size": temporary_output.stat().st_size,
        "controlled_csv_sha256": controlled_sha256,
        "original_pair_count": expected_pairs,
        "controlled_pair_count": expected_pairs,
        "keyword_column": "keyword",
        "identifier_column": "identifier",
        "reserved_keywords": [reserved_keyword(size) for size in result_sizes],
        "expected_distinct_counts": {
            reserved_keyword(size): size for size in result_sizes
        },
        "actual_distinct_counts": {
            reserved_keyword(size): actual_counts[size] for size in result_sizes
        },
        "replacement_row_count": len(assignments),
        "selection_rule": (
            "Descending result size, then identifier first-appearance order; "
            "one row per assignment and "
            "one occurrence of each identifier per reserved keyword"
        ),
        "created_at": datetime.now().astimezone().isoformat(),
        "git_commit_id": _git_commit_id(),
        "note": (
            "This controlled file is only for search-performance benchmarking and "
            "does not represent the natural Enron keyword distribution."
        ),
        "source_distinct_identifiers_used": len(
            set().union(*(assigned_identifiers[size] for size in result_sizes))
        ),
        "source_pair_limit": max_pairs,
    }
    temporary_manifest.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    os.replace(temporary_output, output)
    os.replace(temporary_manifest, manifest_path)
    return manifest


def main() -> None:
    args = parse_args()
    manifest = build_controlled_workload(
        source=args.source,
        output=args.output,
        manifest_path=args.manifest,
        result_sizes=_parse_result_sizes(args.result_sizes),
        expected_pairs=args.expected_pairs,
        progress=args.progress,
        progress_update_every=args.progress_update_every,
        force=args.force,
        max_pairs=args.max_pairs,
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
