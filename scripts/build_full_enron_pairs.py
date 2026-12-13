"""Stream the processed Enron documents into a full pair CSV."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

from tqdm import tqdm


DEFAULT_SOURCE = Path("data/processed/documents_keywords.jsonl")
DEFAULT_OUTPUT = Path("data/processed/Enron_pairs.csv")
DEFAULT_REFERENCE = Path("data/processed/DB1_pairs.csv")
DEFAULT_EXPECTED_PAIRS = 23_478_160


@dataclass(frozen=True)
class ValidationResult:
    pair_count: int
    physical_line_count: int
    first_record: Tuple[str, ...]
    last_record: Tuple[str, ...]
    sha256: str
    size_bytes: int


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build the full Enron keyword/document pair CSV.")
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--expected-pairs", type=int, default=DEFAULT_EXPECTED_PAIRS)
    parser.add_argument("--max-pairs", type=int)
    parser.add_argument("--progress", action="store_true")
    parser.add_argument("--progress-update-every", type=int, default=10_000)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--validate-only", action="store_true")
    return parser.parse_args()


def read_reference_header(reference_path: Path) -> List[str]:
    if not reference_path.exists():
        raise FileNotFoundError(f"reference pairs CSV does not exist: {reference_path}")
    with reference_path.open("r", encoding="utf-8", newline="") as handle:
        header = next(csv.reader(handle), None)
    if header is None or len(header) != 2 or set(header) != {"keyword", "identifier"}:
        raise ValueError("reference pairs CSV must contain exactly keyword and identifier columns.")
    return header


def hash_file_and_count_lines(path: Path) -> Tuple[str, int]:
    digest = hashlib.sha256()
    physical_line_count = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            physical_line_count += chunk.count(b"\n")
    return digest.hexdigest(), physical_line_count


def validate_pairs_csv(path: Path, expected_header: List[str], expected_pairs: int) -> ValidationResult:
    if not path.exists() or path.stat().st_size <= 0:
        raise ValueError(f"pairs CSV is missing or empty: {path}")

    pair_count = 0
    first_record: Optional[Tuple[str, ...]] = None
    last_record: Optional[Tuple[str, ...]] = None
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header != expected_header:
            raise ValueError(f"CSV header {header!r} does not match reference header {expected_header!r}.")
        for row_number, row in enumerate(reader, start=2):
            if len(row) != len(expected_header):
                raise ValueError(f"CSV row {row_number} has {len(row)} columns; expected {len(expected_header)}.")
            record = tuple(row)
            if first_record is None:
                first_record = record
            last_record = record
            pair_count += 1

    if pair_count != expected_pairs:
        raise ValueError(f"CSV contains {pair_count} pairs; expected {expected_pairs}.")
    if first_record is None or last_record is None:
        raise ValueError("pairs CSV contains no data records.")

    sha256, physical_line_count = hash_file_and_count_lines(path)
    if physical_line_count != pair_count + 1:
        raise ValueError(
            f"CSV contains {physical_line_count} physical lines; expected {pair_count + 1}."
        )
    return ValidationResult(
        pair_count=pair_count,
        physical_line_count=physical_line_count,
        first_record=first_record,
        last_record=last_record,
        sha256=sha256,
        size_bytes=path.stat().st_size,
    )


def print_result(
    path: Path,
    result: ValidationResult,
    document_count: Optional[int],
    started_at: datetime,
    ended_at: datetime,
    elapsed_seconds: float,
) -> None:
    print(f"path={path.resolve()}")
    print(f"size_bytes={result.size_bytes}")
    print(f"size_mb={result.size_bytes / 1_000_000:.3f}")
    print(f"size_gb={result.size_bytes / 1_000_000_000:.6f}")
    print(f"sha256={result.sha256}")
    print(f"pair_count={result.pair_count}")
    print(f"total_lines={result.physical_line_count}")
    print(f"document_count={document_count if document_count is not None else 'not_available'}")
    print(f"first_record={result.first_record!r}")
    print(f"last_record={result.last_record!r}")
    print(f"started_at={started_at.astimezone().isoformat()}")
    print(f"ended_at={ended_at.astimezone().isoformat()}")
    print(f"elapsed_seconds={elapsed_seconds:.3f}")


def build_pairs(args: argparse.Namespace, header: List[str]) -> None:
    if not args.source.exists():
        raise FileNotFoundError(f"source JSONL does not exist: {args.source}")
    if args.expected_pairs <= 0:
        raise ValueError("expected-pairs must be positive.")
    if args.max_pairs is not None and args.max_pairs <= 0:
        raise ValueError("max-pairs must be positive when provided.")
    if args.progress_update_every <= 0:
        raise ValueError("progress-update-every must be positive.")

    target_pairs = args.max_pairs if args.max_pairs is not None else args.expected_pairs
    output_path = args.output
    temp_path = output_path.with_name(output_path.name + ".tmp")
    if output_path.exists() and not args.force:
        raise FileExistsError(f"output already exists; use --force to replace it: {output_path}")
    if temp_path.exists():
        if not args.force:
            raise FileExistsError(f"temporary output already exists; inspect it or use --force: {temp_path}")
        temp_path.unlink()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    pair_count = 0
    document_count = 0
    keyword_count = 0
    invalid_record_count = 0
    source_line = 0
    pending_progress = 0
    started_at = datetime.now().astimezone()
    started_counter = time.perf_counter()
    progress_bar = tqdm(
        total=target_pairs,
        desc="Loading Full Enron pairs",
        unit="pair",
        dynamic_ncols=True,
        disable=not args.progress,
    )

    try:
        with args.source.open("r", encoding="utf-8") as source_handle, temp_path.open(
            "w", encoding="utf-8", newline=""
        ) as output_handle:
            writer = csv.writer(output_handle)
            writer.writerow(header)
            for source_line, line in enumerate(source_handle, start=1):
                if args.max_pairs is not None and pair_count >= target_pairs:
                    break
                if not line.strip():
                    invalid_record_count += 1
                    raise ValueError(f"source line {source_line} is empty.")

                document = json.loads(line)
                if not isinstance(document, dict):
                    invalid_record_count += 1
                    raise ValueError(f"source line {source_line} is not a JSON object.")
                identifier = document.get("identifier")
                keywords = document.get("keywords")
                if not isinstance(identifier, str) or not identifier:
                    invalid_record_count += 1
                    raise ValueError(f"source line {source_line} has an empty or invalid identifier.")
                if not isinstance(keywords, list) or not all(isinstance(keyword, str) for keyword in keywords):
                    invalid_record_count += 1
                    raise ValueError(f"source line {source_line} has an invalid keyword list.")

                document_count += 1
                for keyword in sorted(keywords):
                    if args.max_pairs is not None and pair_count >= target_pairs:
                        break
                    if not keyword:
                        invalid_record_count += 1
                        raise ValueError(f"source line {source_line} contains an empty keyword.")
                    values = {"keyword": keyword, "identifier": identifier}
                    writer.writerow([values[column] for column in header])
                    pair_count += 1
                    keyword_count += 1
                    pending_progress += 1
                    if pending_progress >= args.progress_update_every:
                        progress_bar.update(pending_progress)
                        pending_progress = 0

        if pending_progress:
            progress_bar.update(pending_progress)
            pending_progress = 0
        if pair_count != target_pairs:
            raise ValueError(f"generated {pair_count} pairs; expected {target_pairs}.")
        if keyword_count != pair_count:
            raise RuntimeError("keyword and pair counters diverged.")
        if invalid_record_count:
            raise ValueError(f"encountered {invalid_record_count} invalid source records.")

        validation = validate_pairs_csv(temp_path, header, target_pairs)
        os.replace(temp_path, output_path)
        if temp_path.exists():
            raise RuntimeError(f"temporary output still exists after atomic replace: {temp_path}")

        ended_at = datetime.now().astimezone()
        elapsed_seconds = time.perf_counter() - started_counter
        print_result(output_path, validation, document_count, started_at, ended_at, elapsed_seconds)
    except Exception:
        print(
            f"generation failed at source_line={source_line}, pair_count={pair_count}, "
            f"document_count={document_count}; temporary file retained at {temp_path}",
            file=sys.stderr,
        )
        raise
    finally:
        if pending_progress:
            progress_bar.update(pending_progress)
        progress_bar.close()


def main() -> None:
    args = parse_args()
    header = read_reference_header(DEFAULT_REFERENCE)
    if args.validate_only:
        expected_pairs = args.max_pairs if args.max_pairs is not None else args.expected_pairs
        started_at = datetime.now().astimezone()
        started_counter = time.perf_counter()
        result = validate_pairs_csv(args.output, header, expected_pairs)
        ended_at = datetime.now().astimezone()
        print_result(
            args.output,
            result,
            None,
            started_at,
            ended_at,
            time.perf_counter() - started_counter,
        )
        return
    build_pairs(args, header)


if __name__ == "__main__":
    main()
