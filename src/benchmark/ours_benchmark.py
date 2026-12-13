"""Benchmark helpers for the local Ours/E2EECS implementation."""

from __future__ import annotations

import csv
import json
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from src.benchmark.communication import bytes_to_kb
from src.benchmark.timer import measure_time
from src.entities.cloud_server import CloudServer
from src.entities.device import Device
from src.entities.user import User
from src.phase1_account_registration import account_register, setup
from src.phase2_key_generation import key_generate, prf_key_recovery
from src.phase3_data_encryption import build_enc_index, file_upload
from src.phase4_data_retrieval import file_decrypt, keyword_search
from tqdm import tqdm


@dataclass
class OursBenchmarkRecord:
    """One Ours/E2EECS benchmark record."""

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


def _record(
    module: str,
    security_parameter: int,
    dataset: str,
    b: int,
    B: int,
    repetitions: int,
    warmup_rounds: int,
    elapsed_seconds: float,
    communication_bytes: int,
    extra: Dict[str, Any],
) -> OursBenchmarkRecord:
    return OursBenchmarkRecord(
        scheme="Ours",
        module=module,
        security_parameter=security_parameter,
        dataset=dataset,
        b=b,
        B=B,
        repetitions=repetitions,
        warmup_rounds=warmup_rounds,
        elapsed_seconds=elapsed_seconds,
        communication_bytes=communication_bytes,
        communication_kb=bytes_to_kb(communication_bytes),
        extra=extra,
    )


def make_synthetic_db() -> Dict[str, List[str]]:
    """Return the small synthetic DB(w) mapping used by smoke tests."""

    return {
        "cloud": ["file1.txt"],
        "encryption": ["file1.txt", "file2.txt"],
        "search": ["file2.txt"],
    }


def make_large_synthetic_db(num_files: int = 10) -> Dict[str, List[str]]:
    """Return one large synthetic keyword with num_files identifiers."""

    return {"largekeyword": [f"file{index}.txt" for index in range(num_files)]}


def load_pairs_csv_as_db_mapping(
    pairs_path: Path,
    max_pairs: Optional[int] = None,
    progress: bool = False,
    progress_description: Optional[str] = None,
    progress_total: Optional[int] = None,
    progress_update_every: int = 10_000,
    *,
    share_identifiers: bool = False,
) -> Dict[str, List[str]]:
    """Stream keyword/identifier pairs into a DB(w) mapping."""

    if not pairs_path.exists():
        raise FileNotFoundError(f"pairs csv does not exist: {pairs_path}")
    if max_pairs is not None and max_pairs < 0:
        raise ValueError("max_pairs must be non-negative or None.")
    if progress_total is not None and progress_total < 0:
        raise ValueError("progress_total must be non-negative or None.")
    if progress_update_every <= 0:
        raise ValueError("progress_update_every must be positive.")

    mapping: Dict[str, set[str]] = {}
    pool = {} if share_identifiers else None
    total = progress_total if progress_total is not None else max_pairs
    progress_bar = (
        tqdm(
            total=total,
            desc=progress_description or f"Loading {pairs_path.name}",
            unit="pair",
            dynamic_ncols=True,
            ascii=True,
        )
        if progress
        else None
    )
    pending_updates = 0
    try:
        with pairs_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None or not {"keyword", "identifier"}.issubset(reader.fieldnames):
                raise ValueError("pairs csv must contain keyword and identifier columns.")
            for index, row in enumerate(reader):
                if max_pairs is not None and index >= max_pairs:
                    break
                keyword = row["keyword"]
                identifier = row["identifier"]
                if pool is not None:
                    identifier = pool.setdefault(identifier, identifier)
                mapping.setdefault(keyword, set()).add(identifier)
                pending_updates += 1
                if progress_bar is not None and pending_updates >= progress_update_every:
                    progress_bar.update(pending_updates)
                    pending_updates = 0
    finally:
        if progress_bar is not None:
            if pending_updates:
                progress_bar.update(pending_updates)
            progress_bar.close()

    if pool is not None:
        pool.clear()
        return {keyword: sorted(mapping.pop(keyword)) for keyword in sorted(mapping)}
    return {keyword: sorted(identifiers) for keyword, identifiers in sorted(mapping.items())}


def load_db_mapping_json(
    mapping_path: Path,
    max_pairs: Optional[int] = None,
) -> Dict[str, List[str]]:
    """Stream the processed full-Enron DB(w) JSON mapping."""

    if not mapping_path.exists():
        raise FileNotFoundError(f"DB mapping JSON does not exist: {mapping_path}")
    if max_pairs is not None and max_pairs < 0:
        raise ValueError("max_pairs must be non-negative or None.")
    if max_pairs == 0:
        return {}

    mapping: Dict[str, List[str]] = {}
    current_identifiers: Optional[List[str]] = None
    pair_count = 0
    with mapping_path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped or stripped in {"{", "}"}:
                continue

            if current_identifiers is None:
                if not stripped.endswith(": ["):
                    raise ValueError(f"invalid DB mapping entry at line {line_number}.")
                keyword = json.loads(stripped[:-3])
                if not isinstance(keyword, str):
                    raise ValueError(f"DB mapping key at line {line_number} must be a string.")
                if keyword in mapping:
                    raise ValueError(f"duplicate DB mapping key at line {line_number}: {keyword}")
                current_identifiers = []
                mapping[keyword] = current_identifiers
                continue

            if stripped in {"]", "],"}:
                current_identifiers = None
                continue

            identifier_text = stripped[:-1] if stripped.endswith(",") else stripped
            identifier = json.loads(identifier_text)
            if not isinstance(identifier, str):
                raise ValueError(f"DB mapping identifier at line {line_number} must be a string.")
            current_identifiers.append(identifier)
            pair_count += 1
            if max_pairs is not None and pair_count >= max_pairs:
                return mapping

    if current_identifiers is not None:
        raise ValueError("DB mapping JSON ended before the current identifier list was closed.")
    return mapping


def write_records_csv(records: List[OursBenchmarkRecord], output_path: Path) -> None:
    """Write benchmark records to CSV with JSON-serialized extra metadata."""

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


def prepare_registered_user(security_parameter: int):
    """Prepare Phase 1 state for one user/device/server tuple."""

    params = setup(security_parameter)
    user = User("alice@example.com", "password123")
    device = Device()
    server = CloudServer()
    account_output = account_register(user, device, server, params)
    return params, user, device, server, account_output


def prepare_key_generated_user(security_parameter: int):
    """Prepare Phase 1 and Phase 2 state."""

    params, user, device, server, account_output = prepare_registered_user(security_parameter)
    recovery_output = prf_key_recovery(user, device, params)
    key_output = key_generate(user, server, params)
    return params, user, device, server, account_output, recovery_output, key_output


def prepare_full_small_state(security_parameter: int):
    """Prepare a complete small-set protocol state."""

    params, user, _device, server, _account_output, _recovery_output, _key_output = prepare_key_generated_user(
        security_parameter
    )
    file_upload(user, server, params, "file1.txt", b"hello encrypted cloud storage")
    file_upload(user, server, params, "file2.txt", b"keyword searchable encryption test")
    db_mapping = make_synthetic_db()
    build_enc_index(user, server, params, db_mapping, b=16, B=64)
    return params, user, _device, server, db_mapping


def prepare_full_large_state(security_parameter: int, num_files: int = 10):
    """Prepare a complete large-set protocol state."""

    params, user, _device, server, _account_output, _recovery_output, _key_output = prepare_key_generated_user(
        security_parameter
    )
    for identifier in make_large_synthetic_db(num_files)["largekeyword"]:
        file_upload(user, server, params, identifier, ("content-" + identifier).encode())
    db_mapping = make_large_synthetic_db(num_files)
    build_enc_index(user, server, params, db_mapping, b=4, B=3)
    return params, user, _device, server, db_mapping


def run_computation_by_lambda(
    security_parameters: Iterable[int] = (128, 256, 512),
    repetitions: int = 5,
    warmup_rounds: int = 1,
) -> List[OursBenchmarkRecord]:
    """Measure computation cost by security parameter."""

    records: List[OursBenchmarkRecord] = []
    for sp in security_parameters:
        timing = measure_time(
            "AccountRegister",
            lambda sp=sp: account_register(User("alice@example.com", "password123"), Device(), CloudServer(), setup(sp)),
            repetitions,
            warmup_rounds,
        )
        records.append(
            _record(timing.name, sp, "synthetic", 16, 64, repetitions, warmup_rounds, timing.elapsed_seconds, 0, {"note": "computation-only benchmark"})
        )

        params, user, device, _server, _account = prepare_registered_user(sp)
        timing = measure_time("PRFKeyRec", lambda: prf_key_recovery(user, device, params), repetitions, warmup_rounds)
        records.append(
            _record(timing.name, sp, "synthetic", 16, 64, repetitions, warmup_rounds, timing.elapsed_seconds, 0, {"note": "computation-only benchmark"})
        )

        params, user, device, server, _account = prepare_registered_user(sp)
        prf_key_recovery(user, device, params)
        timing = measure_time("KeyGenerate", lambda: key_generate(user, server, params), repetitions, warmup_rounds)
        records.append(
            _record(timing.name, sp, "synthetic", 16, 64, repetitions, warmup_rounds, timing.elapsed_seconds, 0, {"note": "computation-only benchmark"})
        )

        params, user, _device, server, *_rest = prepare_key_generated_user(sp)
        timing = measure_time(
            "FileUpload",
            lambda: file_upload(
                user,
                server,
                params,
                f"bench-file-{uuid.uuid4().hex}.txt",
                b"benchmark file content",
            ),
            repetitions,
            warmup_rounds,
        )
        records.append(
            _record(timing.name, sp, "synthetic", 16, 64, repetitions, warmup_rounds, timing.elapsed_seconds, 0, {"note": "computation-only benchmark"})
        )

        params, user, _device, server, *_rest = prepare_key_generated_user(sp)
        timing = measure_time(
            "BuildEncIndex",
            lambda: build_enc_index(user, server, params, make_synthetic_db(), b=16, B=64),
            repetitions,
            warmup_rounds,
        )
        records.append(
            _record(timing.name, sp, "synthetic", 16, 64, repetitions, warmup_rounds, timing.elapsed_seconds, 0, {"note": "computation-only benchmark"})
        )

        params, user, _device, server, _db = prepare_full_small_state(sp)
        timing = measure_time("KeywordSearch", lambda: keyword_search(user, server, params, "encryption"), repetitions, warmup_rounds)
        records.append(
            _record(timing.name, sp, "synthetic", 16, 64, repetitions, warmup_rounds, timing.elapsed_seconds, 0, {"note": "computation-only benchmark"})
        )

        params, user, _device, server, _db = prepare_full_small_state(sp)
        search_output = keyword_search(user, server, params, "encryption")
        timing = measure_time("FileDecrypt", lambda: file_decrypt(user, params, search_output), repetitions, warmup_rounds)
        records.append(
            _record(timing.name, sp, "synthetic", 16, 64, repetitions, warmup_rounds, timing.elapsed_seconds, 0, {"note": "computation-only benchmark"})
        )

    return records


def run_communication_by_lambda(
    security_parameters: Iterable[int] = (128, 256, 512),
) -> List[OursBenchmarkRecord]:
    """Measure communication cost by security parameter."""

    records: List[OursBenchmarkRecord] = []
    for sp in security_parameters:
        params, user, device, server, account_output = prepare_registered_user(sp)
        recovery_output = prf_key_recovery(user, device, params)
        key_output = key_generate(user, server, params)
        upload_output = file_upload(user, server, params, "file1.txt", b"hello encrypted cloud storage")
        db_mapping = {"cloud": ["file1.txt"]}
        index_output = build_enc_index(user, server, params, db_mapping, b=16, B=64)
        search_output = keyword_search(user, server, params, "cloud")
        decrypt_output = file_decrypt(user, params, search_output)

        outputs = [
            ("AccountRegister", account_output.communication_bytes),
            ("PRFKeyRec", recovery_output.communication_bytes),
            ("KeyGenerate", key_output.communication_bytes),
            ("FileUpload", upload_output.communication_bytes),
            ("BuildEncIndex", index_output.communication_bytes),
            ("KeywordSearch", search_output.communication_bytes),
            ("FileDecrypt", 0),
        ]
        for module, communication_bytes in outputs:
            records.append(
                _record(
                    module,
                    sp,
                    "synthetic",
                    16,
                    64,
                    1,
                    0,
                    0,
                    communication_bytes,
                    {"note": "communication-only benchmark", "verified": decrypt_output.verified},
                )
            )

    return records


def run_index_build_by_dataset(
    dataset_names: Iterable[str],
    processed_dir: Path = Path("data/processed"),
    security_parameter: int = 128,
    b: int = 16,
    B: int = 64,
    max_pairs: Optional[int] = None,
    repetitions: int = 3,
    warmup_rounds: int = 1,
) -> List[OursBenchmarkRecord]:
    """Measure BuildEncIndex over limited processed pair files."""

    records: List[OursBenchmarkRecord] = []
    for dataset_name in dataset_names:
        if dataset_name == "Enron":
            raise ValueError("full Enron BuildEncIndex is not allowed by default.")
        if max_pairs is None and dataset_name != "DB1":
            raise ValueError("max_pairs is required for datasets other than DB1.")

        pairs_path = processed_dir / f"{dataset_name}_pairs.csv"
        db_mapping = load_pairs_csv_as_db_mapping(pairs_path, max_pairs=max_pairs)

        params, user, _device, server, *_rest = prepare_key_generated_user(security_parameter)
        timing = measure_time(
            "BuildEncIndex",
            lambda: build_enc_index(user, server, params, db_mapping, b=b, B=B),
            repetitions,
            warmup_rounds,
        )

        index_output = build_enc_index(user, server, params, db_mapping, b=b, B=B)
        records.append(
            _record(
                "BuildEncIndex",
                security_parameter,
                dataset_name,
                b,
                B,
                repetitions,
                warmup_rounds,
                timing.elapsed_seconds,
                index_output.communication_bytes,
                {
                    "max_pairs": max_pairs,
                    "number_of_keywords": index_output.number_of_keywords,
                    "number_of_pairs": index_output.number_of_pairs,
                    "number_of_array_blocks": index_output.number_of_array_blocks,
                },
            )
        )

    return records


def run_smoke_test() -> Dict[str, Any]:
    """Run small and large synthetic end-to-end protocol checks."""

    params, user, _device, server, _db_mapping = prepare_full_small_state(128)
    search_output = keyword_search(user, server, params, "encryption")
    decrypt_output = file_decrypt(user, params, search_output)
    expected_files = {
        "file1.txt": b"hello encrypted cloud storage",
        "file2.txt": b"keyword searchable encryption test",
    }
    small_verified = (
        search_output.result_identifiers == ["file1.txt", "file2.txt"]
        and decrypt_output.verified
        and decrypt_output.decrypted_files == expected_files
    )

    params, user, _device, server, _db_mapping = prepare_full_large_state(128, num_files=10)
    large_search_output = keyword_search(user, server, params, "largekeyword")
    large_decrypt_output = file_decrypt(user, params, large_search_output)
    large_verified = large_decrypt_output.verified and len(large_decrypt_output.decrypted_files) == 10

    return {
        "small_verified": small_verified,
        "small_result_count": len(search_output.result_identifiers),
        "large_verified": large_verified,
        "large_result_count": len(large_search_output.result_identifiers),
    }
