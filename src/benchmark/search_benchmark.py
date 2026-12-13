"""Unified keyword-search benchmarks for publication Figures 5 and 6."""

from __future__ import annotations

import csv
import hashlib
import importlib
import json
import math
import statistics
import subprocess
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from tqdm import tqdm

from src.benchmark.communication import bytes_to_kb, measure_payload_bytes
from src.benchmark.comparison_benchmark import (
    _instantiate_scheme,
    get_available_schemes,
)
from src.benchmark.search_query_analysis import (
    DATASET_PAIR_COUNTS,
    normalize_dataset_name,
    normalize_dataset_names,
)
from src.common.search_key import keyword_envelope_key
from src.common.crypto_primitives import enc_decrypt, enc_encrypt, mac_verify, prf
from src.common.serialization import from_bytes, to_bytes
from src.phase4_data_retrieval.keyword_search import (
    _decrypt_index_payload,
    _recover_identifiers_from_large_set,
    _strip_padding,
)
from src.related_work.base import SchemeOperationResult, SearchableEncryptionScheme
from src.related_work.guo2024 import Guo2024Scheme
from src.related_work.hexie2025 import Hexie2025Scheme, _hash_label, _mask, _xor_bytes
from src.related_work.jianding2025 import Jianding2025Scheme
from src.related_work.ours_e2eecs import OursE2EECSScheme


RESULT_SIZE_OUTPUT_FILES = (
    "search_time_by_result_size.csv",
    "search_communication_by_result_size.csv",
    "search_query_selection.csv",
    "search_correctness.csv",
    "experiment_manifest.json",
)
DATASET_SIZE_OUTPUT_FILES = (
    "search_time_by_dataset_size.csv",
    "search_communication_by_dataset_size.csv",
    "search_query_selection.csv",
    "search_correctness.csv",
    "experiment_manifest.json",
)
DB3_FIGURES_OUTPUT_FILES = (
    "fig5_search_time_by_matched_documents.csv",
    "fig5_search_communication_by_matched_documents.csv",
    "fig6_search_time_grouped_bars.csv",
    "fig6_search_communication_grouped_bars.csv",
    "search_correctness.csv",
    "search_query_selection.csv",
    "experiment_manifest.json",
)
FIG5_RESULT_SIZES = (500, 1000, 1500, 2000, 2500)
FIG6_RESULT_SIZES = (10, 100, 1000, 2000, 4000, 6000, 8000, 10000)
FIG5_SCHEME_ORDER = ("Ours", "Guo2024", "Hexie2025", "Jianding2025")
FIG6_SCHEME_ORDER = ("Guo2024", "Hexie2025", "Jianding2025", "Ours")
TIMING_BOUNDARY = (
    "client query-token generation + server encrypted-index lookup + "
    "client-side identifier recovery + client-side result verification"
)
COMMUNICATION_BOUNDARY = (
    "logical client-to-server query request + server-to-client encrypted search response + "
    "search verification fields"
)


def _ensure_new_outputs(output_dir: Path, filenames: Sequence[str]) -> None:
    existing = [output_dir / name for name in filenames if (output_dir / name).exists()]
    if existing:
        formatted = ", ".join(str(path) for path in existing)
        raise FileExistsError(f"search outputs already exist; refusing to overwrite: {formatted}")
    output_dir.mkdir(parents=True, exist_ok=True)


def _parse_bool(value: object) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes"}


def _load_search_dataset(
    dataset: str,
    processed_dir: Path,
    progress: bool,
    progress_update_every: int,
    max_pairs: Optional[int],
) -> tuple[Dict[str, List[str]], Dict[str, int], int, Path]:
    """Stream one pair CSV into DB(w), raw counts, and exact ground truth."""

    source_path = processed_dir / f"{dataset}_pairs.csv"
    return _load_search_pairs_file(
        dataset=dataset,
        source_path=source_path,
        expected_total=DATASET_PAIR_COUNTS[dataset],
        progress=progress,
        progress_update_every=progress_update_every,
        max_pairs=max_pairs,
    )


def _load_search_pairs_file(
    dataset: str,
    source_path: Path,
    expected_total: int,
    progress: bool,
    progress_update_every: int,
    max_pairs: Optional[int] = None,
) -> tuple[Dict[str, List[str]], Dict[str, int], int, Path]:
    """Stream an explicit pair CSV into DB(w), raw counts, and ground truth."""

    if progress_update_every <= 0:
        raise ValueError("progress_update_every must be positive.")
    if max_pairs is not None and max_pairs <= 0:
        raise ValueError("max_pairs must be positive when provided.")
    if not source_path.exists():
        raise FileNotFoundError(f"pairs CSV does not exist: {source_path}")

    progress_total = min(expected_total, max_pairs) if max_pairs is not None else expected_total
    mapping: Dict[str, set[str]] = defaultdict(set)
    raw_counts: Counter[str] = Counter()
    pair_count = 0
    pending_progress = 0
    progress_bar = tqdm(
        total=progress_total,
        desc=f"Loading {dataset} CSV",
        unit="pair",
        dynamic_ncols=True,
        ascii=True,
        disable=not progress,
    )
    try:
        with source_path.open("r", encoding="utf-8", newline="") as handle:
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
                raw_counts[keyword] += 1
                mapping[keyword].add(identifier)
                pair_count += 1
                pending_progress += 1
                if pending_progress >= progress_update_every:
                    progress_bar.update(pending_progress)
                    pending_progress = 0
    finally:
        if pending_progress:
            progress_bar.update(pending_progress)
        progress_bar.close()

    if not mapping:
        raise ValueError(f"no pairs were loaded from {source_path}")
    normalized_mapping = {
        keyword: sorted(identifiers)
        for keyword, identifiers in sorted(mapping.items())
    }
    return normalized_mapping, dict(raw_counts), pair_count, source_path


def _select_result_size_queries(
    dataset: str,
    db_mapping: Dict[str, List[str]],
    raw_counts: Dict[str, int],
    targets: Sequence[int],
    queries_per_target: int,
) -> List[Dict[str, object]]:
    selections: List[Dict[str, object]] = []
    for target in targets:
        candidates = sorted(
            db_mapping,
            key=lambda keyword: (abs(len(set(db_mapping[keyword])) - target), keyword),
        )[:queries_per_target]
        for rank, keyword in enumerate(candidates, start=1):
            distinct_count = len(set(db_mapping[keyword]))
            selections.append(
                {
                    "dataset": dataset,
                    "keyword": keyword,
                    "target_result_size": target,
                    "actual_result_size": distinct_count,
                    "absolute_difference": abs(distinct_count - target),
                    "raw_pair_count": raw_counts[keyword],
                    "distinct_identifier_count": distinct_count,
                    "selection_rank": rank,
                    "exact_match": distinct_count == target,
                }
            )
    return selections


def _state_digest(scheme: SearchableEncryptionScheme, keyword: str) -> str:
    """Hash lightweight search-relevant state without copying encrypted indexes."""

    if isinstance(scheme, Guo2024Scheme):
        payload: object = {
            "keyword_state": scheme.Dict.get(keyword),
            "cache": scheme.EDBcache,
            "index_sizes": (len(scheme.T_i), len(scheme.T_f)),
        }
    elif isinstance(scheme, Jianding2025Scheme):
        payload = {
            "keyword_state": scheme.DI.get(keyword),
            "keyword_mac": scheme.DI_mac.get(keyword),
            "index_sizes": (len(scheme.EIinx), len(scheme.EFinx)),
            "deleted": sorted(scheme.deleted_identifiers),
        }
    elif isinstance(scheme, Hexie2025Scheme):
        payload = {
            "keyword_state": scheme.DI.get(keyword),
            "index_sizes": (len(scheme.EIinx), len(scheme.EFinx)),
            "deleted": sorted(scheme.deleted_identifiers),
        }
    elif isinstance(scheme, OursE2EECSScheme):
        encrypted_index = scheme.server.get_encrypted_index()
        payload = {
            "dictionary_size": len(encrypted_index["D"]),
            "array_size": len(encrypted_index["A"]),
            "sid": scheme.user.state.sid,
            "aid": scheme.user.state.aid,
        }
    else:
        raise TypeError(f"unsupported scheme type: {type(scheme).__name__}")
    return hashlib.sha256(to_bytes(payload)).hexdigest()


def _snapshot_query_state(scheme: SearchableEncryptionScheme, keyword: str) -> Dict[str, object]:
    snapshot: Dict[str, object] = {
        "communication": dict(scheme.communication_by_module),  # type: ignore[attr-defined]
        "digest": _state_digest(scheme, keyword),
    }
    if isinstance(scheme, Guo2024Scheme):
        snapshot["dict_entry"] = dict(scheme.Dict[keyword])
        snapshot["cache"] = dict(scheme.EDBcache)
    return snapshot


def _restore_query_state(
    scheme: SearchableEncryptionScheme,
    keyword: str,
    snapshot: Dict[str, object],
) -> None:
    if isinstance(scheme, Guo2024Scheme):
        scheme.Dict[keyword] = dict(snapshot["dict_entry"])  # type: ignore[arg-type]
        scheme.EDBcache = dict(snapshot["cache"])  # type: ignore[arg-type]
    scheme.communication_by_module = dict(snapshot["communication"])  # type: ignore[attr-defined,arg-type]
    if _state_digest(scheme, keyword) != snapshot["digest"]:
        raise RuntimeError(f"failed to restore {scheme.name} search state for keyword {keyword}")


def _disable_internal_communication_accounting(
    scheme: SearchableEncryptionScheme,
) -> List[Tuple[object, str, object]]:
    """Temporarily replace serialization helpers before the timed call."""

    if isinstance(scheme, OursE2EECSScheme):
        return []
    module = importlib.import_module(scheme.__class__.__module__)
    patches: List[Tuple[object, str, object]] = []
    for name in ("sum_payloads_bytes", "measure_payload_bytes"):
        if hasattr(module, name):
            original = getattr(module, name)
            patches.append((module, name, original))
            setattr(module, name, lambda *args, **kwargs: 0)
    return patches


def _restore_internal_communication_accounting(
    patches: List[Tuple[object, str, object]],
) -> None:
    for module, name, original in patches:
        setattr(module, name, original)


def _ours_index_only_search(
    scheme: OursE2EECSScheme,
    keyword: str,
) -> SchemeOperationResult:
    """Run E2EECS search and verification without downloading file ciphertexts."""

    user = scheme.user
    server = scheme.server
    params = scheme.params
    if user.state.master_key is None or user.state.session_key is None:
        raise ValueError("Ours search requires KeyGenerate state.")
    if user.state.sid is None or user.state.k_verify is None:
        raise ValueError("Ours search session or verification key is missing.")

    aid = user.state.aid
    sid = user.state.sid
    k1 = prf(user.state.master_key, ("1", keyword), params)
    k2 = prf(user.state.master_key, ("2", keyword), params)
    keyword_token = enc_encrypt(
        key=keyword_envelope_key(user.state.session_key, params),
        plaintext_obj={"K1": k1, "K2": k2},
        params=params,
        aad=(aid, sid, keyword, "search-keys"),
    )
    request_payload = {"AID": aid, "KC": keyword_token}

    session = server.get_session_key(aid)
    token_payload = from_bytes(
        enc_decrypt(
            key=keyword_envelope_key(session["SK"], params),
            ciphertext_obj=keyword_token,
            params=params,
            aad=(aid, sid, keyword, "search-keys"),
        )
    )
    k1_server = token_payload["K1"]
    k2_server = token_payload["K2"]
    label_key = prf(k1_server, 0, params).hex()
    encrypted_index = server.get_encrypted_index()
    dictionary = encrypted_index["D"]
    array = encrypted_index["A"]
    if label_key not in dictionary:
        raise KeyError(f"keyword not found in encrypted dictionary: {keyword}")

    entry = dictionary[label_key]
    if entry["kind"] == "small":
        result_identifiers = _strip_padding(
            _decrypt_index_payload(k2_server, entry["ciphertext"], params, (keyword, "small-set"))
        )
    elif entry["kind"] == "large":
        result_identifiers = _recover_identifiers_from_large_set(
            keyword,
            k2_server,
            params,
            entry["ciphertext"],
            array,
        )
    else:
        raise ValueError(f"unsupported dictionary entry kind: {entry['kind']}")

    result_identifiers = sorted(set(result_identifiers))
    verification_tag = entry["tag"]
    if not mac_verify(user.state.k_verify, result_identifiers, verification_tag, params):
        raise ValueError("Ours search result verification failed.")

    return SchemeOperationResult(
        module="BenchmarkSearch",
        elapsed_seconds=0,
        communication_bytes=0,
        extra={
            "keyword": keyword,
            "result_count": len(result_identifiers),
            "result_identifiers": result_identifiers,
            "verified": True,
            "request_payload": request_payload,
            "response_payload": {"FIDs": result_identifiers},
            "verification_payload": {"T_prime": verification_tag},
        },
    )


def _execute_search(
    scheme: SearchableEncryptionScheme,
    keyword: str,
) -> SchemeOperationResult:
    if isinstance(scheme, OursE2EECSScheme):
        return _ours_index_only_search(scheme, keyword)
    return scheme.search(keyword)


def _hexie_search_payloads(
    scheme: Hexie2025Scheme,
    keyword: str,
) -> Tuple[object, object, Optional[object]]:
    keys = scheme._derive_index_keys(keyword, "inverted")
    latest_state = scheme.DI[keyword]
    request_payload = {
        "trapdoor": {
            "mask_key": keys["mask_key"],
            "state": latest_state,
        }
    }
    current = latest_state
    encrypted_results: List[Dict[str, Any]] = []
    while current != scheme.fixed_secret:
        label = _hash_label(current)
        entry = scheme.EIinx[label]
        encrypted_results.append(entry["ciphertext"])
        current = _xor_bytes(
            entry["masked_prev"],
            _mask(keys["mask_key"], current, scheme.key_length_bytes),
        )
    return request_payload, {"results": encrypted_results}, None


def _jianding_search_payloads(
    scheme: Jianding2025Scheme,
    keyword: str,
) -> Tuple[object, object, Optional[object]]:
    return _hexie_search_payloads(scheme, keyword)


def _guo_search_payloads(
    scheme: Guo2024Scheme,
    keyword: str,
    result: SchemeOperationResult,
    snapshot: Dict[str, object],
) -> Tuple[object, object, Optional[object]]:
    state = snapshot["dict_entry"]
    if not isinstance(state, dict):
        raise TypeError("Guo query state snapshot is invalid.")
    token = scheme.query_token(keyword, False, state)
    current_key = token["current_key"]
    request_payload = {"token": token}
    cache_entry = scheme.EDBcache[current_key.hex()]
    return request_payload, {"results": result.extra["result_identifiers"]}, {"proof": cache_entry["proof"]}


def _communication_payloads(
    scheme: SearchableEncryptionScheme,
    keyword: str,
    result: SchemeOperationResult,
    snapshot: Dict[str, object],
) -> Tuple[object, object, Optional[object]]:
    if isinstance(scheme, OursE2EECSScheme):
        return (
            result.extra["request_payload"],
            result.extra["response_payload"],
            result.extra["verification_payload"],
        )
    if isinstance(scheme, Guo2024Scheme):
        return _guo_search_payloads(scheme, keyword, result, snapshot)
    if isinstance(scheme, Jianding2025Scheme):
        return _jianding_search_payloads(scheme, keyword)
    if isinstance(scheme, Hexie2025Scheme):
        return _hexie_search_payloads(scheme, keyword)
    raise TypeError(f"unsupported scheme type: {type(scheme).__name__}")


def _measure_communication(
    request_payload: object,
    response_payload: object,
    verification_payload: Optional[object],
) -> Dict[str, object]:
    request_bytes = measure_payload_bytes(request_payload)
    response_bytes = measure_payload_bytes(response_payload)
    verification_bytes = (
        measure_payload_bytes(verification_payload)
        if verification_payload is not None
        else 0
    )
    total_search_bytes = request_bytes + response_bytes + verification_bytes
    return {
        "request_bytes": request_bytes,
        "response_bytes": response_bytes,
        "verification_bytes": verification_bytes,
        "total_search_bytes": total_search_bytes,
        "communication_kb": bytes_to_kb(total_search_bytes),
    }


def _percentile(values: Sequence[float], percentile: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * percentile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def _timing_statistics(elapsed_ns: Sequence[int]) -> Dict[str, float]:
    elapsed_ms = [value / 1_000_000 for value in elapsed_ns]
    return {
        "mean_ms": statistics.fmean(elapsed_ms),
        "median_ms": statistics.median(elapsed_ms),
        "std_ms": statistics.pstdev(elapsed_ms),
        "min_ms": min(elapsed_ms),
        "max_ms": max(elapsed_ms),
        "p95_ms": _percentile(elapsed_ms, 0.95),
    }


def _measure_keyword_search(
    scheme: SearchableEncryptionScheme,
    keyword: str,
    repetitions: int,
    warmup_rounds: int,
    search_progress: Optional[tqdm],
    progress_context: Dict[str, object],
) -> tuple[Dict[str, float], SchemeOperationResult, Dict[str, object], Dict[str, object]]:
    """Measure one keyword with state restoration and communication outside timing."""

    if repetitions <= 0:
        raise ValueError("repetitions must be positive.")
    if warmup_rounds < 0:
        raise ValueError("warmup_rounds must be non-negative.")
    snapshot = _snapshot_query_state(scheme, keyword)
    elapsed_values: List[int] = []
    measured_result: Optional[SchemeOperationResult] = None
    communication: Optional[Dict[str, object]] = None
    state_mutated = False

    total_rounds = warmup_rounds + repetitions
    for round_index in range(total_rounds):
        is_warmup = round_index < warmup_rounds
        round_number = round_index + 1 if is_warmup else round_index - warmup_rounds + 1
        round_label = (
            f"warmup {round_number}/{warmup_rounds}"
            if is_warmup
            else f"repetition {round_number}/{repetitions}"
        )
        _restore_query_state(scheme, keyword, snapshot)
        before_digest = _state_digest(scheme, keyword)
        patches = _disable_internal_communication_accounting(scheme)
        try:
            started_ns = time.perf_counter_ns()
            result = _execute_search(scheme, keyword)
            elapsed_ns = time.perf_counter_ns() - started_ns
        finally:
            _restore_internal_communication_accounting(patches)
        after_digest = _state_digest(scheme, keyword)
        changed_this_round = before_digest != after_digest
        state_mutated = state_mutated or changed_this_round
        if changed_this_round and not isinstance(scheme, Guo2024Scheme):
            raise RuntimeError(f"{scheme.name} unexpectedly modified search state.")

        if not is_warmup:
            elapsed_values.append(elapsed_ns)
            measured_result = result
            if round_number == repetitions:
                request, response, verification = _communication_payloads(
                    scheme,
                    keyword,
                    result,
                    snapshot,
                )
                communication = _measure_communication(request, response, verification)

        _restore_query_state(scheme, keyword, snapshot)
        if search_progress is not None:
            search_progress.set_postfix(
                {
                    **progress_context,
                    "keyword": keyword,
                    "round": round_label,
                },
                refresh=False,
            )
            search_progress.update(1)

    if measured_result is None or communication is None:
        raise RuntimeError("search measurement did not produce a result.")
    state_metadata = {
        "search_state_mutated": state_mutated,
        "state_restore_applied": isinstance(scheme, Guo2024Scheme),
        "state_restored": _state_digest(scheme, keyword) == snapshot["digest"],
    }
    return _timing_statistics(elapsed_values), measured_result, communication, state_metadata


def _build_index_once(
    scheme: SearchableEncryptionScheme,
    db_mapping: Dict[str, List[str]],
    dataset: str,
    pair_count: int,
    b: int,
    B: int,
    progress: bool,
    progress_update_every: int,
) -> SchemeOperationResult:
    progress_bar = tqdm(
        total=pair_count,
        desc=f"Building {dataset} index | {scheme.name}",
        unit="pair",
        dynamic_ncols=True,
        ascii=True,
        disable=not progress,
    )
    try:
        return scheme.encrypt_database(
            db_mapping,
            b=b,
            B=B,
            progress_callback=progress_bar.update if progress else None,
            progress_update_every=progress_update_every,
        )
    finally:
        progress_bar.close()


def _correctness_record(
    dataset: str,
    scheme_name: str,
    keyword: str,
    expected: set[str],
    actual_identifiers: List[str],
    processed_identifier_count: int,
) -> Dict[str, object]:
    actual = set(actual_identifiers)
    missing = expected - actual
    unexpected = actual - expected
    duplicate_count = len(actual_identifiers) - len(actual)
    identifier_set_equal = actual == expected
    return {
        "dataset": dataset,
        "scheme": scheme_name,
        "keyword": keyword,
        "expected_result_size": len(expected),
        "actual_result_size": len(actual),
        "processed_identifier_count": processed_identifier_count,
        "returned_identifier_count": len(actual_identifiers),
        "missing_identifier_count": len(missing),
        "unexpected_identifier_count": len(unexpected),
        "duplicate_identifier_count": duplicate_count,
        "identifier_set_equal": identifier_set_equal,
        "correctness_passed": (
            identifier_set_equal
            and duplicate_count == 0
            and processed_identifier_count == len(expected)
            and len(actual_identifiers) == len(expected)
        ),
    }


def _processed_identifier_count(
    scheme: SearchableEncryptionScheme,
    result: SchemeOperationResult,
) -> int:
    """Return how many encrypted-index results the measured search processed."""

    if isinstance(scheme, OursE2EECSScheme):
        return int(result.extra["result_count"])
    if isinstance(scheme, Guo2024Scheme):
        return int(result.extra["scanned_entries"]) + int(result.extra["cached_count"])
    if isinstance(scheme, Jianding2025Scheme):
        return int(result.extra["proof_entry_count"])
    if isinstance(scheme, Hexie2025Scheme):
        return int(result.extra["encrypted_result_count"])
    raise TypeError(f"unsupported scheme type: {type(scheme).__name__}")


def _run_dataset_queries(
    dataset: str,
    pair_count: int,
    db_mapping: Dict[str, List[str]],
    query_rows: Sequence[Dict[str, object]],
    scheme_names: Sequence[str],
    security_parameter: int,
    b: int,
    B: int,
    repetitions: int,
    warmup_rounds: int,
    progress: bool,
    progress_update_every: int,
) -> tuple[List[Dict[str, object]], List[Dict[str, object]], List[Dict[str, object]]]:
    schemes = get_available_schemes(include_unimplemented=True)
    timing_rows: List[Dict[str, object]] = []
    communication_rows: List[Dict[str, object]] = []
    correctness_rows: List[Dict[str, object]] = []
    total_search_rounds = len(scheme_names) * len(query_rows) * (warmup_rounds + repetitions)
    search_progress = tqdm(
        total=total_search_rounds,
        desc=f"Searching {dataset}",
        unit="run",
        dynamic_ncols=True,
        ascii=True,
        disable=not progress,
    )
    try:
        for scheme_name in scheme_names:
            if scheme_name not in schemes:
                raise KeyError(f"unknown or unavailable scheme: {scheme_name}")
            scheme = _instantiate_scheme(
                scheme_name,
                schemes[scheme_name],
                security_parameter,
                b,
                B,
            )
            scheme.setup(security_parameter)
            scheme.keygen()
            _build_index_once(
                scheme,
                db_mapping,
                dataset,
                pair_count,
                b,
                B,
                progress,
                progress_update_every,
            )

            for query_row in query_rows:
                keyword = str(query_row["keyword"])
                expected = set(db_mapping[keyword])
                timing, result, communication, state_metadata = _measure_keyword_search(
                    scheme,
                    keyword,
                    repetitions,
                    warmup_rounds,
                    search_progress if progress else None,
                    {
                        "dataset": dataset,
                        "scheme": scheme_name,
                        "target": query_row.get("target_result_size", query_row.get("fixed_result_size")),
                        "actual": len(expected),
                    },
                )
                actual_identifiers = list(result.extra.get("result_identifiers", []))
                processed_identifier_count = _processed_identifier_count(scheme, result)
                correctness = _correctness_record(
                    dataset,
                    scheme_name,
                    keyword,
                    expected,
                    actual_identifiers,
                    processed_identifier_count,
                )
                common = {
                    "dataset": dataset,
                    "pair_count": pair_count,
                    "scheme": scheme_name,
                    "keyword": keyword,
                    "repetitions": repetitions,
                    "warmup_rounds": warmup_rounds,
                    "correctness_passed": correctness["correctness_passed"],
                    **state_metadata,
                }
                timing_rows.append({**common, **query_row, **timing})
                communication_rows.append({**common, **query_row, **communication})
                correctness_rows.append(correctness)
            del scheme
    finally:
        search_progress.close()
    return timing_rows, communication_rows, correctness_rows


def _write_csv(path: Path, rows: Sequence[Dict[str, object]], fieldnames: Sequence[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fieldnames), extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _git_commit_id() -> str:
    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _write_manifest(
    output_dir: Path,
    experiment: str,
    security_parameter: int,
    b: int,
    B: int,
    repetitions: int,
    warmup_rounds: int,
    dataset_sources: Dict[str, str],
    query_selection_rule: str,
    extra: Dict[str, object],
) -> None:
    manifest = {
        "experiment": experiment,
        "git_commit_id": _git_commit_id(),
        "security_parameter": security_parameter,
        "b": b,
        "B": B,
        "repetitions": repetitions,
        "warmup_rounds": warmup_rounds,
        "timing_boundary": TIMING_BOUNDARY,
        "communication_boundary": COMMUNICATION_BOUNDARY,
        "query_selection_rule": query_selection_rule,
        "result_size_definition": "len(set(document_identifiers_for_keyword))",
        "state_restore_rule": (
            "Guo2024 keyword version and EDBcache restored outside timing; "
            "Ours, Hexie2025, and Jianding2025 verified read-only"
        ),
        "dataset_source": dataset_sources,
        "created_at": datetime.now().astimezone().isoformat(),
        "index_builds_per_dataset_scheme": 1,
        "index_persisted": False,
        "result_size_hint_used": False,
        **extra,
    }
    (output_dir / "experiment_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def run_search_result_sizes(
    scheme_names: Iterable[str],
    dataset_name: str,
    processed_dir: Path,
    security_parameter: int,
    b: int,
    B: int,
    target_result_sizes: Sequence[int],
    queries_per_target: int,
    repetitions: int,
    warmup_rounds: int,
    progress: bool,
    progress_update_every: int,
    output_dir: Path,
    max_pairs: Optional[int] = None,
) -> Dict[str, object]:
    """Run Figure 5 search timings on one shared per-scheme index."""

    dataset = normalize_dataset_name(dataset_name)
    if not target_result_sizes or any(value <= 0 for value in target_result_sizes):
        raise ValueError("target_result_sizes must contain positive integers.")
    if queries_per_target <= 0:
        raise ValueError("queries_per_target must be positive.")
    _ensure_new_outputs(output_dir, RESULT_SIZE_OUTPUT_FILES)
    db_mapping, raw_counts, pair_count, source_path = _load_search_dataset(
        dataset,
        processed_dir,
        progress,
        progress_update_every,
        max_pairs,
    )
    query_rows = _select_result_size_queries(
        dataset,
        db_mapping,
        raw_counts,
        target_result_sizes,
        queries_per_target,
    )
    schemes = [name for name in scheme_names]
    timing_rows, communication_rows, correctness_rows = _run_dataset_queries(
        dataset,
        pair_count,
        db_mapping,
        query_rows,
        schemes,
        security_parameter,
        b,
        B,
        repetitions,
        warmup_rounds,
        progress,
        progress_update_every,
    )

    _write_csv(
        output_dir / "search_time_by_result_size.csv",
        timing_rows,
        (
            "dataset", "scheme", "keyword", "target_result_size", "actual_result_size",
            "mean_ms", "median_ms", "std_ms", "min_ms", "max_ms", "p95_ms",
            "repetitions", "warmup_rounds", "correctness_passed", "search_state_mutated",
            "state_restore_applied", "state_restored",
        ),
    )
    _write_csv(
        output_dir / "search_communication_by_result_size.csv",
        communication_rows,
        (
            "dataset", "scheme", "keyword", "target_result_size", "actual_result_size",
            "request_bytes", "response_bytes", "verification_bytes", "total_search_bytes",
            "communication_kb", "correctness_passed",
        ),
    )
    _write_csv(
        output_dir / "search_query_selection.csv",
        query_rows,
        (
            "dataset", "keyword", "target_result_size", "actual_result_size",
            "absolute_difference", "raw_pair_count", "distinct_identifier_count",
            "selection_rank", "exact_match",
        ),
    )
    _write_csv(
        output_dir / "search_correctness.csv",
        correctness_rows,
        (
            "dataset", "scheme", "keyword", "expected_result_size", "actual_result_size",
            "processed_identifier_count", "returned_identifier_count",
            "missing_identifier_count", "unexpected_identifier_count", "duplicate_identifier_count",
            "identifier_set_equal", "correctness_passed",
        ),
    )
    _write_manifest(
        output_dir,
        "search-result-sizes",
        security_parameter,
        b,
        B,
        repetitions,
        warmup_rounds,
        {dataset: str(source_path)},
        "exact distinct count first; otherwise nearest count; lexical keyword tie-break",
        {
            "target_result_sizes": list(target_result_sizes),
            "queries_per_target": queries_per_target,
            "loaded_pair_count": pair_count,
            "max_pairs_testing_limit": max_pairs,
        },
    )
    return {
        "dataset": dataset,
        "pair_count": pair_count,
        "query_count": len(query_rows),
        "timing_record_count": len(timing_rows),
        "correctness_passed": all(_parse_bool(row["correctness_passed"]) for row in correctness_rows),
    }


def _load_exact_10000_queries(
    analysis_dir: Path,
    datasets: Sequence[str],
) -> Dict[str, str]:
    support_path = analysis_dir / "search_10000_support_by_dataset.csv"
    candidates_path = analysis_dir / "search_10000_keyword_candidates.csv"
    if not support_path.exists() or not candidates_path.exists():
        raise FileNotFoundError(
            "run analyze_search_keyword_frequencies.py before search-dataset-sizes."
        )
    support: Dict[str, bool] = {}
    with support_path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            support[normalize_dataset_name(row["dataset"])] = _parse_bool(row["supports_10000_results"])
    exact_candidates: Dict[str, Tuple[int, str]] = {}
    with candidates_path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            dataset = normalize_dataset_name(row["dataset"])
            if not _parse_bool(row["exact_match"]):
                continue
            rank = int(row["rank"])
            current = exact_candidates.get(dataset)
            if current is None or (rank, row["keyword"]) < current:
                exact_candidates[dataset] = (rank, row["keyword"])

    selected: Dict[str, str] = {}
    for dataset in datasets:
        if not support.get(dataset, False):
            raise ValueError(f"{dataset} does not support a real 10,000-identifier query.")
        if dataset not in exact_candidates:
            raise ValueError(
                f"{dataset} has no exact 10,000-result keyword; stop for manual A/B/C semantic confirmation."
            )
        selected[dataset] = exact_candidates[dataset][1]
    return selected


def run_search_dataset_sizes(
    scheme_names: Iterable[str],
    dataset_names: Iterable[str],
    processed_dir: Path,
    security_parameter: int,
    b: int,
    B: int,
    fixed_result_size: int,
    repetitions: int,
    warmup_rounds: int,
    progress: bool,
    progress_update_every: int,
    output_dir: Path,
    analysis_dir: Path = Path("results_local/search_query_selection"),
    max_pairs: Optional[int] = None,
) -> Dict[str, object]:
    """Run Figure 6 only for datasets with an exact real 10,000-result query."""

    if fixed_result_size != 10_000:
        raise ValueError("search-dataset-sizes requires --fixed-result-size 10000.")
    datasets = normalize_dataset_names(dataset_names)
    selected_keywords = _load_exact_10000_queries(analysis_dir, datasets)
    _ensure_new_outputs(output_dir, DATASET_SIZE_OUTPUT_FILES)

    schemes = [name for name in scheme_names]
    timing_rows: List[Dict[str, object]] = []
    communication_rows: List[Dict[str, object]] = []
    correctness_rows: List[Dict[str, object]] = []
    query_rows: List[Dict[str, object]] = []
    dataset_sources: Dict[str, str] = {}

    for dataset in datasets:
        db_mapping, _raw_counts, pair_count, source_path = _load_search_dataset(
            dataset,
            processed_dir,
            progress,
            progress_update_every,
            max_pairs,
        )
        keyword = selected_keywords[dataset]
        if keyword not in db_mapping:
            raise ValueError(f"selected keyword {keyword!r} is absent from {dataset}.")
        actual_size = len(set(db_mapping[keyword]))
        if actual_size != fixed_result_size:
            raise ValueError(
                f"{dataset} keyword {keyword!r} has {actual_size} results, not {fixed_result_size}."
            )
        query_row = {
            "dataset": dataset,
            "keyword": keyword,
            "fixed_result_size": fixed_result_size,
            "full_actual_result_size": actual_size,
            "returned_result_size": actual_size,
            "top_k_applied": False,
        }
        dataset_timing, dataset_communication, dataset_correctness = _run_dataset_queries(
            dataset,
            pair_count,
            db_mapping,
            [query_row],
            schemes,
            security_parameter,
            b,
            B,
            repetitions,
            warmup_rounds,
            progress,
            progress_update_every,
        )
        timing_rows.extend(dataset_timing)
        communication_rows.extend(dataset_communication)
        correctness_rows.extend(dataset_correctness)
        query_rows.append({**query_row, "pair_count": pair_count})
        dataset_sources[dataset] = str(source_path)

    _write_csv(
        output_dir / "search_time_by_dataset_size.csv",
        timing_rows,
        (
            "dataset", "pair_count", "scheme", "keyword", "fixed_result_size",
            "full_actual_result_size", "returned_result_size", "top_k_applied",
            "mean_ms", "median_ms", "std_ms", "min_ms", "max_ms", "p95_ms",
            "repetitions", "warmup_rounds", "correctness_passed", "search_state_mutated",
            "state_restore_applied", "state_restored",
        ),
    )
    _write_csv(
        output_dir / "search_communication_by_dataset_size.csv",
        communication_rows,
        (
            "dataset", "pair_count", "scheme", "keyword", "fixed_result_size",
            "full_actual_result_size", "returned_result_size", "top_k_applied",
            "request_bytes", "response_bytes", "verification_bytes", "total_search_bytes",
            "communication_kb", "correctness_passed",
        ),
    )
    _write_csv(
        output_dir / "search_query_selection.csv",
        query_rows,
        (
            "dataset", "pair_count", "keyword", "fixed_result_size",
            "full_actual_result_size", "returned_result_size", "top_k_applied",
        ),
    )
    _write_csv(
        output_dir / "search_correctness.csv",
        correctness_rows,
        (
            "dataset", "scheme", "keyword", "expected_result_size", "actual_result_size",
            "processed_identifier_count", "returned_identifier_count",
            "missing_identifier_count", "unexpected_identifier_count", "duplicate_identifier_count",
            "identifier_set_equal", "correctness_passed",
        ),
    )
    _write_manifest(
        output_dir,
        "search-dataset-sizes",
        security_parameter,
        b,
        B,
        repetitions,
        warmup_rounds,
        dataset_sources,
        "exactly 10,000 distinct identifiers; no post-search truncation or result_size_hint",
        {
            "fixed_result_size": fixed_result_size,
            "top_k_applied": False,
            "analysis_dir": str(analysis_dir),
            "max_pairs_testing_limit": max_pairs,
        },
    )
    return {
        "datasets": datasets,
        "timing_record_count": len(timing_rows),
        "correctness_passed": all(_parse_bool(row["correctness_passed"]) for row in correctness_rows),
    }


def _controlled_keyword(result_size: int) -> str:
    return f"__search_result_{result_size}__"


def _ordered_scheme_subset(
    order: Sequence[str],
    selected_schemes: Sequence[str],
) -> List[str]:
    selected = set(selected_schemes)
    return [scheme for scheme in order if scheme in selected]


def _add_seconds(row: Dict[str, object]) -> Dict[str, object]:
    projected = dict(row)
    projected["mean_seconds"] = float(projected["mean_ms"]) / 1000
    projected["std_seconds"] = float(projected["std_ms"]) / 1000
    return projected


def run_search_db3_figures(
    scheme_names: Iterable[str],
    pairs_file: Path,
    dataset_name: str,
    security_parameter: int,
    b: int,
    B: int,
    repetitions: int,
    warmup_rounds: int,
    progress: bool,
    progress_update_every: int,
    output_dir: Path,
    fig5_result_sizes: Sequence[int] = FIG5_RESULT_SIZES,
    fig6_result_sizes: Sequence[int] = FIG6_RESULT_SIZES,
    expected_pair_count: int = 500_000,
) -> Dict[str, object]:
    """Measure both DB3 search figures with one index build per scheme."""

    dataset = normalize_dataset_name(dataset_name)
    if dataset != "DB3":
        raise ValueError("search-db3-figures requires --dataset DB3.")
    if expected_pair_count <= 0:
        raise ValueError("expected_pair_count must be positive.")
    if not fig5_result_sizes or not fig6_result_sizes:
        raise ValueError("both figure result-size lists must be non-empty.")
    if any(size <= 0 for size in (*fig5_result_sizes, *fig6_result_sizes)):
        raise ValueError("figure result sizes must be positive.")

    selected_schemes = [name for name in scheme_names]
    if len(set(selected_schemes)) != len(selected_schemes):
        raise ValueError("scheme_names must not contain duplicates.")
    available_schemes = get_available_schemes(include_unimplemented=True)
    unknown = [name for name in selected_schemes if name not in available_schemes]
    if unknown:
        raise KeyError(f"unknown or unavailable schemes: {unknown}")
    _ensure_new_outputs(output_dir, DB3_FIGURES_OUTPUT_FILES)

    db_mapping, raw_counts, pair_count, source_path = _load_search_pairs_file(
        dataset=dataset,
        source_path=pairs_file,
        expected_total=expected_pair_count,
        progress=progress,
        progress_update_every=progress_update_every,
    )
    if pair_count != expected_pair_count:
        raise ValueError(
            f"controlled DB3 contains {pair_count} pairs; expected {expected_pair_count}."
        )

    measurement_sizes = sorted(set(fig5_result_sizes) | set(fig6_result_sizes))
    query_rows: List[Dict[str, object]] = []
    for result_size in measurement_sizes:
        keyword = _controlled_keyword(result_size)
        if keyword not in db_mapping:
            raise ValueError(f"controlled DB3 is missing reserved keyword: {keyword}")
        distinct_count = len(set(db_mapping[keyword]))
        raw_count = raw_counts[keyword]
        if raw_count != result_size or distinct_count != result_size:
            raise ValueError(
                f"{keyword} has raw={raw_count}, distinct={distinct_count}, expected={result_size}."
            )
        query_rows.append(
            {
                "dataset": dataset,
                "keyword": keyword,
                "result_size": result_size,
                "target_result_size": result_size,
                "actual_result_size": distinct_count,
                "raw_pair_count": raw_count,
                "distinct_identifier_count": distinct_count,
                "used_by_fig5": result_size in fig5_result_sizes,
                "used_by_fig6": result_size in fig6_result_sizes,
            }
        )

    timing_rows, communication_rows, correctness_rows = _run_dataset_queries(
        dataset,
        pair_count,
        db_mapping,
        query_rows,
        selected_schemes,
        security_parameter,
        b,
        B,
        repetitions,
        warmup_rounds,
        progress,
        progress_update_every,
    )
    timing_by_key = {
        (str(row["scheme"]), int(row["result_size"])): row
        for row in timing_rows
    }
    communication_by_key = {
        (str(row["scheme"]), int(row["result_size"])): row
        for row in communication_rows
    }
    for row in timing_rows:
        row["measurement_id"] = (
            f"{dataset}|{row['scheme']}|{int(row['result_size'])}"
        )
    for row in communication_rows:
        row["measurement_id"] = (
            f"{dataset}|{row['scheme']}|{int(row['result_size'])}"
        )

    fig5_scheme_order = _ordered_scheme_subset(FIG5_SCHEME_ORDER, selected_schemes)
    fig6_scheme_order = _ordered_scheme_subset(FIG6_SCHEME_ORDER, selected_schemes)
    fig5_timing = [
        _add_seconds(timing_by_key[(scheme, size)])
        for size in fig5_result_sizes
        for scheme in fig5_scheme_order
    ]
    fig5_communication = [
        dict(communication_by_key[(scheme, size)])
        for size in fig5_result_sizes
        for scheme in fig5_scheme_order
    ]
    fig6_timing = [
        _add_seconds(timing_by_key[(scheme, size)])
        for scheme in fig6_scheme_order
        for size in fig6_result_sizes
    ]
    fig6_communication = [
        dict(communication_by_key[(scheme, size)])
        for scheme in fig6_scheme_order
        for size in fig6_result_sizes
    ]
    size_by_keyword = {
        _controlled_keyword(size): size for size in measurement_sizes
    }
    correctness_rows.sort(
        key=lambda row: (
            size_by_keyword[str(row["keyword"])],
            FIG5_SCHEME_ORDER.index(str(row["scheme"])),
        )
    )

    _write_csv(
        output_dir / "fig5_search_time_by_matched_documents.csv",
        fig5_timing,
        (
            "dataset", "pair_count", "scheme", "keyword", "target_result_size",
            "actual_result_size", "mean_ms", "mean_seconds", "median_ms", "std_ms",
            "std_seconds", "min_ms", "max_ms", "p95_ms", "repetitions",
            "warmup_rounds", "correctness_passed", "measurement_id",
            "search_state_mutated", "state_restore_applied", "state_restored",
        ),
    )
    _write_csv(
        output_dir / "fig5_search_communication_by_matched_documents.csv",
        fig5_communication,
        (
            "dataset", "pair_count", "scheme", "keyword", "target_result_size",
            "actual_result_size", "request_bytes", "response_bytes", "verification_bytes",
            "total_search_bytes", "communication_kb", "correctness_passed", "measurement_id",
        ),
    )
    _write_csv(
        output_dir / "fig6_search_time_grouped_bars.csv",
        fig6_timing,
        (
            "dataset", "pair_count", "scheme", "keyword", "result_size",
            "mean_ms", "mean_seconds", "median_ms", "std_ms", "std_seconds",
            "min_ms", "max_ms", "p95_ms", "repetitions", "warmup_rounds",
            "correctness_passed", "measurement_id", "search_state_mutated",
            "state_restore_applied", "state_restored",
        ),
    )
    _write_csv(
        output_dir / "fig6_search_communication_grouped_bars.csv",
        fig6_communication,
        (
            "dataset", "pair_count", "scheme", "keyword", "result_size",
            "request_bytes", "response_bytes", "verification_bytes", "total_search_bytes",
            "communication_kb", "correctness_passed", "measurement_id",
        ),
    )
    _write_csv(
        output_dir / "search_correctness.csv",
        correctness_rows,
        (
            "dataset", "scheme", "keyword", "expected_result_size", "actual_result_size",
            "processed_identifier_count", "returned_identifier_count",
            "missing_identifier_count", "unexpected_identifier_count", "duplicate_identifier_count",
            "identifier_set_equal", "correctness_passed",
        ),
    )
    _write_csv(
        output_dir / "search_query_selection.csv",
        query_rows,
        (
            "dataset", "keyword", "result_size", "raw_pair_count",
            "distinct_identifier_count", "used_by_fig5", "used_by_fig6",
        ),
    )
    shared_sizes = sorted(set(fig5_result_sizes) & set(fig6_result_sizes))
    _write_manifest(
        output_dir,
        "search-db3-figures",
        security_parameter,
        b,
        B,
        repetitions,
        warmup_rounds,
        {dataset: str(source_path)},
        "reserved controlled keywords with exact distinct-identifier counts",
        {
            "pair_count": pair_count,
            "fig5_result_sizes": list(fig5_result_sizes),
            "fig6_result_sizes": list(fig6_result_sizes),
            "measurement_result_sizes": measurement_sizes,
            "shared_result_sizes_measured_once": shared_sizes,
            "unique_search_measurements": len(selected_schemes) * len(measurement_sizes),
            "index_build_count": len(selected_schemes),
            "total_search_rounds": (
                len(selected_schemes)
                * len(measurement_sizes)
                * (warmup_rounds + repetitions)
            ),
            "completed_search_rounds": (
                len(selected_schemes)
                * len(measurement_sizes)
                * (warmup_rounds + repetitions)
            ),
            "fig5_caption": "Search time versus the number of matched documents.",
            "fig6_caption": "Search time under representative result-set sizes.",
            "overall_caption": "Keyword-search time comparison on DB3.",
            "fig5_scheme_order": fig5_scheme_order,
            "fig6_scheme_order": fig6_scheme_order,
        },
    )
    return {
        "dataset": dataset,
        "pair_count": pair_count,
        "scheme_count": len(selected_schemes),
        "index_build_count": len(selected_schemes),
        "unique_query_sizes": measurement_sizes,
        "unique_search_measurements": len(selected_schemes) * len(measurement_sizes),
        "shared_result_sizes_measured_once": shared_sizes,
        "total_search_rounds": (
            len(selected_schemes)
            * len(measurement_sizes)
            * (warmup_rounds + repetitions)
        ),
        "completed_search_rounds": (
            len(selected_schemes)
            * len(measurement_sizes)
            * (warmup_rounds + repetitions)
        ),
        "correctness_passed": all(
            _parse_bool(row["correctness_passed"]) for row in correctness_rows
        ),
    }
