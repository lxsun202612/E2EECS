"""Party-level computation and communication benchmark for CSS."""

from __future__ import annotations

import csv
import json
import platform
import subprocess
import sys
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, DefaultDict, Dict, Iterable, List, Optional, Sequence, Tuple

from src.benchmark.ours_party_cost import _stats
from src.common.parameters import PARAMETER_INTERPRETATION, profile_metadata
from src.related_work.css import (
    CSSMessageRecord,
    CSSModuleResult,
    account_register,
    fresh_states,
    key_generate,
    prf_key_rec,
    setup,
)


MODULES = ("AccountRegister", "PRFKeyRec", "KeyGenerate")
PARTIES = ("User", "Server")
TARGET_OUTPUT_FILES = (
    "experiment_manifest.json",
    "css_party_cost_raw.csv",
    "css_message_cost_raw.csv",
    "css_user_computation_by_lambda.csv",
    "css_server_computation_by_lambda.csv",
    "css_communication_by_lambda.csv",
    "css_correctness.csv",
)
ProgressCallback = Callable[[int, str, str, int], None]


@dataclass(frozen=True)
class CSSPartyCostRawRecord:
    run_id: str
    timestamp: str
    security_parameter: int
    module: str
    party: str
    stage: str
    round_type: str
    round_index: int
    elapsed_ns: int
    elapsed_ms: float
    correctness_passed: bool
    success: bool
    error: str


@dataclass(frozen=True)
class CSSMessageCostRawRecord:
    run_id: str
    timestamp: str
    security_parameter: int
    module: str
    sender: str
    receiver: str
    message_name: str
    field_name: str
    field_bytes: int
    message_bytes: int
    direction: str
    channel: str
    round_type: str
    round_index: int


@dataclass(frozen=True)
class CSSCorrectnessRecord:
    run_id: str
    timestamp: str
    security_parameter: int
    module: str
    round_type: str
    round_index: int
    K_match: str
    Kmk_match: str
    correctness_passed: bool
    error: str


@dataclass
class CSSPartyCostBenchmarkResult:
    party_records: List[CSSPartyCostRawRecord]
    message_records: List[CSSMessageCostRawRecord]
    correctness_records: List[CSSCorrectnessRecord]
    manifest: Dict[str, object]
    failed: bool
    failed_runs: int


def parse_security_parameters(value: str) -> List[int]:
    values = [int(item.strip()) for item in value.split(",") if item.strip()]
    if not values:
        raise ValueError("at least one CSS security parameter is required.")
    if any(value not in (128, 256, 512) for value in values):
        raise ValueError("CSS security parameters must be selected from 128, 256, 512.")
    if len(values) != len(set(values)):
        raise ValueError("CSS security parameters must not contain duplicates.")
    return values


def _run_module_once(security_parameter: int, module: str) -> CSSModuleResult:
    pp = setup(security_parameter)
    user, server = fresh_states()
    if module == "AccountRegister":
        return account_register(user, server, pp)
    account_register(user, server, pp)
    if module == "PRFKeyRec":
        return prf_key_rec(user, server, pp)
    if module == "KeyGenerate":
        prf_key_rec(user, server, pp)
        return key_generate(user, server, pp)
    raise ValueError(f"unsupported CSS module: {module}")


def run_css_party_cost_benchmark(
    security_parameters: Iterable[int] = (128, 256, 512),
    repetitions: int = 30,
    warmup_rounds: int = 5,
    progress_enabled: bool = False,
    progress_callback: Optional[ProgressCallback] = None,
) -> CSSPartyCostBenchmarkResult:
    """Run CSS modules sequentially with clean state for every measured call."""

    if repetitions <= 0:
        raise ValueError("CSS repetitions must be positive.")
    if warmup_rounds < 0:
        raise ValueError("CSS warmup_rounds must be non-negative.")
    security_parameter_list = list(security_parameters)
    if not security_parameter_list:
        raise ValueError("CSS security_parameters must not be empty.")

    party_records: List[CSSPartyCostRawRecord] = []
    message_records: List[CSSMessageCostRawRecord] = []
    correctness_records: List[CSSCorrectnessRecord] = []
    failed_runs = 0
    manifest = _build_manifest(
        security_parameter_list,
        repetitions,
        warmup_rounds,
        progress_enabled,
    )

    for security_parameter in security_parameter_list:
        for round_type, count in (("warmup", warmup_rounds), ("repetition", repetitions)):
            for round_index in range(1, count + 1):
                for module in MODULES:
                    run_id = str(uuid.uuid4())
                    timestamp = _utc_now()
                    try:
                        result = _run_module_once(security_parameter, module)
                        if not result.correctness_passed:
                            raise RuntimeError(f"CSS {module} correctness check failed.")
                        party_records.extend(
                            _party_rows(
                                result,
                                run_id,
                                timestamp,
                                security_parameter,
                                round_type,
                                round_index,
                            )
                        )
                        message_records.extend(
                            _message_rows(
                                result.messages,
                                run_id,
                                timestamp,
                                security_parameter,
                                round_type,
                                round_index,
                            )
                        )
                        correctness_records.append(
                            _correctness_row(
                                result,
                                run_id,
                                timestamp,
                                security_parameter,
                                round_type,
                                round_index,
                            )
                        )
                    except Exception as exc:
                        failed_runs += 1
                        correctness_records.append(
                            CSSCorrectnessRecord(
                                run_id=run_id,
                                timestamp=timestamp,
                                security_parameter=security_parameter,
                                module=module,
                                round_type=round_type,
                                round_index=round_index,
                                K_match="not-evaluated",
                                Kmk_match="not-evaluated",
                                correctness_passed=False,
                                error=str(exc),
                            )
                        )
                        manifest.update(
                            {
                                "completed": False,
                                "failed": True,
                                "failed_runs": failed_runs,
                                "consistency_check": "failed",
                                "failure": str(exc),
                            }
                        )
                        return CSSPartyCostBenchmarkResult(
                            party_records,
                            message_records,
                            correctness_records,
                            manifest,
                            True,
                            failed_runs,
                        )
                    if progress_callback is not None:
                        progress_callback(security_parameter, module, round_type, round_index)

    manifest.update(
        {
            "completed": True,
            "failed": False,
            "failed_runs": 0,
            "consistency_check": "passed",
        }
    )
    return CSSPartyCostBenchmarkResult(
        party_records,
        message_records,
        correctness_records,
        manifest,
        False,
        0,
    )


def _party_rows(
    result: CSSModuleResult,
    run_id: str,
    timestamp: str,
    security_parameter: int,
    round_type: str,
    round_index: int,
) -> List[CSSPartyCostRawRecord]:
    rows = []
    for party, stage, elapsed_ns in (
        ("User", "UserTotal", result.user_elapsed_ns),
        ("Server", "Server", result.server_elapsed_ns),
    ):
        rows.append(
            CSSPartyCostRawRecord(
                run_id=run_id,
                timestamp=timestamp,
                security_parameter=security_parameter,
                module=result.module,
                party=party,
                stage=stage,
                round_type=round_type,
                round_index=round_index,
                elapsed_ns=elapsed_ns,
                elapsed_ms=elapsed_ns / 1_000_000,
                correctness_passed=result.correctness_passed,
                success=True,
                error="",
            )
        )
    for stage, elapsed_ns in result.timing_segments:
        if stage in {"UserTotal", "Server"}:
            continue
        rows.append(
            CSSPartyCostRawRecord(
                run_id=run_id,
                timestamp=timestamp,
                security_parameter=security_parameter,
                module=result.module,
                party="User" if stage.startswith("User") else "Server",
                stage=stage,
                round_type=round_type,
                round_index=round_index,
                elapsed_ns=elapsed_ns,
                elapsed_ms=elapsed_ns / 1_000_000,
                correctness_passed=result.correctness_passed,
                success=True,
                error="",
            )
        )
    return rows


def _message_rows(
    messages: Sequence[CSSMessageRecord],
    run_id: str,
    timestamp: str,
    security_parameter: int,
    round_type: str,
    round_index: int,
) -> List[CSSMessageCostRawRecord]:
    rows = []
    for message in messages:
        for field_name, field_bytes in message.fields:
            rows.append(
                CSSMessageCostRawRecord(
                    run_id=run_id,
                    timestamp=timestamp,
                    security_parameter=security_parameter,
                    module=message.module,
                    sender=message.sender,
                    receiver=message.receiver,
                    message_name=message.message_name,
                    field_name=field_name,
                    field_bytes=field_bytes,
                    message_bytes=message.message_bytes,
                    direction=message.direction,
                    channel=message.channel,
                    round_type=round_type,
                    round_index=round_index,
                )
            )
    return rows


def _correctness_row(
    result: CSSModuleResult,
    run_id: str,
    timestamp: str,
    security_parameter: int,
    round_type: str,
    round_index: int,
) -> CSSCorrectnessRecord:
    return CSSCorrectnessRecord(
        run_id=run_id,
        timestamp=timestamp,
        security_parameter=security_parameter,
        module=result.module,
        round_type=round_type,
        round_index=round_index,
        K_match="passed" if result.module == "PRFKeyRec" else "not-applicable",
        Kmk_match="passed" if result.module == "KeyGenerate" else "not-applicable",
        correctness_passed=result.correctness_passed,
        error="",
    )


def _computation_summary(
    records: Sequence[CSSPartyCostRawRecord],
    party: str,
    warmup_rounds: int,
) -> List[Dict[str, object]]:
    grouped: DefaultDict[Tuple[int, str], List[float]] = defaultdict(list)
    total_stage = "UserTotal" if party == "User" else "Server"
    for record in records:
        if (
            record.round_type == "repetition"
            and record.success
            and record.party == party
            and record.stage == total_stage
        ):
            grouped[(record.security_parameter, record.module)].append(record.elapsed_ms)
    rows = []
    for (security_parameter, module), values in sorted(grouped.items()):
        stats = _stats(values)
        rows.append(
            {
                "security_parameter": security_parameter,
                "module": module,
                "party": party,
                "mean_ms": stats["mean"],
                "median_ms": stats["median"],
                "std_ms": stats["std"],
                "min_ms": stats["min"],
                "max_ms": stats["max"],
                "p95_ms": stats["p95"],
                "repetitions": stats["repetitions"],
                "warmup_rounds": warmup_rounds,
            }
        )
    return rows


def _communication_summary(
    records: Sequence[CSSMessageCostRawRecord],
    repetitions: int,
) -> List[Dict[str, object]]:
    per_run: DefaultDict[Tuple[int, str, str], List[CSSMessageCostRawRecord]] = defaultdict(list)
    for record in records:
        if record.round_type == "repetition":
            per_run[(record.security_parameter, record.module, record.run_id)].append(record)
    grouped: DefaultDict[Tuple[int, str], List[Tuple[int, int, int]]] = defaultdict(list)
    for (security_parameter, module, _), group in per_run.items():
        sent = sum(record.field_bytes for record in group if record.sender == "User")
        received = sum(record.field_bytes for record in group if record.receiver == "User")
        total = sum(record.field_bytes for record in group)
        grouped[(security_parameter, module)].append((sent, received, total))
    rows = []
    for (security_parameter, module), values in sorted(grouped.items()):
        if len(values) != repetitions:
            raise ValueError(f"CSS communication repetitions differ for {security_parameter}/{module}.")
        sent = sum(item[0] for item in values) / len(values)
        received = sum(item[1] for item in values) / len(values)
        total = sum(item[2] for item in values) / len(values)
        rows.append(
            {
                "security_parameter": security_parameter,
                "module": module,
                "bytes_sent": sent,
                "bytes_received": received,
                "total_bytes": total,
                "communication_kb": total / 1024,
                "normal_channel_bytes": total,
                "sas_channel_bytes": 0,
                "repetitions": len(values),
            }
        )
    return rows


def write_css_party_cost_outputs(
    result: CSSPartyCostBenchmarkResult,
    output_dir: Path,
) -> Dict[str, Path]:
    """Write CSS raw data, summaries, correctness, and manifest."""

    _prepare_output_dir(output_dir)
    paths = {
        "manifest": output_dir / "experiment_manifest.json",
        "party_raw": output_dir / "css_party_cost_raw.csv",
        "message_raw": output_dir / "css_message_cost_raw.csv",
        "user_computation": output_dir / "css_user_computation_by_lambda.csv",
        "server_computation": output_dir / "css_server_computation_by_lambda.csv",
        "communication": output_dir / "css_communication_by_lambda.csv",
        "correctness": output_dir / "css_correctness.csv",
    }
    _write_csv(paths["party_raw"], [asdict(record) for record in result.party_records], _party_fields())
    _write_csv(paths["message_raw"], [asdict(record) for record in result.message_records], _message_fields())
    _write_csv(paths["correctness"], [asdict(record) for record in result.correctness_records], _correctness_fields())
    warmup_rounds = int(result.manifest["warmup_rounds"])
    repetitions = int(result.manifest["repetitions"])
    _write_csv(
        paths["user_computation"],
        _computation_summary(result.party_records, "User", warmup_rounds),
        _summary_fields(),
    )
    _write_csv(
        paths["server_computation"],
        _computation_summary(result.party_records, "Server", warmup_rounds),
        _summary_fields(),
    )
    _write_csv(
        paths["communication"],
        _communication_summary(result.message_records, repetitions),
        _communication_fields(),
    )
    manifest = dict(result.manifest)
    manifest["outputs"] = {name: str(path) for name, path in paths.items()}
    paths["manifest"].write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return paths


def _prepare_output_dir(output_dir: Path) -> None:
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(f"CSS output directory is not empty; refusing to overwrite: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)


def _write_csv(path: Path, rows: Sequence[Dict[str, object]], fields: Sequence[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _build_manifest(
    security_parameters: Sequence[int],
    repetitions: int,
    warmup_rounds: int,
    progress_enabled: bool,
) -> Dict[str, object]:
    profiles = []
    for security_parameter in security_parameters:
        params = setup(security_parameter).params
        metadata = profile_metadata(params)
        metadata.update(
            {
                "group_element_serialized_length_bytes": params.group_element_length_bytes,
                "exponent_serialized_length_bytes": (params.exponent_length_bits + 7) // 8,
                "aes_key_length_bytes": params.aes_key_length_bytes,
                "aes_nonce_length_bytes": params.aes_nonce_length_bytes,
                "aes_gcm_tag_length_bytes": params.aes_gcm_tag_length_bytes,
                "css_sas_channel_bytes": 0,
            }
        )
        profiles.append(metadata)
    return {
        "experiment": "CSS party computation and logical communication cost",
        "implementation_version": "fairness_v2",
        "common_hash_to_group": True,
        "registration_timer_aligned_to_e2eecs": True,
        "prf_user_excludes_server": True,
        "device_not_applicable": True,
        "security_profile_source": "src.common.parameters.make_parameters",
        "experiment_timestamp": _utc_now(),
        "git_commit_id": _git_commit_id(),
        "security_parameters": list(security_parameters),
        "security_parameter_profiles": profiles,
        "repetitions": repetitions,
        "warmup_rounds": warmup_rounds,
        "progress_enabled": progress_enabled,
        "parameter_interpretation": PARAMETER_INTERPRETATION,
        "setup_timed": False,
        "timing_source": "time.perf_counter_ns",
        "timing_boundary": {
            "AccountRegister": "User cryptographic computation and minimal request construction; long-term User state write, Server work, message accounting, and correctness checks are outside the User timer",
            "PRFKeyRec": "UserPre plus UserPost only; separate Server lookup, exponentiation, SID generation, session update, and response preparation",
            "KeyGenerate": "User PRF/MAC plus decrypt/save segments; separate Server lookup, MAC verification, SR update and response preparation",
        },
        "excluded_from_timing": [
            "imports", "CLI parsing", "Setup", "prerequisite modules", "communication accounting",
            "correctness comparison", "statistics", "CSV/manifest writing", "printing", "tqdm updates",
        ],
        "state_isolation": "fresh CSS user/server state per module per warmup/repetition",
        "statistics": {
            "mean": "statistics.fmean",
            "median": "statistics.median",
            "std": "statistics.stdev (sample standard deviation, n-1)",
            "p95": "linear interpolation at (n-1)*0.95 (Type-7)",
        },
        "std_method": "statistics.stdev (sample standard deviation, n-1)",
        "p95_method": "linear interpolation at (n-1)*0.95 (Type-7)",
        "byte_accounting_method": "sum of raw logical public protocol field byte lengths",
        "raw_timing_stages": {
            "PRFKeyRec": ["UserPre", "UserPost", "UserTotal", "Server"],
            "other_modules": ["UserTotal", "Server"],
        },
        "logical_communication_accounting_method": "sum of canonical raw public protocol field byte lengths; no JSON names, Python objects, HTTP/TCP/IP, local state, or implicit associated-data labels",
        "key_generate_routing": "T1 request uses the server's single active session context; AID and SID are not retransmitted or counted",
        "channels": ["normal"],
        "sas_channel_bytes": 0,
        "device_interactive_computation": False,
        "device_role": "not_applicable",
        "remote_device_called": False,
        "pc_environment": {
            "platform": platform.platform(),
            "python_version": sys.version.split()[0],
            "processor": platform.processor() or platform.machine(),
        },
    }


def _git_commit_id() -> str:
    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        encoding="utf-8", errors="replace",
        check=False,
    )
    return completed.stdout.strip() if completed.returncode == 0 else "unavailable"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _party_fields() -> Tuple[str, ...]:
    return tuple(CSSPartyCostRawRecord.__dataclass_fields__)


def _message_fields() -> Tuple[str, ...]:
    return tuple(CSSMessageCostRawRecord.__dataclass_fields__)


def _correctness_fields() -> Tuple[str, ...]:
    return tuple(CSSCorrectnessRecord.__dataclass_fields__)


def _summary_fields() -> Tuple[str, ...]:
    return (
        "security_parameter", "module", "party", "mean_ms", "median_ms", "std_ms",
        "min_ms", "max_ms", "p95_ms", "repetitions", "warmup_rounds",
    )


def _communication_fields() -> Tuple[str, ...]:
    return (
        "security_parameter", "module", "bytes_sent", "bytes_received", "total_bytes",
        "communication_kb", "normal_channel_bytes", "sas_channel_bytes", "repetitions",
    )
