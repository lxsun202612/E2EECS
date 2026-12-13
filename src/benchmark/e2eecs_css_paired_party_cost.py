"""Same-process paired party-cost benchmark for E2EECS and CSS."""

from __future__ import annotations

import csv
import json
import statistics
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, DefaultDict, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from src.benchmark.css_party_cost import _run_module_once as _run_css_module_once
from src.benchmark.ours_party_cost import (
    _git_commit_id,
    _pc_environment,
    _run_account_register,
    _run_key_generate,
    _run_prf_key_recovery,
    _stats,
    verify_remote_device_ready,
)
from src.benchmark.party_metrics import MetricsCollector
from src.benchmark.remote_device import RemoteDeviceClient, RemoteDeviceError
from src.common.crypto_primitives import random_scalar
from src.common.parameters import DEFAULT_SECURITY_PARAMETERS, profile_metadata
from src.entities.cloud_server import CloudServer
from src.entities.user import User
from src.phase1_account_registration import setup
from src.related_work.css import setup as css_setup


SCHEMES = ("E2EECS", "CSS")
MODULES = ("AccountRegister", "PRFKeyRec", "KeyGenerate")
FORMAL_SECURITY_PARAMETERS = (128, 256, 512)
FORMAL_WARMUP_PAIRS = 5
FORMAL_MEASURED_PAIRS = 30
TARGET_OUTPUT_FILES = (
    "experiment_manifest.json",
    "paired_party_cost_raw.csv",
    "paired_correctness.csv",
    "paired_user_computation_by_lambda.csv",
    "paired_server_computation_by_lambda.csv",
    "paired_device_computation_by_lambda.csv",
    "paired_difference_by_pair.csv",
)

ProgressCallback = Callable[[int, int, str, str, int, str], None]


E2_STAGE_NAMES: Mapping[Tuple[str, str], Tuple[str, ...]] = {
    ("AccountRegister", "User"): ("UserCryptoAndOutput",),
    ("AccountRegister", "Server"): ("ServerStore",),
    ("PRFKeyRec", "User"): ("UserPre", "UserSAS", "UserPost"),
    ("PRFKeyRec", "Device"): ("DeviceStart", "DeviceOpen", "DeviceChecksum"),
    ("KeyGenerate", "User"): ("UserDerive", "UserEphemeral", "UserAuthenticator", "UserFinalize"),
    ("KeyGenerate", "Server"): ("ServerLookup", "ServerEphemeral", "ServerVerifyAndRespond"),
}
E2_APPLICABILITY: Mapping[str, Mapping[str, bool]] = {
    "AccountRegister": {"User": True, "Device": False, "Server": True},
    "PRFKeyRec": {"User": True, "Device": True, "Server": False},
    "KeyGenerate": {"User": True, "Device": False, "Server": True},
}


@dataclass(frozen=True)
class PairedPartyCostRawRecord:
    run_id: str
    timestamp: str
    paired_id: int
    pair_order: str
    security_parameter: int
    scheme: str
    module: str
    party: str
    stage: str
    applicable: bool
    round_type: str
    round_index: int
    elapsed_ns: int
    elapsed_ms: float
    correctness_passed: bool


@dataclass(frozen=True)
class PairedCorrectnessRecord:
    run_id: str
    timestamp: str
    paired_id: int
    pair_order: str
    security_parameter: int
    scheme: str
    module: str
    round_type: str
    round_index: int
    correctness_passed: bool
    error: str


@dataclass
class PairedPartyCostBenchmarkResult:
    party_records: List[PairedPartyCostRawRecord]
    correctness_records: List[PairedCorrectnessRecord]
    manifest: Dict[str, object]
    failed: bool
    failed_runs: int


class SegmentedMetricsCollector(MetricsCollector):
    """Capture E2EECS timer segments without changing protocol functions."""

    def __init__(self) -> None:
        super().__init__()
        self._segment_counts: DefaultDict[Tuple[str, str], int] = defaultdict(int)
        self._segments: DefaultDict[Tuple[str, str], List[Tuple[str, int]]] = defaultdict(list)

    def stop_timer(self, module: str, party: str) -> int:
        elapsed_ns = super().stop_timer(module, party)
        self._record_segment(module, party, elapsed_ns)
        return elapsed_ns

    def add_elapsed_ns(self, module: str, party: str, elapsed_ns: int) -> None:
        super().add_elapsed_ns(module, party, elapsed_ns)
        self._record_segment(module, party, elapsed_ns)

    def segments(self, module: str, party: str) -> Sequence[Tuple[str, int]]:
        return tuple(self._segments[(module, party)])

    def _record_segment(self, module: str, party: str, elapsed_ns: int) -> None:
        key = (module, party)
        index = self._segment_counts[key]
        names = E2_STAGE_NAMES.get(key, ())
        stage = names[index] if index < len(names) else f"Segment{index + 1}"
        self._segments[key].append((stage, elapsed_ns))
        self._segment_counts[key] += 1


def parse_security_parameters(value: str) -> List[int]:
    parameters = [int(item.strip()) for item in value.split(",") if item.strip()]
    if not parameters:
        raise ValueError("at least one security parameter is required")
    if len(parameters) != len(set(parameters)):
        raise ValueError("security parameters must not contain duplicates")
    if any(item not in DEFAULT_SECURITY_PARAMETERS for item in parameters):
        raise ValueError("security parameters must be selected from 128, 256, 512")
    return parameters


def preflight_real_device(
    client: RemoteDeviceClient,
    security_parameters: Sequence[int],
    user_aid: str,
    password: str,
    expected_manufacturer: str = "HONOR",
    expected_model: str = "ANN-AN00",
) -> Dict[str, object]:
    """Verify the real phone, local timing, and all PC/phone profiles."""

    baseline = verify_remote_device_ready(client, user_aid=user_aid, password=password)
    environment = baseline["device_environment"]
    if not isinstance(environment, dict):
        raise RemoteDeviceError("Device environment payload is not an object")
    manufacturer = str(environment.get("phone_manufacturer", ""))
    model = str(environment.get("phone_model", ""))
    if expected_manufacturer.lower() not in manufacturer.lower():
        raise RemoteDeviceError(
            f"formal paired benchmark requires {expected_manufacturer}; Device reported {manufacturer!r}"
        )
    if expected_model.lower() not in model.lower():
        raise RemoteDeviceError(
            f"formal paired benchmark requires model {expected_model}; Device reported {model!r}"
        )

    profile_checks = []
    for security_parameter in security_parameters:
        params = setup(security_parameter)
        aid = f"paired-profile-check-{security_parameter}@example.invalid"
        response = client.initialize_secret(
            aid,
            security_parameter,
            random_scalar(params),
            params=params,
        )
        profile_checks.append(
            {
                "security_parameter": security_parameter,
                "profile_name": params.profile_name,
                "status": "passed",
                "device_elapsed_ns": response.device_elapsed_ns,
            }
        )
    return {
        **baseline,
        "expected_device_manufacturer": expected_manufacturer,
        "expected_device_model": expected_model,
        "device_identity_check": "passed",
        "security_profile_checks": profile_checks,
        "all_security_profiles_match": True,
    }


def run_paired_party_cost_benchmark(
    client: object,
    preflight: Mapping[str, object],
    security_parameters: Iterable[int] = FORMAL_SECURITY_PARAMETERS,
    warmup_pairs: int = FORMAL_WARMUP_PAIRS,
    measured_pairs: int = FORMAL_MEASURED_PAIRS,
    user_aid: str = "alice@example.com",
    password: str = "password123",
    device_url: str = "",
    connection_type: str = "LAN/Wi-Fi",
    progress_enabled: bool = False,
    progress_callback: Optional[ProgressCallback] = None,
    formal_mode: bool = True,
) -> PairedPartyCostBenchmarkResult:
    """Run alternating E2EECS/CSS pairs in one Python process."""

    parameters = tuple(security_parameters)
    if warmup_pairs < 0 or measured_pairs <= 0:
        raise ValueError("warmup_pairs must be non-negative and measured_pairs must be positive")
    if formal_mode:
        if client.__class__ is not RemoteDeviceClient:
            raise TypeError("formal paired benchmark requires the real RemoteDeviceClient; no local fallback is allowed")
        if parameters != FORMAL_SECURITY_PARAMETERS:
            raise ValueError(f"formal security parameters must be {FORMAL_SECURITY_PARAMETERS}")
        if (warmup_pairs, measured_pairs) != (FORMAL_WARMUP_PAIRS, FORMAL_MEASURED_PAIRS):
            raise ValueError(
                f"formal paired benchmark requires warmup_pairs={FORMAL_WARMUP_PAIRS} "
                f"and measured_pairs={FORMAL_MEASURED_PAIRS}"
            )
        if not preflight.get("all_security_profiles_match"):
            raise RemoteDeviceError("formal paired benchmark requires successful PC/phone profile checks")

    manifest = _build_manifest(
        parameters,
        warmup_pairs,
        measured_pairs,
        preflight,
        user_aid,
        device_url,
        connection_type,
        progress_enabled,
        formal_mode,
    )
    party_records: List[PairedPartyCostRawRecord] = []
    correctness_records: List[PairedCorrectnessRecord] = []
    paired_id = 0

    for security_parameter in parameters:
        for module in MODULES:
            for round_type, count in (("warmup", warmup_pairs), ("measurement", measured_pairs)):
                for round_index in range(1, count + 1):
                    paired_id += 1
                    order = SCHEMES if paired_id % 2 else tuple(reversed(SCHEMES))
                    pair_order = "->".join(order)
                    for scheme in order:
                        run_id = str(uuid.uuid4())
                        timestamp = _utc_now()
                        try:
                            if scheme == "E2EECS":
                                records = _run_e2eecs_module(
                                    client,
                                    security_parameter,
                                    module,
                                    run_id,
                                    timestamp,
                                    paired_id,
                                    pair_order,
                                    round_type,
                                    round_index,
                                    user_aid,
                                    password,
                                )
                            else:
                                records = _run_css_module(
                                    security_parameter,
                                    module,
                                    run_id,
                                    timestamp,
                                    paired_id,
                                    pair_order,
                                    round_type,
                                    round_index,
                                )
                            party_records.extend(records)
                            correctness_records.append(
                                PairedCorrectnessRecord(
                                    run_id,
                                    timestamp,
                                    paired_id,
                                    pair_order,
                                    security_parameter,
                                    scheme,
                                    module,
                                    round_type,
                                    round_index,
                                    True,
                                    "",
                                )
                            )
                        except Exception as exc:
                            correctness_records.append(
                                PairedCorrectnessRecord(
                                    run_id,
                                    timestamp,
                                    paired_id,
                                    pair_order,
                                    security_parameter,
                                    scheme,
                                    module,
                                    round_type,
                                    round_index,
                                    False,
                                    str(exc),
                                )
                            )
                            manifest.update(
                                {
                                    "completed": False,
                                    "failed": True,
                                    "failed_runs": 1,
                                    "failure": str(exc),
                                    "failed_paired_id": paired_id,
                                    "failed_scheme": scheme,
                                    "failed_module": module,
                                }
                            )
                            return PairedPartyCostBenchmarkResult(
                                party_records,
                                correctness_records,
                                manifest,
                                True,
                                1,
                            )
                    if progress_callback is not None:
                        progress_callback(
                            paired_id,
                            security_parameter,
                            module,
                            round_type,
                            round_index,
                            pair_order,
                        )

    manifest.update(
        {
            "completed": True,
            "failed": False,
            "failed_runs": 0,
            "consistency_check": "passed",
            "total_pairs": paired_id,
        }
    )
    return PairedPartyCostBenchmarkResult(
        party_records,
        correctness_records,
        manifest,
        False,
        0,
    )


def _run_e2eecs_module(
    client: object,
    security_parameter: int,
    module: str,
    run_id: str,
    timestamp: str,
    paired_id: int,
    pair_order: str,
    round_type: str,
    round_index: int,
    user_aid: str,
    password: str,
) -> List[PairedPartyCostRawRecord]:
    params = setup(security_parameter)
    user = User(user_aid, password)
    server = CloudServer()

    if module == "AccountRegister":
        collector = SegmentedMetricsCollector()
        _run_account_register(user, server, params, client, collector)
        server.get_account_registration(user_aid)
    elif module == "PRFKeyRec":
        prerequisite = SegmentedMetricsCollector()
        _run_account_register(user, server, params, client, prerequisite)
        collector = SegmentedMetricsCollector()
        _run_prf_key_recovery(user, params, client, collector, run_id)
        if user.state.k_hardened is None:
            raise RuntimeError("E2EECS PRFKeyRec did not recover the hardened password")
    elif module == "KeyGenerate":
        prerequisite = SegmentedMetricsCollector()
        _run_account_register(user, server, params, client, prerequisite)
        _run_prf_key_recovery(user, params, client, prerequisite, f"{run_id}-prerequisite")
        expected_master_key = user.state.master_key
        collector = SegmentedMetricsCollector()
        _run_key_generate(user, server, params, collector)
        if expected_master_key is None or user.state.master_key != expected_master_key:
            raise RuntimeError("E2EECS KeyGenerate did not recover the registered master key")
    else:
        raise ValueError(f"unsupported E2EECS module: {module}")

    rows: List[PairedPartyCostRawRecord] = []
    for party in ("User", "Device", "Server"):
        applicable = E2_APPLICABILITY[module][party]
        total = collector.accumulated_elapsed_ns(module, party) if applicable else 0
        rows.append(
            _raw_record(
                run_id,
                timestamp,
                paired_id,
                pair_order,
                security_parameter,
                "E2EECS",
                module,
                party,
                "ModuleTotal",
                applicable,
                round_type,
                round_index,
                total,
            )
        )
        if applicable:
            for stage, elapsed_ns in collector.segments(module, party):
                rows.append(
                    _raw_record(
                        run_id,
                        timestamp,
                        paired_id,
                        pair_order,
                        security_parameter,
                        "E2EECS",
                        module,
                        party,
                        stage,
                        True,
                        round_type,
                        round_index,
                        elapsed_ns,
                    )
                )
    return rows


def _run_css_module(
    security_parameter: int,
    module: str,
    run_id: str,
    timestamp: str,
    paired_id: int,
    pair_order: str,
    round_type: str,
    round_index: int,
) -> List[PairedPartyCostRawRecord]:
    result = _run_css_module_once(security_parameter, module)
    if not result.correctness_passed:
        raise RuntimeError(f"CSS {module} correctness check failed")
    rows = [
        _raw_record(
            run_id,
            timestamp,
            paired_id,
            pair_order,
            security_parameter,
            "CSS",
            module,
            "User",
            "ModuleTotal",
            True,
            round_type,
            round_index,
            result.user_elapsed_ns,
        ),
        _raw_record(
            run_id,
            timestamp,
            paired_id,
            pair_order,
            security_parameter,
            "CSS",
            module,
            "Server",
            "ModuleTotal",
            True,
            round_type,
            round_index,
            result.server_elapsed_ns,
        ),
    ]
    for stage, elapsed_ns in result.timing_segments:
        rows.append(
            _raw_record(
                run_id,
                timestamp,
                paired_id,
                pair_order,
                security_parameter,
                "CSS",
                module,
                "User" if stage.startswith("User") else "Server",
                stage,
                True,
                round_type,
                round_index,
                elapsed_ns,
            )
        )
    return rows


def _raw_record(
    run_id: str,
    timestamp: str,
    paired_id: int,
    pair_order: str,
    security_parameter: int,
    scheme: str,
    module: str,
    party: str,
    stage: str,
    applicable: bool,
    round_type: str,
    round_index: int,
    elapsed_ns: int,
) -> PairedPartyCostRawRecord:
    return PairedPartyCostRawRecord(
        run_id=run_id,
        timestamp=timestamp,
        paired_id=paired_id,
        pair_order=pair_order,
        security_parameter=security_parameter,
        scheme=scheme,
        module=module,
        party=party,
        stage=stage,
        applicable=applicable,
        round_type=round_type,
        round_index=round_index,
        elapsed_ns=elapsed_ns,
        elapsed_ms=elapsed_ns / 1_000_000,
        correctness_passed=True,
    )


def write_paired_party_cost_outputs(
    result: PairedPartyCostBenchmarkResult,
    output_dir: Path,
) -> Dict[str, Path]:
    """Write paired raw data and summaries without overwriting existing output."""

    _prepare_output_dir(output_dir)
    paths = {
        "manifest": output_dir / "experiment_manifest.json",
        "raw": output_dir / "paired_party_cost_raw.csv",
        "correctness": output_dir / "paired_correctness.csv",
        "user": output_dir / "paired_user_computation_by_lambda.csv",
        "server": output_dir / "paired_server_computation_by_lambda.csv",
        "device": output_dir / "paired_device_computation_by_lambda.csv",
        "differences": output_dir / "paired_difference_by_pair.csv",
    }
    _write_csv(paths["raw"], [asdict(row) for row in result.party_records], tuple(PairedPartyCostRawRecord.__dataclass_fields__))
    _write_csv(
        paths["correctness"],
        [asdict(row) for row in result.correctness_records],
        tuple(PairedCorrectnessRecord.__dataclass_fields__),
    )
    _write_csv(paths["user"], _summary_rows(result.party_records, "User"), _summary_fields())
    _write_csv(paths["server"], _summary_rows(result.party_records, "Server"), _summary_fields())
    _write_csv(paths["device"], _summary_rows(result.party_records, "Device"), _summary_fields())
    _write_csv(paths["differences"], _difference_rows(result.party_records), _difference_fields())
    manifest = dict(result.manifest)
    manifest["outputs"] = {name: str(path) for name, path in paths.items()}
    paths["manifest"].write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return paths


def _summary_rows(records: Sequence[PairedPartyCostRawRecord], party: str) -> List[Dict[str, object]]:
    grouped: DefaultDict[Tuple[str, int, str, bool], List[float]] = defaultdict(list)
    for row in records:
        if row.round_type == "measurement" and row.stage == "ModuleTotal" and row.party == party:
            grouped[(row.scheme, row.security_parameter, row.module, row.applicable)].append(row.elapsed_ms)
    result = []
    for (scheme, security_parameter, module, applicable), values in sorted(grouped.items()):
        stats = _stats(values)
        result.append(
            {
                "scheme": scheme,
                "security_parameter": security_parameter,
                "module": module,
                "party": party,
                "applicable": applicable,
                "mean_ms": stats["mean"],
                "median_ms": stats["median"],
                "std_ms": stats["std"],
                "min_ms": stats["min"],
                "max_ms": stats["max"],
                "p95_ms": stats["p95"],
                "measured_pairs": stats["repetitions"],
            }
        )
    return result


def _difference_rows(records: Sequence[PairedPartyCostRawRecord]) -> List[Dict[str, object]]:
    totals: Dict[Tuple[int, str, int, str, str], PairedPartyCostRawRecord] = {}
    pair_meta: Dict[Tuple[int, str, int], Tuple[str, str]] = {}
    for row in records:
        if row.round_type != "measurement" or row.stage != "ModuleTotal":
            continue
        totals[(row.paired_id, row.module, row.security_parameter, row.scheme, row.party)] = row
        pair_meta[(row.paired_id, row.module, row.security_parameter)] = (row.pair_order, row.round_type)

    output = []
    for paired_id, module, security_parameter in sorted(pair_meta):
        pair_order, round_type = pair_meta[(paired_id, module, security_parameter)]

        def value(scheme: str, party: str) -> float:
            row = totals.get((paired_id, module, security_parameter, scheme, party))
            return 0.0 if row is None else row.elapsed_ms

        e2_user = value("E2EECS", "User")
        e2_device = value("E2EECS", "Device")
        e2_server = value("E2EECS", "Server")
        css_user = value("CSS", "User")
        css_server = value("CSS", "Server")
        e2_user_domain = e2_user + e2_device
        output.append(
            {
                "paired_id": paired_id,
                "pair_order": pair_order,
                "security_parameter": security_parameter,
                "module": module,
                "round_type": round_type,
                "e2eecs_user_ms": e2_user,
                "e2eecs_device_ms": e2_device,
                "e2eecs_user_domain_ms": e2_user_domain,
                "e2eecs_server_ms": e2_server,
                "css_user_ms": css_user,
                "css_server_ms": css_server,
                "css_minus_e2eecs_user_ms": css_user - e2_user,
                "css_minus_e2eecs_user_domain_ms": css_user - e2_user_domain,
                "css_minus_e2eecs_server_ms": css_server - e2_server,
            }
        )
    return output


def paired_difference_statistics(values: Sequence[float]) -> Dict[str, float]:
    """Return paired statistics and a normal-approximation 95% CI."""

    stats = _stats(values)
    standard_error = stats["std"] / (len(values) ** 0.5) if len(values) > 1 else 0.0
    margin = 1.959963984540054 * standard_error
    return {
        **stats,
        "ci95_low": stats["mean"] - margin,
        "ci95_high": stats["mean"] + margin,
        "ci95_method": "paired mean +/- NormalDist(0.975) * sample_std / sqrt(n)",
    }


def _build_manifest(
    security_parameters: Sequence[int],
    warmup_pairs: int,
    measured_pairs: int,
    preflight: Mapping[str, object],
    user_aid: str,
    device_url: str,
    connection_type: str,
    progress_enabled: bool,
    formal_mode: bool,
) -> Dict[str, object]:
    return {
        "experiment": "same-process paired E2EECS-CSS pre-index party cost",
        "implementation_version": "paired_formal_css_paper_aligned_v4" if formal_mode else "paired_smoke_css_paper_aligned_v4",
        "experiment_timestamp": _utc_now(),
        "git_commit_id": _git_commit_id(),
        "python_process_scope": "one Python process for every alternating E2EECS/CSS pair",
        "pc_environment": _pc_environment(),
        "device_url": device_url,
        "device_environment": preflight.get("device_environment"),
        "device_preflight": dict(preflight),
        "connection_type": connection_type,
        "security_parameters": list(security_parameters),
        "security_parameter_profiles": [profile_metadata(setup(item)) for item in security_parameters],
        "css_protocol_instantiation": {
            "reference": "scheme CSS.pdf",
            "shared_black_primitives": ["h1", "h2", "F", "MAC", "SEnc/SDec"],
            "protocol_specific_blue_fields_only": True,
            "session_identifier_parameter": "sidl",
            "session_identifier_length_bytes": {
                str(item): css_setup(item).session_identifier_length_bytes for item in security_parameters
            },
            "session_identifier_independent_of_lambda": True,
        },
        "warmup_pairs": warmup_pairs,
        "measured_pairs": measured_pairs,
        "pair_order_rule": "odd paired_id: E2EECS->CSS; even paired_id: CSS->E2EECS",
        "module_order": list(MODULES),
        "state_isolation": "fresh User/Device-session/Server state per scheme, module, and pair",
        "prerequisite_timing": "AccountRegister before PRFKeyRec and AccountRegister+PRFKeyRec before KeyGenerate are outside the measured module collector",
        "timing_source": "time.perf_counter_ns on PC; smartphone-returned device_elapsed_ns on Device",
        "network_wait_excluded": True,
        "css_server_excluded_from_css_user": True,
        "e2eecs_user_domain_definition": "PRFKeyRec/User + PRFKeyRec/Device",
        "real_device_required": formal_mode,
        "local_device_fallback": False,
        "formal_mode": formal_mode,
        "progress_enabled": progress_enabled,
        "exclusive_runner_lock": "results_local/.e2eecs_css_paired_formal_v3.lock",
        "communication_measurement": "not repeated; paired-v3 paper preparation revalidates fairness-v2 deterministic normalized logical fields",
        "paired_ci95_method": "paired mean +/- NormalDist(0.975) * sample_std / sqrt(n)",
        "user_aid": user_aid,
        "completed": False,
        "failed": False,
        "failed_runs": 0,
    }


def _prepare_output_dir(output_dir: Path) -> None:
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(f"paired output directory is not empty; refusing to overwrite: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)


def _write_csv(path: Path, rows: Sequence[Mapping[str, object]], fields: Sequence[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _summary_fields() -> Tuple[str, ...]:
    return (
        "scheme",
        "security_parameter",
        "module",
        "party",
        "applicable",
        "mean_ms",
        "median_ms",
        "std_ms",
        "min_ms",
        "max_ms",
        "p95_ms",
        "measured_pairs",
    )


def _difference_fields() -> Tuple[str, ...]:
    return (
        "paired_id",
        "pair_order",
        "security_parameter",
        "module",
        "round_type",
        "e2eecs_user_ms",
        "e2eecs_device_ms",
        "e2eecs_user_domain_ms",
        "e2eecs_server_ms",
        "css_user_ms",
        "css_server_ms",
        "css_minus_e2eecs_user_ms",
        "css_minus_e2eecs_user_domain_ms",
        "css_minus_e2eecs_server_ms",
    )


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
