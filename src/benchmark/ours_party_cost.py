"""Party-specific Ours/E2EECS costs with a real smartphone Device."""

from __future__ import annotations

import csv
import json
import os
import platform
import statistics
import subprocess
import sys
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, DefaultDict, Dict, Iterable, List, Optional, Sequence, Tuple

from src.benchmark.party_metrics import MetricsCollector
from src.benchmark.remote_device import RemoteDeviceClient, RemoteDeviceError
from src.common.crypto_primitives import (
    H,
    enc_decrypt,
    enc_encrypt,
    group_pow,
    h1_to_group,
    h2_to_key,
    h3_to_key,
    mac_tag,
    mac_verify,
    prf,
    random_bytes,
    random_invertible_scalar,
    random_scalar,
    scalar_inv,
    is_group_member,
    senc_decrypt,
    senc_encrypt,
    xor_bytes,
)
from src.common.parameters import E2EECSParameters, PARAMETER_INTERPRETATION, profile_metadata
from src.common.serialization import from_bytes
from src.entities.cloud_server import CloudServer
from src.entities.user import User
from src.phase1_account_registration import setup


MODULE_PARTIES: Dict[str, Tuple[str, ...]] = {
    "AccountRegister": ("User", "Server"),
    "PRFKeyRec": ("User", "Device"),
    "KeyGenerate": ("User", "Server"),
}

TARGET_OUTPUT_FILES = (
    "ours_party_cost_raw.csv",
    "ours_message_cost_raw.csv",
    "ours_user_computation_by_lambda.csv",
    "ours_user_communication_by_lambda.csv",
    "ours_server_device_computation_by_lambda.csv",
    "experiment_manifest.json",
    "failed_runs.csv",
)

DECLARED_EXPERIMENT_ENVIRONMENT = {
    "pc": {
        "role": "User and Cloud Server",
        "cpu": "Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz",
        "ram": "8 GB DDR4",
        "os": "Windows 11 Home China",
        "os_version": "25H2",
        "os_build": "26200.8655",
    },
    "device": {
        "manufacturer": "HONOR",
        "product": "HONOR 80",
        "model_number": "ANN-AN00",
        "soc": "Qualcomm Snapdragon 782G",
        "ram": "12 GB",
        "reported_system_build": "9.0.0.210 (CHNC00E210R2P5H2)",
        "runtime": "Android + Termux + Python",
        "power_policy": "plugged in, power-saving disabled, background applications closed",
    },
    "network_topology": {
        "phone_role": "HONOR 80 mobile hotspot",
        "pc_role": "Windows PC connected to the HONOR 80 hotspot",
        "device_service_bind": "0.0.0.0 on configurable port",
        "phone_address_policy": "PC obtains the phone gateway address from Windows ipconfig; no hard-coded phone IP.",
    },
}

ProgressCallback = Callable[[int, str, str, str, int], None]


@dataclass(frozen=True)
class PartyCostRawRecord:
    """One raw party-level benchmark row."""

    run_id: str
    timestamp: str
    security_parameter: int
    module: str
    party: str
    stage: str
    round_type: str
    repetition: int
    elapsed_ns: int
    elapsed_ms: float
    success: bool
    error: str
    bytes_sent: int
    bytes_received: int
    communication_bytes: int
    normal_channel_bytes: int
    sas_channel_bytes: int
    total_module_bytes: int
    network_wait_ns: int
    round_trip_ms: float


@dataclass(frozen=True)
class MessageCostRawRecord:
    """One raw logical protocol-message cost row."""

    run_id: str
    timestamp: str
    security_parameter: int
    module: str
    message_name: str
    sender: str
    receiver: str
    channel: str
    payload_bytes: int
    wire_bytes: int
    round_trip_ms: float
    repetition: int
    round_type: str
    network_wait_ns: int


@dataclass(frozen=True)
class FailedRunRecord:
    """One failed warmup or repetition."""

    run_id: str
    timestamp: str
    security_parameter: int
    round_type: str
    repetition: int
    module: str
    stage: str
    error: str


@dataclass
class OursPartyCostBenchmarkResult:
    """Complete raw benchmark result bundle."""

    party_records: List[PartyCostRawRecord]
    message_records: List[MessageCostRawRecord]
    failed_runs: List[FailedRunRecord]
    manifest: Dict[str, object]
    failed: bool = False


def parse_security_parameters(value: str) -> List[int]:
    """Parse a comma-separated security-parameter list."""

    parameters = [int(item.strip()) for item in value.split(",") if item.strip()]
    if not parameters:
        raise ValueError("at least one security parameter is required.")
    return parameters


def run_ours_party_cost_benchmark(
    device_url: str,
    security_parameters: Iterable[int] = (128, 256, 512),
    repetitions: int = 30,
    warmup_rounds: int = 5,
    device_timeout_seconds: float = 10.0,
    connection_type: str = "LAN/Wi-Fi",
    user_aid: str = "alice@example.com",
    password: str = "password123",
    progress_enabled: bool = False,
    progress_callback: Optional[ProgressCallback] = None,
) -> OursPartyCostBenchmarkResult:
    """Run party-specific benchmark repetitions against a real smartphone Device."""

    if repetitions <= 0:
        raise ValueError("repetitions must be positive.")
    if warmup_rounds < 0:
        raise ValueError("warmup_rounds must be non-negative.")

    security_parameter_list = list(security_parameters)
    client = RemoteDeviceClient(device_url, timeout_seconds=device_timeout_seconds)
    preflight = verify_remote_device_ready(client, user_aid=user_aid, password=password)
    manifest = _build_manifest(
        device_url=device_url,
        device_environment=preflight["device_environment"],
        preflight=preflight,
        security_parameters=security_parameter_list,
        repetitions=repetitions,
        warmup_rounds=warmup_rounds,
        connection_type=connection_type,
        progress_enabled=progress_enabled,
    )

    party_records: List[PartyCostRawRecord] = []
    message_records: List[MessageCostRawRecord] = []
    failed_runs: List[FailedRunRecord] = []
    failed = False

    for security_parameter in security_parameter_list:
        for round_type, round_count in (("warmup", warmup_rounds), ("repetition", repetitions)):
            for repetition in range(1, round_count + 1):
                run_id = str(uuid.uuid4())
                timestamp = _utc_now()
                try:
                    collector = _run_protocol_once(
                        client=client,
                        security_parameter=security_parameter,
                        run_id=run_id,
                        round_type=round_type,
                        repetition=repetition,
                        user_aid=user_aid,
                        password=password,
                        progress_callback=progress_callback,
                    )
                    party_records.extend(
                        _collector_to_party_records(
                            collector=collector,
                            run_id=run_id,
                            timestamp=timestamp,
                            security_parameter=security_parameter,
                            round_type=round_type,
                            repetition=repetition,
                        )
                    )
                    message_records.extend(
                        _collector_to_message_records(
                            collector=collector,
                            run_id=run_id,
                            timestamp=timestamp,
                            security_parameter=security_parameter,
                            round_type=round_type,
                            repetition=repetition,
                        )
                    )
                except Exception as exc:
                    failed = True
                    failed_runs.append(
                        FailedRunRecord(
                            run_id=run_id,
                            timestamp=timestamp,
                            security_parameter=security_parameter,
                            round_type=round_type,
                            repetition=repetition,
                            module="unknown",
                            stage="run",
                            error=str(exc),
                        )
                    )
                    manifest["completed"] = False
                    manifest["failure"] = str(exc)
                    return OursPartyCostBenchmarkResult(
                        party_records=party_records,
                        message_records=message_records,
                        failed_runs=failed_runs,
                        manifest=manifest,
                        failed=failed,
                    )

    manifest["completed"] = True
    return OursPartyCostBenchmarkResult(
        party_records=party_records,
        message_records=message_records,
        failed_runs=failed_runs,
        manifest=manifest,
        failed=failed,
    )


def verify_remote_device_ready(
    client: RemoteDeviceClient,
    user_aid: str = "alice@example.com",
    password: str = "password123",
) -> Dict[str, object]:
    """Run mandatory checks before formal benchmark repetitions."""

    health = client.health()
    environment = client.environment()
    if not environment.get("is_android", False):
        raise RemoteDeviceError(
            "Device service did not report Android. Stop here and provide a non-Android implementation plan."
        )

    collector = _run_protocol_once(
        client=client,
        security_parameter=128,
        run_id=str(uuid.uuid4()),
        round_type="preflight",
        repetition=0,
        user_aid=user_aid,
        password=password,
        progress_callback=None,
    )
    device_elapsed_ns = collector.accumulated_elapsed_ns("PRFKeyRec", "Device")
    if device_elapsed_ns <= 0:
        raise RemoteDeviceError("Device local timing was not returned by the smartphone service.")

    return {
        "health": health,
        "device_environment": environment,
        "access_check": "passed",
        "health_check": "passed",
        "environment_read": "passed",
        "prf_key_rec_consistency": "passed",
        "device_local_timing": "passed",
        "no_local_fallback": True,
        "preflight_device_elapsed_ns": device_elapsed_ns,
    }


def write_party_cost_outputs(result: OursPartyCostBenchmarkResult, output_dir: Path) -> Dict[str, Path]:
    """Write raw data, summaries, manifest, and optional failure rows."""

    _prepare_output_dir(output_dir)
    paths = {
        "raw": output_dir / "ours_party_cost_raw.csv",
        "messages": output_dir / "ours_message_cost_raw.csv",
        "user_computation": output_dir / "ours_user_computation_by_lambda.csv",
        "user_communication": output_dir / "ours_user_communication_by_lambda.csv",
        "server_device_computation": output_dir / "ours_server_device_computation_by_lambda.csv",
        "manifest": output_dir / "experiment_manifest.json",
    }
    if result.failed_runs:
        paths["failed_runs"] = output_dir / "failed_runs.csv"

    _write_csv(paths["raw"], [asdict(record) for record in result.party_records], _party_raw_fields())
    _write_csv(paths["messages"], [asdict(record) for record in result.message_records], _message_raw_fields())
    _write_csv(
        paths["user_computation"],
        _computation_summary(result.party_records, parties=("User",)),
        _summary_fields(),
    )
    _write_csv(
        paths["user_communication"],
        _communication_summary(result.party_records, party="User"),
        _communication_summary_fields(),
    )
    _write_csv(
        paths["server_device_computation"],
        _computation_summary(result.party_records, parties=("Server", "Device")),
        _summary_fields(),
    )
    if result.failed_runs:
        _write_csv(paths["failed_runs"], [asdict(record) for record in result.failed_runs], _failed_run_fields())

    manifest = dict(result.manifest)
    manifest["outputs"] = {name: str(path) for name, path in paths.items()}
    paths["manifest"].write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return paths


def _run_protocol_once(
    client: RemoteDeviceClient,
    security_parameter: int,
    run_id: str,
    round_type: str,
    repetition: int,
    user_aid: str,
    password: str,
    progress_callback: Optional[ProgressCallback],
) -> MetricsCollector:
    params = setup(security_parameter)
    user = User(user_aid, password)
    server = CloudServer()
    collector = MetricsCollector()

    _run_account_register(user, server, params, client, collector)
    _report_progress(progress_callback, security_parameter, "AccountRegister", round_type, repetition)

    _run_prf_key_recovery(user, params, client, collector, run_id)
    _report_progress(progress_callback, security_parameter, "PRFKeyRec", round_type, repetition)

    _run_key_generate(user, server, params, collector)
    _report_progress(progress_callback, security_parameter, "KeyGenerate", round_type, repetition)

    return collector


def _run_account_register(
    user: User,
    server: CloudServer,
    params: E2EECSParameters,
    client: RemoteDeviceClient,
    collector: MetricsCollector,
) -> None:
    module = "AccountRegister"

    with collector.timed(module, "User"):
        aid = user.state.aid
        password = user.state.password
        k = random_scalar(params)
        pw_hash = h1_to_group(aid, password, params=params)
        pw_hash_k = group_pow(pw_hash, k, params)
        k_hardened = h2_to_key(aid, password, pw_hash_k, params=params)
        k_kek = prf(k_hardened, "kek", params)
        k_mac = prf(k_hardened, "mac", params)
        master_key = random_bytes(params.key_length_bytes)
        n_mk = random_bytes(params.nonce_length_bytes)
        c_mk = senc_encrypt(
            key=k_kek,
            plaintext=master_key,
            nonce=n_mk,
            aad=(aid, "mk"),
            params=params,
        )
        registration_info = {
            "AID": aid,
            "Cmk": c_mk,
            "Nmk": n_mk,
            "Kmac": k_mac,
        }

    user.set_registration_keys(k_hardened, k_kek, k_mac, master_key)
    client.initialize_secret(aid, params.security_parameter, k, params=params)
    collector.add_message(module, "User", "Server", "RI", registration_info)

    with collector.timed(module, "Server"):
        received_ri = dict(registration_info)
        received_aid = received_ri["AID"]
        if not received_aid:
            raise ValueError("received AID must not be empty.")
        server.store_account_registration(
            received_aid,
            received_ri["Cmk"],
            received_ri["Nmk"],
            received_ri["Kmac"],
        )


def _run_prf_key_recovery(
    user: User,
    params: E2EECSParameters,
    client: RemoteDeviceClient,
    collector: MetricsCollector,
    run_id: str,
) -> None:
    module = "PRFKeyRec"
    session_id = f"{run_id}-prf"

    try:
        with collector.timed(module, "User"):
            aid = user.state.aid
            password = user.state.password
            expected_k_hardened = user.state.k_hardened
            r = random_invertible_scalar(params)
            base = h1_to_group(aid, password, params=params)
            pw_prime = group_pow(base, r, params)
            r_ct = random_bytes(params.sas_length_bytes)
            _require_sas_length("RCT", r_ct, params)
            s = random_bytes(params.key_length_bytes)
            commitment = H(pw_prime, r_ct, s, params=params)

        start_call = client.prf_key_rec_start(
            session_id=session_id,
            aid=aid,
            security_parameter=params.security_parameter,
            pw_prime=pw_prime,
            commitment=commitment,
        )
        collector.add_network_wait_ns(module, start_call.network_wait_ns)
        collector.add_elapsed_ns(module, "Device", start_call.device_elapsed_ns)
        r_dv = bytes.fromhex(str(start_call.result["RDV"]))
        _require_sas_length("RDV", r_dv, params)

        collector.add_message(
            module,
            "User",
            "Device",
            "PW_prime_Com",
            {"PW_prime": pw_prime, "Com": commitment},
            wire_bytes=start_call.request_body_bytes,
            round_trip_ms=start_call.round_trip_ms,
            network_wait_ns=start_call.network_wait_ns,
        )
        collector.add_message(
            module,
            "Device",
            "User",
            "RDV",
            {"RDV": r_dv},
            wire_bytes=start_call.response_body_bytes,
            round_trip_ms=start_call.round_trip_ms,
            network_wait_ns=start_call.network_wait_ns,
        )

        with collector.timed(module, "User"):
            sas_checksum = xor_bytes(r_ct, r_dv)
            _require_sas_length("SumCT", sas_checksum, params)

        open_call = client.prf_key_rec_open(
            session_id=session_id,
            r_ct=r_ct,
            s=s,
            expected_sas_length_bytes=params.sas_length_bytes,
        )
        collector.add_network_wait_ns(module, open_call.network_wait_ns)
        collector.add_elapsed_ns(module, "Device", open_call.device_elapsed_ns)

        rct_s_payload = {"RCT": r_ct, "s": s}
        collector.add_message(
            module,
            "User",
            "Device",
            "RCT_s",
            rct_s_payload,
            wire_bytes=open_call.request_body_bytes,
            round_trip_ms=open_call.round_trip_ms,
            network_wait_ns=open_call.network_wait_ns,
        )

        checksum_call = client.prf_key_rec_checksum(
            session_id=session_id,
            sas_checksum=sas_checksum,
            expected_sas_length_bytes=params.sas_length_bytes,
        )
        collector.add_network_wait_ns(module, checksum_call.network_wait_ns)
        collector.add_elapsed_ns(module, "Device", checksum_call.device_elapsed_ns)
        u_prime = int(str(checksum_call.result["U_prime"]))

        sum_payload = {"SumCT": sas_checksum}
        collector.add_message(
            module,
            "User",
            "Device",
            "SumCT",
            sum_payload,
            channel="sas",
            wire_bytes=checksum_call.request_body_bytes,
            round_trip_ms=checksum_call.round_trip_ms,
            network_wait_ns=checksum_call.network_wait_ns,
        )
        collector.add_message(
            module,
            "Device",
            "User",
            "U_prime",
            {"U_prime": u_prime},
            wire_bytes=checksum_call.response_body_bytes,
            round_trip_ms=checksum_call.round_trip_ms,
            network_wait_ns=checksum_call.network_wait_ns,
        )

        with collector.timed(module, "User"):
            if not is_group_member(u_prime, params):
                raise ValueError("invalid device group element")
            r_inv = scalar_inv(r, params)
            u_value = group_pow(u_prime, r_inv, params)
            k_hardened = h2_to_key(aid, password, u_value, params=params)
            if expected_k_hardened is not None and k_hardened != expected_k_hardened:
                raise ValueError("remote Device PRFKeyRec output does not match AccountRegister hardened password.")
            user.set_recovered_hardened_password(k_hardened)
    finally:
        try:
            client.reset_session(session_id)
        except RemoteDeviceError:
            pass


def _run_key_generate(
    user: User,
    server: CloudServer,
    params: E2EECSParameters,
    collector: MetricsCollector,
) -> None:
    module = "KeyGenerate"

    with collector.timed(module, "User"):
        aid = user.state.aid
        k_hardened = user.state.k_hardened
        if k_hardened is None:
            raise ValueError("k_hardened is missing; run PRFKeyRec or AccountRegister first.")
        k_kek = prf(k_hardened, "kek", params)
        k_mac = prf(k_hardened, "mac", params)
        k_verify = prf(k_hardened, "verify", params)

    collector.add_message(module, "User", "Server", "AID", {"AID": aid})

    with collector.timed(module, "Server"):
        reg = server.get_account_registration(aid)
        server_k_mac = reg["Kmac"]
        c_mk = reg["Cmk"]
        n_mk = reg["Nmk"]
        sid = server.state.sid

    collector.add_message(module, "Server", "User", "SID", {"SID": sid})

    with collector.timed(module, "User"):
        r1 = random_scalar(params)
        k1_public = group_pow(params.group_generator, r1, params)

    collector.add_message(module, "User", "Server", "K1", {"K1": k1_public})

    with collector.timed(module, "Server"):
        r2 = random_scalar(params)
        k2_public = group_pow(params.group_generator, r2, params)

    collector.add_message(module, "Server", "User", "K2", {"K2": k2_public})

    with collector.timed(module, "User"):
        st1 = (aid, sid, k1_public, k2_public)
        t1 = mac_tag(k_mac, st1, params)

    collector.add_message(module, "User", "Server", "T1", {"T1": t1})

    with collector.timed(module, "Server"):
        st2 = (sid, aid, k1_public, k2_public)
        t2 = mac_tag(server_k_mac, st2, params)
        if not mac_verify(server_k_mac, st1, t1, params):
            raise ValueError("server-side verification of user authenticator failed.")
        sk_server_group = group_pow(k1_public, r2, params)
        session_key_server = sk_server_group.to_bytes(params.group_element_length_bytes, "big")
        server.store_session_key(aid, session_key_server, server_k_mac)
        cmk_prime = enc_encrypt(
            key=h3_to_key(sk_server_group, params),
            plaintext_obj={"Cmk": c_mk, "Nmk": n_mk},
            params=params,
            aad=(aid, sid, "mk-return"),
        )

    collector.add_message(module, "Server", "User", "T2", {"T2": t2})
    collector.add_message(module, "Server", "User", "Cmk_prime", {"Cmk_prime": cmk_prime})

    with collector.timed(module, "User"):
        if not mac_verify(k_mac, st2, t2, params):
            raise ValueError("user-side verification of server authenticator failed.")
        sk_user_group = group_pow(k2_public, r1, params)
        if sk_user_group != sk_server_group:
            raise ValueError("session key agreement failed.")
        session_key_user = sk_user_group.to_bytes(params.group_element_length_bytes, "big")
        plaintext_bytes = enc_decrypt(
            key=h3_to_key(sk_user_group, params),
            ciphertext_obj=cmk_prime,
            params=params,
            aad=(aid, sid, "mk-return"),
        )
        payload = from_bytes(plaintext_bytes)
        c_mk_recovered = payload["Cmk"]
        n_mk_recovered = payload["Nmk"]
        master_key = senc_decrypt(
            key=k_kek,
            ciphertext=c_mk_recovered,
            nonce=n_mk_recovered,
            aad=(aid, "mk"),
            params=params,
        )
        user.set_key_generation_state(
            k_hardened=k_hardened,
            k_kek=k_kek,
            k_mac=k_mac,
            k_verify=k_verify,
            master_key=master_key,
            session_key=session_key_user,
            sid=sid,
        )


def _collector_to_party_records(
    collector: MetricsCollector,
    run_id: str,
    timestamp: str,
    security_parameter: int,
    round_type: str,
    repetition: int,
) -> List[PartyCostRawRecord]:
    records: List[PartyCostRawRecord] = []
    for module, parties in MODULE_PARTIES.items():
        total_module_bytes = collector.module_bytes(module)
        network_wait_ns = collector.network_wait_ns(module)
        for party in parties:
            elapsed_ns = collector.accumulated_elapsed_ns(module, party)
            bytes_sent = collector.bytes_sent(module, party)
            bytes_received = collector.bytes_received(module, party)
            normal_channel_bytes = collector.bytes_sent_by_channel(
                module, party, "normal"
            ) + collector.bytes_received_by_channel(module, party, "normal")
            sas_channel_bytes = collector.bytes_sent_by_channel(
                module, party, "sas"
            ) + collector.bytes_received_by_channel(module, party, "sas")
            records.append(
                PartyCostRawRecord(
                    run_id=run_id,
                    timestamp=timestamp,
                    security_parameter=security_parameter,
                    module=module,
                    party=party,
                    stage="module_total",
                    round_type=round_type,
                    repetition=repetition,
                    elapsed_ns=elapsed_ns,
                    elapsed_ms=elapsed_ns / 1_000_000,
                    success=True,
                    error="",
                    bytes_sent=bytes_sent,
                    bytes_received=bytes_received,
                    communication_bytes=bytes_sent + bytes_received,
                    normal_channel_bytes=normal_channel_bytes,
                    sas_channel_bytes=sas_channel_bytes,
                    total_module_bytes=total_module_bytes,
                    network_wait_ns=network_wait_ns,
                    round_trip_ms=network_wait_ns / 1_000_000,
                )
            )
    return records


def _collector_to_message_records(
    collector: MetricsCollector,
    run_id: str,
    timestamp: str,
    security_parameter: int,
    round_type: str,
    repetition: int,
) -> List[MessageCostRawRecord]:
    return [
        MessageCostRawRecord(
            run_id=run_id,
            timestamp=timestamp,
            security_parameter=security_parameter,
            module=message.module,
            message_name=message.message_name,
            sender=message.sender,
            receiver=message.receiver,
            channel=message.channel,
            payload_bytes=message.payload_bytes,
            wire_bytes=message.wire_bytes,
            round_trip_ms=message.round_trip_ms,
            repetition=repetition,
            round_type=round_type,
            network_wait_ns=message.network_wait_ns,
        )
        for message in collector.messages
    ]


def _report_progress(
    progress_callback: Optional[ProgressCallback],
    security_parameter: int,
    module: str,
    phase: str,
    round_index: int,
) -> None:
    if progress_callback is None:
        return
    progress_callback(security_parameter, module, "/".join(MODULE_PARTIES[module]), phase, round_index)


def _computation_summary(records: Sequence[PartyCostRawRecord], parties: Tuple[str, ...]) -> List[Dict[str, object]]:
    grouped: DefaultDict[Tuple[int, str, str], List[float]] = defaultdict(list)
    for record in records:
        if record.round_type == "repetition" and record.success and record.party in parties:
            grouped[(record.security_parameter, record.module, record.party)].append(record.elapsed_ms)

    rows: List[Dict[str, object]] = []
    for (security_parameter, module, party), values in sorted(grouped.items()):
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
            }
        )
    return rows


def _communication_summary(records: Sequence[PartyCostRawRecord], party: str) -> List[Dict[str, object]]:
    grouped: DefaultDict[Tuple[int, str], List[PartyCostRawRecord]] = defaultdict(list)
    for record in records:
        if record.round_type == "repetition" and record.success and record.party == party:
            grouped[(record.security_parameter, record.module)].append(record)

    rows: List[Dict[str, object]] = []
    for (security_parameter, module), group_records in sorted(grouped.items()):
        bytes_sent_mean = statistics.fmean(record.bytes_sent for record in group_records)
        bytes_received_mean = statistics.fmean(record.bytes_received for record in group_records)
        normal_channel_mean = statistics.fmean(record.normal_channel_bytes for record in group_records)
        sas_channel_mean = statistics.fmean(record.sas_channel_bytes for record in group_records)
        total_bytes_mean = statistics.fmean(record.communication_bytes for record in group_records)
        rows.append(
            {
                "security_parameter": security_parameter,
                "module": module,
                "bytes_sent": bytes_sent_mean,
                "bytes_received": bytes_received_mean,
                "normal_channel_bytes": normal_channel_mean,
                "sas_channel_bytes": sas_channel_mean,
                "total_bytes": total_bytes_mean,
                "communication_kb": total_bytes_mean / 1024,
                "repetitions": len(group_records),
            }
        )
    return rows


def _stats(values: Sequence[float]) -> Dict[str, float]:
    if not values:
        return {"mean": 0.0, "median": 0.0, "std": 0.0, "min": 0.0, "max": 0.0, "p95": 0.0, "repetitions": 0}
    return {
        "mean": statistics.fmean(values),
        "median": statistics.median(values),
        "std": statistics.stdev(values) if len(values) > 1 else 0.0,
        "min": min(values),
        "max": max(values),
        "p95": _percentile(values, 0.95),
        "repetitions": len(values),
    }


def _percentile(values: Sequence[float], percentile: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    position = (len(ordered) - 1) * percentile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return float(ordered[lower] + (ordered[upper] - ordered[lower]) * fraction)


def _prepare_output_dir(output_dir: Path) -> None:
    if not output_dir.exists():
        output_dir.mkdir(parents=True, exist_ok=True)
        return
    existing_outputs = [output_dir / filename for filename in TARGET_OUTPUT_FILES if (output_dir / filename).exists()]
    has_existing_content = any(output_dir.iterdir())
    if existing_outputs or has_existing_content:
        backup_dir = _backup_path(output_dir)
        output_dir.rename(backup_dir)
        output_dir.mkdir(parents=True, exist_ok=True)


def _backup_path(output_dir: Path) -> Path:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = output_dir.with_name(f"{output_dir.name}_backup_{timestamp}")
    candidate = base
    suffix = 1
    while candidate.exists():
        candidate = output_dir.with_name(f"{base.name}_{suffix}")
        suffix += 1
    return candidate


def _write_csv(path: Path, rows: Sequence[Dict[str, object]], fieldnames: Sequence[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _party_raw_fields() -> List[str]:
    return [
        "run_id",
        "timestamp",
        "security_parameter",
        "module",
        "party",
        "stage",
        "round_type",
        "repetition",
        "elapsed_ns",
        "elapsed_ms",
        "success",
        "error",
        "bytes_sent",
        "bytes_received",
        "communication_bytes",
        "normal_channel_bytes",
        "sas_channel_bytes",
        "total_module_bytes",
        "network_wait_ns",
        "round_trip_ms",
    ]


def _message_raw_fields() -> List[str]:
    return [
        "run_id",
        "timestamp",
        "security_parameter",
        "module",
        "message_name",
        "sender",
        "receiver",
        "channel",
        "payload_bytes",
        "wire_bytes",
        "round_trip_ms",
        "repetition",
        "round_type",
        "network_wait_ns",
    ]


def _summary_fields() -> List[str]:
    return [
        "security_parameter",
        "module",
        "party",
        "mean_ms",
        "median_ms",
        "std_ms",
        "min_ms",
        "max_ms",
        "p95_ms",
        "repetitions",
    ]


def _communication_summary_fields() -> List[str]:
    return [
        "security_parameter",
        "module",
        "bytes_sent",
        "bytes_received",
        "normal_channel_bytes",
        "sas_channel_bytes",
        "total_bytes",
        "communication_kb",
        "repetitions",
    ]


def _failed_run_fields() -> List[str]:
    return [
        "run_id",
        "timestamp",
        "security_parameter",
        "round_type",
        "repetition",
        "module",
        "stage",
        "error",
    ]


def _build_manifest(
    device_url: str,
    device_environment: Dict[str, object],
    preflight: Dict[str, object],
    security_parameters: Sequence[int],
    repetitions: int,
    warmup_rounds: int,
    connection_type: str,
    progress_enabled: bool,
) -> Dict[str, object]:
    return {
        "experiment_timestamp": _utc_now(),
        "git_commit_id": _git_commit_id(),
        "declared_experiment_environment": DECLARED_EXPERIMENT_ENVIRONMENT,
        "pc_environment": _pc_environment(),
        "device_url": device_url,
        "device_environment": device_environment,
        "connection_type": connection_type,
        "warmup_rounds": warmup_rounds,
        "repetitions": repetitions,
        "sas_capacity_bits": 32,
        "sas_value_bytes": 4,
        "parameter_interpretation": PARAMETER_INTERPRETATION,
        "security_parameter_profiles": [_parameter_profile(security_parameter) for security_parameter in security_parameters],
        "progress_enabled": progress_enabled,
        "logical_communication_accounting_method": "src.common.serialization.byte_size on logical protocol payloads; HTTP/TCP/IP/Wi-Fi overhead is excluded from main communication figures.",
        "wire_bytes_note": "wire_bytes records JSON HTTP body bytes as diagnostics only and is not used in paper communication figures.",
        "preflight": preflight,
        "local_device_fallback": False,
    }


def _parameter_profile(security_parameter: int) -> Dict[str, object]:
    params = setup(security_parameter)
    metadata = profile_metadata(params)
    metadata["identifier_length_bytes"] = params.identifier_length_bytes
    metadata["group_element_serialized_length_bytes"] = params.group_element_length_bytes
    return metadata


def _require_sas_length(name: str, value: bytes, params: E2EECSParameters) -> None:
    if len(value) != params.sas_length_bytes:
        raise ValueError(f"{name} length must be {params.sas_length_bytes} bytes, got {len(value)}.")


def _pc_environment() -> Dict[str, object]:
    return {
        "pc_cpu": platform.processor() or platform.machine(),
        "pc_ram": _total_ram(),
        "windows_version": platform.platform(),
        "python_version": sys.version.split()[0],
        "cryptographic_library_versions": _crypto_versions(),
    }


def _crypto_versions() -> Dict[str, str]:
    versions: Dict[str, str] = {}
    try:
        import cryptography

        versions["cryptography"] = cryptography.__version__
    except Exception:
        versions["cryptography"] = "unavailable"
    try:
        import Crypto

        versions["pycryptodome"] = getattr(Crypto, "__version__", "unknown")
    except Exception:
        versions["pycryptodome"] = "unavailable"
    return versions


def _total_ram() -> str:
    if os.name == "nt":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
            return str(status.ullTotalPhys)
        except Exception:
            return ""

    meminfo = Path("/proc/meminfo")
    try:
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                return " ".join(line.split()[1:])
    except OSError:
        return ""
    return ""


def _git_commit_id() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8", errors="replace",
            timeout=5,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return "unavailable"
    commit_id = result.stdout.strip()
    return commit_id or "unavailable"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
