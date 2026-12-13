"""Paired E2EECS and CSS participant measurements over the deployed channels."""
import argparse
import csv
import json
import platform
import random
import secrets
import uuid
from collections import defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, median, stdev

from src.benchmark.e2eecs_css_reaudit import (
    aggregate_communication_fields, communication_field_audit, validate_communication_fields,
)
from src.benchmark.remote_device import RemoteDeviceClient
from src.benchmark.search_benchmark import _percentile
from src.common.parameters import make_parameters
from src.distributed.client import connect, inspect_deployment
from src.distributed.environment import revision
from src.distributed.preflight import css_roundtrip
from src.entities.user import User


STAGES = {"AccountRegister": {"register", "css_register"},
          "PRFKeyRec": {"css_start"}, "KeyGenerate": {"begin", "finish", "css_finish"}}


def sample(channel, scheme, aid, password):
    if scheme == "CSS":
        css_roundtrip(channel, aid, password, channel.params.security_parameter)
    else:
        original = User(aid, password)
        channel.register(original)
        recovered = User(aid, password)
        channel.recover(recovered)
        if original.state.master_key != recovered.state.master_key:
            raise ValueError("E2EECS recovered master key mismatch")
    for module, actions in STAGES.items():
        yield module, "User", channel.metrics.accumulated_elapsed_ns(module, "User")
        exchanges = [event for event in channel.events if event["action"] in actions]
        expected = actions & ({"css_register", "css_start", "css_finish"} if scheme == "CSS"
                              else {"register", "begin", "finish"})
        if sorted(e["action"] for e in exchanges) != sorted(expected):
            raise ValueError(f"incomplete or duplicate cloud measurement: {scheme}/{module}")
        if exchanges:
            yield module, "Server", sum(e["server_compute_ns"] for e in exchanges)
        if scheme == "E2EECS" and module == "PRFKeyRec":
            duration = channel.metrics.accumulated_elapsed_ns(module, "Device")
            if duration <= 0:
                raise ValueError("missing device measurement")
            yield module, "Device", duration


def export(path, rows):
    rows = list(rows)
    with path.open("x", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device-url", required=True)
    parser.add_argument("--sas-mode", choices=("manual", "simulated"), default="manual")
    parser.add_argument("--profiles", nargs="+", type=int, choices=(128, 256, 512), default=[128, 256, 512])
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--pairs", type=int, default=30)
    parser.add_argument("--output-root", type=Path, default=Path("results_local/distributed_party"))
    args = parser.parse_args()
    if args.warmup < 0 or args.pairs < 1 or len(set(args.profiles)) != len(args.profiles):
        parser.error("expected unique profiles, non-negative warmup and at least one measured pair")
    folder = args.output_root / uuid.uuid4().hex
    folder.mkdir(parents=True, exist_ok=False)
    manual = args.sas_mode == "manual"
    phone = RemoteDeviceClient(args.device_url, timeout_seconds=120 if manual else 10, manual_sas=manual)
    manifest = dict(timestamp=datetime.now(timezone.utc).isoformat(), git_head=revision(),
                    profiles=args.profiles, warmup_pairs=args.warmup, measured_pairs=args.pairs,
                    windows_host=platform.platform(), python=platform.python_version(), success=False,
                    sas_mode=args.sas_mode, input_policy=dict(aid_utf8_bytes=17, password_utf8_bytes=32,
                                      same_inputs_within_pair=True),
                    cloud_exchange_scope="Serialized RPC bodies including envelope, excluding newline and SSH framing. Round trip includes server service.")
    groups = defaultdict(list)
    differences = []
    try:
        manifest["deployment"] = inspect_deployment(phone, make_parameters(args.profiles[0]))
        with (folder / "party_raw.csv").open("x", newline="", encoding="utf-8-sig") as stream, (folder / "cloud_exchanges.csv").open("x", newline="", encoding="utf-8-sig") as traces:
            trace = csv.writer(traces)
            trace.writerow(("security_parameter","round_type","pair","order","scheme","action","request_body_bytes","response_body_bytes","round_trip_ns","server_service_ns","server_compute_ns"))
            writer = csv.writer(stream)
            writer.writerow(("security_parameter","round_type","pair","order","scheme","module","party","elapsed_ns","elapsed_ms"))
            for profile in args.profiles:
                params = make_parameters(profile)
                for phase, count in (("warmup", args.warmup), ("measured", args.pairs)):
                    for pair in range(1, count + 1):
                        order = ("E2EECS", "CSS") if pair % 2 else ("CSS", "E2EECS")
                        aid, password = secrets.token_hex(9)[:17], uuid.uuid4().hex
                        values = {}
                        for position, scheme in enumerate(order, 1):
                            manifest["current"] = [profile, phase, pair, scheme]
                            with connect(phone, params) as channel:
                                try:
                                    for module, party, ns in sample(channel, scheme, aid, password):
                                        ms = ns / 1e6
                                        writer.writerow((profile,phase,pair,position,scheme,module,party,ns,ms))
                                        values[scheme,module,party] = ms
                                        if phase == "measured":
                                            groups[profile,scheme,module,party].append(ms)
                                finally:
                                    for e in channel.events:
                                        if e["party"] == "Cloud":
                                            trace.writerow((profile,phase,pair,position,scheme,e["action"],e["request_body_bytes"],e["response_body_bytes"],e["round_trip_ns"],e["server_service_ns"],e["server_compute_ns"]))
                                    traces.flush()
                                    stream.flush()
                        if phase == "measured":
                            for module in STAGES:
                                for domain in ("user_domain", "server"):
                                    party = "User" if domain == "user_domain" else "Server"
                                    ours = values.get(("E2EECS",module,party),0)
                                    if domain == "user_domain":
                                        ours += values.get(("E2EECS",module,"Device"),0)
                                    other = values.get(("CSS",module,party),0)
                                    differences.append(dict(security_parameter=profile,pair=pair,module=module,
                                                            domain=domain,e2eecs_ms=ours,css_ms=other,
                                                            css_minus_e2eecs_ms=other-ours))
        export(folder / "paired_differences.csv", differences)
        by_contrast = defaultdict(list)
        for row in differences:
            key = (row["security_parameter"], row["module"], row["domain"])
            by_contrast[key].append(row["css_minus_e2eecs_ms"])
        contrasts = []
        for (profile, module, domain), values in by_contrast.items():
            rng = random.Random(20261130)
            estimates = [mean(rng.choices(values, k=len(values))) for _ in range(5000)] if len(values)>1 else []
            contrasts.append(dict(security_parameter=profile,module=module,domain=domain,pairs=len(values),
                                  mean_difference_ms=mean(values),median_difference_ms=median(values),
                                  sample_std_ms=stdev(values) if len(values)>1 else None,
                                  ci95_low_ms=_percentile(estimates, .025) if estimates else None,
                                  ci95_high_ms=_percentile(estimates, .975) if estimates else None))
        export(folder / "paired_summary.csv", contrasts)
        manifest["difference_ci"] = "paired bootstrap percentile CI for mean, 5000 draws, seed 20261130"
        export(folder / "party_summary.csv",
               (dict(security_parameter=k[0],scheme=k[1],module=k[2],party=k[3],repetitions=len(v),
                     mean_ms=mean(v),median_ms=median(v),sample_std_ms=stdev(v) if len(v)>1 else None,
                     min_ms=min(v),max_ms=max(v),p95_ms=_percentile(v,.95)) for k,v in groups.items()))
        fields = communication_field_audit(aid=aid)
        validate_communication_fields(fields)
        export(folder / "communication_fields.csv", (asdict(f) for f in fields if f.security_parameter in args.profiles))
        export(folder / "communication.csv", (r for r in aggregate_communication_fields(fields)
                                                if r["security_parameter"] in args.profiles))
        manifest.pop("current")
        manifest["success"] = True
    except Exception as exc:
        manifest["error_type"] = type(exc).__name__
        raise
    finally:
        (folder / "source_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(folder)


if __name__ == "__main__":
    main()
