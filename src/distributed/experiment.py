"""Offline input inventory, or an explicitly requested physical experiment."""
import argparse
import hashlib
import json
import subprocess
import sys
import uuid
import zipfile
from urllib.parse import urlsplit
from pathlib import Path

from src.distributed.datasets import COUNTS
from src.distributed.environment import environment
from src.common.device_identity import device_source_sha256


ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "data/business_samples/ecb_reference_rates/2026-11-27/eurofxref-hist-90d.xml"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--run", action="store_true", help="start physical collection (default: inspect inputs only)")
    action.add_argument("--check-deployment",action="store_true",help="verify live roles without collecting performance data")
    action.add_argument("--bundle", type=Path, help="write a new code-only release zip and exit")
    parser.add_argument("--device-url")
    parser.add_argument("--file", type=Path, default=SAMPLE)
    args = parser.parse_args()
    if args.run or args.check_deployment:
        if not args.device_url:
            parser.error("physical operation requires --device-url")
        url = urlsplit(args.device_url)
        if url.scheme != "http" or url.hostname not in ("localhost","127.0.0.1","::1") or url.username or url.password:
            parser.error("use the loopback endpoint of the private phone tunnel")
    sample = args.file.resolve(strict=True)
    if not 0 < sample.stat().st_size <= 5*1024*1024:
        parser.error("business sample must be nonempty and <= 5 MiB")
    data = ROOT / "data/processed"
    controlled = data / "search_controlled/DB3_search_fig5_fig6_pairs.csv"
    reference = controlled.with_name("DB3_search_fig5_fig6_manifest.json")
    files = [sample, *(data / f"{db}_pairs.csv" for db in COUNTS), controlled, reference]
    inputs = {}
    for path in files:
        if not path.is_file():
            parser.error(f"Missing {path.name}. Run python scripts/restore_datasets.py first.")
        with path.open("rb") as stream:
            inputs[path.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if inputs[controlled.name] != json.loads(reference.read_text(encoding="utf-8-sig"))["controlled_csv_sha256"]:
        raise ValueError("controlled DB3 hash mismatch")
    identity = dict(src_sha256=environment()["src_sha256"], device_source_sha256=device_source_sha256(), inputs=inputs,
                    guo_forward="multi-point GGM, HMAC-SHA256/BLAKE2b, SHAKE256 pad v1",
                    sas_mode="manual", scope="insert-only DB1-DB4; fixed-index DB3 search")
    print(json.dumps(identity, indent=2), flush=True)
    if args.check_deployment:
        from src.benchmark.remote_device import RemoteDeviceClient
        from src.common.parameters import make_parameters
        from src.distributed.client import inspect_deployment
        phone = RemoteDeviceClient(args.device_url, manual_sas=True)
        phone.health()
        print(json.dumps(inspect_deployment(phone,make_parameters(128)),indent=2))
        return
    if args.bundle:
        sources = [p for name in ("src", "device_service", "tests")
                   for p in (ROOT / name).rglob("*.py")]
        sources.extend([ROOT / "requirements.txt", ROOT / "device_service/requirements.txt"])
        with zipfile.ZipFile(args.bundle, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(sources):
                archive.write(path, path.relative_to(ROOT).as_posix())
            archive.writestr("release_manifest.json", json.dumps(identity, indent=2))
        return
    if not args.run:
        return
    folder = ROOT / "results_local/physical_experiment" / uuid.uuid4().hex
    folder.mkdir(parents=True, exist_ok=False)
    state = dict(identity, completed=[], success=False)
    print(folder, flush=True)
    for name, options in [
        ("preflight", ["--file", str(sample)]),
        ("paired", ["--sas-mode", "manual"]),
        ("datasets", ["--datasets", *COUNTS, "--repetitions", "3", "--warmup", "1"]),
        ("search_series", ["--repetitions", "30", "--warmup", "5"]),
    ]:
        state["current"] = name
        manifest = folder / "manifest.json"
        manifest.write_text(json.dumps(state, indent=2), encoding="utf-8")
        subprocess.run([sys.executable, "-m", "src.distributed."+name, "--device-url",
                        args.device_url, "--output-root", str(folder/name), *options], cwd=ROOT, check=True)
        produced, = (folder/name).glob("*/source_manifest.json")
        record = json.loads(produced.read_text(encoding="utf-8"))
        if record["success"] is not True:
            raise RuntimeError(f"incomplete stage: {name}")
        if record["deployment"]["device"]["device_source_sha256"]!=identity["device_source_sha256"]:
            raise ValueError(f"phone code changed during collection: {name}")
        for role in ("pc","cloud"):
            if record["deployment"][role]["src_sha256"] != identity["src_sha256"]:
                raise ValueError(f"code changed during collection: {role}/{name}")
        if name=="preflight" and record["input_sha256"]!=inputs[sample.name]:
            raise ValueError("business sample changed during collection")
        if name=="preflight" and (record.get("byte_equal") is not True or
                record.get("fresh_channel_search") is not True or record.get("recovered_sha256")!=inputs[sample.name]):
            raise ValueError("missing fresh-session business recovery evidence")
        if name=="datasets" and record["input_sha256"]!={db:inputs[db+"_pairs.csv"] for db in COUNTS}:
            raise ValueError("dataset changed during collection")
        if name=="search_series" and record["source_sha256"]!=inputs[controlled.name]:
            raise ValueError("controlled input changed during collection")
        state["completed"].append(name)
    state.update(success=True, current=None)
    manifest.write_text(json.dumps(state, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
