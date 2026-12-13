"""Distributed, cold-query DB1-DB4 deployment experiment."""
import argparse
import csv
import hashlib
import json
import platform
import uuid
from datetime import datetime, timezone
from pathlib import Path

from src.benchmark.ours_benchmark import load_pairs_csv_as_db_mapping
from src.benchmark.remote_device import RemoteDeviceClient
from src.common.parameters import make_parameters
from src.distributed.client import connect, inspect_deployment
from src.distributed.index_client import IndexClient
from src.distributed.environment import revision
from src.entities.user import User


COUNTS = {"DB1": 5000, "DB2": 50000, "DB3": 500000, "DB4": 5000000}
SCHEMES = ("Ours", "Guo2024", "Hexie2025", "Jianding2025")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--datasets", nargs="+", choices=COUNTS, required=True)
    parser.add_argument("--schemes", nargs="+", choices=SCHEMES, default=SCHEMES)
    parser.add_argument("--profile", type=int, choices=(128, 256, 512), default=128)
    parser.add_argument("--device-url", required=True)
    parser.add_argument("--repetitions", type=int, required=True)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--processed-dir", type=Path, default=Path("data/processed"))
    parser.add_argument("--output-root", type=Path, default=Path("results_local/distributed_datasets"))
    args = parser.parse_args()
    if len(set(args.datasets)) != len(args.datasets) or len(set(args.schemes)) != len(args.schemes):
        parser.error("duplicate dataset or scheme selection")
    if args.repetitions < 1 or args.warmup < 0:
        parser.error("invalid round count")
    phone = RemoteDeviceClient(args.device_url, timeout_seconds=120, manual_sas=True)
    params = make_parameters(args.profile)
    folder = args.output_root / uuid.uuid4().hex
    folder.mkdir(parents=True, exist_ok=False)
    manifest = dict(timestamp=datetime.now(timezone.utc).isoformat(), python=platform.python_version(),
                    git_head=revision(),
                    datasets=args.datasets, schemes=args.schemes, security_parameter=args.profile,
                    warmup=args.warmup, repetitions=args.repetitions, input_sha256={}, success=False,
                    instance_policy="one SSH channel and client per dataset and scheme",
                    query_policy="fresh insert-only index; most frequent keyword, lexical tie break")
    writer = None
    try:
        manifest["deployment"] = inspect_deployment(phone, params)
        with (folder / "data.csv").open("x", newline="", encoding="utf-8") as output:
            for dataset in args.datasets:
                path = args.processed_dir / (dataset + "_pairs.csv")
                with path.open("rb") as source:
                    manifest["input_sha256"][dataset] = hashlib.file_digest(source, "sha256").hexdigest()
                mapping = load_pairs_csv_as_db_mapping(path)
                count = sum(len(set(ids)) for ids in mapping.values())
                if count != COUNTS[dataset]:
                    raise ValueError(f"{dataset} contains {count} pairs")
                keyword = min(mapping, key=lambda w: (-len(mapping[w]), w))
                for scheme in args.schemes:
                    with connect(phone, params) as channel:
                        user = None
                        if scheme == "Ours":
                            user = User(uuid.uuid4().hex, uuid.uuid4().hex)
                            channel.register(user)
                            channel.recover(user)
                        index = IndexClient(scheme, channel, user)
                        for i in range(-args.warmup, args.repetitions):
                            channel.call("index_reset")
                            channel.events.clear()
                            build = index.build(mapping)
                            recovered, search = index.search(keyword)
                            if recovered != sorted(set(mapping[keyword])):
                                raise ValueError("remote search result mismatch")
                            row = dict(dataset=dataset, scheme=scheme, security_parameter=args.profile, pairs=count,
                                       round_type="warmup" if i < 0 else "measured", repetition=i+1 if i>=0 else i,
                                       result_count=len(recovered), **build, **search)
                            if writer is None:
                                writer = csv.DictWriter(output, fieldnames=list(row))
                                writer.writeheader()
                            writer.writerow(row)
                            output.flush()
        manifest["success"] = True
    except Exception as error:
        manifest["error_type"] = type(error).__name__
        raise
    finally:
        (folder / "source_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(folder)


if __name__ == "__main__":
    main()
