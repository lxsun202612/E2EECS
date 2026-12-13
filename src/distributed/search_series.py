"""Controlled DB3 result-set experiment using the deployed server."""
import argparse
import csv
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from src.benchmark.ours_benchmark import load_pairs_csv_as_db_mapping
from src.benchmark.remote_device import RemoteDeviceClient
from src.benchmark.search_benchmark import _timing_statistics
from src.common.parameters import make_parameters
from src.distributed.client import connect, inspect_deployment
from src.distributed.datasets import SCHEMES
from src.distributed.index_client import IndexClient
from src.distributed.environment import revision
from src.distributed.paired import export
from src.entities.user import User


FIG5 = {500, 1000, 1500, 2000, 2500}
FIG6 = {10, 100, 1000, 2000, 4000, 6000, 8000, 10000}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device-url", required=True)
    parser.add_argument("--processed-dir", type=Path, default=Path("data/processed/search_controlled"))
    parser.add_argument("--schemes", nargs="+", choices=SCHEMES, default=SCHEMES)
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--guo-query", choices=("first", "repeat"), default="first",
                        help="Measure the first version or prime the version cache outside timing")
    parser.add_argument("--profile", type=int, choices=(128,256,512), default=128)
    parser.add_argument("--output-root", type=Path, default=Path("results_local/distributed_search"))
    args = parser.parse_args()
    if len(set(args.schemes)) != len(args.schemes):
        parser.error("duplicate scheme selection")
    if args.repetitions < 1 or args.warmup < 0:
        parser.error("invalid round count")
    source = args.processed_dir / "DB3_search_fig5_fig6_pairs.csv"
    reference = json.loads(source.with_name("DB3_search_fig5_fig6_manifest.json").read_text(encoding="utf-8-sig"))
    with source.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != reference["controlled_csv_sha256"]:
        raise ValueError("controlled DB3 checksum mismatch")
    mapping = load_pairs_csv_as_db_mapping(source)
    if sum(map(len,mapping.values())) != 500000:
        raise ValueError("expected 500000 pairs")
    sizes = sorted(FIG5 | FIG6)
    queries = {size: f"__search_result_{size}__" for size in sizes}
    expected = {size: sorted(set(mapping[word])) for size,word in queries.items()}
    if any(len(expected[size]) != size for size in sizes):
        raise ValueError("controlled result count mismatch")
    folder = args.output_root / uuid.uuid4().hex
    folder.mkdir(parents=True, exist_ok=False)
    manifest = dict(timestamp=datetime.now(timezone.utc).isoformat(), success=False, dataset="DB3", git_head=revision(),
                    source_sha256=digest, pair_count=500000, profile=args.profile, schemes=args.schemes,
                    repetitions=args.repetitions, warmup=args.warmup,
                    guo_query_path=args.guo_query,
                    time_basis="PC token and verification plus server search service; RTT reported separately")
    summaries = []
    try:
        phone = RemoteDeviceClient(args.device_url, timeout_seconds=120, manual_sas=True)
        manifest["deployment"] = inspect_deployment(phone, make_parameters(args.profile))
        writer = None
        with (folder / "search_raw.csv").open("x", newline="", encoding="utf-8-sig") as stream:
            for scheme in args.schemes:
                with connect(phone, make_parameters(args.profile)) as channel:
                    user = None
                    if scheme == "Ours":
                        user = User(uuid.uuid4().hex, uuid.uuid4().hex)
                        channel.register(user)
                        channel.recover(user)
                    index = IndexClient(scheme, channel, user)
                    index.build(mapping)
                    for size, keyword in queries.items():
                        measured = []
                        if scheme == "Guo2024" and args.guo_query == "repeat":
                            if index.search(keyword)[0] != expected[size]:
                                raise ValueError("incorrect Guo priming response")
                        for i in range(-args.warmup, args.repetitions):
                            if scheme == "Guo2024" and args.guo_query == "first":
                                # A v1 token never reads a previous cached result.
                                index.adapter.Dict[keyword]["v"] = 1
                            ids, metrics = index.search(keyword)
                            if ids != expected[size]:
                                raise ValueError(f"incorrect {scheme} response at {size}")
                            elapsed = metrics["client_search_ns"] + metrics["server_search_ns"]
                            path = args.guo_query if scheme == "Guo2024" else "fixed"
                            row = dict(dataset="DB3",scheme=scheme,result_size=size,keyword=keyword,query_path=path,
                                       repetition=i,round_type="warmup" if i<0 else "measured",
                                       elapsed_ns=elapsed,correctness_passed=True,**metrics)
                            if writer is None:
                                writer = csv.DictWriter(stream,fieldnames=list(row))
                                writer.writeheader()
                            writer.writerow(row)
                            if i >= 0:
                                measured.append(elapsed)
                        stream.flush()
                        summaries.append(dict(dataset="DB3",scheme=scheme,keyword=keyword,result_size=size,query_path=path,
                                              repetitions=len(measured),**_timing_statistics(measured)))
        export(folder / "fig5.csv", (dict(row,matched_documents=row["result_size"]) for row in summaries if row["result_size"] in FIG5))
        export(folder / "fig6.csv", (row for row in summaries if row["result_size"] in FIG6))
        manifest["success"] = True
    except Exception as error:
        manifest["error_type"] = type(error).__name__
        raise
    finally:
        (folder / "source_manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
        print(folder)


if __name__ == "__main__":
    main()
