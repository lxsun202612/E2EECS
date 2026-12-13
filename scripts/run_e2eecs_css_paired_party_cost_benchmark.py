"""Run the formal same-process paired E2EECS-CSS party-cost benchmark."""

from __future__ import annotations

import argparse
import json
import os
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.benchmark.e2eecs_css_paired_party_cost import (  # noqa: E402
    FORMAL_MEASURED_PAIRS,
    FORMAL_SECURITY_PARAMETERS,
    FORMAL_WARMUP_PAIRS,
    MODULES,
    ProgressCallback,
    parse_security_parameters,
    preflight_real_device,
    run_paired_party_cost_benchmark,
    write_paired_party_cost_outputs,
)
from src.benchmark.remote_device import RemoteDeviceClient  # noqa: E402


@contextmanager
def exclusive_benchmark_lock(output_dir: Path):
    """Prevent two paired-v3 formal runners from using the same workstation concurrently."""

    lock_path = output_dir.parent / ".e2eecs_css_paired_formal_v3.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        handle = lock_path.open("x", encoding="utf-8")
    except FileExistsError as exc:
        raise RuntimeError(
            f"another paired-v3 benchmark lock exists: {lock_path}; verify no benchmark is running before removing a stale lock"
        ) from exc
    with handle:
        handle.write(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "started_at": datetime.now().isoformat(),
                    "output_dir": str(output_dir),
                },
                ensure_ascii=False,
            )
        )
    try:
        yield lock_path
    finally:
        if lock_path.exists():
            lock_path.unlink()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device-url", required=True, help="Base URL of the real HONOR 80 Device service.")
    parser.add_argument("--security-parameters", default="128,256,512")
    parser.add_argument("--warmup-pairs", type=int, default=FORMAL_WARMUP_PAIRS)
    parser.add_argument("--measured-pairs", type=int, default=FORMAL_MEASURED_PAIRS)
    parser.add_argument("--output-dir", type=Path, default=Path(r"results_local\e2eecs_css_paired_formal_v3"))
    parser.add_argument("--device-timeout-seconds", type=float, default=15.0)
    parser.add_argument("--connection-type", default="HONOR 80 hotspot / LAN-Wi-Fi")
    parser.add_argument("--user-aid", default="alice@example.com")
    parser.add_argument("--password", default="password123")
    parser.add_argument("--expected-device-manufacturer", default="HONOR")
    parser.add_argument("--expected-device-model", default="ANN-AN00")
    parser.add_argument("--progress", action="store_true")
    parser.add_argument(
        "--check-device-only",
        action="store_true",
        help="run health, environment, local-timing, identity, and three-profile checks without starting benchmark pairs",
    )
    return parser.parse_args()


def make_progress_callback(total_pairs: int) -> Optional[ProgressCallback]:
    try:
        from tqdm import tqdm
    except ImportError as exc:
        raise RuntimeError("tqdm is required for --progress") from exc

    progress_bar = tqdm(total=total_pairs, desc="E2EECS-CSS paired party cost", unit="pair")

    def callback(
        paired_id: int,
        security_parameter: int,
        module: str,
        round_type: str,
        round_index: int,
        pair_order: str,
    ) -> None:
        elapsed_seconds = progress_bar.format_dict.get("elapsed") or 0.0
        completed = progress_bar.n + 1
        average = elapsed_seconds / completed if completed else 0.0
        remaining = average * max(total_pairs - completed, 0)
        finish_at = (datetime.now() + timedelta(seconds=remaining)).strftime("%H:%M:%S")
        progress_bar.set_postfix(
            {
                "paired_id": paired_id,
                "lambda": security_parameter,
                "module": module,
                "round": f"{round_type}:{round_index}",
                "order": pair_order,
                "finish_at": finish_at,
            }
        )
        progress_bar.update(1)

    callback.progress_bar = progress_bar  # type: ignore[attr-defined]
    return callback


def main() -> None:
    args = parse_args()
    security_parameters = parse_security_parameters(args.security_parameters)
    client = RemoteDeviceClient(args.device_url, timeout_seconds=args.device_timeout_seconds)
    preflight = preflight_real_device(
        client,
        security_parameters,
        args.user_aid,
        args.password,
        expected_manufacturer=args.expected_device_manufacturer,
        expected_model=args.expected_device_model,
    )
    if args.check_device_only:
        print(json.dumps({"device_check": "passed", "preflight": preflight}, ensure_ascii=False, indent=2))
        return

    if tuple(security_parameters) != FORMAL_SECURITY_PARAMETERS:
        raise ValueError(f"formal run requires --security-parameters {','.join(map(str, FORMAL_SECURITY_PARAMETERS))}")
    total_pairs = len(security_parameters) * len(MODULES) * (args.warmup_pairs + args.measured_pairs)
    progress_callback = make_progress_callback(total_pairs) if args.progress else None
    try:
        with exclusive_benchmark_lock(args.output_dir):
            result = run_paired_party_cost_benchmark(
                client=client,
                preflight=preflight,
                security_parameters=security_parameters,
                warmup_pairs=args.warmup_pairs,
                measured_pairs=args.measured_pairs,
                user_aid=args.user_aid,
                password=args.password,
                device_url=args.device_url,
                connection_type=args.connection_type,
                progress_enabled=args.progress,
                progress_callback=progress_callback,
                formal_mode=True,
            )
            paths = write_paired_party_cost_outputs(result, args.output_dir)
    finally:
        progress_bar = getattr(progress_callback, "progress_bar", None)
        if progress_bar is not None:
            progress_bar.close()
    print(
        json.dumps(
            {
                "completed": result.manifest.get("completed"),
                "failed": result.failed,
                "failed_runs": result.failed_runs,
                "party_records": len(result.party_records),
                "correctness_records": len(result.correctness_records),
                "outputs": {name: str(path) for name, path in paths.items()},
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    if result.failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
