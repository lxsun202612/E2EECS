"""Run party-specific Ours/E2EECS cost benchmarks."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.benchmark.ours_party_cost import (  # noqa: E402
    MODULE_PARTIES,
    ProgressCallback,
    parse_security_parameters,
    run_ours_party_cost_benchmark,
    write_party_cost_outputs,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Ours/E2EECS party-specific computation and communication benchmarks."
    )
    parser.add_argument("--device-url", required=True, help="Base URL of the real smartphone Device service.")
    parser.add_argument("--security-parameters", default="128,256,512")
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--warmup-rounds", type=int, default=5)
    parser.add_argument("--output-dir", default=r"results_local\ours_party_cost")
    parser.add_argument("--device-timeout-seconds", type=float, default=10.0)
    parser.add_argument("--connection-type", default="LAN/Wi-Fi")
    parser.add_argument("--user-aid", default="alice@example.com")
    parser.add_argument("--password", default="password123")
    parser.add_argument("--progress", action="store_true")
    return parser.parse_args()


def make_progress_callback(total_steps: int) -> Optional[ProgressCallback]:
    try:
        from tqdm import tqdm
    except ImportError as exc:
        raise RuntimeError("tqdm is required for --progress.") from exc

    progress_bar = tqdm(total=total_steps, desc="Ours party cost", unit="module")

    def callback(
        security_parameter: int,
        module: str,
        party: str,
        phase: str,
        round_index: int,
    ) -> None:
        elapsed_seconds = progress_bar.format_dict.get("elapsed") or 0.0
        completed_after_update = progress_bar.n + 1
        average_seconds = elapsed_seconds / completed_after_update if completed_after_update else 0.0
        remaining_seconds = average_seconds * max(total_steps - completed_after_update, 0)
        finish_at = (datetime.now() + timedelta(seconds=remaining_seconds)).strftime("%H:%M:%S")
        progress_bar.set_postfix(
            {
                "lambda": security_parameter,
                "module": module,
                "party": party,
                "round": f"{phase}:{round_index}",
                "finish_at": finish_at,
            }
        )
        progress_bar.update(1)

    callback.progress_bar = progress_bar  # type: ignore[attr-defined]
    return callback


def main() -> None:
    args = parse_args()
    security_parameters = parse_security_parameters(args.security_parameters)
    total_steps = len(security_parameters) * (args.warmup_rounds + args.repetitions) * len(MODULE_PARTIES)
    progress_callback = make_progress_callback(total_steps) if args.progress else None

    try:
        records = run_ours_party_cost_benchmark(
            device_url=args.device_url,
            security_parameters=security_parameters,
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
            device_timeout_seconds=args.device_timeout_seconds,
            connection_type=args.connection_type,
            user_aid=args.user_aid,
            password=args.password,
            progress_enabled=args.progress,
            progress_callback=progress_callback,
        )
    finally:
        progress_bar = getattr(progress_callback, "progress_bar", None)
        if progress_bar is not None:
            progress_bar.close()

    paths = write_party_cost_outputs(records, Path(args.output_dir))
    print(
        json.dumps(
            {
                "failed": records.failed,
                "party_records": len(records.party_records),
                "message_records": len(records.message_records),
                "failed_runs": len(records.failed_runs),
                "security_parameters": security_parameters,
                "repetitions": args.repetitions,
                "warmup_rounds": args.warmup_rounds,
                "outputs": {name: str(path) for name, path in paths.items()},
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )
    if records.failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
