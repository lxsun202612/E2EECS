"""Run CSS party-specific computation and logical communication benchmarks."""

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

from src.benchmark.css_party_cost import (  # noqa: E402
    MODULES,
    ProgressCallback,
    parse_security_parameters,
    run_css_party_cost_benchmark,
    write_css_party_cost_outputs,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-parameters", default="128,256,512")
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--warmup-rounds", type=int, default=5)
    parser.add_argument("--output-dir", type=Path, default=Path(r"results_local\css_party_cost_corrected"))
    parser.add_argument("--progress", action="store_true")
    return parser.parse_args()


def make_progress_callback(total_steps: int) -> Optional[ProgressCallback]:
    from tqdm import tqdm

    bar = tqdm(total=total_steps, desc="CSS party cost", unit="module")

    def callback(security_parameter: int, module: str, round_type: str, round_index: int) -> None:
        elapsed = bar.format_dict.get("elapsed") or 0.0
        completed = bar.n + 1
        remaining = elapsed / completed * max(total_steps - completed, 0) if completed else 0.0
        bar.set_postfix(
            {
                "lambda": security_parameter,
                "module": module,
                "round": f"{round_type}:{round_index}",
                "finish_at": (datetime.now() + timedelta(seconds=remaining)).strftime("%H:%M:%S"),
            }
        )
        bar.update(1)

    callback.progress_bar = bar  # type: ignore[attr-defined]
    return callback


def main() -> None:
    args = parse_args()
    security_parameters = parse_security_parameters(args.security_parameters)
    total_steps = len(security_parameters) * (args.warmup_rounds + args.repetitions) * len(MODULES)
    callback = make_progress_callback(total_steps) if args.progress else None
    try:
        result = run_css_party_cost_benchmark(
            security_parameters=security_parameters,
            repetitions=args.repetitions,
            warmup_rounds=args.warmup_rounds,
            progress_enabled=args.progress,
            progress_callback=callback,
        )
    finally:
        bar = getattr(callback, "progress_bar", None)
        if bar is not None:
            bar.close()
    paths = write_css_party_cost_outputs(result, args.output_dir)
    print(
        json.dumps(
            {
                "failed": result.failed,
                "failed_runs": result.failed_runs,
                "party_records": len(result.party_records),
                "message_field_records": len(result.message_records),
                "correctness_records": len(result.correctness_records),
                "security_parameters": security_parameters,
                "repetitions": args.repetitions,
                "warmup_rounds": args.warmup_rounds,
                "outputs": {name: str(path) for name, path in paths.items()},
            },
            indent=2,
            sort_keys=True,
        )
    )
    if result.failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
