"""Unified timing utilities for E2EECS benchmark measurements."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Optional


@dataclass(frozen=True)
class TimingResult:
    """Average timing result for repeated local measurements."""

    name: str
    elapsed_seconds: float
    repetitions: int
    warmup_rounds: int


@dataclass
class TimerContext:
    """Context manager result populated with elapsed_seconds on exit."""

    name: str
    elapsed_seconds: Optional[float] = None
    _started_at: Optional[float] = None

    def __enter__(self) -> "TimerContext":
        self._started_at = time.perf_counter()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self._started_at is None:
            raise RuntimeError("timer context was not started.")
        self.elapsed_seconds = time.perf_counter() - self._started_at


def measure_time(
    name: str,
    func: Callable[[], Any],
    repetitions: int = 5,
    warmup_rounds: int = 1,
) -> TimingResult:
    """Measure average execution time after warmup rounds."""

    if repetitions <= 0:
        raise ValueError("repetitions must be positive.")
    if warmup_rounds < 0:
        raise ValueError("warmup_rounds must be non-negative.")

    for _ in range(warmup_rounds):
        func()

    total_seconds = 0.0
    for _ in range(repetitions):
        started_at = time.perf_counter()
        func()
        total_seconds += time.perf_counter() - started_at

    return TimingResult(
        name=name,
        elapsed_seconds=total_seconds / repetitions,
        repetitions=repetitions,
        warmup_rounds=warmup_rounds,
    )


def timer_context(name: str) -> TimerContext:
    """Create a context manager for one-off block timing."""

    return TimerContext(name=name)
