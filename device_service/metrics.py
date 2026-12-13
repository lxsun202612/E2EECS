"""Device-local timing helpers."""

from __future__ import annotations

import time
from contextlib import contextmanager
from typing import Iterator, List


class DeviceTimer:
    """Accumulate active Device computation time only."""

    def __init__(self) -> None:
        self.elapsed_ns = 0
        self._starts: List[int] = []

    @contextmanager
    def timed(self) -> Iterator[None]:
        """Measure one active computation segment."""

        self._starts.append(time.perf_counter_ns())
        try:
            yield
        finally:
            started_at = self._starts.pop()
            self.elapsed_ns += time.perf_counter_ns() - started_at
