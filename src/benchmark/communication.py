"""Communication overhead measurement utilities for E2EECS benchmarks."""

from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
from time import perf_counter_ns
from typing import Any, Iterable

from src.common.serialization import byte_size


_active_clock = ContextVar("payload_accounting_clock", default=None)


@contextmanager
def accounting_clock():
    elapsed = [0]
    token = _active_clock.set(elapsed)
    try:
        yield elapsed
    finally:
        _active_clock.reset(token)


def _timed_size(operation, payload):
    clock = _active_clock.get()
    if clock is None:
        return operation(payload)
    start = perf_counter_ns()
    try:
        return operation(payload)
    finally:
        clock[0] += perf_counter_ns() - start


def measure_payload_bytes(payload: Any) -> int:
    """Measure one payload using the unified serialization method."""

    return _timed_size(byte_size, payload)


def bytes_to_kb(num_bytes: int) -> float:
    """Convert bytes to KiB."""

    return num_bytes / 1024


def sum_payloads_bytes(payloads: Iterable[Any]) -> int:
    """Sum serialized byte sizes for all payloads."""

    return _timed_size(lambda items: sum(byte_size(item) for item in items), payloads)


@dataclass(frozen=True)
class CommunicationRecord:
    """One communication measurement record."""

    scheme: str
    module: str
    direction: str
    payload_name: str
    bytes_size: int


def record_payload(
    scheme: str,
    module: str,
    direction: str,
    payload_name: str,
    payload: Any,
) -> CommunicationRecord:
    """Create a communication record for one protocol payload."""

    return CommunicationRecord(
        scheme=scheme,
        module=module,
        direction=direction,
        payload_name=payload_name,
        bytes_size=measure_payload_bytes(payload),
    )
