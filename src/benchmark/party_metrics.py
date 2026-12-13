"""Party-level timing and communication metrics for E2EECS benchmarks."""

from __future__ import annotations

import time
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, DefaultDict, Dict, Iterator, List, Tuple

from src.common.serialization import byte_size


@dataclass(frozen=True)
class MessageRecord:
    """One measured protocol message."""

    module: str
    sender: str
    receiver: str
    message_name: str
    channel: str
    payload_bytes: int
    wire_bytes: int = 0
    round_trip_ms: float = 0.0
    network_wait_ns: int = 0


class MetricsCollector:
    """Accumulate active party computation time and protocol message sizes."""

    def __init__(self) -> None:
        self._elapsed_ns: DefaultDict[Tuple[str, str], int] = defaultdict(int)
        self._network_wait_ns: DefaultDict[str, int] = defaultdict(int)
        self._active_starts: Dict[Tuple[str, str], int] = {}
        self.messages: List[MessageRecord] = []

    def start_timer(self, module: str, party: str) -> None:
        """Start active computation timing for a module/party pair."""

        key = (module, party)
        if key in self._active_starts:
            raise RuntimeError(f"timer already started for module={module}, party={party}")
        self._active_starts[key] = time.perf_counter_ns()

    def stop_timer(self, module: str, party: str) -> int:
        """Stop active computation timing and return elapsed nanoseconds."""

        key = (module, party)
        started_at = self._active_starts.pop(key, None)
        if started_at is None:
            raise RuntimeError(f"timer was not started for module={module}, party={party}")
        elapsed_ns = time.perf_counter_ns() - started_at
        self._elapsed_ns[key] += elapsed_ns
        return elapsed_ns

    def add_elapsed_ns(self, module: str, party: str, elapsed_ns: int) -> None:
        """Add externally measured active computation time."""

        if elapsed_ns < 0:
            raise ValueError("elapsed_ns must be non-negative.")
        self._elapsed_ns[(module, party)] += elapsed_ns

    def add_network_wait_ns(self, module: str, network_wait_ns: int) -> None:
        """Add network waiting time for diagnostics only."""

        if network_wait_ns < 0:
            raise ValueError("network_wait_ns must be non-negative.")
        self._network_wait_ns[module] += network_wait_ns

    @contextmanager
    def timed(self, module: str, party: str) -> Iterator[None]:
        """Context manager for active computation timing."""

        self.start_timer(module, party)
        try:
            yield
        finally:
            self.stop_timer(module, party)

    def add_message(
        self,
        module: str,
        sender: str,
        receiver: str,
        message_name: str,
        payload: Any,
        channel: str = "normal",
        wire_bytes: int = 0,
        round_trip_ms: float = 0.0,
        network_wait_ns: int = 0,
    ) -> MessageRecord:
        """Record one serialized protocol message."""

        payload_bytes = byte_size(payload)

        record = MessageRecord(
            module=module,
            sender=sender,
            receiver=receiver,
            message_name=message_name,
            channel=channel,
            payload_bytes=payload_bytes,
            wire_bytes=wire_bytes,
            round_trip_ms=round_trip_ms,
            network_wait_ns=network_wait_ns,
        )
        self.messages.append(record)
        return record

    def accumulated_elapsed_ns(self, module: str, party: str) -> int:
        """Return accumulated active computation time in nanoseconds."""

        return self._elapsed_ns[(module, party)]

    def bytes_sent(self, module: str, party: str) -> int:
        """Return bytes sent by a party in one module."""

        return sum(record.payload_bytes for record in self.messages if record.module == module and record.sender == party)

    def bytes_received(self, module: str, party: str) -> int:
        """Return bytes received by a party in one module."""

        return sum(record.payload_bytes for record in self.messages if record.module == module and record.receiver == party)

    def bytes_sent_by_channel(self, module: str, party: str, channel: str) -> int:
        """Return bytes sent by a party over a named channel."""

        return sum(
            record.payload_bytes
            for record in self.messages
            if record.module == module and record.sender == party and record.channel == channel
        )

    def bytes_received_by_channel(self, module: str, party: str, channel: str) -> int:
        """Return bytes received by a party over a named channel."""

        return sum(
            record.payload_bytes
            for record in self.messages
            if record.module == module and record.receiver == party and record.channel == channel
        )

    def module_bytes(self, module: str) -> int:
        """Return total bytes for all messages in a module."""

        return sum(record.payload_bytes for record in self.messages if record.module == module)

    def channel_bytes(self, module: str, channel: str) -> int:
        """Return total bytes on a named channel for one module."""

        return sum(record.payload_bytes for record in self.messages if record.module == module and record.channel == channel)

    def network_wait_ns(self, module: str) -> int:
        """Return diagnostic network waiting time for one module."""

        return self._network_wait_ns[module]
