"""Basic Device entity state for E2EECS Phase 1 registration."""

from dataclasses import dataclass, field
from typing import Dict


@dataclass
class DeviceState:
    """Device-side storage for per-account secret k values."""

    stored_secret_k: Dict[str, int] = field(default_factory=dict)


class Device:
    """Local simulation of the E2EECS device for Phase 1."""

    def __init__(self):
        self.state = DeviceState()

    def store_secret(self, aid: str, k: int) -> None:
        """Store the secret k for one account identifier."""

        if not aid:
            raise ValueError("aid must not be empty.")
        if k <= 0:
            raise ValueError("k must be positive.")
        self.state.stored_secret_k[aid] = k

    def get_secret(self, aid: str) -> int:
        """Return the stored secret k for an account identifier."""

        if aid not in self.state.stored_secret_k:
            raise KeyError(f"no secret stored for aid: {aid}")
        return self.state.stored_secret_k[aid]
