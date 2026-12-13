"""Basic User entity state for E2EECS Phase 1 registration."""

from dataclasses import dataclass
from typing import Optional


@dataclass
class UserState:
    """Local user state needed by E2EECS Phase 1."""

    aid: str
    password: str
    k_hardened: Optional[bytes] = None
    k_kek: Optional[bytes] = None
    k_mac: Optional[bytes] = None
    k_verify: Optional[bytes] = None
    master_key: Optional[bytes] = None
    session_key: Optional[bytes] = None
    sid: Optional[str] = None


class User:
    """Local simulation of the E2EECS user for Phase 1."""

    def __init__(self, aid: str, password: str):
        if not aid:
            raise ValueError("aid must not be empty.")
        if not password:
            raise ValueError("password must not be empty.")
        self.state = UserState(aid=aid, password=password)

    def set_registration_keys(
        self,
        k_hardened: bytes,
        k_kek: bytes,
        k_mac: bytes,
        master_key: bytes,
    ) -> None:
        """Store registration-phase key state on the user."""

        self.state.k_hardened = k_hardened
        self.state.k_kek = k_kek
        self.state.k_mac = k_mac
        self.state.master_key = master_key

    def set_recovered_hardened_password(self, k_hardened: bytes) -> None:
        """Store a hardened password recovered by Phase 2 PRFKeyRec."""

        self.state.k_hardened = k_hardened

    def set_key_generation_state(
        self,
        k_hardened: bytes,
        k_kek: bytes,
        k_mac: bytes,
        k_verify: bytes,
        master_key: bytes,
        session_key: bytes,
        sid: str,
    ) -> None:
        """Store user-side state produced by Phase 2 KeyGenerate."""

        self.state.k_hardened = k_hardened
        self.state.k_kek = k_kek
        self.state.k_mac = k_mac
        self.state.k_verify = k_verify
        self.state.master_key = master_key
        self.state.session_key = session_key
        self.state.sid = sid
