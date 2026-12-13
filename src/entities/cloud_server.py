"""Basic CloudServer entity state for E2EECS local simulation."""

from dataclasses import dataclass, field
from typing import Any, Dict


@dataclass
class CloudServerState:
    """Server-side registries used across E2EECS phases."""

    sid: str
    account_registry: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    session_registry: Dict[str, Any] = field(default_factory=dict)
    ownership_table: Dict[str, Any] = field(default_factory=dict)
    file_key_registry: Dict[str, Any] = field(default_factory=dict)
    file_registry: Dict[str, Any] = field(default_factory=dict)
    encrypted_dictionary: Dict[str, Any] = field(default_factory=dict)
    encrypted_array: Dict[str, Any] = field(default_factory=dict)


class CloudServer:
    """Local simulation of the E2EECS cloud server."""

    def __init__(self, sid: str = "CS"):
        if not sid:
            raise ValueError("sid must not be empty.")
        self.state = CloudServerState(sid=sid)

    def store_account_registration(self, aid: str, c_mk: bytes, n_mk: bytes, k_mac: bytes) -> None:
        """Store AR[AID] = (Cmk, Nmk, Kmac)."""

        if not aid:
            raise ValueError("aid must not be empty.")
        self.state.account_registry[aid] = {
            "Cmk": c_mk,
            "Nmk": n_mk,
            "Kmac": k_mac,
        }

    def get_account_registration(self, aid: str) -> Dict[str, Any]:
        """Return the account registration record for an account identifier."""

        if aid not in self.state.account_registry:
            raise KeyError(f"no account registration stored for aid: {aid}")
        return self.state.account_registry[aid]

    def store_session_key(self, aid: str, session_key: bytes, k_mac: bytes) -> None:
        """Store a Phase 2 session record for one user and this server."""

        if not aid:
            raise ValueError("aid must not be empty.")
        key = (self.state.sid, aid)
        self.state.session_registry[key] = {
            "AID": aid,
            "SID": self.state.sid,
            "SK": session_key,
            "Kmac": k_mac,
        }

    def get_session_key(self, aid: str) -> Dict[str, Any]:
        """Return the Phase 2 session record for one user and this server."""

        key = (self.state.sid, aid)
        if key not in self.state.session_registry:
            raise KeyError(f"no session key stored for aid: {aid}")
        return self.state.session_registry[key]

    def store_uploaded_file(
        self,
        aid: str,
        sid: str,
        identifier: str,
        n_fk: bytes,
        n_f: bytes,
        c_fk: bytes,
        c_f: bytes,
    ) -> None:
        """Store Phase 3 encrypted file metadata and ciphertext records."""

        if identifier in self.state.ownership_table:
            raise ValueError(f"file identifier already exists: {identifier}")
        session_key = (sid, aid)
        if session_key not in self.state.session_registry:
            raise KeyError(f"no session registered for sid={sid}, aid={aid}")

        self.state.ownership_table[identifier] = {"AID": aid, "SID": sid}
        self.state.file_key_registry[(aid, identifier)] = {"Nfk": n_fk, "Cfk": c_fk}
        self.state.file_registry[identifier] = {"Nf": n_f, "Cf": c_f}

    def get_file_key_record(self, aid: str, identifier: str) -> Dict[str, Any]:
        """Return the encrypted file-key record for a user file."""

        key = (aid, identifier)
        if key not in self.state.file_key_registry:
            raise KeyError(f"no file key record stored for aid={aid}, identifier={identifier}")
        return self.state.file_key_registry[key]

    def get_file_record(self, identifier: str) -> Dict[str, Any]:
        """Return the encrypted file record for an identifier."""

        if identifier not in self.state.file_registry:
            raise KeyError(f"no file record stored for identifier: {identifier}")
        return self.state.file_registry[identifier]

    def store_encrypted_index(self, dictionary: Dict[str, Any], array: Dict[str, Any]) -> None:
        """Store the encrypted index dictionary D and array A."""

        self.state.encrypted_dictionary = dictionary
        self.state.encrypted_array = array

    def get_encrypted_index(self) -> Dict[str, Any]:
        """Return the encrypted index as {'D': D, 'A': A}."""

        return {
            "D": self.state.encrypted_dictionary,
            "A": self.state.encrypted_array,
        }

    def check_file_owner(self, aid: str, sid: str, identifier: str) -> bool:
        """Check whether a file belongs to the given user/server pair."""

        owner = self.state.ownership_table.get(identifier)
        if owner is None:
            return False
        return owner.get("AID") == aid and owner.get("SID") == sid

    def get_uploaded_file_payload(self, aid: str, sid: str, identifier: str) -> Dict[str, Any]:
        """Return encrypted file-key and file records after ownership check."""

        if not self.check_file_owner(aid, sid, identifier):
            raise ValueError(f"file does not belong to aid={aid}, sid={sid}: {identifier}")
        return {
            "file_key_record": self.get_file_key_record(aid, identifier),
            "file_record": self.get_file_record(identifier),
        }
