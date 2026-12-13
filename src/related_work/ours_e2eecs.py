"""Comparison adapter for the implemented local E2EECS scheme."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from src.benchmark.timer import measure_time
from src.entities.cloud_server import CloudServer
from src.entities.device import Device
from src.entities.user import User
from src.phase1_account_registration import account_register, setup as e2eecs_setup
from src.phase2_key_generation import key_generate, prf_key_recovery
from src.phase3_data_encryption import build_enc_index, file_upload
from src.phase4_data_retrieval import file_decrypt, keyword_search
from src.related_work.base import SchemeOperationResult, SearchableEncryptionScheme


class OursE2EECSScheme(SearchableEncryptionScheme):
    """Adapter that exposes E2EECS Phase 1-4 through the comparison interface."""

    name = "Ours"
    scheme_name = "Ours"

    def __init__(self, security_parameter: int = 128, b: int = 16, B: int = 64):
        self.security_parameter = security_parameter
        self.params = e2eecs_setup(security_parameter)
        self.user = User("alice@example.com", "password123")
        self.device = Device()
        self.server = CloudServer()
        self.b = b
        self.B = B
        self.last_db_mapping: Optional[Dict[str, List[str]]] = None
        self.communication_by_module: Dict[str, int] = {}
        self._uploaded_identifiers: set[str] = set()
        self._has_keygen = False

    def setup(self, security_parameter: int) -> SchemeOperationResult:
        """Run E2EECS Setup plus Phase 1 AccountRegister for comparison."""

        self.security_parameter = security_parameter
        output_holder: Dict[str, Any] = {}

        def _run() -> None:
            self.params = e2eecs_setup(security_parameter)
            self.user = User("alice@example.com", "password123")
            self.device = Device()
            self.server = CloudServer()
            self._uploaded_identifiers = set()
            self._has_keygen = False
            output_holder["account"] = account_register(self.user, self.device, self.server, self.params)

        timing = measure_time("Setup+AccountRegister", _run, repetitions=1, warmup_rounds=0)
        communication = output_holder["account"].communication_bytes
        self.communication_by_module["AccountRegister"] = communication
        return SchemeOperationResult(
            module="Setup+AccountRegister",
            elapsed_seconds=timing.elapsed_seconds,
            communication_bytes=communication,
            extra={"security_parameter": security_parameter},
        )

    def keygen(self) -> SchemeOperationResult:
        """Run E2EECS Phase 2 PRFKeyRec and KeyGenerate."""

        output_holder: Dict[str, Any] = {}

        def _run() -> None:
            output_holder["recovery"] = prf_key_recovery(self.user, self.device, self.params)
            output_holder["key"] = key_generate(self.user, self.server, self.params)

        timing = measure_time("PRFKeyRec+KeyGenerate", _run, repetitions=1, warmup_rounds=0)
        recovery_bytes = output_holder["recovery"].communication_bytes
        key_bytes = output_holder["key"].communication_bytes
        self.communication_by_module["PRFKeyRec"] = recovery_bytes
        self.communication_by_module["KeyGenerate"] = key_bytes
        self._has_keygen = True
        return SchemeOperationResult(
            module="PRFKeyRec+KeyGenerate",
            elapsed_seconds=timing.elapsed_seconds,
            communication_bytes=recovery_bytes + key_bytes,
            extra={},
        )

    def encrypt_database(
        self,
        db_mapping: Dict[str, List[str]],
        b: int = 16,
        B: int = 64,
        progress_callback: Optional[Callable[[int], None]] = None,
        progress_update_every: int = 1000,
    ) -> SchemeOperationResult:
        """Build the encrypted index only."""

        if not self._has_keygen:
            raise ValueError("keygen must be executed before encrypt_database.")

        index_output = build_enc_index(
            self.user,
            self.server,
            self.params,
            db_mapping,
            b=b,
            B=B,
            progress_callback=progress_callback,
            progress_update_every=progress_update_every,
        )
        self.last_db_mapping = db_mapping
        self.b = b
        self.B = B
        self.communication_by_module["BuildEncIndex"] = index_output.communication_bytes
        return SchemeOperationResult(
            module="BuildEncIndex",
            elapsed_seconds=0,
            communication_bytes=index_output.communication_bytes,
            extra={
                "number_of_keywords": index_output.number_of_keywords,
                "number_of_pairs": index_output.number_of_pairs,
                "number_of_array_blocks": index_output.number_of_array_blocks,
            },
        )

    def upload_synthetic_files_for_db(
        self,
        db_mapping: Dict[str, List[str]],
    ) -> SchemeOperationResult:
        """Upload one synthetic file for each identifier referenced by DB(w)."""

        if not self._has_keygen:
            raise ValueError("keygen must be executed before upload_synthetic_files_for_db.")

        communication_bytes = 0
        uploaded_count = 0
        identifiers = sorted({identifier for ids in db_mapping.values() for identifier in ids})
        for identifier in identifiers:
            if identifier in self._uploaded_identifiers:
                continue
            content = ("content-" + identifier).encode("utf-8")
            upload_output = file_upload(self.user, self.server, self.params, identifier, content)
            communication_bytes += upload_output.communication_bytes
            uploaded_count += 1
            self._uploaded_identifiers.add(identifier)

        self.communication_by_module["FileUpload"] = self.communication_by_module.get("FileUpload", 0) + communication_bytes
        return SchemeOperationResult(
            module="FileUpload",
            elapsed_seconds=0,
            communication_bytes=communication_bytes,
            extra={"number_of_uploaded_files": uploaded_count},
        )

    def search(self, keyword: str, result_size_hint: Optional[int] = None) -> SchemeOperationResult:
        """Run KeywordSearch and FileDecrypt for one keyword."""

        output_holder: Dict[str, Any] = {}

        def _run() -> None:
            search_output = keyword_search(self.user, self.server, self.params, keyword)
            decrypt_output = file_decrypt(self.user, self.params, search_output)
            output_holder["search"] = search_output
            output_holder["decrypt"] = decrypt_output

        timing = measure_time("KeywordSearch+FileDecrypt", _run, repetitions=1, warmup_rounds=0)
        search_output = output_holder["search"]
        decrypt_output = output_holder["decrypt"]
        self.communication_by_module["KeywordSearch"] = search_output.communication_bytes
        self.communication_by_module["FileDecrypt"] = 0
        return SchemeOperationResult(
            module="KeywordSearch+FileDecrypt",
            elapsed_seconds=timing.elapsed_seconds,
            communication_bytes=search_output.communication_bytes,
            extra={
                "result_count": len(search_output.result_identifiers),
                "verified": decrypt_output.verified,
                "result_size_hint": result_size_hint,
            },
        )

    def communication_summary(self) -> Dict[str, int]:
        """Return accumulated communication costs by module."""

        return dict(self.communication_by_module)
