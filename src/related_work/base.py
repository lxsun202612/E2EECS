"""Unified interfaces for local searchable-encryption comparison.

These interfaces are for future local reproduction experiments under the same
timer, communication accounting, and processed datasets. They must not be used
to import static numbers reported by original papers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional


@dataclass
class SchemeOperationResult:
    """Result of one scheme operation in the comparison framework."""

    module: str
    elapsed_seconds: float
    communication_bytes: int
    extra: Dict[str, Any] = field(default_factory=dict)


class SearchableEncryptionScheme(ABC):
    """Abstract interface shared by Ours and future related-work schemes."""

    name: str

    @abstractmethod
    def setup(self, security_parameter: int) -> SchemeOperationResult:
        """Initialize public parameters and account state."""

    @abstractmethod
    def keygen(self) -> SchemeOperationResult:
        """Run key recovery and key generation."""

    @abstractmethod
    def encrypt_database(
        self,
        db_mapping: Dict[str, List[str]],
        b: int = 16,
        B: int = 64,
        progress_callback: Optional[Callable[[int], None]] = None,
        progress_update_every: int = 1000,
    ) -> SchemeOperationResult:
        """Encrypt a DB(w) mapping and build the encrypted index."""

    @abstractmethod
    def search(
        self,
        keyword: str,
        result_size_hint: Optional[int] = None,
    ) -> SchemeOperationResult:
        """Search one keyword and verify/decrypt returned results."""

    @abstractmethod
    def communication_summary(self) -> Dict[str, int]:
        """Return communication costs accumulated by module."""


# Backward-compatible data structures kept for older benchmark helpers.
@dataclass
class BenchmarkDataset:
    """Dataset scale metadata following the E2EECS n, m, N definitions."""

    name: str
    n_files: int
    n_keywords: int
    n_pairs: int
    documents_keywords_path: Optional[Path]
    db_mapping_path: Optional[Path]
    pairs_path: Optional[Path]


@dataclass
class BenchmarkResult:
    """Single benchmark measurement result for one scheme module."""

    scheme: str
    module: str
    dataset: str
    security_parameter: int
    elapsed_seconds: float
    communication_bytes: int
    extra: Dict[str, Any] = field(default_factory=dict)


class ComparableScheme(SearchableEncryptionScheme):
    """Compatibility alias for the previous related-work interface."""

    scheme_name: str

    def build_index(self, dataset: BenchmarkDataset) -> BenchmarkResult:
        raise NotImplementedError("build_index is replaced by encrypt_database in the comparison interface.")

    def token_gen(self, keyword: str) -> BenchmarkResult:
        raise NotImplementedError("token_gen is not part of the comparison interface.")

    def verify(self, keyword: str, result: Any) -> BenchmarkResult:
        raise NotImplementedError("verify is folded into search in the comparison interface.")

    def update(self, operation: str, identifier: str, keywords: Iterable[str]) -> BenchmarkResult:
        raise NotImplementedError("update is not implemented in the comparison interface.")

    def measure_communication(self, module: str, payload: Any) -> int:
        raise NotImplementedError("communication is measured by unified benchmark utilities.")
