"""Experiment configuration for comparable E2EECS benchmark figures."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List


@dataclass
class ExperimentConfig:
    """Shared benchmark configuration.

    security_parameters are used for Fig.13, Fig.14, and Fig.15.
    Dataset scales are used for Fig.10 and Fig.12.
    search_result_sizes are used for Fig.11.
    """

    security_parameters: List[int] = field(default_factory=lambda: [128, 256, 512])
    scheme_names: List[str] = field(
        default_factory=lambda: ["Guo2024", "Hexie2025", "Jianding2025", "Ours"]
    )
    dataset_statistics_path: Path = Path("data/processed/dataset_statistics.csv")
    output_dir: Path = Path("results")
    repetitions: int = 5
    warmup_rounds: int = 1
    search_result_sizes: List[int] = field(default_factory=lambda: [500, 1000, 1500, 2000, 2500])
