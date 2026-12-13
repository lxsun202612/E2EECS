# E2EECS Benchmark

Command-line implementation and evaluation of end-to-end encrypted cloud storage with keyword search. This release contains protocol code, comparison implementations, test inputs and correctness tests. No web interface, plots, credentials, recorded measurements or past experiment runs are included.

See [comparison scope and reproduction notes](COMPARISON.md) before interpreting timings. These are independent implementations of selected workloads, not the authors' original systems.

## Quick start (Windows PowerShell)

Use Python 3.12 and Git. Run these commands from the repository root.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts/restore_datasets.py
.\.venv\Scripts\python.exe -m src.distributed.experiment
.\.venv\Scripts\python.exe scripts/run_ours_benchmark.py smoke
.\.venv\Scripts\python.exe scripts/run_comparison_benchmark.py smoke
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

On Linux use `python3.12 -m venv .venv` and substitute `.venv/bin/python`. The no-argument experiment command prints an offline input inventory. Smoke tests use synthetic fixtures. Integration tests use loopback HTTP and temporary subprocesses, not physical hardware.

For a small local index benchmark on DB1:

```powershell
.\.venv\Scripts\python.exe scripts/run_ours_benchmark.py index-build --datasets DB1 --max-pairs 5000 --repetitions 1 --warmup-rounds 0
```

## Input data

The processed [Enron email corpus](https://www.cs.cmu.edu/~enron/) is represented by keyword/identifier associations. The original mail directory is not included. Dataset metadata describes workload sizes, not benchmark results.

| Workload | Files | Keywords | Associations |
| --- | ---: | ---: | ---: |
| DB1 | 126 | 1,490 | 5,000 |
| DB2 | 1,241 | 7,626 | 50,000 |
| DB3 | 11,611 | 73,443 | 500,000 |
| DB4 | 110,024 | 648,304 | 5,000,000 |

- `data/processed/search_controlled/` is a separate DB3 variant with controlled result sizes, not a natural keyword distribution.
- The ECB exchange-rate XML snapshot is the default file-recovery fixture. Source information is in its adjacent manifest.
- `data/inputs.json` lists byte lengths, SHA-256 digests and ordered gzip parts. Do not edit the dataset files in a spreadsheet or change their line endings.
- The default restore verifies DB1–DB3, the controlled workload, metadata and the ECB sample, and restores DB4. Allow at least 300 MB of free space. Use `python scripts/restore_datasets.py --all` for the additional full Enron pair list, mapping and document keywords (allow 4 GB of free space). Use `--all --check` to verify all restored files without writing. Existing modified files are never silently replaced.
- Processed terms and file identifiers may contain personal information. Review the corpus and source terms before redistribution. No rights to third-party data are granted by this repository.

## Implementation map

| Path | Role |
| --- | --- |
| `src/common`, `src/entities` | Parameters, primitives, serialization and role state |
| `src/phase1_account_registration`, `src/phase2_key_generation` | Setup, account registration, PRF recovery and authenticated key generation |
| `src/phase3_data_encryption`, `src/phase4_data_retrieval` | File encryption, index construction, search and file decryption |
| `src/related_work` | CSS, Guo2024, Hexie2025, Jianding2025 and other comparison code |
| `src/benchmark`, `scripts` | Measurements, input preparation and validation |
| `src/distributed`, `device_service` | PC, SSH cloud worker and Android protocol service |

## Physical collection

Follow [deployment instructions](deployment/README.md) to deploy the same release to a dedicated cloud worker and Android device. The client uses SSH alias `e2eecs-cloud` and a private loopback tunnel for the phone. The physical experiment entry point requires manual SAS confirmation on the phone. Check the deployment before starting a full collection:

```powershell
.\.venv\Scripts\python.exe -m src.distributed.experiment --check-deployment --device-url http://127.0.0.1:8765
```

Only after preparing both peers and checking resource requirements, run `.\Run-Experiment.ps1` or `python -m src.distributed.experiment --run --device-url http://127.0.0.1:8765`. This executes preflight, paired measurements, dataset benchmarks and controlled searches. DB4 can require substantial memory, disk space and time. New raw measurements and run manifests stay under `results_local/physical_experiment/`. No plotting step runs.
