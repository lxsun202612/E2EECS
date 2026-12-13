# Comparison scope and reproduction notes

These are independent benchmark implementations of selected protocols. They do
not establish implementation equivalence, reproduce every feature of each
paper, or confer the security guarantees of the original constructions.
Do not use these adapters to protect production data.

This release runs Python, not the C/GMP implementation with an 80-bit
parameter described in an earlier evaluation draft. Report the interpreter,
libraries, selected profile, hardware, deployment and commit actually used.
Do not treat legacy performance numbers as measurements of this release.

## Reference map

### CSS: registration and authentication

[Backendal et al., CRYPTO 2024, Fig. 8](https://eprint.iacr.org/2024/989.pdf).
[CSS adapter](src/related_work/css.py), [paired driver](src/distributed/paired.py).
The server holds the OPRF exponent. Check the blinded request, evaluation,
session identifier, ordered authentication transcript and wrapped master key.
Session identifiers are resampled on collisions within the active session
registry. This is not a persistent replay database. The harness divides
authentication into PRF recovery and key generation for cost attribution.
There is no CSS phone step. Storage, updates and sharing in Figs. 9-10 are
not CSS comparison workloads. Encoding and group profiles are project choices.

### Guo2024: base construction

[Guo et al., Algorithms 1-4](https://doi.org/10.1109/TDSC.2023.3262060).
[Adapter](src/related_work/guo2024.py), [puncturable PRF](src/related_work/punctured_prf.py).
The workload starts with insertions. A query scans the current version's
suffix and combines the prior result and XOR proof. Version 1 has no earlier
cache. The client checks cardinality and proof before advancing the version.
Single-term queries need no forward lookup. For conjunctions the candidate
term has minimum valid count; forward records are authenticated before filtering.
This is not a full deletion API or the extended construction. Hash blocks,
variable-length identifier encoding, constrained-key representation and padding
are implementation choices. Use fresh keys per independent build.

### Hexie2025 and Jianding2025: two constructions in one paper

[Zhu et al., Section IV, Algorithms 1-8](https://doi.org/10.1109/TDSC.2024.3521423).
[Hexie](src/related_work/hexie2025.py) builds inverted and forward chains.
Derive one key pair per keyword and one per document in a bulk build.
Sampling a uniform new state is equivalent to sampling its XOR difference
from the previous state. Search follows the inverted chain newest first.
Hexie does not supply Jianding's chain proof. Benchmark comparison against a
known answer is not cryptographic verification.

[Jianding](src/related_work/jianding2025.py) adds authenticated links;
check each ciphertext against the expected MAC and check the terminal value.
Neither adapter benchmarks the full dynamic lifecycle, compaction, or sharding.
The benchmark uses a local permutation instantiation (AES for a 16-byte state,
fixed-tweak XTS for wider states), shared serialization and single-term queries.
An unknown local keyword is not a verified empty server response.

### Chen2026: excluded from formal comparisons

[Chen et al., Algorithms 1-5](https://doi.org/10.1109/TIFS.2026.3681434).
[Experimental adapter](src/related_work/chen2026.py) implements a single-user,
insert-only bitmap workload. It uses encrypted queue entries carrying state,
modular aggregation, per-term XOR checks and local bitmap intersection.
It is not a reproduction of the multi-user authorization, revocation,
deletion or forward/backward privacy model. Do not report its timings as
multi-user VM-DSSE-FB results. It is not in the default or physical suite.

## What to measure

- [Dataset driver](src/distributed/datasets.py): compare fresh builds from
  identical pairs. Keep logical payload size, client build, upload, and
  storage costs separate. Serialized byte counts are not analytical bit counts.
- [Controlled DB3](src/distributed/search_series.py): use the same result sizes
  and verify exact identifiers. The search metric adds client token and
  result processing to server service time (including database access).
  Round trip is separate. This does not include retrieving or decrypting files.
- Guo defaults to `--guo-query first`: each trial replays a version-1 query
  on a fixed index without reading previous results. This does not flush OS or
  database caches. For `--guo-query repeat`, one untimed search primes the cache
  and versions then progress. Report these as distinct workloads; never pool them.
  The local fixed-state driver restores query state outside timing.
- Recollect affected builds, searches and communication measurements (especially
  Figs. 4-6) on a matching deployment before attributing results to this revision.
  Replay the CSS paired measurements for a version-matched comparison.
  Profile labels are input parameters, not claims of achieved security strength.

Run `python -m unittest discover -s tests -v` and
`python scripts/run_comparison_benchmark.py smoke` locally. The SQLite and
loopback checks exercise code paths, not physical devices or WAN performance.
See [deployment](deployment/README.md) for the physical protocol checks.
