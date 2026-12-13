# Comparison scope and reproduction notes

These are independent benchmark implementations of selected protocols. They do
not establish implementation equivalence, reproduce every feature of each
paper, or confer the security guarantees of the original constructions.
Do not use these adapters to protect production data.

Report the Python environment, selected profile, hardware, deployment and
commit actually used. Do not treat earlier timings as measurements of this
revision. The links below identify the algorithms and the code to inspect.

## Reference map

### E2EECS: four phases of the proposed scheme

| Phase | Modules | Implementation |
| --- | --- | --- |
| 1. Account registration | Setup, AccountRegister | [Registration](src/phase1_account_registration) |
| 2. Key generation | PRFKeyRec, KeyGenerate | [Recovery and authentication](src/phase2_key_generation) |
| 3. Data encryption | FileUpload, BuildEncIndex | [Files and index](src/phase3_data_encryption) |
| 4. Data retrieval | KeywordSearch, FileDecrypt | [Search and verification](src/phase4_data_retrieval) |

The [physical preflight](src/distributed/preflight.py) exercises the complete
path. Manual SAS requires a person to enter the client's short string on the
phone. Local tests simulate roles. The keyword-key envelope uses the revised
`h3(SK)` convention, not a second hash of an already derived session key.
The request contains AID and KC. Index blocks use opaque labels for associated
data and null padding, not the plaintext keyword or a reserved file name.
The worker checks ownership and returns identifiers, the result tag, encrypted
keys and files. FileDecrypt verifies the MAC over the canonical identifier set
before decrypting. The index-only timing path deliberately stops after result
verification; it does not fetch files. Rebuild indexes from earlier encodings.

### CSS: registration and authentication

[Backendal et al., CRYPTO 2024, Fig. 8](https://eprint.iacr.org/2024/989.pdf).
[CSS adapter](src/related_work/css.py), [paired driver](src/distributed/paired.py).
The server holds the OPRF exponent. Check the blinded request, evaluation,
session identifier, ordered authentication transcript and wrapped master key.
A pending challenge is consumed once. Only successful authentication puts
the account into the session registry. Identifiers are resampled on collisions
within the worker's registry; it is not a persistent replay database. The harness divides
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
The local `update_document` API also supports deletion: supply the complete
original keyword set once per live document and never recycle an identifier.
The forward record is retained. The physical build is insert-only. The
extended construction is outside this comparison. Hash blocks,
variable-length identifier encoding, constrained-key representation and padding
are implementation choices. Use fresh keys per independent build.

### Hexie2025 and Jianding2025: two constructions in one paper

[Zhu et al., Section IV, Algorithms 1-8](https://doi.org/10.1109/TDSC.2024.3521423).
[Hexie](src/related_work/hexie2025.py) builds inverted and forward chains.
Derive one key pair per keyword and one per document in a bulk build.
Each link uses a random share, the XOR-updated state, its hashed address
and a permutation-masked share. The server follows links newest first.
Hexie does not supply Jianding's chain proof. Benchmark comparison against a
known answer is not cryptographic verification.

[Jianding](src/related_work/jianding2025.py) derives keys on each update
(Algorithm 7) and authenticates each ciphertext from the newest link back to
the initial all-ones value. Hexie replays updates oldest first. Jianding keeps
the newest operation per value while checking the chain. Local methods include forward lookup, pair updates,
document deletion and compaction by rebuilding live associations. The
distributed comparison uses a fixed index, not dynamic updates or sharding.
The benchmark uses a local permutation instantiation (AES for a 16-byte state,
fixed-tweak XTS for wider states), shared serialization and single-term queries.
An unknown local keyword is not a verified empty server response.

### Chen2026: excluded from formal comparisons

[Chen et al., Algorithms 1-5](https://doi.org/10.1109/TIFS.2026.3681434).
[Experimental adapter](src/related_work/chen2026.py) models owner, user and
server roles in one process. It supports per-user grants, updates to authorized
users, modular bitmap aggregation, per-term XOR checks and local intersection.
Verification re-reads the queue and checks every queried term before accepting.
The initial build grants all documents to one default user.

Interpretation choices: gamma is the bitmap width (modulus 2^gamma); reserve
extra positions in advance for new documents. The encrypted queue carries
the fresh state as well as the keyword and counter so a user can reconstruct
the search token. Existing user keys persist across additional grants. These
choices are not a claim of literal pseudocode equivalence. There is no separate
user deployment, revocation protocol or demonstration of privacy properties.
Do not report timings as multi-user VM-DSSE-FB results. This adapter is
outside the default and physical suites.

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
- Profile labels are input parameters, not claims of achieved security strength.

Run `python -m unittest discover -s tests -v` and
`python scripts/run_comparison_benchmark.py smoke` locally. The SQLite and
loopback checks exercise code paths, not physical devices or WAN performance.
See [deployment](deployment/README.md) for the physical protocol checks.
