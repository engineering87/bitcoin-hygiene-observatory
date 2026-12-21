# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

### Added

- Faster scans. Blocks are written in batches (`--batch-blocks`, default 100) with the outputs they create held in memory (`--output-cache-mb`, default 1024), so outputs created and spent within a batch never reach the outputs table and survivors are written in key order; the SQLite cache defaults to a quarter of memory (256 MB to 32 GB) and `--sqlite-mmap-mb` maps the file. On a synthetic database of 4 million outputs the write cost per block fell from 334 to 92 ms with 40% of spends hitting recent outputs. The database is identical to a block by block scan (all tables compared on eight chains, with batches of 1, 3, 7, and 1,000 blocks and forced early commits); a crash loses at most the open batch, and a stop between blocks commits every completed block.
- Optional push notifications through ntfy, configured only by `BHO_NOTIFY_URL` and `BHO_NOTIFY_TOKEN` (or `--notify`): scan start, daily progress, end, low disk, `verify` result, report and export, failures and crashes. Messages carry aggregate progress only, failures never stop the work, and the URL is never printed. `bho notify` sends a test message, `scripts/run_census.sh` runs scan, verify, report, and export unattended with a final summary, and the network workflow notifies when the secret `BHO_NOTIFY_URL` exists. Redirects are refused (a redirected POST would publish nothing yet look delivered), only transient failures are retried, header values are reduced to one ASCII line, and error messages lose credentials and 64 digit ids before they are sent.
- Taproot script path signatures are attributed to their keys by stack position when the leaf starts with its signature checks: single key leaves with anything after them (inscription envelopes, timelocks), `CHECKSIGVERIFY` chains, and `CHECKSIGADD` policies. Chains of two or more keys count as n-of-n tapscript multisig. On testnet4 at 50,000 blocks, about 2.3% of signatures had no attributed key, almost all of them script path spends.
- Database and report schema 8. Exposure follows the public point: a key visible anywhere (P2PK, Taproot, and bare multisig outputs, the genesis output, spends, revealed scripts, Taproot internal keys) exposes P2PKH outputs to its compressed and uncompressed hashes, P2WPKH outputs, and P2SH-P2WPKH outputs to that key. Gifts to the genesis key's P2PKH address now count as exposed. RIPEMD-160 falls back to a pure Python implementation where OpenSSL no longer ships it, and `bho scan` warns when it does.
- Special outputs separate the P2MR format of the draft BIP-360 (witness v2, 32 byte program), so the census shows post-quantum output adoption from its first block. Holding time adds a yearly short exposure series: value whose key appeared only in the spend, against value already public.
- Database and report schema 7: nonce randomness (leading zero bits against a uniform nonce, by scheme and year), multisig composition (bare, P2SH, P2WSH, and tapscript policies with uncompressed, duplicate, and invalid keys), anchor and future witness outputs, mining rewards exposed when paid, holding time and exposure time before spend, and dust and uneconomical outputs. Matching report sections, dashboard panels, and report invariants. Schema 7 needs a fresh scan.
- README image: a terminal session with real `bho scan`, `verify`, and `report` output on the synthetic chain, in the GitHub dark palette, rebuilt by `scripts/readme_terminal.py`. Shorter progress, start, and `bho verify` lines (block hashes abbreviated, agreeing totals printed once, values in BTC); full hashes stay in `bho verify --json`.
- `bho status` reports the database schema version. The mainnet runbook covers schema upgrades, containers, and cloud virtual machines.
- Contiguous, resumable block scanning from Bitcoin Core with a reorg guard, parallel worker processes, and RPC retries with backoff.
- Refusal to scan pruned or still syncing nodes, and a hard failure on inputs without prevout data.
- Compact storage for full history scans: hashed identifiers, height and position locators, delete-on-spend outputs, and deferred covering indexes.
- Exposure tracking for P2SH and P2WSH scripts that reveal public keys.
- Regtest smoke test script, synthetic benchmark script, and a mainnet runbook.
- Rules for publicly known nonces, trivial private keys, invalid output keys, and non-standard sighash bytes.
- secp256k1 validity checks for output keys; burned outputs are excluded from exposure.
- Extraction coverage per spent output class, low-R share, sighash distribution, monthly series, and signatures by input type per period.
- `bho export`: redacted results bundles with a provenance manifest and SHA-256 checksums.
- GitHub workflows for CI on Linux, Windows, and macOS, a regtest smoke test against Bitcoin Core, and tagged releases to PyPI.
- Methodology document, results folder conventions, logo (the secp256k1 curve under a lens), and social preview image.
- `bho verify` cross-checks against `getchaintxstats` and `gettxoutsetinfo`, recorded in export manifests.
- `bho diff` compares two reports; `bho site` builds a static dashboard with inline SVG charts, published by a Pages workflow.
- Exposure by dormancy (time unspent).
- mypy strict, Hypothesis fuzzing of parsers, coverage gate, pre-commit hooks, and a results bundle checker.
- Mainnet fixture capture script and fixture tests, and a validation document with independent published estimates.
- Dockerfiles and docker compose for the tool and a checksum-verified Bitcoin Core node; container image with provenance attestation; release provenance; CodeQL and OpenSSF Scorecard workflows.
- Results licensed under CC BY 4.0.
- Project website (`website/`) published with the results dashboard by the Pages workflow.
- Detailed quantum exposure: mechanism, value ranges, creation year, distinct keys, hash protected value, and share of issued supply.
- Script classification and ECDSA (strict and lax DER) and BIP340 signature parsing.
- Signature extraction for P2PK, P2PKH, P2WPKH, P2SH, P2SH-P2WPKH, P2WSH, bare multisig, and Taproot key and script paths.
- Quantum readiness statistics: exposure history at every month and year end, exposure flows by cause, exposure of newly created value, value in flight, Taproot key path share, concentration of exposed value, early coinbase P2PK outputs, whole-set dormancy, and a migration capacity model with post-quantum spend costs. Exposure is tracked incrementally during the scan and cross-checked by `bho verify`.
- Rules KH-NR-005 (short nonce commitment) and KH-KEY-005 (key used with both ECDSA and Schnorr); keys are compared by x coordinate across encodings.
- Public network test on testnet4 or signet (`scripts/network_test.sh` and a weekly workflow): bounded sync, offline restart, every command on real transactions, verification against the node, report invariants, dashboard screenshots as artifacts.
- Report invariants (`scripts/check_invariants.py`) run on every test chain, in the regtest smoke test, and in the public network test.
- Dashboard browser check in CI (`scripts/screenshot.py --check`) on a synthetic demonstration bundle (`scripts/demo_site.py`); compact screenshots of the dashboard built by `scripts/readme_screenshots.py`, kept as artifacts of the CI and the public network test.

- DISCLAIMER.md with terms of use, prohibited uses, warranty disclaimer, and limitation of liability aligned with Apache-2.0 and CC BY 4.0; linked from the README, ETHICS.md, results license, website, dashboard, and every Markdown report.
- Stronger redaction for published reports: findings carry calendar years instead of block heights, rare nonce findings are counted per year only, and `scripts/check_results.py` rejects bundles that break these rules. Full evidence reports carry a restricted notice.
- Classical value at risk: keys whose private key is computable from public data (nonce reuse, known nonces, trivial keys) and the unspent value still locked to them, matched through P2PK, Taproot, and revealed key and single-key script hashes (database schema 6).
- Key usage distribution (transactions per key), exposure age, exposed share of issued supply at every month and year end, per-class shares of tracked value, top 1 to 1,000 concentration shares with keys merged across output types, all-years totals, practice rates per year, chain state date, and a census statement in reports.
- Fewer full passes when building reports: one pass over the key index for key reuse and cross-scheme keys, and single grouped queries for value and age buckets.
- Early check for SQLite 3.35 or later, the `py.typed` marker, and a source distribution that carries the test helpers, docs, and scripts.
- Regtest smoke test covers quantum readiness consistency, export, results check, site, and diff; CI fails on unclosed resources.
- Rule catalog with seventeen rules covering nonce reuse, signature practices, key practices, and exposed unspent value.
- Population statistics with denominators, rates, rates per million, and a yearly series.
- JSON, Markdown, and CSV reports with redacted evidence by default.

### Fixed

- Report speed: rules and statistics about rare signatures read a temporary copy built in one pass, frequent flags are counted in one aggregate pass, value at risk starts from the compromised keys through new indexes instead of scanning every output four times, and each built report is cached in the database until the next block (`--no-cache` rebuilds). A build reads the signatures table about six times instead of about twenty, about 60% less time on a synthetic database of 8 million signatures, and the network test builds two reports instead of six. Output is identical: 14 reports on seven test chains, redacted and full, compared field by field with the previous version. The testnet4 run at 100,000 blocks had been cancelled at the six hour limit while building its first report.
- The nonce statistic is renamed `nonce_grinding` and its text corrected: leading zero bits of `r` and `R` show signers searching for short commitments, not biased secret nonces, which look uniform there. KH-NR-005 and the documentation say the same.
- Nonce randomness leaves out nonces with 32 or more leading zero bits (k = 1/2 and puzzle nonces, already counted by KH-NR-004 and KH-NR-005): on mainnet, thousands of them would have dominated the tests. The tests are now at 8, 16, and 24 bits, and the left-out count is reported.
- Report invariants: the migration model leaves out outputs to invalid keys (burned, never movable), so its tracked set is now compared with tracked minus burned value. The scenario set is renamed `tracked, valid keys`, and a test chain with a burned P2PK output covers the case that testnet4 exposed at 100,000 blocks.
- Found by a testnet4 run to height 100000: the Markdown report failed with `KeyError: by_nonce` once KH-NR-005 (short nonce) had findings, because the nonce section only knew the result shapes of KH-NR-001 to 004. It now renders every shape, and a test gives every rule a finding to keep any future rule from breaking the report.
- Found by a testnet4 run to height 100000, where the census database and the node filled a shared disk and Bitcoin Core shut down: `bho scan` now stops cleanly when free space on the database disk or on a `--watch-disk` folder drops below `--min-free-gb` (default 2 GB, exit status 3, resumable), progress lines show the database size and free space, and a failed block stops every worker at once instead of waiting for their RPC retries (minutes per worker). The public network test frees runner disk space, keeps the node and the database on separate disks, and defaults to height 50000.
- Found by the first public network run (testnet4, heights 0 to 30000): percentages rounded a partial share to 100% (818,212 of 818,220 inputs showed as 100.00%; now >99.99%), line charts with one period drew nothing, and single bars filled the whole chart. Charts now mark every point, cap bar width, and switch to months for ranges under three years.
- Public network test: Bitcoin Core may connect blocks past `-stopatheight` while it shuts down, and it releases the data folder lock after removing its PID file. The script now accepts a node at or above the target, bounds the scan with `--to`, compares the UTXO set at the target through `coinstatsindex`, waits for the node process to exit before restarting it, and prints the end of `debug.log` on failure. A fake Bitcoin Core that reproduces these behaviours runs the script in the unit tests; like `bitcoind -daemon`, it returns as soon as it has forked and takes the data folder lock afterwards, so the tests do not depend on how fast the machine starts it.
- Dashboard migration table showed raw day fractions and a note escaped twice; durations now read as minutes, hours, or days. Reports built from synthetic data carry a caveat that says so.
- Genesis block outputs are no longer tracked: Bitcoin Core never adds them to the UTXO set, so they are unspendable and must not count as exposed. Found by `bho verify` in the first run against a real Bitcoin Core node.
