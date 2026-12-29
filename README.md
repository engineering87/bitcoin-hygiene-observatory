<p align="center">
  <img src="assets/logo.svg" alt="Bitcoin Hygiene Observatory logo" width="140">
</p>

<h1 align="center">Bitcoin Hygiene Observatory</h1>

<p align="center">
  An open, explainable census of key and signature hygiene and quantum exposure on the Bitcoin blockchain.
</p>

<p align="center">
  <a href="https://github.com/engineering87/bitcoin-hygiene-observatory/actions/workflows/ci.yml"><img src="https://github.com/engineering87/bitcoin-hygiene-observatory/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/engineering87/bitcoin-hygiene-observatory/actions/workflows/regtest.yml"><img src="https://github.com/engineering87/bitcoin-hygiene-observatory/actions/workflows/regtest.yml/badge.svg" alt="Regtest smoke test"></a>
  <a href="https://github.com/engineering87/bitcoin-hygiene-observatory/actions/workflows/network.yml"><img src="https://github.com/engineering87/bitcoin-hygiene-observatory/actions/workflows/network.yml/badge.svg" alt="Public network test"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Bitcoin%20Core-25.0%2B-f7931a.svg" alt="Bitcoin Core 25.0+">
  <img src="https://img.shields.io/badge/runtime%20dependencies-none-brightgreen.svg" alt="No runtime dependencies">
  <a href="https://github.com/astral-sh/ruff"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Ruff"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/engineering87/bitcoin-hygiene-observatory"><img src="https://api.scorecard.dev/projects/github.com/engineering87/bitcoin-hygiene-observatory/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/engineering87/bitcoin-hygiene-observatory/actions/workflows/codeql.yml"><img src="https://github.com/engineering87/bitcoin-hygiene-observatory/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <img src="https://img.shields.io/badge/types-mypy%20strict-blue.svg" alt="mypy strict">
  <a href="results/LICENSE.md"><img src="https://img.shields.io/badge/results-CC%20BY%204.0-lightgrey.svg" alt="Results: CC BY 4.0"></a>
  <a href="ETHICS.md"><img src="https://img.shields.io/badge/key%20recovery-none%20by%20design-success.svg" alt="No key recovery by design"></a>
</p>

<p align="center">
  <a href="https://engineering87.github.io/bitcoin-hygiene-observatory/">Website</a> ·
  <a href="https://engineering87.github.io/bitcoin-hygiene-observatory/docs/">Documentation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-measures">What it measures</a> ·
  <a href="docs/methodology.md">Methodology</a> ·
  <a href="docs/validation.md">Validation</a> ·
  <a href="docs/mainnet-runbook.md">Mainnet runbook</a> ·
  <a href="results/">Results</a> ·
  <a href="ETHICS.md">Ethics</a>
</p>

---

The Bitcoin Hygiene Observatory (`bho`) reads every block from your own Bitcoin Core node, extracts every signature and every output whose public key can become visible, and evaluates a fixed catalog of documented rules. Every figure states its denominator, its coverage, and the tool version that produced it, so anyone with a node can reproduce it.

The project measures the health of the ecosystem without attacking it: the code has no path from a finding to a private key.

<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="assets/how-it-works.png">
    <img src="assets/how-it-works.gif" alt="How bho works, in three steps: blocks come from your own Bitcoin Core node; every input is decoded into its signature, key, and script; documented rules check nonces, keys, sighash types, and quantum exposure; only counts and rates reach the report, never keys or addresses" width="720">
  </picture>
</p>

<p align="center"><sub>An illustration, not data: <code>scripts/readme_animation.py</code> draws it.</sub></p>

## Highlights

- **Nonce hygiene.** Repeated ECDSA and Schnorr nonces under one key, across keys, and across schemes, plus nonces equal to publicly known values that reveal a key from a single signature.
- **Signature and key practices.** High-S, low-R, non-strict DER, unsafe and non-standard sighash types, uncompressed keys, key reuse, trivially weak keys, and keys that are not valid curve points.
- **Quantum exposure census.** Unspent value behind public keys that are already visible on chain, split by mechanism, output class, value range, and creation year, as a share of tracked value and of issued supply.
- **Statistics with denominators.** Every rate with its base, extraction coverage per input class, distributions, and yearly and monthly series exported as CSV.
- **Population hygiene.** Grinding of nonce commitments against a uniform nonce, multisig policies and their key hygiene, anchor and future witness outputs, mining rewards exposed when paid, how long value stays exposed before it moves, and dust that is unlikely ever to migrate.
- **Scales to a full history.** Parallel decoding, batched writes that keep short-lived outputs in memory, a cache sized to the machine, compact storage (about 190 bytes per signature before indexes, measured on testnet4), progress lines that show where the time goes, resumable runs, retries, and reorg protection. The [runbook](docs/mainnet-runbook.md) explains what limits speed and how to size memory and disk.
- **Verifiable numbers.** `bho verify` cross-checks the census against figures the node computes itself (`getchaintxstats`, `gettxoutsetinfo`), and every published bundle records the result.
- **Reproducible publication.** `bho export` writes redacted, checksummed result bundles; `bho site` turns them into a static dashboard; `bho diff` compares two runs.
- **Tested and auditable.** Zero runtime dependencies, mypy strict, property-based fuzzing of every parser, 90% coverage gate, a regtest smoke test against Bitcoin Core, a weekly end-to-end run on the public testnet4 network with real wallets, report invariants checked on every run, a browser check of the dashboard, CodeQL, OpenSSF Scorecard, and signed build provenance for releases and container images.

## Why

Commercial blockchain analytics focuses on attribution: who owns an address and where funds go. Hygiene questions get less attention, and the answers that exist are scattered across one-off academic scans that are hard to rerun:

- How many signatures reuse a nonce, and is it still happening?
- Which signing practices are still in use, and how fast do they change?
- How much value sits behind public keys that a cryptographically relevant quantum computer could attack, and how much of it is exposed because of address reuse rather than by design?

The Observatory answers these questions with open code, a public rule catalog, and reports that state their own limits.

## Quick start

Requirements: Python 3.10 or later with SQLite 3.35 or later (any current Python build), and a fully synced, unpruned Bitcoin Core node, version 25.0 or later (tested with 31.1). `txindex` is not required.

```bash
pip install .

# Scan (credentials come from ~/.bitcoin/.cookie by default; see --rpc-cookie).
bho scan --db census.sqlite --workers 4

# Report in Markdown, JSON, or CSV series.
bho report --db census.sqlite --output report.md
bho report --db census.sqlite --format json --output report.json
bho report --db census.sqlite --format csv --period month --output monthly.csv

# Cross-check against the node, then write a publishable bundle.
bho verify --db census.sqlite
bho export --db census.sqlite --node-info --out results/main-0-930000-2027-01-15
```

The scan starts at genesis, stops six blocks below the tip, and resumes where it stopped. For a mainnet run follow the [runbook](docs/mainnet-runbook.md): node configuration, the regtest smoke test, a one-year pilot, and disk and time estimates.

A session looks like this:

<p align="center">
  <img src="assets/terminal.png" alt="Terminal session: bho scan, bho verify with every check passing, and the key figures of bho report" width="680">
</p>

<p align="center"><sub>Real output of <code>bho</code> on the synthetic chain of <code>scripts/demo_site.py</code>, not observations of any network; <code>scripts/readme_terminal.py</code> rebuilds the image. Published runs are on the <a href="https://engineering87.github.io/bitcoin-hygiene-observatory/results/">results dashboard</a>.</sub></p>

| Command | Purpose |
| --- | --- |
| `bho scan` | Fetch and decode blocks in parallel and store the census facts |
| `bho status` | Show coverage, gaps, schema version, index state, and database size |
| `bho notify MESSAGE` | Send a test push notification to the ntfy topic in `BHO_NOTIFY_URL` |
| `bho report` | Evaluate rules and statistics; Markdown, JSON, or CSV |
| `bho verify` | Cross-check the census against the node's own totals |
| `bho export` | Write a redacted, checksummed results bundle for publication |
| `bho site` | Build the static results dashboard from bundles |
| `bho diff` | Compare two JSON reports |
| `bho rules` | List the rule catalog |

### With Docker

```bash
export BITCOIN_DATA=/data/bitcoin BHO_DATA=/db
docker compose up -d bitcoind
docker compose run --rm bho scan --db /db/census.sqlite --workers 4
```

The node image is built from the official Bitcoin Core release tarball, checked against its `SHA256SUMS`. Tagged releases also publish `ghcr.io/engineering87/bitcoin-hygiene-observatory` with a signed provenance attestation.

### On an Azure virtual machine

```bash
RESOURCE_GROUP=<group> VM_NAME=<name> LOCATION=<region> SSH_SOURCE=<your ip>/32 \
  bash scripts/azure/create_vm.sh                       # on your computer
sudo bash scripts/azure/setup_vm.sh                     # on the machine
RESOURCE_GROUP=<group> VM_NAME=<name> bash scripts/azure/destroy_vm.sh   # at the end
```

The first script creates the machine, its own network, its two data disks, and SSH access from your address only, and can use an existing resource group without touching anything else in it; the last deletes exactly those resources and leaves the group. The second installs a verified Bitcoin Core and bho as systemd services that keep running after you log out and come back after a reboot. The [runbook](docs/mainnet-runbook.md#12-containers-and-cloud-virtual-machines) walks through the whole run.

## What it measures

| Rule | Severity | What it detects |
| --- | --- | --- |
| KH-NR-001 | critical | Same nonce under one public key with different `s` values |
| KH-NR-002 | high | Same nonce under two or more different public keys |
| KH-NR-003 | high | Repeated nonce where a signing key cannot be attributed |
| KH-NR-004 | critical | Nonce equal to `x(kG)` for a publicly known `k`: one signature reveals the key |
| KH-NR-005 | medium | Nonce commitment below 2^224: a nonce searched for or taken from a small known set |
| KH-SIG-001 | low | High-S ECDSA signatures |
| KH-SIG-002 | info | Non-strict DER encodings (pre-BIP66) |
| KH-SIG-003 | medium | `SIGHASH_NONE` signatures |
| KH-SIG-004 | high | Legacy `SIGHASH_SINGLE` without a matching output |
| KH-SIG-005 | info | Identical signatures in more than one input |
| KH-SIG-006 | low | Non-standard ECDSA sighash bytes |
| KH-KEY-001 | info | Uncompressed public keys |
| KH-KEY-002 | low | Public keys reused across transactions |
| KH-KEY-003 | high | Public keys with a trivially small private key |
| KH-KEY-004 | info | Outputs locked to invalid public keys (burned, excluded from exposure) |
| KH-KEY-005 | low | Public keys used with both ECDSA and Schnorr |
| KH-QX-001 | medium | Unspent value locked to an exposed public key |

Definitions, conditions, and known false positives are in [docs/rules.md](docs/rules.md).

## Reports and statistics

Every report is a census of every block in the range, opens with the chain state date and key figures, and puts each finding in proportion:

| Section | Content |
| --- | --- |
| Key figures | Scope, signatures, keys, and quantum exposure in one table, with shares of the relevant totals |
| Extraction coverage | Per spent output class, the share of inputs that yielded a signature |
| Practice rates | Each practice as count, denominator, percentage, and rate per million |
| Distributions | Signatures by input type and by sighash type |
| Compromised keys | Keys whose private key anyone can compute (nonce reuse, known nonces, trivial keys) and the unspent value still locked to them |
| Key usage | Keys by the number of transactions they signed, reuse shares, keys used with both ECDSA and Schnorr |
| Nonce commitment grinding | Leading zero bits of `r` and `R` against a uniform nonce, by scheme and year: signers searching for short commitments (biased secret nonces are not visible this way) |
| Multisig composition | Threshold policies in bare, P2SH, P2WSH, and tapscript form, with uncompressed, duplicate, and invalid keys |
| Tapscript signatures without a key | The tapscript signatures that could not be tied to a key, by script shape (a template with no data in it) and year |
| Special outputs | Anchors, outputs in the P2MR format of the draft BIP-360 and other unassigned witness versions (all spendable by anyone today), and invalid version 0 programs (spendable by no one) |
| Quantum exposure | By mechanism, class (with shares of tracked value), value range, creation year, dormancy, and how long keys have been public |
| Quantum readiness | Exposure and its share of issued supply at every month and year end, what adds and removes exposure, new outputs, value in flight, concentration by key (top 1 to 1,000), mining rewards exposed when paid, holding time and exposure time before spend, dust and uneconomical outputs, and a migration capacity model |
| Series | All measures per UTC year and month with all-years totals, practice rates per year, and signatures by input type |

Reports redact the inputs behind nonce findings by default. `--evidence full` adds input locators (and `--resolve-txids` turns them into `txid:vin`) for private coordinated disclosure. The JSON layout is in [docs/report-schema.md](docs/report-schema.md), and [docs/sample-report.md](docs/sample-report.md) shows a report built from the synthetic chain in the test suite.

## Results

Census runs are published in [results/](results/) as bundles written by `bho export`: Markdown and JSON reports, yearly and monthly CSV series, a manifest with tool, schema, and Bitcoin Core versions, the last covered block hash and the `bho verify` results, and `SHA256SUMS`. The Pages workflow publishes them as a static dashboard. The [methodology](docs/methodology.md) explains how every figure is produced, and [validation](docs/validation.md) how the figures are checked, including a comparison with independent published estimates.

Results are licensed under [CC BY 4.0](results/LICENSE.md).

## Architecture

```mermaid
flowchart LR
    node[(Bitcoin Core<br/>getblock verbosity 3)] --> scanner
    subgraph bho
        scanner[scanner<br/>parallel workers, ordered writes] --> extract[extract<br/>script, signature, and key parsing]
        extract --> store[(SQLite<br/>signatures, unspent outputs,<br/>revealed keys and scripts)]
        store --> rules[rules<br/>documented queries]
        store --> stats[stats<br/>rates, distributions, series]
        rules --> report[report<br/>Markdown, JSON, CSV, bundles]
        store --> hygiene[hygiene and quantum<br/>aggregate statistics]
        stats --> report
        hygiene --> report
    end
```

| Module | Responsibility |
| --- | --- |
| `script.py` | Script decoding and output template classification |
| `sig.py` | DER (strict and lax) and BIP340 parsing |
| `tapstack.py` | Signature attribution in tapscript by following each spend's own stack, and script shapes |
| `keyforms.py` | The encodings of a public key and the hashes that expose outputs to it |
| `curve.py` | Public secp256k1 arithmetic: key validity and the table of publicly known values |
| `extract.py` | Signatures, tracked outputs, spends, revealed keys and scripts, and coverage per input |
| `store.py` | Compact SQLite schema, batched atomic writes that keep short-lived outputs in memory, deferred covering indexes |
| `scanner.py` | Node checks, contiguity, reorg guard, and the parallel scan loop |
| `rules.py` | Rule catalog, evaluation, and the quantum exposure census |
| `stats.py` | Coverage, rates, distributions, and series |
| `security.py` | Value held by keys whose private key is publicly computable, and key usage |
| `sigpass.py` | One pass over the signatures that the report's rules and statistics share |
| `quantum.py` | Exposure history, flows, concentration, dormancy, and the migration model |
| `hygiene.py` | Nonce commitment grinding, multisig composition, special outputs, mining rewards, holding time, and dust |
| `report.py` | Report assembly, rendering, and result bundles |
| `verify.py` | Cross-checks against the node |
| `diff.py` | Comparison of two reports |
| `site.py` | Static results dashboard with inline SVG charts |
| `rpc.py` | JSON-RPC client with retries and backoff |
| `notify.py` | Optional ntfy push notifications with aggregate progress only |

## Limitations

- Signing keys in legacy multisig are not attributed, because matching signatures to keys there needs message digests. In Taproot script paths each spend is followed over its own stack, which ties almost every signature to its key (all but 4 of 9.3 million on testnet4 to height 100000); the few left are counted by script shape. Repeated nonces without a key are reported under KH-NR-003.
- Exposure follows the public point across P2PK, Taproot, P2PKH (compressed and uncompressed), P2WPKH, and P2SH-P2WPKH, but not into single-key P2SH or P2WSH scripts or the uncompressed form of keys seen only compressed, so the exposure figure is a lower bound.
- Biased secret nonces are not detected: that needs the signed message digests, which the tool never computes.
- Exposure covers outputs created inside the scanned range; partial scans say so in their caveats.
- Throughput and database size for mainnet are projections from a testnet4 run (two to three weeks with four workers, and roughly 500 to 700 GB before indexes and 700 GB to 1 TB with them for a full history; see the runbook).

## Roadmap

- Captured mainnet fixtures for historical transactions in the test suite (the capture script is ready).
- UTXO snapshot ingestion (`dumptxoutset`) for an exposure census without a full-history scan.
- A follow mode with manual pruning, so that the node does not need to keep the full chain.
- A raw block file reader for faster scans.
- Periodic reference results with pinned tool and node versions.

## Ethics and security

The tool computes no private keys and no message digests, moves no funds, and publishes redacted evidence by default. Read [ETHICS.md](ETHICS.md) before publishing results, and report vulnerabilities or weaknesses found with the tool privately as described in [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. Development uses ruff, mypy strict, pytest with Hypothesis and a coverage gate, and pre-commit hooks. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). New rules start with a [rule proposal](https://github.com/engineering87/bitcoin-hygiene-observatory/issues/new/choose).

## Citing

If you use the Observatory or its results in research, cite it using [CITATION.cff](CITATION.cff) and state the tool version and the covered height range.

## Disclaimer

The software and results are provided as is, without warranty, for research, auditing, and coordinated disclosure. They are not financial, legal, or security advice. Using them to take or attempt to take funds you do not own is prohibited and unlawful in most jurisdictions. Read [DISCLAIMER.md](DISCLAIMER.md) and [ETHICS.md](ETHICS.md) before use.

## License

Code: Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Published results: CC BY 4.0, see [results/LICENSE.md](results/LICENSE.md).
