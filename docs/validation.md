# Validation

A census is only useful if its numbers can be checked. The Observatory is validated at five levels, from the parser to independent published figures and the report's agreement with itself.

## 1. Parser correctness

- Unit tests with real secp256k1 signatures built from known scalars, covering every input template.
- Property-based tests (Hypothesis) that feed arbitrary scripts, witnesses, and mutated signatures to every parser: a multi-day scan must never stop on malformed chain data.
- Real mainnet fixtures: `scripts/capture_fixtures.py` stores selected historical blocks from a node under `tests/fixtures/mainnet/`; `tests/test_mainnet_fixtures.py` then checks invariants on real data (every signature parses, every standard key-spend input yields a signature, known historical transactions are attributed to the expected key, tapscript signatures without a key match their shape counts, and shapes carry no script data). The default blocks include a coinbase that repeats an earlier txid (BIP30) and a block with an inscription of almost 4 MB. The tests skip when no fixture is present; the runbook runs them on the mainnet node before the pilot.
- Equivalence of the fast paths: batched writes and forced early commits must leave every table identical to a block by block scan, which the tests compare on every test chain; the key validity cache is checked against the uncached formula.

## 2. Behavior against a real node

The regtest smoke test (`scripts/regtest_smoke.sh`, run weekly in CI against Bitcoin Core) spends every wallet address type and requires: a signature from every wallet input, 100% low-R ECDSA signatures (Bitcoin Core grinds low-R), no nonce, key, or sighash findings, a passing `bho verify`, and exposure in every class that the test reuses on purpose.

The public network test (`scripts/network_test.sh`, run weekly and on demand in CI) covers real transactions from real wallets. It syncs Bitcoin Core on testnet4 (or signet) from scratch up to a fixed height, restarts the node offline at that height, and runs `bho scan`, `bho verify` against the node's own totals, every report format, `bho export`, the results bundle check, the report invariants (section 5), `bho site`, and `bho diff`. The workflow keeps the redacted bundle, the dashboard, and screenshots as artifacts. Full evidence is produced and checked on the runner but never uploaded. The script itself runs in the unit tests against a fake Bitcoin Core (`tests/fake_core.py`) that reproduces the 31.1 behaviours it depends on: blocks connected past `-stopatheight`, the PID file and the data folder lock, option validation, initial block download after an offline restart, and a delayed `coinstatsindex`.

The CI also builds a dashboard from synthetic demonstration data (`scripts/demo_site.py`) and opens it in Chromium (`scripts/screenshot.py --check`). The check fails on script errors, on HTML entities shown escaped twice, and on missing sections.

## 3. Consistency with the node (`bho verify`)

Every published bundle records the result of `bho verify`, which compares the census with figures the node computes on its own:

| Check | Source of truth |
| --- | --- |
| Transaction count over the scanned range | `getchaintxstats` |
| Last scanned block still on the best chain | `getblockhash` |
| Tracked unspent outputs and value within the UTXO set | `gettxoutsetinfo` (exact at the scanned height with `coinstatsindex=1`) |
| UTXO total within the issued supply | `gettxoutsetinfo` and the subsidy schedule |
| Per-block input totals equal the coverage table | internal |

## 4. Comparison with independent estimates

Published quantum exposure estimates use the same principle (a coin is exposed when its public key is visible on chain) with different dates, data pipelines, and edge-case rules. They are reference ranges, not ground truth.

| Source | Date | Figure | Comparable Observatory measure |
| --- | --- | --- | --- |
| Glassnode, "Measuring Bitcoin's Quantum-Exposed Supply" | 2026 | 6.04M BTC exposed (30.2% of issued supply): 1.92M structural, 4.12M operational | `exposed_unspent_total`; `inherent` and `revealed_by_spend` |
| Glassnode co-founder figures reported by ForkLog | 2026 | 6.26M BTC; 1.71M in P2PK, 222k in Taproot, 4.33M from address reuse | `exposed_unspent_by_class` for `p2pk` and `p2tr`; `revealed_by_spend` |
| Glassnode data of 10 November 2026, in Binance Research | Dec 2026 | 7.12M BTC exposed (35.4% of issued supply) | `exposed_share_of_issued_supply` |
| Coinbase advisory board on quantum computing | Jun 2026 | about 6.9M to 7M BTC exposed; about 1.7M in P2PK | `exposed_unspent_total`; `exposed_unspent_by_class` for `p2pk` |
| CoinShares | Feb 2026 | about 1.6M BTC in P2PK; about 10,200 BTC in outputs large enough to disrupt the market | P2PK class totals; exposure by value range |
| Chaincode Labs report, as reported by FourWeekMBA | May 2025 | about 6.26M BTC exposed | `exposed_unspent_total` |
| Deloitte scan, as cited in arXiv 2606.14484 | 2020 | about 25% of supply | `exposed_share_of_issued_supply` |

Expected differences:

- Since schema 8 a key visible in any form exposes P2PKH, P2WPKH, and P2SH-P2WPKH outputs to that key. The Observatory is still a lower bound: outputs to single-key P2SH or P2WSH scripts of a key revealed elsewhere, and the uncompressed form of keys only seen compressed, are not linked.
- Figures that attribute exposure to exchanges or custodians use off-chain labels; the Observatory does not.
- It excludes outputs locked to invalid keys, which some estimates count.
- Figures move with time as coins are spent, reused, or migrated; compare runs at similar heights.

For nonce reuse, Brengel and Rossow (RAID 2018) report that nonce reuse has recurred in Bitcoin and could have been exploited to steal 412.80 BTC, and a later multi-chain study from the University of Liège (ORBi 2268/339407) reports active exploitation on Bitcoin and Ethereum. A full history census should find repeated nonce groups across many years; a result of zero would indicate a defect.

### References

- Glassnode Insights, Measuring Bitcoin's Quantum-Exposed Supply: https://insights.glassnode.com/measuring-bitcoins-quantum-exposed-supply/
- ForkLog, Glassnode assesses bitcoin with exposed public keys: https://forklog.com/en/glassnode-assesses-bitcoin-with-exposed-public-keys/
- FourWeekMBA, 6.26M Bitcoin sit in quantum-exposed addresses: https://fourweekmba.com/ai-6-26m-bitcoin-sit-in-quantum-exposed-addresses-worth-331b/
- Quantum Horizon: an evaluation of quantum computing as a threat to Bitcoin and Ethereum, arXiv 2606.14484: https://arxiv.org/pdf/2606.14484
- Brengel and Rossow, Identifying Key Leakage of Bitcoin Users, RAID 2018: https://publications.cispa.saarland/2633
- Binance Research, as reported by Crypto Briefing: https://cryptobriefing.com/binance-research-bitcoin-exposed-public-keys/
- Coinbase advisory board report, The Block: https://www.theblock.co/post/404685/coinbase-quantum-report-flags-exchange-cold-wallets-among-millions-of-bitcoin-exposed-by-address-reuse
- CoinShares report, The Block: https://www.theblock.co/post/388969/coinshares-says-only-10200-btc-face-real-quantum-risk
- University of Liège, large-scale analysis of ECDSA nonce reuse across blockchains: https://orbi.uliege.be/bitstream/2268/339407/1/paper.pdf

When a published run differs from these ranges by more than the expected differences explain, the difference is documented in the run's notes in `results/README.md` before publication.

## 5. Report invariants

`scripts/check_invariants.py` checks that a report agrees with itself. Each check compares two figures computed along different code paths: the incremental exposure history against the exposure rule, the sum of exposure flows against the exposed total (for scans from genesis), the exposure age and concentration tables against the same total, the migration model against the tracked value, the yearly and monthly series against the population totals, the key usage distribution against KH-KEY-002, the class shares against one, the nonce histograms against the signature count, the exposed value at spend against the exposure flows, created minus spent against unspent for each special output kind, the yearly mining and multisig series against their totals, the dust thresholds against each other and against the tracked value, and the tapscript signatures without a key against their shape counts and against the signatures without a key. A difference points to a bug, not to the data, so the checks hold on any network. They run on every test chain in the unit tests, in the regtest smoke test, and in the public network test.
