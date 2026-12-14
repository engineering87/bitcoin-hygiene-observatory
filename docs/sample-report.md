> This sample comes from the synthetic regtest chain in `tests/test_census.py`. It contains deliberately planted defects and says nothing about mainnet. The test keys are small scalars by construction, so KH-KEY-003 flags every key.

# Bitcoin Hygiene Observatory report

- Tool: bitcoin-hygiene-observatory 0.1.0
- Chain: regtest
- Heights: 0 to 3 (4 blocks)
- Last block hash: `0000000000000000000000000000000000000000000000000000000000000003`
- Evidence mode: redacted
- Generated: 2026-12-14T00:00:00+00:00

## Key figures

| Measure | Value |
| --- | ---: |
| Blocks examined | 4 |
| Transactions | 10 |
| Inputs (excluding coinbase) | 7 |
| Signatures extracted | 7 |
| Inputs with an extracted signature | 100.00% |
| Schnorr share of signatures | 14.29% |
| Signatures with attributed key | 100.00% |
| Distinct attributed keys | 5 |
| Repeated nonce groups (KH-NR-001 to 003) | 2 |
| Keys in repeated nonce groups | 3 (60.0000%) |
| Signatures with a publicly known nonce | 2 |
| Quantum exposed unspent value | 35.40000000 BTC |
| Exposed share of issued supply | 17.70% |
| Burned to invalid keys | 0.00000000 BTC |

## Extraction coverage

Share of inputs, by the class of the output they spend, from which at least one signature was extracted.

| Spent output class | Inputs | With signature | Share |
| --- | ---: | ---: | ---: |
| p2pkh | 4 | 4 | 100.00% |
| p2tr | 1 | 1 | 100.00% |
| p2wpkh | 2 | 2 | 100.00% |
| total | 7 | 7 | 100.00% |

_Inputs without an extracted signature are mostly scripts that need no signature (hash locks, anyone-can-spend, timelocks) or non-standard scripts._

## Signature practice rates

| Metric | Count | Denominator | Rate | Per million |
| --- | ---: | --- | ---: | ---: |
| Signatures with a flagged repeated nonce | 4 | all | 57.1429% | 571,428.6 |
| Signatures with a publicly known nonce | 2 | all | 28.5714% | 285,714.3 |
| Signatures by keys with a trivial private key | 7 | all | 100.0000% | 1,000,000.0 |
| High-S ECDSA signatures | 0 | ecdsa | 0.0000% | 0.0 |
| Low-R ECDSA signatures (r below 2^255) | 4 | ecdsa | 66.6667% | 666,666.7 |
| Non-strict DER ECDSA signatures | 0 | ecdsa | 0.0000% | 0.0 |
| SIGHASH_NONE signatures | 1 | all | 14.2857% | 142,857.1 |
| SIGHASH_SINGLE bug signatures | 1 | ecdsa | 16.6667% | 166,666.7 |
| Non-standard ECDSA sighash bytes | 0 | ecdsa | 0.0000% | 0.0 |
| Signatures by uncompressed keys | 0 | attributed | 0.0000% | 0.0 |

## Signatures by input type

| Type | Signatures | Share |
| --- | ---: | ---: |
| p2pkh | 4 | 57.14% |
| p2wpkh | 2 | 28.57% |
| p2tr-key | 1 | 14.29% |

## Signatures by sighash type

| Type | Signatures | Share |
| --- | ---: | ---: |
| ecdsa ALL | 4 | 57.14% |
| ecdsa NONE | 1 | 14.29% |
| ecdsa SINGLE | 1 | 14.29% |
| schnorr DEFAULT | 1 | 14.29% |

## Rule summary

| Rule | Severity | Title | Findings |
| --- | --- | --- | ---: |
| KH-NR-001 | critical | Nonce reuse under one public key | 1 |
| KH-NR-002 | high | Nonce shared across different public keys | 1 |
| KH-NR-003 | high | Repeated nonce with an unattributed key | 0 |
| KH-NR-004 | critical | Signature with a publicly known nonce | 2 |
| KH-SIG-001 | low | High-S ECDSA signature | 0 |
| KH-SIG-002 | info | Non-strict DER encoding | 0 |
| KH-SIG-003 | medium | SIGHASH_NONE signature | 1 |
| KH-SIG-004 | high | SIGHASH_SINGLE without a matching output | 1 |
| KH-SIG-005 | info | Duplicate signature | 0 |
| KH-SIG-006 | low | Non-standard ECDSA sighash type | 0 |
| KH-KEY-001 | info | Uncompressed public key | 0 |
| KH-KEY-002 | low | Public key reused across transactions | 1 |
| KH-KEY-003 | high | Public key with a trivially small private key | 7 |
| KH-KEY-004 | info | Output locked to an invalid public key | 0 |
| KH-QX-001 | medium | Unspent value locked to an exposed public key | 4 |

## KH-NR-001: Nonce reuse under one public key

| Group | Occurrences | Distinct s | Keys | Unattributed | Heights | Schemes | Known nonce |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `cce3f3ed592c30d2` | 2 | 2 | 1 | 0 | 1 to 2 | ecdsa |  |

## KH-NR-002: Nonce shared across different public keys

| Group | Occurrences | Distinct s | Keys | Unattributed | Heights | Schemes | Known nonce |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `309cbc896e157bfa` | 2 | 2 | 2 | 0 | 2 to 3 | ecdsa |  |

## KH-NR-004: Signature with a publicly known nonce

| Known nonce | Signatures | Distinct keys | Heights |
| --- | ---: | ---: | --- |
| k=900 | 1 | 1 | 3 to 3 |
| k=901 | 1 | 1 | 3 to 3 |

## Quantum exposure (KH-QX-001)

Unspent value whose public key is already visible on chain. A cryptographically relevant quantum computer could derive those keys; value behind an unrevealed hash would stay protected until it is spent.

| Measure | Outputs | Value |
| --- | ---: | ---: |
| Exposed, total | 4 | 35.40000000 BTC |
| Exposed by design (P2PK, bare multisig, Taproot) | 2 | 25.90000000 BTC |
| Exposed by key or script reuse after a spend | 2 | 9.50000000 BTC |
| Hash protected (tracked, not exposed) | 2 | 40.80000000 BTC |
| Burned to invalid keys (excluded) | 0 | 0.00000000 BTC |

- Distinct exposed keys or scripts: 4
- Issued supply through the last scanned block: 200.00000000 BTC
- Exposed share of issued supply: 17.70%
- Exposed share of tracked unspent value: 46.46%

### By output class

| Class | Exposed outputs | Exposed value | Tracked unspent outputs | Tracked value |
| --- | ---: | ---: | ---: | ---: |
| p2pk | 1 | 25.00000000 BTC | 1 | 25.00000000 BTC |
| p2tr | 1 | 0.90000000 BTC | 1 | 0.90000000 BTC |
| p2wpkh | 2 | 9.50000000 BTC | 4 | 50.30000000 BTC |

### By output value

| Value range | Exposed outputs | Exposed value |
| --- | ---: | ---: |
| below 0.0001 BTC | 0 | 0.00000000 BTC |
| 0.0001 to 0.01 BTC | 0 | 0.00000000 BTC |
| 0.01 to 1 BTC | 2 | 1.40000000 BTC |
| 1 to 10 BTC | 1 | 9.00000000 BTC |
| 10 to 100 BTC | 1 | 25.00000000 BTC |
| 100 BTC and above | 0 | 0.00000000 BTC |

### By year the output was created

| Year | Exposed outputs | Exposed value |
| --- | ---: | ---: |
| 2016 | 1 | 25.00000000 BTC |
| 2020 | 1 | 9.00000000 BTC |
| 2024 | 2 | 1.40000000 BTC |

_Covers outputs created inside the scanned range only. Outputs created before the first scanned height are not tracked. Issued supply is the protocol subsidy schedule through the last scanned height, an upper bound on spendable supply._

## Yearly series

Years are UTC calendar years of the block timestamp. The monthly series is in the JSON report and in `--format csv --period month`.

| Year | Blocks | Signatures | Schnorr | Low-R | High-S | Repeated nonce | Known nonce | SIGHASH_NONE | Exposed value created |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2016 | 2 | 1 | 0.00% | 100.00% | 0.0000% | 1 | 0 | 0 | 25.00000000 BTC |
| 2020 | 1 | 2 | 0.00% | 100.00% | 0.0000% | 2 | 0 | 0 | 9.00000000 BTC |
| 2024 | 1 | 4 | 25.00% | 33.33% | 0.0000% | 1 | 2 | 1 | 1.40000000 BTC |

## Signatures by input type per year

| Year | p2pkh | p2tr-key | p2wpkh |
| --- | ---: | ---: | ---: |
| 2016 | 1 | 0 | 0 |
| 2020 | 1 | 0 | 1 |
| 2024 | 2 | 1 | 1 |
