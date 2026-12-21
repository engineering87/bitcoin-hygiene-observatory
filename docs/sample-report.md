# Bitcoin Hygiene Observatory report

- Tool: bitcoin-hygiene-observatory 0.1.0
- Chain: regtest
- Heights: 0 to 3 (4 blocks)
- Last block hash: `0000000000000000000000000000000000000000000000000000000000000003`
- Chain state as of: 2024-01-01 00:00 UTC (first block: 2016-01-01 00:00 UTC)
- Evidence mode: redacted
- Generated: 2026-12-21T00:00:00+00:00

Every figure is an exact count over every block in the range: a census, not a sample. The one exception is the migration capacity model, an estimate with stated assumptions. Rates are shares of the stated denominator. Values are in BTC with all eight decimals. Aggregates never identify a key, address, or transaction.

Provided as is, without warranty, for research, auditing, and coordinated disclosure. Not financial, legal, or security advice. Using these results to take funds you do not own is prohibited. See DISCLAIMER.md and ETHICS.md in the project repository.

## Key figures

| Measure | Value |
| --- | ---: |
| **Scope** | |
| Blocks examined | 4 |
| Transactions | 10 |
| Inputs (excluding coinbase) | 7 |
| **Signatures** | |
| Signatures extracted | 7 |
| Inputs with an extracted signature | 100.00% |
| Schnorr share of signatures | 14.29% |
| Signatures with attributed key | 100.00% |
| Low-R share of ECDSA signatures | 66.67% |
| **Keys** | |
| Distinct attributed keys | 5 |
| Keys reused across transactions | 1 (20.00%) |
| Signatures made by reused keys | 28.57% |
| Repeated nonce groups (KH-NR-001 to 003) | 2 |
| Keys in repeated nonce groups | 3 (60.00%) |
| Signatures with a publicly known nonce | 2 |
| Keys with a publicly computable private key | 5 |
| Unspent value on those keys | 35.40000000 BTC (4 outputs) |
| **Quantum exposure** | |
| Exposed unspent value | 35.40000000 BTC |
| Of which exposed by design | 25.90000000 BTC |
| Of which exposed by reuse | 9.50000000 BTC |
| Exposed share of issued supply | 17.70% |
| Exposed share of tracked unspent value | 46.46% |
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
| Signatures with a nonce below 2^224 | 0 | all | 0.0000% | 0.0 |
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
| KH-NR-005 | medium | Short nonce commitment | 0 |
| KH-SIG-001 | low | High-S ECDSA signature | 0 |
| KH-SIG-002 | info | Non-strict DER encoding | 0 |
| KH-SIG-003 | medium | SIGHASH_NONE signature | 1 |
| KH-SIG-004 | high | SIGHASH_SINGLE without a matching output | 1 |
| KH-SIG-005 | info | Duplicate signature | 0 |
| KH-SIG-006 | low | Non-standard ECDSA sighash type | 0 |
| KH-KEY-001 | info | Uncompressed public key | 0 |
| KH-KEY-002 | low | Public key reused across transactions | 1 |
| KH-KEY-003 | high | Public key with a trivially small private key | 9 |
| KH-KEY-004 | info | Output locked to an invalid public key | 0 |
| KH-KEY-005 | low | Public key used with both ECDSA and Schnorr | 0 |
| KH-QX-001 | medium | Unspent value locked to an exposed public key | 4 |

## KH-NR-001: Nonce reuse under one public key

| Group | Occurrences | Distinct s | Keys | Unattributed | When | Schemes | Known nonce |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `cce3f3ed592c30d2` | 2 | 2 | 1 | 0 | 2016 to 2020 | ecdsa |  |

## KH-NR-002: Nonce shared across different public keys

| Group | Occurrences | Distinct s | Keys | Unattributed | When | Schemes | Known nonce |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `309cbc896e157bfa` | 2 | 2 | 2 | 0 | 2020 to 2024 | ecdsa |  |

## KH-NR-004: Signature with a publicly known nonce

| Known nonce | Signatures | Distinct keys | When |
| --- | ---: | ---: | --- |
| k=900 | 1 | 1 | 2024 |
| k=901 | 1 | 1 | 2024 |

## Compromised keys and value at risk

Keys whose private key anyone can compute from public data, and the unspent value still locked to them. Funds there can be taken by anyone who runs the computation.

| Cause | Keys | Unspent outputs | Unspent value |
| --- | ---: | ---: | ---: |
| KH-NR-001: the same nonce under one key with different s values | 1 | 0 | 0.00000000 BTC |
| KH-NR-004: a nonce equal to x(kG) for a publicly known k | 1 | 1 | 0.50000000 BTC |
| KH-KEY-003: a private key from 1 to 1024, or 1/2 | 5 | 4 | 35.40000000 BTC |
| Any of these (each key once) | 5 | 4 | 35.40000000 BTC |

| Output class | Outputs | Value |
| --- | ---: | ---: |
| p2pk | 1 | 25.00000000 BTC |
| p2tr | 1 | 0.90000000 BTC |
| p2wpkh | 2 | 9.50000000 BTC |

_Keys are matched to unspent P2PK and Taproot outputs directly, and to P2PKH, P2WPKH, P2SH-P2WPKH, and P2SH-P2PK outputs through the hash a spend revealed. Multisig and other scripts are not matched, so the value is a lower bound. Trivial keys also include unspent outputs that carry such a key directly. A key counted under several sources is counted once in the total._

## Key usage

5 attributed keys made 7 signatures. 4 keys signed in a single transaction; 1 (20.00%) signed in two or more and made 28.57% of the signatures. 0 keys signed with both ECDSA and Schnorr.

| Transactions signed per key | Keys | Share of keys | Signatures | Share of signatures |
| --- | ---: | ---: | ---: | ---: |
| 1 transaction | 4 | 80.00% | 5 | 71.43% |
| 2 transactions | 1 | 20.00% | 2 | 28.57% |
| 3 to 10 | 0 | 0.00% | 0 | 0.00% |
| 11 to 100 | 0 | 0.00% | 0 | 0.00% |
| 101 to 1,000 | 0 | 0.00% | 0 | 0.00% |
| more than 1,000 | 0 | 0.00% | 0 | 0.00% |

## Nonce commitment grinding

Leading zero bits of every nonce commitment (r, or the x coordinate of R), against a uniform nonce. Counts well above the expectation mean that some signer searched for short commitments, to shrink signatures or to reuse values from a small known set. The test cannot see a biased secret nonce: x(kG) looks uniform whatever the bias of k, so detecting weak nonces needs the signed message digests, which bho never computes. ECDSA is tested on signatures whose r is already below 2^255, which removes the effect of standard low-R grinding.

| Scheme | At least | Observed | Expected | Ratio | z score |
| --- | ---: | ---: | ---: | ---: | ---: |
| ecdsa | 32 bits or more, left out | 0 | | | |
| ecdsa | 8 bits | 0 | 0.03 | 0.00 | -0.2 |
| ecdsa | 16 bits | 0 | 0.00 | 0.00 | -0.0 |
| ecdsa | 24 bits | 0 | 0.00 | 0.00 | -0.0 |
| schnorr | 32 bits or more, left out | 0 | | | |
| schnorr | 8 bits | 0 | 0.00 | 0.00 | -0.1 |
| schnorr | 16 bits | 0 | 0.00 | 0.00 | -0.0 |
| schnorr | 24 bits | 0 | 0.00 | 0.00 | -0.0 |

_Zero bits are counted up to 32; the last bucket means 32 or more. Those nonces are known or deliberately short (k = 1/2 and puzzle transactions, KH-NR-004 and KH-NR-005) and are left out of the tests and the yearly series. A z score above about 4 is very unlikely by chance; a nonce reused many times counts each time, so read a high score together with KH-NR-001. The test sees grinding for short commitments, not biased secret nonces: those need the signed message digests, which bho never computes._

## Multisig composition

No multisig policies found.

## Tapscript signatures without a key

Every tapscript signature was tied to the key that checked it.

## Outputs left to anyone or to no one

No anchor, future witness version, or invalid witness v0 outputs.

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

Tracked unspent outputs by class, their share of tracked value, and how much of each class is exposed.

| Class | Tracked outputs | Tracked value | Share of tracked value | Exposed outputs | Exposed value | Exposed share of class |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| p2pk | 1 | 25.00000000 BTC | 32.81% | 1 | 25.00000000 BTC | 100.00% |
| p2tr | 1 | 0.90000000 BTC | 1.18% | 1 | 0.90000000 BTC | 100.00% |
| p2wpkh | 4 | 50.30000000 BTC | 66.01% | 2 | 9.50000000 BTC | 18.89% |
| total | 6 | 76.20000000 BTC | 100.00% | 4 | 35.40000000 BTC | 46.46% |

### By output value

| Value range | Exposed outputs | Exposed value |
| --- | ---: | ---: |
| below 0.0001 BTC | 0 | 0.00000000 BTC |
| 0.0001 to 0.01 BTC | 0 | 0.00000000 BTC |
| 0.01 to 1 BTC | 2 | 1.40000000 BTC |
| 1 to 10 BTC | 1 | 9.00000000 BTC |
| 10 to 100 BTC | 1 | 25.00000000 BTC |
| 100 BTC and above | 0 | 0.00000000 BTC |

### By time unspent (dormancy)

Time between the block that created the output and the last scanned block. Long dormant exposed value may belong to lost keys that can never migrate.

| Unspent for | Exposed outputs | Exposed value |
| --- | ---: | ---: |
| less than 1 year | 2 | 1.40000000 BTC |
| 1 to 5 years | 1 | 9.00000000 BTC |
| 5 to 10 years | 1 | 25.00000000 BTC |
| 10 years or more | 0 | 0.00000000 BTC |

### By year the output was created

| Year | Exposed outputs | Exposed value |
| --- | ---: | ---: |
| 2016 | 1 | 25.00000000 BTC |
| 2020 | 1 | 9.00000000 BTC |
| 2024 | 2 | 1.40000000 BTC |

_Covers outputs created inside the scanned range only. Outputs created before the first scanned height are not tracked. Issued supply is the protocol subsidy schedule through the last scanned height, an upper bound on spendable supply._

## Quantum readiness

How exposure formed and changed over time, what creates it today, how concentrated it is, and how much block space a migration would need. Definitions are in `docs/quantum-analysis.md`.

### Exposure over time

Year-end values (the last point is the last scanned block). Monthly values are in the JSON report.

| Year | By design | By reuse | Exposed total | Hash protected | Share of issued supply | Share of tracked value |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2016 | 26.00000000 BTC | 10.00000000 BTC | 36.00000000 BTC | 41.00000000 BTC | 36.00% | 46.75% |
| 2020 | 26.00000000 BTC | 0.00000000 BTC | 26.00000000 BTC | 49.90000000 BTC | 17.33% | 34.26% |
| 2024 | 25.90000000 BTC | 9.50000000 BTC | 35.40000000 BTC | 40.80000000 BTC | 17.70% | 46.46% |

How long the keys behind today's exposed value have been public: since creation for outputs exposed by design, since the later of creation and the first reveal for outputs exposed by reuse.

| Exposed for | Outputs | Value | By design | By reuse |
| --- | ---: | ---: | ---: | ---: |
| less than 1 year | 3 | 10.40000000 BTC | 0.90000000 BTC | 9.50000000 BTC |
| 1 to 5 years | 0 | 0.00000000 BTC | 0.00000000 BTC | 0.00000000 BTC |
| 5 to 10 years | 1 | 25.00000000 BTC | 25.00000000 BTC | 0.00000000 BTC |
| 10 to 15 years | 0 | 0.00000000 BTC | 0.00000000 BTC | 0.00000000 BTC |
| 15 years or more | 0 | 0.00000000 BTC | 0.00000000 BTC | 0.00000000 BTC |

### What makes value exposed

Value that became exposed per year, by cause, and exposed value that was spent.

| Year | Created by design | Sent to a revealed key | Revealed by a spend | Exposed and spent | Net change |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2016 | 26.00000000 BTC | 0.00000000 BTC | 10.00000000 BTC | 0.00000000 BTC | 36.00000000 BTC |
| 2020 | 0.00000000 BTC | 0.00000000 BTC | 0.00000000 BTC | 10.00000000 BTC | -10.00000000 BTC |
| 2024 | 0.90000000 BTC | 0.00000000 BTC | 9.50000000 BTC | 1.00000000 BTC | 9.40000000 BTC |

### New outputs

Share of newly created value per year that is exposed from the start: by design (P2PK, bare multisig, Taproot) or because it goes to a key or script hash already revealed (share of new hash protected value). Value in flight is the value spent from hash protected outputs, whose keys appear only at broadcast and are open to a short-range attack until confirmation.

| Year | New value | Exposed by design | Sent to revealed hashes | Taproot share | Value in flight per block |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2016 | 127.00000000 BTC | 20.47% | 0.00% | 0.79% | 0.05000000 BTC |
| 2020 | 10.90000000 BTC | 0.00% | 0.00% | 0.00% | 0.20000000 BTC |
| 2024 | 40.30000000 BTC | 2.23% | 0.00% | 2.23% | 0.30000000 BTC |

Taproot spends by path (BIP-360 P2MR keeps only the script path):

| Year | Key path | Script path | Key path share |
| --- | ---: | ---: | ---: |
| 2024 | 1 | 0 | 100.00% |

### Concentration of exposed value

Exposed value is held by 4 units (4 identified by public key, 0 by locking script). Half of it sits behind 1 of them, 90% behind 2, and 99% behind 4: the number of keys an attacker would need to break for each share. No key is identified.

| Largest units | Share of exposed value |
| --- | ---: |
| top 1 | 70.62% |
| top 10 | 100.00% |
| top 100 | 100.00% |
| top 1,000 | 100.00% |

| Exposed value per key or script | Units | Value |
| --- | ---: | ---: |
| below 1 BTC | 2 | 1.40000000 BTC |
| 1 to 10 BTC | 1 | 9.00000000 BTC |
| 10 to 100 BTC | 1 | 25.00000000 BTC |
| 100 to 1,000 BTC | 0 | 0.00000000 BTC |
| 1,000 BTC and above | 0 | 0.00000000 BTC |

_Outputs locked to the same public key count as one unit across P2PK, Taproot, and revealed P2PKH, P2WPKH, and single-key P2SH outputs. Multisig and other scripts count per script, and keys hidden in them are not merged, so unit counts are an upper bound on the keys an attacker needs._

### Early mining outputs and long dormant value

Unspent P2PK coinbase outputs created before 2011: 0 outputs, 0.00000000 BTC, all with visible keys. Under a legacy signature sunset (BIP-361), long dormant value is the part least likely to migrate:

| Unspent for | Outputs | Value | Of which exposed |
| --- | ---: | ---: | ---: |
| less than 1 year | 3 | 40.30000000 BTC | 1.40000000 BTC |
| 1 to 5 years | 2 | 10.90000000 BTC | 9.00000000 BTC |
| 5 to 10 years | 1 | 25.00000000 BTC | 25.00000000 BTC |
| 10 to 15 years | 0 | 0.00000000 BTC | 0.00000000 BTC |
| 15 years or more | 0 | 0.00000000 BTC | 0.00000000 BTC |

### Migration capacity model

Days of block space needed to move outputs into post-quantum outputs, one output per transaction, at three shares of block space. Outputs locked to a point that is not on the curve are left out: no one can move them.

| Set | Outputs | Count | Value | Full blocks | 100% of blocks | 25% | 10% |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| exposed | all outputs | 4 | 35.40000000 BTC | 0.00 | 0.0 minutes | 0.0 minutes | 0.1 minutes |
| exposed | 0.01 BTC and above | 4 | 35.40000000 BTC | 0.00 | 0.0 minutes | 0.0 minutes | 0.1 minutes |
| exposed | 1 BTC and above | 2 | 34.00000000 BTC | 0.00 | 0.0 minutes | 0.0 minutes | 0.0 minutes |
| exposed | 10 BTC and above | 1 | 25.00000000 BTC | 0.00 | 0.0 minutes | 0.0 minutes | 0.0 minutes |
| tracked, valid keys | all outputs | 6 | 76.20000000 BTC | 0.00 | 0.0 minutes | 0.0 minutes | 0.1 minutes |
| tracked, valid keys | 0.01 BTC and above | 6 | 76.20000000 BTC | 0.00 | 0.0 minutes | 0.0 minutes | 0.1 minutes |
| tracked, valid keys | 1 BTC and above | 4 | 74.80000000 BTC | 0.00 | 0.0 minutes | 0.0 minutes | 0.1 minutes |
| tracked, valid keys | 10 BTC and above | 2 | 63.90000000 BTC | 0.00 | 0.0 minutes | 0.0 minutes | 0.0 minutes |

Cost of spending a post-quantum output afterwards (one input, two outputs):

| Scheme | Public key | Signature | Input vbytes | Transactions per block | Throughput vs today |
| --- | ---: | ---: | ---: | ---: | ---: |
| secp256k1 Schnorr (today) | 32 B | 64 B | 65.5 | 6,172 | 100.0% |
| FN-DSA-512 (Falcon) | 897 B | 666 B | 432.2 | 1,891 | 30.6% |
| ML-DSA-44 | 1,312 B | 2,420 B | 974.5 | 933 | 15.1% |
| SLH-DSA-128s | 32 B | 7,856 B | 2,013.5 | 473 | 7.7% |

_Capacity estimate, not a forecast. Migration spends legacy inputs into small post-quantum outputs (a 32 byte witness program, as in BIP-360 P2MR); post-quantum signature sizes matter when those outputs are spent later, which the spend cost table shows. 'Inputs only' assumes ideal consolidation._

### Mining rewards

26.00000000 BTC of 78.00000000 BTC paid in coinbase outputs (33.33%) went to keys that were exposed when paid.

| Year | Coinbase value | Exposed | Exposed by design | Sent to revealed keys |
| --- | ---: | ---: | ---: | ---: |
| 2016 | 78.00000000 BTC | 33.33% | 26.00000000 BTC | 0.00000000 BTC |

_Exposed at creation: paid to P2PK, bare multisig, or Taproot, or to a key or script hash that an earlier spend had revealed. Pools that pay rewards again and again to one P2PKH address show up in the second group._

### How long value waits before it moves

Age of tracked outputs when spent, and, for outputs that were exposed when spent, how long their key had been public. Exposed value that moves quickly leaves a short window for a long-range attack; exposed value that sits for years leaves a long one.

| Age | Spent outputs | Value | Exposed for | Exposed outputs | Exposed value |
| --- | ---: | ---: | --- | ---: | ---: |
| under 1 hour | 5 | 102.00000000 BTC | under 1 hour | 2 | 11.00000000 BTC |
| 1 hour to 1 day | 0 | 0.00000000 BTC | 1 hour to 1 day | 0 | 0.00000000 BTC |
| 1 day to 1 week | 0 | 0.00000000 BTC | 1 day to 1 week | 0 | 0.00000000 BTC |
| 1 week to 1 month | 0 | 0.00000000 BTC | 1 week to 1 month | 0 | 0.00000000 BTC |
| 1 month to 1 year | 0 | 0.00000000 BTC | 1 month to 1 year | 0 | 0.00000000 BTC |
| 1 to 5 years | 0 | 0.00000000 BTC | 1 to 5 years | 0 | 0.00000000 BTC |
| 5 to 10 years | 0 | 0.00000000 BTC | 5 to 10 years | 0 | 0.00000000 BTC |
| 10 years or more | 0 | 0.00000000 BTC | 10 years or more | 0 | 0.00000000 BTC |

Value spent each year, split by when its key became public: before the spend (long exposure) or only in the spend itself (short exposure, the window between broadcast and confirmation).

| Year | Spent value | Long exposure | Short exposure | Short share |
| --- | ---: | ---: | ---: | ---: |
| 2016 | 50.00000000 BTC | 0.00000000 BTC | 50.00000000 BTC | 100.00% |
| 2020 | 12.00000000 BTC | 10.00000000 BTC | 2.00000000 BTC | 16.67% |
| 2024 | 40.00000000 BTC | 1.00000000 BTC | 39.00000000 BTC | 97.50% |

_Ages are counted in blocks, at 144 blocks a day, so bucket edges are approximate. Short exposure is value whose key stayed hidden behind a hash until the spend: an attacker who can break a key within the time a transaction waits for its first confirmation could still take it. Long exposure is value whose key was public before the spend._

### Dust and uneconomical outputs

Unspent outputs worth less than the fee to spend them. They are unlikely to move, so exposed ones among them are unlikely ever to migrate.

| Threshold | Outputs | Value | Exposed outputs | Exposed value |
| --- | ---: | ---: | ---: | ---: |
| Dust (Bitcoin Core rule, 3 sat/vB) | 0 | 0.00000000 BTC | 0 | 0.00000000 BTC |
| Worth less than spending at 10 sat/vB | 0 | 0.00000000 BTC | 0 | 0.00000000 BTC |
| Worth less than spending at 50 sat/vB | 0 | 0.00000000 BTC | 0 | 0.00000000 BTC |

_Dust follows the Bitcoin Core rule at 3 sat/vB; bare multisig uses a 1-of-3 compressed script as an estimate. Uneconomical means the output is worth less than the fee to spend it at that rate. Such outputs are unlikely to move, so exposed ones among them are unlikely ever to migrate to post-quantum outputs._

## Yearly series

Years are UTC calendar years of the block timestamp. The monthly series is in the JSON report and in `--format csv --period month`.

| Year | Blocks | Signatures | Schnorr | Low-R | High-S | Repeated nonce | Known nonce | SIGHASH_NONE | Exposed value created |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2016 | 2 | 1 | 0.00% | 100.00% | 0.0000% | 1 | 0 | 0 | 25.00000000 BTC |
| 2020 | 1 | 2 | 0.00% | 100.00% | 0.0000% | 2 | 0 | 0 | 9.00000000 BTC |
| 2024 | 1 | 4 | 25.00% | 33.33% | 0.0000% | 1 | 2 | 1 | 1.40000000 BTC |
| **All years** | 4 | 7 | | | | 4 | 2 | 1 | 35.40000000 BTC |

## Practice rates per year

Rates per million signatures in the metric's denominator (see Signature practice rates). Exact counts and rates for every metric and month are in the CSV files.

| Year | High-S | Non-strict DER | Uncompressed keys | SIGHASH_SINGLE bug | Non-standard sighash | Short nonce | Repeated nonce |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2016 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1,000,000.0 |
| 2020 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1,000,000.0 |
| 2024 | 0.0 | 0.0 | 0.0 | 333,333.3 | 0.0 | 0.0 | 250,000.0 |

## Signatures by input type per year

| Year | p2pkh | p2tr-key | p2wpkh |
| --- | ---: | ---: | ---: |
| 2016 | 1 | 0 | 0 |
| 2020 | 1 | 0 | 1 |
| 2024 | 2 | 1 | 1 |
