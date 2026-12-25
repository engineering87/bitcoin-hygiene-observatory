# Quantum resistance: analysis and statistics plan

This document sets out what the Observatory should measure about Bitcoin's exposure to a cryptographically relevant quantum computer (CRQC), why, and how. It separates what is established, what is estimated by others, and what the Observatory can measure from its own node. References are listed at the end; figures from third parties carry their date because they change.

## 1. Threat model

Bitcoin signs with ECDSA and BIP340 Schnorr over secp256k1. Shor's algorithm solves the elliptic curve discrete logarithm problem, so a CRQC could derive a private key from its public key. Hash functions (SHA-256, RIPEMD-160) lose only part of their security margin to Grover's algorithm and are not the weak point. The risk is therefore theft of coins whose public key the attacker can see, not a break of consensus or of the supply rules.

Two attack modes follow from when the key becomes visible:

| Mode | Target | Time available to the attacker | Measurable from the chain |
| --- | --- | --- | --- |
| Long-range | Unspent outputs whose key is already public: P2PK, bare multisig, and Taproot by design; reused P2PKH, P2WPKH, P2SH, and P2WSH by behavior | Unbounded | Yes: this is the core census |
| Short-range | Any spend, between broadcast and confirmation, when the key appears in the transaction | Minutes | Partly: the value that passes through this window per block |

Exposure outside the chain (shared extended public keys, wallet metadata) is real but invisible on chain and out of scope.

## 2. State of the art (December 2026)

**Resource estimates are falling fast.** The Google Quantum AI white paper of March 2026 estimated that breaking 256-bit ECDLP on secp256k1 needs fewer than 500,000 physical qubits, about 1,200 to 1,450 logical qubits, with a runtime of minutes. A December 2026 preprint from Google Quantum AI and KTH estimates that a network of at most 13 such machines could recover a key in about 21 seconds, which brings short-range attacks within a block interval. IonQ published in September 2026 the first estimate compiled down to hardware: 1,457 logical qubits, 19,397 physical qubits on a trapped-ion design, and about 26 days per key. A slow machine of that kind threatens long-range targets only; a fast one also threatens transactions waiting for confirmation. All are estimates for machines that do not exist yet.

**Bitcoin's proposals are drafts.** BIP-360 (first P2QRH, renamed P2TSH in September 2025 and P2MR in February 2026) was merged into the BIP repository as a draft on 11 February 2026. It removes the Taproot key path so that new outputs are protected against long-range attacks only; it adds no post-quantum signature scheme. BIP-361 (Post Quantum Migration and Legacy Signature Sunset) proposes to block payments to legacy outputs and later freeze legacy spends; it states that over 34% of all bitcoin had a revealed public key on 1 March 2026. Neither has an activation timeline. On 3 December 2026 nine Bitcoin Core contributors, writing as individuals, made post-quantum signatures their top priority and committed to draft proposals by the end of January 2027: a signature scheme, its use in Script, and at least one new output type. P2MR in BIP-360 uses witness version 2 with a 32-byte program, so the census counts outputs of that shape from schema 8 on.

**Post-quantum signatures are standardized but large.** NIST finalized ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in 2024; FN-DSA (Falcon, FIPS 206) is expected to become final in late 2026 or early 2027. Sizes in bytes:

| Scheme | Public key | Signature | Total |
| --- | ---: | ---: | ---: |
| secp256k1 Schnorr (today) | 32 | 64 | 96 |
| FN-DSA-512 (Falcon-512) | 897 | 666 | 1,563 |
| ML-DSA-44 | 1,312 | 2,420 | 3,732 |
| SLH-DSA-128s | 32 | 7,856 | 7,888 |

**Exposure estimates have grown to about 7 million BTC.** Project Eleven counted 6,262,905 BTC (January 2025, cited by Chaincode Labs); Glassnode measured 6.04 million BTC, 30.2% of issued supply, of which 1.92 million structural and 4.12 million operational (May 2026); the Coinbase advisory board on quantum computing estimated about 7 million (June 2026), much of it in active exchange cold wallets that reuse addresses; Binance Research, with Glassnode data of 10 November 2026, reported 7.12 million BTC, 35.4% of issued supply. CoinShares argued in February 2026 that of about 1.6 million BTC in P2PK outputs only about 10,200 BTC sit in outputs large enough to matter to the market. The Human Rights Foundation reported 1.72 million BTC in early, likely dormant output types plus 4.49 million recoverable by migration (October 2025). Several of these figures attribute exposure to custodians from off-chain labels; the census measures only what the chain shows.

**Classical weaknesses keep appearing in signers, not in the curve.** A study of over ten billion signatures (arXiv 2612.18307, accepted at NDSS 2027) recovered 678 Bitcoin Taproot keys holding about 103 BTC from nonces whose lowest 6 bits were fixed; Ledger traced a similar pattern to a random number function in older Bitcoin app versions and fixed it in version 2.6.0. Such a bias is invisible in the public nonce commitment and is found only with the signed message digests, which the Observatory never computes (see section 4.5). On 5 December 2026 OpenAI and Anthropic said that unreleased models had found weaknesses in some mathematics behind internet cryptography; the statement names no algorithm and says the NIST post-quantum standards are not affected. Whatever breaks a discrete logarithm, quantum or classical, the set at risk is the same: the outputs whose public key is visible, which is what the census counts.

**Migration is limited by coordination more than by block space.** Galaxy Research counted 159.6 million unspent outputs: moving all of them needs about 121 days of full blocks, while the 17.1 million outputs of at least 0.01 BTC, holding 99.6% of bitcoin, need about 16 days; it also reports that 17.9% of bitcoin has not moved for more than ten years. Presidio Bitcoin estimates that with a quarter of block space, about 90% of value could move in about four days.

## 3. What the Observatory adds

Existing estimates are point-in-time snapshots from closed or partly documented pipelines. The Observatory can add:

- the same census from open code that anyone can rerun on their own node, checked by `bho verify`;
- full history: how exposure grew, which behaviors caused it, and whether migration has started;
- the link between quantum exposure and classical key hygiene (reuse, weak nonces, invalid keys), measured with the same denominators;
- migration models computed from the actual unspent output distribution, with stated assumptions.

## 4. Statistics catalog

Status: **existing** means already in the report; **planned** means proposed here. Every statistic is aggregate: no per-key or per-address lists are published (see ETHICS.md).

### 4.1 Exposure at rest (long-range)

| Statistic | Definition | Status |
| --- | --- | --- |
| Exposed value and outputs | Unspent value whose public key is visible on chain | existing |
| By mechanism | Structural (P2PK, P2MS, P2TR) versus operational (reused key hashes and scripts) | existing |
| By class, value range, creation year, dormancy | Breakdowns of the exposed set | existing |
| Share of issued supply | Exposed value over the exact subsidy schedule | existing |
| Early coinbase P2PK | Unspent P2PK coinbase outputs created before 2011, the pattern associated with early miners | existing |
| Exposure concentration | Exposed value per key in buckets (below 1, 1 to 10, 10 to 100, 100 to 1,000, 1,000 BTC and above); number of keys that hold half, 90%, and 99% of exposed value. This sizes how many Shor runs an attacker needs for a given share. Aggregate only. | existing |
| Multisig threshold exposure | For bare multisig and revealed multisig scripts, whether at least m keys are visible | not needed: a revealed multisig script shows all its keys at once, so any revealed m of n script has all n keys visible |
| Exposure through any encoding of a key | Once a public point is visible anywhere (a P2PK or Taproot output, a bare multisig, a spend, a revealed script, a Taproot internal key), P2PKH outputs to its compressed or uncompressed hash, P2WPKH outputs to its compressed hash, and P2SH-P2WPKH outputs to it count as exposed. Gifts to the P2PKH address of the genesis key are the best known case. | existing (schema 8) |
| Exposure history | Exposed value by mechanism at the end of every year and month of the scan, recorded during the scan | existing |
| Whole-set dormancy | Age distribution of all tracked unspent value, exposed or not: under a legacy sunset (BIP-361), long-dormant value is the part least likely to migrate | existing |

### 4.2 Behavior that creates exposure

| Statistic | Definition | Status |
| --- | --- | --- |
| New output types | Share of newly created outputs and value per period by type (P2PK, P2PKH, P2SH, SegWit v0, Taproot) | existing |
| Exposed by design at creation | Share of new value sent to P2TR, P2PK, and bare multisig per period: the structural exposure being added today | existing |
| Reuse at creation | Share of new outputs and value sent to a key hash or script already revealed at that moment, per period | existing |
| Re-exposure rate | Value newly exposed per period (created exposed, or revealed by a spend of a sibling output) against value removed from exposure (exposed outputs spent) | existing |
| Taproot spend paths | Share of Taproot spends using the key path versus the script path, which bears on BIP-360 (P2MR removes the key path) | existing |
| Post-quantum output readiness | Outputs in the P2MR format of BIP-360 (witness v2, 32-byte program) and other unassigned witness versions, created, spent, and unspent per year. Not active today, so anyone can spend them; the count shows experiments now and adoption if a soft fork ever activates a version. | existing (schema 8) |

### 4.3 Short-range exposure

| Statistic | Definition | Status |
| --- | --- | --- |
| Value in flight | Value spent per block from hash-protected output types, whose keys appear in the spending transaction. | existing |
| Short exposure only | Value spent per year whose key was hidden until the spend itself, against value whose key was already public (long exposure). Only the first is protected by hashing until broadcast, so it is the part that a fast attacker could still take within the confirmation window. | existing (schema 8) |
| Exposure age | Exposed unspent value by how long its key has been public: since creation for structural exposure, since the later of creation and first reveal for reuse. This shows how long value has sat in reach of a long-range attack. | existing |

### 4.4 Migration capacity model

Computed from the real unspent output distribution with explicit assumptions, never presented as a forecast:

- vbytes to spend each output, with its current input type, into one post-quantum output (a 32-byte commitment, the same size for every scheme);
- the cost of spending such an output later, per scheme (FN-DSA-512, ML-DSA-44, SLH-DSA-128s) with the witness discount, against Schnorr today;
- days of full blocks to migrate the exposed set, the whole tracked set, and the outputs above 0.01, 1, and 10 BTC, at 100%, 25%, and 10% of block space;
- the same figures for exposed value only, which is the urgent part.

Validation: the totals must stay comparable with Galaxy Research (121 days for all outputs, 16 days above 0.01 BTC) once the scan covers the same height.

### 4.5 Classical cryptography beside quantum risk

| Statistic | Definition | Status |
| --- | --- | --- |
| Nonce reuse, known nonces, invalid and trivial keys | Rules KH-NR-001 to 004, KH-KEY-003 and 004 | existing |
| Nonce commitment grinding | Leading zero bits of r and R against a uniform nonce, leaving out commitments of 32 or more bits. An excess shows signers searching for short commitments. It is not a randomness test of the secret nonce: x(kG) looks uniform whatever the bias of k. | existing (schema 7, reframed in 8) |
| Biased secret nonces | Fixed bits or small ranges in the secret nonce, as in the 2026 Taproot recoveries. Detection needs message digests and lattice methods, which the Observatory excludes by design (ETHICS.md). | not measured |
| Short nonce indicator | ECDSA r or Schnorr R below 2^224 (32 or more leading zero bits). Random nonces hit this with probability 2^-32, so a cluster means nonces searched for or taken from a small known set. It does not detect biased secret nonces, which look uniform in r. Counted, never attacked. | existing |
| Low-R and Schnorr adoption | Signature software in use per period | existing |
| Key reuse across schemes | The same x coordinate used for ECDSA and Schnorr signatures, which BIP340 advises against | existing |

## 5. Implementation

Implemented in database schema 5 and report schema 5, extended in schema 6:

1. Per-block tables record new outputs by class (`output_creation`), inputs and spent value by class (`input_coverage`), and what changed exposure in the block (`exposure_flows`).
2. Each unspent output carries a coinbase flag and an `exposed` flag. The flag is set at creation (by design, or because the key or script hash was already revealed) and updated when a later spend reveals the key. Running totals live in `exposure_totals`.
3. At the first block of each new month, the totals are copied to `exposure_snapshots`, labelled with the month that ended. This costs one small insert per month instead of a query over the unspent set.
4. `bho verify` recomputes exposure from the revealed hash tables and compares it with the incremental flag, and compares the running totals with the outputs table.
5. The report adds concentration, dormancy, early coinbase, and the migration model (`quantum` object), the short nonce rule (KH-NR-005), and the cross-scheme key rule (KH-KEY-005). The dashboard and CSV files carry the new series.

Multisig thresholds needed no extra data: a bare multisig output or a revealed multisig script shows all its keys at once. Schema 6 links every revealed key hash and single-key script hash to the key that revealed it, so concentration counts real keys across P2PK, Taproot, P2PKH, P2WPKH, and single-key P2SH outputs, and the exposure age table measures how long keys have been public. The same link gives the value still held by keys whose private key is publicly computable (classical risk, reported beside quantum risk).

Schema 7 adds three views that bear on migration. Mining rewards measure how much of each year's new supply was exposed the moment it was paid, by design or because the miner sent it to a key already public. Holding time measures how long exposed value stayed exposed before it moved, which is the window an attacker with a CRQC would have had. Dust and uneconomical outputs measure exposed value that is worth less than the fee to move it, so it is unlikely to migrate under any plan that relies on owners spending.

Schema 8 makes exposure follow the public point rather than the hash that was revealed. Each key that becomes visible yields the hashes of its encodings and of its P2SH-P2WPKH script, recorded like any revealed hash, so outputs to the same key in another form become exposed at once and later payments to them are counted as reuse. Keys known only compressed are not expanded to the uncompressed form, which needs a square root per key for a pattern wallets rarely produce. Schema 8 also adds the P2MR format to the special outputs, the short exposure series, and reframes the nonce statistic as grinding. Schema 9 follows each tapscript spend over its own stack, so a key that verified a signature counts as public even when the witness, not the script, carried it.

Databases from earlier schema versions must be rebuilt with a new scan.

## 6. Ethics

Concentration statistics state how many keys hold how much exposed value, never which keys. Exposure history and reuse statistics describe behavior over time, not individuals. The migration model publishes assumptions and inputs so that it is read as a capacity estimate, not a prediction of when a CRQC will exist.

## References

- Babbush, Zalcman, Gidney, et al., Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations, Google Quantum AI, March 2026: https://arxiv.org/pdf/2603.28846
- Analysis of the March 2026 estimates (logical qubits and runtime), arXiv 2608.23785: https://arxiv.org/pdf/2608.23785
- Khattar, Zalcman, Ekera, Babbush, Gidney, Quantum attacks on elliptic curve cryptography within the block times of most cryptocurrencies, December 2026, as reported by Decrypt: https://decrypt.co/384889/google-13-quantum-computers-crack-bitcoin-21-seconds
- BIP-360 history and status, as reported by Secria: https://secria.me/blog/is-bitcoin-quantum-safe/
- BIP-360, Pay to Merkle Root (P2MR): https://raw.githubusercontent.com/bitcoin/bips/master/bip-0360.mediawiki
- IonQ end-to-end resource estimate for secp256k1, as reported by The Quantum Insider: https://thequantuminsider.com/2026/09/08/ionq-estimates-20000-qubit-machine-could-break-bitcoin-secp256k1-26-days/
- Bitcoin developers to draft post-quantum proposals by January 2027, ForkLog: https://forklog.com/en/bitcoin-developers-to-draft-post-quantum-security-proposals-by-january-2027/
- Coinbase advisory board quantum report, The Block: https://www.theblock.co/post/404685/coinbase-quantum-report-flags-exchange-cold-wallets-among-millions-of-bitcoin-exposed-by-address-reuse
- Binance Research, 35.4% of supply with exposed keys, Crypto Briefing: https://cryptobriefing.com/binance-research-bitcoin-exposed-public-keys/
- CoinShares, 10,200 BTC face real quantum risk, The Block: https://www.theblock.co/post/388969/coinshares-says-only-10200-btc-face-real-quantum-risk
- Harvesting Private Keys at Internet Scale: A Ten Billion Signature Study of Weak Nonces in Digital Signatures, arXiv 2612.18307: https://papers.cool/arxiv/2612.18307
- Taproot nonce flaw and Ledger fix, The Hacker News: https://thehackernews.com/2026/12/flawed-signatures-let-researchers.html
- Joint statement from OpenAI and Anthropic on recent advances in cryptography: https://openai.com/index/joint-statement-recent-advances-cryptography/
- BIP-361, Post Quantum Migration and Legacy Signature Sunset: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0361.mediawiki
- NIST FIPS 206 status and signature sizes, pqc-forum: https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/1HXzjlMUU6Y/m/HUXz-ml0AQAJ
- Cloudflare, ML-DSA will have to do (SLH-DSA sizes): https://blog.cloudflare.com/ml-dsa-will-have-to-do/
- Chaincode Labs report summary, ForkLog: https://forklog.com/en/chaincode-labs-sizes-up-the-quantum-threat-to-bitcoin/
- Chaincode Labs, Bitcoin and Quantum Computing (long-range and short-range attacks): https://delvingbitcoin.org/t/bitcoin-and-quantum-computing/1730
- Glassnode, Measuring Bitcoin's Quantum-Exposed Supply: https://insights.glassnode.com/measuring-bitcoins-quantum-exposed-supply/
- Human Rights Foundation, The Quantum Threat to Bitcoin: https://hrf.org/latest/the-quantum-threat-to-bitcoin
- Galaxy Research migration estimates, as reported by edgeX: https://pro.edgex.exchange/en-US/news/article/bitcoin-post-quantum-migration-galaxy-research
- Presidio Bitcoin, Bitcoin Quantum Readiness: https://github.com/presidiobtc/bitcoin-quantum
- Downtime Required for Bitcoin Quantum-Safety, arXiv 2410.16965: https://arxiv.org/html/2410.16965v1
