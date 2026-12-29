# Methodology

This document states how the Bitcoin Hygiene Observatory produces its numbers, so that published results can be read, checked, and reproduced.

## Data source

All data comes from a fully validating, unpruned Bitcoin Core node through JSON-RPC (`getblock` with verbosity 3, which includes the spent output of every input). The node validates every block itself; the Observatory trusts no third-party data provider. A scan covers confirmed blocks only, from the first scanned height to a margin of confirmations below the tip (six by default). Mempool and unconfirmed transactions are out of scope.

## Units of analysis

| Unit | Definition |
| --- | --- |
| Input | A non-coinbase transaction input. |
| Signature | An ECDSA or BIP340 signature extracted from an input, parsed from known positions in P2PK, P2PKH, P2WPKH, P2SH-P2WPKH, and Taproot key path spends, and from strictly encoded stack items in multisig, P2SH, P2WSH, and Taproot script path spends whose script contains signature checking opcodes. |
| Attributed signature | A signature whose public key is known without computing message digests: single-key templates, Taproot key path spends, and the signature checks of Taproot script path spends (see below). |
| Tracked output | A P2PK, bare multisig, P2TR, P2PKH, P2WPKH, P2SH, or P2WSH output created in the scanned range. Only unspent tracked outputs are kept. Genesis block outputs are excluded, because Bitcoin Core never adds them to the UTXO set. |
| Period | UTC calendar year or month of the block header timestamp. |

## Signature attribution in Taproot script paths

A script path spend carries its script and the stack it ran on. The Observatory runs the script over that stack to see which item each signature check consumed as the signature and which as the key, wherever the check sits: after a hash lock or a timelock, in a branch, in a `CHECKSIGADD` policy, or against a key pushed by the witness. Nothing is verified and nothing is hashed: the transaction is in a block, so every check passed, and values that only a hash or a comparison could produce stay unknown. When the path depends on such a value, or the script uses an opcode that is not followed, simpler position rules apply (a leaf that starts with its checks), and any signature left over has no key. Spends that are valid without running the script (a leaf version other than tapscript, or an `OP_SUCCESS` opcode) yield no signatures, because nothing checked them. The report counts those by script shape, a template with every push replaced by its length, so the gap stays visible and its cause readable.

## Extraction coverage

Not every input carries a signature (hash locks, timelocks, anyone-can-spend scripts), and some non-standard scripts cannot be parsed safely. Every report states, per class of spent output, how many inputs yielded at least one signature. Rates are computed over extracted signatures, so this table defines what the rates represent.

## Identity of values

Nonce commitments, normalized `s` values, and public keys are compared through BLAKE2b digests (12, 8, and 12 bytes). At mainnet scale the probability of any accidental collision is far below one in a billion, so equality results are exact for practical purposes. ECDSA `r` and BIP340 `R` share one index, so a nonce reused across schemes is detected.

## Rules and statistics

Every rule is a deterministic query over the census database; definitions, conditions, and known false positives are in [rules.md](rules.md). Every rate is reported with its count, its denominator (all signatures, ECDSA signatures, or attributed signatures), and a rate per million.

## Signature and script hygiene

Beyond the rules, the report describes the population. Nonce commitment grinding compares the leading zero bits of every `r` and `R` with what a uniform nonce produces; an excess shows signers searching for short commitments, and is a population signal, not a finding about any key. Multisig composition counts threshold policies by where they were revealed (bare, P2SH, P2WSH, tapscript) and flags uncompressed, duplicate, and invalid keys. Special outputs count anchors, outputs in the P2MR format of the draft BIP-360 (witness version 2, 32-byte program), other outputs to unassigned witness versions (all spendable by anyone today), and invalid version 0 programs (spendable by no one).

## Quantum exposure

An unspent output counts as exposed when its public key is visible on chain: by design for P2PK, bare multisig, and Taproot, or because the key behind its hash became visible elsewhere (P2PKH, P2WPKH, P2SH-P2WPKH), or because a spend revealed the script it reuses (P2SH, P2WSH). Outputs locked to invalid keys are burned and excluded. Shares are given against tracked unspent value and against issued supply, computed exactly from the subsidy schedule through the last scanned height (an upper bound on spendable supply). The census measures exposure; it makes no prediction about when a cryptographically relevant quantum computer will exist.

## Known limitations

- Exposure follows the public point. Once a key is visible anywhere on chain, outputs to the hash of its compressed or uncompressed form (P2PKH), of its compressed form (P2WPKH), and to its P2SH-P2WPKH script count as exposed, so gifts to the P2PKH address of the genesis key are exposed. Two links are still missing, so exposure remains a lower bound: a key seen only compressed or x-only is not expanded to its uncompressed form, and outputs to single-key P2SH or P2WSH scripts (`<key> CHECKSIG`) of a key revealed elsewhere are not linked.
- Keys in the hybrid encoding (prefix 06 or 07), valid in early consensus, are not recognized: their outputs are counted as untracked.
- Multisig composition counts `OP_CHECKMULTISIG` policies with up to 16 keys and tapscript policies in the `CHECKSIGADD` form with up to 16 keys. Tapscript chains of `CHECKSIGVERIFY` ending in a signature check count as n-of-n. Larger policies, such chains in legacy scripts, and aggregated keys (MuSig2, FROST), which look like single keys on chain, are not counted. Each spend counts once, so a policy spent many times counts many times.
- The nonce commitment statistic measures grinding for short `r` or `R`, not the quality of the secret nonce: `x(kG)` looks uniform whatever the bias of `k`. Biased secret nonces, such as the fixed low bits behind the 2026 Taproot key recoveries, can be found only with the signed message digests, which the tool never computes. A nonce reused many times counts each time; read a high score together with KH-NR-001.
- The two duplicate coinbase transactions of 2010 (BIP30) keep the height of their first occurrence; Bitcoin Core keeps the second. Values and counts are unaffected.
- Block timestamps are not monotonic. A block timestamped before its predecessor across a month boundary can shift a month-end snapshot by a block or two.
- Legacy multisig signatures are not attributed, since matching them to keys would need message digests. A few tapscript signatures, whose check depends on a hash, a comparison, or an opcode that is not followed, have no key either: 4 of 9.3 million on testnet4 to height 100000. The report counts them by script shape, and repeated nonces without a key are reported under KH-NR-003.
- The table of publicly known nonces and keys covers `k` from 1 to 1024 and `k = 1/2`.
- Scans that do not start at genesis miss earlier signatures and outputs; reports state this as a caveat.

## Reproducibility

A published result is a bundle written by `bho export`. Before export, `bho verify` checks the census against totals the node computes itself (see [validation.md](validation.md)). The bundle's `manifest.json` records the verification result, the tool version, database and report schema versions, chain, height range, hash of the last covered block, Bitcoin Core version, and a SHA-256 checksum for every file. Anyone with a synced node can rerun the same tool version over the same range and compare the figures.

## Ethics

Results are published with redacted evidence only. The tool computes no private keys and no message digests. See [ETHICS.md](../ETHICS.md).
