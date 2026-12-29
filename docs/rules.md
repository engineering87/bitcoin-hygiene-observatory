# Rule catalog

Rule identifiers are stable. A rule whose meaning changes gets a new identifier, and the old one is deprecated.

All rules run over the SQLite database built by `bho scan`. The relevant tables are:

- `signatures`: one row per extracted signature, with digests of the nonce commitment, of the normalized `s` (`min(s, n - s)`), and of the signing public key when it can be attributed without computing message digests, plus the sighash byte, encoding flags, the input type, and a `height:tx_index:vin` locator.
- `outputs`: unspent tracked outputs (P2PK, bare multisig, P2TR, P2PKH, P2WPKH, P2SH, P2WSH) with value, creation height, flags (invalid key, trivial key, coinbase), and an `exposed` flag maintained during the scan. Spent outputs are deleted.
- `input_coverage`: per block and spent output class, the number of inputs, how many yielded at least one signature, and the value they spent.
- `exposure_totals`, `exposure_flows`, `exposure_snapshots`, `output_creation`: running exposure totals, what changed them in each block, month-end snapshots, and new outputs per block and class. They feed the quantum readiness statistics (`docs/quantum-analysis.md`).
- `revealed_key_hashes`: hashes of public keys that became visible anywhere on chain: in an output, in a spend, or in a revealed script.
- `revealed_script_hashes`: P2SH and P2WSH script hashes whose revealed script contains public keys, and the P2SH-P2WPKH script hashes of visible keys.

Keys are digested by their x coordinate, so the compressed, uncompressed, and x-only (BIP340) encodings of one key are the same key. Digests are BLAKE2b with 12 bytes for nonces and keys and 8 bytes for `s`. Comparing digests instead of raw values changes no result in practice: at mainnet scale the chance of any accidental collision is far below one in a billion.

## Nonce rules

ECDSA `r` is the x coordinate of `kG` reduced modulo `n`, and the BIP340 `R` value is the x coordinate of `kG`. Both are digested into one `nonce` column, so groups can span both schemes. Normalizing `s` prevents a malleated copy of one signature (`s` and `n - s`) from counting as two signatures.

### KH-NR-001: Nonce reuse under one public key (critical)

**Condition:** for some `(nonce, pubkey)` pair with a known key, at least two distinct normalized `s` values exist.

**Impact:** two signatures with the same nonce, the same key, and different digests expose the private key. Funds locked to that key must be considered compromised. The result reports how many such keys exist and the unspent value still locked to them (see Value at risk below).

**False positives:** none known for attributed keys. Identical signatures (same `s`) do not count here; they surface under KH-SIG-005.

### KH-NR-002: Nonce shared across different public keys (high)

**Condition:** a nonce group contains signatures by two or more distinct known keys.

**Impact:** indicates a broken, shared, or predictable random number source. Depending on the signer, the keys involved may be recoverable with additional information.

### KH-NR-003: Repeated nonce with an unattributed key (high)

**Condition:** a nonce group has at least two distinct normalized `s` values, contains at least one signature without an attributed key (multisig or script path), and is not already reported by KH-NR-001 or KH-NR-002.

**False positives:** signatures without a key are recognized by their shape, in scripts that contain signature checking opcodes. In P2SH, P2WSH, and bare multisig spends these are strictly encoded DER items; in the few Taproot script paths whose run cannot be followed, items of 64 or 65 bytes, at most as many as there are such opcodes. Data pushed on purpose in that shape can still enter the index. Taproot spends that are valid without any check (a leaf version other than tapscript, or an `OP_SUCCESS` opcode) are skipped, so nobody can forge a finding under another key.

### KH-NR-004: Signature with a publicly known nonce (critical)

**Condition:** the nonce commitment equals `x(kG)` for `k` from 1 to 1024, or for `k = 1/2 mod n`, whose x coordinate `00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63` is used on chain to produce shorter signatures. The table is built from public arithmetic on the generator point (`curve.py`).

**Impact:** a nonce that everyone knows reveals the signing key from one signature. No second signature is needed. The result reports the keys affected and the unspent value still locked to them.

**Reporting:** grouped by the known scalar, with signature counts and distinct keys. Groups of KH-NR-001 to 003 also carry a `known_nonce` label when their nonce is in the table.

### KH-NR-005: Short nonce commitment (medium)

**Condition:** the 32-byte nonce commitment (ECDSA `r` or BIP340 `R`) starts with four zero bytes, so it is below 2^224.

**Impact:** a random nonce does this with probability 2^-32, about one signature in four billion. Such a signature was searched for (grinding many nonces to shorten the signature) or uses a nonce from a small known set; a known nonce reveals the key (KH-NR-004). The commitment `x(kG)` looks uniform whatever the distribution of `k`, so this rule does not detect biased secret nonces: that needs the signed message digests, which the Observatory never computes. It counts these signatures and never attempts an attack.

**False positives:** the publicly known nonce for `k = 1/2` (KH-NR-004) also has this shape and is counted by both rules. Expect a few random hits on the full chain.

## Signature rules

### KH-SIG-001: High-S ECDSA signature (low)

**Condition:** ECDSA `s > n/2`. Non-standard under the LOW_S policy described in BIP146. Mostly historical.

### KH-SIG-002: Non-strict DER encoding (info)

**Condition:** the ECDSA signature fails the BIP66 strict DER check but parses with the lax parser. Such signatures can only appear before BIP66 activation.

### KH-SIG-003: SIGHASH_NONE signature (medium)

**Condition:** base sighash type `NONE` (ECDSA `sighash & 0x1f == 2`, BIP341 `sighash & 0x03 == 2`).

**Impact:** the signature commits to no outputs, so anyone who sees the unconfirmed transaction can redirect that input.

### KH-SIG-004: SIGHASH_SINGLE without a matching output (high)

**Condition:** a legacy (non-witness) ECDSA input signs with base type `SINGLE` at an input index greater than or equal to the number of outputs.

**Impact:** legacy signature hashing returns the constant 1 in this case, so the signature is valid for that key on any other legacy input. Segregated witness inputs (BIP143) and Taproot inputs are excluded because they do not share this behavior.

### KH-SIG-005: Duplicate signature (info)

**Condition:** the same `(nonce, normalized s)` pair appears in two or more inputs. Expected with the constant digest of KH-SIG-004 or with constant data in script paths. Does not by itself expose a key.

### KH-SIG-006: Non-standard ECDSA sighash type (low)

**Condition:** the ECDSA sighash byte is not one of `0x01`, `0x02`, `0x03`, `0x81`, `0x82`, `0x83`. Consensus accepts other values; relay policy does not.

## Key rules

### KH-KEY-001: Uncompressed public key (info)

**Condition:** an attributed signing key is 65 bytes long.

### KH-KEY-002: Public key reused across transactions (low)

**Condition:** an attributed key signs inputs in two or more distinct transactions (distinct `height:tx_index`). Signing several inputs of one transaction does not count.

### KH-KEY-003: Public key with a trivially small private key (high)

**Condition:** a signing key, or the key of an unspent P2PK or Taproot output, has the x coordinate of `kG` for `k` from 1 to 1024 or `k = 1/2`.

**Impact:** the private key is public knowledge; anything sent there can be taken by anyone. Findings count keys and unspent outputs. Unspent outputs include those locked to such a key directly and those behind a key hash that such a key revealed.

### KH-KEY-004: Output locked to an invalid public key (info)

**Condition:** a P2PK or Taproot output commits to a value that is not a valid secp256k1 point, or a bare multisig output has fewer valid keys than signatures required.

**Impact:** the output can never be spent. Its value is burned and is excluded from the quantum exposure census.

### KH-KEY-005: Public key used with both ECDSA and Schnorr (low)

**Condition:** one key, compared by x coordinate, has attributed signatures under both ECDSA and BIP340 Schnorr.

**Impact:** BIP340 advises against using one key with two signature schemes, because a weakness in either can affect the other. Findings count keys; no key is listed.

## Value at risk

Three rules make a private key computable from public data: KH-NR-001, KH-NR-004, and KH-KEY-003. For these keys the report sums the unspent value still locked to them (`statistics.value_at_risk`). A key is matched to:

- unspent P2PK and Taproot outputs that carry it, by the stored key digest (`outputs.key_id`);
- unspent P2PKH and P2WPKH outputs whose key hash it revealed, and unspent P2SH outputs whose single-key script (P2SH-P2WPKH, P2SH-P2PK) it revealed (`revealed_key_hashes.key_id`, `revealed_script_hashes.key_id`).

Multisig and other scripts are not matched, so the figure is a lower bound. The total counts each key and each output once, even when several rules flag the same key. Only counts and sums are reported.

KH-KEY-002 and KH-KEY-005 come from the same pass over the key index that builds the key usage distribution (`statistics.key_usage`): keys by the number of distinct transactions they signed.

## Exposure rules

### KH-QX-001: Unspent value locked to an exposed public key (medium)

**Condition:** an output created in the scanned range is still unspent at the last scanned height and either:

- is P2PK, bare multisig, or P2TR, where the key is part of the output itself (exposed by design),
- is P2PKH or P2WPKH and its key hash appears in `revealed_key_hashes`, at any height, or
- is P2SH or P2WSH and its script hash appears in `revealed_script_hashes`, at any height.

Outputs locked to invalid keys (KH-KEY-004) are excluded, because they are burned.

**Impact:** a cryptographically relevant quantum computer could derive the private key from a visible public key. This rule sizes the population at risk under that assumption. It makes no claim about when such a computer will exist.

**Breakdown in reports:**

- by mechanism: exposed by design (P2PK, bare multisig, Taproot) or exposed because a key or script was revealed by an earlier or later spend;
- by output class, by value range, and by the year the output was created;
- distinct exposed keys or scripts;
- hash-protected value (tracked, unspent, not exposed) for comparison;
- share of tracked unspent value and share of issued supply. Issued supply is the exact block subsidy schedule through the last scanned height, an upper bound on spendable supply.

**Blind spots:** outputs created before the first scanned height, outputs to the uncompressed form of a key seen only compressed or x-only, and outputs to single-key P2SH or P2WSH scripts of a key revealed elsewhere. The figure is a lower bound.
