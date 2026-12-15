# Report format

`bho report --format json` produces one object. This page describes `report_schema_version` 6, read from database schema 6.

| Field | Type | Meaning |
| --- | --- | --- |
| `report_schema_version` | string | Version of this layout |
| `database_schema_version` | string | Version of the SQLite schema that was read |
| `tool` | object | `name` and `version` of the tool |
| `generated_at` | string | UTC timestamp, ISO 8601 |
| `chain` | string | Chain reported by the node (`main`, `test`, `signet`, `regtest`) |
| `coverage` | object | `from_height`, `to_height`, `blocks_scanned`, `gaps` (list of inclusive ranges), `to_block_hash` |
| `evidence_mode` | string | `redacted` or `full` |
| `evidence_locators` | string | `height:tx_index:vin`, or `txid:vin` after `--resolve-txids` |
| `caveats` | list of strings | Limits that apply to this specific report |
| `statistics` | object | Population totals, rates, and yearly series (see below) |
| `rules` | list of objects | One entry per rule, in catalog order |
| `quantum` | object | Quantum readiness statistics (see below) |

Each entry in `rules` has `id`, `title`, `severity`, `category`, `findings` (an integer), and `result`, whose shape depends on the category.

## Nonce rules

`result.groups` is a list of objects:

| Field | Meaning |
| --- | --- |
| `group_id` | First 16 hex characters of SHA-256 over a fixed prefix and the stored nonce digest |
| `occurrences` | Signatures in the group |
| `distinct_s` | Distinct normalized `s` values |
| `distinct_pubkeys` | Distinct attributed keys |
| `unattributed` | Signatures without an attributed key |
| `first_year`, `last_year` | UTC years of the first and last signature (redacted reports) |
| `first_height`, `last_height` | Height range of the group (full evidence only, in place of the years) |
| `schemes` | `ecdsa`, `schnorr`, or both |
| `inputs` | Full evidence only: up to `--max-evidence` input locators (see `evidence_locators`) |

## Signature count rules (KH-SIG-001 to KH-SIG-004)

`result` holds `signatures`, `first_year` and `last_year` (with full evidence `first_height` and `last_height` instead), `by_input_type` (counts per input type), and with full evidence `sample_inputs`.

## Other rules

- KH-SIG-005: `duplicate_groups`, `signatures`.
- KH-KEY-001: `signatures`, `distinct_keys`.
- KH-KEY-002: `reused_keys`.
- KH-NR-004: `signatures`, `distinct_keys`, `by_nonce` (known scalar label, counts, years or with full evidence heights and `inputs`), and `compromised` (see below).
- KH-SIG-006: same shape as the other signature count rules.
- KH-KEY-003: `signatures`, `distinct_keys`, `unspent_outputs`, `unspent_value_sats`, and `note`.
- KH-KEY-004: `by_class` and `total` of burned outputs.
- KH-NR-005: same shape as the signature count rules.
- KH-KEY-005: `keys`, the number of keys with both ECDSA and Schnorr signatures.
- KH-QX-001: `exposed_unspent_by_class`, `exposed_unspent_total`, `exposed_by_mechanism` (`inherent` and `revealed_by_spend`), `exposed_by_value`, `exposed_by_creation_year`, `exposed_by_dormancy` (time unspent until the last scanned block), `distinct_exposed_keys_or_scripts`, `tracked_unspent_by_class`, `tracked_unspent_total`, `hash_protected_unspent_total`, `burned_invalid_key_total`, `issued_supply_sats`, `exposed_share_of_issued_supply`, `exposed_share_of_tracked_value`, and `scope_note`.

Groups of KH-NR-001 to 003 also have `known_nonce`: the label of a publicly known scalar, or `null`.

KH-NR-001 and KH-NR-004 results carry `compromised`: `keys` whose private key the rule makes computable, and the `unspent_outputs` and `unspent_value_sats` still locked to them (the same figures as `statistics.value_at_risk.by_source`). KH-KEY-003 reports `unspent_outputs` and `unspent_value_sats` on the same basis.

KH-QX-001 `tracked_unspent_by_class` entries also have `share_of_tracked_value`, `share_of_tracked_outputs`, and `exposed_share_of_class_value`.

## Statistics

| Field | Meaning |
| --- | --- |
| `population` | `blocks`, `transactions`, `inputs` (excluding coinbase), `first_block_time`, `last_block_time` (Unix seconds), `signatures_per_input`, `distinct_attributed_keys` |
| `extraction_coverage` | `inputs`, `with_signature`, `share_with_signature`, `by_spent_output_class` with the same fields per class, and `note` |
| `signatures` | `signatures`, `ecdsa`, `schnorr`, `schnorr_share`, `attributed`, `attributed_share`, and `metrics` |
| `signatures_by_input_type` | `signatures` and `share` per input type |
| `signatures_by_sighash` | `signatures` and `share` per scheme and sighash type, for example `ecdsa ALL` or `schnorr DEFAULT` |
| `nonce_reuse` | `flagged_groups` (KH-NR-001 to 003), `keys_in_flagged_groups`, `share_of_attributed_keys` |
| `key_usage` | `attributed_keys`, `attributed_signatures`, `single_use_keys`, `reused_keys`, `reused_share_of_keys`, `signatures_by_reused_keys`, `signatures_by_reused_keys_share`, `cross_scheme_keys`, and `by_transactions_per_key` (`transactions_per_key`, `keys`, `share_of_keys`, `signatures`, `share_of_signatures`) |
| `value_at_risk` | Keys whose private key can be computed from public data, and the unspent value locked to them: `by_source` (`nonce_reuse`, `known_nonce`, `trivial_key`, each with `definition`, `keys`, `unspent_outputs`, `unspent_value_sats`, `by_class`), `total` (each key and output once), and `note` |
| `yearly`, `monthly` | One object per period (`period` is `YYYY` or `YYYY-MM`) with block, transaction, input, and signature counts, shares, per metric `count` and `rate`, `by_input_type` counts, and exposed unspent outputs and value created in that period |

Metric keys: `repeated_nonce`, `known_nonce`, `trivial_key`, `high_s`, `low_r`, `short_nonce`, `non_strict_der`, `sighash_none`, `sighash_single_bug`, `nonstandard_sighash`, `uncompressed_key`. Each entry has `label`, `count`, `denominator` (`all`, `ecdsa`, or `attributed`), `rate`, and `per_million`. Rates are fractions rounded to eight decimals and are `null` when the denominator is zero.

`--format csv` writes `statistics.yearly`, or `statistics.monthly` with `--period month`, as one row per period, followed by the `q_` quantum readiness columns for the same period, including the exposed share of issued supply and of tracked value at the period end.

In redacted reports the monthly series sets `repeated_nonce`, `known_nonce`, and `trivial_key` to `{"count": null, "rate": null, "suppressed": true}`, and their monthly CSV cells are empty; the yearly series keeps them. Redaction never changes any other figure.

Monetary values are integers in satoshis. Consumers must not rely on key order inside objects.

## Export bundle manifest

`bho export` writes `manifest.json` with `bundle_format` (`1`), `tool`, `report_schema_version`, `database_schema_version`, `generated_at`, `chain`, `coverage`, `evidence_mode` (always `redacted`), `caveats`, `node` (Bitcoin Core `version`, `subversion`, `chain`, `tip_height`, or `null`), `verification` (the `bho verify` result with `status` and `checks`, or `null`), and `files` (name to `sha256` and `bytes`).

## Quantum readiness

`quantum` is built from the exposure tables recorded during the scan. Values are in satoshis; shares are ratios from 0 to 1 or `null` when the denominator is zero. Series have `monthly` and `yearly` lists keyed by `period` (`YYYY-MM` or `YYYY`).

| Field | Meaning |
| --- | --- |
| `history` | Exposure state at the end of each month and year (the last point is the last scanned block): `inherent_value_sats` (exposed by design), `revealed_value_sats` (exposed by reuse), `exposed_value_sats`, `hash_protected_value_sats`, `burned_value_sats`, matching `_outputs` counts, `height`, `issued_supply_sats` at that height, `exposed_share_of_issued_supply`, and `exposed_share_of_tracked_value` |
| `flows` | Per period, as `_value_sats`: `created_by_design`, `created_reused` (sent to a key or script hash already revealed), `revealed` (exposed by a spend of another output), `spent_exposed`, and `net_change_value_sats` |
| `new_outputs` | Per period: `new_value_sats`, `by_class` (new value per output class), `exposed_by_design_share`, `reused_at_creation_share_of_hashed`, `taproot_share` |
| `value_in_flight` | Per period: `value_sats` spent from hash protected outputs, the number of such `inputs`, and `value_sats_per_block` |
| `taproot_spend_paths` | Per year: key path and script path signatures and `key_path_share` |
| `concentration` | `unit`, `units` (public keys where known, otherwise locking scripts, holding exposed value), `units_identified_by_key`, `exposed_value_sats`, `by_value_per_unit` buckets, `units_holding_share_of_exposed_value` for 50%, 90%, and 99%, `share_held_by_top_units` (top 1, 10, 100, and 1,000), and `note` |
| `early_coinbase_p2pk` | Unspent P2PK coinbase outputs created before 2011: `outputs`, `value_sats` |
| `whole_set_dormancy` | All tracked unspent value by time unspent, with the exposed part |
| `exposure_age` | Exposed unspent value by how long its key has been public (`exposed_for`, `outputs`, `value_sats`, `by_design_value_sats`, `by_reuse_value_sats`). Exposure starts at creation for P2PK, bare multisig, and Taproot, and at the later of creation and the first reveal of the key or script hash for the other classes |
| `migration` | `scenarios` (`set`, `threshold`, `outputs`, `value_sats`, `vbytes_inputs_only`, `vbytes_one_output_per_transaction`, `full_blocks`, and `days_of_blocks` at 100%, 25%, and 10% of block space), `post_quantum_spend_cost` (`scheme`, `public_key_bytes`, `signature_bytes`, `input_vbytes`, `one_input_two_output_tx_vbytes`, `transactions_per_block`, `throughput_vs_today` relative to Schnorr), and `assumptions` |

The yearly and monthly CSV files carry the main series as `q_` columns.

