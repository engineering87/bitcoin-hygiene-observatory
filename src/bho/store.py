"""SQLite persistence for census facts.

The schema is sized for a full mainnet history (billions of signatures):

- signatures use a rowid table with compact columns. Nonces, ``s`` values,
  and public keys are stored as short BLAKE2b digests, which keeps equality
  tests exact for practical purposes (collision probability far below
  1e-9 at mainnet scale) while saving most of the space.
- transactions are referenced by block height and position, not by txid;
  ``bho report --resolve-txids`` turns locators back into txids.
- outputs hold only unspent tracked outputs: a row is deleted when spent,
  so the table stays close to the size of the relevant UTXO subset.
- secondary indexes are built once, after scanning (``ensure_indexes``),
  which is much faster than maintaining them during bulk inserts.

Each block is written in a single transaction together with its entry in
``scanned_blocks``, so an interrupted scan resumes without double counting.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import curve
from .extract import TxFacts
from .sig import STANDARD_ECDSA_SIGHASH

SCHEMA_VERSION = "8"

INPUT_TYPES: tuple[str, ...] = (
    "p2pk",
    "p2pkh",
    "p2wpkh",
    "p2sh-p2wpkh",
    "p2ms",
    "p2sh",
    "p2wsh",
    "p2sh-p2wsh",
    "p2tr-key",
    "p2tr-script",
    "other",
)
INPUT_TYPE_CODE = {name: code for code, name in enumerate(INPUT_TYPES)}

FLAG_HIGH_S = 1
FLAG_NON_STRICT_DER = 2
FLAG_LEGACY = 4
FLAG_SINGLE_BUG = 8
FLAG_UNCOMPRESSED = 16
FLAG_LOW_R = 32
FLAG_TRIVIAL_NONCE = 64
FLAG_TRIVIAL_KEY = 128
FLAG_NONSTANDARD_SIGHASH = 256
FLAG_SHORT_NONCE = 512

OUTPUT_INVALID_KEY = 1
OUTPUT_TRIVIAL_KEY = 2
OUTPUT_COINBASE = 4

# Exposure mechanisms by output class.
# Output classes whose locking script holds one public key directly.
KEYED_CLASSES = ("p2pk", "p2tr")
INHERENT_CLASSES = ("p2pk", "p2ms", "p2tr")
KEY_HASH_CLASSES = ("p2pkh", "p2wpkh")
SCRIPT_HASH_CLASSES = ("p2sh", "p2wsh")

SCHEME_ECDSA = 0
SCHEME_SCHNORR = 1

NONCE_ID_BYTES = 12
KEY_ID_BYTES = 12
S_TAG_BYTES = 8


def month_of(block_time: int) -> str:
    """UTC calendar month of a block timestamp, as YYYY-MM."""
    return datetime.fromtimestamp(block_time, tz=timezone.utc).strftime("%Y-%m")


def digest(data: bytes, size: int, person: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=size, person=person).digest()


def nonce_id(nonce: bytes) -> bytes:
    return digest(nonce, NONCE_ID_BYTES, b"bho-nonce")


def key_id(pubkey: bytes) -> bytes:
    """Identifier of a public key by its x coordinate.

    Compressed, uncompressed, and x-only encodings of one key share an
    identifier, and so do P and -P, whose private keys d and n - d are
    trivially related. This makes nonce reuse and key reuse detection exact
    across encodings and across ECDSA and Schnorr.
    """
    return digest(curve.key_x(pubkey) or pubkey, KEY_ID_BYTES, b"bho-key")


def s_tag(s_normalized: int) -> bytes:
    return digest(s_normalized.to_bytes(32, "big"), S_TAG_BYTES, b"bho-s")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS input_types (
    code INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS scanned_blocks (
    height       INTEGER PRIMARY KEY,
    hash         TEXT    NOT NULL,
    time         INTEGER NOT NULL,
    transactions INTEGER NOT NULL,
    inputs       INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS signatures (
    height     INTEGER NOT NULL,
    tx_index   INTEGER NOT NULL,
    vin        INTEGER NOT NULL,
    sig_index  INTEGER NOT NULL,
    input_type INTEGER NOT NULL,
    scheme     INTEGER NOT NULL,
    sighash    INTEGER NOT NULL,
    flags      INTEGER NOT NULL,
    nonce      BLOB    NOT NULL,
    s_tag      BLOB    NOT NULL,
    key_id     BLOB
);
CREATE TABLE IF NOT EXISTS outputs (
    txid       BLOB    NOT NULL,
    n          INTEGER NOT NULL,
    height     INTEGER NOT NULL,
    value_sats INTEGER NOT NULL,
    cls        TEXT    NOT NULL,
    key        BLOB,
    key_id     BLOB,
    flags      INTEGER NOT NULL DEFAULT 0,
    exposed    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (txid, n)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_outputs_key ON outputs (key);
CREATE INDEX IF NOT EXISTS idx_outputs_key_id ON outputs (key_id) WHERE key_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS input_coverage (
    height     INTEGER NOT NULL,
    cls        TEXT    NOT NULL,
    inputs     INTEGER NOT NULL,
    signed     INTEGER NOT NULL,
    value_sats INTEGER NOT NULL,
    PRIMARY KEY (height, cls)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS nonce_bits (
    height     INTEGER NOT NULL,
    scheme     TEXT    NOT NULL,
    zero_bits  INTEGER NOT NULL,
    signatures INTEGER NOT NULL,
    PRIMARY KEY (height, scheme, zero_bits)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS multisig (
    height       INTEGER NOT NULL,
    context      TEXT    NOT NULL,
    m            INTEGER NOT NULL,
    n            INTEGER NOT NULL,
    uncompressed INTEGER NOT NULL,
    duplicate    INTEGER NOT NULL,
    invalid      INTEGER NOT NULL,
    occurrences  INTEGER NOT NULL,
    PRIMARY KEY (height, context, m, n, uncompressed, duplicate, invalid)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS special_outputs (
    txid       BLOB    NOT NULL,
    n          INTEGER NOT NULL,
    height     INTEGER NOT NULL,
    kind       TEXT    NOT NULL,
    value_sats INTEGER NOT NULL,
    PRIMARY KEY (txid, n)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS special_flows (
    height         INTEGER NOT NULL,
    kind           TEXT    NOT NULL,
    created        INTEGER NOT NULL,
    created_value  INTEGER NOT NULL,
    spent          INTEGER NOT NULL,
    spent_value    INTEGER NOT NULL,
    PRIMARY KEY (height, kind)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS coinbase_outputs (
    height     INTEGER NOT NULL,
    cls        TEXT    NOT NULL,
    exposed    INTEGER NOT NULL,
    outputs    INTEGER NOT NULL,
    value_sats INTEGER NOT NULL,
    PRIMARY KEY (height, cls, exposed)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS spend_age (
    height     INTEGER NOT NULL,
    measure    TEXT    NOT NULL,
    cls        TEXT    NOT NULL,
    bucket     INTEGER NOT NULL,
    outputs    INTEGER NOT NULL,
    value_sats INTEGER NOT NULL,
    PRIMARY KEY (height, measure, cls, bucket)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS output_creation (
    height             INTEGER NOT NULL,
    cls                TEXT    NOT NULL,
    outputs            INTEGER NOT NULL,
    value_sats         INTEGER NOT NULL,
    exposed_outputs    INTEGER NOT NULL,
    exposed_value_sats INTEGER NOT NULL,
    PRIMARY KEY (height, cls)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS exposure_totals (
    cls        TEXT    NOT NULL,
    exposed    INTEGER NOT NULL,
    outputs    INTEGER NOT NULL,
    value_sats INTEGER NOT NULL,
    PRIMARY KEY (cls, exposed)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS exposure_flows (
    height     INTEGER NOT NULL,
    cause      TEXT    NOT NULL,
    outputs    INTEGER NOT NULL,
    value_sats INTEGER NOT NULL,
    PRIMARY KEY (height, cause)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS exposure_snapshots (
    period     TEXT    NOT NULL,
    height     INTEGER NOT NULL,
    cls        TEXT    NOT NULL,
    exposed    INTEGER NOT NULL,
    outputs    INTEGER NOT NULL,
    value_sats INTEGER NOT NULL,
    PRIMARY KEY (period, cls, exposed)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS revealed_key_hashes (
    key_hash     BLOB    PRIMARY KEY,
    first_height INTEGER NOT NULL,
    key_id       BLOB
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS revealed_script_hashes (
    script_hash  BLOB    PRIMARY KEY,
    first_height INTEGER NOT NULL,
    key_id       BLOB
) WITHOUT ROWID;
"""

_INDEXES = (
    # Covering index: nonce grouping never reads the table itself.
    "CREATE INDEX IF NOT EXISTS idx_signatures_nonce "
    "ON signatures (nonce, key_id, s_tag, height, scheme)",
    "CREATE INDEX IF NOT EXISTS idx_signatures_key "
    "ON signatures (key_id, height, tx_index, scheme)",
    "CREATE INDEX IF NOT EXISTS idx_signatures_height ON signatures (height)",
)


@dataclass
class BlockRows:
    """Rows for one block, ready for ``executemany``. Picklable."""

    height: int
    block_hash: str
    time: int
    transactions: int
    inputs: int
    signatures: list[tuple[Any, ...]] = field(default_factory=list)
    outputs: list[tuple[Any, ...]] = field(default_factory=list)
    spends: list[tuple[bytes, int]] = field(default_factory=list)
    # (hash, key_id of the single key behind it, or None)
    revealed_key_hashes: list[tuple[bytes, bytes | None]] = field(default_factory=list)
    revealed_script_hashes: list[tuple[bytes, bytes | None]] = field(default_factory=list)
    coverage: list[tuple[Any, ...]] = field(default_factory=list)
    nonce_bits: list[tuple[Any, ...]] = field(default_factory=list)
    multisig: list[tuple[Any, ...]] = field(default_factory=list)
    special_created: list[tuple[bytes, int, str, int]] = field(default_factory=list)
    special_spent: list[tuple[bytes, int]] = field(default_factory=list)


NONCE_BITS_CAP = 32  # leading zero bits counted up to this value; 32 means 32 or more

# Age buckets in blocks (144 blocks a day on average): (label, lowest age).
SPEND_AGE_BUCKETS = (
    ("under 1 hour", 0),
    ("1 hour to 1 day", 6),
    ("1 day to 1 week", 144),
    ("1 week to 1 month", 1008),
    ("1 month to 1 year", 4320),
    ("1 to 5 years", 52560),
    ("5 to 10 years", 262800),
    ("10 years or more", 525600),
)


def age_bucket(blocks: int) -> int:
    """Index into SPEND_AGE_BUCKETS for an age measured in blocks."""
    index = 0
    for i, (_, low) in enumerate(SPEND_AGE_BUCKETS):
        if blocks >= low:
            index = i
    return index


def leading_zero_bits(nonce: bytes) -> int:
    """Leading zero bits of a 32-byte nonce commitment, capped at NONCE_BITS_CAP."""
    value = int.from_bytes(nonce, "big")
    return min(len(nonce) * 8 - value.bit_length(), NONCE_BITS_CAP)


def block_rows(height: int, block_hash: str, block_time: int, facts: TxFacts) -> BlockRows:
    """Convert extracted facts into compact database rows."""
    rows = BlockRows(height, block_hash, block_time, facts.transactions, facts.inputs)
    for r in facts.signatures:
        sig = r.signature
        flags = 0
        if sig.high_s:
            flags |= FLAG_HIGH_S
        if not sig.strict_der:
            flags |= FLAG_NON_STRICT_DER
        if r.legacy:
            flags |= FLAG_LEGACY
        if r.sighash_single_bug:
            flags |= FLAG_SINGLE_BUG
        if r.pubkey is not None and len(r.pubkey) == 65:
            flags |= FLAG_UNCOMPRESSED
        if sig.scheme == "ecdsa" and sig.nonce[0] < 0x80:
            flags |= FLAG_LOW_R
        if r.trivial_nonce:
            flags |= FLAG_TRIVIAL_NONCE
        if r.trivial_key:
            flags |= FLAG_TRIVIAL_KEY
        if sig.scheme == "ecdsa" and sig.sighash not in STANDARD_ECDSA_SIGHASH:
            flags |= FLAG_NONSTANDARD_SIGHASH
        if sig.nonce[:4] == b"\x00\x00\x00\x00":
            flags |= FLAG_SHORT_NONCE
        rows.signatures.append(
            (
                r.height,
                r.tx_index,
                r.vin,
                r.sig_index,
                INPUT_TYPE_CODE[r.input_type],
                SCHEME_ECDSA if sig.scheme == "ecdsa" else SCHEME_SCHNORR,
                sig.sighash,
                flags,
                nonce_id(sig.nonce),
                s_tag(sig.s_normalized),
                None if r.pubkey is None else key_id(r.pubkey),
            )
        )
    rows.outputs = [
        (
            o.txid,
            o.n,
            o.height,
            o.value_sats,
            o.cls.value,
            o.key,
            key_id(o.key)
            if o.key is not None and o.cls.value in KEYED_CLASSES and not o.invalid_key
            else None,
            (OUTPUT_INVALID_KEY if o.invalid_key else 0)
            | (OUTPUT_TRIVIAL_KEY if o.trivial_key else 0)
            | (OUTPUT_COINBASE if o.coinbase else 0),
        )
        for o in facts.outputs
    ]
    rows.coverage = [
        (height, cls, n, signed, value) for cls, (n, signed, value) in facts.coverage.items()
    ]
    rows.spends = list(facts.spends)

    def with_keys(hashes: list[bytes]) -> list[tuple[bytes, bytes | None]]:
        out: dict[bytes, bytes | None] = {}
        for h in hashes:
            pubkey = facts.hash_keys.get(h)
            if out.get(h) is None:
                out[h] = None if pubkey is None else key_id(pubkey)
        return list(out.items())

    rows.revealed_key_hashes = with_keys(facts.revealed_key_hashes)
    rows.revealed_script_hashes = with_keys(facts.revealed_script_hashes)
    bits: dict[tuple[str, int], int] = {}
    for r in facts.signatures:
        key = (r.signature.scheme, leading_zero_bits(r.signature.nonce))
        bits[key] = bits.get(key, 0) + 1
    rows.nonce_bits = [(height, scheme, z, n) for (scheme, z), n in bits.items()]
    rows.multisig = [(height, *key, n) for key, n in facts.multisig.items()]
    rows.special_created = list(facts.special_created)
    rows.special_spent = list(facts.special_spent)
    return rows


# DELETE ... RETURNING and UPDATE ... RETURNING need SQLite 3.35 (March 2021).
MIN_SQLITE = (3, 35, 0)


def check_sqlite_version(version: str = sqlite3.sqlite_version) -> None:
    """Fail early, with a clear message, on SQLite libraries that are too old."""
    found = tuple(int(part) for part in version.split(".")[:3])
    if found < MIN_SQLITE:
        need = ".".join(map(str, MIN_SQLITE))
        raise RuntimeError(
            f"SQLite {version} is too old; bho needs SQLite {need} or later "
            "(use a newer Python build or the container image)"
        )


class Store:
    """Thin wrapper around a SQLite database file."""

    def __init__(self, path: str | Path, cache_mb: int = 256):
        check_sqlite_version()
        self.path = str(path)
        # Index builds and large GROUP BY queries spill to temporary files.
        # Keep them next to the database (usually the large disk) rather than
        # in /tmp, unless the operator chose a location.
        os.environ.setdefault("SQLITE_TMPDIR", str(Path(self.path).resolve().parent))
        self.conn = sqlite3.connect(self.path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute(f"PRAGMA cache_size=-{int(cache_mb) * 1024}")
        current = self._read_schema_version()
        if current is not None and current != SCHEMA_VERSION:
            self.conn.close()
            raise RuntimeError(
                f"database schema {current} is not supported (expected {SCHEMA_VERSION}); "
                "create a new database"
            )
        self.conn.executescript(_SCHEMA)
        with self.conn:
            self.conn.executemany(
                "INSERT OR IGNORE INTO input_types (code, name) VALUES (?, ?)",
                list(enumerate(INPUT_TYPES)),
            )
        if current is None:
            self.set_meta("schema_version", SCHEMA_VERSION)

    def _read_schema_version(self) -> str | None:
        exists = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'"
        ).fetchone()
        if not exists:
            return None
        row = self.conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        return row[0] if row else None

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self.conn:
            yield self.conn

    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def scanned_hash(self, height: int) -> str | None:
        row = self.conn.execute(
            "SELECT hash FROM scanned_blocks WHERE height = ?", (height,)
        ).fetchone()
        return row[0] if row else None

    def _is_revealed(self, c: sqlite3.Connection, cls: str, key: bytes | None) -> bool:
        if key is None:
            return False
        if cls in KEY_HASH_CLASSES:
            table, column = "revealed_key_hashes", "key_hash"
        elif cls in SCRIPT_HASH_CLASSES:
            table, column = "revealed_script_hashes", "script_hash"
        else:
            return False
        row = c.execute(f"SELECT 1 FROM {table} WHERE {column} = ?", (key,)).fetchone()
        return row is not None

    def _first_reveal(self, c: sqlite3.Connection, cls: str, key: bytes | None) -> int | None:
        """Height where a key or script hash was first revealed, if it was."""
        if key is None:
            return None
        if cls in KEY_HASH_CLASSES:
            table, column = "revealed_key_hashes", "key_hash"
        elif cls in SCRIPT_HASH_CLASSES:
            table, column = "revealed_script_hashes", "script_hash"
        else:
            return None
        row = c.execute(f"SELECT first_height FROM {table} WHERE {column} = ?", (key,)).fetchone()
        return None if row is None else int(row[0])

    def _snapshot_if_new_period(self, c: sqlite3.Connection, rows: BlockRows) -> None:
        """Copy the exposure totals when a block opens a new calendar month.

        The snapshot is labelled with the month that just ended and the
        height of its last block, so the series reads as month-end values.
        """
        prev = c.execute(
            "SELECT time FROM scanned_blocks WHERE height = ?", (rows.height - 1,)
        ).fetchone()
        if prev is None:
            return
        before, now = month_of(int(prev[0])), month_of(rows.time)
        if before == now:
            return
        c.execute(
            "INSERT OR REPLACE INTO exposure_snapshots "
            "(period, height, cls, exposed, outputs, value_sats) "
            "SELECT ?, ?, cls, exposed, outputs, value_sats FROM exposure_totals",
            (before, rows.height - 1),
        )

    def write_block(self, rows: BlockRows) -> None:
        """Persist all rows of one block atomically, updating exposure incrementally.

        Exposure is decided when an output is created (by design, or because
        its key hash or script hash was revealed earlier), when a spend reveals
        a hash that existing unspent outputs share, and when an exposed output
        is spent. Totals per class and exposure state, per-block flows, and
        month-end snapshots are kept up to date, so reports never rescan the
        unspent output set to rebuild history.
        """
        totals: dict[tuple[str, int], list[int]] = {}
        flows: dict[str, list[int]] = {}
        created: dict[str, list[int]] = {}
        coinbase: dict[tuple[str, int], list[int]] = {}
        ages: dict[tuple[str, str, int], list[int]] = {}
        special: dict[str, list[int]] = {}

        def bump(table: dict[Any, list[int]], key: Any, size: int, *values: int) -> None:
            entry = table.setdefault(key, [0] * size)
            for i, v in enumerate(values):
                entry[i] += v

        with self.transaction() as c:
            self._snapshot_if_new_period(c, rows)
            c.executemany(
                "INSERT INTO signatures (height, tx_index, vin, sig_index, input_type, scheme, "
                "sighash, flags, nonce, s_tag, key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows.signatures,
            )
            for txid, n, height, value, cls, key, kid, flags in rows.outputs:
                exposed = 0
                cause = ""
                if not flags & OUTPUT_INVALID_KEY:
                    if cls in INHERENT_CLASSES:
                        exposed, cause = 1, "created_by_design"
                    elif self._is_revealed(c, cls, key):
                        exposed, cause = 1, "created_reused"
                cur = c.execute(
                    "INSERT OR IGNORE INTO outputs "
                    "(txid, n, height, value_sats, cls, key, key_id, flags, exposed) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (txid, n, height, value, cls, key, kid, flags, exposed),
                )
                if cur.rowcount != 1:
                    continue  # duplicate outpoint (BIP30): the first one stays
                bump(created, cls, 4, 1, value, exposed, value * exposed)
                bump(totals, (cls, exposed), 2, 1, value)
                if flags & OUTPUT_COINBASE:
                    bump(coinbase, (cls, exposed), 2, 1, value)
                if exposed:
                    bump(flows, cause, 2, 1, value)
            for txid, n in rows.spends:
                gone = c.execute(
                    "DELETE FROM outputs WHERE txid = ? AND n = ? "
                    "RETURNING cls, value_sats, exposed, height, key",
                    (txid, n),
                ).fetchone()
                if gone is None:
                    continue
                cls, value, exposed, born, key = gone
                bump(totals, (cls, exposed), 2, -1, -value)
                bump(ages, ("age", cls, age_bucket(rows.height - born)), 2, 1, value)
                if exposed:
                    bump(flows, "spent_exposed", 2, 1, value)
                    since = max(born, self._first_reveal(c, cls, key) or born)
                    bump(ages, ("exposed", cls, age_bucket(rows.height - since)), 2, 1, value)
            for txid, n, kind, value in rows.special_created:
                cur = c.execute(
                    "INSERT OR IGNORE INTO special_outputs (txid, n, height, kind, value_sats) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (txid, n, rows.height, kind, value),
                )
                if cur.rowcount == 1:
                    bump(special, kind, 4, 1, value, 0, 0)
            for txid, n in rows.special_spent:
                gone = c.execute(
                    "DELETE FROM special_outputs WHERE txid = ? AND n = ? "
                    "RETURNING kind, value_sats",
                    (txid, n),
                ).fetchone()
                if gone is not None:
                    bump(special, gone[0], 4, 0, 0, 1, gone[1])
            for table, column, classes, hashes in (
                ("revealed_key_hashes", "key_hash", KEY_HASH_CLASSES, rows.revealed_key_hashes),
                (
                    "revealed_script_hashes",
                    "script_hash",
                    SCRIPT_HASH_CLASSES,
                    rows.revealed_script_hashes,
                ),
            ):
                placeholders = ", ".join("?" for _ in classes)
                for h, kid in hashes:
                    cur = c.execute(
                        f"INSERT OR IGNORE INTO {table} ({column}, first_height, key_id) "
                        "VALUES (?, ?, ?)",
                        (h, rows.height, kid),
                    )
                    if cur.rowcount != 1:
                        if kid is not None:
                            c.execute(
                                f"UPDATE {table} SET key_id = ? WHERE {column} = ? "
                                "AND key_id IS NULL",
                                (kid, h),
                            )
                        continue
                    for cls, value in c.execute(
                        "UPDATE outputs SET exposed = 1 WHERE key = ? AND exposed = 0 "
                        f"AND (flags & 1) = 0 AND cls IN ({placeholders}) "
                        "RETURNING cls, value_sats",
                        (h, *classes),
                    ).fetchall():
                        bump(totals, (cls, 0), 2, -1, -value)
                        bump(totals, (cls, 1), 2, 1, value)
                        bump(flows, "revealed", 2, 1, value)
            c.executemany(
                "INSERT INTO exposure_totals (cls, exposed, outputs, value_sats) "
                "VALUES (?, ?, ?, ?) ON CONFLICT (cls, exposed) DO UPDATE SET "
                "outputs = outputs + excluded.outputs, "
                "value_sats = value_sats + excluded.value_sats",
                [(cls, exp, n, v) for (cls, exp), (n, v) in totals.items()],
            )
            c.executemany(
                "INSERT INTO exposure_flows (height, cause, outputs, value_sats) "
                "VALUES (?, ?, ?, ?)",
                [(rows.height, cause, n, v) for cause, (n, v) in flows.items()],
            )
            c.executemany(
                "INSERT INTO output_creation (height, cls, outputs, value_sats, exposed_outputs, "
                "exposed_value_sats) VALUES (?, ?, ?, ?, ?, ?)",
                [(rows.height, cls, *vals) for cls, vals in created.items()],
            )
            c.executemany(
                "INSERT INTO input_coverage (height, cls, inputs, signed, value_sats) "
                "VALUES (?, ?, ?, ?, ?)",
                rows.coverage,
            )
            c.executemany(
                "INSERT INTO nonce_bits (height, scheme, zero_bits, signatures) "
                "VALUES (?, ?, ?, ?)",
                rows.nonce_bits,
            )
            c.executemany(
                "INSERT INTO multisig (height, context, m, n, uncompressed, duplicate, invalid, "
                "occurrences) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                rows.multisig,
            )
            c.executemany(
                "INSERT INTO special_flows (height, kind, created, created_value, spent, "
                "spent_value) VALUES (?, ?, ?, ?, ?, ?)",
                [(rows.height, kind, *vals) for kind, vals in special.items()],
            )
            c.executemany(
                "INSERT INTO coinbase_outputs (height, cls, exposed, outputs, value_sats) "
                "VALUES (?, ?, ?, ?, ?)",
                [(rows.height, cls, exp, *vals) for (cls, exp), vals in coinbase.items()],
            )
            c.executemany(
                "INSERT INTO spend_age (height, measure, cls, bucket, outputs, value_sats) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(rows.height, *key, *vals) for key, vals in ages.items()],
            )
            c.execute(
                "INSERT INTO scanned_blocks (height, hash, time, transactions, inputs) "
                "VALUES (?, ?, ?, ?, ?)",
                (rows.height, rows.block_hash, rows.time, rows.transactions, rows.inputs),
            )

    def indexes_ready(self) -> bool:
        names = {
            r[0]
            for r in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        return all(stmt.split()[5] in names for stmt in _INDEXES)

    def ensure_indexes(self) -> None:
        """Build the secondary indexes used by reports (slow on a full chain)."""
        with self.conn:
            for stmt in _INDEXES:
                self.conn.execute(stmt)
            self.conn.execute("ANALYZE")

    def drop_indexes(self) -> None:
        """Drop secondary indexes so that bulk inserts stay fast."""
        with self.conn:
            for stmt in _INDEXES:
                self.conn.execute(f"DROP INDEX IF EXISTS {stmt.split()[5]}")

    def coverage(self) -> dict[str, Any]:
        """Describe which heights are present, including any gaps."""
        row = self.conn.execute(
            "SELECT MIN(height), MAX(height), COUNT(*) FROM scanned_blocks"
        ).fetchone()
        low, high, count = row
        gaps: list[list[int]] = []
        if count:
            rows = self.conn.execute(
                "SELECT height + 1, next_height - 1 FROM ("
                " SELECT height, LEAD(height) OVER (ORDER BY height) AS next_height"
                " FROM scanned_blocks) WHERE next_height IS NOT NULL AND next_height > height + 1"
            ).fetchall()
            gaps = [[a, b] for a, b in rows]
        top_hash = self.scanned_hash(high) if high is not None else None
        return {
            "from_height": low,
            "to_height": high,
            "blocks_scanned": count,
            "gaps": gaps,
            "to_block_hash": top_hash,
        }
