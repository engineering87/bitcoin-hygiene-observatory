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
from pathlib import Path
from typing import Any

from .extract import TxFacts
from .sig import STANDARD_ECDSA_SIGHASH

SCHEMA_VERSION = "4"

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

OUTPUT_INVALID_KEY = 1
OUTPUT_TRIVIAL_KEY = 2

SCHEME_ECDSA = 0
SCHEME_SCHNORR = 1

NONCE_ID_BYTES = 12
KEY_ID_BYTES = 12
S_TAG_BYTES = 8


def digest(data: bytes, size: int, person: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=size, person=person).digest()


def nonce_id(nonce: bytes) -> bytes:
    return digest(nonce, NONCE_ID_BYTES, b"bho-nonce")


def key_id(pubkey: bytes) -> bytes:
    return digest(pubkey, KEY_ID_BYTES, b"bho-key")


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
    flags      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (txid, n)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS input_coverage (
    height INTEGER NOT NULL,
    cls    TEXT    NOT NULL,
    inputs INTEGER NOT NULL,
    signed INTEGER NOT NULL,
    PRIMARY KEY (height, cls)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS revealed_key_hashes (
    key_hash     BLOB    PRIMARY KEY,
    first_height INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS revealed_script_hashes (
    script_hash  BLOB    PRIMARY KEY,
    first_height INTEGER NOT NULL
) WITHOUT ROWID;
"""

_INDEXES = (
    # Covering index: nonce grouping never reads the table itself.
    "CREATE INDEX IF NOT EXISTS idx_signatures_nonce "
    "ON signatures (nonce, key_id, s_tag, height, scheme)",
    "CREATE INDEX IF NOT EXISTS idx_signatures_key ON signatures (key_id, height, tx_index)",
    "CREATE INDEX IF NOT EXISTS idx_signatures_height ON signatures (height)",
    "CREATE INDEX IF NOT EXISTS idx_outputs_key ON outputs (key)",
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
    revealed_key_hashes: list[bytes] = field(default_factory=list)
    revealed_script_hashes: list[bytes] = field(default_factory=list)
    coverage: list[tuple[Any, ...]] = field(default_factory=list)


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
            (OUTPUT_INVALID_KEY if o.invalid_key else 0)
            | (OUTPUT_TRIVIAL_KEY if o.trivial_key else 0),
        )
        for o in facts.outputs
    ]
    rows.coverage = [(height, cls, n, signed) for cls, (n, signed) in facts.coverage.items()]
    rows.spends = list(facts.spends)
    rows.revealed_key_hashes = list(facts.revealed_key_hashes)
    rows.revealed_script_hashes = list(facts.revealed_script_hashes)
    return rows


class Store:
    """Thin wrapper around a SQLite database file."""

    def __init__(self, path: str | Path, cache_mb: int = 256):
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

    def write_block(self, rows: BlockRows) -> None:
        """Persist all rows of one block atomically."""
        with self.transaction() as c:
            c.executemany(
                "INSERT INTO signatures (height, tx_index, vin, sig_index, input_type, scheme, "
                "sighash, flags, nonce, s_tag, key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows.signatures,
            )
            c.executemany(
                "INSERT OR IGNORE INTO outputs (txid, n, height, value_sats, cls, key, flags) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                rows.outputs,
            )
            c.executemany("DELETE FROM outputs WHERE txid = ? AND n = ?", rows.spends)
            c.executemany(
                "INSERT OR IGNORE INTO revealed_key_hashes (key_hash, first_height) VALUES (?, ?)",
                [(h, rows.height) for h in rows.revealed_key_hashes],
            )
            c.executemany(
                "INSERT OR IGNORE INTO revealed_script_hashes (script_hash, first_height) "
                "VALUES (?, ?)",
                [(h, rows.height) for h in rows.revealed_script_hashes],
            )
            c.executemany(
                "INSERT INTO input_coverage (height, cls, inputs, signed) VALUES (?, ?, ?, ?)",
                rows.coverage,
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

    def coverage(self) -> dict[str, object]:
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
