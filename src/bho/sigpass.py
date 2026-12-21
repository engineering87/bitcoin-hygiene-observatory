"""Few passes over the signatures table, shared by every report section.

The signatures table holds one row per signature: about 29 million rows for
the first 100,000 blocks of testnet4 and billions on mainnet. Each query
that filters it by a flag reads all of it, so a report that asked one
question per rule read it about twenty times.

Two passes now answer those questions:

- ``sig_rare`` (a temporary table) copies the signatures that carry a rare
  flag or the NONE sighash. Every rule, statistic, and evidence list about
  them reads this small table instead.
- :func:`common_counts` sums the frequent flags (high S, uncompressed key)
  per input type in one aggregate pass, without sorting.

The temporary table belongs to one connection. :meth:`bho.store.Store.write_block`
drops it, so it is never stale after new blocks.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .store import (
    FLAG_HIGH_S,
    FLAG_NON_STRICT_DER,
    FLAG_NONSTANDARD_SIGHASH,
    FLAG_SHORT_NONCE,
    FLAG_SINGLE_BUG,
    FLAG_TRIVIAL_KEY,
    FLAG_TRIVIAL_NONCE,
    FLAG_UNCOMPRESSED,
)

RARE_FLAGS = (
    FLAG_NON_STRICT_DER
    | FLAG_SINGLE_BUG
    | FLAG_TRIVIAL_NONCE
    | FLAG_TRIVIAL_KEY
    | FLAG_NONSTANDARD_SIGHASH
    | FLAG_SHORT_NONCE
)
NONE_SIGHASH = "(CASE WHEN scheme = 0 THEN sighash & 31 ELSE sighash & 3 END) = 2"
RARE_TABLE = "sig_rare"


def prepare(conn: sqlite3.Connection) -> None:
    """(Re)build the rare signature table in one pass over ``signatures``."""
    conn.execute(f"DROP TABLE IF EXISTS temp.{RARE_TABLE}")
    conn.execute(
        f"CREATE TEMP TABLE {RARE_TABLE} AS "
        "SELECT height, tx_index, vin, input_type, scheme, sighash, flags, nonce, key_id "
        f"FROM signatures WHERE (flags & {RARE_FLAGS}) != 0 OR {NONE_SIGHASH}"
    )
    conn.execute(f"CREATE INDEX temp.idx_{RARE_TABLE}_nonce ON {RARE_TABLE} (nonce)")


def ensure(conn: sqlite3.Connection) -> str:
    """Return the rare table's name, building it if this connection lacks it."""
    exists = conn.execute(
        "SELECT 1 FROM temp.sqlite_master WHERE type = 'table' AND name = ?", (RARE_TABLE,)
    ).fetchone()
    if not exists:
        prepare(conn)
    return RARE_TABLE


def common_counts(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """High S and uncompressed key counts, overall and per input type, in one pass."""
    types = conn.execute("SELECT code, name FROM input_types ORDER BY code").fetchall()
    flags = {"high_s": FLAG_HIGH_S, "uncompressed": FLAG_UNCOMPRESSED}
    columns = []
    for bit in flags.values():
        hit = f"(flags & {bit}) != 0"
        columns += [
            f"SUM({hit})",
            f"MIN(CASE WHEN {hit} THEN height END)",
            f"MAX(CASE WHEN {hit} THEN height END)",
        ]
        columns += [f"SUM(input_type = {code} AND {hit})" for code, _ in types]
    row = conn.execute(f"SELECT {', '.join(columns)} FROM signatures").fetchone()
    result: dict[str, dict[str, Any]] = {}
    i = 0
    for name in flags:
        count, low, high = row[i : i + 3]
        per_type = row[i + 3 : i + 3 + len(types)]
        i += 3 + len(types)
        result[name] = {
            "signatures": int(count or 0),
            "first_height": low,
            "last_height": high,
            "by_input_type": dict(
                sorted(
                    (type_name, int(n))
                    for (_, type_name), n in zip(types, per_type, strict=True)
                    if n
                )
            ),
        }
    return result
