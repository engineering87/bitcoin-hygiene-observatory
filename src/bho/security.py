"""Aggregate security statistics over keys and unspent value.

Everything here is aggregate. Keys are handled only as stored digests inside
temporary tables and never leave the database; reports carry counts and sums.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from . import sigpass
from .rules import NonceClasses
from .store import KEY_HASH_CLASSES, SCRIPT_HASH_CLASSES

SECONDS_PER_YEAR = 365.25 * 86400

# Distinct transactions signed per key.
USAGE_BUCKETS = (
    ("1 transaction", 1, 1),
    ("2 transactions", 2, 2),
    ("3 to 10", 3, 10),
    ("11 to 100", 11, 100),
    ("101 to 1,000", 101, 1000),
    ("more than 1,000", 1001, None),
)

EXPOSURE_AGES = (
    ("less than 1 year", 0, 1),
    ("1 to 5 years", 1, 5),
    ("5 to 10 years", 5, 10),
    ("10 to 15 years", 10, 15),
    ("15 years or more", 15, None),
)

# Sources of keys whose private key can be computed from public data alone.
COMPROMISE_SOURCES = {
    "nonce_reuse": "KH-NR-001: the same nonce under one key with different s values",
    "known_nonce": "KH-NR-004: a nonce equal to x(kG) for a publicly known k",
    "trivial_key": "KH-KEY-003: a private key from 1 to 1024, or 1/2",
}


def _ratio(part: float, whole: float) -> float | None:
    return round(part / whole, 8) if whole else None


def key_usage(conn: sqlite3.Connection) -> dict[str, Any]:
    """Distribution of attributed keys by the number of transactions they sign.

    One streaming pass over the key index also yields the keys reused across
    transactions (KH-KEY-002) and the keys used with both ECDSA and Schnorr
    (KH-KEY-005).
    """
    cases = " ".join(
        f"WHEN txs >= {low}" + (f" AND txs <= {high}" if high is not None else "") + f" THEN {i}"
        for i, (_, low, high) in enumerate(USAGE_BUCKETS)
    )
    rows = conn.execute(
        f"SELECT CASE {cases} END AS bucket, COUNT(*), SUM(sigs), SUM(cross_scheme) FROM ("
        " SELECT COUNT(*) AS sigs,"
        " COUNT(DISTINCT height * 1000000 + tx_index) AS txs,"
        " MIN(scheme) <> MAX(scheme) AS cross_scheme"
        " FROM signatures WHERE key_id IS NOT NULL GROUP BY key_id"
        ") GROUP BY bucket"
    ).fetchall()
    found = {int(b): (int(k), int(s), int(x)) for b, k, s, x in rows}
    keys_total = sum(k for k, _, _ in found.values())
    sigs_total = sum(s for _, s, _ in found.values())
    buckets = []
    for i, (label, _, _) in enumerate(USAGE_BUCKETS):
        keys, sigs, _ = found.get(i, (0, 0, 0))
        buckets.append(
            {
                "transactions_per_key": label,
                "keys": keys,
                "share_of_keys": _ratio(keys, keys_total),
                "signatures": sigs,
                "share_of_signatures": _ratio(sigs, sigs_total),
            }
        )
    single = found.get(0, (0, 0, 0))[0]
    return {
        "attributed_keys": keys_total,
        "attributed_signatures": sigs_total,
        "single_use_keys": single,
        "reused_keys": keys_total - single,
        "reused_share_of_keys": _ratio(keys_total - single, keys_total),
        "signatures_by_reused_keys": sigs_total - found.get(0, (0, 0, 0))[1],
        "signatures_by_reused_keys_share": _ratio(
            sigs_total - found.get(0, (0, 0, 0))[1], sigs_total
        ),
        "cross_scheme_keys": sum(x for _, _, x in found.values()),
        "by_transactions_per_key": buckets,
    }


def _load_compromised(conn: sqlite3.Connection, nonces: NonceClasses) -> dict[str, int]:
    """Fill a temp table with key digests whose private key is publicly computable."""
    conn.execute(
        "CREATE TEMP TABLE IF NOT EXISTS compromised_keys "
        "(key_id BLOB NOT NULL, source TEXT NOT NULL, PRIMARY KEY (key_id, source)) "
        "WITHOUT ROWID"
    )
    conn.execute("DELETE FROM compromised_keys")
    conn.execute("CREATE TEMP TABLE IF NOT EXISTS critical_nonces (nonce BLOB PRIMARY KEY)")
    conn.execute("DELETE FROM critical_nonces")
    conn.executemany(
        "INSERT INTO critical_nonces (nonce) VALUES (?)", [(n,) for n in nonces.critical]
    )
    conn.execute(
        "INSERT OR IGNORE INTO compromised_keys (key_id, source) "
        "SELECT s.key_id, 'nonce_reuse' FROM critical_nonces c "
        "JOIN signatures s ON s.nonce = c.nonce WHERE s.key_id IS NOT NULL "
        "GROUP BY s.nonce, s.key_id HAVING COUNT(DISTINCT s.s_tag) >= 2"
    )
    rare = sigpass.ensure(conn)
    conn.execute(
        "INSERT OR IGNORE INTO compromised_keys (key_id, source) "
        f"SELECT DISTINCT key_id, 'known_nonce' FROM {rare} "
        "WHERE (flags & 64) != 0 AND key_id IS NOT NULL"
    )
    conn.execute(
        "INSERT OR IGNORE INTO compromised_keys (key_id, source) "
        f"SELECT DISTINCT key_id, 'trivial_key' FROM {rare} "
        "WHERE (flags & 128) != 0 AND key_id IS NOT NULL"
    )
    return {
        source: int(n)
        for source, n in conn.execute(
            "SELECT source, COUNT(*) FROM compromised_keys GROUP BY source"
        ).fetchall()
    }


def _at_risk(conn: sqlite3.Connection, sources: tuple[str, ...]) -> dict[str, Any]:
    """Unspent tracked value locked to compromised keys from the given sources."""
    marks = ", ".join("?" for _ in sources)
    key_hash = ", ".join(f"'{c}'" for c in KEY_HASH_CLASSES)
    script_hash = ", ".join(f"'{c}'" for c in SCRIPT_HASH_CLASSES)
    trivial_outputs = (
        "UNION SELECT txid, n FROM outputs WHERE (flags & 2) != 0 "
        if "trivial_key" in sources
        else ""
    )
    # CROSS JOIN fixes the join order: from the compromised keys (few) to the
    # outputs (many) through indexes, never a scan of the outputs.
    keys = (
        "SELECT DISTINCT key_id FROM compromised_keys "
        f"WHERE source IN ({marks}) AND key_id IS NOT NULL"
    )
    rows = conn.execute(
        f"WITH k (key_id) AS ({keys}), hits (txid, n) AS ("
        " SELECT o.txid, o.n FROM k CROSS JOIN outputs o ON o.key_id = k.key_id"
        " UNION SELECT o.txid, o.n FROM k CROSS JOIN revealed_key_hashes r"
        " ON r.key_id = k.key_id CROSS JOIN outputs o"
        f" ON o.key = r.key_hash AND o.cls IN ({key_hash})"
        " UNION SELECT o.txid, o.n FROM k CROSS JOIN revealed_script_hashes r"
        " ON r.key_id = k.key_id CROSS JOIN outputs o"
        f" ON o.key = r.script_hash AND o.cls IN ({script_hash}) "
        f"{trivial_outputs}"
        ") SELECT o.cls, COUNT(*), COALESCE(SUM(o.value_sats), 0) FROM hits h "
        "CROSS JOIN outputs o ON o.txid = h.txid AND o.n = h.n "
        "WHERE (o.flags & 1) = 0 GROUP BY o.cls ORDER BY o.cls",
        sources,
    ).fetchall()
    by_class = {cls: {"outputs": int(n), "value_sats": int(v)} for cls, n, v in rows}
    distinct_keys = conn.execute(
        f"SELECT COUNT(DISTINCT key_id) FROM compromised_keys WHERE source IN ({marks})",
        sources,
    ).fetchone()[0]
    return {
        "keys": int(distinct_keys),
        "unspent_outputs": sum(c["outputs"] for c in by_class.values()),
        "unspent_value_sats": sum(c["value_sats"] for c in by_class.values()),
        "by_class": by_class,
    }


def value_at_risk(conn: sqlite3.Connection, nonces: NonceClasses) -> dict[str, Any]:
    """Unspent value whose private key anyone can compute from public data."""
    _load_compromised(conn, nonces)
    by_source = {
        source: {"definition": text, **_at_risk(conn, (source,))}
        for source, text in COMPROMISE_SOURCES.items()
    }
    total = _at_risk(conn, tuple(COMPROMISE_SOURCES))
    return {
        "by_source": by_source,
        "total": total,
        "note": (
            "Keys are matched to unspent P2PK and Taproot outputs directly, and to P2PKH, "
            "P2WPKH, P2SH-P2WPKH, and P2SH-P2PK outputs through the hash a spend revealed. "
            "Multisig and other scripts are not matched, so the value is a lower bound. "
            "Trivial keys also include unspent outputs that carry such a key directly. A key "
            "counted under several sources is counted once in the total."
        ),
    }


def exposure_age(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Exposed unspent value by how long its key has been public.

    Exposure starts when the output is created for P2PK, bare multisig, and
    Taproot, and at the later of creation and the first reveal of its key or
    script hash for the other classes.
    """
    last = conn.execute("SELECT MAX(time) FROM scanned_blocks").fetchone()[0]
    if last is None:
        return []
    key_hash = ", ".join(f"'{c}'" for c in KEY_HASH_CLASSES)
    script_hash = ", ".join(f"'{c}'" for c in SCRIPT_HASH_CLASSES)
    cases = " ".join(
        f"WHEN age >= {low * SECONDS_PER_YEAR}"
        + (f" AND age < {high * SECONDS_PER_YEAR}" if high is not None else "")
        + f" THEN {i}"
        for i, (_, low, high) in enumerate(EXPOSURE_AGES)
    )
    rows = conn.execute(
        f"SELECT CASE {cases} END AS bucket, by_design, COUNT(*), SUM(value_sats) FROM ("
        f" SELECT e.value_sats, e.by_design, {int(last)} - b.time AS age FROM ("
        "  SELECT o.value_sats, o.cls IN ('p2pk', 'p2ms', 'p2tr') AS by_design,"
        "  MAX(o.height, COALESCE(rk.first_height, rs.first_height, o.height)) AS start"
        "  FROM outputs o"
        f"  LEFT JOIN revealed_key_hashes rk ON o.cls IN ({key_hash}) AND rk.key_hash = o.key"
        f"  LEFT JOIN revealed_script_hashes rs ON o.cls IN ({script_hash})"
        "   AND rs.script_hash = o.key"
        "  WHERE o.exposed = 1"
        " ) e JOIN scanned_blocks b ON b.height = e.start"
        ") GROUP BY bucket, by_design"
    ).fetchall()
    table = {i: [0, 0, 0, 0] for i in range(len(EXPOSURE_AGES))}
    for bucket, by_design, n, v in rows:
        entry = table[int(bucket)]
        offset = 0 if by_design else 2
        entry[offset] += int(n)
        entry[offset + 1] += int(v)
    return [
        {
            "exposed_for": label,
            "outputs": entry[0] + entry[2],
            "value_sats": entry[1] + entry[3],
            "by_design_value_sats": entry[1],
            "by_reuse_value_sats": entry[3],
        }
        for (label, _, _), entry in zip(EXPOSURE_AGES, table.values(), strict=True)
    ]
