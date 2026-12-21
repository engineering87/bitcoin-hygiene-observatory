"""Population statistics: denominators, rates, distributions, and time series.

Rule findings say what was found. Statistics put those findings in
proportion: how many inputs and signatures were examined, how complete the
extraction was, which share shows each practice or weakness, and how those
shares change over time. Periods are calendar years and months (UTC) of the
block header timestamp.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any

from .rules import EXPOSED_SQL, NonceClasses
from .store import INPUT_TYPES

# (key, label, SQL condition on signatures alias s, denominator key)
SIGNATURE_METRICS: tuple[tuple[str, str, str, str], ...] = (
    ("repeated_nonce", "Signatures with a flagged repeated nonce", "f.nonce IS NOT NULL", "all"),
    ("known_nonce", "Signatures with a publicly known nonce", "(s.flags & 64) != 0", "all"),
    ("trivial_key", "Signatures by keys with a trivial private key", "(s.flags & 128) != 0", "all"),
    ("high_s", "High-S ECDSA signatures", "(s.flags & 1) != 0", "ecdsa"),
    ("low_r", "Low-R ECDSA signatures (r below 2^255)", "(s.flags & 32) != 0", "ecdsa"),
    ("short_nonce", "Signatures with a nonce below 2^224", "(s.flags & 512) != 0", "all"),
    (
        "non_strict_der",
        "Non-strict DER ECDSA signatures",
        "s.scheme = 0 AND (s.flags & 2) != 0",
        "ecdsa",
    ),
    (
        "sighash_none",
        "SIGHASH_NONE signatures",
        "(CASE WHEN s.scheme = 0 THEN s.sighash & 31 ELSE s.sighash & 3 END) = 2",
        "all",
    ),
    ("sighash_single_bug", "SIGHASH_SINGLE bug signatures", "(s.flags & 8) != 0", "ecdsa"),
    ("nonstandard_sighash", "Non-standard ECDSA sighash bytes", "(s.flags & 256) != 0", "ecdsa"),
    (
        "uncompressed_key",
        "Signatures by uncompressed keys",
        "(s.flags & 16) != 0",
        "attributed",
    ),
)

_SIGHASH_NAMES = {
    0x01: "ALL",
    0x02: "NONE",
    0x03: "SINGLE",
    0x81: "ALL|ANYONECANPAY",
    0x82: "NONE|ANYONECANPAY",
    0x83: "SINGLE|ANYONECANPAY",
}
# (label, condition) for the sighash distribution.
SIGHASH_BUCKETS: tuple[tuple[str, str], ...] = (
    *((f"ecdsa {name}", f"s.scheme = 0 AND s.sighash = {b}") for b, name in _SIGHASH_NAMES.items()),
    ("ecdsa non-standard", "s.scheme = 0 AND (s.flags & 256) != 0"),
    ("schnorr DEFAULT", "s.scheme = 1 AND s.sighash = 0"),
    *(
        (f"schnorr {name}", f"s.scheme = 1 AND s.sighash = {b}")
        for b, name in _SIGHASH_NAMES.items()
    ),
)

_BASE = ("signatures", "ecdsa", "schnorr", "attributed")
_WIDTH_METRICS = len(_BASE) + len(SIGNATURE_METRICS)
_WIDTH = _WIDTH_METRICS + len(INPUT_TYPES) + len(SIGHASH_BUCKETS)


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 8) if whole else None


def _with_flagged(conn: sqlite3.Connection, nonces: NonceClasses) -> None:
    conn.execute("CREATE TEMP TABLE IF NOT EXISTS flagged_nonces (nonce BLOB PRIMARY KEY)")
    conn.execute("DELETE FROM flagged_nonces")
    conn.executemany(
        "INSERT INTO flagged_nonces (nonce) VALUES (?)", [(n,) for n in nonces.flagged]
    )


def _columns() -> str:
    cols = ["COUNT(*)", "SUM(s.scheme = 0)", "SUM(s.scheme = 1)", "SUM(s.key_id IS NOT NULL)"]
    cols += [f"SUM({cond})" for _, _, cond, _ in SIGNATURE_METRICS]
    cols += [f"SUM(s.input_type = {code})" for code in range(len(INPUT_TYPES))]
    cols += [f"SUM({cond})" for _, cond in SIGHASH_BUCKETS]
    return ", ".join(cols)


def _signature_block(values: list[int]) -> dict[str, Any]:
    total, ecdsa, schnorr, attributed = values[:4]
    denominators = {"all": total, "ecdsa": ecdsa, "attributed": attributed}
    metrics: dict[str, Any] = {}
    for i, (key, label, _, denom) in enumerate(SIGNATURE_METRICS):
        count = values[4 + i]
        base = denominators[denom]
        metrics[key] = {
            "label": label,
            "count": count,
            "denominator": denom,
            "rate": _ratio(count, base),
            "per_million": round(count * 1_000_000 / base, 3) if base else None,
        }
    types = values[_WIDTH_METRICS : _WIDTH_METRICS + len(INPUT_TYPES)]
    sighash = values[_WIDTH_METRICS + len(INPUT_TYPES) :]
    return {
        "signatures": total,
        "ecdsa": ecdsa,
        "schnorr": schnorr,
        "schnorr_share": _ratio(schnorr, total),
        "attributed": attributed,
        "attributed_share": _ratio(attributed, total),
        "metrics": metrics,
        "by_input_type": {
            name: {"signatures": n, "share": _ratio(n, total)}
            for name, n in zip(INPUT_TYPES, types, strict=True)
            if n
        },
        "by_sighash": {
            label: {"signatures": n, "share": _ratio(n, total)}
            for (label, _), n in zip(SIGHASH_BUCKETS, sighash, strict=True)
            if n
        },
    }


def _period_keys(block_time: int) -> tuple[str, str]:
    moment = datetime.fromtimestamp(block_time, tz=timezone.utc)
    return f"{moment.year:04d}", f"{moment.year:04d}-{moment.month:02d}"


def _series(
    periods: dict[str, list[int]],
    blocks: dict[str, list[int]],
    exposed: dict[str, tuple[int, int]],
) -> list[dict[str, Any]]:
    out = []
    for key in sorted(blocks):
        n_blocks, n_tx, n_inputs = blocks[key]
        sig = _signature_block(periods.get(key, [0] * _WIDTH))
        n_exp, v_exp = exposed.get(key, (0, 0))
        out.append(
            {
                "period": key,
                "blocks": n_blocks,
                "transactions": n_tx,
                "inputs": n_inputs,
                "signatures": sig["signatures"],
                "schnorr_share": sig["schnorr_share"],
                "attributed_share": sig["attributed_share"],
                "metrics": {
                    k: {"count": m["count"], "rate": m["rate"]} for k, m in sig["metrics"].items()
                },
                "by_input_type": {k: v["signatures"] for k, v in sig["by_input_type"].items()},
                "exposed_unspent_outputs_created": n_exp,
                "exposed_unspent_value_sats_created": v_exp,
            }
        )
    return out


def compute_statistics(
    conn: sqlite3.Connection, nonces: NonceClasses, distinct_keys: int | None = None
) -> dict[str, Any]:
    """Compute population totals, coverage, rates, distributions, and series.

    ``distinct_keys`` is the number of attributed keys when the caller already
    has it (from :func:`bho.security.key_usage`), which saves a pass over the
    signature key index.
    """
    _with_flagged(conn, nonces)

    period_of: dict[int, tuple[str, str]] = {}
    year_blocks: dict[str, list[int]] = {}
    month_blocks: dict[str, list[int]] = {}
    for height, block_time, n_tx, n_inputs in conn.execute(
        "SELECT height, time, transactions, inputs FROM scanned_blocks ORDER BY height"
    ):
        keys = _period_keys(block_time)
        period_of[height] = keys
        for counts, key in ((year_blocks, keys[0]), (month_blocks, keys[1])):
            entry = counts.setdefault(key, [0, 0, 0])
            entry[0] += 1
            entry[1] += n_tx
            entry[2] += n_inputs

    totals = [0] * _WIDTH
    per_year: dict[str, list[int]] = {}
    per_month: dict[str, list[int]] = {}
    # One streaming pass in height order (served by the height index), then
    # aggregation by period in Python. Grouping by period in SQL would sort
    # every signature row.
    for height, *raw in conn.execute(
        f"SELECT s.height, {_columns()} FROM signatures s "
        "LEFT JOIN flagged_nonces f ON f.nonce = s.nonce GROUP BY s.height"
    ):
        values = [int(v or 0) for v in raw]
        year, month = period_of[height]
        for sums in (
            totals,
            per_year.setdefault(year, [0] * _WIDTH),
            per_month.setdefault(month, [0] * _WIDTH),
        ):
            for i, v in enumerate(values):
                sums[i] += v
    overall = _signature_block(totals)

    exposed_year: dict[str, tuple[int, int]] = {}
    exposed_month: dict[str, tuple[int, int]] = {}
    for height, n, v in conn.execute(
        f"SELECT o.height, COUNT(*), SUM(o.value_sats) FROM outputs o WHERE {EXPOSED_SQL} "
        "GROUP BY o.height"
    ):
        year, month = period_of.get(height, ("unknown", "unknown"))
        for exposed, key in ((exposed_year, year), (exposed_month, month)):
            a, b = exposed.get(key, (0, 0))
            exposed[key] = (a + int(n), b + int(v or 0))

    coverage_rows = conn.execute(
        "SELECT cls, SUM(inputs), SUM(signed) FROM input_coverage GROUP BY cls ORDER BY cls"
    ).fetchall()
    coverage: dict[str, dict[str, Any]] = {
        cls: {
            "inputs": int(n),
            "with_signature": int(signed),
            "share_with_signature": _ratio(int(signed), int(n)),
        }
        for cls, n, signed in coverage_rows
    }
    inputs_total = sum(c["inputs"] for c in coverage.values())
    signed_total = sum(c["with_signature"] for c in coverage.values())

    affected_keys = conn.execute(
        "SELECT COUNT(DISTINCT s.key_id) FROM signatures s JOIN flagged_nonces f "
        "ON f.nonce = s.nonce WHERE s.key_id IS NOT NULL"
    ).fetchone()[0]
    if distinct_keys is None:
        distinct_keys = conn.execute(
            "SELECT COUNT(DISTINCT key_id) FROM signatures WHERE key_id IS NOT NULL"
        ).fetchone()[0]
    blocks, txs, first_time, last_time = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(transactions), 0), MIN(time), MAX(time) FROM scanned_blocks"
    ).fetchone()

    return {
        "population": {
            "blocks": blocks,
            "transactions": txs,
            "inputs": inputs_total,
            "first_block_time": first_time,
            "last_block_time": last_time,
            "signatures_per_input": _ratio(overall["signatures"], inputs_total),
            "distinct_attributed_keys": distinct_keys,
        },
        "extraction_coverage": {
            "inputs": inputs_total,
            "with_signature": signed_total,
            "share_with_signature": _ratio(signed_total, inputs_total),
            "by_spent_output_class": coverage,
            "note": (
                "Inputs without an extracted signature are mostly scripts that need no "
                "signature (hash locks, anyone-can-spend, timelocks) or non-standard scripts."
            ),
        },
        "signatures": {
            k: v for k, v in overall.items() if k not in ("by_input_type", "by_sighash")
        },
        "signatures_by_input_type": overall["by_input_type"],
        "signatures_by_sighash": overall["by_sighash"],
        "nonce_reuse": {
            "flagged_groups": len(nonces.flagged),
            "keys_in_flagged_groups": affected_keys,
            "share_of_attributed_keys": _ratio(affected_keys, distinct_keys),
        },
        "yearly": _series(per_year, year_blocks, exposed_year),
        "monthly": _series(per_month, month_blocks, exposed_month),
    }
