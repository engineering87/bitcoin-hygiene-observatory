"""Quantum readiness statistics.

Everything here is aggregate. Exposure history, flows, output creation, and
spent value come from tables maintained during the scan; concentration,
dormancy, and the migration model come from the unspent output table.
Definitions are in docs/quantum-analysis.md.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .rules import issued_supply_sats
from .store import INHERENT_CLASSES, KEY_HASH_CLASSES, SCRIPT_HASH_CLASSES, month_of

SECONDS_PER_YEAR = 31_557_600
HASH_PROTECTED_CLASSES = KEY_HASH_CLASSES + SCRIPT_HASH_CLASSES
FLOW_CAUSES = ("created_by_design", "created_reused", "revealed", "spent_exposed")
EARLY_COINBASE_END = 1293840000  # 2011-01-01 00:00:00 UTC

# Approximate virtual size to spend one output of each class with a single
# key, as used by migration capacity estimates. Bare multisig and script
# hash spends vary with the script; typical 2-of-3 sizes are used.
INPUT_VBYTES = {
    "p2pk": 114.0,
    "p2pkh": 148.0,
    "p2ms": 150.0,
    "p2sh": 297.0,
    "p2wpkh": 68.0,
    "p2wsh": 104.5,
    "p2tr": 57.5,
}
TX_OVERHEAD_VBYTES = 10.5
PQ_OUTPUT_VBYTES = 43.0  # a 32 byte witness program output, like P2TR or P2MR
BLOCK_VBYTES = 1_000_000
BLOCKS_PER_DAY = 144
MIGRATION_THRESHOLDS = (
    ("all outputs", 0),
    ("0.01 BTC and above", 1_000_000),
    ("1 BTC and above", 100_000_000),
    ("10 BTC and above", 1_000_000_000),
)
BLOCK_SHARES = (1.0, 0.25, 0.10)

# Post-quantum signature schemes (public key and signature bytes, NIST).
PQ_SCHEMES = (
    ("secp256k1 Schnorr (today)", 32, 64),
    ("FN-DSA-512 (Falcon)", 897, 666),
    ("ML-DSA-44", 1312, 2420),
    ("SLH-DSA-128s", 32, 7856),
)
WITNESS_INPUT_BASE_VBYTES = 41.0  # outpoint, sequence, and empty script sig

CONCENTRATION_BUCKETS = (
    ("below 1 BTC", 0, 100_000_000),
    ("1 to 10 BTC", 100_000_000, 1_000_000_000),
    ("10 to 100 BTC", 1_000_000_000, 10_000_000_000),
    ("100 to 1,000 BTC", 10_000_000_000, 100_000_000_000),
    ("1,000 BTC and above", 100_000_000_000, None),
)
WHOLE_SET_AGES = (
    ("less than 1 year", 0, 1),
    ("1 to 5 years", 1, 5),
    ("5 to 10 years", 5, 10),
    ("10 to 15 years", 10, 15),
    ("15 years or more", 15, None),
)


def _ratio(part: float, whole: float) -> float | None:
    return round(part / whole, 8) if whole else None


def _year(period: str) -> str:
    return period[:4]


def _state(cls: str, exposed: int) -> str:
    if exposed:
        return "inherent" if cls in INHERENT_CLASSES else "revealed"
    return "burned" if cls in INHERENT_CLASSES else "hash_protected"


def _history(conn: sqlite3.Connection) -> dict[str, list[dict[str, Any]]]:
    """Month-end exposure by state, plus the current state as the last point."""
    snapshots: dict[str, dict[str, Any]] = {}
    for period, height, cls, exposed, n, v in conn.execute(
        "SELECT period, height, cls, exposed, outputs, value_sats FROM exposure_snapshots "
        "ORDER BY period"
    ):
        point = snapshots.setdefault(period, {"period": period, "height": height})
        state = _state(cls, exposed)
        point[f"{state}_outputs"] = point.get(f"{state}_outputs", 0) + n
        point[f"{state}_value_sats"] = point.get(f"{state}_value_sats", 0) + v
    last = conn.execute(
        "SELECT height, time FROM scanned_blocks ORDER BY height DESC LIMIT 1"
    ).fetchone()
    if last is not None:
        current: dict[str, Any] = {"period": month_of(int(last[1])), "height": int(last[0])}
        for cls, exposed, n, v in conn.execute(
            "SELECT cls, exposed, outputs, value_sats FROM exposure_totals"
        ):
            state = _state(cls, exposed)
            current[f"{state}_outputs"] = current.get(f"{state}_outputs", 0) + n
            current[f"{state}_value_sats"] = current.get(f"{state}_value_sats", 0) + v
        snapshots[current["period"]] = current
    monthly = []
    for period in sorted(snapshots):
        point = snapshots[period]
        for state in ("inherent", "revealed", "hash_protected", "burned"):
            point.setdefault(f"{state}_outputs", 0)
            point.setdefault(f"{state}_value_sats", 0)
        exposed = point["inherent_value_sats"] + point["revealed_value_sats"]
        tracked = exposed + point["hash_protected_value_sats"]
        point["exposed_value_sats"] = exposed
        point["exposed_outputs"] = point["inherent_outputs"] + point["revealed_outputs"]
        point["issued_supply_sats"] = issued_supply_sats(point["height"])
        point["exposed_share_of_issued_supply"] = _ratio(exposed, point["issued_supply_sats"])
        point["exposed_share_of_tracked_value"] = _ratio(exposed, tracked)
        monthly.append(point)
    yearly_map: dict[str, dict[str, Any]] = {}
    for point in monthly:
        yearly_map[_year(point["period"])] = {**point, "period": _year(point["period"])}
    return {"monthly": monthly, "yearly": [yearly_map[y] for y in sorted(yearly_map)]}


def _per_period(
    conn: sqlite3.Connection, sql: str, width: int
) -> tuple[dict[str, list[int]], dict[str, list[int]]]:
    """Aggregate per-height rows (height, key, values...) into years and months."""
    times = dict(conn.execute("SELECT height, time FROM scanned_blocks").fetchall())
    years: dict[str, list[int]] = {}
    months: dict[str, list[int]] = {}
    for height, *values in conn.execute(sql):
        month = month_of(int(times[height]))
        for table, period in ((years, _year(month)), (months, month)):
            entry = table.setdefault(period, [0] * width)
            for i, v in enumerate(values):
                entry[i] += int(v or 0)
    return years, months


def _flows(conn: sqlite3.Connection) -> dict[str, list[dict[str, Any]]]:
    cols = ", ".join(
        f"SUM(CASE WHEN cause = '{c}' THEN value_sats ELSE 0 END)" for c in FLOW_CAUSES
    )
    years, months = _per_period(
        conn, f"SELECT height, {cols} FROM exposure_flows GROUP BY height", len(FLOW_CAUSES)
    )

    def rows(table: dict[str, list[int]]) -> list[dict[str, Any]]:
        out = []
        for period in sorted(table):
            values = dict(zip(FLOW_CAUSES, table[period], strict=True))
            added = values["created_by_design"] + values["created_reused"] + values["revealed"]
            out.append(
                {
                    "period": period,
                    **{f"{k}_value_sats": v for k, v in values.items()},
                    "net_change_value_sats": added - values["spent_exposed"],
                }
            )
        return out

    return {"yearly": rows(years), "monthly": rows(months)}


def _creation(conn: sqlite3.Connection) -> dict[str, list[dict[str, Any]]]:
    classes = (*INHERENT_CLASSES, *KEY_HASH_CLASSES, *SCRIPT_HASH_CLASSES)
    cols = []
    for cls in classes:
        cols.append(f"SUM(CASE WHEN cls = '{cls}' THEN value_sats ELSE 0 END)")
        cols.append(f"SUM(CASE WHEN cls = '{cls}' THEN outputs ELSE 0 END)")
        cols.append(f"SUM(CASE WHEN cls = '{cls}' THEN exposed_value_sats ELSE 0 END)")
    years, months = _per_period(
        conn,
        f"SELECT height, {', '.join(cols)} FROM output_creation GROUP BY height",
        3 * len(classes),
    )

    def rows(table: dict[str, list[int]]) -> list[dict[str, Any]]:
        out = []
        for period in sorted(table):
            vals = table[period]
            by_class = {
                cls: {"value_sats": vals[3 * i], "outputs": vals[3 * i + 1]}
                for i, cls in enumerate(classes)
            }
            total = sum(v["value_sats"] for v in by_class.values())
            by_design = sum(vals[3 * i + 2] for i, c in enumerate(classes) if c in INHERENT_CLASSES)
            reused = sum(
                vals[3 * i + 2] for i, c in enumerate(classes) if c not in INHERENT_CLASSES
            )
            hashed = sum(by_class[c]["value_sats"] for c in HASH_PROTECTED_CLASSES)
            out.append(
                {
                    "period": period,
                    "new_value_sats": total,
                    "by_class": by_class,
                    "exposed_by_design_share": _ratio(by_design, total),
                    "reused_at_creation_share_of_hashed": _ratio(reused, hashed),
                    "taproot_share": _ratio(by_class["p2tr"]["value_sats"], total),
                }
            )
        return out

    return {"yearly": rows(years), "monthly": rows(months)}


def _in_flight(conn: sqlite3.Connection) -> dict[str, list[dict[str, Any]]]:
    placeholders = ", ".join(f"'{c}'" for c in HASH_PROTECTED_CLASSES)
    years, months = _per_period(
        conn,
        "SELECT height, SUM(value_sats), SUM(inputs) FROM input_coverage "
        f"WHERE cls IN ({placeholders}) GROUP BY height",
        2,
    )
    blocks_y, blocks_m = _per_period(conn, "SELECT height, 1 FROM scanned_blocks", 1)

    def rows(table: dict[str, list[int]], blocks: dict[str, list[int]]) -> list[dict[str, Any]]:
        return [
            {
                "period": period,
                "value_sats": table[period][0],
                "inputs": table[period][1],
                "value_sats_per_block": round(table[period][0] / blocks[period][0])
                if blocks.get(period, [0])[0]
                else None,
            }
            for period in sorted(table)
        ]

    return {"yearly": rows(years, blocks_y), "monthly": rows(months, blocks_m)}


TOP_UNITS = (1, 10, 100, 1000)


def _concentration(conn: sqlite3.Connection) -> dict[str, Any]:
    """Exposed value per public key (or locking script), in buckets, without identities.

    Outputs are grouped by the key that controls them where it is known: the
    key in a P2PK or Taproot output, or the key that revealed a key hash or a
    single-key script hash. Other scripts are grouped by their own hash.
    """
    total = conn.execute(
        "SELECT COALESCE(SUM(value_sats), 0) FROM outputs WHERE exposed = 1"
    ).fetchone()[0]
    key_hash = ", ".join(f"'{c}'" for c in KEY_HASH_CLASSES)
    script_hash = ", ".join(f"'{c}'" for c in SCRIPT_HASH_CLASSES)
    buckets = {label: [0, 0] for label, _, _ in CONCENTRATION_BUCKETS}
    targets = {"50%": 0.5, "90%": 0.9, "99%": 0.99}
    needed: dict[str, int | None] = {k: None for k in targets}
    top: dict[int, int] = {}
    running = 0
    count = 0
    keyed = 0
    for value, by_key in conn.execute(
        "SELECT SUM(value_sats) AS v, MAX(by_key) FROM ("
        " SELECT o.value_sats,"
        "  COALESCE(o.key_id, rk.key_id, rs.key_id) IS NOT NULL AS by_key,"
        "  CASE WHEN COALESCE(o.key_id, rk.key_id, rs.key_id) IS NOT NULL"
        "   THEN 'k' || hex(COALESCE(o.key_id, rk.key_id, rs.key_id))"
        "   WHEN o.key IS NOT NULL THEN 's' || o.cls || hex(o.key)"
        "   ELSE 'o' || hex(o.txid) || ':' || o.n END AS unit"
        " FROM outputs o"
        f" LEFT JOIN revealed_key_hashes rk ON o.cls IN ({key_hash}) AND rk.key_hash = o.key"
        f" LEFT JOIN revealed_script_hashes rs ON o.cls IN ({script_hash})"
        "  AND rs.script_hash = o.key"
        " WHERE o.exposed = 1"
        ") GROUP BY unit ORDER BY v DESC"
    ):
        count += 1
        keyed += int(by_key)
        running += value
        if count in TOP_UNITS:
            top[count] = running
        for label, low, high in CONCENTRATION_BUCKETS:
            if value >= low and (high is None or value < high):
                buckets[label][0] += 1
                buckets[label][1] += value
                break
        for name, share in targets.items():
            if needed[name] is None and total and running >= share * total:
                needed[name] = count
    for n in TOP_UNITS:
        if n > count:
            top.setdefault(n, running)
    return {
        "unit": "public key where known, otherwise locking script",
        "units": count,
        "units_identified_by_key": keyed,
        "exposed_value_sats": int(total),
        "by_value_per_unit": [
            {"bucket": label, "units": n, "value_sats": v} for label, (n, v) in buckets.items()
        ],
        "units_holding_share_of_exposed_value": needed,
        "share_held_by_top_units": {f"top {n:,}": _ratio(top[n], total) for n in TOP_UNITS},
        "note": (
            "Outputs locked to the same public key count as one unit across P2PK, Taproot, "
            "and revealed P2PKH, P2WPKH, and single-key P2SH outputs. Multisig and other "
            "scripts count per script, and keys hidden in them are not merged, so unit counts "
            "are an upper bound on the keys an attacker needs."
        ),
    }


def _early_coinbase(conn: sqlite3.Connection) -> dict[str, Any]:
    n, v, exposed = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(o.value_sats), 0), COALESCE(SUM(o.exposed), 0) "
        "FROM outputs o JOIN scanned_blocks b ON b.height = o.height "
        f"WHERE o.cls = 'p2pk' AND (o.flags & 4) != 0 AND b.time < {EARLY_COINBASE_END}"
    ).fetchone()
    return {
        "outputs": n,
        "value_sats": int(v),
        "exposed_outputs": int(exposed),
        "definition": "unspent P2PK coinbase outputs created before 2011",
    }


def _whole_set_dormancy(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    last = conn.execute("SELECT MAX(time) FROM scanned_blocks").fetchone()[0] or 0
    cases = " ".join(
        f"WHEN ({last} - b.time) >= {low * SECONDS_PER_YEAR}"
        + (f" AND ({last} - b.time) < {high * SECONDS_PER_YEAR}" if high is not None else "")
        + f" THEN {i}"
        for i, (_, low, high) in enumerate(WHOLE_SET_AGES)
    )
    found = {
        int(bucket): (int(n), int(v), int(ev))
        for bucket, n, v, ev in conn.execute(
            f"SELECT CASE {cases} END AS bucket, COUNT(*), SUM(o.value_sats), "
            "SUM(o.value_sats * o.exposed) FROM outputs o "
            "JOIN scanned_blocks b ON b.height = o.height GROUP BY bucket"
        )
    }
    out = []
    for i, (label, _, _) in enumerate(WHOLE_SET_AGES):
        n, v, ev = found.get(i, (0, 0, 0))
        out.append({"unspent_for": label, "outputs": n, "value_sats": v, "exposed_value_sats": ev})
    return out


def _migration(conn: sqlite3.Connection) -> dict[str, Any]:
    """Block space needed to move outputs into post-quantum outputs, with assumptions."""
    scenarios = []
    for set_name, where in (("exposed", "exposed = 1"), ("tracked, valid keys", "(flags & 1) = 0")):
        for label, threshold in MIGRATION_THRESHOLDS:
            rows = conn.execute(
                "SELECT cls, COUNT(*), COALESCE(SUM(value_sats), 0) FROM outputs "
                f"WHERE {where} AND value_sats >= {threshold} GROUP BY cls"
            ).fetchall()
            outputs = sum(n for _, n, _ in rows)
            value = sum(int(v) for _, _, v in rows)
            consolidated = sum(INPUT_VBYTES[cls] * n for cls, n, _ in rows)
            one_by_one = consolidated + outputs * (TX_OVERHEAD_VBYTES + PQ_OUTPUT_VBYTES)
            scenarios.append(
                {
                    "set": set_name,
                    "threshold": label,
                    "outputs": outputs,
                    "value_sats": value,
                    "vbytes_one_output_per_transaction": round(one_by_one),
                    "vbytes_inputs_only": round(consolidated),
                    "full_blocks": round(one_by_one / BLOCK_VBYTES, 4),
                    "days_of_blocks": {
                        f"{int(share * 100)}%": round(
                            one_by_one / (BLOCK_VBYTES * BLOCKS_PER_DAY * share), 6
                        )
                        for share in BLOCK_SHARES
                    },
                }
            )
    schemes: list[dict[str, Any]] = []
    for name, pk, sig in PQ_SCHEMES:
        input_vbytes = WITNESS_INPUT_BASE_VBYTES + (pk + sig + 2) / 4
        tx_vbytes = TX_OVERHEAD_VBYTES + input_vbytes + 2 * PQ_OUTPUT_VBYTES
        schemes.append(
            {
                "scheme": name,
                "public_key_bytes": pk,
                "signature_bytes": sig,
                "input_vbytes": round(input_vbytes, 1),
                "one_input_two_output_tx_vbytes": round(tx_vbytes, 1),
                "transactions_per_block": int(BLOCK_VBYTES // tx_vbytes),
            }
        )
    base = schemes[0]["transactions_per_block"]
    for s in schemes:
        s["throughput_vs_today"] = _ratio(s["transactions_per_block"], base)
    return {
        "scenarios": scenarios,
        "post_quantum_spend_cost": schemes,
        "assumptions": {
            "input_vbytes_by_class": INPUT_VBYTES,
            "transaction_overhead_vbytes": TX_OVERHEAD_VBYTES,
            "post_quantum_output_vbytes": PQ_OUTPUT_VBYTES,
            "block_vbytes": BLOCK_VBYTES,
            "blocks_per_day": BLOCKS_PER_DAY,
            "note": (
                "Capacity estimate, not a forecast. Migration spends legacy inputs into "
                "small post-quantum outputs (a 32 byte witness program, as in BIP-360 P2MR); "
                "post-quantum signature sizes matter when those outputs are spent later, "
                "which the spend cost table shows. 'Inputs only' assumes ideal consolidation."
            ),
        },
    }


def taproot_spend_paths(yearly: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Key path versus script path Taproot spends per year, from the signature series."""
    out = []
    for row in yearly:
        key = row["by_input_type"].get("p2tr-key", 0)
        script = row["by_input_type"].get("p2tr-script", 0)
        if key or script:
            out.append(
                {
                    "period": row["period"],
                    "key_path_signatures": key,
                    "script_path_signatures": script,
                    "key_path_share": _ratio(key, key + script),
                }
            )
    return out


def quantum_statistics(
    conn: sqlite3.Connection, yearly: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Compute every quantum readiness statistic."""
    return {
        "history": _history(conn),
        "flows": _flows(conn),
        "new_outputs": _creation(conn),
        "value_in_flight": _in_flight(conn),
        "taproot_spend_paths": taproot_spend_paths(yearly or []),
        "concentration": _concentration(conn),
        "early_coinbase_p2pk": _early_coinbase(conn),
        "whole_set_dormancy": _whole_set_dormancy(conn),
        "migration": _migration(conn),
    }
