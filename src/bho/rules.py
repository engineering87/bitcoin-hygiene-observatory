"""Rule catalog and evaluation.

Every rule is a documented, deterministic query over the census database.
Rules report what can be observed on chain. None of them derives secret
material, and none of them computes signature message digests.
"""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass, field
from typing import Any

from . import curve, sigpass
from .store import nonce_id

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    summary: str
    references: tuple[str, ...] = field(default_factory=tuple)


CATALOG: tuple[Rule, ...] = (
    Rule(
        "KH-NR-001",
        "Nonce reuse under one public key",
        "critical",
        "nonce",
        "The same nonce commitment appears in two or more signatures by the same public key "
        "with different s values. This exposes the private key to anyone who computes the "
        "signature digests. Funds controlled by that key must be considered compromised.",
        ("Brengel and Rossow, RAID 2018", "Breitner and Heninger, FC 2019"),
    ),
    Rule(
        "KH-NR-002",
        "Nonce shared across different public keys",
        "high",
        "nonce",
        "The same nonce commitment appears under two or more different public keys. This "
        "indicates a broken or shared random number source in the signing software.",
        ("Bitcoin.org security advisory on Android SecureRandom, August 2013",),
    ),
    Rule(
        "KH-NR-003",
        "Repeated nonce with an unattributed key",
        "high",
        "nonce",
        "The same nonce commitment appears in signatures with different s values where at "
        "least one signature comes from a multisig or script path input whose signing key "
        "is not attributed by the extractor.",
        (),
    ),
    Rule(
        "KH-NR-004",
        "Signature with a publicly known nonce",
        "critical",
        "nonce",
        "The nonce commitment equals x(kG) for a publicly known scalar: k from 1 to 1024, "
        "or k = 1/2, which some software uses to produce short signatures. A single such "
        "signature reveals the signing key to anyone, without any second signature.",
        (),
    ),
    Rule(
        "KH-NR-005",
        "Short nonce commitment",
        "medium",
        "nonce",
        "The nonce commitment is below 2^224 (32 or more leading zero bits). A random nonce "
        "does this with probability 2^-32, so the signer searched for it or took the nonce "
        "from a small known set; publicly known values such as k = 1/2 are also reported by "
        "KH-NR-004 and reveal the key. A short commitment says nothing about a biased secret "
        "nonce, which looks uniform here. Counted only.",
        ("Breitner and Heninger, FC 2019",),
    ),
    Rule(
        "KH-SIG-001",
        "High-S ECDSA signature",
        "low",
        "signature",
        "The ECDSA s value is above n/2. Such signatures are malleable and non-standard "
        "under current relay policy, which points to outdated signing software.",
        ("BIP146",),
    ),
    Rule(
        "KH-SIG-002",
        "Non-strict DER encoding",
        "info",
        "signature",
        "The ECDSA signature does not follow BIP66 strict DER. Only possible before BIP66 "
        "activation, so it marks historical signing software.",
        ("BIP66",),
    ),
    Rule(
        "KH-SIG-003",
        "SIGHASH_NONE signature",
        "medium",
        "signature",
        "The signature commits to no outputs. Anyone who sees the transaction before "
        "confirmation can redirect the value of that input.",
        ("BIP143", "BIP341"),
    ),
    Rule(
        "KH-SIG-004",
        "SIGHASH_SINGLE without a matching output",
        "high",
        "signature",
        "A legacy input signed with SIGHASH_SINGLE at an index with no matching output "
        "signs a constant digest. The signature can be replayed to spend any other legacy "
        "output locked to the same key.",
        ("Legacy SignatureHash in Bitcoin Core, which returns the constant 1 in this case",),
    ),
    Rule(
        "KH-SIG-005",
        "Duplicate signature",
        "info",
        "signature",
        "An identical signature (same nonce commitment and same normalized s) appears in "
        "more than one input. This is typical of the SIGHASH_SINGLE constant digest or of "
        "constant data pushed in script paths, and does not by itself expose a key.",
        (),
    ),
    Rule(
        "KH-SIG-006",
        "Non-standard ECDSA sighash type",
        "low",
        "signature",
        "The sighash byte is not one of the six standard values. Consensus accepts it, but "
        "current relay policy does not, which points to unusual or broken signing software.",
        (),
    ),
    Rule(
        "KH-KEY-001",
        "Uncompressed public key",
        "info",
        "key",
        "The signing key is serialized in the 65 byte uncompressed form, which marks legacy "
        "wallet software.",
        (),
    ),
    Rule(
        "KH-KEY-002",
        "Public key reused across transactions",
        "low",
        "key",
        "The same public key signs inputs in two or more transactions. This links activity "
        "and keeps the key exposed on chain for longer.",
        (),
    ),
    Rule(
        "KH-KEY-003",
        "Public key with a trivially small private key",
        "high",
        "key",
        "The public key equals kG for k from 1 to 1024 (or k = 1/2). Its private key is "
        "public knowledge, so any value sent to it can be taken by anyone.",
        (),
    ),
    Rule(
        "KH-KEY-004",
        "Output locked to an invalid public key",
        "info",
        "key",
        "A P2PK, bare multisig, or Taproot output commits to a public key that is not a "
        "valid secp256k1 point (or, for multisig, to fewer valid keys than required). The "
        "value can never be spent: it is burned, not exposed.",
        (),
    ),
    Rule(
        "KH-KEY-005",
        "Public key used with both ECDSA and Schnorr",
        "low",
        "key",
        "The same key (by x coordinate) signs with ECDSA and with BIP340 Schnorr. BIP340 "
        "advises against reusing keys across signature schemes.",
        ("BIP340",),
    ),
    Rule(
        "KH-QX-001",
        "Unspent value locked to an exposed public key",
        "medium",
        "exposure",
        "Unspent outputs whose public key is visible on chain: P2PK, bare multisig, and "
        "Taproot outputs always; P2PKH, P2WPKH, and P2SH-P2WPKH outputs to a key that "
        "is visible elsewhere; and P2SH and P2WSH outputs whose script, revealed by a spend, "
        "contains public keys. This is the population at risk from a future "
        "cryptographically relevant quantum computer.",
        ("BIP341",),
    ),
)

RULES_BY_ID = {r.id: r for r in CATALOG}


INHERENT_CLASSES = ("p2pk", "p2ms", "p2tr")

# Exposure is maintained incrementally during the scan (outputs.exposed).
EXPOSED_SQL = "(o.exposed = 1)"

# The same definition recomputed from scratch; bho verify checks that both agree.
RECOMPUTED_EXPOSED_SQL = (
    "((o.flags & 1) = 0 AND (o.cls IN ('p2pk', 'p2ms', 'p2tr') "
    "OR (o.cls IN ('p2pkh', 'p2wpkh') AND o.key IN (SELECT key_hash FROM revealed_key_hashes)) "
    "OR (o.cls IN ('p2sh', 'p2wsh') "
    "AND o.key IN (SELECT script_hash FROM revealed_script_hashes))))"
)

VALUE_BUCKETS: tuple[tuple[str, int, int | None], ...] = (
    ("below 0.0001 BTC", 0, 10_000),
    ("0.0001 to 0.01 BTC", 10_000, 1_000_000),
    ("0.01 to 1 BTC", 1_000_000, 100_000_000),
    ("1 to 10 BTC", 100_000_000, 1_000_000_000),
    ("10 to 100 BTC", 1_000_000_000, 10_000_000_000),
    ("100 BTC and above", 10_000_000_000, None),
)

# Years an exposed output has stayed unspent, measured to the last scanned
# block. Long dormant exposed value is the population that cannot migrate to
# quantum resistant outputs if its keys are lost.
SECONDS_PER_YEAR = 31_557_600
AGE_BUCKETS: tuple[tuple[str, int, int | None], ...] = (
    ("less than 1 year", 0, 1),
    ("1 to 5 years", 1, 5),
    ("5 to 10 years", 5, 10),
    ("10 years or more", 10, None),
)

HALVING_INTERVAL = 210_000
INITIAL_SUBSIDY = 50 * 100_000_000


def issued_supply_sats(height: int) -> int:
    """Upper bound on issued supply through ``height``: the sum of block subsidies.

    Exact protocol schedule. It overstates the spendable supply slightly,
    because the genesis output is unspendable and some miners claimed less
    than the full subsidy.
    """
    total = 0
    era = 0
    remaining = height + 1
    while remaining > 0:
        subsidy = INITIAL_SUBSIDY >> era
        if subsidy == 0:
            break
        blocks = min(remaining, HALVING_INTERVAL)
        total += blocks * subsidy
        remaining -= blocks
        era += 1
    return total


SCHEME_NAMES = {0: "ecdsa", 1: "schnorr"}


def group_id(nonce: bytes) -> str:
    """Stable, non-reversible label for a nonce group in redacted reports."""
    return hashlib.sha256(b"bho/nonce-group/v2" + nonce).hexdigest()[:16]


def _locators(
    conn: sqlite3.Connection,
    where: str,
    params: tuple[Any, ...],
    limit: int,
    table: str = "signatures",
) -> list[str]:
    """Input locators ``height:tx_index:vin``, resolvable with --resolve-txids."""
    rows = conn.execute(
        f"SELECT DISTINCT height, tx_index, vin FROM {table} WHERE {where} "
        "ORDER BY height, tx_index, vin LIMIT ?",
        (*params, limit),
    ).fetchall()
    return [f"{h}:{t}:{v}" for h, t, v in rows]


def _nonce_groups(conn: sqlite3.Connection) -> dict[bytes, dict[str, Any]]:
    rows = conn.execute(
        "SELECT nonce, COUNT(*), COUNT(DISTINCT s_tag), COUNT(DISTINCT key_id), "
        "SUM(key_id IS NULL), MIN(height), MAX(height), GROUP_CONCAT(DISTINCT scheme) "
        "FROM signatures GROUP BY nonce HAVING COUNT(*) >= 2"
    ).fetchall()
    groups: dict[bytes, dict[str, Any]] = {}
    for nonce, count, ds, dpk, unknown, low, high, schemes in rows:
        groups[bytes(nonce)] = {
            "occurrences": count,
            "distinct_s": ds,
            "distinct_pubkeys": dpk,
            "unattributed": unknown or 0,
            "first_height": low,
            "last_height": high,
            "schemes": sorted({SCHEME_NAMES[int(x)] for x in str(schemes).split(",")}),
        }
    return groups


def _group_items(
    conn: sqlite3.Connection,
    nonces: frozenset[bytes],
    groups: dict[bytes, dict[str, Any]],
    evidence: str,
    max_evidence: int,
) -> list[dict[str, Any]]:
    labels = _known_labels()
    items = []
    for nonce in sorted(nonces, key=lambda x: (groups[x]["first_height"], x)):
        item = {"group_id": group_id(nonce), **groups[nonce], "known_nonce": labels.get(nonce)}
        if evidence == "full":
            item["inputs"] = _locators(conn, "nonce = ?", (nonce,), max_evidence)
        items.append(item)
    return items


def _count_rule(
    conn: sqlite3.Connection, where: str, evidence: str, max_evidence: int
) -> dict[str, Any]:
    """Count a rare flag from the rare signature table."""
    table = sigpass.ensure(conn)
    count, low, high = conn.execute(
        f"SELECT COUNT(*), MIN(height), MAX(height) FROM {table} WHERE {where}"
    ).fetchone()
    by_type = dict(
        conn.execute(
            f"SELECT t.name, COUNT(*) FROM {table} s JOIN input_types t "
            f"ON t.code = s.input_type WHERE {where} GROUP BY t.name ORDER BY t.name"
        ).fetchall()
    )
    result: dict[str, Any] = {
        "signatures": count,
        "first_height": low,
        "last_height": high,
        "by_input_type": by_type,
    }
    if evidence == "full" and count:
        result["sample_inputs"] = _locators(conn, where, (), max_evidence, table)
    return result


def _class_table(conn: sqlite3.Connection, where: str) -> dict[str, dict[str, int]]:
    return {
        cls: {"outputs": n, "value_sats": int(v or 0)}
        for cls, n, v in conn.execute(
            f"SELECT o.cls, COUNT(*), SUM(o.value_sats) FROM outputs o WHERE {where} "
            "GROUP BY o.cls ORDER BY o.cls"
        ).fetchall()
    }


def _total(table: dict[str, dict[str, int]]) -> dict[str, int]:
    return {
        "outputs": sum(x["outputs"] for x in table.values()),
        "value_sats": sum(x["value_sats"] for x in table.values()),
    }


def _exposure(conn: sqlite3.Connection) -> dict[str, Any]:
    exposed = _class_table(conn, EXPOSED_SQL)
    tracked = _class_table(conn, "1")
    burned = _class_table(conn, "(o.flags & 1) != 0")
    exposed_total = _total(exposed)
    tracked_total = _total(tracked)
    burned_total = _total(burned)
    inherent = _total({k: v for k, v in exposed.items() if k in INHERENT_CLASSES})
    revealed = _total({k: v for k, v in exposed.items() if k not in INHERENT_CLASSES})

    value_case = " ".join(
        f"WHEN o.value_sats >= {low}"
        + (f" AND o.value_sats < {high}" if high else "")
        + f" THEN {i}"
        for i, (_, low, high) in enumerate(VALUE_BUCKETS)
    )
    by_value = {
        int(b): (int(n), int(v))
        for b, n, v in conn.execute(
            f"SELECT CASE {value_case} END, COUNT(*), SUM(o.value_sats) FROM outputs o "
            f"WHERE {EXPOSED_SQL} GROUP BY 1"
        )
    }
    buckets = [
        {
            "bucket": label,
            "outputs": by_value.get(i, (0, 0))[0],
            "value_sats": by_value.get(i, (0, 0))[1],
        }
        for i, (label, _, _) in enumerate(VALUE_BUCKETS)
    ]

    by_year = [
        {"year": y, "outputs": n, "value_sats": int(v or 0)}
        for y, n, v in conn.execute(
            "SELECT CAST(strftime('%Y', b.time, 'unixepoch') AS INTEGER), COUNT(*), "
            f"SUM(o.value_sats) FROM outputs o JOIN scanned_blocks b ON b.height = o.height "
            f"WHERE {EXPOSED_SQL} GROUP BY 1 ORDER BY 1"
        ).fetchall()
    ]
    distinct_keys = conn.execute(
        f"SELECT COUNT(DISTINCT o.key) FROM outputs o WHERE {EXPOSED_SQL} AND o.key IS NOT NULL"
    ).fetchone()[0]
    last_time = conn.execute("SELECT MAX(time) FROM scanned_blocks").fetchone()[0] or 0
    age_case = " ".join(
        f"WHEN ({last_time} - b.time) >= {low * SECONDS_PER_YEAR}"
        + (f" AND ({last_time} - b.time) < {high * SECONDS_PER_YEAR}" if high is not None else "")
        + f" THEN {i}"
        for i, (_, low, high) in enumerate(AGE_BUCKETS)
    )
    ages = {
        int(b): (int(n), int(v))
        for b, n, v in conn.execute(
            f"SELECT CASE {age_case} END, COUNT(*), SUM(o.value_sats) FROM outputs o "
            f"JOIN scanned_blocks b ON b.height = o.height WHERE {EXPOSED_SQL} GROUP BY 1"
        )
    }
    by_age = [
        {
            "unspent_for": label,
            "outputs": ages.get(i, (0, 0))[0],
            "value_sats": ages.get(i, (0, 0))[1],
        }
        for i, (label, _, _) in enumerate(AGE_BUCKETS)
    ]
    top = conn.execute("SELECT MAX(height) FROM scanned_blocks").fetchone()[0]
    supply = issued_supply_sats(top) if top is not None else 0

    def share(part: int, whole: int) -> float | None:
        return round(part / whole, 8) if whole else None

    tracked_by_class: dict[str, dict[str, Any]] = {
        cls: {
            **entry,
            "share_of_tracked_value": share(entry["value_sats"], tracked_total["value_sats"]),
            "share_of_tracked_outputs": share(entry["outputs"], tracked_total["outputs"]),
            "exposed_share_of_class_value": share(
                exposed.get(cls, {}).get("value_sats", 0), entry["value_sats"]
            ),
        }
        for cls, entry in tracked.items()
    }

    return {
        "exposed_unspent_by_class": exposed,
        "exposed_unspent_total": exposed_total,
        "exposed_by_mechanism": {
            "inherent": {**inherent, "classes": list(INHERENT_CLASSES)},
            "revealed_by_spend": {
                **revealed,
                "classes": ["p2pkh", "p2wpkh", "p2sh", "p2wsh"],
            },
        },
        "exposed_by_value": buckets,
        "exposed_by_creation_year": by_year,
        "exposed_by_dormancy": by_age,
        "distinct_exposed_keys_or_scripts": distinct_keys,
        "tracked_unspent_by_class": tracked_by_class,
        "tracked_unspent_total": tracked_total,
        "hash_protected_unspent_total": {
            "outputs": tracked_total["outputs"]
            - exposed_total["outputs"]
            - burned_total["outputs"],
            "value_sats": tracked_total["value_sats"]
            - exposed_total["value_sats"]
            - burned_total["value_sats"],
        },
        "burned_invalid_key_total": burned_total,
        "issued_supply_sats": supply,
        "exposed_share_of_issued_supply": share(exposed_total["value_sats"], supply),
        "exposed_share_of_tracked_value": share(
            exposed_total["value_sats"], tracked_total["value_sats"]
        ),
        "scope_note": (
            "Covers outputs created inside the scanned range only. Outputs created before "
            "the first scanned height are not tracked. Issued supply is the protocol "
            "subsidy schedule through the last scanned height, an upper bound on spendable "
            "supply."
        ),
    }


@dataclass(frozen=True)
class NonceClasses:
    """Nonce groups split by rule, computed once per report."""

    groups: dict[bytes, dict[str, Any]]
    critical: frozenset[bytes]
    cross_key: frozenset[bytes]
    unattributed: frozenset[bytes]

    @property
    def flagged(self) -> frozenset[bytes]:
        return self.critical | self.cross_key | self.unattributed


def _load_repeated(conn: sqlite3.Connection, nonces: list[bytes]) -> None:
    """Keep repeated nonces in a temp table so later queries touch only them."""
    conn.execute("CREATE TEMP TABLE IF NOT EXISTS repeated_nonces (nonce BLOB PRIMARY KEY)")
    conn.execute("DELETE FROM repeated_nonces")
    conn.executemany("INSERT INTO repeated_nonces (nonce) VALUES (?)", [(n,) for n in nonces])


def classify_nonces(conn: sqlite3.Connection) -> NonceClasses:
    """Group repeated nonces and assign each group to KH-NR-001, 002, or 003.

    One streaming pass over the nonce index finds the repeated nonces; all
    further nonce queries are restricted to that small set.
    """
    groups = _nonce_groups(conn)
    _load_repeated(conn, list(groups))
    critical = frozenset(
        bytes(n)
        for (n,) in conn.execute(
            "SELECT DISTINCT nonce FROM ("
            " SELECT s.nonce, s.key_id FROM repeated_nonces r"
            " JOIN signatures s ON s.nonce = r.nonce WHERE s.key_id IS NOT NULL"
            " GROUP BY s.nonce, s.key_id HAVING COUNT(DISTINCT s.s_tag) >= 2)"
        ).fetchall()
    )
    cross_key = frozenset(n for n, g in groups.items() if g["distinct_pubkeys"] >= 2)
    unattributed = frozenset(
        n
        for n, g in groups.items()
        if g["unattributed"] > 0
        and g["distinct_s"] >= 2
        and n not in critical
        and n not in cross_key
    )
    return NonceClasses(groups, critical, cross_key, unattributed)


# Rules that count signatures with a rare flag; they read sigpass.RARE_TABLE.
COUNT_RULES = (
    ("KH-SIG-002", "scheme = 0 AND (flags & 2) != 0"),
    ("KH-SIG-003", "(CASE WHEN scheme = 0 THEN sighash & 31 ELSE sighash & 3 END) = 2"),
    ("KH-SIG-004", "(flags & 8) != 0"),
    ("KH-SIG-006", "(flags & 256) != 0"),
    ("KH-NR-005", "(flags & 512) != 0"),
)
HIGH_S = "(flags & 1) != 0"


def evaluate(
    conn: sqlite3.Connection,
    evidence: str = "redacted",
    max_evidence: int = 25,
    nonces: NonceClasses | None = None,
    usage: dict[str, Any] | None = None,
    at_risk: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Run every rule and return one result object per rule.

    ``usage`` and ``at_risk`` are the results of :func:`bho.security.key_usage`
    and :func:`bho.security.value_at_risk`; they are computed here when the
    caller has not already done so.
    """
    from . import security  # security imports this module

    if evidence not in ("redacted", "full"):
        raise ValueError("evidence must be 'redacted' or 'full'")
    classes = nonces or classify_nonces(conn)
    groups = classes.groups
    usage = usage or security.key_usage(conn)
    at_risk = at_risk or security.value_at_risk(conn, classes)
    risk = at_risk["by_source"]

    def held(source: str) -> dict[str, Any]:
        return {
            "keys": risk[source]["keys"],
            "unspent_outputs": risk[source]["unspent_outputs"],
            "unspent_value_sats": risk[source]["unspent_value_sats"],
        }

    duplicates = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(c), 0) FROM ("
        " SELECT COUNT(*) AS c FROM repeated_nonces r JOIN signatures s ON s.nonce = r.nonce"
        " GROUP BY s.nonce, s.s_tag HAVING COUNT(*) >= 2)"
    ).fetchone()
    common = sigpass.common_counts(conn)
    uncompressed = (
        common["uncompressed"]["signatures"],
        conn.execute(
            "SELECT COUNT(DISTINCT key_id) FROM signatures WHERE (flags & 16) != 0"
        ).fetchone()[0]
        if common["uncompressed"]["signatures"]
        else 0,
    )
    reused = usage["reused_keys"]

    def wrap(rule_id: str, result: dict[str, Any], findings: int) -> dict[str, Any]:
        rule = RULES_BY_ID[rule_id]
        return {
            "id": rule.id,
            "title": rule.title,
            "severity": rule.severity,
            "category": rule.category,
            "findings": findings,
            "result": result,
        }

    results: dict[str, dict[str, Any]] = {}
    for rule_id, members in (
        ("KH-NR-001", classes.critical),
        ("KH-NR-002", classes.cross_key),
        ("KH-NR-003", classes.unattributed),
    ):
        items = _group_items(conn, members, groups, evidence, max_evidence)
        result: dict[str, Any] = {"groups": items}
        if rule_id == "KH-NR-001":
            result["compromised"] = held("nonce_reuse")
        results[rule_id] = wrap(rule_id, result, len(members))

    known = _known_nonce(conn, evidence, max_evidence)
    known["compromised"] = held("known_nonce")
    results["KH-NR-004"] = wrap("KH-NR-004", known, known["signatures"])
    high_s = dict(common["high_s"])
    if evidence == "full" and high_s["signatures"]:
        # Served by the height index and stops after max_evidence rows.
        high_s["sample_inputs"] = _locators(conn, HIGH_S, (), max_evidence)
    results["KH-SIG-001"] = wrap("KH-SIG-001", high_s, high_s["signatures"])
    for rule_id, where in COUNT_RULES:
        result = _count_rule(conn, where, evidence, max_evidence)
        results[rule_id] = wrap(rule_id, result, result["signatures"])
    results["KH-SIG-005"] = wrap(
        "KH-SIG-005",
        {"duplicate_groups": duplicates[0], "signatures": duplicates[1]},
        duplicates[0],
    )
    results["KH-KEY-001"] = wrap(
        "KH-KEY-001",
        {"signatures": uncompressed[0], "distinct_keys": uncompressed[1]},
        uncompressed[1],
    )
    results["KH-KEY-002"] = wrap("KH-KEY-002", {"reused_keys": reused}, reused)
    cross_scheme = usage["cross_scheme_keys"]
    results["KH-KEY-005"] = wrap("KH-KEY-005", {"keys": cross_scheme}, cross_scheme)
    trivial = _trivial_keys(conn, risk["trivial_key"])
    results["KH-KEY-003"] = wrap(
        "KH-KEY-003", trivial, trivial["distinct_keys"] + trivial["unspent_outputs"]
    )
    burned = _class_table(conn, "(o.flags & 1) != 0")
    burned_total = _total(burned)
    results["KH-KEY-004"] = wrap(
        "KH-KEY-004", {"by_class": burned, "total": burned_total}, burned_total["outputs"]
    )
    exposure = _exposure(conn)
    results["KH-QX-001"] = wrap("KH-QX-001", exposure, exposure["exposed_unspent_total"]["outputs"])
    ordered = [results[rule.id] for rule in CATALOG]
    if evidence == "redacted":
        _coarsen_heights(conn, ordered)
    return ordered


def _coarsen_heights(conn: sqlite3.Connection, rules: list[dict[str, Any]]) -> None:
    """Replace exact block heights with UTC years in redacted results.

    Two heights of a KH-NR-001 group name the two blocks that hold the
    compromised signatures, which would let anyone find them in seconds.
    Years keep the research value while leaving location work to whoever
    indexes the chain themselves.
    """
    years: dict[int, int] = {}

    def year(height: int | None) -> int | None:
        if height is None:
            return None
        if height not in years:
            row = conn.execute(
                "SELECT CAST(strftime('%Y', time, 'unixepoch') AS INTEGER) FROM scanned_blocks "
                "WHERE height = ?",
                (height,),
            ).fetchone()
            years[height] = int(row[0])
        return years[height]

    def coarsen(item: dict[str, Any]) -> None:
        if "first_height" in item:
            item["first_year"] = year(item.pop("first_height"))
            item["last_year"] = year(item.pop("last_height"))

    for rule in rules:
        result = rule["result"]
        coarsen(result)
        for item in [*result.get("groups", []), *result.get("by_nonce", [])]:
            coarsen(item)


def _known_labels() -> dict[bytes, str]:
    """Stored nonce digest of x(kG) -> label, for publicly known scalars."""
    return {nonce_id(x): label for x, label in curve.trivial_table().items()}


def _known_nonce(conn: sqlite3.Connection, evidence: str, max_evidence: int) -> dict[str, Any]:
    """KH-NR-004: signatures whose nonce is x(kG) for a publicly known k."""
    labels = _known_labels()
    table = sigpass.ensure(conn)
    groups = []
    for nonce, count, keys, low, high in conn.execute(
        "SELECT nonce, COUNT(*), COUNT(DISTINCT key_id), MIN(height), MAX(height) "
        f"FROM {table} WHERE (flags & 64) != 0 GROUP BY nonce"
    ).fetchall():
        item: dict[str, Any] = {
            "nonce": labels.get(bytes(nonce), "unknown"),
            "signatures": count,
            "distinct_keys": keys,
            "first_height": low,
            "last_height": high,
        }
        if evidence == "full":
            item["inputs"] = _locators(conn, "nonce = ?", (bytes(nonce),), max_evidence)
        groups.append(item)
    groups.sort(key=lambda g: (-g["signatures"], g["nonce"]))
    return {
        "signatures": sum(g["signatures"] for g in groups),
        "distinct_keys": conn.execute(
            f"SELECT COUNT(DISTINCT key_id) FROM {table} WHERE (flags & 64) != 0"
        ).fetchone()[0],
        "by_nonce": groups,
    }


def _trivial_keys(conn: sqlite3.Connection, held: dict[str, Any]) -> dict[str, Any]:
    """KH-KEY-003: signing keys and unspent outputs with trivially small private keys."""
    signatures, keys = conn.execute(
        f"SELECT COUNT(*), COUNT(DISTINCT key_id) FROM {sigpass.ensure(conn)} "
        "WHERE (flags & 128) != 0"
    ).fetchone()
    return {
        "signatures": signatures,
        "distinct_keys": keys,
        "unspent_outputs": held["unspent_outputs"],
        "unspent_value_sats": held["unspent_value_sats"],
        "note": (
            "Unspent outputs that carry a trivial key directly (P2PK, Taproot) or whose key "
            "hash was revealed by a trivial key."
        ),
    }
