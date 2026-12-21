"""Aggregate statistics added in schemas 7 and 8.

- nonce commitment grinding: leading zero bits of r (ECDSA) and R (Schnorr)
  against what a uniform nonce gives. This measures deliberate searching for
  short commitments, not the quality of the secret nonce k: x(kG) looks
  uniform whatever the bias of k, so biased nonces stay invisible without the
  signed message digests, which this tool never computes;
- multisig composition: m-of-n policies and their key hygiene;
- outputs that current rules leave to anyone (anchors, future witness
  versions) or to no one (invalid witness v0 programs);
- mining rewards sent to exposed keys;
- how long outputs, and exposed outputs, wait before they are spent;
- dust and uneconomical outputs in the unspent set.

Every figure is a count or a sum. Nothing here identifies a key, an address,
or a transaction.
"""

from __future__ import annotations

import math
import sqlite3
from typing import Any

from .quantum import INPUT_VBYTES
from .store import INHERENT_CLASSES, NONCE_BITS_CAP, SPEND_AGE_BUCKETS

NONCE_THRESHOLDS = (8, 16, 24)
YEARLY_NONCE_THRESHOLD = 16
DUST_RELAY_SAT_PER_VB = 3  # Bitcoin Core default -dustrelayfee (3,000 sat/kvB)
UNECONOMICAL_FEE_RATES = (10, 50)  # sat/vB

# Bitcoin Core dust threshold at 3 sat/vB: (output size + size of the input that
# spends it, witness discounted) x 3. P2PK depends on the key encoding; bare
# multisig depends on the script, so 1-of-3 with compressed keys stands in.
DUST_SATS = {
    "p2pkh": 546,
    "p2sh": 540,
    "p2wpkh": 294,
    "p2wsh": 330,
    "p2tr": 330,
    "p2pk_compressed": 576,
    "p2pk_uncompressed": 672,
    "p2ms": 786,
}
SPECIAL_KINDS = {
    "anchor": "Pay-to-anchor (P2A): spendable by anyone by design, to add fees later",
    "p2mr_format": (
        "Witness v2, 32 byte program: the format of P2MR in the draft BIP-360, not active, "
        "so spendable by anyone under current rules"
    ),
    "witness_future": (
        "Other witness v2 to v16 or unusual v1: spendable by anyone under current rules"
    ),
    "witness_v0_invalid": "Witness v0 with a 21 to 31 or 33 to 40 byte program: unspendable",
}


def _ratio(part: float, whole: float) -> float | None:
    return round(part / whole, 8) if whole else None


def _year(column: str = "b.time") -> str:
    return f"strftime('%Y', {column}, 'unixepoch')"


# Nonce commitment grinding --------------------------------------------------


def nonce_grinding(conn: sqlite3.Connection) -> dict[str, Any]:
    """Compare leading zero bits of nonce commitments with a uniform nonce.

    For Schnorr, a uniform R has at least k leading zero bits with
    probability 2^-k. ECDSA signers that grind for low-R (Bitcoin Core since
    2018) force the first bit to zero, so the comparison is made on the
    signatures that already have it: given one zero bit, a uniform r has at
    least k with probability 2^-(k-1). Both hold whatever share grinds.

    What an excess means: some signer searched many nonces for a short
    commitment (smaller DER signatures, vanity, or nonces chosen from a small
    known set). It does not reveal a biased secret nonce: r = x(kG) is
    uniform whatever the distribution of k, so the 6 bit nonce bias behind
    the 2026 Taproot key recoveries, for example, leaves no trace here.
    """
    by_scheme: dict[str, Any] = {}
    for scheme in ("ecdsa", "schnorr"):
        histogram = dict(
            conn.execute(
                "SELECT zero_bits, SUM(signatures) FROM nonce_bits WHERE scheme = ? "
                "GROUP BY zero_bits",
                (scheme,),
            ).fetchall()
        )
        total = sum(int(v) for v in histogram.values())
        if not total:
            continue
        # Nonces with NONCE_BITS_CAP or more zero bits are deliberate or known
        # (k = 1/2 and other puzzle nonces, KH-NR-004 and KH-NR-005), often
        # reused thousands of times. They are reported by the rules and left
        # out of the randomness test, which would otherwise measure them.
        short = int(histogram.get(NONCE_BITS_CAP, 0))
        tested = {z: v for z, v in histogram.items() if z < NONCE_BITS_CAP}

        def at_least(k: int, hist: dict[int, int] = tested) -> int:
            return sum(int(v) for z, v in hist.items() if z >= k)

        base = at_least(1) if scheme == "ecdsa" else total - short
        tests = []
        for k in NONCE_THRESHOLDS:
            expected = base * 2.0 ** (-(k - 1) if scheme == "ecdsa" else -k)
            observed = at_least(k)
            tests.append(
                {
                    "at_least_zero_bits": k,
                    "observed": observed,
                    "expected": round(expected, 6),
                    "ratio": round(observed / expected, 4) if expected else None,
                    "z_score": round((observed - expected) / math.sqrt(expected), 2)
                    if expected
                    else None,
                }
            )
        by_scheme[scheme] = {
            "signatures": total,
            "short_nonce_signatures": short,
            "baseline_signatures": base,
            "baseline": "signatures with r below 2^255" if scheme == "ecdsa" else "all",
            "histogram": [
                {"zero_bits": int(z), "signatures": int(v)} for z, v in sorted(histogram.items())
            ],
            "tests": tests,
        }
    yearly = []
    for year, scheme, total, one, many in conn.execute(
        f"SELECT {_year()}, n.scheme, SUM(n.signatures), "
        "SUM(CASE WHEN n.zero_bits >= 1 THEN n.signatures ELSE 0 END), "
        f"SUM(CASE WHEN n.zero_bits >= {YEARLY_NONCE_THRESHOLD} THEN n.signatures ELSE 0 END) "
        "FROM nonce_bits n JOIN scanned_blocks b ON b.height = n.height "
        f"WHERE n.zero_bits < {NONCE_BITS_CAP} "
        "GROUP BY 1, 2 ORDER BY 1, 2"
    ):
        k = YEARLY_NONCE_THRESHOLD
        expected = (one * 2.0 ** -(k - 1)) if scheme == "ecdsa" else total * 2.0**-k
        yearly.append(
            {
                "period": year,
                "scheme": scheme,
                "signatures": int(total),
                f"at_least_{k}_zero_bits": int(many),
                "expected": round(expected, 6),
                "ratio": round(many / expected, 4) if expected else None,
            }
        )
    return {
        "by_scheme": by_scheme,
        "yearly": yearly,
        "cap": NONCE_BITS_CAP,
        "note": (
            f"Zero bits are counted up to {NONCE_BITS_CAP}; the last bucket means "
            f"{NONCE_BITS_CAP} or more. Those nonces are known or deliberately short (k = 1/2 "
            "and puzzle transactions, KH-NR-004 and KH-NR-005) and are left out of the tests "
            "and the yearly series. A z score above about 4 is very unlikely by chance; a "
            "nonce reused many times counts each time, so read a high score together with "
            "KH-NR-001. The test sees grinding for short commitments, not biased secret "
            "nonces: those need the signed message digests, which bho never computes."
        ),
    }


# Multisig -------------------------------------------------------------------


def multisig_composition(conn: sqlite3.Connection, top: int = 12) -> dict[str, Any]:
    """Multisig policies by where they were seen, size, and key hygiene.

    ``bare`` counts bare multisig outputs when created; ``p2sh``, ``p2wsh``
    (native and nested), and ``tapscript`` (CHECKSIGADD) count spends, when
    the script becomes visible.
    """
    contexts: dict[str, Any] = {}
    for context, occ, unc, dup, inv, one_of_one, one_of_n in conn.execute(
        "SELECT context, SUM(occurrences), "
        "SUM(occurrences * uncompressed), SUM(occurrences * duplicate), "
        "SUM(occurrences * invalid), "
        "SUM(CASE WHEN m = 1 AND n = 1 THEN occurrences ELSE 0 END), "
        "SUM(CASE WHEN m = 1 AND n > 1 THEN occurrences ELSE 0 END) "
        "FROM multisig GROUP BY context ORDER BY context"
    ):
        sizes = [
            {"policy": f"{m}-of-{n}", "occurrences": int(k), "share": _ratio(k, occ)}
            for m, n, k in conn.execute(
                "SELECT m, n, SUM(occurrences) AS k FROM multisig WHERE context = ? "
                "GROUP BY m, n ORDER BY k DESC, m, n LIMIT ?",
                (context, top),
            )
        ]
        contexts[context] = {
            "occurrences": int(occ),
            "with_uncompressed_key": int(unc),
            "with_duplicate_key": int(dup),
            "with_invalid_key": int(inv),
            "one_of_one": int(one_of_one),
            "one_of_many": int(one_of_n),
            "by_policy": sizes,
        }
    yearly = [
        {"period": y, "context": ctx, "occurrences": int(k)}
        for y, ctx, k in conn.execute(
            f"SELECT {_year()}, m.context, SUM(m.occurrences) FROM multisig m "
            "JOIN scanned_blocks b ON b.height = m.height GROUP BY 1, 2 ORDER BY 1, 2"
        )
    ]
    return {
        "by_context": contexts,
        "yearly": yearly,
        "note": (
            "Bare multisig is counted when created, the others when spent. A duplicate key "
            "appears twice in one policy (compared by x coordinate). Invalid keys are not points "
            "on the curve: many bare 1-of-n outputs use them to carry data, which makes the "
            "output unspendable or weaker than it looks. Uncompressed keys do not apply to "
            "tapscript, which uses x-only keys."
        ),
    }


# Unattributed tapscript signatures ------------------------------------------

MIN_SHAPE_INPUTS = 10  # shapes seen in fewer inputs are merged into "other shapes"


def script_shapes(
    conn: sqlite3.Connection, tapscript_signatures: int, top: int = 15
) -> dict[str, Any]:
    """Tapscript signatures that no key could be tied to, by script shape.

    A shape is the script with every push replaced by its length, so it
    names a kind of script, not a script. Shapes seen in fewer than
    MIN_SHAPE_INPUTS inputs are merged, so a rare template cannot point at
    one transaction.
    """
    total_inputs, total_sigs = conn.execute(
        "SELECT COALESCE(SUM(inputs), 0), COALESCE(SUM(signatures), 0) FROM script_shapes"
    ).fetchone()
    shapes = []
    shown_inputs = shown_sigs = 0
    for shape, inputs, sigs, first, last in conn.execute(
        f"SELECT s.shape, SUM(s.inputs), SUM(s.signatures), MIN({_year()}), MAX({_year()}) "
        "FROM script_shapes s JOIN scanned_blocks b ON b.height = s.height "
        "GROUP BY s.shape HAVING SUM(s.inputs) >= ? "
        "ORDER BY SUM(s.signatures) DESC, s.shape LIMIT ?",
        (MIN_SHAPE_INPUTS, top),
    ):
        shapes.append(
            {
                "shape": shape,
                "inputs": int(inputs),
                "signatures": int(sigs),
                "share": _ratio(sigs, total_sigs),
                "first_year": first,
                "last_year": last,
            }
        )
        shown_inputs += int(inputs)
        shown_sigs += int(sigs)
    yearly = [
        {"period": y, "inputs": int(i), "signatures": int(n)}
        for y, i, n in conn.execute(
            f"SELECT {_year()}, SUM(s.inputs), SUM(s.signatures) FROM script_shapes s "
            "JOIN scanned_blocks b ON b.height = s.height GROUP BY 1 ORDER BY 1"
        )
    ]
    return {
        "unattributed_inputs": int(total_inputs),
        "unattributed_signatures": int(total_sigs),
        "tapscript_signatures": int(tapscript_signatures),
        "unattributed_share": _ratio(total_sigs, tapscript_signatures),
        "by_shape": shapes,
        "other_shapes": {
            "inputs": int(total_inputs) - shown_inputs,
            "signatures": int(total_sigs) - shown_sigs,
        },
        "yearly": yearly,
        "note": (
            "Signatures in tapscript spends that no key could be tied to. Each spend is run "
            "over its own stack to see which key checked which signature; these are the "
            "spends where the run depends on a value bho does not compute (a hash or a "
            "comparison) or uses an opcode it does not follow, or where the key is of a type "
            "reserved for upgrades. A shape replaces every push with its length "
            "(<data...> is a run of other pushes). Shapes seen in fewer than "
            f"{MIN_SHAPE_INPUTS} inputs are merged into other shapes."
        ),
    }


# Special outputs ------------------------------------------------------------


def special_outputs(conn: sqlite3.Connection) -> dict[str, Any]:
    """Outputs that current rules leave to anyone, or to no one."""
    kinds: dict[str, Any] = {}
    for kind, created, cvalue, spent, svalue in conn.execute(
        "SELECT kind, SUM(created), SUM(created_value), SUM(spent), SUM(spent_value) "
        "FROM special_flows GROUP BY kind ORDER BY kind"
    ):
        unspent, uvalue = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(value_sats), 0) FROM special_outputs WHERE kind = ?",
            (kind,),
        ).fetchone()
        kinds[kind] = {
            "definition": SPECIAL_KINDS.get(kind, kind),
            "created_outputs": int(created),
            "created_value_sats": int(cvalue),
            "spent_outputs": int(spent),
            "spent_value_sats": int(svalue),
            "unspent_outputs": int(unspent),
            "unspent_value_sats": int(uvalue),
        }
    yearly = [
        {"period": y, "kind": k, "created_outputs": int(n), "created_value_sats": int(v)}
        for y, k, n, v in conn.execute(
            f"SELECT {_year()}, f.kind, SUM(f.created), SUM(f.created_value) "
            "FROM special_flows f JOIN scanned_blocks b ON b.height = f.height "
            "GROUP BY 1, 2 ORDER BY 1, 2"
        )
    ]
    return {
        "by_kind": kinds,
        "yearly": yearly,
        "note": (
            "Witness versions 2 to 16 are reserved for future soft forks. Until one gives them "
            "a meaning, anyone can spend such outputs, so their value is protected only by "
            "miners following that convention."
        ),
    }


# Mining rewards -------------------------------------------------------------


def mining_rewards(conn: sqlite3.Connection) -> dict[str, Any]:
    """Coinbase outputs and how many of them were exposed when created."""
    inherent = ", ".join(f"'{c}'" for c in INHERENT_CLASSES)
    yearly = []
    for year, n, value, exposed, design, reuse in conn.execute(
        f"SELECT {_year()}, SUM(c.outputs), SUM(c.value_sats), "
        "SUM(c.value_sats * c.exposed), "
        f"SUM(CASE WHEN c.exposed = 1 AND c.cls IN ({inherent}) THEN c.value_sats ELSE 0 END), "
        f"SUM(CASE WHEN c.exposed = 1 AND c.cls NOT IN ({inherent}) THEN c.value_sats ELSE 0 END) "
        "FROM coinbase_outputs c JOIN scanned_blocks b ON b.height = c.height "
        "GROUP BY 1 ORDER BY 1"
    ):
        yearly.append(
            {
                "period": year,
                "outputs": int(n),
                "value_sats": int(value),
                "exposed_value_sats": int(exposed),
                "exposed_by_design_value_sats": int(design),
                "sent_to_revealed_keys_value_sats": int(reuse),
                "exposed_share": _ratio(exposed, value),
                "sent_to_revealed_keys_share": _ratio(reuse, value),
            }
        )
    by_class = {
        cls: {"outputs": int(n), "value_sats": int(v), "exposed_value_sats": int(e)}
        for cls, n, v, e in conn.execute(
            "SELECT cls, SUM(outputs), SUM(value_sats), SUM(value_sats * exposed) "
            "FROM coinbase_outputs GROUP BY cls ORDER BY cls"
        )
    }
    total = sum(c["value_sats"] for c in by_class.values())
    exposed = sum(c["exposed_value_sats"] for c in by_class.values())
    return {
        "value_sats": total,
        "exposed_value_sats": exposed,
        "exposed_share": _ratio(exposed, total),
        "by_class": by_class,
        "yearly": yearly,
        "note": (
            "Exposed at creation: paid to P2PK, bare multisig, or Taproot, or to a key or script "
            "hash that an earlier spend had revealed. Pools that pay rewards again and again to "
            "one P2PKH address show up in the second group."
        ),
    }


# Holding time ---------------------------------------------------------------


def holding_time(conn: sqlite3.Connection) -> dict[str, Any]:
    """How long tracked outputs waited before being spent.

    ``age`` measures from creation. ``exposed`` measures, for outputs that
    were exposed when spent, from the moment their key became public: creation
    for P2PK, bare multisig, and Taproot, and the later of creation and the
    first reveal of the hash for the other classes.
    """
    inherent = set(INHERENT_CLASSES)
    labels = [label for label, _ in SPEND_AGE_BUCKETS]
    age = {label: [0, 0] for label in labels}
    by_class: dict[str, dict[str, list[int]]] = {}
    exposed = {label: [0, 0, 0] for label in labels}  # outputs, by design value, by reuse value
    for measure, cls, bucket, n, value in conn.execute(
        "SELECT measure, cls, bucket, SUM(outputs), SUM(value_sats) FROM spend_age "
        "GROUP BY measure, cls, bucket"
    ):
        label = labels[int(bucket)]
        if measure == "age":
            age[label][0] += int(n)
            age[label][1] += int(value)
            entry = by_class.setdefault(cls, {lb: [0, 0] for lb in labels})[label]
            entry[0] += int(n)
            entry[1] += int(value)
        else:
            exposed[label][0] += int(n)
            exposed[label][1 if cls in inherent else 2] += int(value)
    short = []
    for year, spent_n, spent_v, long_n, long_v in conn.execute(
        f"SELECT {_year()}, "
        "SUM(CASE WHEN a.measure = 'age' THEN a.outputs ELSE 0 END), "
        "SUM(CASE WHEN a.measure = 'age' THEN a.value_sats ELSE 0 END), "
        "SUM(CASE WHEN a.measure = 'exposed' THEN a.outputs ELSE 0 END), "
        "SUM(CASE WHEN a.measure = 'exposed' THEN a.value_sats ELSE 0 END) "
        "FROM spend_age a JOIN scanned_blocks b ON b.height = a.height GROUP BY 1 ORDER BY 1"
    ):
        short.append(
            {
                "period": year,
                "spent_outputs": int(spent_n),
                "spent_value_sats": int(spent_v),
                "long_exposure_value_sats": int(long_v),
                "short_exposure_outputs": int(spent_n) - int(long_n),
                "short_exposure_value_sats": int(spent_v) - int(long_v),
                "short_exposure_share": _ratio(int(spent_v) - int(long_v), int(spent_v)),
            }
        )
    return {
        "age_at_spend": [{"age": lb, "outputs": n, "value_sats": v} for lb, (n, v) in age.items()],
        "age_at_spend_by_class": {
            cls: [{"age": lb, "outputs": n, "value_sats": v} for lb, (n, v) in buckets.items()]
            for cls, buckets in sorted(by_class.items())
        },
        "exposed_before_spend": [
            {
                "exposed_for": lb,
                "outputs": n,
                "value_sats": d + r,
                "by_design_value_sats": d,
                "by_reuse_value_sats": r,
            }
            for lb, (n, d, r) in exposed.items()
        ],
        "short_exposure_yearly": short,
        "note": (
            "Ages are counted in blocks, at 144 blocks a day, so bucket edges are approximate. "
            "Short exposure is value whose key stayed hidden behind a hash until the spend: "
            "an attacker who can break a key within the time a transaction waits for its "
            "first confirmation could still take it. Long exposure is value whose key was "
            "public before the spend."
        ),
    }


# Dust -----------------------------------------------------------------------


def dust(conn: sqlite3.Connection) -> dict[str, Any]:
    """Unspent outputs worth less than spending them would cost."""

    def threshold(case: dict[str, float]) -> str:
        parts = [
            "WHEN cls = 'p2pk' AND length(key) = 65 THEN " + str(case["p2pk_uncompressed"]),
            "WHEN cls = 'p2pk' THEN " + str(case["p2pk_compressed"]),
        ]
        parts += [
            f"WHEN cls = '{cls}' THEN {case[cls]}"
            for cls in ("p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr", "p2ms")
        ]
        return "CASE " + " ".join(parts) + " ELSE 0 END"

    columns = [f"value_sats < {threshold({k: float(v) for k, v in DUST_SATS.items()})}"]
    for rate in UNECONOMICAL_FEE_RATES:
        cost = {cls: vbytes * rate for cls, vbytes in INPUT_VBYTES.items()}
        cost["p2pk_compressed"] = INPUT_VBYTES["p2pk"] * rate
        cost["p2pk_uncompressed"] = INPUT_VBYTES["p2pk"] * rate  # the key sits in the output
        columns.append(f"value_sats < {threshold(cost)}")
    selects = ", ".join(
        f"SUM(CASE WHEN {c} THEN 1 ELSE 0 END), SUM(CASE WHEN {c} THEN value_sats ELSE 0 END), "
        f"SUM(CASE WHEN {c} THEN exposed ELSE 0 END), "
        f"SUM(CASE WHEN {c} THEN value_sats * exposed ELSE 0 END)"
        for c in columns
    )
    names = ["dust", *[f"uneconomical_at_{r}_sat_per_vb" for r in UNECONOMICAL_FEE_RATES]]
    result: dict[str, Any] = {name: {"by_class": {}} for name in names}
    for cls, *values in conn.execute(
        f"SELECT cls, {selects} FROM outputs WHERE (flags & 1) = 0 GROUP BY cls ORDER BY cls"
    ):
        for i, name in enumerate(names):
            n, v, en, ev = (int(x or 0) for x in values[i * 4 : i * 4 + 4])
            result[name]["by_class"][cls] = {
                "outputs": n,
                "value_sats": v,
                "exposed_outputs": en,
                "exposed_value_sats": ev,
            }
    for name in names:
        classes = result[name]["by_class"].values()
        result[name]["total"] = {
            key: sum(c[key] for c in classes)
            for key in ("outputs", "value_sats", "exposed_outputs", "exposed_value_sats")
        }
    result["thresholds"] = {
        "dust_sats": DUST_SATS,
        "dust_relay_sat_per_vb": DUST_RELAY_SAT_PER_VB,
        "input_vbytes": INPUT_VBYTES,
        "uneconomical_fee_rates_sat_per_vb": list(UNECONOMICAL_FEE_RATES),
    }
    result["note"] = (
        "Dust follows the Bitcoin Core rule at 3 sat/vB; bare multisig uses a 1-of-3 "
        "compressed script as an estimate. Uneconomical means the output is worth less than "
        "the fee to spend it at that rate. Such outputs are unlikely to move, so exposed ones "
        "among them are unlikely ever to migrate to post-quantum outputs."
    )
    return result
