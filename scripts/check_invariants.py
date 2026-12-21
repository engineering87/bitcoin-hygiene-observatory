"""Check that a report agrees with itself.

Each check compares two figures that the tool computes along different paths
(for example the incremental exposure history and the exposure rule, or the
yearly series and the population totals). A difference points to a bug, not
to the data, so the checks hold on any network: regtest, testnet4, signet, or
mainnet.

Usage: python scripts/check_invariants.py report.json [more reports...]
Exit status is 1 if any report breaks an invariant.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

TOLERANCE = 1e-6


def _rule(report: dict[str, Any], rule_id: str) -> dict[str, Any]:
    return next(r for r in report["rules"] if r["id"] == rule_id)


def check(report: dict[str, Any]) -> list[str]:
    problems: list[str] = []

    def expect(condition: bool, message: str) -> None:
        if not condition:
            problems.append(message)

    stats = report["statistics"]
    pop = stats["population"]
    qx = _rule(report, "KH-QX-001")["result"]
    exposed = qx["exposed_unspent_total"]
    tracked = qx["tracked_unspent_total"]
    quantum = report["quantum"]
    from_genesis = report["coverage"]["from_height"] == 0

    expect(not report["coverage"]["gaps"], "coverage has gaps")

    # Series add up to the population totals.
    for name in ("yearly", "monthly"):
        series = stats[name]
        for key in ("blocks", "transactions", "inputs"):
            total = sum(p[key] for p in series)
            expect(total == pop[key], f"{name} {key} sum {total} != population {pop[key]}")
        total = sum(p["signatures"] for p in series)
        expect(
            total == stats["signatures"]["signatures"],
            f"{name} signatures sum {total} != {stats['signatures']['signatures']}",
        )

    sigs = stats["signatures"]["signatures"]
    by_type = sum(t["signatures"] for t in stats["signatures_by_input_type"].values())

    # Tapscript signatures without a key: shapes add up, and they fit among the
    # tapscript signatures and the signatures that have no key.
    sh = stats.get("unattributed_tapscript")
    if sh is not None:
        listed = sum(r["signatures"] for r in sh["by_shape"]) + sh["other_shapes"]["signatures"]
        expect(
            listed == sh["unattributed_signatures"],
            f"script shapes sum {listed} != {sh['unattributed_signatures']}",
        )
        expect(
            sh["unattributed_signatures"] <= sh["tapscript_signatures"],
            "more unattributed tapscript signatures than tapscript signatures",
        )
        expect(
            sh["unattributed_signatures"] <= sigs - stats["signatures"]["attributed"],
            "unattributed tapscript signatures exceed the signatures without a key",
        )
    expect(by_type == sigs, f"signatures by input type {by_type} != {sigs}")
    by_sighash = sum(t["signatures"] for t in stats["signatures_by_sighash"].values())
    expect(by_sighash == sigs, f"signatures by sighash {by_sighash} != {sigs}")
    cov = stats["extraction_coverage"]
    expect(cov["with_signature"] <= cov["inputs"] == pop["inputs"], "extraction coverage totals")

    # Exposure: tracked = exposed + hash protected + burned.
    parts = (
        exposed["value_sats"]
        + qx["hash_protected_unspent_total"]["value_sats"]
        + qx["burned_invalid_key_total"]["value_sats"]
    )
    expect(parts == tracked["value_sats"], f"exposure parts {parts} != tracked {tracked}")
    shares = sum(c["share_of_tracked_value"] or 0 for c in qx["tracked_unspent_by_class"].values())
    expect(
        not tracked["value_sats"] or abs(shares - 1) < TOLERANCE * 10,
        f"class shares sum to {shares}",
    )
    expect(
        exposed["value_sats"] <= qx["issued_supply_sats"],
        "exposed value exceeds issued supply",
    )

    # The incremental history ends where the exposure rule is.
    last = quantum["history"]["monthly"][-1] if quantum["history"]["monthly"] else None
    if last is not None:
        expect(
            last["exposed_value_sats"] == exposed["value_sats"]
            and last["exposed_outputs"] == exposed["outputs"],
            f"history ends at {last['exposed_value_sats']}, rule says {exposed['value_sats']}",
        )
    if from_genesis:
        net = sum(f["net_change_value_sats"] for f in quantum["flows"]["monthly"])
        expect(net == exposed["value_sats"], f"flows sum to {net}, rule says {exposed}")
    aged = quantum.get("exposure_age", [])
    expect(
        sum(a["value_sats"] for a in aged) == exposed["value_sats"]
        and sum(a["outputs"] for a in aged) == exposed["outputs"],
        "exposure age does not add up to the exposed total",
    )
    expect(
        quantum["concentration"]["exposed_value_sats"] == exposed["value_sats"],
        "concentration covers a different exposed value",
    )
    scenarios = {(s["set"], s["threshold"]): s for s in quantum["migration"]["scenarios"]}
    first = quantum["migration"]["scenarios"][0]["threshold"]
    expect(
        scenarios[("exposed", first)]["outputs"] == exposed["outputs"]
        and scenarios[("exposed", first)]["value_sats"] == exposed["value_sats"],
        "migration model and exposure rule disagree on exposed outputs",
    )
    # Burned outputs (invalid keys) are tracked but can never move, so the model leaves them out.
    movable = tracked["value_sats"] - qx["burned_invalid_key_total"]["value_sats"]
    expect(
        scenarios[("tracked, valid keys", first)]["value_sats"] == movable,
        f"migration model covers {scenarios[('tracked, valid keys', first)]['value_sats']}, "
        f"tracked minus burned is {movable}",
    )

    # Keys.
    usage = stats["key_usage"]
    expect(
        usage["attributed_keys"] == pop["distinct_attributed_keys"],
        "key usage and population disagree on attributed keys",
    )
    buckets = usage["by_transactions_per_key"]
    expect(sum(b["keys"] for b in buckets) == usage["attributed_keys"], "key buckets")
    expect(
        sum(b["signatures"] for b in buckets) == usage["attributed_signatures"],
        "key bucket signatures",
    )
    expect(
        usage["reused_keys"] == _rule(report, "KH-KEY-002")["findings"],
        "key usage and KH-KEY-002 disagree",
    )
    risk = stats["value_at_risk"]
    expect(
        risk["total"]["unspent_value_sats"] <= tracked["value_sats"],
        "value at risk exceeds tracked value",
    )
    expect(
        risk["total"]["keys"] <= sum(s["keys"] for s in risk["by_source"].values()),
        "value at risk total counts more keys than its sources",
    )

    # Schema 7 statistics (absent from older reports).
    for row in stats.get("holding_time", {}).get("short_exposure_yearly", []):
        expect(
            row["short_exposure_value_sats"] + row["long_exposure_value_sats"]
            == row["spent_value_sats"]
            and row["short_exposure_value_sats"] >= 0,
            f"short and long exposure do not add up to spent value in {row['period']}",
        )
    if "nonce_grinding" in stats:
        nonce_total = sum(d["signatures"] for d in stats["nonce_grinding"]["by_scheme"].values())
        expect(nonce_total == sigs, f"nonce histogram counts {nonce_total} signatures, not {sigs}")
        spent_exposed = sum(f["spent_exposed_value_sats"] for f in quantum["flows"]["monthly"])
        waited = sum(e["value_sats"] for e in stats["holding_time"]["exposed_before_spend"])
        expect(
            waited == spent_exposed,
            f"exposed value spent: holding time {waited}, exposure flows {spent_exposed}",
        )
        for kind, k in stats["special_outputs"]["by_kind"].items():
            expect(
                k["created_outputs"] - k["spent_outputs"] == k["unspent_outputs"]
                and k["created_value_sats"] - k["spent_value_sats"] == k["unspent_value_sats"],
                f"special outputs {kind}: created minus spent differs from unspent",
            )
        mining = stats["mining_rewards"]
        expect(
            sum(y["value_sats"] for y in mining["yearly"]) == mining["value_sats"],
            "mining rewards: yearly values do not add up",
        )
        ms = stats["multisig"]
        expect(
            sum(y["occurrences"] for y in ms["yearly"])
            == sum(c["occurrences"] for c in ms["by_context"].values()),
            "multisig: yearly occurrences do not add up",
        )
        dust = stats["dust"]
        low, high = (
            dust["uneconomical_at_10_sat_per_vb"]["total"],
            dust["uneconomical_at_50_sat_per_vb"]["total"],
        )
        expect(
            low["outputs"] <= high["outputs"]
            and dust["dust"]["total"]["outputs"] <= high["outputs"],
            "dust thresholds are not monotonic",
        )
        expect(
            high["value_sats"] <= tracked["value_sats"], "uneconomical value exceeds tracked value"
        )

    # Redaction.
    if report["evidence_mode"] == "redacted":
        text = json.dumps(report["rules"])
        expect("first_height" not in text, "redacted report carries block heights")

    for rule in report["rules"]:
        expect(
            isinstance(rule["findings"], int) and rule["findings"] >= 0,
            f"{rule['id']} findings",
        )
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    failed = 0
    for name in argv[1:]:
        problems = check(json.loads(Path(name).read_text(encoding="utf-8")))
        print(f"{name}: {'ok' if not problems else 'FAILED'}")
        for p in problems:
            print(f"  - {p}")
        failed += bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
