"""Cross-checks between the census database and the node.

``bho verify`` answers the question "can these numbers be trusted?" with
checks that do not depend on the Observatory's own parsing:

- the last scanned block is still on the node's best chain;
- the number of transactions scanned equals the node's own chain
  transaction count over the same range (``getchaintxstats``);
- per-block input totals agree with the per-class coverage table;
- the node's UTXO set (``gettxoutsetinfo``) is consistent with the census:
  tracked unspent outputs never exceed the UTXO set, and the UTXO total
  never exceeds the issued supply. With ``coinstatsindex=1`` the UTXO set is
  taken at the last scanned height, otherwise at the node tip, and the
  report says which.
"""

from __future__ import annotations

from typing import Any

from .extract import btc_to_sats
from .rpc import NodeApi, RpcError
from .rules import EXPOSED_SQL, RECOMPUTED_EXPOSED_SQL, issued_supply_sats
from .store import Store

PASS, FAIL, INFO, SKIP = "pass", "fail", "info", "skip"


def _check(name: str, status: str, detail: str, **data: Any) -> dict[str, Any]:
    return {"check": name, "status": status, "detail": detail, **data}


def _chain_txcount(node: NodeApi, height: int) -> int:
    """Total transactions in the chain up to and including ``height``."""
    if height == 0:
        return 1
    block_hash = node.call("getblockhash", height)
    return int(node.call("getchaintxstats", 0, block_hash)["txcount"])


def _utxo_stats(node: NodeApi, height: int) -> tuple[dict[str, Any], bool]:
    """UTXO statistics at ``height`` if the node has coinstatsindex, else at tip."""
    try:
        return node.call("gettxoutsetinfo", "none", height), True
    except RpcError:
        return node.call("gettxoutsetinfo", "none"), False


def run_checks(store: Store, node: NodeApi) -> dict[str, Any]:
    """Run every check and return a summary with an overall status."""
    checks: list[dict[str, Any]] = []
    cov = store.coverage()
    low, high = cov["from_height"], cov["to_height"]
    if high is None:
        return {"status": FAIL, "checks": [_check("coverage", FAIL, "database is empty")]}

    gaps = cov["gaps"]
    checks.append(
        _check(
            "contiguous_coverage",
            FAIL if gaps else PASS,
            f"heights {low} to {high}, {len(gaps)} gap(s)",
            gaps=gaps,
        )
    )

    node_hash = node.call("getblockhash", int(high))
    checks.append(
        _check(
            "last_block_on_best_chain",
            PASS if node_hash == cov["to_block_hash"] else FAIL,
            f"block {high}: database {cov['to_block_hash']}, node {node_hash}",
        )
    )

    scanned_tx = store.conn.execute(
        "SELECT COALESCE(SUM(transactions), 0) FROM scanned_blocks"
    ).fetchone()[0]
    node_tx = _chain_txcount(node, int(high)) - (
        _chain_txcount(node, int(low) - 1) if int(low) > 0 else 0
    )
    checks.append(
        _check(
            "transaction_count",
            PASS if scanned_tx == node_tx else FAIL,
            f"scanned {scanned_tx:,}, node getchaintxstats {node_tx:,}",
            scanned=scanned_tx,
            node=node_tx,
        )
    )

    block_inputs = store.conn.execute(
        "SELECT COALESCE(SUM(inputs), 0) FROM scanned_blocks"
    ).fetchone()[0]
    coverage_inputs = store.conn.execute(
        "SELECT COALESCE(SUM(inputs), 0) FROM input_coverage"
    ).fetchone()[0]
    checks.append(
        _check(
            "input_totals_consistent",
            PASS if block_inputs == coverage_inputs else FAIL,
            f"block totals {block_inputs:,}, coverage table {coverage_inputs:,}",
        )
    )

    flag = store.conn.execute(
        f"SELECT COUNT(*), COALESCE(SUM(value_sats), 0) FROM outputs o WHERE {EXPOSED_SQL}"
    ).fetchone()
    recomputed = store.conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(value_sats), 0) FROM outputs o "
        f"WHERE {RECOMPUTED_EXPOSED_SQL}"
    ).fetchone()
    checks.append(
        _check(
            "exposure_incremental_matches_recomputed",
            PASS if tuple(flag) == tuple(recomputed) else FAIL,
            f"incremental {flag[0]:,} outputs and {flag[1]:,} sats; recomputed "
            f"{recomputed[0]:,} outputs and {recomputed[1]:,} sats",
        )
    )
    table = store.conn.execute(
        "SELECT COALESCE(SUM(outputs), 0), COALESCE(SUM(value_sats), 0) FROM exposure_totals"
    ).fetchone()
    actual = store.conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(value_sats), 0) FROM outputs"
    ).fetchone()
    checks.append(
        _check(
            "exposure_totals_consistent",
            PASS if tuple(table) == tuple(actual) else FAIL,
            f"running totals {table[0]:,} outputs and {table[1]:,} sats; unspent table "
            f"{actual[0]:,} outputs and {actual[1]:,} sats",
        )
    )

    utxo, at_scan_height = _utxo_stats(node, int(high))
    utxo_height = int(utxo.get("height", -1))
    utxo_outputs = int(utxo.get("txouts", 0))
    utxo_sats = btc_to_sats(utxo.get("total_amount", 0))
    tracked_outputs, tracked_sats = store.conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(value_sats), 0) FROM outputs"
    ).fetchone()
    same_height = utxo_height == int(high)
    if same_height and int(low) == 0:
        ok = tracked_outputs <= utxo_outputs and tracked_sats <= utxo_sats
        checks.append(
            _check(
                "tracked_within_utxo_set",
                PASS if ok else FAIL,
                f"tracked {tracked_outputs:,} outputs and {tracked_sats:,} sats; UTXO set "
                f"{utxo_outputs:,} outputs and {utxo_sats:,} sats at height {utxo_height}",
                tracked_value_share=round(tracked_sats / utxo_sats, 8) if utxo_sats else None,
            )
        )
    else:
        reason = (
            "the scan does not start at genesis"
            if int(low) > 0
            else (
                f"the UTXO set is at height {utxo_height}, the scan ends at {high}; enable "
                "coinstatsindex=1 or scan to the tip for an exact comparison"
            )
        )
        checks.append(
            _check(
                "tracked_within_utxo_set",
                SKIP,
                reason,
                tracked_outputs=tracked_outputs,
                utxo_outputs=utxo_outputs,
            )
        )

    supply = issued_supply_sats(utxo_height) if utxo_height >= 0 else 0
    checks.append(
        _check(
            "utxo_total_within_issued_supply",
            PASS if utxo_sats <= supply else FAIL,
            f"UTXO total {utxo_sats:,} sats, issued supply {supply:,} sats at height {utxo_height}",
            unclaimed_or_burned_sats=supply - utxo_sats,
        )
    )
    checks.append(
        _check(
            "utxo_snapshot_height",
            INFO,
            "taken at the last scanned height (coinstatsindex)"
            if at_scan_height
            else f"taken at the node tip, height {utxo_height}",
        )
    )

    status = FAIL if any(c["status"] == FAIL for c in checks) else PASS
    return {"status": status, "checks": checks}
