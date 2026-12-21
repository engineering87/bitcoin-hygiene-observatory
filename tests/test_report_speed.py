"""Reports read the signatures table a few times, and only once per data state."""

import test_census
import test_security
from chainkit import coinbase, p2pkh_script, vout

from bho import sigpass
from bho.extract import extract_transaction
from bho.report import build_report
from bho.scanner import plan_scan, run_scan
from bho.store import Store, block_rows


def scanned(tmp_path, node, name="d.sqlite"):
    store = Store(tmp_path / name)
    run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
    return store


def test_rare_table_holds_exactly_the_rare_signatures(tmp_path):
    # Known nonce k = 1/2 and a short nonce: rare flags.
    with scanned(tmp_path, test_security.short_nonce_chain()) as store:
        sigpass.prepare(store.conn)
        assert store.conn.execute("SELECT COUNT(*) FROM sig_rare").fetchone()[0] > 0
        where = f"(flags & {sigpass.RARE_FLAGS}) != 0 OR {sigpass.NONE_SIGHASH}"
        expected = store.conn.execute(
            f"SELECT height, tx_index, vin, flags FROM signatures WHERE {where} ORDER BY 1, 2, 3"
        ).fetchall()
        got = store.conn.execute(
            "SELECT height, tx_index, vin, flags FROM sig_rare ORDER BY 1, 2, 3"
        ).fetchall()
        assert got == expected


def test_common_counts_match_one_query_per_flag(tmp_path):
    with scanned(tmp_path, test_census.node_for_chain()) as store:
        common = sigpass.common_counts(store.conn)
        for name, bit in (("high_s", 1), ("uncompressed", 16)):
            count, low, high = store.conn.execute(
                "SELECT COUNT(*), MIN(height), MAX(height) FROM signatures "
                f"WHERE (flags & {bit}) != 0"
            ).fetchone()
            by_type = dict(
                store.conn.execute(
                    "SELECT t.name, COUNT(*) FROM signatures s JOIN input_types t "
                    f"ON t.code = s.input_type WHERE (flags & {bit}) != 0 "
                    "GROUP BY t.name ORDER BY t.name"
                ).fetchall()
            )
            assert common[name] == {
                "signatures": count,
                "first_height": low,
                "last_height": high,
                "by_input_type": by_type,
            }


def test_report_is_cached_until_the_next_block(tmp_path):
    with scanned(tmp_path, test_census.node_for_chain()) as store:
        first = build_report(store)
        reads = []
        store.conn.set_trace_callback(reads.append)
        again = build_report(store)
        store.conn.set_trace_callback(None)
        assert again == first
        assert not any("FROM signatures" in q for q in reads)  # served from the cache
        assert build_report(store, evidence="full") != first  # options are part of the key
        rebuilt = build_report(store, cache=False)
        rebuilt["generated_at"] = first["generated_at"]
        assert rebuilt == first
        # A new block clears the cache and the per-connection rare table.
        height = first["coverage"]["to_height"] + 1
        block = coinbase("extra", [vout(0, p2pkh_script(b"\x07" * 20), "1")])
        facts = extract_transaction(block, height)
        store.write_block(block_rows(height, f"{height:064x}", 1_700_000_000, facts))
        assert store.conn.execute("SELECT COUNT(*) FROM report_cache").fetchone()[0] == 0
        tables = store.conn.execute("SELECT name FROM temp.sqlite_master").fetchall()
        assert ("sig_rare",) not in tables
        assert build_report(store)["coverage"]["to_height"] == height


def test_value_at_risk_never_scans_outputs(tmp_path):
    from bho import security

    with scanned(tmp_path, test_census.node_for_chain()) as store:
        build_report(store)
        queries = []
        store.conn.set_trace_callback(queries.append)
        security._at_risk(store.conn, ("nonce_reuse", "known_nonce", "trivial_key"))
        store.conn.set_trace_callback(None)
        (query,) = [q for q in queries if q.startswith("WITH")]
        plan = [row[3] for row in store.conn.execute("EXPLAIN QUERY PLAN " + query)]
        assert not any(
            step.startswith(("SCAN o", "SCAN outputs")) and "INDEX" not in step for step in plan
        ), plan
