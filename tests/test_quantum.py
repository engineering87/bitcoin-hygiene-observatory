"""Quantum readiness statistics on a chain with hand-computed expectations.

Chain (UTC dates):
  h0 2009-06-01  coinbase: P2PK(pk1) 50, P2PKH(hA) 50
  h1 2009-07-01  spend P2PKH(hA) 50 (reveals hA) -> P2PKH(hA) 20, P2WPKH(hB) 29
  h2 2010-01-01  spend P2WPKH(hB) 29 (reveals hB) -> P2PKH(hA) 1, P2TR(x) 27.9
  h3 2024-01-01  spend P2TR key path 27.9 -> P2WPKH(hC) 27.8
"""

from chainkit import (
    FakeNode,
    N,
    coinbase,
    ecdsa_sign,
    h160_stub,
    p2pk_script,
    p2pkh_script,
    p2tr_script,
    p2wpkh_script,
    pubkey,
    push,
    schnorr_like,
    tx,
    vin,
    vout,
    xonly,
)

from bho.extract import extract_transaction
from bho.report import build_report, render_markdown
from bho.scanner import plan_scan, run_scan
from bho.store import FLAG_SHORT_NONCE, Store, block_rows, key_id
from bho.verify import run_checks

BTC = 100_000_000
TIMES = [1243814400, 1246406400, 1262304000, 1704067200]
SK_A, SK_B, SK_X = 1201, 1202, 1203


def chain():
    pk_a, pk_b = pubkey(SK_A), pubkey(SK_B)
    h_a, h_b, h_c = h160_stub(pk_a), h160_stub(pk_b), h160_stub(b"c")
    cb = coinbase(
        "q0", [vout(0, p2pk_script(pubkey(1200)), "50"), vout(1, p2pkh_script(h_a), "50")]
    )
    t1 = tx(
        "q1",
        [
            vin(
                cb["txid"],
                1,
                p2pkh_script(h_a),
                push(ecdsa_sign(SK_A, 1, 5001)) + push(pk_a),
                value="50",
            )
        ],
        [vout(0, p2pkh_script(h_a), "20"), vout(1, p2wpkh_script(h_b), "29")],
    )
    t2 = tx(
        "q2",
        [
            vin(
                t1["txid"],
                1,
                p2wpkh_script(h_b),
                witness=[ecdsa_sign(SK_B, 2, 5002), pk_b],
                value="29",
            )
        ],
        [vout(0, p2pkh_script(h_a), "1"), vout(1, p2tr_script(xonly(SK_X)), "27.9")],
    )
    t3 = tx(
        "q3",
        [
            vin(
                t2["txid"],
                1,
                p2tr_script(xonly(SK_X)),
                witness=[schnorr_like(5003, 9)],
                value="27.9",
            )
        ],
        [vout(0, p2wpkh_script(h_c), "27.8")],
    )
    blocks = [[cb], [coinbase("c1", []), t1], [coinbase("c2", []), t2], [coinbase("c3", []), t3]]
    return FakeNode(blocks, times=TIMES)


def report_for(tmp_path):
    node = chain()
    with Store(tmp_path / "q.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        report = build_report(store)
        checks = run_checks(store, node)
    return report, checks


def test_incremental_exposure_matches_recomputation(tmp_path):
    _, checks = report_for(tmp_path)
    by_name = {c["check"]: c for c in checks["checks"]}
    assert by_name["exposure_incremental_matches_recomputed"]["status"] == "pass"
    assert by_name["exposure_totals_consistent"]["status"] == "pass"
    assert checks["status"] == "pass"


def test_exposure_history(tmp_path):
    report, _ = report_for(tmp_path)
    monthly = {p["period"]: p for p in report["quantum"]["history"]["monthly"]}
    assert list(monthly) == ["2009-06", "2009-07", "2010-01", "2024-01"]
    assert monthly["2009-06"]["inherent_value_sats"] == 50 * BTC
    assert monthly["2009-06"]["hash_protected_value_sats"] == 50 * BTC
    assert monthly["2009-07"]["revealed_value_sats"] == 20 * BTC
    assert monthly["2009-07"]["hash_protected_value_sats"] == 29 * BTC
    assert monthly["2010-01"]["inherent_value_sats"] == int(77.9 * BTC)
    assert monthly["2010-01"]["revealed_value_sats"] == 21 * BTC
    assert monthly["2024-01"]["exposed_value_sats"] == 71 * BTC
    assert monthly["2024-01"]["hash_protected_value_sats"] == int(27.8 * BTC)
    yearly = {p["period"]: p for p in report["quantum"]["history"]["yearly"]}
    assert yearly["2009"]["exposed_value_sats"] == 70 * BTC


def test_exposure_flows(tmp_path):
    report, _ = report_for(tmp_path)
    flows = {f["period"]: f for f in report["quantum"]["flows"]["yearly"]}
    assert flows["2009"]["created_by_design_value_sats"] == 50 * BTC
    assert flows["2009"]["revealed_value_sats"] == 20 * BTC
    assert flows["2009"]["spent_exposed_value_sats"] == 0
    assert flows["2010"]["created_reused_value_sats"] == 1 * BTC
    assert flows["2010"]["created_by_design_value_sats"] == int(27.9 * BTC)
    assert flows["2024"]["spent_exposed_value_sats"] == int(27.9 * BTC)
    assert flows["2024"]["net_change_value_sats"] == -int(27.9 * BTC)
    total = sum(f["net_change_value_sats"] for f in flows.values())
    assert total == 71 * BTC  # equals the exposed value today


def test_new_outputs_and_value_in_flight(tmp_path):
    report, _ = report_for(tmp_path)
    new = {r["period"]: r for r in report["quantum"]["new_outputs"]["yearly"]}
    assert new["2010"]["new_value_sats"] == int(28.9 * BTC)
    assert new["2010"]["exposed_by_design_share"] == round(27.9 / 28.9, 8)
    assert new["2010"]["reused_at_creation_share_of_hashed"] == 1.0
    assert new["2024"]["taproot_share"] == 0
    flight = {r["period"]: r for r in report["quantum"]["value_in_flight"]["yearly"]}
    assert flight["2009"]["value_sats"] == 50 * BTC
    assert flight["2009"]["value_sats_per_block"] == 25 * BTC
    assert flight["2010"]["value_sats"] == 29 * BTC
    assert "2024" not in flight
    paths = report["quantum"]["taproot_spend_paths"]
    assert paths == [
        {
            "period": "2024",
            "key_path_signatures": 1,
            "script_path_signatures": 0,
            "key_path_share": 1.0,
        }
    ]


def test_concentration_coinbase_dormancy(tmp_path):
    q = report_for(tmp_path)[0]["quantum"]
    conc = q["concentration"]
    assert conc["units"] == 2
    assert conc["units_holding_share_of_exposed_value"] == {"50%": 1, "90%": 2, "99%": 2}
    buckets = {b["bucket"]: b for b in conc["by_value_per_unit"]}
    assert buckets["10 to 100 BTC"] == {
        "bucket": "10 to 100 BTC",
        "units": 2,
        "value_sats": 71 * BTC,
    }
    assert q["early_coinbase_p2pk"]["outputs"] == 1
    assert q["early_coinbase_p2pk"]["value_sats"] == 50 * BTC
    ages = {a["unspent_for"]: a for a in q["whole_set_dormancy"]}
    assert ages["10 to 15 years"]["value_sats"] == 71 * BTC
    assert ages["10 to 15 years"]["exposed_value_sats"] == 71 * BTC
    assert ages["less than 1 year"]["value_sats"] == int(27.8 * BTC)


def test_migration_model(tmp_path):
    migration = report_for(tmp_path)[0]["quantum"]["migration"]
    exposed_all = next(
        s
        for s in migration["scenarios"]
        if s["set"] == "exposed" and s["threshold"] == "all outputs"
    )
    assert exposed_all["outputs"] == 3 and exposed_all["value_sats"] == 71 * BTC
    assert exposed_all["vbytes_inputs_only"] == 114 + 2 * 148
    assert exposed_all["days_of_blocks"]["100%"] >= 0
    tracked_ten = next(
        s
        for s in migration["scenarios"]
        if s["set"] == "tracked, valid keys" and s["threshold"] == "10 BTC and above"
    )
    assert tracked_ten["outputs"] == 3  # 50, 20, and 27.8 BTC
    costs = {c["scheme"]: c for c in migration["post_quantum_spend_cost"]}
    assert costs["secp256k1 Schnorr (today)"]["throughput_vs_today"] == 1.0
    assert costs["ML-DSA-44"]["throughput_vs_today"] < 0.25
    assert costs["SLH-DSA-128s"]["input_vbytes"] > costs["ML-DSA-44"]["input_vbytes"]


def test_markdown_quantum_sections(tmp_path):
    md = render_markdown(report_for(tmp_path)[0])
    for heading in (
        "## Quantum readiness",
        "### Exposure over time",
        "### What makes value exposed",
        "### New outputs",
        "### Concentration of exposed value",
        "### Migration capacity model",
    ):
        assert heading in md


def test_key_ids_and_new_flags():
    assert key_id(pubkey(5)) == key_id(pubkey(5, compressed=False)) == key_id(xonly(5))
    half = pow(2, -1, N)
    pk = pubkey(4242)
    t = tx(
        "short",
        [vin("aa" * 32, 0, p2wpkh_script(h160_stub(pk)), witness=[ecdsa_sign(4242, 1, half), pk])],
        [],
    )
    rows = block_rows(1, "00" * 32, 1, extract_transaction(t, 1))
    assert rows.signatures[0][7] & FLAG_SHORT_NONCE


def test_cross_scheme_key_reuse_rule(tmp_path):
    sk = 7777
    pk = pubkey(sk)
    cb = coinbase(
        "x0", [vout(0, p2wpkh_script(h160_stub(pk)), "1"), vout(1, p2tr_script(xonly(sk)), "1")]
    )
    spend = tx(
        "x1",
        [
            vin(cb["txid"], 0, p2wpkh_script(h160_stub(pk)), witness=[ecdsa_sign(sk, 3, 6001), pk]),
            vin(cb["txid"], 1, p2tr_script(xonly(sk)), witness=[schnorr_like(6002, 4)]),
        ],
        [],
    )
    node = FakeNode([[cb], [coinbase("x2", []), spend]])
    with Store(tmp_path / "x.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        report = build_report(store)
    by_id = {r["id"]: r for r in report["rules"]}
    assert by_id["KH-KEY-005"]["findings"] == 1
    assert by_id["KH-KEY-002"]["findings"] == 0  # one transaction, not reuse across transactions


def test_csv_and_dashboard_carry_quantum_series(tmp_path):
    import csv
    import io

    from bho.report import QUANTUM_CSV_COLUMNS, render_csv
    from bho.site import run_page

    report, _ = report_for(tmp_path)
    rows = {r["period"]: r for r in csv.DictReader(io.StringIO(render_csv(report, "year")))}
    assert set(QUANTUM_CSV_COLUMNS) <= set(rows["2009"])
    assert int(rows["2009"]["q_exposed_value_sats"]) == 70 * BTC
    assert int(rows["2024"]["q_spent_exposed_value_sats"]) == int(27.9 * BTC)
    monthly = {r["period"]: r for r in csv.DictReader(io.StringIO(render_csv(report, "month")))}
    assert int(monthly["2010-01"]["q_new_value_sats"]) == int(28.9 * BTC)
    page = run_page(report, {"chain": "regtest", "verification": {"status": "pass"}})
    assert "Quantum readiness" in page and "Migration capacity" in page
    report.pop("quantum")
    assert "Quantum readiness" not in run_page(report, {"chain": "regtest"})


def test_durations_read_well_from_minutes_to_years():
    from bho.report import format_duration

    assert format_duration(0) == "0"
    assert format_duration(0.0005) == "0.7 minutes"
    assert format_duration(0.5) == "12.0 hours"
    assert format_duration(3.25) == "3.2 days"
    assert format_duration(121.4) == "121 days"


def test_dashboard_migration_table_is_readable(tmp_path):
    import re

    from bho.site import run_page

    page = run_page(report_for(tmp_path)[0], {"chain": "regtest"})
    migration = page[page.index("Migration capacity") :]
    migration = migration[: migration.index("</table>")]
    assert "minutes" in migration
    assert not re.search(r">\d+\.\d{4,}<", migration), "raw day fractions in the table"
    assert "&amp;#x27;" not in page, "note escaped twice"


def test_percentages_never_hide_a_remainder():
    from bho.report import format_percent

    assert format_percent(818_212 / 818_220) == ">99.99%"
    assert format_percent(1.0) == "100.00%"
    assert format_percent(0.0) == "0.00%"
    assert format_percent(1e-7) == "<0.01%"
    assert format_percent(0.98367, 2) == "98.37%"
    assert format_percent(None) == "n/a"


def test_charts_show_a_single_period():
    import re

    from bho.site import chart

    line = chart(["2024"], {"Low-R": [0.98]}, percent=True)
    assert "<circle" in line and "<polyline" not in line
    bar = chart(["2024"], {"Signatures": [818_223]}, kind="bar")
    width = float(re.search(r'<rect x="[^"]+" y="[^"]+" width="([^"]+)"', bar).group(1))
    assert width <= 56


def test_short_ranges_switch_the_dashboard_to_months(tmp_path):
    from bho.site import run_page

    report = report_for(tmp_path)[0]
    report["statistics"]["yearly"] = report["statistics"]["yearly"][:2]
    page = run_page(report, {"chain": "regtest"})
    assert "Signatures per month" in page and "Exposed value at each month end" in page
    assert "Nonce findings per year" in page  # monthly nonce counts are suppressed
