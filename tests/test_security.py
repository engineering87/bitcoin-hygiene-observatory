"""Value at risk, key usage, exposure age, and key-merged concentration.

Chain (UTC dates), key D = 3001 reuses nonce 7777, key E = 3002 never signs:
  h0 2015-01-01 coinbase: P2PKH(hD) 10, P2PKH(hD) 5, P2SH-P2WPKH(D) 3,
                          P2SH-P2WPKH(D) 0.7, P2PK(D) 2, P2WPKH(hE) 4
  h1 2020-01-01 spend P2PKH(hD) 10 [nonce 7777] and P2SH-P2WPKH(D) 3 [nonce 8888]
                -> P2PKH(hD) 1, P2WPKH(hE) 11.9
  h2 2024-01-01 spend P2PKH(hD) 5 [nonce 7777 again] -> P2WPKH(hE) 4.9

Expected by hand:
  D is compromised (KH-NR-001). Still locked to D: P2PKH(hD) 1 (revealed hash),
  P2SH-P2WPKH(D) 0.7 (revealed script hash), P2PK(D) 2 (key itself) = 3.7 BTC.
  All three are one key, so concentration has one unit.
  Exposure age: P2PK since h0 (9 years, by design); the two others since the
  first reveal at h1 (4 years, by reuse).
"""

from chainkit import (
    FakeNode,
    coinbase,
    ecdsa_sign,
    h160_stub,
    p2pk_script,
    p2pkh_script,
    p2sh_script,
    p2wpkh_script,
    pubkey,
    push,
    tx,
    vin,
    vout,
)

from bho.report import build_report, render_markdown
from bho.scanner import plan_scan, run_scan
from bho.store import Store
from bho.verify import run_checks

BTC = 100_000_000
TIMES = [1420070400, 1577836800, 1704067200]
SK_D, SK_E = 3001, 3002


def chain():
    pk_d, pk_e = pubkey(SK_D), pubkey(SK_E)
    h_d, h_e = h160_stub(pk_d), h160_stub(pk_e)
    redeem = p2wpkh_script(h_d)
    s_d = h160_stub(redeem)
    cb = coinbase(
        "s0",
        [
            vout(0, p2pkh_script(h_d), "10"),
            vout(1, p2pkh_script(h_d), "5"),
            vout(2, p2sh_script(s_d), "3"),
            vout(3, p2sh_script(s_d), "0.7"),
            vout(4, p2pk_script(pk_d), "2"),
            vout(5, p2wpkh_script(h_e), "4"),
        ],
    )
    t1 = tx(
        "s1",
        [
            vin(
                cb["txid"],
                0,
                p2pkh_script(h_d),
                push(ecdsa_sign(SK_D, 1, 7777)) + push(pk_d),
                value="10",
            ),
            vin(
                cb["txid"],
                2,
                p2sh_script(s_d),
                push(redeem),
                witness=[ecdsa_sign(SK_D, 2, 8888), pk_d],
                value="3",
            ),
        ],
        [vout(0, p2pkh_script(h_d), "1"), vout(1, p2wpkh_script(h_e), "11.9")],
    )
    t2 = tx(
        "s2",
        [
            vin(
                cb["txid"],
                1,
                p2pkh_script(h_d),
                push(ecdsa_sign(SK_D, 3, 7777)) + push(pk_d),
                value="5",
            )
        ],
        [vout(0, p2wpkh_script(h_e), "4.9")],
    )
    return FakeNode([[cb], [coinbase("c1", []), t1], [coinbase("c2", []), t2]], times=TIMES)


def scanned(tmp_path, workers=1):
    node = chain()
    with Store(tmp_path / f"s{workers}.sqlite") as store:
        plan = plan_scan(node, store, None, None, 1)
        run_scan(node, store, plan, progress=lambda _: None, workers=workers)
        report = build_report(store)
        checks = run_checks(store, node)
    return report, checks


def rule(report, rule_id):
    return next(r for r in report["rules"] if r["id"] == rule_id)


def test_value_at_risk_follows_the_key_through_every_encoding(tmp_path):
    report, checks = scanned(tmp_path)
    assert checks["status"] == "pass"
    risk = report["statistics"]["value_at_risk"]
    reuse = risk["by_source"]["nonce_reuse"]
    assert reuse["keys"] == 1
    assert reuse["unspent_outputs"] == 3
    assert reuse["unspent_value_sats"] == int(3.7 * BTC)
    assert reuse["by_class"] == {
        "p2pk": {"outputs": 1, "value_sats": 2 * BTC},
        "p2pkh": {"outputs": 1, "value_sats": 1 * BTC},
        "p2sh": {"outputs": 1, "value_sats": int(0.7 * BTC)},
    }
    assert risk["by_source"]["known_nonce"]["unspent_outputs"] == 0
    assert risk["by_source"]["trivial_key"]["unspent_outputs"] == 0
    assert risk["total"]["unspent_value_sats"] == int(3.7 * BTC)
    nr1 = rule(report, "KH-NR-001")
    assert nr1["findings"] == 1
    assert nr1["result"]["compromised"] == {
        "keys": 1,
        "unspent_outputs": 3,
        "unspent_value_sats": int(3.7 * BTC),
    }


def test_key_usage_distribution(tmp_path):
    report = scanned(tmp_path)[0]
    usage = report["statistics"]["key_usage"]
    assert usage["attributed_keys"] == 1
    assert usage["attributed_signatures"] == 3
    assert usage["reused_keys"] == 1 and usage["single_use_keys"] == 0
    assert usage["signatures_by_reused_keys_share"] == 1.0
    two = next(
        b for b in usage["by_transactions_per_key"] if b["transactions_per_key"] == "2 transactions"
    )
    assert two == {
        "transactions_per_key": "2 transactions",
        "keys": 1,
        "share_of_keys": 1.0,
        "signatures": 3,
        "share_of_signatures": 1.0,
    }
    assert rule(report, "KH-KEY-002")["findings"] == 1


def test_exposure_age_and_key_merged_concentration(tmp_path):
    report = scanned(tmp_path)[0]
    ages = {a["exposed_for"]: a for a in report["quantum"]["exposure_age"]}
    assert ages["5 to 10 years"] == {
        "exposed_for": "5 to 10 years",
        "outputs": 1,
        "value_sats": 2 * BTC,
        "by_design_value_sats": 2 * BTC,
        "by_reuse_value_sats": 0,
    }
    assert ages["1 to 5 years"]["outputs"] == 2
    assert ages["1 to 5 years"]["by_reuse_value_sats"] == int(1.7 * BTC)
    assert sum(a["value_sats"] for a in ages.values()) == int(3.7 * BTC)
    conc = report["quantum"]["concentration"]
    assert conc["units"] == 1 and conc["units_identified_by_key"] == 1
    assert conc["share_held_by_top_units"]["top 1"] == 1.0
    assert conc["units_holding_share_of_exposed_value"]["99%"] == 1


def test_history_shares_and_class_shares(tmp_path):
    report = scanned(tmp_path)[0]
    last = report["quantum"]["history"]["monthly"][-1]
    assert last["issued_supply_sats"] == 150 * BTC
    assert last["exposed_share_of_issued_supply"] == round(3.7 / 150, 8)
    assert last["exposed_share_of_tracked_value"] == round(3.7 / 24.5, 8)
    tracked = rule(report, "KH-QX-001")["result"]["tracked_unspent_by_class"]
    assert tracked["p2wpkh"]["share_of_tracked_value"] == round(20.8 / 24.5, 8)
    assert tracked["p2wpkh"]["exposed_share_of_class_value"] == 0
    assert tracked["p2pk"]["exposed_share_of_class_value"] == 1.0


def test_serial_and_parallel_scans_agree_on_every_statistic(tmp_path):
    serial = scanned(tmp_path, workers=1)[0]
    parallel = scanned(tmp_path, workers=2)[0]
    for report in (serial, parallel):
        report.pop("generated_at")
    assert serial == parallel


def test_markdown_shows_new_sections(tmp_path):
    md = render_markdown(scanned(tmp_path)[0])
    for text in (
        "Chain state as of: 2024-01-01 00:00 UTC",
        "a census, not a sample",
        "## Compromised keys and value at risk",
        "| Any of these (each key once) | 1 | 3 | 3.70000000 BTC |",
        "## Key usage",
        "| **All years** |",
        "## Practice rates per year",
        "| Largest units | Share of exposed value |",
        "| Exposed for | Outputs | Value | By design | By reuse |",
    ):
        assert text in md, text


def short_nonce_chain():
    """One spend signed with k = 1/2: a publicly known nonce whose r is below 2^224."""
    from chainkit import N

    half = pow(2, -1, N)
    pk = pubkey(4040)
    h = h160_stub(pk)
    cb = coinbase("n0", [vout(0, p2pkh_script(h), "1")])
    spend = tx(
        "n1",
        [
            vin(
                cb["txid"],
                0,
                p2pkh_script(h),
                push(ecdsa_sign(4040, 7, half)) + push(pk),
                value="1",
            )
        ],
        [vout(0, p2wpkh_script(h160_stub(pubkey(4041))), "0.9")],
    )
    return FakeNode([[cb], [coinbase("n2", []), spend]], times=TIMES[:2])


def test_short_and_known_nonce_findings_render(tmp_path):
    node = short_nonce_chain()
    for evidence in ("redacted", "full"):
        with Store(tmp_path / f"{evidence}.sqlite") as store:
            run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
            report = build_report(store, evidence=evidence)
        assert rule(report, "KH-NR-005")["findings"] == 1
        assert rule(report, "KH-NR-004")["findings"] == 1
        md = render_markdown(report)
        assert "## KH-NR-005" in md and "p2pkh 1" in md
        assert "## KH-NR-004" in md
        ecdsa = report["statistics"]["nonce_randomness"]["by_scheme"]["ecdsa"]
        assert ecdsa["short_nonce_signatures"] == 1
        assert all(t["observed"] == 0 for t in ecdsa["tests"])  # left out of the tests
        assert "32 bits or more, left out | 1 |" in md


def test_every_rule_renders_with_findings(tmp_path):
    """Whatever shape a rule's result has, a finding must never break the report."""
    report = scanned(tmp_path)[0]
    for item in report["rules"]:
        item["findings"] = max(item["findings"], 1)
    md = render_markdown(report)
    for item in report["rules"]:
        assert item["id"] in md
