"""End to end census over a synthetic chain with known defects."""

import json

import pytest
from chainkit import (
    FakeNode,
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
    txid,
    vin,
    vout,
    xonly,
)

from bho.cli import main
from bho.report import build_report, render_csv, render_markdown, resolve_locators
from bho.scanner import ScanError, plan_scan, run_scan
from bho.store import Store

A, B, C, D, E = 101, 102, 103, 104, 105
REUSED_K = 0xC0FFEE
SHARED_K = 0xBADBAD


def build_chain():
    pk = {s: pubkey(s) for s in (A, D, E)}
    h = {s: h160_stub(pk[s]) for s in (A, D, E)}
    cb = coinbase(
        "cb0",
        [
            vout(0, p2pkh_script(h[A]), "50"),
            vout(1, p2pk_script(pubkey(B)), "25"),
            vout(2, p2tr_script(xonly(C)), "1"),
            vout(3, p2wpkh_script(h[D]), "2"),
        ],
    )
    cb_id = cb["txid"]

    # Block 1: A spends with nonce REUSED_K and pays itself again (address reuse).
    tx1 = tx(
        "tx1",
        [vin(cb_id, 0, p2pkh_script(h[A]), push(ecdsa_sign(A, 111, REUSED_K)) + push(pk[A]))],
        [vout(0, p2pkh_script(h[A]), "10"), vout(1, p2wpkh_script(h[E]), "39")],
    )
    # Block 2: A reuses the nonce on a different digest (KH-NR-001).
    #          D signs with SHARED_K.
    tx2 = tx(
        "tx2",
        [
            vin(
                tx1["txid"],
                0,
                p2pkh_script(h[A]),
                push(ecdsa_sign(A, 222, REUSED_K)) + push(pk[A]),
            )
        ],
        [vout(0, p2wpkh_script(h[E]), "9")],
    )
    tx3 = tx(
        "tx3",
        [vin(cb_id, 3, p2wpkh_script(h[D]), witness=[ecdsa_sign(D, 333, SHARED_K), pk[D]])],
        [vout(0, p2wpkh_script(h160_stub(b"fresh")), "1.9")],
    )
    # Block 3: E signs with SHARED_K too (KH-NR-002), C spends Taproot key path,
    #          and a legacy input triggers the SIGHASH_SINGLE bug and SIGHASH_NONE.
    tx4 = tx(
        "tx4",
        [vin(tx1["txid"], 1, p2wpkh_script(h[E]), witness=[ecdsa_sign(E, 444, SHARED_K), pk[E]])],
        [vout(0, p2wpkh_script(h160_stub(b"fresh2")), "38.9")],
    )
    tx5 = tx(
        "tx5",
        [vin(cb_id, 2, p2tr_script(xonly(C)), witness=[schnorr_like(0x5EED, 7)])],
        [vout(0, p2tr_script(xonly(C)), "0.9")],
    )
    other = pubkey(77)
    oh = h160_stub(other)
    tx6 = tx(
        "tx6",
        [
            vin(
                txid("x"),
                0,
                p2pkh_script(oh),
                push(ecdsa_sign(77, 5, 900, sighash=2)) + push(other),
            ),
            vin(
                txid("x"),
                1,
                p2pkh_script(oh),
                push(ecdsa_sign(77, 6, 901, sighash=3)) + push(other),
            ),
        ],
        [vout(0, p2wpkh_script(oh), "0.5")],
    )
    return [
        [cb],
        [coinbase("cb1", []), tx1],
        [coinbase("cb2", []), tx2, tx3],
        [coinbase("cb3", []), tx4, tx5, tx6],
    ]


# 2016-01-01, 2016-06-01, 2020-01-01, 2024-01-01 (UTC)
TIMES = [1451606400, 1464739200, 1577836800, 1704067200]


def node_for_chain(chain="regtest"):
    return FakeNode(build_chain(), chain=chain, times=TIMES)


def scan_all(path, min_conf=1):
    node = node_for_chain()
    with Store(path) as store:
        plan = plan_scan(node, store, None, None, min_conf)
        run_scan(node, store, plan, progress=lambda _: None)
        return build_report(store)


def rule(report, rule_id):
    return next(r for r in report["rules"] if r["id"] == rule_id)


def test_full_census(tmp_path):
    report = scan_all(tmp_path / "c.sqlite")
    assert report["coverage"]["from_height"] == 0
    assert report["coverage"]["to_height"] == 3
    assert report["caveats"] == []

    nr1 = rule(report, "KH-NR-001")
    assert nr1["findings"] == 1
    group = nr1["result"]["groups"][0]
    assert group["occurrences"] == 2 and group["distinct_s"] == 2
    # Redacted reports carry years, not the block heights of the signatures.
    assert "first_height" not in group
    assert group["first_year"] == 2016 and group["last_year"] == 2020

    nr2 = rule(report, "KH-NR-002")
    assert nr2["findings"] == 1
    assert nr2["result"]["groups"][0]["distinct_pubkeys"] == 2
    assert rule(report, "KH-NR-003")["findings"] == 0

    assert rule(report, "KH-SIG-003")["findings"] == 1
    assert rule(report, "KH-SIG-004")["findings"] == 1
    assert (
        rule(report, "KH-KEY-002")["result"]["reused_keys"] == 1
    )  # A only; tx6 signs twice in one tx

    exposure = rule(report, "KH-QX-001")["result"]
    exposed = exposure["exposed_unspent_by_class"]
    # P2PK to B (25 BTC) is exposed, the original P2TR was spent, the new P2TR is
    # exposed (0.9 BTC), tx2 paid 9 BTC to E whose key hash was revealed later, and
    # tx6 paid 0.5 BTC back to the key hash it revealed in the same transaction.
    assert exposed["p2pk"] == {"outputs": 1, "value_sats": 2_500_000_000}
    assert exposed["p2tr"] == {"outputs": 1, "value_sats": 90_000_000}
    assert exposed["p2wpkh"] == {"outputs": 2, "value_sats": 950_000_000}
    assert "p2pkh" not in exposed  # A's reused output was spent in block 2


def test_redacted_report_hides_nonce_and_inputs(tmp_path):
    report = scan_all(tmp_path / "c.sqlite")
    group = rule(report, "KH-NR-001")["result"]["groups"][0]
    assert "nonce" not in group and "inputs" not in group
    text = json.dumps(report)
    assert txid("tx1") not in text
    assert f"{REUSED_K:x}" not in text


def test_full_evidence_lists_inputs(tmp_path):
    path = tmp_path / "c.sqlite"
    scan_all(path)
    with Store(path) as store:
        report = build_report(store, evidence="full")
    group = rule(report, "KH-NR-001")["result"]["groups"][0]
    assert group["inputs"] == ["1:1:0", "2:1:0"]
    assert (
        resolve_locators(report, node_for_chain()) == 8
    )  # NR-001, NR-002, NR-004 (k=900, 901), SIG-003, SIG-004
    assert group["inputs"] == [f"{txid('tx1')}:0", f"{txid('tx2')}:0"]
    assert report["evidence_locators"] == "txid:vin"


def test_markdown_renders(tmp_path):
    md = render_markdown(scan_all(tmp_path / "c.sqlite"))
    assert "| KH-NR-001 | critical |" in md
    assert "## Quantum exposure (KH-QX-001)" in md


def test_resume_is_contiguous_and_idempotent(tmp_path):
    path = tmp_path / "c.sqlite"
    node = node_for_chain()
    with Store(path) as store:
        plan = plan_scan(node, store, None, 1, 1)
        assert (plan.start, plan.stop) == (0, 1)
        run_scan(node, store, plan, progress=lambda _: None)
        plan = plan_scan(node, store, None, None, 1)
        assert (plan.start, plan.stop) == (2, 3)
        run_scan(node, store, plan, progress=lambda _: None)
        with pytest.raises(ScanError):
            plan_scan(node, store, 0, None, 1)
        report = build_report(store)
    assert rule(report, "KH-NR-001")["findings"] == 1


def test_confirmation_margin(tmp_path):
    node = node_for_chain()
    with Store(tmp_path / "c.sqlite") as store:
        plan = plan_scan(node, store, None, None, 3)
    assert plan.stop == 1


def test_chain_mismatch_is_rejected(tmp_path):
    path = tmp_path / "c.sqlite"
    scan_all(path)
    with Store(path) as store, pytest.raises(ScanError):
        plan_scan(node_for_chain("main"), store, None, None, 1)


def test_partial_range_caveat(tmp_path):
    node = node_for_chain()
    with Store(tmp_path / "c.sqlite") as store:
        plan = plan_scan(node, store, 2, None, 1)
        run_scan(node, store, plan, progress=lambda _: None)
        report = build_report(store)
    assert report["caveats"]


def test_cli_report_and_rules(tmp_path, capsys):
    path = tmp_path / "c.sqlite"
    scan_all(path)
    out = tmp_path / "r.json"
    assert main(["report", "--db", str(path), "--format", "json", "--output", str(out)]) == 0
    assert json.loads(out.read_text())["evidence_mode"] == "redacted"
    assert main(["rules"]) == 0
    assert "KH-QX-001" in capsys.readouterr().out


def test_statistics_population_and_rates(tmp_path):
    stats = scan_all(tmp_path / "c.sqlite")["statistics"]
    pop = stats["population"]
    assert (pop["blocks"], pop["transactions"], pop["inputs"]) == (4, 10, 7)
    assert pop["distinct_attributed_keys"] == 5
    sig = stats["signatures"]
    assert (sig["signatures"], sig["ecdsa"], sig["schnorr"], sig["attributed"]) == (7, 6, 1, 7)
    m = sig["metrics"]
    assert m["repeated_nonce"]["count"] == 4
    assert m["repeated_nonce"]["rate"] == round(4 / 7, 8)
    assert m["sighash_none"]["count"] == 1
    assert m["sighash_single_bug"]["rate"] == round(1 / 6, 8)
    assert m["high_s"]["count"] == 0 and m["high_s"]["per_million"] == 0
    assert stats["nonce_reuse"] == {
        "flagged_groups": 2,
        "keys_in_flagged_groups": 3,
        "share_of_attributed_keys": 0.6,
    }
    assert m["known_nonce"]["count"] == 2  # tx6 signs with k=900 and k=901
    assert m["low_r"]["denominator"] == "ecdsa"
    cov = stats["extraction_coverage"]
    assert (cov["inputs"], cov["with_signature"]) == (7, 7)
    assert stats["signatures_by_sighash"]["ecdsa ALL"]["signatures"] == 4
    assert stats["signatures_by_sighash"]["schnorr DEFAULT"]["signatures"] == 1


def test_quantum_exposure_detail(tmp_path):
    report = scan_all(tmp_path / "c.sqlite")
    qx = rule(report, "KH-QX-001")["result"]
    assert qx["exposed_unspent_total"]["value_sats"] == 3_540_000_000
    assert qx["tracked_unspent_total"]["value_sats"] == 7_620_000_000
    assert qx["exposed_share_of_tracked_value"] == round(3_540_000_000 / 7_620_000_000, 8)
    mech = qx["exposed_by_mechanism"]
    assert mech["inherent"]["value_sats"] == 2_590_000_000  # P2PK 25 + P2TR 0.9
    assert mech["revealed_by_spend"]["value_sats"] == 950_000_000
    assert qx["hash_protected_unspent_total"]["value_sats"] == 7_620_000_000 - 3_540_000_000
    assert sum(b["value_sats"] for b in qx["exposed_by_value"]) == 3_540_000_000
    assert {b["bucket"]: b["outputs"] for b in qx["exposed_by_value"]}["10 to 100 BTC"] == 1
    assert [y["year"] for y in qx["exposed_by_creation_year"]] == [2016, 2020, 2024]
    assert qx["distinct_exposed_keys_or_scripts"] == 4
    assert qx["issued_supply_sats"] == 4 * 5_000_000_000
    assert qx["exposed_share_of_issued_supply"] == round(3_540_000_000 / 20_000_000_000, 8)
    assert rule(report, "KH-NR-004")["result"]["signatures"] == 2


def test_yearly_series(tmp_path):
    yearly = {int(y["period"]): y for y in scan_all(tmp_path / "c.sqlite")["statistics"]["yearly"]}
    assert sorted(yearly) == [2016, 2020, 2024]
    assert (yearly[2016]["blocks"], yearly[2016]["signatures"]) == (2, 1)
    assert yearly[2020]["metrics"]["repeated_nonce"]["count"] == 2
    y24 = yearly[2024]
    assert y24["signatures"] == 4 and y24["schnorr_share"] == 0.25
    assert y24["metrics"]["repeated_nonce"]["count"] == 1
    assert y24["metrics"]["sighash_none"]["count"] == 1
    assert yearly[2016]["exposed_unspent_value_sats_created"] == 2_500_000_000
    assert yearly[2020]["exposed_unspent_value_sats_created"] == 900_000_000
    assert yearly[2024]["exposed_unspent_value_sats_created"] == 140_000_000


def test_csv_series(tmp_path):
    lines = render_csv(scan_all(tmp_path / "c.sqlite")).splitlines()
    assert lines[0].startswith("period,blocks,transactions,inputs,signatures")
    assert [line.split(",")[0] for line in lines[1:]] == ["2016", "2020", "2024"]


def test_markdown_has_statistics(tmp_path):
    md = render_markdown(scan_all(tmp_path / "c.sqlite"))
    assert "## Key figures" in md
    assert "| Signatures extracted | 7 |" in md
    assert "## Yearly series" in md
    assert "| 2024 |" in md


def test_monthly_series_and_csv(tmp_path):
    report = scan_all(tmp_path / "c.sqlite")
    months = [m["period"] for m in report["statistics"]["monthly"]]
    assert months == ["2016-01", "2016-06", "2020-01", "2024-01"]
    lines = render_csv(report, "month").splitlines()
    assert [line.split(",")[0] for line in lines[1:]] == months


def test_exposure_by_dormancy(tmp_path):
    qx = rule(scan_all(tmp_path / "c.sqlite"), "KH-QX-001")["result"]
    ages = {b["unspent_for"]: b for b in qx["exposed_by_dormancy"]}
    # Last block is 2024-01-01: the 2016 P2PK output is 8 years old, the 2020
    # output 4 years, and the two 2024 outputs less than a year.
    assert ages["5 to 10 years"]["value_sats"] == 2_500_000_000
    assert ages["1 to 5 years"]["value_sats"] == 900_000_000
    assert ages["less than 1 year"]["outputs"] == 2
    assert ages["10 years or more"]["outputs"] == 0
    assert sum(b["value_sats"] for b in ages.values()) == 3_540_000_000


def test_redacted_reports_hide_where_findings_are(tmp_path):
    """Published reports must not point at the blocks that hold weak signatures."""
    import json

    from bho.report import build_report, render_csv
    from bho.store import Store

    path = tmp_path / "r.sqlite"
    scan_all(path)
    with Store(path) as store:
        redacted = build_report(store)
        full = build_report(store, evidence="full")
    text = json.dumps(redacted["rules"])
    assert "first_height" not in text and "last_height" not in text
    for period in redacted["statistics"]["monthly"]:
        assert period["metrics"]["repeated_nonce"]["count"] is None
        assert period["metrics"]["low_r"]["count"] is not None
    yearly = {y["period"]: y for y in redacted["statistics"]["yearly"]}
    assert yearly["2016"]["metrics"]["repeated_nonce"]["count"] == 1
    monthly_csv = render_csv(redacted, "month").splitlines()
    header = monthly_csv[0].split(",")
    column = header.index("repeated_nonce_count")
    assert all(row.split(",")[column] == "" for row in monthly_csv[1:])
    nr1 = rule(full, "KH-NR-001")["result"]["groups"][0]
    assert nr1["first_height"] == 1 and nr1["last_height"] == 2
    assert full["statistics"]["monthly"][0]["metrics"]["repeated_nonce"]["count"] is not None


def test_reports_carry_the_notice(tmp_path):
    from bho.report import build_report, render_markdown
    from bho.store import Store

    path = tmp_path / "n.sqlite"
    scan_all(path)
    with Store(path) as store:
        redacted = render_markdown(build_report(store))
        full = render_markdown(build_report(store, evidence="full"))
    assert "without warranty" in redacted and "DISCLAIMER.md" in redacted
    assert "Restricted: full evidence" not in redacted
    assert "Restricted: full evidence" in full
