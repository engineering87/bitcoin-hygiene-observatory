"""Schema 7 statistics on hand-built chains, with expectations computed by hand.

Chain (UTC dates):
  h0 2020-01-01 coinbase (40 BTC tracked, plus three special outputs):
      P2MS 1-of-2 [A, not-a-point]  1     (bare multisig, invalid key, exposed by design)
      P2SH(2-of-3 [B, C uncompressed, D])  5
      P2WSH(2-of-2 [F, F])  3                (duplicate key)
      P2TR(tapscript 2-of-3 CHECKSIGADD)  2  (exposed by design)
      P2PK(G)  25                            (exposed by design)
      P2PKH(hH)  4
      anchor 240 sat, witness v2 0.5, invalid witness v0 0.1
  h1 2020-01-01 + 10 min: one transaction spends P2PKH(hH) 4, P2SH 5, P2WSH 3,
      P2TR 2 (script path), and the anchor -> P2PKH(hH) 1, P2WPKH(hE) 12.9
  h2 2021-01-01 coinbase: P2PKH(hH) 50 (hH revealed at h1), P2WPKH(hE) 200 sat (dust)

Expected by hand:
  multisig: bare 1-of-2 (invalid key), p2sh 2-of-3 (uncompressed), p2wsh 2-of-2
            (duplicate), tapscript 2-of-3
  special:  anchor created 1, spent 1, unspent 0; witness v2 0.5 BTC and invalid
            v0 0.1 BTC unspent
  mining:   2020: 40 BTC, 28 exposed by design; 2021: 50.000002 BTC, 50 sent to a
            revealed key. Total 90.000002, exposed 78.
  holding:  4 tracked outputs spent under 1 hour (14 BTC); the exposed one is the
            Taproot output (2 BTC, by design)
  dust:     the 200 sat P2WPKH output, under the 294 sat rule and under the
            680 and 3,400 sat costs at 10 and 50 sat/vB
"""

from chainkit import (
    FakeNode,
    coinbase,
    ecdsa_sign,
    h160_stub,
    multisig_script,
    p2pk_script,
    p2pkh_script,
    p2sh_script,
    p2tr_script,
    p2wpkh_script,
    p2wsh_script,
    pubkey,
    push,
    schnorr_like,
    tx,
    vin,
    vout,
    xonly,
)

from bho import curve
from bho import script as sc
from bho.extract import extract_transaction
from bho.hygiene import holding_time
from bho.report import build_report, render_markdown
from bho.scanner import plan_scan, run_scan
from bho.store import Store, age_bucket, block_rows, leading_zero_bits

BTC = 100_000_000
TIMES = [1577836800, 1577837400, 1609459200]
ANCHOR = bytes.fromhex("51024e73")
WITNESS_V2 = bytes([0x52, 0x20]) + b"\x22" * 32
WITNESS_V0_BAD = bytes([0x00, 0x15]) + b"\x33" * 21


def not_a_point() -> bytes:
    x = 5
    while curve.is_valid_pubkey(b"\x02" + x.to_bytes(32, "big")):
        x += 1
    return b"\x02" + x.to_bytes(32, "big")


def tapscript_2_of_3(keys: list[bytes]) -> bytes:
    script = push(keys[0]) + b"\xac"
    for k in keys[1:]:
        script += push(k) + b"\xba"
    return script + b"\x52\x9c"


def chain() -> FakeNode:
    a, b, d, f, g = (pubkey(s) for s in (11, 12, 14, 16, 17))
    c_unc = pubkey(13, compressed=False)
    pk_h = pubkey(18)
    h_h, h_e = h160_stub(pk_h), h160_stub(pubkey(19))
    bare = multisig_script(1, [a, not_a_point()])
    redeem = multisig_script(2, [b, c_unc, d])
    ws = multisig_script(2, [f, f])
    ts = tapscript_2_of_3([xonly(21), xonly(22), xonly(23)])
    cb = coinbase(
        "h0",
        [
            vout(0, bare, "1"),
            vout(1, p2sh_script(h160_stub(redeem)), "5"),
            vout(2, p2wsh_script(h160_stub(ws) + b"\x00" * 12), "3"),
            vout(3, p2tr_script(xonly(20)), "2"),
            vout(4, p2pk_script(g), "25"),
            vout(5, p2pkh_script(h_h), "4"),
            vout(6, ANCHOR, "0.0000024"),
            vout(7, WITNESS_V2, "0.5"),
            vout(8, WITNESS_V0_BAD, "0.1"),
        ],
    )
    spend = tx(
        "h1",
        [
            vin(
                cb["txid"],
                5,
                p2pkh_script(h_h),
                push(ecdsa_sign(18, 1, 9001)) + push(pk_h),
                value="4",
            ),
            vin(
                cb["txid"],
                1,
                p2sh_script(h160_stub(redeem)),
                push(b"")
                + push(ecdsa_sign(12, 2, 9002))
                + push(ecdsa_sign(13, 2, 9003))
                + push(redeem),
                value="5",
            ),
            vin(
                cb["txid"],
                2,
                p2wsh_script(h160_stub(ws) + b"\x00" * 12),
                witness=[b"", ecdsa_sign(16, 3, 9004), ecdsa_sign(16, 3, 9005), ws],
                value="3",
            ),
            vin(
                cb["txid"],
                3,
                p2tr_script(xonly(20)),
                witness=[
                    b"",
                    schnorr_like(9006, 7),
                    schnorr_like(9007, 8),
                    ts,
                    b"\xc0" + b"\x44" * 32,
                ],
                value="2",
            ),
            vin(cb["txid"], 6, ANCHOR, witness=[], value="0.0000024"),
        ],
        [vout(0, p2pkh_script(h_h), "1"), vout(1, p2wpkh_script(h_e), "12.9")],
    )
    later = coinbase(
        "h2", [vout(0, p2pkh_script(h_h), "50"), vout(1, p2wpkh_script(h_e), "0.000002")]
    )
    return FakeNode([[cb], [coinbase("c1", []), spend], [later]], times=TIMES)


def report(tmp_path):
    node = chain()
    with Store(tmp_path / "h.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        return build_report(store)


def test_script_helpers():
    assert sc.special_output(ANCHOR) == "anchor"
    assert sc.special_output(WITNESS_V2) == "p2mr_format"
    assert sc.special_output(bytes([0x53, 0x20]) + b"\x01" * 32) == "witness_future"
    assert sc.special_output(bytes([0x52, 0x14]) + b"\x01" * 20) == "witness_future"
    assert sc.special_output(WITNESS_V0_BAD) == "witness_v0_invalid"
    assert sc.special_output(bytes([0x51, 0x20]) + b"\x01" * 32) is None  # Taproot
    assert sc.special_output(bytes([0x51, 0x05]) + b"\x01" * 5) == "witness_future"
    assert sc.special_output(p2wpkh_script(b"\x01" * 20)) is None
    keys = [xonly(21), xonly(22), xonly(23)]
    policy = sc.multisig_policy(tapscript_2_of_3(keys))
    assert policy is not None and policy.required == 2 and len(policy.keys) == 3
    # CHECKSIGADD before CHECKSIG, a threshold above the key count, and short keys
    wrong_order = push(keys[0]) + b"\xba" + push(keys[1]) + b"\xac" + b"\x51\x9c"
    assert sc.multisig_policy(wrong_order) is None
    assert sc.multisig_policy(push(keys[0]) + b"\xac" + b"\x52\x9c") is None
    assert sc.multisig_policy(push(b"\x01" * 31) + b"\xac" + b"\x51\x9c") is None


def test_leading_zero_bits_and_age_buckets():
    assert leading_zero_bits(b"\x80" + b"\x00" * 31) == 0
    assert leading_zero_bits(b"\x00\x01" + b"\x00" * 30) == 15
    assert leading_zero_bits(b"\x00" * 32) == 32  # capped
    assert [age_bucket(b) for b in (0, 5, 6, 143, 144, 1008, 4320, 52559, 52560)] == [
        0, 0, 1, 1, 2, 3, 4, 4, 5,
    ]  # fmt: skip
    assert age_bucket(262800) == 6 and age_bucket(600000) == 7


def test_multisig_composition(tmp_path):
    ms = report(tmp_path)["statistics"]["multisig"]["by_context"]
    assert ms["bare"]["occurrences"] == 1
    assert ms["bare"]["with_invalid_key"] == 1 and ms["bare"]["one_of_many"] == 1
    assert ms["bare"]["by_policy"][0]["policy"] == "1-of-2"
    assert ms["p2sh"]["with_uncompressed_key"] == 1
    assert ms["p2sh"]["by_policy"][0]["policy"] == "2-of-3"
    assert ms["p2wsh"]["with_duplicate_key"] == 1
    assert ms["p2wsh"]["by_policy"][0]["policy"] == "2-of-2"
    assert ms["tapscript"]["by_policy"][0]["policy"] == "2-of-3"
    assert ms["tapscript"]["with_uncompressed_key"] == 0
    assert sum(c["occurrences"] for c in ms.values()) == 4


def test_special_outputs(tmp_path):
    kinds = report(tmp_path)["statistics"]["special_outputs"]["by_kind"]
    assert kinds["anchor"]["created_outputs"] == 1
    assert kinds["anchor"]["created_value_sats"] == 240
    assert kinds["anchor"]["spent_outputs"] == 1 and kinds["anchor"]["unspent_outputs"] == 0
    assert kinds["p2mr_format"]["unspent_value_sats"] == BTC // 2
    assert kinds["witness_v0_invalid"]["unspent_value_sats"] == BTC // 10


def test_mining_rewards(tmp_path):
    mining = report(tmp_path)["statistics"]["mining_rewards"]
    years = {y["period"]: y for y in mining["yearly"]}
    assert years["2020"]["value_sats"] == 40 * BTC
    assert years["2020"]["exposed_by_design_value_sats"] == 28 * BTC
    assert years["2020"]["exposed_share"] == 0.7
    assert years["2021"]["value_sats"] == 50 * BTC + 200
    assert years["2021"]["sent_to_revealed_keys_value_sats"] == 50 * BTC
    assert mining["value_sats"] == 90 * BTC + 200
    assert mining["exposed_value_sats"] == 78 * BTC


def test_holding_time_and_dust(tmp_path):
    r = report(tmp_path)
    ht = r["statistics"]["holding_time"]
    first = ht["age_at_spend"][0]
    assert first == {"age": "under 1 hour", "outputs": 4, "value_sats": 14 * BTC}
    exposed = ht["exposed_before_spend"][0]
    assert exposed["outputs"] == 1 and exposed["by_design_value_sats"] == 2 * BTC
    # 14 BTC spent in 2020: 2 BTC of Taproot already public, 12 BTC revealed by the spend.
    (year,) = ht["short_exposure_yearly"]
    assert year["period"] == "2020" and year["spent_value_sats"] == 14 * BTC
    assert year["long_exposure_value_sats"] == 2 * BTC
    assert year["short_exposure_value_sats"] == 12 * BTC
    dust = r["statistics"]["dust"]
    assert dust["dust"]["total"]["outputs"] == 1 and dust["dust"]["total"]["value_sats"] == 200
    assert dust["uneconomical_at_10_sat_per_vb"]["total"]["outputs"] == 1
    assert dust["uneconomical_at_50_sat_per_vb"]["by_class"]["p2wpkh"]["outputs"] == 1


def test_nonce_histogram_counts_every_signature(tmp_path):
    r = report(tmp_path)
    nr = r["statistics"]["nonce_grinding"]["by_scheme"]
    assert (
        nr["ecdsa"]["signatures"] + nr["schnorr"]["signatures"]
        == (r["statistics"]["signatures"]["signatures"])
    )
    for scheme in nr.values():
        assert [t["at_least_zero_bits"] for t in scheme["tests"]] == [8, 16, 24]
        assert scheme["short_nonce_signatures"] == sum(
            h["signatures"] for h in scheme["histogram"] if h["zero_bits"] >= 32
        )


def test_age_buckets_on_a_long_chain(tmp_path):
    """Write blocks at chosen heights: an output 60,000 blocks old and an exposed one 600."""
    h = h160_stub(pubkey(31))
    created = coinbase("a0", [vout(0, p2pkh_script(h), "1"), vout(1, p2pk_script(pubkey(32)), "2")])
    spend_old = tx(
        "a1",
        [
            vin(
                created["txid"],
                0,
                p2pkh_script(h),
                push(ecdsa_sign(31, 1, 9100)) + push(pubkey(31)),
                value="1",
            )
        ],
        [],
    )
    spend_exposed = tx(
        "a2",
        [
            vin(
                created["txid"],
                1,
                p2pk_script(pubkey(32)),
                push(ecdsa_sign(32, 2, 9101)),
                value="2",
            )
        ],
        [],
    )
    with Store(tmp_path / "a.sqlite") as store:
        for height, txs in ((0, [created]), (600, [spend_exposed]), (60_000, [spend_old])):
            facts = extract_transaction(txs[0], height)
            store.write_block(block_rows(height, f"{height:064x}", 1_600_000_000 + height, facts))
        ht = holding_time(store.conn)
    ages = {a["age"]: a for a in ht["age_at_spend"]}
    assert ages["1 to 5 years"]["outputs"] == 1 and ages["1 to 5 years"]["value_sats"] == BTC
    assert ages["1 day to 1 week"]["value_sats"] == 2 * BTC
    exposed = {e["exposed_for"]: e for e in ht["exposed_before_spend"]}
    assert exposed["1 day to 1 week"]["by_design_value_sats"] == 2 * BTC


def test_report_sections_render(tmp_path):
    md = render_markdown(report(tmp_path))
    for heading in (
        "## Nonce commitment grinding",
        "## Multisig composition",
        "## Outputs left to anyone or to no one",
        "### Mining rewards",
        "### How long value waits before it moves",
        "### Dust and uneconomical outputs",
    ):
        assert heading in md, heading
    assert "| p2wsh | 1 |" in md


def burned_chain() -> FakeNode:
    """A P2PK output to a point that is not on the curve: tracked, burned, never movable.

    testnet4 has such outputs; the synthetic chains had none, so CI on testnet4 was the
    first to see that the migration model leaves burned value out of "tracked".
    """
    cb = coinbase(
        "b0",
        [
            vout(0, p2pk_script(not_a_point()), "7"),
            vout(1, p2pk_script(pubkey(41)), "3"),
            vout(2, p2pkh_script(h160_stub(pubkey(42))), "40"),
        ],
    )
    return FakeNode([[cb]], times=TIMES[:1])


def test_burned_value_is_tracked_but_not_movable(tmp_path):
    node = burned_chain()
    with Store(tmp_path / "b.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        r = build_report(store)
    qx = next(rule for rule in r["rules"] if rule["id"] == "KH-QX-001")["result"]
    assert qx["burned_invalid_key_total"]["value_sats"] == 7 * BTC
    assert qx["tracked_unspent_total"]["value_sats"] == 50 * BTC
    movable = {
        s["set"]: s["value_sats"]
        for s in r["quantum"]["migration"]["scenarios"]
        if s["threshold"] == "all outputs"
    }
    assert movable == {"exposed": 3 * BTC, "tracked, valid keys": 43 * BTC}
