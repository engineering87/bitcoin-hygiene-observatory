"""Tests for curve validity, publicly known nonces and keys, and new statistics."""

from chainkit import (
    FakeNode,
    N,
    coinbase,
    ecdsa_sign,
    h160_stub,
    multisig_script,
    p2pk_script,
    p2pkh_script,
    p2sh_script,
    p2tr_script,
    pubkey,
    push,
    schnorr_like,
    tx,
    txid,
    vin,
    vout,
    xonly,
)

from bho import curve
from bho.extract import extract_transaction
from bho.report import build_report, render_markdown
from bho.rules import issued_supply_sats
from bho.scanner import plan_scan, run_scan
from bho.sig import parse_ecdsa
from bho.store import (
    FLAG_LOW_R,
    FLAG_NONSTANDARD_SIGHASH,
    FLAG_TRIVIAL_KEY,
    FLAG_TRIVIAL_NONCE,
    Store,
    block_rows,
)

HALF_X = "00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63"
PREV = txid("prev")


def test_half_generator_constant():
    table = curve.trivial_table()
    assert table[bytes.fromhex(HALF_X)] == "k=1/2"
    assert table[curve.G[0].to_bytes(32, "big")] == "k=1"
    assert len(table) == curve.TRIVIAL_MAX + 1


def test_pubkey_validity():
    assert curve.is_valid_pubkey(pubkey(12345))
    assert curve.is_valid_pubkey(pubkey(12345, compressed=False))
    assert curve.is_valid_pubkey(xonly(12345))
    broken = bytearray(pubkey(12345, compressed=False))
    broken[-1] ^= 1
    assert not curve.is_valid_pubkey(bytes(broken))
    # x = 5 gives x^3 + 7 = 132, which is not a square modulo p.
    assert not curve.is_valid_pubkey(b"\x02" + (5).to_bytes(32, "big"))
    assert not curve.is_valid_pubkey(b"\x02" + (curve.P).to_bytes(32, "big"))
    assert not curve.is_valid_pubkey(b"\x05" + bytes(32))


def _uncached_x_on_curve(x: int) -> bool:
    if not 0 <= x < curve.P:
        return False
    rhs = (pow(x, 3, curve.P) + 7) % curve.P
    return rhs == 0 or pow(rhs, (curve.P - 1) // 2, curve.P) == 1


def test_cached_validity_matches_the_formula():
    xs = [int.from_bytes(xonly(k), "big") for k in range(1, 40)] + list(range(1, 200))
    xs += [curve.P - 1, curve.P, curve.P + 5, -1]
    expected = [_uncached_x_on_curve(x) for x in xs]
    assert any(expected) and not all(expected)
    curve._is_x_on_curve.cache_clear()
    for _ in range(3):  # misses, then hits
        assert [curve._is_x_on_curve(x) for x in xs] == expected
    info = curve._is_x_on_curve.cache_info()
    assert info.hits == 2 * len(xs) and info.maxsize == curve.X_CACHE_SIZE


def _rows(t, height=1):
    facts = extract_transaction(t, height)
    return block_rows(height, "00" * 32, 1_700_000_000, facts)


def test_known_nonce_trivial_key_low_r_and_sighash_flags():
    pk_trivial = pubkey(5)
    pk = pubkey(77777)
    half = pow(2, -1, N)
    inputs = [
        vin(
            PREV,
            0,
            p2pkh_script(h160_stub(pk)),
            push(ecdsa_sign(77777, 1, half)) + push(pk),
        ),
        vin(
            PREV,
            1,
            p2pkh_script(h160_stub(pk_trivial)),
            push(ecdsa_sign(5, 2, 0xABCDEF)) + push(pk_trivial),
        ),
        vin(
            PREV,
            2,
            p2pkh_script(h160_stub(pk)),
            push(ecdsa_sign(77777, 3, 0xFEDCBA, sighash=0x04)) + push(pk),
        ),
    ]
    rows = _rows(tx("flags", inputs, []))
    flags = [r[7] for r in rows.signatures]
    assert flags[0] & FLAG_TRIVIAL_NONCE and flags[0] & FLAG_LOW_R
    assert flags[1] & FLAG_TRIVIAL_KEY and not flags[1] & FLAG_TRIVIAL_NONCE
    assert flags[2] & FLAG_NONSTANDARD_SIGHASH
    low_r = [parse_ecdsa(ecdsa_sign(3, 3, k)).nonce[0] < 0x80 for k in range(2000, 2040)]
    expected = [bool(r[7] & FLAG_LOW_R) for r in rows.signatures]
    assert expected[0] is True and any(low_r) and not all(low_r)


def test_invalid_and_trivial_output_keys():
    bad_x = b"\x02" + (5).to_bytes(32, "big")
    ms_bad = multisig_script(2, [pubkey(1000), bad_x])
    ms_ok = multisig_script(1, [pubkey(1001), bad_x])
    t = coinbase(
        "keys",
        [
            vout(0, p2pk_script(bad_x), "1"),
            vout(1, p2pk_script(pubkey(7)), "2"),
            vout(2, p2tr_script((5).to_bytes(32, "big")), "3"),
            vout(3, ms_bad, "4"),
            vout(4, ms_ok, "5"),
        ],
    )
    outs = extract_transaction(t, 0).outputs
    assert [o.invalid_key for o in outs] == [True, False, True, True, False]
    assert outs[1].trivial_key == "k=7"


def test_coverage_counts_unsigned_inputs():
    hashlock = b"\xa8" + push(bytes(32)) + b"\x87"
    pk = pubkey(31)
    t = tx(
        "cov",
        [
            vin(PREV, 0, p2sh_script(bytes(20)), push(b"secret") + push(hashlock)),
            vin(PREV, 1, p2pkh_script(h160_stub(pk)), push(ecdsa_sign(31, 1, 4321)) + push(pk)),
        ],
        [],
    )
    facts = extract_transaction(t, 1)
    assert facts.coverage == {"p2sh": [1, 0, 10_000_000], "p2pkh": [1, 1, 10_000_000]}


def test_issued_supply_schedule():
    assert issued_supply_sats(0) == 50 * 10**8
    assert issued_supply_sats(209_999) == 210_000 * 50 * 10**8
    assert issued_supply_sats(210_000) == 210_000 * 50 * 10**8 + 25 * 10**8
    assert issued_supply_sats(10_000_000) == 2_099_999_997_690_000


def test_burned_outputs_are_not_exposed(tmp_path):
    bad_x = b"\x02" + (5).to_bytes(32, "big")
    trivial = pubkey(3)
    cb = coinbase(
        "cbk",
        [
            vout(0, p2pk_script(bad_x), "1"),
            vout(1, p2pk_script(trivial), "2"),
            vout(2, p2tr_script(xonly(5000)), "3"),
        ],
    )
    spend = tx(
        "sp",
        [vin(cb["txid"], 2, p2tr_script(xonly(5000)), witness=[schnorr_like(2, 5)])],
        [],
    )
    node = FakeNode([[cb], [coinbase("cbk2", []), spend]])
    with Store(tmp_path / "c.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        report = build_report(store)
    by_id = {r["id"]: r for r in report["rules"]}
    qx = by_id["KH-QX-001"]["result"]
    assert qx["burned_invalid_key_total"] == {"outputs": 1, "value_sats": 100_000_000}
    # The Taproot output was spent; only the P2PK output to the trivial key remains.
    assert qx["exposed_unspent_total"] == {"outputs": 1, "value_sats": 200_000_000}
    assert by_id["KH-KEY-004"]["findings"] == 1
    assert by_id["KH-KEY-003"]["result"]["unspent_outputs"] == 1
    known = by_id["KH-NR-004"]["result"]
    assert known["by_nonce"][0]["nonce"] == "k=2"
    md = render_markdown(report)
    assert "Burned to invalid keys" in md and "| k=2 |" in md
