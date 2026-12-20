"""A public key exposes every output locked to any of its forms, whatever the type."""

import hashlib
import os

import pytest
from chainkit import (
    FakeNode,
    coinbase,
    ecdsa_sign,
    p2pk_script,
    p2pkh_script,
    p2sh_script,
    p2tr_script,
    p2wpkh_script,
    pubkey,
    push,
    tx,
    vin,
    vout,
    xonly,
)

from bho import keyforms
from bho.report import build_report
from bho.scanner import plan_scan, run_scan
from bho.store import Store
from bho.verify import run_checks

BTC = 100_000_000
TIMES = [1231006505, 1231469665, 1231470173]

RIPEMD_VECTORS = {
    b"": "9c1185a5c5e9fc54612808977ee8f548b2258d31",
    b"abc": "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
    b"message digest": "5d0689ef49d2fae572b881b123a85ffa21595f36",
    b"a" * 1_000_000: "52783243c1697bdbe16d37f97f68f08325dc1528",
}
GENESIS_KEY = bytes.fromhex(
    "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb6"
    "49f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
)


@pytest.mark.parametrize("implementation", ["python", "openssl"])
def test_ripemd160_matches_the_reference_vectors(implementation):
    fn = keyforms._ripemd160_python if implementation == "python" else keyforms.ripemd160
    for message, digest in RIPEMD_VECTORS.items():
        assert fn(message).hex() == digest
    for _ in range(200):
        message = os.urandom(os.urandom(1)[0])
        assert keyforms._ripemd160_python(message) == hashlib.new("ripemd160", message).digest()


def test_genesis_key_yields_the_genesis_address():
    """1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa is P2PKH to the uncompressed genesis key."""
    hashes = {k: h for k, h, sec in keyforms.exposed_hashes(GENESIS_KEY) if sec[0] == 4}
    assert hashes["key"].hex() == "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
    forms = keyforms.encodings(GENESIS_KEY)
    assert [len(f) for f in forms] == [65, 33]


def test_encodings_cover_every_key_shape():
    x = xonly(5)
    assert keyforms.encodings(x) == [b"\x02" + x]
    assert keyforms.encodings(pubkey(5)) == [pubkey(5)]
    unc = pubkey(5, compressed=False)
    assert keyforms.encodings(unc) == [unc, pubkey(5)]
    hybrid = bytes([6 + (unc[64] & 1)]) + unc[1:]
    assert keyforms.encodings(hybrid) == [unc, pubkey(5)]
    assert keyforms.is_public_point(hybrid)
    assert not keyforms.is_public_point(bytes([7 - (unc[64] & 1)]) + unc[1:])
    assert keyforms.encodings(b"\x05" * 33) == []


def chain() -> FakeNode:
    """Keys made public by an output, a Taproot key, and a spend expose other types.

    h0 genesis: P2PK to the genesis key (unspendable, but the key is public)
    h1 coinbase: gifts to the genesis key's P2PKH address (uncompressed 1, compressed 2)
       and its P2SH-P2WPKH script (3); a Taproot output (5) and a P2WPKH output to the
       same x coordinate (4); P2PKH to key M (6) and P2SH-P2WPKH to M (7)
    h2: spend of the P2PKH output to M, which makes M public
    Expected: exposed by design 5, revealed or created after reveal 1 + 2 + 3 + 4 + 7.
    """
    h = keyforms.hash160
    g_unc, g_c = GENESIS_KEY, keyforms.encodings(GENESIS_KEY)[1]
    t = xonly(71)
    m = pubkey(72)
    genesis = coinbase("g0", [vout(0, p2pk_script(g_unc), "50")])
    gifts = coinbase(
        "g1",
        [
            vout(0, p2pkh_script(h(g_unc)), "1"),
            vout(1, p2pkh_script(h(g_c)), "2"),
            vout(2, p2sh_script(h(b"\x00\x14" + h(g_c))), "3"),
            vout(3, p2wpkh_script(h(b"\x02" + t)), "4"),
            vout(4, p2tr_script(t), "5"),
            vout(5, p2pkh_script(h(m)), "6"),
            vout(6, p2sh_script(h(b"\x00\x14" + h(m))), "7"),
        ],
    )
    spend = tx(
        "g2",
        [
            vin(
                gifts["txid"],
                5,
                p2pkh_script(h(m)),
                push(ecdsa_sign(72, 9, 7007)) + push(m),
                value="6",
            )
        ],
        [],
    )
    return FakeNode(
        [[genesis], [gifts], [coinbase("c2", []), spend]], times=TIMES, real_genesis=True
    )


def test_keys_made_public_anywhere_expose_every_form(tmp_path):
    node = chain()
    with Store(tmp_path / "k.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        exposed = dict(
            store.conn.execute(
                "SELECT cls, SUM(value_sats) FROM outputs WHERE exposed = 1 GROUP BY cls"
            ).fetchall()
        )
        hidden = store.conn.execute("SELECT COUNT(*) FROM outputs WHERE exposed = 0").fetchone()[0]
        report = build_report(store)
        checks = run_checks(store, node)
    assert checks["status"] == "pass", checks
    assert exposed == {"p2pkh": 3 * BTC, "p2sh": 10 * BTC, "p2wpkh": 4 * BTC, "p2tr": 5 * BTC}
    assert hidden == 0
    qx = next(r for r in report["rules"] if r["id"] == "KH-QX-001")["result"]
    assert qx["exposed_unspent_total"]["value_sats"] == 22 * BTC
