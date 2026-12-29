from chainkit import (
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
    txid,
    vin,
    vout,
    xonly,
)

from bho.extract import btc_to_sats, extract_transaction
from bho.keyforms import hash160
from bho.script import OutputClass


def forms(key: bytes) -> tuple[set[bytes], set[bytes]]:
    """Key hashes and script hashes that a visible key exposes."""
    from bho.keyforms import exposed_hashes

    pairs = list(exposed_hashes(key))
    return {h for k, h, _ in pairs if k == "key"}, {h for k, h, _ in pairs if k == "script"}


PREV = txid("prev")


def test_p2pkh_spend_records_key_and_reveal():
    pk = pubkey(21)
    h = h160_stub(pk)
    sig = ecdsa_sign(21, 1000, 555)
    t = tx("a", [vin(PREV, 0, p2pkh_script(h), push(sig) + push(pk))], [])
    facts = extract_transaction(t, 10)
    assert len(facts.signatures) == 1
    rec = facts.signatures[0]
    assert rec.pubkey == pk and rec.input_type == "p2pkh" and rec.legacy
    # The spent hash first, then every form of the now public key.
    assert facts.revealed_key_hashes == [h, hash160(pk)]
    assert facts.revealed_script_hashes == [hash160(b"\x00\x14" + hash160(pk))]
    assert facts.spends == [(bytes.fromhex(PREV), 0)]


def test_p2pk_spend_uses_output_key():
    pk = pubkey(22, compressed=False)
    sig = ecdsa_sign(22, 1, 2)
    facts = extract_transaction(tx("b", [vin(PREV, 0, p2pk_script(pk), push(sig))], []), 1)
    assert facts.signatures[0].pubkey == pk
    assert facts.revealed_key_hashes == []


def test_p2wpkh_and_nested_p2wpkh():
    pk = pubkey(23)
    h = h160_stub(pk)
    sig = ecdsa_sign(23, 3, 4)
    native = vin(PREV, 0, p2wpkh_script(h), witness=[sig, pk])
    nested = vin(PREV, 1, p2sh_script(bytes(20)), push(p2wpkh_script(h)), witness=[sig, pk])
    facts = extract_transaction(tx("c", [native, nested], []), 1)
    assert [s.input_type for s in facts.signatures] == ["p2wpkh", "p2sh-p2wpkh"]
    assert all(s.pubkey == pk and not s.legacy for s in facts.signatures)
    assert [x for x in facts.revealed_key_hashes if x == h] == [h, h]
    assert set(facts.revealed_key_hashes) - {h} == forms(pk)[0]


def test_bare_and_p2sh_multisig_are_unattributed():
    keys = [pubkey(1), pubkey(2), pubkey(3)]
    redeem = multisig_script(2, keys)
    sigs = [ecdsa_sign(1, 9, 100), ecdsa_sign(2, 9, 101)]
    script_sig = b"\x00" + push(sigs[0]) + push(sigs[1])
    bare = vin(PREV, 0, redeem, script_sig)
    p2sh = vin(PREV, 1, p2sh_script(bytes(20)), script_sig + push(redeem))
    facts = extract_transaction(tx("d", [bare, p2sh], []), 1)
    assert len(facts.signatures) == 4
    assert {s.input_type for s in facts.signatures} == {"p2ms", "p2sh"}
    assert all(s.pubkey is None for s in facts.signatures)
    assert [s.sig_index for s in facts.signatures] == [0, 1, 0, 1]


def test_p2wsh_single_key_and_multisig():
    pk = pubkey(30)
    single_ws = p2pk_script(pk)
    multi_ws = multisig_script(1, [pubkey(31), pubkey(32)])
    a = vin(PREV, 0, p2wsh_script(bytes(32)), witness=[ecdsa_sign(30, 1, 7), single_ws])
    b = vin(PREV, 1, p2wsh_script(bytes(32)), witness=[b"", ecdsa_sign(31, 1, 8), multi_ws])
    facts = extract_transaction(tx("e", [a, b], []), 1)
    assert facts.signatures[0].pubkey == pk
    assert facts.signatures[1].pubkey is None


def test_taproot_key_and_script_path():
    out_key = xonly(40)
    leaf_key = xonly(41)
    tapscript = push(leaf_key) + b"\xac"
    control = b"\xc0" + bytes(32)
    key_path = vin(PREV, 0, p2tr_script(out_key), witness=[schnorr_like(900, 1)])
    annexed = vin(PREV, 1, p2tr_script(out_key), witness=[schnorr_like(901, 1, 0x01), b"\x50\x01"])
    script_path = vin(
        PREV, 2, p2tr_script(out_key), witness=[schnorr_like(902, 2), tapscript, control]
    )
    no_checksig = vin(
        PREV, 3, p2tr_script(out_key), witness=[bytes(64), push(b"x") + b"\x75", control]
    )
    facts = extract_transaction(tx("f", [key_path, annexed, script_path, no_checksig], []), 1)
    assert [s.input_type for s in facts.signatures] == ["p2tr-key", "p2tr-key", "p2tr-script"]
    assert facts.signatures[0].pubkey == out_key
    assert facts.signatures[1].signature.sighash == 0x01
    assert facts.signatures[2].pubkey == leaf_key


def test_tapscript_signatures_are_attributed_by_stack_position():
    """Key i of a chain or a CHECKSIGADD policy checks the i-th item from the top."""
    out_key = xonly(40)
    k1, k2, k3 = xonly(61), xonly(62), xonly(63)
    control = b"\xc0" + bytes(32)
    # An inscription: one key check, then an envelope that checks nothing.
    envelope = push(k1) + b"\xac" + b"\x00\x63" + push(b"ord") + push(b"x" * 80) + b"\x68"
    inscription = vin(
        PREV, 0, p2tr_script(out_key), witness=[schnorr_like(910, 1), envelope, control]
    )
    # A 2-of-2 chain with a timelock: the top item is k1's signature.
    chain = push(k1) + b"\xad" + push(k2) + b"\xac" + b"\x52\xb2"
    chained = vin(
        PREV,
        1,
        p2tr_script(out_key),
        witness=[schnorr_like(912, 2), schnorr_like(911, 2), chain, control],
    )
    # 2-of-3 CHECKSIGADD where k2 did not sign.
    policy = push(k1) + b"\xac" + push(k2) + b"\xba" + push(k3) + b"\xba" + b"\x52\x9c"
    added = vin(
        PREV,
        2,
        p2tr_script(out_key),
        witness=[schnorr_like(915, 3), b"", schnorr_like(913, 3), policy, control],
    )
    # A second check hidden after the envelope: not attributed by position.
    tricky = push(k1) + b"\xac" + b"\x75" + push(k2) + b"\xac"
    ambiguous = vin(PREV, 3, p2tr_script(out_key), witness=[schnorr_like(916, 4), tricky, control])
    facts = extract_transaction(tx("tap", [inscription, chained, added, ambiguous], []), 1)
    by_nonce = {s.signature.nonce: s.pubkey for s in facts.signatures}
    assert by_nonce[xonly(910)] == k1
    assert by_nonce[xonly(911)] == k1 and by_nonce[xonly(912)] == k2
    assert by_nonce[xonly(913)] == k1 and by_nonce[xonly(915)] == k3
    assert by_nonce[xonly(916)] is None
    assert facts.multisig == {("tapscript", 2, 2, False, False, False): 1} | {
        ("tapscript", 2, 3, False, False, False): 1
    }


def test_sighash_single_bug_flag():
    pk = pubkey(50)
    h = h160_stub(pk)
    good = vin(PREV, 0, p2pkh_script(h), push(ecdsa_sign(50, 1, 60, sighash=3)) + push(pk))
    bad = vin(PREV, 1, p2pkh_script(h), push(ecdsa_sign(50, 1, 61, sighash=3)) + push(pk))
    seg = vin(PREV, 2, p2wpkh_script(h), witness=[ecdsa_sign(50, 1, 62, sighash=3), pk])
    facts = extract_transaction(tx("g", [good, bad, seg], [vout(0, p2wpkh_script(h), "1")]), 1)
    assert [s.sighash_single_bug for s in facts.signatures] == [False, True, False]


def test_outputs_and_coinbase():
    pk = pubkey(60)
    cb = coinbase(
        "cb",
        [
            vout(0, p2pk_script(pk), "50"),
            vout(1, p2tr_script(xonly(61)), "0.00000546"),
            vout(2, p2sh_script(bytes(20)), "1"),
            vout(3, b"\x6a\x00", "0"),
        ],
    )
    facts = extract_transaction(cb, 0)
    assert facts.signatures == [] and facts.spends == []
    assert [(o.cls, o.value_sats) for o in facts.outputs] == [
        (OutputClass.P2PK, 5_000_000_000),
        (OutputClass.P2TR, 546),
        (OutputClass.P2SH, 100_000_000),
    ]


def test_btc_to_sats_is_exact():
    assert btc_to_sats("0.1") == 10_000_000
    assert btc_to_sats(0.1) == 10_000_000
    assert btc_to_sats("20999999.97690000") == 2_099_999_997_690_000


def test_missing_prevout_fails_loudly():
    import pytest

    from bho.extract import MissingPrevoutError

    broken = vin(PREV, 0, p2pkh_script(bytes(20)), b"")
    del broken["prevout"]
    with pytest.raises(MissingPrevoutError, match="unpruned"):
        extract_transaction(tx("m", [broken], []), 5)


def test_script_hash_reveals():
    keys = [pubkey(1), pubkey(2)]
    redeem_ms = multisig_script(1, keys)
    sh_ms = bytes([1]) * 20
    sh_lock = bytes([2]) * 20
    sh_wpkh = bytes([3]) * 20
    wsh = bytes([4]) * 32
    hashlock = b"\xa8" + push(bytes(32)) + b"\x87"
    pk = pubkey(9)
    inputs = [
        vin(PREV, 0, p2sh_script(sh_ms), b"\x00" + push(ecdsa_sign(1, 1, 3)) + push(redeem_ms)),
        vin(PREV, 1, p2sh_script(sh_lock), push(b"preimage") + push(hashlock)),
        vin(
            PREV,
            2,
            p2sh_script(sh_wpkh),
            push(p2wpkh_script(h160_stub(pk))),
            witness=[ecdsa_sign(9, 1, 4), pk],
        ),
        vin(PREV, 3, p2wsh_script(wsh), witness=[b"", ecdsa_sign(1, 2, 5), redeem_ms]),
    ]
    facts = extract_transaction(tx("r", inputs, []), 1)
    derived_keys: set[bytes] = set()
    derived_scripts: set[bytes] = set()
    for key in (*keys, pk):
        k, s = forms(key)
        derived_keys |= k
        derived_scripts |= s
    assert set(facts.revealed_script_hashes) == {sh_ms, sh_wpkh, wsh} | derived_scripts
    assert set(facts.revealed_key_hashes) == {h160_stub(pk)} | derived_keys
    # The hash lock reveals no key, so its script hash stays protected.
    assert sh_lock not in facts.revealed_script_hashes


def test_genesis_outputs_are_not_tracked():
    from bho.extract import extract_block

    cb = coinbase("genesis", [vout(0, p2pk_script(pubkey(60)), "50")])
    genesis = {"hash": "aa" * 32, "height": 0, "time": 1_231_006_505, "tx": [cb]}
    assert extract_block(genesis).outputs == []
    assert extract_block(genesis).transactions == 1
    later = {**genesis, "previousblockhash": "bb" * 32}
    assert len(extract_block(later).outputs) == 1


def test_unchecked_taproot_spends_cannot_forge_findings():
    """Nothing checks the stack when the leaf version is unknown or OP_SUCCESS is present."""
    out_key, victim = xonly(40), xonly(61)
    check = push(victim) + b"\xac"
    cases = {
        "unknown leaf version": (check, b"\xc2" + bytes(32)),
        "OP_SUCCESS": (check + b"\x50", b"\xc0" + bytes(32)),
    }
    for name, (script, control) in cases.items():
        spends = [
            vin(PREV, i, p2tr_script(out_key), witness=[schnorr_like(950, i + 1), script, control])
            for i in range(2)
        ]
        assert extract_transaction(tx("f", spends, []), 1).signatures == [], name
    # The parity bit of the control byte is not part of the version.
    odd = vin(
        PREV, 0, p2tr_script(out_key), witness=[schnorr_like(950, 1), check, b"\xc1" + bytes(32)]
    )
    assert extract_transaction(tx("f", [odd], []), 1).signatures[0].pubkey == victim
