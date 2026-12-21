"""Signature attribution by running a tapscript over its stack."""

from chainkit import FakeNode, coinbase, p2tr_script, push, schnorr_like, tx, txid, vin, vout, xonly
from hypothesis import given, settings
from hypothesis import strategies as st

from bho.extract import extract_transaction
from bho.hygiene import MIN_SHAPE_INPUTS
from bho.report import build_report, render_markdown
from bho.scanner import plan_scan, run_scan
from bho.store import Store
from bho.tapstack import script_shape, signature_checks

K1, K2, K3 = xonly(71), xonly(72), xonly(73)
S1, S2, S3 = schnorr_like(801, 1), schnorr_like(802, 2), schnorr_like(803, 3, 0x81)
CHECKSIG, CHECKSIGVERIFY, CHECKSIGADD = b"\xac", b"\xad", b"\xba"
IF, ELSE, ENDIF = b"\x63", b"\x67", b"\x68"
PREIMAGE = bytes(range(32))
CONTROL = b"\xc0" + bytes(32)
PREV = txid("prev-tapstack")


def test_single_key():
    assert signature_checks(push(K1) + CHECKSIG, [S1]) == [(S1, K1)]


def test_hash_lock_before_the_key():
    # The claim leaf of a submarine swap: size check, hash lock, then the key.
    script = (
        b"\x82" + push(b"\x20") + b"\x88" + b"\xa9" + push(bytes(20)) + b"\x88" + push(K1)
    ) + CHECKSIG
    assert signature_checks(script, [S1, PREIMAGE]) == [(S1, K1)]


def test_timelock_before_the_key():
    script = push(b"\x10\x27\x00") + b"\xb1\x75" + push(K1) + CHECKSIG
    assert signature_checks(script, [S1]) == [(S1, K1)]


def test_key_then_checksigadd_policy():
    # A staking style leaf: one key that must sign, then 2 of 2 more.
    script = push(K1) + CHECKSIGVERIFY + push(K2) + CHECKSIG + push(K3) + CHECKSIGADD + b"\x52\x9c"
    assert signature_checks(script, [S3, S2, S1]) == [(S1, K1), (S2, K2), (S3, K3)]
    # A key that did not sign leaves an empty item and no check.
    assert signature_checks(script, [S3, b"", S1]) == [(S1, K1), (S3, K3)]


def test_branches_follow_the_witness():
    script = IF + push(K1) + CHECKSIG + ELSE + push(K2) + CHECKSIG + ENDIF
    assert signature_checks(script, [S1, b"\x01"]) == [(S1, K1)]
    assert signature_checks(script, [S2, b""]) == [(S2, K2)]
    # BIP342 accepts only an empty or 0x01 argument for IF.
    assert signature_checks(script, [S2, b"\x02"]) is None


def test_key_from_the_witness():
    assert signature_checks(CHECKSIG, [S1, K2]) == [(S1, K2)]


def test_check_after_other_checks_and_stack_moves():
    script = push(K1) + CHECKSIG + b"\x75" + push(K2) + CHECKSIG
    assert signature_checks(script, [S2, S1]) == [(S1, K1), (S2, K2)]
    swapped = b"\x7c" + push(K1) + CHECKSIGVERIFY + push(K2) + CHECKSIG
    assert signature_checks(swapped, [S1, S2]) == [(S1, K1), (S2, K2)]


def test_unfollowable_runs_give_up():
    # A branch on a hash comparison, an OP_SUCCESS, a disabled opcode, a short stack.
    on_hash = b"\xa8" + push(bytes(32)) + b"\x87" + IF + push(K1) + CHECKSIG + ENDIF
    assert signature_checks(on_hash, [S1, PREIMAGE]) is None
    assert signature_checks(b"\x50" + push(K1) + CHECKSIG, [S1]) is None
    assert signature_checks(b"\x51" + push(K1) + b"\x51\xae", [b"", S1]) is None
    assert signature_checks(push(K1) + CHECKSIG + push(K2) + CHECKSIG, [S1]) is None
    assert signature_checks(IF + push(K1) + CHECKSIG, [S1, b"\x01"]) is None
    assert signature_checks(b"\x4c", []) is None


@settings(max_examples=300, deadline=None)
@given(script=st.binary(max_size=80), stack=st.lists(st.binary(max_size=70), max_size=8))
def test_never_raises(script, stack):
    checks = signature_checks(script, stack)
    assert checks is None or all(sig and key for sig, key in checks)
    assert isinstance(script_shape(script), str)


def test_shape_has_no_data():
    envelope = (
        (push(K1) + CHECKSIG + b"\x00" + IF + push(b"ord") + b"\x51" + push(b"text/plain"))
        + b"\x00"
        + push(b"x" * 70)
        + push(b"y" * 70)
        + ENDIF
    )
    shape = script_shape(envelope)
    assert shape == "<32> CHECKSIG 0 IF <data> 1 <data> 0 <data...> ENDIF"
    assert K1.hex() not in shape
    assert len(script_shape(push(b"z") * 500 + push(K1) * 100)) <= 240


def test_extraction_attributes_and_counts_shapes():
    hash_lock = b"\xa9" + push(bytes(20)) + b"\x88" + push(K1) + CHECKSIG
    on_hash = b"\xa8" + push(bytes(32)) + b"\x87" + IF + push(K2) + CHECKSIG + ENDIF
    witness_key = CHECKSIG
    inputs = [
        vin(PREV, 0, p2tr_script(xonly(70)), witness=[S1, PREIMAGE, hash_lock, CONTROL]),
        vin(PREV, 1, p2tr_script(xonly(70)), witness=[S2, PREIMAGE, on_hash, CONTROL]),
        vin(PREV, 2, p2tr_script(xonly(70)), witness=[S3, K3, witness_key, CONTROL]),
    ]
    facts = extract_transaction(tx("tapstack", inputs, []), 1)
    by_nonce = {s.signature.nonce: s.pubkey for s in facts.signatures}
    assert by_nonce[xonly(801)] == K1
    assert by_nonce[xonly(802)] is None
    assert by_nonce[xonly(803)] == K3
    assert facts.script_shapes == {"SHA256 <32> EQUAL IF <32> CHECKSIG ENDIF": [1, 1]}
    # A key that only the witness carried is now public too.
    from bho.keyforms import exposed_hashes

    assert {h for kind, h, _ in exposed_hashes(K3) if kind == "key"} <= set(
        facts.revealed_key_hashes
    )


ON_HASH = b"\xa8" + push(bytes(32)) + b"\x87" + IF + push(K2) + CHECKSIG + ENDIF
ON_HASH160 = b"\xa9" + push(bytes(20)) + b"\x87" + IF + push(K3) + CHECKSIG + ENDIF


def chain() -> FakeNode:
    """Tapscript spends: one attributed by running the script, eleven that branch on a
    hash comparison (one shape), and one with a shape of its own."""
    count = MIN_SHAPE_INPUTS + 2
    funding = coinbase(
        "tapstack-fund", [vout(i, p2tr_script(xonly(70)), "1") for i in range(count)]
    )
    lock = b"\xa9" + push(bytes(20)) + b"\x88" + push(K1) + CHECKSIG
    prev = funding["txid"]

    def spend(i, witness):
        return vin(prev, i, p2tr_script(xonly(70)), witness=[*witness, CONTROL], value="1")

    inputs = [spend(0, [S1, PREIMAGE, lock])]
    inputs += [spend(i, [schnorr_like(900 + i, i), PREIMAGE, ON_HASH]) for i in range(1, count - 1)]
    inputs.append(spend(count - 1, [schnorr_like(990, 9), PREIMAGE, ON_HASH160]))
    return FakeNode([[funding], [coinbase("tapstack-c1", []), tx("tapstack-spend", inputs, [])]])


def test_report_lists_shapes_without_data(tmp_path):
    node = chain()
    with Store(tmp_path / "t.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        report = build_report(store)
    sh = report["statistics"]["unattributed_tapscript"]
    assert sh["tapscript_signatures"] == MIN_SHAPE_INPUTS + 2
    assert sh["unattributed_signatures"] == MIN_SHAPE_INPUTS + 1
    assert [(r["shape"], r["inputs"]) for r in sh["by_shape"]] == [
        ("SHA256 <32> EQUAL IF <32> CHECKSIG ENDIF", MIN_SHAPE_INPUTS)
    ]
    # A shape seen in fewer inputs than the threshold is merged.
    assert sh["other_shapes"] == {"inputs": 1, "signatures": 1}
    text = render_markdown(report)
    assert "## Tapscript signatures without a key" in text
    assert K2.hex() not in text and "HASH160" not in text
