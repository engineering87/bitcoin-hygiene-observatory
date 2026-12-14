from chainkit import (
    N,
    ecdsa_sign,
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
    xonly,
)

from bho import script as sc
from bho.script import OutputClass
from bho.sig import parse_ecdsa, parse_schnorr

H20 = bytes(range(20))
H32 = bytes(range(32))


def test_classify_templates():
    pk = pubkey(7)
    assert sc.classify(p2pkh_script(H20)) == sc.Classified(OutputClass.P2PKH, H20)
    assert sc.classify(p2wpkh_script(H20)) == sc.Classified(OutputClass.P2WPKH, H20)
    assert sc.classify(p2sh_script(H20)) == sc.Classified(OutputClass.P2SH, H20)
    assert sc.classify(p2wsh_script(H32)) == sc.Classified(OutputClass.P2WSH, H32)
    assert sc.classify(p2tr_script(H32)) == sc.Classified(OutputClass.P2TR, H32)
    assert sc.classify(p2pk_script(pk)) == sc.Classified(OutputClass.P2PK, pk)
    assert sc.classify(p2pk_script(pubkey(7, compressed=False))).cls is OutputClass.P2PK
    ms = sc.classify(multisig_script(2, [pubkey(1), pubkey(2), pubkey(3)]))
    assert ms.cls is OutputClass.P2MS and len(ms.pubkeys) == 3
    assert sc.classify(b"\x6a\x04test").cls is OutputClass.NULLDATA
    assert sc.classify(b"\x51").cls is OutputClass.OTHER


def test_decode_pushdata_and_truncation():
    data = bytes(80)
    assert sc.pushes(push(data)) == [data]
    assert sc.pushes(b"\x4d\x02\x00ab") == [b"ab"]
    assert sc.decode(b"\x05ab") is None
    assert sc.pushes(b"\x76") is None


def test_checksig_detection():
    assert sc.has_checksig(p2pk_script(pubkey(3)))
    assert not sc.has_checksig(push(b"\xac"))
    assert sc.count_checksig(push(xonly(3)) + b"\xac" + push(xonly(4)) + b"\xba") == 2


def test_parse_strict_ecdsa():
    sig = ecdsa_sign(11, 12345, 777)
    parsed = parse_ecdsa(sig, strict_only=True)
    assert parsed is not None
    assert parsed.strict_der and not parsed.high_s
    assert parsed.sighash == 1
    assert len(parsed.nonce) == 32


def test_high_s_and_normalization():
    low = parse_ecdsa(ecdsa_sign(11, 999, 4242, low_s=True))
    high = parse_ecdsa(ecdsa_sign(11, 999, 4242, low_s=False))
    assert high.high_s and not low.high_s
    assert low.s + high.s == N
    assert low.s_normalized == high.s_normalized
    assert low.nonce == high.nonce


def test_non_strict_der_is_lax_only():
    sig = ecdsa_sign(5, 1, 99)
    body = sig[:-1]
    r_len = body[3]
    r = body[4 : 4 + r_len]
    rest = body[4 + r_len :]
    padded_r = b"\x02" + bytes([len(r) + 1]) + b"\x00" + r  # non-minimal padding
    inner = padded_r + rest
    weird = b"\x30" + bytes([len(inner)]) + inner + sig[-1:]
    lax = parse_ecdsa(weird)
    assert lax is not None and not lax.strict_der
    assert lax.nonce == parse_ecdsa(sig).nonce
    assert parse_ecdsa(weird, strict_only=True) is None


def test_ecdsa_rejects_garbage_and_out_of_range():
    assert parse_ecdsa(b"\x01" * 20) is None
    zero_r = b"\x30\x06\x02\x01\x00\x02\x01\x01\x01"
    assert parse_ecdsa(zero_r) is None


def test_schnorr_parsing():
    sig64 = schnorr_like(31337, 5)
    sig65 = schnorr_like(31337, 5, sighash=0x83)
    a = parse_schnorr(sig64)
    b = parse_schnorr(sig65)
    assert a.sighash == 0 and b.sighash == 0x83
    assert a.nonce == b.nonce == xonly(31337)
    assert parse_schnorr(schnorr_like(31337, 5, sighash=0x00)) is None
    assert parse_schnorr(bytes(64)) is None
    assert parse_schnorr(bytes(63)) is None


def test_cross_scheme_nonce_matches():
    k = 123456789
    ecdsa = parse_ecdsa(ecdsa_sign(9, 1, k))
    schnorr = parse_schnorr(schnorr_like(k, 1))
    assert ecdsa.nonce == schnorr.nonce
