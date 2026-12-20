"""Property-based tests: parsers must never crash on arbitrary chain data.

A full history scan runs for days over every script ever mined, including
deliberately malformed ones. Any exception other than the documented
MissingPrevoutError would stop the scan, so the parsers are fuzzed here.
"""

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bho import curve
from bho import script as sc
from bho.extract import extract_transaction
from bho.sig import SECP256K1_N, parse_ecdsa, parse_schnorr
from bho.store import block_rows

FUZZ = settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
raw = st.binary(max_size=120)


@FUZZ
@given(raw)
def test_script_functions_never_raise(data):
    ops = sc.decode(data)
    if ops is not None:
        for op in ops:
            assert op.data is None or isinstance(op.data, bytes)
    sc.pushes(data)
    sc.has_checksig(data)
    sc.count_checksig(data)
    sc.single_key_tapscript(data)
    assert all(len(k) == 32 for k in sc.tapscript_key_chain(data))
    sc.single_key_witness_script(data)
    sc.witness_program(data)
    assert sc.special_output(data) in (
        None,
        "anchor",
        "p2mr_format",
        "witness_future",
        "witness_v0_invalid",
    )
    policy = sc.multisig_policy(data)
    if policy is not None:
        assert 1 <= policy.required <= len(policy.keys)
    assert isinstance(sc.classify(data).cls, sc.OutputClass)


@FUZZ
@given(raw)
def test_signature_parsers_return_valid_ranges_or_none(data):
    for sig in (parse_ecdsa(data), parse_ecdsa(data, strict_only=True), parse_schnorr(data)):
        if sig is None:
            continue
        assert len(sig.nonce) == 32
        assert 0 <= sig.s < SECP256K1_N
        assert 0 <= sig.s_normalized <= SECP256K1_N // 2


@FUZZ
@given(st.binary(min_size=0, max_size=70))
def test_curve_checks_never_raise(data):
    curve.is_valid_pubkey(data)
    x = curve.key_x(data)
    if x is not None:
        curve.trivial_label(x)


hex_items = st.lists(raw.map(bytes.hex), max_size=5)


@st.composite
def transactions(draw):
    vins = []
    for _ in range(draw(st.integers(min_value=0, max_value=3))):
        vin = {
            "txid": "11" * 32,
            "vout": draw(st.integers(min_value=0, max_value=5)),
            "scriptSig": {"hex": draw(raw).hex()},
            "prevout": {"value": 0.1, "scriptPubKey": {"hex": draw(raw).hex()}},
        }
        if draw(st.booleans()):
            vin["txinwitness"] = draw(hex_items)
        vins.append(vin)
    vouts = [
        {"n": n, "value": 0.01, "scriptPubKey": {"hex": draw(raw).hex()}}
        for n in range(draw(st.integers(min_value=0, max_value=3)))
    ]
    return {"txid": "22" * 32, "vin": vins, "vout": vouts}


@FUZZ
@given(transactions())
def test_extraction_never_raises_on_arbitrary_scripts(tx):
    facts = extract_transaction(tx, 100)
    rows = block_rows(100, "00" * 32, 1_700_000_000, facts)
    assert facts.inputs == len(tx["vin"])
    assert sum(c[0] for c in facts.coverage.values()) == facts.inputs
    assert all(c[1] <= c[0] for c in facts.coverage.values())
    assert len(rows.signatures) == len(facts.signatures)


SEED_SIG = bytes.fromhex(
    "3044022057a1b3f1a8a3f7ae0e06d3c9a8cb0c7e8b4dbcfc2e8b1aa38c1c2c9c4a3f1e0a"
    "02201b7e2d1d2b9b5f2f6c2e7a6b0a1d3c4e5f60718293a4b5c6d7e8f90a1b2c3d01"
)


@FUZZ
@given(
    st.lists(st.tuples(st.integers(0, len(SEED_SIG) - 1), st.integers(0, 255)), max_size=4),
    st.integers(min_value=0, max_value=len(SEED_SIG)),
)
def test_mutated_der_signatures(mutations, cut):
    data = bytearray(SEED_SIG)
    for position, value in mutations:
        data[position] = value
    for candidate in (bytes(data), bytes(data[:cut])):
        sig = parse_ecdsa(candidate)
        if sig is not None:
            assert 1 <= int.from_bytes(sig.nonce, "big") < SECP256K1_N


TEMPLATES = [
    "76a914" + "ab" * 20 + "88ac",  # P2PKH
    "0014" + "ab" * 20,  # P2WPKH
    "a914" + "ab" * 20 + "87",  # P2SH
    "0020" + "ab" * 32,  # P2WSH
    "5120" + "ab" * 32,  # P2TR
    "21" + "02" + "ab" * 32 + "ac",  # P2PK
    "5121" + "02" + "ab" * 32 + "51ae",  # 1-of-1 bare multisig
    "51024e73",  # P2A anchor
    "5220" + "ab" * 32,  # witness version 2
    "0015" + "ab" * 21,  # invalid witness version 0 program
]
TAPSCRIPT_MULTISIG = (
    b"\x20" + b"\xab" * 32 + b"\xac" + b"\x20" + b"\xcd" * 32 + b"\xba" + b"\x52\x9c"
)
items = st.one_of(
    raw,
    st.just(SEED_SIG),
    st.binary(min_size=64, max_size=65),
    st.binary(min_size=33, max_size=33).map(lambda b: b"\x02" + b[1:]),
    st.just(TAPSCRIPT_MULTISIG),
    st.binary(min_size=32, max_size=32).map(lambda b: b"\xc0" + b),
    st.just(b"\x50"),  # an annex
)


@st.composite
def template_spends(draw):
    vins = []
    for _ in range(draw(st.integers(min_value=1, max_value=3))):
        pushes = draw(st.lists(items, max_size=4))
        script_sig = b"".join(
            (bytes([len(p)]) if len(p) < 0x4C else b"\x4c" + bytes([len(p)])) + p for p in pushes
        )
        vins.append(
            {
                "txid": "33" * 32,
                "vout": 0,
                "scriptSig": {"hex": script_sig.hex()},
                "txinwitness": [p.hex() for p in draw(st.lists(items, max_size=4))],
                "prevout": {"value": 1, "scriptPubKey": {"hex": draw(st.sampled_from(TEMPLATES))}},
            }
        )
    return {"txid": "44" * 32, "vin": vins, "vout": []}


@FUZZ
@given(template_spends())
def test_extraction_on_standard_templates_with_arbitrary_witnesses(tx):
    facts = extract_transaction(tx, 7)
    block_rows(7, "00" * 32, 1_700_000_000, facts)
    assert facts.inputs == len(tx["vin"])
