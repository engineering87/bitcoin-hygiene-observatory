"""Invariants on real mainnet blocks captured with scripts/capture_fixtures.py.

Skipped when no fixture is present. Capture them from your own node and commit
the files under tests/fixtures/mainnet/.
"""

import gzip
import json
from pathlib import Path

import pytest

from bho import script as sc
from bho.extract import extract_block
from bho.script import OutputClass
from bho.store import block_rows

FIXTURES = sorted((Path(__file__).parent / "fixtures" / "mainnet").glob("block-*.json.gz"))
FIRST_PERSON_TO_PERSON_TX = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"

pytestmark = pytest.mark.skipif(not FIXTURES, reason="no mainnet fixtures captured")


def _load(path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return json.load(handle)


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.name)
def test_extraction_invariants_on_real_blocks(path):
    block = _load(path)
    facts = extract_block(block)
    rows = block_rows(int(block["height"]), block["hash"], int(block["time"]), facts)
    assert facts.transactions == len(block["tx"])
    assert sum(c[0] for c in facts.coverage.values()) == facts.inputs
    assert len(rows.signatures) == len(facts.signatures)
    # Every key spend of a standard single key template must yield a signature.
    for cls in ("p2pk", "p2pkh", "p2wpkh"):
        if cls in facts.coverage:
            inputs, signed, _ = facts.coverage[cls]
            assert signed == inputs, (cls, inputs, signed)


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.name)
def test_taproot_key_path_spends_are_signed(path):
    block = _load(path)
    for tx in block["tx"]:
        for vin in tx["vin"]:
            prevout = vin.get("prevout")
            if not prevout:
                continue
            cls = sc.classify(bytes.fromhex(prevout["scriptPubKey"]["hex"])).cls
            witness = vin.get("txinwitness", [])
            if cls is OutputClass.P2TR and len(witness) == 1:
                facts = extract_block({**block, "tx": [tx]})
                assert any(s.input_type == "p2tr-key" for s in facts.signatures)


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.name)
def test_tapscript_signatures_without_a_key_are_counted_by_shape(path):
    block = _load(path)
    facts = extract_block(block)
    missing = sum(1 for s in facts.signatures if s.input_type == "p2tr-script" and s.pubkey is None)
    assert missing == sum(sigs for _, sigs in facts.script_shapes.values())
    # Shapes never carry script data: only names, numbers, and push sizes.
    for shape in facts.script_shapes:
        assert all(len(token) < 20 for token in shape.split()), shape


def test_first_person_to_person_transaction():
    path = next((p for p in FIXTURES if p.name == "block-170.json.gz"), None)
    if path is None:
        pytest.skip("block 170 fixture not captured")
    block = _load(path)
    tx = next(t for t in block["tx"] if t["txid"] == FIRST_PERSON_TO_PERSON_TX)
    facts = extract_block({**block, "tx": [tx]})
    assert len(facts.signatures) == 1
    sig = facts.signatures[0]
    assert sig.input_type == "p2pk"
    prev_key = sc.classify(bytes.fromhex(tx["vin"][0]["prevout"]["scriptPubKey"]["hex"])).key
    assert sig.pubkey == prev_key
