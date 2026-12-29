"""Extraction of signature and output facts from decoded transactions.

Input is the JSON shape returned by Bitcoin Core ``getblock <hash> 3``,
where every non-coinbase input carries its ``prevout``. The extractor turns
each transaction into plain records that the store can persist.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from . import curve, keyforms, tapstack
from . import script as sc
from .script import OutputClass
from .sig import SIGHASH_SINGLE, Signature, parse_ecdsa, parse_schnorr

# Output classes whose key, key hash, or script hash is recorded for the
# exposure census. Unspent rows only: rows are deleted when spent.
TRACKED_OUTPUTS = frozenset(
    {
        OutputClass.P2PK,
        OutputClass.P2MS,
        OutputClass.P2TR,
        OutputClass.P2PKH,
        OutputClass.P2WPKH,
        OutputClass.P2SH,
        OutputClass.P2WSH,
    }
)


class MissingPrevoutError(ValueError):
    """A non-coinbase input has no prevout (pruned node or old Core)."""


@dataclass(frozen=True)
class SigRecord:
    txid: bytes
    tx_index: int
    vin: int
    sig_index: int
    height: int
    input_type: str
    signature: Signature
    pubkey: bytes | None
    legacy: bool
    sighash_single_bug: bool
    trivial_nonce: str | None = None
    trivial_key: str | None = None


@dataclass(frozen=True)
class OutputRecord:
    txid: bytes
    n: int
    height: int
    value_sats: int
    cls: OutputClass
    key: bytes | None
    invalid_key: bool = False
    trivial_key: str | None = None
    coinbase: bool = False


@dataclass
class TxFacts:
    signatures: list[SigRecord] = field(default_factory=list)
    outputs: list[OutputRecord] = field(default_factory=list)
    spends: list[tuple[bytes, int]] = field(default_factory=list)
    revealed_key_hashes: list[bytes] = field(default_factory=list)
    revealed_script_hashes: list[bytes] = field(default_factory=list)
    # Revealed key or script hash -> the single public key behind it, when the
    # spend shows one (P2PKH, P2WPKH, P2SH-P2WPKH, P2SH-P2PK).
    hash_keys: dict[bytes, bytes] = field(default_factory=dict)
    transactions: int = 0
    inputs: int = 0
    # prevout class -> [inputs, inputs with an extracted signature, value spent]
    coverage: dict[str, list[int]] = field(default_factory=dict)
    # (context, m, n, uncompressed, duplicate, invalid) -> occurrences
    multisig: dict[tuple[str, int, int, int, int, int], int] = field(default_factory=dict)
    # Anchors, future witness versions, invalid v0 programs (script.special_output)
    special_created: list[tuple[bytes, int, str, int]] = field(default_factory=list)
    special_spent: list[tuple[bytes, int]] = field(default_factory=list)
    # Tapscript shape (tapstack.script_shape) -> [inputs, signatures] for
    # signatures that could not be tied to a key.
    script_shapes: dict[str, list[int]] = field(default_factory=dict)

    def count_shape(self, tapscript: bytes, signatures: int) -> None:
        entry = self.script_shapes.setdefault(tapstack.script_shape(tapscript), [0, 0])
        entry[0] += 1
        entry[1] += signatures

    def count_input(self, cls: str, signed: bool, value_sats: int = 0) -> None:
        entry = self.coverage.setdefault(cls, [0, 0, 0])
        entry[0] += 1
        entry[1] += int(signed)
        entry[2] += value_sats

    def merge(self, other: TxFacts) -> None:
        self.signatures.extend(other.signatures)
        self.outputs.extend(other.outputs)
        self.spends.extend(other.spends)
        self.revealed_key_hashes.extend(other.revealed_key_hashes)
        self.revealed_script_hashes.extend(other.revealed_script_hashes)
        self.hash_keys.update(other.hash_keys)
        for key, n in other.multisig.items():
            self.multisig[key] = self.multisig.get(key, 0) + n
        self.special_created.extend(other.special_created)
        self.special_spent.extend(other.special_spent)
        for shape, (inputs, sigs) in other.script_shapes.items():
            entry = self.script_shapes.setdefault(shape, [0, 0])
            entry[0] += inputs
            entry[1] += sigs
        self.transactions += other.transactions
        self.inputs += other.inputs
        for cls, (n, signed, value) in other.coverage.items():
            entry = self.coverage.setdefault(cls, [0, 0, 0])
            entry[0] += n
            entry[1] += signed
            entry[2] += value


def btc_to_sats(value: Any) -> int:
    """Convert a Core JSON amount to satoshis without float rounding."""
    amount = value if isinstance(value, Decimal) else Decimal(str(value))
    return int((amount * 100_000_000).to_integral_value())


def _hex(value: str | None) -> bytes:
    return bytes.fromhex(value) if value else b""


def _strip_annex(witness: list[bytes]) -> list[bytes]:
    if len(witness) >= 2 and witness[-1][:1] == b"\x50":
        return witness[:-1]
    return witness


MULTISIG_CONTEXTS = ("bare", "p2sh", "p2wsh", "tapscript")


def record_multisig(tx: TxFacts, context: str, policy: sc.Multisig) -> None:
    """Count one multisig policy with its key hygiene, by where it was seen.

    ``duplicate`` compares keys by x coordinate, so one key pushed compressed
    and uncompressed counts as a duplicate. Only flags and sizes are kept.
    """
    xs = [curve.key_x(k) for k in policy.keys]
    key = (
        context,
        policy.required,
        len(policy.keys),
        int(any(len(k) == 65 for k in policy.keys)),
        int(len({x for x in xs if x is not None}) < len(xs)),
        int(not all(curve.is_valid_pubkey(k) for k in policy.keys)),
    )
    tx.multisig[key] = tx.multisig.get(key, 0) + 1


def _reveals_keys(script: bytes) -> bool:
    """Return ``True`` if a redeem or witness script contains a public key."""
    return bool(_script_keys(script))


def _script_keys(script: bytes, xonly: bool = False) -> list[bytes]:
    """Public keys pushed by a revealed script (32 byte x-only keys in tapscript)."""
    ops = sc.decode(script)
    if ops is None:
        return []
    if xonly:
        return [op.data for op in ops if op.data is not None and len(op.data) == 32]
    return [op.data for op in ops if op.data is not None and sc.is_pubkey(op.data)]


def known_key(tx: TxFacts, key: bytes, checked: bool = False) -> None:
    """Record a public key that is now visible on chain, in every form outputs use.

    ``checked`` means consensus already validated the key (it verified a
    signature); keys read from outputs or scripts are checked here, since
    a script may carry pushes that are not points.
    """
    if not checked and not keyforms.is_public_point(key):
        return
    for kind, h, sec in keyforms.exposed_hashes(key):
        target = tx.revealed_key_hashes if kind == "key" else tx.revealed_script_hashes
        target.append(h)
        tx.hash_keys.setdefault(h, sec)


class _Collector:
    """Accumulates signatures for one input."""

    def __init__(
        self, tx: TxFacts, txid: bytes, tx_index: int, vin: int, height: int, n_outputs: int
    ):
        self.tx = tx
        self.txid = txid
        self.tx_index = tx_index
        self.vin = vin
        self.height = height
        self.n_outputs = n_outputs
        self.index = 0

    def add(
        self, signature: Signature | None, pubkey: bytes | None, input_type: str, legacy: bool
    ) -> int:
        """Record one signature; return 1 if it parsed and was recorded, else 0."""
        if signature is None:
            return 0
        bug = (
            signature.scheme == "ecdsa"
            and legacy
            and signature.base_sighash == SIGHASH_SINGLE
            and self.vin >= self.n_outputs
        )
        x = curve.key_x(pubkey) if pubkey is not None else None
        self.tx.signatures.append(
            SigRecord(
                txid=self.txid,
                tx_index=self.tx_index,
                vin=self.vin,
                sig_index=self.index,
                height=self.height,
                input_type=input_type,
                signature=signature,
                pubkey=pubkey,
                legacy=legacy,
                sighash_single_bug=bug,
                trivial_nonce=curve.trivial_label(signature.nonce),
                trivial_key=curve.trivial_label(x) if x is not None else None,
            )
        )
        self.index += 1
        return 1

    def scan_ecdsa(self, items: list[bytes], input_type: str, legacy: bool) -> None:
        for item in items:
            self.add(parse_ecdsa(item, strict_only=True), None, input_type, legacy)


def _witness_script_input(col: _Collector, witness: list[bytes], input_type: str) -> bool:
    """Extract signatures from a P2WSH style witness. Return ``True`` if keys show."""
    if not witness:
        return False
    witness_script = witness[-1]
    reveals = _reveals_keys(witness_script)
    policy = sc.multisig_policy(witness_script)
    if policy is not None and len(policy.keys[0]) != 32:
        record_multisig(col.tx, "p2wsh", policy)
    if not sc.has_checksig(witness_script):
        return reveals
    single = sc.single_key_witness_script(witness_script)
    if single is not None and len(witness) == 2:
        col.add(parse_ecdsa(witness[0]), single, input_type, legacy=False)
        return reveals
    col.scan_ecdsa(witness[:-1], input_type, legacy=False)
    return reveals


TAPSCRIPT_LEAF_VERSION = 0xC0  # BIP342; other leaf versions are not executed


def _taproot_input(col: _Collector, output_key: bytes, witness: list[bytes]) -> None:
    stack = _strip_annex(witness)
    if len(stack) == 1:
        col.add(parse_schnorr(stack[0]), output_key, "p2tr-key", legacy=False)
        return
    if len(stack) < 2:
        return
    tapscript = stack[-2]
    control = stack[-1]
    # A script path spend publishes the internal key and the leaf's keys.
    if len(control) >= 33 and (len(control) - 33) % 32 == 0:
        known_key(col.tx, control[1:33])
        if control[0] & 0xFE != TAPSCRIPT_LEAF_VERSION:
            # Reserved for upgrades: valid without running the script.
            return
    for key in _script_keys(tapscript, xonly=True):
        known_key(col.tx, key)
    policy = sc.multisig_policy(tapscript)
    if policy is not None and len(policy.keys[0]) == 32:
        record_multisig(col.tx, "tapscript", policy)
    budget = sc.count_checksig(tapscript)
    if budget == 0:
        return
    if tapstack.always_succeeds(tapscript):
        # Nobody checked the items on the stack. Reading them as signatures
        # would let anyone forge a nonce reuse under another person's key.
        return
    signers = sc.tapscript_key_chain(tapscript)
    if len(signers) > 1:
        record_multisig(col.tx, "tapscript", sc.Multisig(len(signers), tuple(signers)))
    items = stack[:-2]
    # Running the script over its stack ties each signature to the key that
    # checked it, wherever the check sits in the script.
    checks = tapstack.signature_checks(tapscript, items)
    if checks is not None:
        unattributed = 0
        for sig, key in checks:
            if len(key) == 32:
                # The key verified a signature, so it is a valid point, and it
                # may have come from the witness rather than the script.
                known_key(col.tx, key, checked=True)
                col.add(parse_schnorr(sig), key, "p2tr-script", legacy=False)
            else:
                # A key type BIP342 leaves for future upgrades: not checked.
                unattributed += col.add(parse_schnorr(sig), None, "p2tr-script", legacy=False)
        if unattributed:
            col.tx.count_shape(tapscript, unattributed)
        return
    # The run could not be followed: fall back to position rules. Key i of a
    # CHECKSIG chain or a CHECKSIGADD policy checks the i-th stack item from
    # the top, just below the script; an empty item is a key that did not sign.
    if len(signers) <= 1 and policy is not None and len(policy.keys[0]) == 32:
        signers = list(policy.keys)
    if signers and len(items) >= len(signers):
        for i, key in enumerate(signers):
            item = items[-1 - i]
            if len(item) in (64, 65):
                col.add(parse_schnorr(item), key, "p2tr-script", legacy=False)
        return
    candidates = [item for item in items if len(item) in (64, 65)]
    unattributed = 0
    for item in candidates[:budget]:
        unattributed += col.add(parse_schnorr(item), None, "p2tr-script", legacy=False)
    if unattributed:
        col.tx.count_shape(tapscript, unattributed)


def _input_facts(tx: TxFacts, vin_obj: dict[str, Any], col: _Collector) -> str:
    """Extract one input. Return the class of the spent output."""
    prevout = vin_obj.get("prevout")
    if prevout is None:
        raise MissingPrevoutError(
            f"input {vin_obj.get('txid')}:{vin_obj.get('vout')} at height {col.height} has no "
            "prevout; an unpruned Bitcoin Core node, version 25.0 or later, is required"
        )
    outpoint = (bytes.fromhex(vin_obj["txid"]), int(vin_obj["vout"]))
    tx.spends.append(outpoint)
    prev_script = _hex(prevout["scriptPubKey"].get("hex"))
    if sc.special_output(prev_script) is not None:
        tx.special_spent.append(outpoint)
    script_sig = _hex(vin_obj.get("scriptSig", {}).get("hex"))
    witness = [_hex(w) for w in vin_obj.get("txinwitness", [])]
    prev = sc.classify(prev_script)
    cls = prev.cls.value
    sig_items = sc.pushes(script_sig) if script_sig else []

    if prev.cls is OutputClass.P2PK:
        if sig_items and len(sig_items) == 1:
            col.add(parse_ecdsa(sig_items[0]), prev.key, "p2pk", legacy=True)
        return cls

    if prev.cls is OutputClass.P2PKH:
        if sig_items and len(sig_items) == 2 and sc.is_pubkey(sig_items[1]):
            col.add(parse_ecdsa(sig_items[0]), sig_items[1], "p2pkh", legacy=True)
            if prev.key is not None:
                tx.revealed_key_hashes.append(prev.key)
                tx.hash_keys[prev.key] = sig_items[1]
                known_key(tx, sig_items[1], checked=True)
        return cls

    if prev.cls is OutputClass.P2WPKH:
        if len(witness) == 2 and sc.is_pubkey(witness[1]):
            col.add(parse_ecdsa(witness[0]), witness[1], "p2wpkh", legacy=False)
            if prev.key is not None:
                tx.revealed_key_hashes.append(prev.key)
                tx.hash_keys[prev.key] = witness[1]
                known_key(tx, witness[1], checked=True)
        return cls

    if prev.cls is OutputClass.P2MS:
        if sig_items:
            col.scan_ecdsa(sig_items[1:], "p2ms", legacy=True)
        return cls

    if prev.cls is OutputClass.P2WSH:
        if _witness_script_input(col, witness, "p2wsh") and prev.key is not None:
            tx.revealed_script_hashes.append(prev.key)
            for key in _script_keys(witness[-1]):
                known_key(tx, key)
        return cls

    if prev.cls is OutputClass.P2TR:
        if prev.key is not None:
            _taproot_input(col, prev.key, witness)
        return cls

    if prev.cls is OutputClass.P2SH:
        if not sig_items:
            return cls
        redeem = sig_items[-1]
        inner = sc.classify(redeem)
        if inner.cls is OutputClass.P2WPKH:
            if len(witness) == 2 and sc.is_pubkey(witness[1]):
                col.add(parse_ecdsa(witness[0]), witness[1], "p2sh-p2wpkh", legacy=False)
                if inner.key is not None:
                    tx.revealed_key_hashes.append(inner.key)
                    tx.hash_keys[inner.key] = witness[1]
                if prev.key is not None:
                    tx.revealed_script_hashes.append(prev.key)
                    tx.hash_keys[prev.key] = witness[1]
                known_key(tx, witness[1], checked=True)
            return cls
        if inner.cls is OutputClass.P2WSH:
            if _witness_script_input(col, witness, "p2sh-p2wsh"):
                if prev.key is not None:
                    tx.revealed_script_hashes.append(prev.key)
                if inner.key is not None:
                    tx.revealed_script_hashes.append(inner.key)
                for key in _script_keys(witness[-1]):
                    known_key(tx, key)
            return cls
        if inner.cls is OutputClass.P2MS:
            record_multisig(tx, "p2sh", sc.Multisig(inner.required, inner.pubkeys))
        redeem_keys = _script_keys(redeem)
        for key in redeem_keys:
            known_key(tx, key)
        if redeem_keys and prev.key is not None:
            tx.revealed_script_hashes.append(prev.key)
        if not sc.has_checksig(redeem):
            return cls
        if inner.cls is OutputClass.P2PK and len(sig_items) == 2:
            col.add(parse_ecdsa(sig_items[0]), inner.key, "p2sh", legacy=True)
            if prev.key is not None and inner.key is not None:
                tx.hash_keys[prev.key] = inner.key
            return cls
        col.scan_ecdsa(sig_items[:-1], "p2sh", legacy=True)
        return cls

    # Nonstandard or unknown templates: scan only when the locking script
    # can check signatures at all, and only accept strict encodings.
    if sig_items and sc.has_checksig(prev_script):
        col.scan_ecdsa(sig_items, "other", legacy=True)
    return cls


def _key_quality(c: sc.Classified) -> tuple[bool, str | None]:
    """Return (unspendable because of invalid keys, trivial key label) for outputs
    that carry public keys directly."""
    if c.cls in (OutputClass.P2PK, OutputClass.P2TR) and c.key is not None:
        x = curve.key_x(c.key)
        return not curve.is_valid_pubkey(c.key), curve.trivial_label(x) if x else None
    if c.cls is OutputClass.P2MS:
        valid = [k for k in c.pubkeys if curve.is_valid_pubkey(k)]
        labels = [curve.trivial_label(k[1:33]) for k in valid]
        return len(valid) < c.required, next((label for label in labels if label), None)
    return False, None


def extract_transaction(tx_obj: dict[str, Any], height: int, tx_index: int = 0) -> TxFacts:
    """Extract all facts from one transaction of a verbosity 3 block."""
    facts = TxFacts(transactions=1)
    txid = bytes.fromhex(tx_obj["txid"])
    vouts = tx_obj.get("vout", [])
    is_coinbase = any("coinbase" in v for v in tx_obj.get("vin", []))
    for vin_index, vin_obj in enumerate(tx_obj.get("vin", [])):
        if "coinbase" in vin_obj:
            continue
        facts.inputs += 1
        col = _Collector(facts, txid, tx_index, vin_index, height, len(vouts))
        cls = _input_facts(facts, vin_obj, col)
        facts.count_input(cls, col.index > 0, btc_to_sats(vin_obj["prevout"]["value"]))
    for vout in vouts:
        spk = _hex(vout["scriptPubKey"].get("hex"))
        c = sc.classify(spk)
        if c.cls not in TRACKED_OUTPUTS:
            kind = sc.special_output(spk)
            if kind is not None:
                facts.special_created.append(
                    (txid, int(vout["n"]), kind, btc_to_sats(vout["value"]))
                )
            continue
        if c.cls is OutputClass.P2MS:
            record_multisig(facts, "bare", sc.Multisig(c.required, c.pubkeys))
        invalid, trivial = _key_quality(c)
        # Keys written in outputs are public from creation; their hashes too.
        if c.cls in (OutputClass.P2PK, OutputClass.P2TR) and c.key is not None and not invalid:
            known_key(facts, c.key, checked=True)
        elif c.cls is OutputClass.P2MS:
            for key in c.pubkeys:
                known_key(facts, key)
        facts.outputs.append(
            OutputRecord(
                txid=txid,
                n=int(vout["n"]),
                height=height,
                value_sats=btc_to_sats(vout["value"]),
                cls=c.cls,
                key=c.key,
                invalid_key=invalid,
                trivial_key=trivial,
                coinbase=is_coinbase,
            )
        )
    return facts


def is_genesis(block: dict[str, Any]) -> bool:
    """The genesis block is the only block without ``previousblockhash``."""
    return "previousblockhash" not in block


def extract_block(block: dict[str, Any]) -> TxFacts:
    """Extract and merge facts for every transaction in a block.

    The outputs of the genesis block are skipped: Bitcoin Core never adds
    them to the UTXO set, so they are unspendable and neither tracked nor
    exposed.
    """
    height = int(block["height"])
    genesis = is_genesis(block)
    merged = TxFacts()
    for tx_index, tx_obj in enumerate(block.get("tx", [])):
        facts = extract_transaction(tx_obj, height, tx_index)
        if genesis:
            # The genesis output is unspendable, but its key is public: the
            # hashes derived from it stay, so gifts to its P2PKH address count
            # as exposed.
            facts.outputs.clear()
            facts.special_created.clear()
            facts.multisig.clear()
        merged.merge(facts)
    return merged
