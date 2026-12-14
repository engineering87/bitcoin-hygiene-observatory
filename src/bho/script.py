"""Minimal Bitcoin script decoding and output classification.

The functions in this module only decode public script data. They never
evaluate scripts and never perform any cryptographic operation.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1 = 0x51
OP_16 = 0x60
OP_DUP = 0x76
OP_EQUALVERIFY = 0x88
OP_HASH160 = 0xA9
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKMULTISIG = 0xAE
OP_CHECKMULTISIGVERIFY = 0xAF
OP_CHECKSIGADD = 0xBA

CHECKSIG_FAMILY = frozenset(
    {OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIGADD}
)


@dataclass(frozen=True)
class Op:
    """A decoded script element. ``data`` is set for push operations."""

    opcode: int
    data: bytes | None = None


class OutputClass(str, Enum):
    """Output template classes relevant to key exposure analysis."""

    P2PK = "p2pk"
    P2PKH = "p2pkh"
    P2SH = "p2sh"
    P2MS = "p2ms"
    P2WPKH = "p2wpkh"
    P2WSH = "p2wsh"
    P2TR = "p2tr"
    NULLDATA = "nulldata"
    OTHER = "other"


@dataclass(frozen=True)
class Classified:
    """Result of classifying a script.

    ``key`` carries the template payload: a public key for P2PK, a 20 byte
    hash for P2PKH and P2WPKH, a 32 byte hash for P2WSH, a 20 byte script
    hash for P2SH, and the x-only output key for P2TR.
    ``pubkeys`` and ``required`` are populated for bare multisig templates.
    """

    cls: OutputClass
    key: bytes | None = None
    pubkeys: tuple[bytes, ...] = ()
    required: int = 0  # m of an m-of-n bare multisig


def decode(script: bytes) -> list[Op] | None:
    """Decode a script into operations. Return ``None`` if it is truncated."""
    ops: list[Op] = []
    i = 0
    n = len(script)
    while i < n:
        opcode = script[i]
        i += 1
        if opcode == OP_0:
            ops.append(Op(opcode, b""))
            continue
        if opcode < OP_PUSHDATA1:
            size = opcode
        elif opcode == OP_PUSHDATA1:
            if i + 1 > n:
                return None
            size = script[i]
            i += 1
        elif opcode == OP_PUSHDATA2:
            if i + 2 > n:
                return None
            size = int.from_bytes(script[i : i + 2], "little")
            i += 2
        elif opcode == OP_PUSHDATA4:
            if i + 4 > n:
                return None
            size = int.from_bytes(script[i : i + 4], "little")
            i += 4
        else:
            ops.append(Op(opcode))
            continue
        if i + size > n:
            return None
        ops.append(Op(opcode, script[i : i + size]))
        i += size
    return ops


def pushes(script: bytes) -> list[bytes] | None:
    """Return all pushed items if the script is push-only, otherwise ``None``."""
    ops = decode(script)
    if ops is None:
        return None
    items: list[bytes] = []
    for op in ops:
        if op.data is None:
            return None
        items.append(op.data)
    return items


def has_checksig(script: bytes) -> bool:
    """Return ``True`` if the script contains any signature checking opcode."""
    ops = decode(script)
    if ops is None:
        return False
    return any(op.data is None and op.opcode in CHECKSIG_FAMILY for op in ops)


def count_checksig(script: bytes) -> int:
    """Count single signature checking opcodes (used for tapscript bounds)."""
    ops = decode(script)
    if ops is None:
        return 0
    return sum(
        1
        for op in ops
        if op.data is None and op.opcode in (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD)
    )


def is_pubkey(data: bytes) -> bool:
    """Return ``True`` for well formed SEC1 compressed or uncompressed keys."""
    if len(data) == 33 and data[0] in (0x02, 0x03):
        return True
    return len(data) == 65 and data[0] == 0x04


def _small_int(opcode: int) -> int | None:
    if OP_1 <= opcode <= OP_16:
        return opcode - OP_1 + 1
    return None


def classify(script: bytes) -> Classified:
    """Classify an output script or a redeem script."""
    n = len(script)
    if (
        n == 25
        and script[:3] == bytes([OP_DUP, OP_HASH160, 0x14])
        and script[23:] == bytes([OP_EQUALVERIFY, OP_CHECKSIG])
    ):
        return Classified(OutputClass.P2PKH, script[3:23])
    if n == 23 and script[:2] == bytes([OP_HASH160, 0x14]) and script[22] == 0x87:
        return Classified(OutputClass.P2SH, script[2:22])
    if n == 22 and script[:2] == bytes([OP_0, 0x14]):
        return Classified(OutputClass.P2WPKH, script[2:22])
    if n == 34 and script[:2] == bytes([OP_0, 0x20]):
        return Classified(OutputClass.P2WSH, script[2:34])
    if n == 34 and script[:2] == bytes([OP_1, 0x20]):
        return Classified(OutputClass.P2TR, script[2:34])
    if n >= 1 and script[0] == 0x6A:
        return Classified(OutputClass.NULLDATA)
    ops = decode(script)
    if ops is None:
        return Classified(OutputClass.OTHER)
    if (
        len(ops) == 2
        and ops[0].data is not None
        and is_pubkey(ops[0].data)
        and ops[1].data is None
        and ops[1].opcode == OP_CHECKSIG
    ):
        return Classified(OutputClass.P2PK, ops[0].data)
    if len(ops) >= 4 and ops[-1].data is None and ops[-1].opcode == OP_CHECKMULTISIG:
        m = _small_int(ops[0].opcode) if ops[0].data is None else None
        total = _small_int(ops[-2].opcode) if ops[-2].data is None else None
        keys = ops[1:-2]
        if (
            m is not None
            and total is not None
            and total == len(keys)
            and m <= total
            and all(k.data is not None and is_pubkey(k.data) for k in keys)
        ):
            return Classified(
                OutputClass.P2MS,
                None,
                tuple(k.data for k in keys if k.data is not None),
                m,
            )
    return Classified(OutputClass.OTHER)


def single_key_tapscript(script: bytes) -> bytes | None:
    """Return the x-only key of a ``<key> OP_CHECKSIG`` tapscript, if any."""
    if len(script) == 34 and script[0] == 0x20 and script[33] == OP_CHECKSIG:
        return script[1:33]
    return None


def single_key_witness_script(script: bytes) -> bytes | None:
    """Return the key of a ``<pubkey> OP_CHECKSIG`` witness script, if any."""
    c = classify(script)
    if c.cls is OutputClass.P2PK:
        return c.key
    return None
