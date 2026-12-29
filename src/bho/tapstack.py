"""Signature attribution in tapscript by following the stack.

A tapscript spend carries the script and the stack it ran on. Running the
script over that stack shows, for every signature check, which stack item
was the signature and which item was the key, whatever the script does
before or after: hash locks, timelocks, branches, CHECKSIGADD policies, or
keys pushed by the witness.

Nothing here checks a signature or computes a hash. The transaction is in
a block, so it was valid and every check passed; the only facts used are
which items each check consumed. Values that only a hash or a comparison
of unknown values could produce stay unknown. When the path depends on an
unknown value, or the script uses an opcode this module does not follow,
the result is ``None`` and the caller keeps its simpler rules.

Rules follow BIP342: OP_SUCCESS opcodes make any script valid, IF takes an
empty or 0x01 argument, a non-empty signature must be valid, and
OP_CHECKMULTISIG is disabled.
"""

from __future__ import annotations

from .script import Op, decode

# A value on the stack: its bytes, or None when the script computed it from
# data this module does not evaluate (hashes, comparisons of unknowns).
Value = bytes | None

_SUCCESS = frozenset(
    {80, 98, *range(126, 130), *range(131, 135), 137, 138, 141, 142, *range(149, 154)}
    | set(range(187, 255))
)

OP_1NEGATE = 0x4F
OP_NOP = 0x61
OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF = 0x63, 0x64, 0x67, 0x68
OP_VERIFY, OP_RETURN = 0x69, 0x6A
OP_TOALTSTACK, OP_FROMALTSTACK = 0x6B, 0x6C
OP_2DROP, OP_2DUP, OP_3DUP, OP_2OVER, OP_2ROT, OP_2SWAP = 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72
OP_IFDUP, OP_DEPTH, OP_DROP, OP_DUP, OP_NIP, OP_OVER = 0x73, 0x74, 0x75, 0x76, 0x77, 0x78
OP_PICK, OP_ROLL, OP_ROT, OP_SWAP, OP_TUCK = 0x79, 0x7A, 0x7B, 0x7C, 0x7D
OP_SIZE = 0x82
OP_EQUAL, OP_EQUALVERIFY = 0x87, 0x88
OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD = 0xAC, 0xAD, 0xBA
OP_CODESEPARATOR = 0xAB
_NOPS = frozenset({OP_NOP, OP_CODESEPARATOR, 0xB0, 0xB1, 0xB2, *range(0xB3, 0xBA)})
_HASHES = frozenset({0xA6, 0xA7, 0xA8, 0xA9, 0xAA})
_UNARY = frozenset({0x8B, 0x8C, 0x8F, 0x90, 0x91, 0x92})
_BINARY = frozenset({0x93, 0x94, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4})
OP_NUMEQUALVERIFY = 0x9D
OP_WITHIN = 0xA5

MAX_STACK = 1000  # consensus limit on stack plus altstack items
MAX_OPS = 100_000  # executed operations; far above any script seen so far


class _Unfollowable(Exception):
    """The path or the stack depends on something this module does not evaluate."""


def _num(value: Value) -> int:
    if value is None or len(value) > 4:
        raise _Unfollowable
    if not value:
        return 0
    n = int.from_bytes(value, "little")
    if value[-1] & 0x80:
        return -(n & ~(0x80 << (8 * (len(value) - 1))))
    return n


def _enc(n: int) -> bytes:
    if n == 0:
        return b""
    neg, n = n < 0, abs(n)
    out = bytearray()
    while n:
        out.append(n & 0xFF)
        n >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def _true(value: Value) -> bool:
    if value is None:
        raise _Unfollowable
    for i, byte in enumerate(value):
        if byte:
            return not (i == len(value) - 1 and byte == 0x80)
    return False


def _unary(opcode: int, a: int) -> int:
    return {
        0x8B: a + 1,
        0x8C: a - 1,
        0x8F: -a,
        0x90: abs(a),
        0x91: int(a == 0),
        0x92: int(a != 0),
    }[opcode]


def _binary(opcode: int, a: int, b: int) -> int:
    return {
        0x93: a + b,
        0x94: a - b,
        0x9A: int(a != 0 and b != 0),
        0x9B: int(a != 0 or b != 0),
        0x9C: int(a == b),
        0x9D: int(a == b),
        0x9E: int(a != b),
        0x9F: int(a < b),
        0xA0: int(a > b),
        0xA1: int(a <= b),
        0xA2: int(a >= b),
        0xA3: min(a, b),
        0xA4: max(a, b),
    }[opcode]


def always_succeeds(script: bytes) -> bool:
    """``True`` if the script holds an OP_SUCCESS opcode (BIP342).

    Such a script is valid without being run, so nothing on its stack was
    checked: an item shaped like a signature may be anything.
    """
    ops = decode(script)
    return ops is not None and any(op.data is None and op.opcode in _SUCCESS for op in ops)


def signature_checks(script: bytes, stack: list[bytes]) -> list[tuple[bytes, bytes]] | None:
    """Run ``script`` over ``stack`` (bottom first) and list its signature checks.

    Returns ``(signature, key)`` for every check with a non-empty signature,
    in execution order. A check with an empty signature is a key that did
    not sign and is left out. Returns ``None`` when the run cannot be
    followed; see the module docstring.
    """
    ops = decode(script)
    if ops is None:
        return None
    if any(op.data is None and op.opcode in _SUCCESS for op in ops):
        return None
    try:
        return _run(ops, list[Value](stack))
    except (_Unfollowable, IndexError, KeyError):
        return None


def _run(ops: list[Op], stack: list[Value]) -> list[tuple[bytes, bytes]]:
    alt: list[Value] = []
    branches: list[bool] = []
    checks: list[tuple[bytes, bytes]] = []
    executed = 0

    def pop() -> Value:
        return stack.pop()

    for op in ops:
        running = all(branches)
        code = op.opcode
        if op.data is None and code in (OP_IF, OP_NOTIF):
            if not running:
                branches.append(False)
                continue
            cond = pop()
            if cond is None or cond not in (b"", b"\x01"):
                raise _Unfollowable
            taken = cond == b"\x01"
            branches.append(taken if code == OP_IF else not taken)
            continue
        if op.data is None and code == OP_ELSE:
            if not branches:
                raise _Unfollowable
            branches[-1] = not branches[-1]
            continue
        if op.data is None and code == OP_ENDIF:
            if not branches:
                raise _Unfollowable
            branches.pop()
            continue
        if not running:
            continue
        executed += 1
        if executed > MAX_OPS or len(stack) + len(alt) > MAX_STACK:
            raise _Unfollowable
        if op.data is not None:
            stack.append(op.data)
        elif code == OP_1NEGATE:
            stack.append(b"\x81")
        elif 0x51 <= code <= 0x60:
            stack.append(_enc(code - 0x50))
        elif code in _NOPS:
            pass
        elif code == OP_VERIFY:
            pop()
        elif code == OP_RETURN:
            raise _Unfollowable
        elif code == OP_TOALTSTACK:
            alt.append(pop())
        elif code == OP_FROMALTSTACK:
            stack.append(alt.pop())
        elif code == OP_2DROP:
            pop()
            pop()
        elif code == OP_2DUP:
            if len(stack) < 2:
                raise _Unfollowable
            stack.extend(stack[-2:])
        elif code == OP_3DUP:
            if len(stack) < 3:
                raise _Unfollowable
            stack.extend(stack[-3:])
        elif code == OP_2OVER:
            if len(stack) < 4:
                raise _Unfollowable
            stack.extend(stack[-4:-2])
        elif code == OP_2ROT:
            if len(stack) < 6:
                raise _Unfollowable
            moved = stack[-6:-4]
            del stack[-6:-4]
            stack.extend(moved)
        elif code == OP_2SWAP:
            if len(stack) < 4:
                raise _Unfollowable
            stack[-4:] = stack[-2:] + stack[-4:-2]
        elif code == OP_IFDUP:
            if _true(stack[-1]):
                stack.append(stack[-1])
        elif code == OP_DEPTH:
            stack.append(_enc(len(stack)))
        elif code == OP_DROP:
            pop()
        elif code == OP_DUP:
            stack.append(stack[-1])
        elif code == OP_NIP:
            del stack[-2]
        elif code == OP_OVER:
            stack.append(stack[-2])
        elif code in (OP_PICK, OP_ROLL):
            n = _num(pop())
            if not 0 <= n < len(stack):
                raise _Unfollowable
            item = stack[-1 - n]
            if code == OP_ROLL:
                del stack[-1 - n]
            stack.append(item)
        elif code == OP_ROT:
            stack.append(stack.pop(-3))
        elif code == OP_SWAP:
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif code == OP_TUCK:
            stack.insert(-2, stack[-1])
        elif code == OP_SIZE:
            top = stack[-1]
            stack.append(None if top is None else _enc(len(top)))
        elif code in (OP_EQUAL, OP_EQUALVERIFY):
            b, a = pop(), pop()
            if code == OP_EQUAL:
                stack.append(None if a is None or b is None else (b"\x01" if a == b else b""))
        elif code in _HASHES:
            pop()
            stack.append(None)
        elif code in _UNARY:
            stack.append(_enc(_unary(code, _num(pop()))))
        elif code in _BINARY:
            b_num, a_num = _num(pop()), _num(pop())
            result = _binary(code, a_num, b_num)
            if code != OP_NUMEQUALVERIFY:
                stack.append(_enc(result))
        elif code == OP_WITHIN:
            hi, lo, x = _num(pop()), _num(pop()), _num(pop())
            stack.append(_enc(int(lo <= x < hi)))
        elif code in (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD):
            key = pop()
            counter = _num(pop()) if code == OP_CHECKSIGADD else 0
            sig = pop()
            if key is None or sig is None or not key:
                raise _Unfollowable
            if sig and len(key) == 32 and len(sig) not in (64, 65):
                # Consensus rejects this; the stack was not the one the
                # transaction ran on.
                raise _Unfollowable
            if sig:
                checks.append((sig, key))
            if code == OP_CHECKSIG:
                stack.append(b"\x01" if sig else b"")
            elif code == OP_CHECKSIGADD:
                stack.append(_enc(counter + int(bool(sig))))
        else:
            # Disabled or unknown opcodes, OP_CHECKMULTISIG included.
            raise _Unfollowable
    if branches:
        raise _Unfollowable
    return checks


def script_shape(script: bytes, limit: int = 240) -> str:
    """A template of a script with no data in it, for aggregate counts.

    Opcodes keep their names; a push becomes its length in angle brackets
    for the sizes keys, hashes, and signatures use, and ``<data>`` for any
    other size. A run of data pushes collapses into one ``<data...>``, so an
    inscription body does not make every script unique. The result is cut
    at ``limit`` characters.
    """
    ops = decode(script)
    if ops is None:
        return "undecodable"
    tokens: list[str] = []
    for op in ops:
        if op.data is not None:
            size = len(op.data)
            if size == 0:
                tokens.append("0")
                continue
            token = f"<{size}>" if size in (20, 32, 33, 64, 65) else "<data>"
            if token == "<data>" and tokens and tokens[-1] in ("<data>", "<data...>"):
                tokens[-1] = "<data...>"
                continue
            tokens.append(token)
            continue
        tokens.append(_NAMES.get(op.opcode, f"OP_{op.opcode:#04x}"))
    shape = " ".join(tokens)
    return shape if len(shape) <= limit else shape[: limit - 3] + "..."


_NAMES = {
    OP_1NEGATE: "-1",
    **{0x50 + i: str(i) for i in range(1, 17)},
    0x50: "OP_RESERVED",
    OP_NOP: "NOP",
    0x62: "OP_VER",
    OP_IF: "IF",
    OP_NOTIF: "NOTIF",
    OP_ELSE: "ELSE",
    OP_ENDIF: "ENDIF",
    OP_VERIFY: "VERIFY",
    OP_RETURN: "RETURN",
    OP_TOALTSTACK: "TOALTSTACK",
    OP_FROMALTSTACK: "FROMALTSTACK",
    OP_2DROP: "2DROP",
    OP_2DUP: "2DUP",
    OP_3DUP: "3DUP",
    OP_2OVER: "2OVER",
    OP_2ROT: "2ROT",
    OP_2SWAP: "2SWAP",
    OP_IFDUP: "IFDUP",
    OP_DEPTH: "DEPTH",
    OP_DROP: "DROP",
    OP_DUP: "DUP",
    OP_NIP: "NIP",
    OP_OVER: "OVER",
    OP_PICK: "PICK",
    OP_ROLL: "ROLL",
    OP_ROT: "ROT",
    OP_SWAP: "SWAP",
    OP_TUCK: "TUCK",
    0x7E: "CAT",
    OP_SIZE: "SIZE",
    OP_EQUAL: "EQUAL",
    OP_EQUALVERIFY: "EQUALVERIFY",
    0x8B: "1ADD",
    0x8C: "1SUB",
    0x8F: "NEGATE",
    0x90: "ABS",
    0x91: "NOT",
    0x92: "0NOTEQUAL",
    0x93: "ADD",
    0x94: "SUB",
    0x9A: "BOOLAND",
    0x9B: "BOOLOR",
    0x9C: "NUMEQUAL",
    0x9D: "NUMEQUALVERIFY",
    0x9E: "NUMNOTEQUAL",
    0x9F: "LESSTHAN",
    0xA0: "GREATERTHAN",
    0xA1: "LESSTHANOREQUAL",
    0xA2: "GREATERTHANOREQUAL",
    0xA3: "MIN",
    0xA4: "MAX",
    OP_WITHIN: "WITHIN",
    0xA6: "RIPEMD160",
    0xA7: "SHA1",
    0xA8: "SHA256",
    0xA9: "HASH160",
    0xAA: "HASH256",
    OP_CODESEPARATOR: "CODESEPARATOR",
    OP_CHECKSIG: "CHECKSIG",
    OP_CHECKSIGVERIFY: "CHECKSIGVERIFY",
    0xAE: "CHECKMULTISIG",
    0xAF: "CHECKMULTISIGVERIFY",
    0xB0: "NOP1",
    0xB1: "CHECKLOCKTIMEVERIFY",
    0xB2: "CHECKSEQUENCEVERIFY",
    **{0xB3 + i: f"NOP{4 + i}" for i in range(7)},
    OP_CHECKSIGADD: "CHECKSIGADD",
}
