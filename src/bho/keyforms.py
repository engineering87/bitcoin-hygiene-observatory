"""Every on-chain form of a public key that has become public.

A quantum or classical attacker who can solve the discrete logarithm needs
the public point, not a particular encoding of it. Once a point is visible
anywhere on chain, every output locked to a hash of that point is exposed,
whatever the output type:

- P2PKH to the hash of the compressed or the uncompressed encoding,
- P2WPKH to the hash of the compressed encoding,
- P2SH-P2WPKH to the hash of ``0014 <hash of the compressed encoding>``.

This module derives those hashes from a key seen on chain. It hashes public
keys only: it computes no message digest and touches no secret.

Keys known only in compressed or x-only form are not expanded to the
uncompressed encoding. That would need a square root per key for a case
(a P2PKH output to the uncompressed form of a key first published
compressed) that wallets almost never produce; the methodology lists it as a
limitation.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterator

from . import curve


def _ripemd160_python(data: bytes) -> bytes:
    """RIPEMD-160 in pure Python, for OpenSSL builds that no longer ship it."""

    def rol(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | (~x & 0xFFFFFFFF & z)
        if j < 48:
            return (x | (~y & 0xFFFFFFFF)) ^ z
        if j < 64:
            return (x & z) | (y & (~z & 0xFFFFFFFF))
        return x ^ (y | (~z & 0xFFFFFFFF))

    kl = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
    kr = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)
    rl = (
        *range(16),
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    )  # fmt: skip
    rr = (
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    )  # fmt: skip
    sl = (
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
    )  # fmt: skip
    sr = (
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
    )  # fmt: skip
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", 8 * len(data))
    for block in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[block : block + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = rol((al + f(j, bl, cl, dl) + x[rl[j]] + kl[j // 16]) & 0xFFFFFFFF, sl[j]) + el
            al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t & 0xFFFFFFFF
            t = rol((ar + f(79 - j, br, cr, dr) + x[rr[j]] + kr[j // 16]) & 0xFFFFFFFF, sr[j]) + er
            ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t & 0xFFFFFFFF
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h[1] = (h[2] + dl + er) & 0xFFFFFFFF
        h[2] = (h[3] + el + ar) & 0xFFFFFFFF
        h[3] = (h[4] + al + br) & 0xFFFFFFFF
        h[4] = (h[0] + bl + cr) & 0xFFFFFFFF
        h[0] = t
    return struct.pack("<5I", *h)


def _ripemd160_openssl(data: bytes) -> bytes:
    return hashlib.new("ripemd160", data).digest()


try:
    hashlib.new("ripemd160", b"")
    ripemd160 = _ripemd160_openssl
except ValueError:  # OpenSSL 3 without the legacy provider
    ripemd160 = _ripemd160_python


def hash160(data: bytes) -> bytes:
    return ripemd160(hashlib.sha256(data).digest())


def encodings(key: bytes) -> list[bytes]:
    """SEC encodings of a key seen on chain: the one used, plus compressed.

    A 32 byte key is a BIP340 x-only key, the point with even y. Hybrid
    keys (prefix 06 or 07) yield their uncompressed and compressed forms.
    """
    if len(key) == 32:
        return [b"\x02" + key]
    if len(key) == 33 and key[0] in (2, 3):
        return [key]
    if len(key) == 65 and key[0] in (4, 6, 7):
        compressed = bytes([2 + (key[64] & 1)]) + key[1:33]
        return [b"\x04" + key[1:], compressed]
    return []


def exposed_hashes(key: bytes) -> Iterator[tuple[str, bytes, bytes]]:
    """Yield (kind, hash, encoding) for every output a public key unlocks.

    ``kind`` is ``key`` for P2PKH and P2WPKH key hashes and ``script`` for
    the P2SH-P2WPKH script hash.
    """
    for sec in encodings(key):
        h = hash160(sec)
        yield "key", h, sec
        if len(sec) == 33:
            yield "script", hash160(b"\x00\x14" + h), sec


def is_public_point(key: bytes) -> bool:
    """A key seen in an output or a script exposes outputs only if it is a point."""
    if len(key) == 65 and key[0] in (6, 7):
        return key[0] - 6 == key[64] & 1 and curve.is_valid_pubkey(b"\x04" + key[1:])
    return curve.is_valid_pubkey(key)


def fast() -> bool:
    """``False`` when RIPEMD-160 runs in pure Python (about 50 times slower)."""
    return ripemd160 is _ripemd160_openssl
