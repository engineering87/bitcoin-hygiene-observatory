"""Signature decoding for ECDSA (DER) and BIP340 Schnorr signatures.

This module extracts the public nonce commitment (``r`` for ECDSA, the
x coordinate of ``R`` for Schnorr), the ``s`` value, and the sighash type.
It deliberately has no access to message digests and no secret key
arithmetic. Detecting that a nonce commitment repeats is possible from
public data alone; turning that observation into a private key is out of
scope for this project by design (see ETHICS.md).
"""

from __future__ import annotations

from dataclasses import dataclass

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
HALF_N = SECP256K1_N // 2

STANDARD_ECDSA_SIGHASH = frozenset({0x01, 0x02, 0x03, 0x81, 0x82, 0x83})
VALID_SCHNORR_SIGHASH = frozenset({0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83})

SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03


@dataclass(frozen=True)
class Signature:
    """A decoded signature.

    ``nonce`` is the 32 byte big endian commitment shared by both schemes:
    ECDSA ``r`` equals the x coordinate of ``kG`` reduced modulo ``n``, and
    BIP340 ``R`` is the x coordinate of ``kG``. Using one index therefore
    also reveals a nonce used across the two schemes.
    """

    scheme: str  # "ecdsa" or "schnorr"
    nonce: bytes
    s: int
    sighash: int
    strict_der: bool = True

    @property
    def s_normalized(self) -> int:
        """Return ``min(s, n - s)`` so that malleated copies compare equal."""
        return min(self.s, SECP256K1_N - self.s)

    @property
    def high_s(self) -> bool:
        return self.scheme == "ecdsa" and self.s > HALF_N

    @property
    def base_sighash(self) -> int:
        if self.scheme == "ecdsa":
            return self.sighash & 0x1F
        return self.sighash & 0x03


def _is_strict_der(sig: bytes) -> bool:
    """BIP66 strict DER check on a signature that includes the sighash byte."""
    n = len(sig)
    if n < 9 or n > 73:
        return False
    if sig[0] != 0x30 or sig[1] != n - 3:
        return False
    len_r = sig[3]
    if 5 + len_r >= n:
        return False
    len_s = sig[5 + len_r]
    if len_r + len_s + 7 != n:
        return False
    if sig[2] != 0x02 or len_r == 0 or sig[4] & 0x80:
        return False
    if len_r > 1 and sig[4] == 0x00 and not sig[5] & 0x80:
        return False
    if sig[len_r + 4] != 0x02 or len_s == 0 or sig[len_r + 6] & 0x80:
        return False
    return not (len_s > 1 and sig[len_r + 6] == 0x00 and not sig[len_r + 7] & 0x80)


def _read_length(buf: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(buf):
        return None
    first = buf[pos]
    pos += 1
    if not first & 0x80:
        return first, pos
    count = first & 0x7F
    if count == 0 or count > 4 or pos + count > len(buf):
        return None
    return int.from_bytes(buf[pos : pos + count], "big"), pos + count


def _read_integer(buf: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(buf) or buf[pos] != 0x02:
        return None
    parsed = _read_length(buf, pos + 1)
    if parsed is None:
        return None
    size, pos = parsed
    if pos + size > len(buf):
        return None
    raw = buf[pos : pos + size].lstrip(b"\x00")
    if len(raw) > 32:
        return None
    return int.from_bytes(raw, "big"), pos + size


def _parse_lax(body: bytes) -> tuple[int, int] | None:
    """Lenient DER parsing in the spirit of Bitcoin Core's lax parser.

    Pre-BIP66 transactions contain signatures with non-minimal lengths and
    padding. Those signatures were valid at the time and carry real nonces.
    """
    if not body or body[0] != 0x30:
        return None
    seq = _read_length(body, 1)
    if seq is None:
        return None
    _, pos = seq
    r_parsed = _read_integer(body, pos)
    if r_parsed is None:
        return None
    r, pos = r_parsed
    s_parsed = _read_integer(body, pos)
    if s_parsed is None:
        return None
    s, _ = s_parsed
    return r, s


def parse_ecdsa(sig: bytes, *, strict_only: bool = False) -> Signature | None:
    """Parse a DER signature followed by a sighash byte.

    With ``strict_only`` the parser accepts only BIP66 encodings with a
    standard sighash type. That mode is used when scanning stack items whose
    role is not known, to keep false positives low.
    """
    if len(sig) < 9:
        return None
    strict = _is_strict_der(sig)
    sighash = sig[-1]
    if strict_only and (not strict or sighash not in STANDARD_ECDSA_SIGHASH):
        return None
    parsed = _parse_lax(sig[:-1])
    if parsed is None:
        return None
    r, s = parsed
    if not (1 <= r < SECP256K1_N and 1 <= s < SECP256K1_N):
        return None
    return Signature("ecdsa", r.to_bytes(32, "big"), s, sighash, strict)


def parse_schnorr(sig: bytes) -> Signature | None:
    """Parse a 64 or 65 byte BIP340 signature as used by BIP341."""
    if len(sig) == 64:
        sighash = 0x00
    elif len(sig) == 65:
        sighash = sig[64]
        if sighash == 0x00 or sighash not in VALID_SCHNORR_SIGHASH:
            return None
    else:
        return None
    rx = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    if rx == 0 or rx >= SECP256K1_P or s >= SECP256K1_N:
        return None
    return Signature("schnorr", sig[:32], s, sighash, True)
