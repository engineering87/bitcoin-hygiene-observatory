"""Public secp256k1 arithmetic for validity checks and known-value tables.

Nothing here touches secret material from the chain. The module answers two
questions about public data:

- Is a published public key a valid point on secp256k1? Outputs locked to
  invalid keys can never be spent, so they are burned rather than exposed.
- Does a published value (a signature nonce commitment or a public key)
  equal ``x(kG)`` for a well known, trivially small scalar ``k``? Such a
  value means the secret is public knowledge already: a nonce ``k`` that
  everyone knows reveals the signing key from a single signature, and a key
  ``kG`` with small ``k`` has a guessable private key.

The table holds ``k = 1 .. TRIVIAL_MAX`` and ``k = 1/2 mod n``, whose
x coordinate (``00000000000000000000003b78ce563f...``) is used on chain to
produce short signatures. Computing ``x(kG)`` for public scalars is ordinary
public-point arithmetic.
"""

from __future__ import annotations

from functools import lru_cache

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
TRIVIAL_MAX = 1024

Point = tuple[int, int] | None


def _add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def multiply(k: int, point: Point = G) -> Point:
    """Scalar multiplication of a public point by a public scalar."""
    result: Point = None
    addend = point
    k %= N
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


# The same key is checked several times on its way through the chain (when it
# is paid, when it is spent, for its quality and its exposure), and reused keys
# come back block after block. The answer never changes, so each process keeps
# the most recent ones: about 2**18 entries, a few tens of MB.
X_CACHE_SIZE = 1 << 18


@lru_cache(maxsize=X_CACHE_SIZE)
def _is_x_on_curve(x: int) -> bool:
    if not 0 <= x < P:
        return False
    rhs = (pow(x, 3, P) + 7) % P
    return rhs == 0 or pow(rhs, (P - 1) // 2, P) == 1


def is_valid_pubkey(data: bytes) -> bool:
    """Return ``True`` if ``data`` is a valid SEC1 or x-only secp256k1 key."""
    if len(data) == 32:
        return _is_x_on_curve(int.from_bytes(data, "big"))
    if len(data) == 33 and data[0] in (0x02, 0x03):
        return _is_x_on_curve(int.from_bytes(data[1:], "big"))
    if len(data) == 65 and data[0] == 0x04:
        x = int.from_bytes(data[1:33], "big")
        y = int.from_bytes(data[33:], "big")
        return x < P and y < P and (y * y - pow(x, 3, P) - 7) % P == 0
    return False


def key_x(data: bytes) -> bytes | None:
    """Return the 32 byte x coordinate of a key in any supported encoding."""
    if len(data) == 32:
        return data
    if len(data) in (33, 65):
        return data[1:33]
    return None


@lru_cache(maxsize=1)
def trivial_table() -> dict[bytes, str]:
    """Map ``x(kG)`` (32 bytes) to a label such as ``k=5`` or ``k=1/2``."""
    table: dict[bytes, str] = {}
    point: Point = None
    for k in range(1, TRIVIAL_MAX + 1):
        point = _add(point, G)
        assert point is not None
        table.setdefault(point[0].to_bytes(32, "big"), f"k={k}")
    half = multiply(pow(2, -1, N))
    assert half is not None
    table.setdefault(half[0].to_bytes(32, "big"), "k=1/2")
    return table


def trivial_label(x: bytes) -> str | None:
    """Label of a trivially known scalar whose ``x(kG)`` equals ``x``."""
    return trivial_table().get(x)
