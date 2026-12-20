"""Test helpers: textbook secp256k1 arithmetic and synthetic block builders.

The signing code here exists only to produce realistic fixtures. It lives in
the test suite, uses fixed test scalars, and is never imported by the
package.
"""

from __future__ import annotations

import hashlib
from decimal import Decimal
from typing import Any

from bho.rpc import RpcError

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(a, b):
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


def mul(k: int, point=G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def pubkey(secret: int, compressed: bool = True) -> bytes:
    x, y = mul(secret)
    if compressed:
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def xonly(secret: int) -> bytes:
    return mul(secret)[0].to_bytes(32, "big")


def _der_int(v: int) -> bytes:
    raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def ecdsa_sign(secret: int, digest: int, k: int, sighash: int = 1, low_s: bool = True) -> bytes:
    r = mul(k)[0] % N
    s = pow(k, -1, N) * (digest + r * secret) % N
    if low_s and s > N // 2:
        s = N - s
    if not low_s and s <= N // 2:
        s = N - s
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body + bytes([sighash])


def schnorr_like(k: int, s: int, sighash: int | None = None) -> bytes:
    """A BIP340 shaped signature with a chosen nonce. Not verified by the tool."""
    sig = xonly(k) + s.to_bytes(32, "big")
    return sig if sighash is None else sig + bytes([sighash])


def h160_stub(data: bytes) -> bytes:
    """Deterministic 20 byte stand in for HASH160, where the real hash does not matter."""
    return hashlib.sha256(data).digest()[:20]


def push(data: bytes) -> bytes:
    if len(data) < 0x4C:
        return bytes([len(data)]) + data
    return b"\x4c" + bytes([len(data)]) + data


def p2pkh_script(h: bytes) -> bytes:
    return b"\x76\xa9\x14" + h + b"\x88\xac"


def p2wpkh_script(h: bytes) -> bytes:
    return b"\x00\x14" + h


def p2pk_script(pk: bytes) -> bytes:
    return push(pk) + b"\xac"


def p2tr_script(xk: bytes) -> bytes:
    return b"\x51\x20" + xk


def p2sh_script(h: bytes) -> bytes:
    return b"\xa9\x14" + h + b"\x87"


def p2wsh_script(h32: bytes) -> bytes:
    return b"\x00\x20" + h32


def multisig_script(m: int, keys: list[bytes]) -> bytes:
    return bytes([0x50 + m]) + b"".join(push(k) for k in keys) + bytes([0x50 + len(keys), 0xAE])


def txid(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def vin(
    prev_txid: str,
    prev_n: int,
    prev_script: bytes,
    script_sig: bytes = b"",
    witness: list[bytes] | None = None,
    value: str = "0.1",
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "txid": prev_txid,
        "vout": prev_n,
        "scriptSig": {"hex": script_sig.hex()},
        "prevout": {
            "height": 1,
            "value": Decimal(value),
            "scriptPubKey": {"hex": prev_script.hex()},
        },
    }
    if witness is not None:
        obj["txinwitness"] = [w.hex() for w in witness]
    return obj


def vout(n: int, script: bytes, value: str) -> dict[str, Any]:
    return {"n": n, "value": Decimal(value), "scriptPubKey": {"hex": script.hex()}}


def tx(label: str, vins: list[dict[str, Any]], vouts: list[dict[str, Any]]) -> dict[str, Any]:
    return {"txid": txid(label), "vin": vins, "vout": vouts}


def coinbase(label: str, vouts: list[dict[str, Any]]) -> dict[str, Any]:
    return {"txid": txid(label), "vin": [{"coinbase": "00"}], "vout": vouts}


class FakeNode:
    """In memory node exposing the RPC calls used by the scanner."""

    def __init__(
        self,
        blocks: list[list[dict[str, Any]]],
        chain: str = "regtest",
        times: list[int] | None = None,
        real_genesis: bool = False,
    ):
        self.chain = chain
        self.pruned = False
        self.ibd = False
        self.coinstatsindex = False
        self.blocks = []
        for height, txs in enumerate(blocks):
            time = times[height] if times else 1_231_006_505 + height * 600
            block = {"hash": f"{height:064x}", "height": height, "time": time, "tx": txs}
            # Synthetic chains keep funding outputs at height 0, so every block
            # gets a parent; real genesis handling is tested separately.
            if height or not real_genesis:
                block["previousblockhash"] = f"{height - 1:064x}" if height else "ff" * 32
            self.blocks.append(block)

    def call(self, method: str, *params: Any) -> Any:
        if method == "getnetworkinfo":
            return {"version": 280000}
        if method == "getblockchaininfo":
            return {
                "chain": self.chain,
                "blocks": len(self.blocks) - 1,
                "pruned": self.pruned,
                "initialblockdownload": self.ibd,
            }
        if method == "getblockhash":
            return self.blocks[params[0]]["hash"]
        if method == "getchaintxstats":
            height = next(b["height"] for b in self.blocks if b["hash"] == params[1])
            return {"txcount": sum(len(b["tx"]) for b in self.blocks[: height + 1])}
        if method == "gettxoutsetinfo":
            if len(params) > 1 and not self.coinstatsindex:
                raise RpcError("Querying specific block heights requires coinstatsindex")
            height = params[1] if len(params) > 1 else len(self.blocks) - 1
            return self.utxo_stats(height)
        if method == "getblock":
            for block in self.blocks:
                if block["hash"] == params[0]:
                    if len(params) > 1 and params[1] == 1:
                        return {**block, "tx": [t["txid"] for t in block["tx"]]}
                    return block
        raise AssertionError(f"unexpected call {method}{params}")

    def utxo_stats(self, height: int) -> dict[str, Any]:
        """Naive UTXO set at ``height``, like gettxoutsetinfo with hash_type none."""
        utxo: dict[tuple[str, int], Decimal] = {}
        for block in self.blocks[: height + 1]:
            genesis = "previousblockhash" not in block
            for t in block["tx"]:
                for v in t.get("vin", []):
                    if "coinbase" not in v:
                        utxo.pop((v["txid"], v["vout"]), None)
                for o in t.get("vout", []):
                    if not genesis and o["scriptPubKey"]["hex"][:2] != "6a":
                        utxo[(t["txid"], o["n"])] = Decimal(o["value"])
        return {"height": height, "txouts": len(utxo), "total_amount": sum(utxo.values())}
