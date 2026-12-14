"""Synthetic throughput and storage benchmark.

Builds blocks shaped like recent mainnet blocks (about 3,500 transactions
and 8,000 inputs, mixed input types), then measures JSON decoding,
extraction, and SQLite writes per block, and database bytes per signature.
Numbers are indicative only: a real run also waits on the node.

Usage: python scripts/bench_synthetic.py [blocks]
"""

from __future__ import annotations

import json
import os
import random
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from chainkit import (  # noqa: E402
    ecdsa_sign,
    h160_stub,
    p2pkh_script,
    p2tr_script,
    p2wpkh_script,
    pubkey,
    push,
    schnorr_like,
    xonly,
)

from bho.extract import extract_block  # noqa: E402
from bho.store import Store, block_rows  # noqa: E402

rng = random.Random(7)
KEYS = list(range(2, 202))
PUB = {k: pubkey(k) for k in KEYS}
XO = {k: xonly(k) for k in KEYS}
SIGS = {k: ecdsa_sign(k, rng.getrandbits(256), rng.getrandbits(255) | 1) for k in KEYS}


def make_input() -> dict:
    k = rng.choice(KEYS)
    kind = rng.random()
    prev_txid = os.urandom(32).hex()
    base = {"txid": prev_txid, "vout": rng.randrange(4), "sequence": 4294967293}
    if kind < 0.55:  # P2WPKH
        spk = p2wpkh_script(h160_stub(PUB[k]))
        base["scriptSig"] = {"asm": "", "hex": ""}
        sig = SIGS[k][:-9] + os.urandom(8) + b"\x01"
        base["txinwitness"] = [sig.hex(), PUB[k].hex()]
        typ = "witness_v0_keyhash"
    elif kind < 0.80:  # P2TR key path
        spk = p2tr_script(XO[k])
        base["scriptSig"] = {"asm": "", "hex": ""}
        base["txinwitness"] = [schnorr_like(rng.getrandbits(200) | 1, rng.getrandbits(250)).hex()]
        typ = "witness_v1_taproot"
    else:  # P2PKH
        spk = p2pkh_script(h160_stub(PUB[k]))
        sig = SIGS[k][:-9] + os.urandom(8) + b"\x01"
        base["scriptSig"] = {"asm": "x", "hex": (push(sig) + push(PUB[k])).hex()}
        typ = "pubkeyhash"
    base["prevout"] = {
        "generated": False,
        "height": 800000,
        "value": Decimal("0.01234567"),
        "scriptPubKey": {"asm": "x", "desc": "x", "hex": spk.hex(), "type": typ},
    }
    return base


def make_block(height: int, n_tx: int = 3500, inputs_per_tx: float = 2.3) -> str:
    txs = []
    for _ in range(n_tx):
        n_in = max(1, int(rng.expovariate(1 / inputs_per_tx)))
        vins = [make_input() for _ in range(n_in)]
        vouts = [
            {
                "value": Decimal("0.005"),
                "n": n,
                "scriptPubKey": {
                    "asm": "x",
                    "desc": "x",
                    "hex": p2wpkh_script(os.urandom(20)).hex(),
                    "type": "witness_v0_keyhash",
                },
            }
            for n in range(2)
        ]
        txs.append({"txid": os.urandom(32).hex(), "hash": "x", "vin": vins, "vout": vouts})
    block = {"hash": f"{height:064x}", "height": height, "time": 1_700_000_000, "tx": txs}
    return json.dumps(block, default=str)


def main() -> None:
    n_blocks = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    texts = [make_block(h) for h in range(n_blocks)]
    mb = sum(len(t) for t in texts) / n_blocks / 1e6
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "bench.sqlite"
        t_json = t_extract = t_write = 0.0
        sigs = 0
        with Store(db) as store:
            for text in texts:
                a = time.perf_counter()
                block = json.loads(text, parse_float=Decimal)
                b = time.perf_counter()
                rows = block_rows(
                    block["height"], block["hash"], block["time"], extract_block(block)
                )
                c = time.perf_counter()
                store.write_block(rows)
                d_ = time.perf_counter()
                t_json += b - a
                t_extract += c - b
                t_write += d_ - c
                sigs += len(rows.signatures)
            store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            size_raw = db.stat().st_size
            store.ensure_indexes()
            store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        size_idx = db.stat().st_size
    print(f"blocks: {n_blocks}, JSON per block: {mb:.1f} MB, signatures: {sigs:,}")
    print(
        f"per block: json {t_json / n_blocks:.3f} s, extract {t_extract / n_blocks:.3f} s, "
        f"write {t_write / n_blocks:.3f} s"
    )
    print(
        f"bytes per signature: {size_raw / sigs:.0f} without indexes, "
        f"{size_idx / sigs:.0f} with indexes (includes outputs and revealed hashes)"
    )


if __name__ == "__main__":
    main()
