"""Build a results bundle and dashboard from a synthetic multi-year chain.

The chain is generated, not observed: it imitates the broad shape of Bitcoin
history (P2PK, then P2PKH, P2SH, SegWit, and Taproot; low-R signatures from
2018) and plants a few defects so every section of the dashboard has content.
Its figures say nothing about any real network. The run folder is named
``synthetic-demo`` and the page states that the data is synthetic.

Usage: python scripts/demo_site.py OUT_DIR
Writes OUT_DIR/results/synthetic-demo (bundle) and OUT_DIR/site (dashboard).
"""

from __future__ import annotations

import random
import sys
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))

from chainkit import (
    FakeNode,
    N,
    coinbase,
    ecdsa_sign,
    h160_stub,
    mul,
    p2pk_script,
    p2pkh_script,
    p2sh_script,
    p2tr_script,
    p2wpkh_script,
    pubkey,
    push,
    schnorr_like,
    tx,
    vin,
    vout,
    xonly,
)

from bho.report import export_bundle
from bho.scanner import plan_scan, run_scan
from bho.site import build_site
from bho.store import Store

FIRST_YEAR, LAST_YEAR = 2009, 2026


def spends_per_block(year: int) -> int:
    """Activity grows over the years, as it did on the real network."""
    return 6 + 2 * (year - FIRST_YEAR)


def output_mix(year: int) -> dict[str, float]:
    if year <= 2011:
        return {"p2pk": 0.7, "p2pkh": 0.3}
    if year <= 2016:
        return {"p2pk": 0.03, "p2pkh": 0.72, "p2sh": 0.25}
    if year <= 2020:
        return {"p2pkh": 0.45, "p2sh": 0.3, "p2wpkh": 0.25}
    taproot = min(0.06 * (year - 2020), 0.36)
    return {"p2pkh": 0.2, "p2sh": 0.14, "p2wpkh": 0.66 - taproot, "p2tr": taproot}


class Demo:
    def __init__(self) -> None:
        self.rng = random.Random(87)
        self.utxos: list[dict[str, Any]] = []
        self.keys: list[int] = []
        self.pubkeys: dict[int, bytes] = {}
        self.counter = 0

    def label(self) -> str:
        self.counter += 1
        return f"demo-{self.counter}"

    def pub(self, secret: int) -> bytes:
        if secret not in self.pubkeys:
            self.pubkeys[secret] = pubkey(secret)
        return self.pubkeys[secret]

    def key(self, year: int) -> int:
        reuse = max(0.55 - 0.03 * (year - FIRST_YEAR), 0.15)
        if self.keys and self.rng.random() < reuse:
            return self.rng.choice(self.keys)
        secret = self.rng.randrange(2**200, N - 1)
        self.keys.append(secret)
        return secret

    def script(self, cls: str, secret: int) -> bytes:
        pk = self.pub(secret)
        if cls == "p2pk":
            return p2pk_script(pk)
        if cls == "p2pkh":
            return p2pkh_script(h160_stub(pk))
        if cls == "p2sh":
            return p2sh_script(h160_stub(p2wpkh_script(h160_stub(pk))))
        if cls == "p2wpkh":
            return p2wpkh_script(h160_stub(pk))
        return p2tr_script(xonly(secret))

    def new_output(
        self, year: int, n: int, value: Decimal
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        mix = output_mix(year)
        cls = self.rng.choices(list(mix), weights=list(mix.values()))[0]
        secret = self.key(year)
        script = self.script(cls, secret)
        return vout(n, script, str(value)), {"cls": cls, "secret": secret, "script": script}

    def nonce(self, year: int) -> int:
        k = self.rng.randrange(2**200, N - 1)
        if year >= 2018 and self.rng.random() < 0.9:
            while mul(k)[0] >= 2**255:  # wallets grind for low-R signatures
                k = self.rng.randrange(2**200, N - 1)
        return k

    def spend_input(self, utxo: dict[str, Any], year: int, k: int, sighash: int) -> dict[str, Any]:
        cls, secret = utxo["cls"], utxo["secret"]
        pk = self.pub(secret)
        digest = self.rng.randrange(1, N)
        value = str(utxo["value"])
        if cls == "p2tr":
            witness = [schnorr_like(k, self.rng.randrange(1, N))]
            return vin(utxo["txid"], utxo["n"], utxo["script"], witness=witness, value=value)
        sig = ecdsa_sign(secret, digest, k, sighash=sighash)
        if cls == "p2pk":
            return vin(utxo["txid"], utxo["n"], utxo["script"], push(sig), value=value)
        if cls == "p2pkh":
            return vin(utxo["txid"], utxo["n"], utxo["script"], push(sig) + push(pk), value=value)
        if cls == "p2sh":
            redeem = p2wpkh_script(h160_stub(pk))
            return vin(
                utxo["txid"], utxo["n"], utxo["script"], push(redeem), [sig, pk], value=value
            )
        return vin(utxo["txid"], utxo["n"], utxo["script"], witness=[sig, pk], value=value)

    def block(self, year: int, quarter: int) -> list[dict[str, Any]]:
        txs = []
        outs, metas = [], []
        for n in range(6):
            out, meta = self.new_output(year, n, Decimal("8.25"))
            outs.append(out)
            metas.append(meta)
        cb = coinbase(self.label(), outs)
        txs.append(cb)
        self.utxos += [
            {**m, "txid": cb["txid"], "n": i, "value": Decimal("8.25")} for i, m in enumerate(metas)
        ]
        planted = {(2013, 2): "reuse", (2015, 3): "reuse", (2014, 1): "none", (2022, 2): "known"}
        event = planted.get((year, quarter))
        if event == "reuse":
            txs.append(self.reuse_nonce(year))
        for i in range(spends_per_block(year)):
            if len(self.utxos) < 4:
                break
            utxo = self.utxos.pop(self.rng.randrange(len(self.utxos)))
            k, sighash = self.nonce(year), 1
            if event == "known" and i == 0 and utxo["cls"] != "p2tr":
                k = 900
            if event == "none" and i == 0:
                sighash = 2
            txs.append(self.pay(year, [self.spend_input(utxo, year, k, sighash)]))
        return txs

    def pay(self, year: int, vins: list[dict[str, Any]]) -> dict[str, Any]:
        total = sum(Decimal(str(v["prevout"]["value"])) for v in vins) - Decimal("0.0001")
        parts = self.rng.choice((1, 2))
        outs, metas = [], []
        for n in range(parts):
            value = (total / parts).quantize(Decimal("0.00000001"))
            out, meta = self.new_output(year, n, value)
            outs.append(out)
            metas.append({**meta, "value": value})
        spend = tx(self.label(), vins, outs)
        self.utxos += [{**m, "txid": spend["txid"], "n": i} for i, m in enumerate(metas)]
        return spend

    def reuse_nonce(self, year: int) -> dict[str, Any]:
        """Two ECDSA inputs of one key signed with the same nonce (KH-NR-001)."""
        by_key: dict[int, list[dict[str, Any]]] = {}
        for u in self.utxos:
            if u["cls"] != "p2tr":
                by_key.setdefault(u["secret"], []).append(u)
        pair = next((us[:2] for us in by_key.values() if len(us) >= 2), None)
        if pair is None:  # fall back to two keys sharing a nonce (KH-NR-002)
            pair = [u for u in self.utxos if u["cls"] != "p2tr"][:2]
        k = self.nonce(year)
        vins = []
        for u in pair:
            self.utxos.remove(u)
            vins.append(self.spend_input(u, year, k, 1))
        return self.pay(year, vins)


def demo_node() -> FakeNode:
    """The synthetic chain as a node: four blocks a year, from 2009 to 2026."""
    demo = Demo()
    blocks, times = [], []
    for year in range(FIRST_YEAR, LAST_YEAR + 1):
        for quarter in range(4):
            month = 1 + 3 * quarter
            times.append(int(datetime(year, month, 15, tzinfo=timezone.utc).timestamp()))
            blocks.append(demo.block(year, quarter))
    return FakeNode(blocks, chain="synthetic", times=times)


def build(out_dir: Path) -> Path:
    node = demo_node()
    out_dir.mkdir(parents=True, exist_ok=True)
    db = out_dir / "demo.sqlite"
    db.unlink(missing_ok=True)
    with Store(db) as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        bundle = out_dir / "results" / "synthetic-demo"
        export_bundle(store, str(bundle))
    site = out_dir / "site"
    build_site(str(out_dir / "results"), str(site))
    return site


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        raise SystemExit(2)
    site = build(Path(sys.argv[1]))
    print(f"dashboard: {site / 'synthetic-demo' / 'index.html'}")
