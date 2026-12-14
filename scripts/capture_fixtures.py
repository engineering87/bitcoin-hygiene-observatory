"""Capture real mainnet blocks as test fixtures.

Fetches selected blocks with ``getblock <hash> 3`` from your own node and
stores them, trimmed to the first transactions, as gzip JSON files under
tests/fixtures/mainnet/. The data is public chain data.

Default heights: 170 (first transaction between two people, a P2PK spend),
481824 (SegWit activation), and 709632 (Taproot activation).

Usage:
  python scripts/capture_fixtures.py --rpc-cookie ~/.bitcoin/.cookie [--height N ...]
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from bho.rpc import RpcClient, credentials_from_env, read_cookie  # noqa: E402

DEFAULT_HEIGHTS = (170, 481824, 709632)
MAX_TX = 300


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rpc-url", default="http://127.0.0.1:8332")
    parser.add_argument("--rpc-cookie", default="~/.bitcoin/.cookie")
    parser.add_argument("--height", type=int, action="append", dest="heights")
    parser.add_argument("--out", default=str(ROOT / "tests" / "fixtures" / "mainnet"))
    args = parser.parse_args()
    user, password = credentials_from_env() or read_cookie(args.rpc_cookie)
    node = RpcClient(args.rpc_url, user, password)
    if node.call("getblockchaininfo")["chain"] != "main":
        print("the node is not on mainnet", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for height in args.heights or DEFAULT_HEIGHTS:
        block_hash = node.call("getblockhash", height)
        block = node.call("getblock", block_hash, 3)
        total = len(block["tx"])
        block["tx"] = block["tx"][:MAX_TX]
        block["fixture"] = {"source": "getblock verbosity 3", "tx_total": total}
        path = out / f"block-{height}.json.gz"
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            json.dump(block, handle, default=str)
        print(f"{path.name}: {len(block['tx'])} of {total} transactions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
