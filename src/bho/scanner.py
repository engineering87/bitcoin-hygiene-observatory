"""Block range scanning against a Bitcoin Core node.

Blocks are fetched and decoded in worker processes, which is where almost
all the time goes (JSON decoding of verbosity 3 blocks and script parsing).
The main process writes results strictly in height order, one SQLite
transaction per block, so the database never contains a gap.
"""

from __future__ import annotations

import multiprocessing
import sys
import time
from collections.abc import Callable
from concurrent.futures import Future, ProcessPoolExecutor
from dataclasses import dataclass
from typing import Any

from .extract import extract_block
from .rpc import NodeApi, RpcError
from .store import BlockRows, Store, block_rows

MIN_NODE_VERSION = 250000  # getblock verbosity 3 with prevout data


class ScanError(RuntimeError):
    """Raised when a scan cannot proceed safely."""


@dataclass(frozen=True)
class ScanPlan:
    chain: str
    start: int
    stop: int
    tip: int


def plan_scan(
    node: NodeApi,
    store: Store,
    start: int | None,
    stop: int | None,
    min_confirmations: int,
) -> ScanPlan:
    """Validate the node and the database, and compute the height range.

    Scans must be contiguous and ascending. Exposure accounting removes an
    output when its spending block is processed after the output was
    recorded, so gaps or backfills would silently distort it.
    """
    if min_confirmations < 1:
        raise ScanError("min-confirmations must be at least 1")
    version = int(node.call("getnetworkinfo")["version"])
    if version < MIN_NODE_VERSION:
        raise ScanError(
            f"Bitcoin Core {version} is too old; version 25.0 or later is required "
            "for getblock verbosity 3"
        )
    info = node.call("getblockchaininfo")
    if info.get("pruned"):
        raise ScanError("the node is pruned; a full history scan needs an unpruned node (prune=0)")
    if info.get("initialblockdownload"):
        raise ScanError("the node is still in initial block download; wait until it is synced")
    chain = str(info["chain"])
    known_chain = store.get_meta("chain")
    if known_chain is not None and known_chain != chain:
        raise ScanError(f"database holds chain '{known_chain}' but node serves '{chain}'")
    tip = int(info["blocks"])
    safe_tip = tip - (min_confirmations - 1)

    coverage = store.coverage()
    last = coverage["to_height"]
    if last is None:
        first = 0 if start is None else start
    else:
        expected = int(last) + 1
        if start is not None and start != expected:
            raise ScanError(
                f"database already covers up to height {last}; scans must continue "
                f"from {expected} (use a new database for a different range)"
            )
        first = expected
        if node.call("getblockhash", int(last)) != coverage["to_block_hash"]:
            raise ScanError(
                f"block {last} in the database does not match the node; a reorg "
                "deeper than the confirmation margin occurred"
            )
    if first < 0:
        raise ScanError("start height must not be negative")
    last_height = safe_tip if stop is None else min(stop, safe_tip)
    if known_chain is None:
        store.set_meta("chain", chain)
    return ScanPlan(chain=chain, start=first, stop=last_height, tip=tip)


def fetch_rows(node: NodeApi, height: int) -> BlockRows:
    """Fetch one block and convert it to database rows."""
    block_hash = node.call("getblockhash", height)
    block = node.call("getblock", block_hash, 3)
    if int(block["height"]) != height:
        raise RpcError(f"node returned height {block['height']} for {height}")
    return block_rows(height, block_hash, int(block["time"]), extract_block(block))


_WORKER_NODE: Any = None


def _init_worker(node: NodeApi) -> None:
    global _WORKER_NODE
    _WORKER_NODE = node


def _worker_fetch(height: int) -> BlockRows:
    return fetch_rows(_WORKER_NODE, height)


class _Progress:
    def __init__(self, plan: ScanPlan, every: int, report: Callable[[str], None]):
        self.plan = plan
        self.every = max(1, every)
        self.report = report
        self.began = time.monotonic()
        self.written = 0
        self.signatures = 0

    def tick(self, rows: BlockRows) -> None:
        self.written += 1
        self.signatures += len(rows.signatures)
        if self.written % self.every:
            return
        elapsed = max(time.monotonic() - self.began, 1e-9)
        rate = self.written / elapsed
        remaining = self.plan.stop - rows.height
        eta_h = remaining / rate / 3600 if rate else float("inf")
        self.report(
            f"height {rows.height}: {self.written} blocks, {self.signatures:,} signatures, "
            f"{rate:.2f} blocks/s, {remaining} blocks left (rate so far suggests "
            f"{eta_h:.1f} h; later blocks are larger, so expect longer)"
        )


def run_scan(
    node: NodeApi,
    store: Store,
    plan: ScanPlan,
    progress: Callable[[str], None] | None = None,
    progress_every: int = 500,
    workers: int = 1,
) -> int:
    """Scan the planned range and return the number of blocks written.

    With ``workers`` above 1 the node object must be picklable; each worker
    process receives its own copy.
    """
    report = progress or (lambda msg: print(msg, file=sys.stderr, flush=True))
    if plan.start > plan.stop:
        return 0
    store.drop_indexes()
    tracker = _Progress(plan, progress_every, report)
    heights = range(plan.start, plan.stop + 1)

    if workers <= 1:
        for height in heights:
            rows = fetch_rows(node, height)
            store.write_block(rows)
            tracker.tick(rows)
        return tracker.written

    window = workers * 4
    # "spawn" behaves the same on Linux, macOS, and Windows and avoids
    # forking a process that may hold threads or open SQLite handles.
    with ProcessPoolExecutor(
        max_workers=workers,
        mp_context=multiprocessing.get_context("spawn"),
        initializer=_init_worker,
        initargs=(node,),
    ) as pool:
        pending: dict[int, Future[BlockRows]] = {}
        upcoming = iter(heights)
        for height in upcoming:
            pending[height] = pool.submit(_worker_fetch, height)
            if len(pending) >= window:
                break
        next_height = plan.start
        try:
            while pending:
                rows = pending.pop(next_height).result()
                store.write_block(rows)
                tracker.tick(rows)
                next_height += 1
                following = next(upcoming, None)
                if following is not None:
                    pending[following] = pool.submit(_worker_fetch, following)
        except BaseException:
            for future in pending.values():
                future.cancel()
            raise
    return tracker.written
