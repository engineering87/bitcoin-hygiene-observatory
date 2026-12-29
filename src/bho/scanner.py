"""Block range scanning against a Bitcoin Core node.

Blocks are fetched and decoded in worker processes, which is where almost
all the time goes (JSON decoding of verbosity 3 blocks and script parsing).
The main process writes results strictly in height order, a batch of blocks
per SQLite transaction, so the database never contains a gap.
"""

from __future__ import annotations

import multiprocessing
import os
import shutil
import signal
import sys
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ProcessPoolExecutor
from dataclasses import dataclass
from typing import Any

from .extract import extract_block
from .rpc import NodeApi, RpcError
from .store import WRITE_PHASES, BlockRows, Store, WriteStats, block_rows

MIN_NODE_VERSION = 250000  # oldest supported release; verbosity 3 exists since 23.0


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
    began = time.perf_counter()
    block_hash = node.call("getblockhash", height)
    block = node.call("getblock", block_hash, 3)
    if int(block["height"]) != height:
        raise RpcError(f"node returned height {block['height']} for {height}")
    fetched = time.perf_counter()
    rows = block_rows(height, block_hash, int(block["time"]), extract_block(block))
    rows.fetch_seconds = fetched - began
    rows.decode_seconds = time.perf_counter() - fetched
    return rows


_WORKER_NODE: Any = None


def _init_worker(node: NodeApi) -> None:
    global _WORKER_NODE
    _WORKER_NODE = node


def _worker_fetch(height: int) -> BlockRows:
    return fetch_rows(_WORKER_NODE, height)


GB = 1024**3
DISK_CHECK_EVERY = 50  # blocks between free space checks


class DiskSpaceLow(ScanError):
    """Free space fell below the limit; the scan stopped cleanly and can resume."""


def database_bytes(path: str) -> int:
    """Size of a SQLite database with its write-ahead log."""
    return sum(os.path.getsize(p) for p in (path, f"{path}-wal") if os.path.exists(p))


class _DiskGuard:
    """Stop the scan before a disk fills up.

    Bitcoin Core shuts itself down when its disk is nearly full, and SQLite
    cannot finish a write on a full disk. Checking the database folder and
    any watched folder (such as the node's data folder) every few blocks
    stops the scan while both still have room, so the same command resumes.
    """

    def __init__(self, db_path: str, watch: Sequence[str], min_free: int):
        folder = os.path.dirname(os.path.abspath(db_path))
        self.paths = list(dict.fromkeys([folder, *[os.path.abspath(p) for p in watch]]))
        self.min_free = min_free

    def lowest(self) -> tuple[str, int]:
        free = [(p, shutil.disk_usage(p).free) for p in self.paths]
        return min(free, key=lambda item: item[1])

    def check(self) -> None:
        if self.min_free <= 0:
            return
        path, free = self.lowest()
        if free < self.min_free:
            raise DiskSpaceLow(
                f"stopped: {free / GB:.1f} GB free on the disk of {path}, below the "
                f"{self.min_free / GB:.1f} GB minimum. Every block so far is saved. Free space "
                "or move the database, then run the same command to resume."
            )


class _Progress:
    """Progress lines: totals since the start, then where the last interval went."""

    def __init__(
        self,
        plan: ScanPlan,
        every: int,
        report: Callable[[str], None],
        db_path: str,
        guard: _DiskGuard,
        stats: WriteStats | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.plan = plan
        self.every = max(1, every)
        self.report = report
        self.db_path = db_path
        self.guard = guard
        self.clock = clock
        self.began = clock()
        self.written = 0
        self.signatures = 0
        self.stats = stats if stats is not None else WriteStats()
        self._reset()

    def _reset(self) -> None:
        self.mark = self.clock()
        self.mark_stats = self.stats.snapshot()
        self.blocks = 0
        self.waited = 0.0
        self.writing = 0.0
        self.fetching = 0.0
        self.decoding = 0.0

    def tick(self, rows: BlockRows, waited: float = 0.0, writing: float = 0.0) -> None:
        self.written += 1
        self.signatures += len(rows.signatures)
        self.blocks += 1
        self.waited += waited
        self.writing += writing
        self.fetching += rows.fetch_seconds
        self.decoding += rows.decode_seconds
        if self.written % DISK_CHECK_EVERY == 0:
            self.guard.check()
        if self.written % self.every:
            return
        now = self.clock()
        elapsed = max(now - self.began, 1e-9)
        rate = self.written / elapsed
        remaining = self.plan.stop - rows.height
        eta_h = remaining / rate / 3600 if rate else float("inf")
        _, free = self.guard.lowest()
        self.report(
            f"height {rows.height}: {self.signatures:,} signatures, {rate:.1f} blocks/s, "
            f"{remaining:,} to go (>= {eta_h:.1f} h), "
            f"{database_bytes(self.db_path) / GB:.2f} GB db, {free / GB:.1f} GB free"
        )
        for line in self.interval_lines(now):
            self.report(line)
        self._reset()

    def interval_lines(self, now: float) -> list[str]:
        """Where the time since the last progress line went, as indented lines."""
        wall = max(now - self.mark, 1e-9)
        delta = self.stats.since(self.mark_stats)
        phases = sum(delta.seconds.values()) or 1e-9
        parts = ", ".join(f"{name} {_pct(delta.seconds[name], phases)}" for name in WRITE_PHASES)
        spends = delta.spends_memory + delta.spends_disk
        per_block = 1000 / max(self.blocks, 1)
        return [
            f"  last {self.blocks:,} blocks in {wall:,.0f} s: waiting for blocks "
            f"{_pct(self.waited, wall)}, writing {_pct(self.writing, wall)}",
            f"  writing: {parts}",
            f"  per block: {self.fetching * per_block:,.0f} ms RPC and "
            f"{self.decoding * per_block:,.0f} ms decoding in a worker; {spends:,} spends, "
            f"{_pct(delta.spends_memory, spends)} found in memory",
        ]


def _pct(part: float, whole: float) -> str:
    return f"{100 * part / whole:.0f}%" if whole > 0 else "0%"


def run_scan(
    node: NodeApi,
    store: Store,
    plan: ScanPlan,
    progress: Callable[[str], None] | None = None,
    progress_every: int = 500,
    workers: int = 1,
    min_free_bytes: int = 0,
    watch_paths: Sequence[str] = (),
) -> int:
    """Scan the planned range and return the number of blocks written.

    With ``workers`` above 1 the node object must be picklable; each worker
    process receives its own copy. With ``min_free_bytes`` the scan stops
    with :class:`DiskSpaceLow` when the database disk, or the disk of any of
    ``watch_paths``, has less free space than that.
    """
    report = progress or (lambda msg: print(msg, file=sys.stderr, flush=True))
    if plan.start > plan.stop:
        return 0
    guard = _DiskGuard(store.path, watch_paths, min_free_bytes)
    guard.check()
    store.drop_indexes()
    tracker = _Progress(plan, progress_every, report, store.path, guard, store.write_stats)
    try:
        with _StopBetweenBlocks() as stopper:
            _scan(node, store, plan, tracker, workers, stopper)
    except BaseException:
        # Keep every block completed before the stop. A block interrupted
        # halfway was already rolled back with its batch by write_block.
        try:
            store.flush()
        except Exception:
            store.rollback_batch()
        raise
    store.flush()
    return tracker.written


class _StopBetweenBlocks:
    """Hold Ctrl+C and SIGTERM until the block being written is complete.

    An interrupt in the middle of a write rolls back the whole open batch
    (up to ``--batch-blocks`` blocks). While a block is written, a stop
    request is noted instead and raised as KeyboardInterrupt right after
    the write, so the scan always stops between blocks and keeps them all.
    Only the main thread can install signal handlers; elsewhere this does
    nothing and interrupts behave as before.
    """

    SIGNALS = (signal.SIGINT, signal.SIGTERM)

    def __init__(self) -> None:
        self.writing = False
        self.requested = False
        self.previous: dict[int, Any] = {}

    def __enter__(self) -> _StopBetweenBlocks:
        if threading.current_thread() is threading.main_thread():
            for sig in self.SIGNALS:
                self.previous[sig] = signal.signal(sig, self._handle)
        return self

    def __exit__(self, *exc: object) -> None:
        for sig, handler in self.previous.items():
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)

    def _handle(self, signum: int, frame: object) -> None:
        if self.writing:
            self.requested = True
            return
        raise KeyboardInterrupt

    def write(self, store: Store, rows: BlockRows) -> None:
        self.writing = True
        try:
            store.write_block(rows)
        finally:
            self.writing = False
        if self.requested:
            raise KeyboardInterrupt


def _scan(
    node: NodeApi,
    store: Store,
    plan: ScanPlan,
    tracker: _Progress,
    workers: int,
    stopper: _StopBetweenBlocks | None = None,
) -> None:
    stopper = stopper or _StopBetweenBlocks()
    heights = range(plan.start, plan.stop + 1)
    if workers <= 1:
        for height in heights:
            began = time.perf_counter()
            rows = fetch_rows(node, height)
            fetched = time.perf_counter()
            stopper.write(store, rows)
            tracker.tick(rows, fetched - began, time.perf_counter() - fetched)
        return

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
                began = time.perf_counter()
                rows = pending.pop(next_height).result()
                fetched = time.perf_counter()
                stopper.write(store, rows)
                tracker.tick(rows, fetched - began, time.perf_counter() - fetched)
                next_height += 1
                following = next(upcoming, None)
                if following is not None:
                    pending[following] = pool.submit(_worker_fetch, following)
        except BaseException:
            _stop_workers(pool, pending)
            raise


def _stop_workers(pool: ProcessPoolExecutor, pending: dict[int, Future[BlockRows]]) -> None:
    """Stop at once: queued blocks are dropped and running workers end.

    Without this, leaving the pool waits for every running worker to finish
    its own RPC retries, which can take many minutes when the node is down.
    Nothing is lost: blocks are written only by this process, in order.
    """
    for future in pending.values():
        future.cancel()
    processes = getattr(pool, "_processes", None) or {}
    for process in list(processes.values()):
        process.terminate()
    pool.shutdown(wait=False, cancel_futures=True)
