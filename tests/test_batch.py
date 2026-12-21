"""Batched writes with outputs held in memory: same database, safe on interruption."""

import hashlib

import pytest
import test_census
import test_hygiene
import test_keyforms
import test_security

from bho.scanner import plan_scan, run_scan
from bho.store import Store, default_scan_cache_mb

CHAINS = {
    "census": test_census.node_for_chain,
    "hygiene": test_hygiene.chain,
    "keyforms": test_keyforms.chain,
    "security": test_security.chain,
}


def dump(path) -> dict[str, str]:
    """Every table except caches, as a digest of its sorted rows."""
    with Store(path) as store:
        tables = [
            r[0]
            for r in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT IN ('report_cache', 'meta') ORDER BY name"
            )
        ]
        return {
            t: hashlib.sha256(
                repr(sorted(store.conn.execute(f"SELECT * FROM {t}").fetchall(), key=repr)).encode()
            ).hexdigest()
            for t in tables
        }


def scan(path, node, **options):
    store = Store(path, **options)
    with store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)


@pytest.mark.parametrize("name", sorted(CHAINS))
@pytest.mark.parametrize(("batch", "cap"), [(3, None), (1000, None), (1000, 1)])
def test_batches_write_the_same_database(tmp_path, name, batch, cap):
    scan(tmp_path / "one.sqlite", CHAINS[name]())
    store = Store(tmp_path / "many.sqlite", batch_blocks=batch)
    if cap:
        store._max_pending = cap
    node = CHAINS[name]()
    with store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
    assert dump(tmp_path / "many.sqlite") == dump(tmp_path / "one.sqlite")


def test_outputs_spent_within_a_batch_never_reach_the_table(tmp_path):
    node = test_hygiene.chain()  # the second block spends five outputs of the first
    store = Store(tmp_path / "b.sqlite", batch_blocks=1000)
    statements = []
    store.conn.set_trace_callback(statements.append)
    with store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
    lookups = [q for q in statements if q.startswith("DELETE FROM outputs")]
    # Only the anchor, which is not a tracked output and so is never held in memory.
    assert len(lookups) == 1 and lookups[0].endswith(
        "AND n = 6 RETURNING cls, value_sats, exposed, height, key"
    )


def test_interrupted_block_rolls_back_its_batch_and_rescan_matches(tmp_path, monkeypatch):
    node = test_census.node_for_chain()
    scan(tmp_path / "ref.sqlite", test_census.node_for_chain())
    store = Store(tmp_path / "crash.sqlite", batch_blocks=2)
    original = store._write_block
    calls = []

    def crashing(c, rows, *args):
        calls.append(rows.height)
        original(c, rows, *args)
        if rows.height == 3:
            raise KeyboardInterrupt  # halfway through the block's writes

    monkeypatch.setattr(store, "_write_block", crashing)
    with pytest.raises(KeyboardInterrupt):
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
    store.close()
    with Store(tmp_path / "crash.sqlite") as check:
        heights = [r[0] for r in check.conn.execute("SELECT height FROM scanned_blocks")]
        # Blocks 0 and 1 formed a committed batch; 2 and 3 were rolled back together.
        assert heights == [0, 1]
        assert (
            check.conn.execute("SELECT COUNT(*) FROM outputs WHERE height >= 2").fetchone()[0] == 0
        )
        node = test_census.node_for_chain()
        run_scan(node, check, plan_scan(node, check, None, None, 1), progress=lambda _: None)
    assert dump(tmp_path / "crash.sqlite") == dump(tmp_path / "ref.sqlite")


def test_stop_between_blocks_keeps_every_completed_block(tmp_path):
    node = test_census.node_for_chain()
    store = Store(tmp_path / "stop.sqlite", batch_blocks=1000)
    seen = []

    def progress(line):
        pass

    from bho import scanner

    class Stop(Exception):
        pass

    original_tick = scanner._Progress.tick

    def tick(self, rows, *timings):
        original_tick(self, rows, *timings)
        seen.append(rows.height)
        if rows.height == 2:
            raise Stop  # like DiskSpaceLow or Ctrl+C between blocks

    scanner._Progress.tick = tick
    try:
        with pytest.raises(Stop):
            run_scan(node, store, plan_scan(node, store, None, None, 1), progress=progress)
    finally:
        scanner._Progress.tick = original_tick
    store.close()
    with Store(tmp_path / "stop.sqlite") as check:
        heights = [r[0] for r in check.conn.execute("SELECT height FROM scanned_blocks")]
        assert heights == [0, 1, 2]
        # Outputs held in memory were written with their blocks.
        expected = check.conn.execute("SELECT SUM(outputs) FROM exposure_totals").fetchone()[0]
        assert check.conn.execute("SELECT COUNT(*) FROM outputs").fetchone()[0] == expected


def test_other_writes_commit_the_open_batch_first(tmp_path):
    node = test_census.node_for_chain()
    store = Store(tmp_path / "meta.sqlite", batch_blocks=1000)
    from bho.scanner import fetch_rows

    store.write_block(fetch_rows(node, 0))
    assert store.pending_outputs > 0
    store.set_meta("note", "x")  # opens its own transaction
    assert store.pending_outputs == 0
    store.close()
    with Store(tmp_path / "meta.sqlite") as check:
        assert check.conn.execute("SELECT COUNT(*) FROM scanned_blocks").fetchone()[0] == 1
        assert check.conn.execute("SELECT COUNT(*) FROM outputs").fetchone()[0] > 0


def test_default_cache_follows_memory(monkeypatch):
    from bho import store as store_module

    for total, expected in ((None, 256), (512, 256), (16384, 4096), (262144, 32768)):
        monkeypatch.setattr(store_module, "physical_memory_mb", lambda t=total: t)
        assert default_scan_cache_mb() == expected


@pytest.mark.parametrize("batch", [1, 500])
def test_repeated_coinbase_txid_is_tracked_once(tmp_path, batch):
    """Mainnet blocks 91842 and 91880 repeat the coinbase txids of 91812 and 91722
    (BIP30). The UTXO set holds one coin per outpoint, so the census does too,
    whether the first copy is still in the open batch or already on disk."""
    from chainkit import FakeNode, coinbase, p2pk_script, pubkey, vout

    repeated = coinbase("bip30", [vout(0, p2pk_script(pubkey(4242)), "50")])
    node = FakeNode([[repeated], [coinbase("between", [])], [repeated]])
    with Store(tmp_path / "b.sqlite", batch_blocks=batch) as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        rows = store.conn.execute(
            "SELECT height, value_sats FROM outputs WHERE txid = ?",
            (bytes.fromhex(repeated["txid"]),),
        ).fetchall()
        (tracked,) = store.conn.execute("SELECT COUNT(*) FROM outputs").fetchone()
    assert rows == [(0, 50 * 100_000_000)]
    assert tracked == 1
