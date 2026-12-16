"""Stopping cleanly: low disk space, and a node that goes away mid-scan."""

import shutil
import time
from collections import namedtuple

import pytest
from chainkit import FakeNode, coinbase

from bho import scanner
from bho.cli import main
from bho.rpc import RpcError
from bho.scanner import DiskSpaceLow, plan_scan, run_scan
from bho.store import Store

Usage = namedtuple("Usage", "total used free")
GB = 1024**3


def long_chain(blocks=160):
    return FakeNode([[coinbase(f"d{i}", [])] for i in range(blocks)])


def test_low_disk_space_stops_cleanly_and_the_scan_resumes(tmp_path, monkeypatch):
    calls = {"n": 0}

    def disk_usage(path):
        calls["n"] += 1
        # Plenty of room for the first checks, then the disk runs low.
        return Usage(100 * GB, 0, 50 * GB if calls["n"] <= 2 else GB // 2)

    monkeypatch.setattr(scanner.shutil, "disk_usage", disk_usage)
    node = long_chain()
    db = tmp_path / "d.sqlite"
    with Store(db) as store:
        plan = plan_scan(node, store, None, None, 1)
        with pytest.raises(DiskSpaceLow, match=r"below the 2\.0 GB minimum"):
            run_scan(node, store, plan, progress=lambda _: None, min_free_bytes=2 * GB)
        saved = store.conn.execute("SELECT COUNT(*) FROM scanned_blocks").fetchone()[0]
    assert saved == 100  # stopped at the second check, every block before it saved

    monkeypatch.setattr(scanner.shutil, "disk_usage", lambda p: Usage(100 * GB, 0, 50 * GB))
    with Store(db) as store:
        plan = plan_scan(node, store, None, None, 1)
        assert plan.start == 100
        run_scan(node, store, plan, progress=lambda _: None, min_free_bytes=2 * GB)
        total = store.conn.execute("SELECT COUNT(*) FROM scanned_blocks").fetchone()[0]
    assert total == 160


def test_watched_disk_counts_too(tmp_path, monkeypatch):
    node_dir = tmp_path / "node"
    node_dir.mkdir()

    def disk_usage(path):
        low = str(path).startswith(str(node_dir))
        return Usage(100 * GB, 0, GB // 4 if low else 80 * GB)

    monkeypatch.setattr(scanner.shutil, "disk_usage", disk_usage)
    node = long_chain(10)
    with Store(tmp_path / "w.sqlite") as store:
        plan = plan_scan(node, store, None, None, 1)
        with pytest.raises(DiskSpaceLow, match="node"):
            run_scan(node, store, plan, min_free_bytes=GB, watch_paths=[str(node_dir)])


def test_cli_exits_3_with_a_resume_hint(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(scanner.shutil, "disk_usage", lambda p: Usage(100 * GB, 0, GB))
    monkeypatch.setattr("bho.cli._node", lambda args: long_chain(10))
    code = main(["scan", "--db", str(tmp_path / "c.sqlite"), "--min-confirmations", "1"])
    assert code == 3
    assert "run the same command to resume" in capsys.readouterr().err


def test_progress_lines_show_database_size_and_free_space(tmp_path):
    lines = []
    node = long_chain(10)
    with Store(tmp_path / "p.sqlite") as store:
        plan = plan_scan(node, store, None, None, 1)
        run_scan(node, store, plan, progress=lines.append, progress_every=5)
    assert lines and " GB db, " in lines[0] and "GB free" in lines[0]
    assert shutil.disk_usage(tmp_path).free > 0


class DyingNode(FakeNode):
    """Fails at one height at once; workers on later heights hang as if retrying."""

    fail_at = 3

    def call(self, method, *params):
        if method == "getblockhash" and params and params[0] == self.fail_at:
            raise RpcError("cannot reach node (gave up after 8 retries)")
        if method == "getblockhash" and params and params[0] > self.fail_at:
            time.sleep(60)
        return super().call(method, *params)


def test_a_failing_node_stops_every_worker_at_once(tmp_path):
    node = DyingNode([[coinbase(f"f{i}", [])] for i in range(12)])
    with Store(tmp_path / "f.sqlite") as store:
        plan = plan_scan(node, store, None, None, 1)
        started = time.monotonic()
        with pytest.raises(RpcError, match="gave up"):
            run_scan(node, store, plan, progress=lambda _: None, workers=2)
        elapsed = time.monotonic() - started
        saved = store.conn.execute("SELECT COUNT(*) FROM scanned_blocks").fetchone()[0]
    assert elapsed < 30, f"workers kept running for {elapsed:.0f} s"
    assert saved == 3  # heights 0 to 2, written in order before the failure
