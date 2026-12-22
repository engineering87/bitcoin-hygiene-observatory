"""A service manager stops bho with SIGTERM; completed blocks must be saved."""

import os
import signal
import sqlite3
import subprocess
import sys
import textwrap
import time
from contextlib import closing
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent

SLOW_BHO = textwrap.dedent(
    """
    import os, sys, time
    sys.path[:0] = [{tests!r}, {src!r}]
    from chainkit import FakeNode, coinbase, p2pkh_script, vout
    from bho import cli

    blocks = [[coinbase(f"b{{h}}", [vout(0, p2pkh_script(bytes([h % 256]) * 20), "1")])]
              for h in range(400)]
    node = FakeNode(blocks)
    call = node.call

    def slow(method, *params):
        if method == "getblock":
            time.sleep(0.02)
            with open(os.environ["SERVED"], "a") as served:
                served.write(".")
        return call(method, *params)

    node.call = slow
    cli._node = lambda args: node
    sys.exit(cli.main(sys.argv[1:]))
    """
)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_sigterm_saves_completed_blocks_and_a_rerun_resumes(tmp_path):
    script = tmp_path / "slow_bho.py"
    script.write_text(SLOW_BHO.format(tests=str(HERE), src=str(HERE.parent / "src")))
    db = tmp_path / "s.sqlite"
    cmd = [
        sys.executable,
        str(script),
        "scan",
        "--db",
        str(db),
        "--workers",
        "1",
        "--batch-blocks",
        "1000",
    ]
    served = tmp_path / "served"
    env = {**os.environ, "BHO_NOTIFY_URL": "", "SERVED": str(served)}
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True, env=env)
    # Stop once the node has served 40 blocks: the scan is well under way, whatever
    # the start-up time of the machine (slow on macOS runners), and far from its end.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if served.exists() and served.stat().st_size >= 40:
            break
        time.sleep(0.02)
    else:
        proc.kill()
        pytest.fail("the scan never got going")
    proc.send_signal(signal.SIGTERM)
    _, err = proc.communicate(timeout=60)
    assert proc.returncode == 130, err
    assert "interrupted" in err
    with closing(sqlite3.connect(db)) as conn:
        heights = [h for (h,) in conn.execute("SELECT height FROM scanned_blocks ORDER BY height")]
    # The open batch (1,000 blocks) was committed up to the last completed block.
    assert heights and heights == list(range(len(heights))) and len(heights) < 394
    done = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
    assert done.returncode == 0, done.stderr
    with closing(sqlite3.connect(db)) as conn:
        count, top = conn.execute("SELECT COUNT(*), MAX(height) FROM scanned_blocks").fetchone()
    # The rerun resumed and finished: contiguous, and past where SIGTERM stopped it.
    assert count == top + 1 > len(heights) and top >= 390


# On Windows os.kill ends the process (TerminateProcess) instead of delivering a signal.
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
@pytest.mark.parametrize("signum", ["SIGINT", "SIGTERM"])
def test_a_stop_during_a_write_finishes_that_block_and_keeps_the_batch(tmp_path, signum):
    """The writer is busy about half the time; a stop that lands mid-write must not
    roll back the open batch, only wait for the block in hand."""
    from test_census import node_for_chain

    from bho.scanner import plan_scan, run_scan
    from bho.store import Store

    node = node_for_chain()
    with Store(tmp_path / "w.sqlite", batch_blocks=500) as store:
        original = store._write_block

        def write_and_get_signalled(c, rows, *args):
            if rows.height == 2:
                os.kill(os.getpid(), getattr(signal, signum))
            return original(c, rows, *args)

        store._write_block = write_and_get_signalled
        with pytest.raises(KeyboardInterrupt):
            run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        heights = [h for (h,) in store.conn.execute("SELECT height FROM scanned_blocks ORDER BY 1")]
    assert heights == [0, 1, 2]
    # The handlers are back: a later Ctrl+C behaves as usual.
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
