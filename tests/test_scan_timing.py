"""The scan reports where its time goes."""

import re

from test_census import node_for_chain

from bho.scanner import plan_scan, run_scan
from bho.store import WRITE_PHASES, Store


def test_progress_lines_break_down_the_interval(tmp_path):
    node = node_for_chain()
    lines: list[str] = []
    with Store(tmp_path / "t.sqlite", batch_blocks=2) as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), lines.append, 2)
        stats = store.write_stats
        spends = stats.spends_memory + stats.spends_disk
    totals = [line for line in lines if line.startswith("height ")]
    breakdown = [line for line in lines if line.startswith("  ")]
    assert totals and len(breakdown) == 3 * len(totals)
    assert re.match(
        r"  last 2 blocks in [\d,]+ s: waiting for blocks \d+%, writing \d+%$", breakdown[0]
    )
    assert breakdown[1].startswith("  writing: ") and all(p in breakdown[1] for p in WRITE_PHASES)
    assert re.search(r"[\d,]+ spends, \d+% found in memory$", breakdown[2])
    assert all(len(line) <= 100 for line in breakdown)
    assert spends > 0 and stats.spends_memory > 0
    assert all(v >= 0 for v in stats.seconds.values())
