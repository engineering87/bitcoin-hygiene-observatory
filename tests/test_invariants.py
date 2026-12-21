"""Every test chain must satisfy the report invariants used in CI on real networks."""

import importlib.util
from pathlib import Path

import pytest
import test_census
import test_hygiene
import test_keyforms
import test_quantum
import test_security
import test_tapstack

from bho.report import build_report
from bho.scanner import plan_scan, run_scan
from bho.store import Store

_spec = importlib.util.spec_from_file_location(
    "check_invariants", Path(__file__).parent.parent / "scripts" / "check_invariants.py"
)
assert _spec and _spec.loader
invariants = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(invariants)

CHAINS = {
    "census": test_census.node_for_chain,
    "burned": test_hygiene.burned_chain,
    "hygiene": test_hygiene.chain,
    "keyforms": test_keyforms.chain,
    "quantum": test_quantum.chain,
    "security": test_security.chain,
    "tapstack": test_tapstack.chain,
}


@pytest.mark.parametrize("evidence", ["redacted", "full"])
@pytest.mark.parametrize("name", sorted(CHAINS))
def test_invariants_hold(tmp_path, name, evidence):
    node = CHAINS[name]()
    with Store(tmp_path / "i.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        report = build_report(store, evidence=evidence)
    assert invariants.check(report) == []


def test_invariants_catch_a_mismatch(tmp_path):
    node = test_security.chain()
    with Store(tmp_path / "m.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        report = build_report(store)
    report["quantum"]["history"]["monthly"][-1]["exposed_value_sats"] += 1
    report["statistics"]["yearly"][0]["blocks"] += 1
    problems = invariants.check(report)
    assert any("history ends" in p for p in problems)
    assert any("yearly blocks" in p for p in problems)


@pytest.mark.parametrize("name", sorted(CHAINS))
def test_script_shapes_count_every_tapscript_signature_without_a_key(tmp_path, name):
    node = CHAINS[name]()
    with Store(tmp_path / "s.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        (code,) = store.conn.execute(
            "SELECT code FROM input_types WHERE name = 'p2tr-script'"
        ).fetchone()
        (missing,) = store.conn.execute(
            "SELECT COUNT(*) FROM signatures WHERE input_type = ? AND key_id IS NULL", (code,)
        ).fetchone()
        (shapes,) = store.conn.execute(
            "SELECT COALESCE(SUM(signatures), 0) FROM script_shapes"
        ).fetchone()
    assert missing == shapes
