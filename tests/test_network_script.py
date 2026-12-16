"""Run scripts/network_test.sh end to end against the fake Bitcoin Core."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or sys.platform == "win32", reason="needs bash"
)


def _shims(folder: Path) -> None:
    folder.mkdir()
    fake = Path(__file__).resolve().parent / "fake_core.py"
    for name in ("bitcoind", "bitcoin-cli"):
        shim = folder / name
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" {name} "$@"\n')
        shim.chmod(0o755)
    if shutil.which("bho") is None:
        shim = folder / "bho"
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m bho "$@"\n')
        shim.chmod(0o755)


def _run(tmp_path: Path, **extra: str) -> subprocess.CompletedProcess[str]:
    _shims(tmp_path / "bin")
    env = {
        **os.environ,
        "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "PYTHONPATH": f"{ROOT / 'src'}{os.pathsep}{os.environ.get('PYTHONPATH', '')}",
        "NETWORK": "testnet4",
        "HEIGHT": "1",
        "WORK": str(tmp_path / "work"),
        "WORKERS": "1",
        "POLL": "1",
        **extra,
    }
    return subprocess.run(
        ["bash", str(ROOT / "scripts" / "network_test.sh")],
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def test_network_script_handles_a_node_that_overshoots_the_target(tmp_path):
    done = _run(tmp_path, DBDIR=str(tmp_path / "db"))
    output = done.stdout + done.stderr
    assert done.returncode == 0, output
    assert "NETWORK TEST PASSED: testnet4 heights 0 to 1" in output
    work = tmp_path / "work"
    bundle = work / "results" / "testnet4-0-1"
    assert (bundle / "manifest.json").is_file()
    assert (tmp_path / "db" / "census.sqlite").is_file()  # the database honours DBDIR
    assert (work / "site" / "testnet4-0-1" / "index.html").is_file()
    assert not (work / "full.json").exists(), "full evidence must not stay in the work folder"
    # The node stopped at height 2, the scan and the UTXO comparison at 1.
    assert '"coverage"' in (bundle / "report.json").read_text()
    assert "to_height" in (bundle / "report.json").read_text()


def test_network_script_shows_the_node_log_when_it_fails(tmp_path):
    done = _run(tmp_path, HEIGHT="5")  # the fake chain ends at height 2
    output = done.stdout + done.stderr
    assert done.returncode != 0
    assert "below the target height 5" in output
    assert "last lines of" in output and "fake bitcoind started" in output
