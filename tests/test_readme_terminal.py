"""The README terminal image shows real, short output of the command line tool."""

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _module():
    spec = importlib.util.spec_from_file_location(
        "readme_terminal", ROOT / "scripts" / "readme_terminal.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["readme_terminal"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    """One session for the whole module: building the synthetic chain takes a while."""
    rt = _module()
    workdir = tmp_path_factory.mktemp("terminal")
    return rt, workdir, rt.session(workdir)


def test_session_is_real_and_fits_the_window(run):
    rt, _, lines = run
    commands = [text for kind, text in lines if kind == "cmd"]
    output = [text for kind, text in lines if kind == "out"]
    assert [c.split()[1] for c in commands] == ["scan", "verify", "report"]
    assert "overall: pass" in output
    assert not any(line.startswith(("[FAIL]", "[SKIP]")) for line in output)
    # Every line the tool prints fits the window, so the image never wraps output.
    assert all(len(line) <= rt.COLUMNS for line in output), max(output, key=len)
    assert len([line for line in output if line.startswith("| ")]) == rt.REPORT_MATCHES


def test_report_filter_matches_grep(run, tmp_path):
    """The lines picked for the report equal what the shown grep command prints."""
    rt, workdir, lines = run
    if shutil.which("grep") is None:
        pytest.skip("grep is not available")
    picked = [text for kind, text in lines if kind == "out"][-rt.REPORT_MATCHES :]
    from bho.cli import main

    report = tmp_path / "report.md"
    assert main(["report", "--db", str(workdir / "census.sqlite"), "--output", str(report)]) == 0
    grep = subprocess.run(
        ["grep", "-m", str(rt.REPORT_MATCHES), "-E", rt.REPORT_PATTERN, str(report)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert grep.stdout.splitlines() == picked


def test_svg_states_that_the_chain_is_synthetic(run):
    rt, _, lines = run
    svg = rt.render_svg(lines)
    assert "synthetic chain, not observations of any network" in svg
    assert svg.startswith("<svg") and "[PASS]" in svg


def test_committed_image_exists_and_readme_uses_it():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert '<img src="assets/terminal.png"' in readme
    assert (ROOT / "assets" / "terminal.png").stat().st_size < 200_000
    assert (ROOT / "assets" / "terminal.svg").is_file()
