"""Keep the documentation in step with the code."""

from pathlib import Path

from bho.rules import CATALOG
from bho.stats import SIGNATURE_METRICS

ROOT = Path(__file__).resolve().parent.parent


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_every_rule_is_documented():
    rules_md, readme, schema = (
        _read("docs/rules.md"),
        _read("README.md"),
        _read("docs/report-schema.md"),
    )
    for rule_id in (rule.id for rule in CATALOG):
        assert f"### {rule_id}:" in rules_md, rule_id
        assert f"| {rule_id} |" in readme, rule_id
        assert rule_id in schema or rule_id.startswith(("KH-NR-00", "KH-SIG-00")), rule_id


def test_rule_count_in_prose():
    words = {17: "Seventeen"}
    assert len(CATALOG) in words, "update the rule count in website and changelog"
    word = words[len(CATALOG)]
    assert f"{word} documented rules" in _read("website/index.html")
    assert f"rule catalog with {word.lower()} rules" in _read("CHANGELOG.md").lower()


def test_metric_and_quantum_keys_are_documented():
    schema = _read("docs/report-schema.md")
    for key, *_ in SIGNATURE_METRICS:
        assert f"`{key}`" in schema, key
    for key in (
        "history",
        "flows",
        "new_outputs",
        "value_in_flight",
        "taproot_spend_paths",
        "concentration",
        "early_coinbase_p2pk",
        "whole_set_dormancy",
        "migration",
        "exposure_age",
        "key_usage",
        "value_at_risk",
    ):
        assert f"| `{key}` |" in schema, key


def test_gitignore_keeps_docs_and_results_tracked():
    """Patterns without a leading slash match in every folder; report files must stay tracked."""
    for line in _read(".gitignore").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "report" in line:
            assert line.startswith("/"), f"anchor '{line}' to the root"


def test_disclaimer_is_linked_and_matches_the_licenses():
    disclaimer = _read("DISCLAIMER.md")
    assert "Section 7 of the Apache License 2.0" in disclaimer
    assert "Section 8 of the Apache License 2.0" in disclaimer
    assert "Section 5 of the Creative Commons Attribution 4.0" in disclaimer
    for name in ("README.md", "ETHICS.md", "results/LICENSE.md"):
        assert "DISCLAIMER.md" in _read(name), name
    # The website links to the disclaimer page of the documentation site.
    assert 'href="docs/DISCLAIMER/"' in _read("website/index.html")
    assert "DISCLAIMER.md" in _read("MANIFEST.in")


def test_readme_images_exist():
    import re

    for path in re.findall(r'<img src="(assets/[^"]+)"', _read("README.md")):
        assert (ROOT / path).is_file(), path


def test_synthetic_reports_say_so(tmp_path):
    from chainkit import FakeNode, coinbase

    from bho.report import build_report
    from bho.scanner import plan_scan, run_scan
    from bho.store import Store

    node = FakeNode([[coinbase("s", [])]], chain="synthetic")
    with Store(tmp_path / "s.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        report = build_report(store)
    assert any("Synthetic data" in c for c in report["caveats"])
