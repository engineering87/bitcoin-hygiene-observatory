"""Check every published bundle under results/ before it is committed.

Fails when a bundle:
- is missing a file listed in the bundle format,
- has a file whose SHA-256 differs from SHA256SUMS or the manifest,
- carries anything but redacted evidence: input locators of any kind, exact
  block heights of findings, or monthly counts of nonce findings.

Usage: python scripts/check_results.py [results folder]
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REQUIRED = ("report.md", "report.json", "yearly.csv", "monthly.csv", "manifest.json", "SHA256SUMS")


SUPPRESSED_MONTHLY = ("repeated_nonce", "known_nonce", "trivial_key")


def _has_evidence(report: dict[str, object]) -> bool:
    """True if any rule result carries locators or exact heights (full evidence)."""
    for rule in report.get("rules", []):  # type: ignore[union-attr]
        result = rule.get("result", {})
        if "sample_inputs" in result or "first_height" in result:
            return True
        for group in [*result.get("groups", []), *result.get("by_nonce", [])]:
            if "inputs" in group or "first_height" in group:
                return True
    for period in report.get("statistics", {}).get("monthly", []):  # type: ignore[union-attr]
        for key in SUPPRESSED_MONTHLY:
            if period["metrics"][key]["count"] is not None:
                return True
    return False


def check_bundle(bundle: Path) -> list[str]:
    problems = [f"missing {name}" for name in REQUIRED if not (bundle / name).is_file()]
    if problems:
        return problems
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    for line in (bundle / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        actual = hashlib.sha256((bundle / name).read_bytes()).hexdigest()
        if actual != digest:
            problems.append(f"{name}: checksum mismatch")
        if manifest["files"].get(name, {}).get("sha256") != digest:
            problems.append(f"{name}: manifest checksum differs from SHA256SUMS")
    report = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
    if manifest.get("evidence_mode") != "redacted" or report.get("evidence_mode") != "redacted":
        problems.append("evidence mode is not redacted")
    if _has_evidence(report):
        problems.append(
            "report.json contains full evidence (input locators, exact heights of findings, "
            "or monthly nonce counts)"
        )
    return problems


def main(argv: list[str]) -> int:
    root = Path(argv[1] if len(argv) > 1 else "results")
    if not root.is_dir():
        print(f"{root} does not exist; nothing to check")
        return 0
    failures = 0
    for bundle in sorted(p for p in root.iterdir() if p.is_dir()):
        problems = check_bundle(bundle)
        status = "ok" if not problems else "FAILED"
        print(f"{bundle.name}: {status}")
        for problem in problems:
            print(f"  - {problem}")
        failures += bool(problems)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
