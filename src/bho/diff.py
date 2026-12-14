"""Comparison of two report objects (``bho diff OLD.json NEW.json``)."""

from __future__ import annotations

from typing import Any


def _rule_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["id"]: r for r in report["rules"]}


def _qx(report: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = _rule_map(report)["KH-QX-001"]["result"]
    return result


def compare(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Return the differences between two reports as a JSON-ready object."""
    old_rules, new_rules = _rule_map(old), _rule_map(new)
    rules = []
    for rule_id, rule in new_rules.items():
        before = old_rules.get(rule_id, {}).get("findings")
        after = rule["findings"]
        rules.append(
            {
                "id": rule_id,
                "title": rule["title"],
                "before": before,
                "after": after,
                "change": None if before is None else after - before,
            }
        )

    old_m = old["statistics"]["signatures"]["metrics"]
    new_m = new["statistics"]["signatures"]["metrics"]
    rates = []
    for key, metric in new_m.items():
        before = old_m.get(key, {}).get("rate")
        after = metric["rate"]
        rates.append(
            {
                "metric": key,
                "label": metric["label"],
                "before": before,
                "after": after,
                "change_points": None
                if before is None or after is None
                else round((after - before) * 100, 6),
            }
        )

    old_q, new_q = _qx(old), _qx(new)
    exposure = {
        "value_sats_before": old_q["exposed_unspent_total"]["value_sats"],
        "value_sats_after": new_q["exposed_unspent_total"]["value_sats"],
        "outputs_before": old_q["exposed_unspent_total"]["outputs"],
        "outputs_after": new_q["exposed_unspent_total"]["outputs"],
        "by_class": {
            cls: {
                "before": old_q["exposed_unspent_by_class"].get(cls, {}).get("value_sats", 0),
                "after": new_q["exposed_unspent_by_class"].get(cls, {}).get("value_sats", 0),
            }
            for cls in sorted(
                set(old_q["exposed_unspent_by_class"]) | set(new_q["exposed_unspent_by_class"])
            )
        },
    }
    return {
        "old": {"coverage": old["coverage"], "tool": old["tool"]},
        "new": {"coverage": new["coverage"], "tool": new["tool"]},
        "comparable": old.get("chain") == new.get("chain"),
        "rules": rules,
        "rates": rates,
        "exposure": exposure,
    }


def _btc(sats: int) -> str:
    return f"{sats / 100_000_000:,.8f} BTC"


def _signed_btc(sats: int) -> str:
    return ("+" if sats > 0 else "") + _btc(sats)


def render_diff(diff: dict[str, Any]) -> str:
    """Render a comparison as Markdown."""
    o, n = diff["old"]["coverage"], diff["new"]["coverage"]
    lines = [
        "# Bitcoin Hygiene Observatory: comparison",
        "",
        f"- Before: heights {o['from_height']} to {o['to_height']}, "
        f"tool {diff['old']['tool']['version']}",
        f"- After: heights {n['from_height']} to {n['to_height']}, "
        f"tool {diff['new']['tool']['version']}",
    ]
    if not diff["comparable"]:
        lines.append("- Warning: the two reports cover different chains.")
    e = diff["exposure"]
    lines += [
        "",
        "## Quantum exposure",
        "",
        "| Class | Before | After | Change |",
        "| --- | ---: | ---: | ---: |",
    ]
    for cls, v in e["by_class"].items():
        lines.append(
            f"| {cls} | {_btc(v['before'])} | {_btc(v['after'])} | "
            f"{_signed_btc(v['after'] - v['before'])} |"
        )
    lines += [
        f"| total | {_btc(e['value_sats_before'])} | {_btc(e['value_sats_after'])} | "
        f"{_signed_btc(e['value_sats_after'] - e['value_sats_before'])} |",
        "",
        "## Rule findings",
        "",
        "| Rule | Title | Before | After | Change |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for r in diff["rules"]:
        before = "n/a" if r["before"] is None else f"{r['before']:,}"
        change = "n/a" if r["change"] is None else f"{r['change']:+,}"
        lines.append(f"| {r['id']} | {r['title']} | {before} | {r['after']:,} | {change} |")
    lines += [
        "",
        "## Practice rates",
        "",
        "| Metric | Before | After | Change (points) |",
        "| --- | ---: | ---: | ---: |",
    ]
    for r in diff["rates"]:

        def pct(x: float | None) -> str:
            return "n/a" if x is None else f"{x * 100:.4f}%"

        change = "n/a" if r["change_points"] is None else f"{r['change_points']:+.4f}"
        lines.append(f"| {r['label']} | {pct(r['before'])} | {pct(r['after'])} | {change} |")
    return "\n".join([*lines, ""])
