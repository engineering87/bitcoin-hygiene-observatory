"""Static results site: ``bho site --results results --out site``.

Builds a self-contained HTML site from the bundles written by ``bho export``:
an index of runs and one page per run with key figures, provenance, charts
drawn as inline SVG, and the tables of the report. No JavaScript, no external
assets, no dependencies.
"""

from __future__ import annotations

import html
import json
import math
import shutil
from pathlib import Path
from typing import Any

from . import __version__
from .report import format_duration, format_percent

COLORS = ("#2F6FB3", "#F2A33A", "#2E9E6A", "#C0504D", "#7A5CB8", "#5FB3F6", "#8C8C8C")

CSS = """
:root{--ink:#142131;--muted:#566676;--line:#D3DCE4;--bg:#F2F5F7;--card:#FFFFFF;
--accent:#D98A1E;--link:#1F67AE}
*{box-sizing:border-box}
body{margin:0;font-family:Charter,"Bitstream Charter","Iowan Old Style","Sitka Text",Cambria,
Georgia,serif;color:var(--ink);background:var(--bg);line-height:1.55}
a{color:var(--link)}
:focus-visible{outline:3px solid var(--accent);outline-offset:3px}
header{border-bottom:1px solid var(--line);padding:26px 0 22px}
header a{color:var(--ink)}.home{margin:0 0 10px;font-size:14px}
.wrap{max-width:1120px;margin:0 auto;padding:0 24px}
h1{margin:0;font-size:28px}h2{margin:40px 0 12px;font-size:20px}
.sub{color:var(--muted);margin-top:6px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;
margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .v{font-size:22px;font-weight:600}.card .k{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:16px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.panel h3{margin:0 0 8px;font-size:15px}
table{border-collapse:collapse;width:100%;background:var(--card);font-size:14px}
th,td{border-bottom:1px solid var(--line);padding:7px 10px;text-align:left}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600}
.pass{background:#E3F4EA;color:#1D7A46}.fail{background:#FBE5E4;color:#A33A35}
.skip,.info{background:#EEF2F6;color:#5B6B7C}
.sev-critical{color:#A33A35;font-weight:600}.sev-high{color:#C0504D}
.note{color:var(--muted);font-size:13px}
footer{color:var(--muted);font-size:13px;padding:40px 0}
svg text{font-family:inherit}
"""


def _e(value: Any) -> str:
    return html.escape(str(value))


def _btc(sats: int) -> str:
    return f"{sats / 100_000_000:,.2f} BTC"


def _pct(ratio: float | None, digits: int = 2) -> str:
    return format_percent(ratio, digits)


def _nice_max(value: float) -> float:
    """Smallest of 1, 2, 2.5, 5 times a power of ten that is at least ``value``."""
    if value <= 0:
        return 1.0
    magnitude = 10.0 ** math.floor(math.log10(value))
    for step in (1.0, 2.0, 2.5, 5.0, 10.0):
        if value <= step * magnitude * (1 + 1e-12):
            return step * magnitude
    return 10.0 * magnitude


def _fmt_axis(value: float, percent: bool) -> str:
    if percent:
        pct = value * 100
        return f"{pct:.0f}%" if pct >= 10 or pct == 0 else f"{pct:.2g}%"
    if value >= 1e6:
        return f"{value / 1e6:.3g}M"
    if value >= 1e3:
        return f"{value / 1e3:.3g}k"
    if value == int(value):
        return f"{value:,.0f}"
    return f"{value:.3g}"


def chart(
    labels: list[str],
    series: dict[str, list[float | None]],
    kind: str = "line",
    percent: bool = False,
    width: int = 520,
    height: int = 240,
) -> str:
    """Draw a line or bar chart as inline SVG."""
    left, right, top, bottom = 56, 12, 12, 48
    plot_w, plot_h = width - left - right, height - top - bottom
    values = [v for vals in series.values() for v in vals if v is not None]
    peak = max(values or [0.0])
    vmax = 1.0 if percent and peak > 0.5 else _nice_max(peak)
    n = max(len(labels), 1)
    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
        'xmlns="http://www.w3.org/2000/svg">'
    ]
    for i in range(5):
        y = top + plot_h - plot_h * i / 4
        parts.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{width - right}" y2="{y:.1f}" '
            'stroke="#DCE3EA" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{left - 6}" y="{y + 4:.1f}" font-size="11" fill="#5B6B7C" '
            f'text-anchor="end">{_e(_fmt_axis(vmax * i / 4, percent))}</text>'
        )
    step = max(1, math.ceil(n / 9))
    for i, label in enumerate(labels):
        if i % step:
            continue
        x = left + plot_w * (i + 0.5) / n
        parts.append(
            f'<text x="{x:.1f}" y="{height - bottom + 16}" font-size="11" fill="#5B6B7C" '
            f'text-anchor="middle">{_e(label)}</text>'
        )
    names = list(series)
    for s_index, name in enumerate(names):
        color = COLORS[s_index % len(COLORS)]
        vals = series[name]
        if kind == "bar":
            group = plot_w / n
            # Few periods would make very wide bars; keep them a readable width.
            bar_w = min(max(group * 0.8 / len(names), 1.0), 56.0)
            offset = (group - bar_w * len(names)) / 2
            for i, v in enumerate(vals):
                if v is None:
                    continue
                h = plot_h * v / vmax
                x = left + group * i + offset + bar_w * s_index
                parts.append(
                    f'<rect x="{x:.1f}" y="{top + plot_h - h:.1f}" width="{bar_w:.1f}" '
                    f'height="{h:.1f}" fill="{color}"/>'
                )
        else:
            points = [
                f"{left + plot_w * (i + 0.5) / n:.1f},{top + plot_h - plot_h * v / vmax:.1f}"
                for i, v in enumerate(vals)
                if v is not None
            ]
            if len(points) > 1:
                parts.append(
                    f'<polyline points="{" ".join(points)}" fill="none" stroke="{color}" '
                    'stroke-width="2.2" stroke-linejoin="round"/>'
                )
            # Markers keep short series visible: one period has no line to draw.
            if len(points) <= 36:
                radius = 4 if len(points) == 1 else 2.6
                for point in points:
                    cx, cy = point.split(",")
                    parts.append(f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="{color}"/>')
    legend_x = left
    for s_index, name in enumerate(names):
        color = COLORS[s_index % len(COLORS)]
        parts.append(
            f'<rect x="{legend_x}" y="{height - 16}" width="10" height="10" fill="{color}"/>'
        )
        parts.append(
            f'<text x="{legend_x + 14}" y="{height - 7}" font-size="11" fill="#14202E">'
            f"{_e(name)}</text>"
        )
        legend_x += 24 + 7 * len(name)
    parts.append("</svg>")
    return "".join(parts)


def _page(title: str, body: str, subtitle: str = "", home: str = "../") -> str:
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{_e(title)}</title><style>{CSS}</style></head><body>"
        f'<header><div class="wrap"><p class="home"><a href="{_e(home)}">Project home</a></p>'
        f"<h1>{_e(title)}</h1>"
        f'<div class="sub">{subtitle}</div></div></header>'
        f'<main class="wrap">{body}</main>'
        f'<footer class="wrap">Generated by Bitcoin Hygiene Observatory {_e(__version__)}. '
        "Evidence is redacted. Provided as is, without warranty; not financial, legal, or "
        "security advice. See DISCLAIMER.md and ETHICS.md in the repository."
        "</footer></body></html>"
    )


def _cards(items: list[tuple[str, str]]) -> str:
    cells = "".join(
        f'<div class="card"><div class="v">{_e(v)}</div><div class="k">{_e(k)}</div></div>'
        for k, v in items
    )
    return f'<div class="cards">{cells}</div>'


def _table(head: list[str], rows: list[list[Any]], numeric: set[int] | None = None) -> str:
    numeric = numeric or set()
    th = "".join(
        f'<th class="{"n" if i in numeric else ""}">{_e(h)}</th>' for i, h in enumerate(head)
    )
    body = "".join(
        "<tr>"
        + "".join(
            f'<td class="{"n" if i in numeric else ""}">{cell}</td>' for i, cell in enumerate(row)
        )
        + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def _panel(title: str, content: str, note: str = "") -> str:
    extra = f'<div class="note">{_e(note)}</div>' if note else ""
    return f'<div class="panel"><h3>{_e(title)}</h3>{content}{extra}</div>'


def _keys(stats: dict[str, Any]) -> list[str]:
    """Compromised keys and key usage; reports older than schema 6 have neither."""
    if "value_at_risk" not in stats:
        return []
    risk = stats["value_at_risk"]
    usage = stats["key_usage"]
    rows = [
        [
            _e(s["definition"]),
            f"{s['keys']:,}",
            f"{s['unspent_outputs']:,}",
            _btc(s["unspent_value_sats"]),
        ]
        for s in risk["by_source"].values()
    ]
    total = risk["total"]
    rows.append(
        [
            "<strong>Any of these</strong>",
            f"{total['keys']:,}",
            f"{total['unspent_outputs']:,}",
            _btc(total["unspent_value_sats"]),
        ]
    )
    return [
        "<h2>Keys</h2>",
        '<div class="grid">',
        _panel(
            "Keys with a publicly computable private key",
            _table(["Cause", "Keys", "Unspent outputs", "Unspent value"], rows, {1, 2, 3}),
            risk["note"],
        ),
        _panel(
            "Transactions signed per key",
            _table(
                ["Transactions", "Keys", "Share of keys", "Share of signatures"],
                [
                    [
                        _e(b["transactions_per_key"]),
                        f"{b['keys']:,}",
                        _pct(b["share_of_keys"]),
                        _pct(b["share_of_signatures"]),
                    ]
                    for b in usage["by_transactions_per_key"]
                ],
                {1, 2, 3},
            ),
        ),
        "</div>",
    ]


def _script_hygiene(stats: dict[str, Any]) -> list[str]:
    """Nonce grinding, multisig, and special outputs; schema 7 and later."""
    if "nonce_grinding" not in stats:
        return []
    nonce_rows = [
        [
            _e(scheme),
            f"{t['at_least_zero_bits']} bits",
            f"{t['observed']:,}",
            f"{t['expected']:,.2f}",
            "n/a" if t["z_score"] is None else f"{t['z_score']:,.1f}",
        ]
        for scheme, data in stats["nonce_grinding"]["by_scheme"].items()
        for t in data["tests"]
    ]
    multisig_rows = [
        [
            _e(context),
            f"{c['occurrences']:,}",
            f"{c['with_uncompressed_key']:,}",
            f"{c['with_duplicate_key']:,}",
            f"{c['with_invalid_key']:,}",
        ]
        for context, c in stats["multisig"]["by_context"].items()
    ]
    special_rows = [
        [_e(kind), f"{k['unspent_outputs']:,}", _btc(k["unspent_value_sats"])]
        for kind, k in stats["special_outputs"]["by_kind"].items()
    ]
    return [
        "<h2>Signatures and scripts</h2>",
        '<div class="grid">',
        _panel(
            "Nonce commitment grinding",
            _table(
                ["Scheme", "At least", "Observed", "Expected", "z score"], nonce_rows, {2, 3, 4}
            ),
            "Leading zero bits of r and R against a uniform nonce: a search for short "
            "commitments, not a test of the secret nonce.",
        ),
        _panel(
            "Multisig composition",
            _table(
                ["Where", "Policies", "Uncompressed key", "Duplicate key", "Invalid key"],
                multisig_rows or [["none", "0", "0", "0", "0"]],
                {1, 2, 3, 4},
            ),
        ),
        _panel(
            "Outputs left to anyone or to no one",
            _table(
                ["Kind", "Unspent", "Unspent value"],
                special_rows or [["none", "0", _btc(0)]],
                {1, 2},
            ),
            stats["special_outputs"]["note"],
        ),
        "</div>",
    ]


def _readiness_extras(stats: dict[str, Any]) -> list[str]:
    """Mining rewards and dust panels inside quantum readiness (schema 7)."""
    if "mining_rewards" not in stats:
        return []
    mining = stats["mining_rewards"]["yearly"]
    dust = stats["dust"]
    labels = {
        "dust": "Dust (3 sat/vB rule)",
        "uneconomical_at_10_sat_per_vb": "Below spending cost at 10 sat/vB",
        "uneconomical_at_50_sat_per_vb": "Below spending cost at 50 sat/vB",
    }
    return [
        _panel(
            "Mining rewards exposed when paid",
            chart(
                [y["period"] for y in mining],
                {
                    "Exposed": [y["exposed_share"] for y in mining],
                    "Sent to revealed keys": [y["sent_to_revealed_keys_share"] for y in mining],
                },
                percent=True,
            ),
        ),
        _panel(
            "Dust and uneconomical outputs",
            _table(
                ["Threshold", "Outputs", "Exposed value"],
                [
                    [
                        label,
                        f"{dust[name]['total']['outputs']:,}",
                        _btc(dust[name]["total"]["exposed_value_sats"]),
                    ]
                    for name, label in labels.items()
                ],
                {1, 2},
            ),
        ),
    ]


def _readiness(
    q: dict[str, Any] | None, unit: str = "year", stats: dict[str, Any] | None = None
) -> list[str]:
    """Quantum readiness panels; reports older than schema 5 have none."""
    if not q:
        return []
    series = "monthly" if unit == "month" else "yearly"
    history = q["history"][series]
    hist_years = [p["period"] for p in history]
    new = q["new_outputs"][series]
    conc = q["concentration"]
    needed = conc["units_holding_share_of_exposed_value"]
    migration = q["migration"]
    return [
        "<h2>Quantum readiness</h2>",
        '<div class="grid">',
        _panel(
            f"Exposed value at each {unit} end (BTC)",
            chart(
                hist_years,
                {
                    "By design": [p["inherent_value_sats"] / 1e8 for p in history],
                    "By reuse": [p["revealed_value_sats"] / 1e8 for p in history],
                    "Hash protected": [p["hash_protected_value_sats"] / 1e8 for p in history],
                },
            ),
        ),
        _panel(
            "New value that is exposed from the start",
            chart(
                [r["period"] for r in new],
                {
                    "Exposed by design": [r["exposed_by_design_share"] for r in new],
                    "Sent to revealed hashes": [
                        r["reused_at_creation_share_of_hashed"] for r in new
                    ],
                    "Taproot": [r["taproot_share"] for r in new],
                },
                percent=True,
            ),
        ),
        _panel(
            "Concentration of exposed value",
            _table(
                ["Share of exposed value", "Units holding it"],
                [[share, f"{(n or 0):,}"] for share, n in needed.items()],
                numeric={1},
            ),
            f"{conc['units']:,} units hold exposed value"
            + (
                f" ({conc['units_identified_by_key']:,} identified by public key, "
                f"{conc['units'] - conc['units_identified_by_key']:,} by locking script)"
                if "units_identified_by_key" in conc
                else ""
            )
            + ". No key is identified.",
        ),
        _panel(
            "Migration capacity (time of block space)",
            _table(
                ["Set", "Outputs", "Count", "All blocks", "25%", "10%"],
                [
                    [
                        _e(sc["set"]),
                        _e(sc["threshold"]),
                        f"{sc['outputs']:,}",
                        format_duration(sc["days_of_blocks"]["100%"]),
                        format_duration(sc["days_of_blocks"]["25%"]),
                        format_duration(sc["days_of_blocks"]["10%"]),
                    ]
                    for sc in migration["scenarios"]
                ],
                numeric={2, 3, 4, 5},
            ),
            migration["assumptions"]["note"],
        ),
        _panel(
            "Cost of a post-quantum spend",
            _table(
                ["Scheme", "Input vbytes", "Throughput vs today"],
                [
                    [_e(c["scheme"]), f"{c['input_vbytes']:,}", _pct(c["throughput_vs_today"], 1)]
                    for c in migration["post_quantum_spend_cost"]
                ],
                numeric={1, 2},
            ),
        ),
        *_readiness_extras(stats or {}),
        "</div>",
    ]


def run_page(report: dict[str, Any], manifest: dict[str, Any]) -> str:
    """Render the page of one run."""
    stats = report["statistics"]
    rules = {r["id"]: r for r in report["rules"]}
    qx = rules["KH-QX-001"]["result"]
    cov = report["coverage"]
    yearly = stats["yearly"]
    years = [y["period"] for y in yearly]
    # Short ranges (a pilot, a test network) say more month by month.
    unit = "month" if len(yearly) < 3 and stats.get("monthly") else "year"
    trend = stats["monthly"] if unit == "month" else yearly
    periods = [p["period"] for p in trend]

    verification = manifest.get("verification")
    v_status = verification["status"] if verification else "not run"
    node = manifest.get("node") or {}
    subtitle = (
        f"{_e(report['chain'])} · heights {cov['from_height']:,} to {cov['to_height']:,} · "
        f"generated {_e(report['generated_at'])}"
    )
    body = [
        _cards(
            [
                ("Blocks examined", f"{stats['population']['blocks']:,}"),
                ("Signatures extracted", f"{stats['signatures']['signatures']:,}"),
                (
                    "Inputs with a signature",
                    _pct(stats["extraction_coverage"]["share_with_signature"]),
                ),
                ("Repeated nonce groups", f"{stats['nonce_reuse']['flagged_groups']:,}"),
                ("Known nonce signatures", f"{rules['KH-NR-004']['result']['signatures']:,}"),
                ("Quantum exposed value", _btc(qx["exposed_unspent_total"]["value_sats"])),
                ("Exposed share of supply", _pct(qx["exposed_share_of_issued_supply"])),
                ("Schnorr share", _pct(stats["signatures"]["schnorr_share"])),
                *(
                    [
                        (
                            "Value on compromised keys",
                            _btc(stats["value_at_risk"]["total"]["unspent_value_sats"]),
                        ),
                        (
                            "Keys reused across transactions",
                            _pct(stats["key_usage"]["reused_share_of_keys"]),
                        ),
                    ]
                    if "value_at_risk" in stats
                    else []
                ),
            ]
        ),
        "<h2>Provenance</h2>",
        _table(
            ["Item", "Value"],
            [
                ["Tool version", _e(report["tool"]["version"])],
                ["Bitcoin Core", _e(node.get("subversion") or "not recorded")],
                ["Last block hash", f"<code>{_e(cov['to_block_hash'])}</code>"],
                [
                    "Verification (bho verify)",
                    f'<span class="badge {_e(v_status)}">{_e(v_status)}</span>',
                ],
                ["Caveats", _e("; ".join(report["caveats"]) or "none")],
            ],
        ),
        "<h2>Trends</h2>",
        '<div class="grid">',
        _panel(
            "Signature schemes and encoding practice",
            chart(
                periods,
                {
                    "Schnorr share": [y["schnorr_share"] for y in trend],
                    "Low-R share (ECDSA)": [y["metrics"]["low_r"]["rate"] for y in trend],
                    "High-S share (ECDSA)": [y["metrics"]["high_s"]["rate"] for y in trend],
                },
                percent=True,
            ),
        ),
        _panel(
            f"Signatures per {unit}",
            chart(periods, {"Signatures": [y["signatures"] for y in trend]}, kind="bar"),
        ),
        _panel(
            "Nonce findings per year (signatures)",
            chart(
                years,
                {
                    "Repeated nonce": [y["metrics"]["repeated_nonce"]["count"] for y in yearly],
                    "Known nonce": [y["metrics"]["known_nonce"]["count"] for y in yearly],
                },
                kind="bar",
            ),
        ),
        _panel(
            "Exposed unspent value by creation year (BTC)",
            chart(
                [str(y["year"]) for y in qx["exposed_by_creation_year"]],
                {"Exposed BTC": [y["value_sats"] / 1e8 for y in qx["exposed_by_creation_year"]]},
                kind="bar",
            ),
        ),
        "</div>",
        "<h2>Quantum exposure</h2>",
        '<div class="grid">',
        _panel(
            "By mechanism",
            _table(
                ["Mechanism", "Outputs", "Value"],
                [
                    [
                        "By design (P2PK, bare multisig, Taproot)",
                        f"{qx['exposed_by_mechanism']['inherent']['outputs']:,}",
                        _btc(qx["exposed_by_mechanism"]["inherent"]["value_sats"]),
                    ],
                    [
                        "Revealed by a spend (reuse)",
                        f"{qx['exposed_by_mechanism']['revealed_by_spend']['outputs']:,}",
                        _btc(qx["exposed_by_mechanism"]["revealed_by_spend"]["value_sats"]),
                    ],
                    [
                        "Hash protected (not exposed)",
                        f"{qx['hash_protected_unspent_total']['outputs']:,}",
                        _btc(qx["hash_protected_unspent_total"]["value_sats"]),
                    ],
                ],
                numeric={1, 2},
            ),
        ),
        _panel(
            "By dormancy",
            _table(
                ["Unspent for", "Outputs", "Value"],
                [
                    [_e(b["unspent_for"]), f"{b['outputs']:,}", _btc(b["value_sats"])]
                    for b in qx["exposed_by_dormancy"]
                ],
                numeric={1, 2},
            ),
            "Long dormant exposed value may belong to lost keys that can never migrate.",
        ),
        _panel(
            "By output class",
            _table(
                ["Class", "Exposed outputs", "Exposed value"],
                [
                    [_e(cls), f"{v['outputs']:,}", _btc(v["value_sats"])]
                    for cls, v in qx["exposed_unspent_by_class"].items()
                ],
                numeric={1, 2},
            ),
        ),
        _panel(
            "By output value",
            _table(
                ["Value range", "Outputs", "Value"],
                [
                    [_e(b["bucket"]), f"{b['outputs']:,}", _btc(b["value_sats"])]
                    for b in qx["exposed_by_value"]
                ],
                numeric={1, 2},
            ),
        ),
        "</div>",
        *_keys(stats),
        *_script_hygiene(stats),
        *_readiness(report.get("quantum"), unit, stats),
        "<h2>Rules</h2>",
        _table(
            ["Rule", "Severity", "Title", "Findings"],
            [
                [
                    _e(r["id"]),
                    f'<span class="sev-{_e(r["severity"])}">{_e(r["severity"])}</span>',
                    _e(r["title"]),
                    f"{r['findings']:,}",
                ]
                for r in report["rules"]
            ],
            numeric={3},
        ),
        "<h2>Practice rates</h2>",
        _table(
            ["Metric", "Count", "Denominator", "Rate"],
            [
                [_e(m["label"]), f"{m['count']:,}", _e(m["denominator"]), _pct(m["rate"], 4)]
                for m in stats["signatures"]["metrics"].values()
            ],
            numeric={1, 3},
        ),
        "<h2>Extraction coverage</h2>",
        _table(
            ["Spent output class", "Inputs", "With signature", "Share"],
            [
                [
                    _e(cls),
                    f"{c['inputs']:,}",
                    f"{c['with_signature']:,}",
                    _pct(c["share_with_signature"]),
                ]
                for cls, c in stats["extraction_coverage"]["by_spent_output_class"].items()
            ],
            numeric={1, 2, 3},
        ),
        "<h2>Downloads</h2>",
        "<p>"
        + " · ".join(
            f'<a href="{_e(name)}">{_e(name)}</a>'
            for name in ("report.md", "report.json", "yearly.csv", "monthly.csv", "manifest.json")
        )
        + ' · <a href="SHA256SUMS">SHA256SUMS</a></p>',
    ]
    return _page("Bitcoin Hygiene Observatory", "".join(body), subtitle, home="../../")


def build_site(results_dir: str, out_dir: str) -> list[str]:
    """Build the site from every bundle under ``results_dir``. Return run names."""
    root = Path(results_dir)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    runs = []
    for bundle in sorted(p for p in root.iterdir() if (p / "manifest.json").is_file()):
        manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
        report = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        target = out / bundle.name
        target.mkdir(parents=True, exist_ok=True)
        for item in bundle.iterdir():
            if item.is_file():
                shutil.copy2(item, target / item.name)
        (target / "index.html").write_text(run_page(report, manifest), encoding="utf-8")
        runs.append((bundle.name, report, manifest))

    rows = []
    for name, report, manifest in sorted(runs, key=lambda r: r[0], reverse=True):
        cov = report["coverage"]
        qx = next(r for r in report["rules"] if r["id"] == "KH-QX-001")["result"]
        status = (manifest.get("verification") or {}).get("status", "not run")
        rows.append(
            [
                f'<a href="{_e(name)}/">{_e(name)}</a>',
                f"{cov['from_height']:,} to {cov['to_height']:,}",
                _e(report["tool"]["version"]),
                _btc(qx["exposed_unspent_total"]["value_sats"]),
                f'<span class="badge {_e(status)}">{_e(status)}</span>',
            ]
        )
    body = "<h2>Published runs</h2>" + (
        _table(["Run", "Heights", "Tool", "Exposed value", "Verification"], rows, numeric={3})
        if rows
        else "<p>No runs published yet.</p>"
    )
    (out / "index.html").write_text(
        _page(
            "Bitcoin Hygiene Observatory",
            body,
            "Open census of key and signature hygiene and quantum exposure on Bitcoin",
        ),
        encoding="utf-8",
    )
    return [name for name, _, _ in runs]
