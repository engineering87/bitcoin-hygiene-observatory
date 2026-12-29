"""Report assembly in JSON, Markdown, and CSV."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from . import __version__, hygiene, security, sigpass
from .quantum import quantum_statistics
from .rules import classify_nonces, evaluate
from .stats import SIGNATURE_METRICS, compute_statistics
from .store import SCHEMA_VERSION, Store

REPORT_SCHEMA_VERSION = "9"


def build_report(
    store: Store, evidence: str = "redacted", max_evidence: int = 25, cache: bool = True
) -> dict[str, Any]:
    """Build the full report object. Builds missing indexes first.

    A report depends only on the scanned data and the options, so it is kept
    in the database (``report_cache``) until the next block is written: the
    Markdown, CSV, and JSON formats and ``bho export`` then cost one build
    instead of one each. The returned object is always the JSON form, so a
    cached and a fresh report render identically.
    """
    if not store.indexes_ready():
        store.ensure_indexes()
    coverage = store.coverage()
    cache_key = json.dumps(
        [
            REPORT_SCHEMA_VERSION,
            __version__,
            store.get_meta("chain"),
            evidence,
            max_evidence,
            coverage,
        ],
        sort_keys=True,
    )
    if cache:
        cached = store.cached_report(cache_key)
        if cached is not None:
            return cached
    report: dict[str, Any] = json.loads(json.dumps(_build(store, coverage, evidence, max_evidence)))
    store.cache_report(cache_key, report)
    return report


def _build(
    store: Store, coverage: dict[str, Any], evidence: str, max_evidence: int
) -> dict[str, Any]:
    sigpass.prepare(store.conn)
    nonces = classify_nonces(store.conn)
    usage = security.key_usage(store.conn)
    at_risk = security.value_at_risk(store.conn, nonces)
    rules = evaluate(
        store.conn,
        evidence=evidence,
        max_evidence=max_evidence,
        nonces=nonces,
        usage=usage,
        at_risk=at_risk,
    )
    statistics = compute_statistics(store.conn, nonces, usage["attributed_keys"])
    if evidence == "redacted":
        _suppress_monthly_findings(statistics["monthly"])
    statistics["key_usage"] = usage
    statistics["value_at_risk"] = at_risk
    statistics["nonce_grinding"] = hygiene.nonce_grinding(store.conn)
    statistics["multisig"] = hygiene.multisig_composition(store.conn)
    tapscript = statistics["signatures_by_input_type"].get("p2tr-script", {})
    statistics["unattributed_tapscript"] = hygiene.script_shapes(
        store.conn, int(tapscript.get("signatures", 0))
    )
    statistics["special_outputs"] = hygiene.special_outputs(store.conn)
    statistics["mining_rewards"] = hygiene.mining_rewards(store.conn)
    statistics["holding_time"] = hygiene.holding_time(store.conn)
    statistics["dust"] = hygiene.dust(store.conn)
    quantum = quantum_statistics(store.conn, statistics["yearly"])
    quantum["exposure_age"] = security.exposure_age(store.conn)
    caveats = []
    if store.get_meta("chain") == "synthetic":
        caveats.append(
            "Synthetic data generated for demonstration. These figures are not observations "
            "of Bitcoin or of any other network."
        )
    if coverage["gaps"]:
        caveats.append("The scanned range has gaps; all figures are incomplete.")
    if coverage["from_height"] not in (None, 0):
        caveats.append(
            "The scan does not start at genesis; nonce reuse against earlier signatures "
            "and exposure of earlier outputs are not covered."
        )
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "database_schema_version": SCHEMA_VERSION,
        "tool": {"name": "bitcoin-hygiene-observatory", "version": __version__},
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "chain": store.get_meta("chain"),
        "coverage": coverage,
        "evidence_mode": evidence,
        "evidence_locators": "height:tx_index:vin",
        "caveats": caveats,
        "statistics": statistics,
        "quantum": quantum,
        "rules": rules,
    }


# Rare findings whose month would narrow the search for affected signatures to a
# few thousand blocks. Redacted reports keep them per year only.
MONTHLY_SUPPRESSED_METRICS = ("repeated_nonce", "known_nonce", "trivial_key")


def _suppress_monthly_findings(monthly: list[dict[str, Any]]) -> None:
    for period in monthly:
        for key in MONTHLY_SUPPRESSED_METRICS:
            period["metrics"][key] = {"count": None, "rate": None, "suppressed": True}


def resolve_locators(report: dict[str, Any], node: Any) -> int:
    """Replace ``height:tx_index:vin`` locators with ``txid:vin`` using the node.

    Returns the number of locators resolved. Each distinct block is fetched
    once with ``getblock <hash> 1``.
    """
    cache: dict[int, list[str]] = {}

    def txids(height: int) -> list[str]:
        if height not in cache:
            block_hash = node.call("getblockhash", height)
            cache[height] = list(node.call("getblock", block_hash, 1)["tx"])
        return cache[height]

    def convert(locators: list[str]) -> list[str]:
        out = []
        for loc in locators:
            height, tx_index, vin = (int(x) for x in loc.split(":"))
            out.append(f"{txids(height)[tx_index]}:{vin}")
        return out

    resolved = 0
    for rule in report["rules"]:
        result = rule["result"]
        for group in [*result.get("groups", []), *result.get("by_nonce", [])]:
            if "inputs" in group:
                group["inputs"] = convert(group["inputs"])
                resolved += len(group["inputs"])
        if "sample_inputs" in result:
            result["sample_inputs"] = convert(result["sample_inputs"])
            resolved += len(result["sample_inputs"])
    report["evidence_locators"] = "txid:vin"
    return resolved


def _btc(sats: int) -> str:
    return f"{sats / 100_000_000:,.8f} BTC"


def format_percent(ratio: float | None, digits: int = 2) -> str:
    """A share as a percentage that never rounds a partial share to 0% or 100%.

    818,212 of 818,220 is ">99.99%", not "100.00%", and 1 in a million is
    "<0.01%", not "0.00%": rounding must not hide that some items differ.
    """
    if ratio is None:
        return "n/a"
    percent = ratio * 100
    step = 10.0**-digits
    if 0 < percent < step:
        return f"<{step:.{digits}f}%"
    if 100 - step < percent < 100:
        return f">{100 - step:.{digits}f}%"
    return f"{percent:.{digits}f}%"


def _pct(ratio: float | None, digits: int = 4) -> str:
    return format_percent(ratio, digits)


def format_duration(days: float) -> str:
    """Days with precision that stays readable from minutes to years."""
    if days == 0:
        return "0"
    if days >= 10:
        return f"{days:,.0f} days"
    if days >= 1:
        return f"{days:.1f} days"
    hours = days * 24
    if hours >= 1:
        return f"{hours:.1f} hours"
    return f"{hours * 60:.1f} minutes"


def _span(item: dict[str, Any]) -> str:
    """Height range in full evidence, year range in redacted reports."""
    if "first_height" in item:
        return f"heights {item['first_height']} to {item['last_height']}"
    first, last = item.get("first_year"), item.get("last_year")
    if first is None:
        return "n/a"
    return str(first) if first == last else f"{first} to {last}"


def _utc(timestamp: int | None) -> str:
    if timestamp is None:
        return "n/a"
    return datetime.fromtimestamp(int(timestamp), timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _rule(report: dict[str, Any], rule_id: str) -> dict[str, Any]:
    rules: list[dict[str, Any]] = report["rules"]
    return next(r for r in rules if r["id"] == rule_id)


def render_markdown(report: dict[str, Any]) -> str:
    """Render a human readable summary of a report object."""
    cov = report["coverage"]
    stats = report["statistics"]
    lines = [
        "# Bitcoin Hygiene Observatory report",
        "",
        f"- Tool: bitcoin-hygiene-observatory {report['tool']['version']}",
        f"- Chain: {report['chain']}",
        f"- Heights: {cov['from_height']} to {cov['to_height']} ({cov['blocks_scanned']} blocks)",
        f"- Last block hash: `{cov['to_block_hash']}`",
        f"- Chain state as of: {_utc(stats['population']['last_block_time'])} "
        f"(first block: {_utc(stats['population']['first_block_time'])})",
        f"- Evidence mode: {report['evidence_mode']}",
        f"- Generated: {report['generated_at']}",
        "",
        "Every figure is an exact count over every block in the range: a census, not a "
        "sample. The one exception is the migration capacity model, an estimate with stated "
        "assumptions. Rates are shares of the stated denominator. Values are in "
        "BTC with all eight decimals. Aggregates never identify a key, address, or "
        "transaction.",
        "",
        "Provided as is, without warranty, for research, auditing, and coordinated "
        "disclosure. Not financial, legal, or security advice. Using these results to take "
        "funds you do not own is prohibited. See DISCLAIMER.md and ETHICS.md in the project "
        "repository.",
        "",
    ]
    if report["evidence_mode"] == "full":
        lines += [
            "> **Restricted: full evidence.** This report lists inputs and block heights behind "
            "findings. Share it only privately for coordinated disclosure, never publish it "
            "while the affected keys hold funds, and never use it to move funds you do not "
            "own.",
            "",
        ]
    if report["caveats"]:
        lines += ["## Caveats", "", *[f"- {c}" for c in report["caveats"]], ""]
    lines += _key_figures(report)
    lines += _coverage_table(stats)
    lines += _rates_table(stats)
    lines += _distribution("Signatures by input type", stats["signatures_by_input_type"])
    lines += _distribution("Signatures by sighash type", stats["signatures_by_sighash"])
    lines += _rule_summary(report)
    lines += _nonce_sections(report)
    lines += _risk_section(stats["value_at_risk"])
    lines += _usage_section(stats["key_usage"])
    lines += _nonce_grinding_section(stats["nonce_grinding"])
    lines += _multisig_section(stats["multisig"])
    lines += _shapes_section(stats["unattributed_tapscript"])
    lines += _special_section(stats["special_outputs"])
    lines += _quantum_section(_rule(report, "KH-QX-001")["result"])
    lines += _readiness_section(report["quantum"])
    lines += _mining_section(stats["mining_rewards"])
    lines += _holding_section(stats["holding_time"])
    lines += _dust_section(stats["dust"])
    lines += _yearly_table(stats["yearly"])
    lines += _yearly_rates(stats["yearly"])
    lines += _yearly_types(stats["yearly"])
    return "\n".join(lines)


def _key_figures(report: dict[str, Any]) -> list[str]:
    stats = report["statistics"]
    pop = stats["population"]
    sig = stats["signatures"]
    nr = stats["nonce_reuse"]
    qx = _rule(report, "KH-QX-001")["result"]
    known = _rule(report, "KH-NR-004")["result"]
    burned = _rule(report, "KH-KEY-004")["result"]["total"]
    usage = stats["key_usage"]
    risk = stats["value_at_risk"]["total"]
    mech = qx["exposed_by_mechanism"]
    return [
        "## Key figures",
        "",
        "| Measure | Value |",
        "| --- | ---: |",
        "| **Scope** | |",
        f"| Blocks examined | {pop['blocks']:,} |",
        f"| Transactions | {pop['transactions']:,} |",
        f"| Inputs (excluding coinbase) | {pop['inputs']:,} |",
        "| **Signatures** | |",
        f"| Signatures extracted | {sig['signatures']:,} |",
        f"| Inputs with an extracted signature | "
        f"{_pct(stats['extraction_coverage']['share_with_signature'], 2)} |",
        f"| Schnorr share of signatures | {_pct(sig['schnorr_share'], 2)} |",
        f"| Signatures with attributed key | {_pct(sig['attributed_share'], 2)} |",
        f"| Low-R share of ECDSA signatures | {_pct(sig['metrics']['low_r']['rate'], 2)} |",
        "| **Keys** | |",
        f"| Distinct attributed keys | {pop['distinct_attributed_keys']:,} |",
        f"| Keys reused across transactions | {usage['reused_keys']:,} "
        f"({_pct(usage['reused_share_of_keys'], 2)}) |",
        f"| Signatures made by reused keys | {_pct(usage['signatures_by_reused_keys_share'], 2)} |",
        f"| Repeated nonce groups (KH-NR-001 to 003) | {nr['flagged_groups']:,} |",
        f"| Keys in repeated nonce groups | {nr['keys_in_flagged_groups']:,} "
        f"({_pct(nr['share_of_attributed_keys'], 2)}) |",
        f"| Signatures with a publicly known nonce | {known['signatures']:,} |",
        f"| Keys with a publicly computable private key | {risk['keys']:,} |",
        f"| Unspent value on those keys | {_btc(risk['unspent_value_sats'])} "
        f"({risk['unspent_outputs']:,} outputs) |",
        "| **Quantum exposure** | |",
        f"| Exposed unspent value | {_btc(qx['exposed_unspent_total']['value_sats'])} |",
        f"| Of which exposed by design | {_btc(mech['inherent']['value_sats'])} |",
        f"| Of which exposed by reuse | {_btc(mech['revealed_by_spend']['value_sats'])} |",
        f"| Exposed share of issued supply | {_pct(qx['exposed_share_of_issued_supply'], 2)} |",
        f"| Exposed share of tracked unspent value | "
        f"{_pct(qx['exposed_share_of_tracked_value'], 2)} |",
        f"| Burned to invalid keys | {_btc(burned['value_sats'])} |",
        "",
    ]


def _risk_section(risk: dict[str, Any]) -> list[str]:
    total = risk["total"]
    lines = [
        "## Compromised keys and value at risk",
        "",
        "Keys whose private key anyone can compute from public data, and the unspent value "
        "still locked to them. Funds there can be taken by anyone who runs the computation.",
        "",
        "| Cause | Keys | Unspent outputs | Unspent value |",
        "| --- | ---: | ---: | ---: |",
    ]
    for source in risk["by_source"].values():
        lines.append(
            f"| {source['definition']} | {source['keys']:,} | {source['unspent_outputs']:,} | "
            f"{_btc(source['unspent_value_sats'])} |"
        )
    lines += [
        f"| Any of these (each key once) | {total['keys']:,} | {total['unspent_outputs']:,} | "
        f"{_btc(total['unspent_value_sats'])} |",
        "",
    ]
    if total["by_class"]:
        lines += ["| Output class | Outputs | Value |", "| --- | ---: | ---: |"]
        for cls, c in total["by_class"].items():
            lines.append(f"| {cls} | {c['outputs']:,} | {_btc(c['value_sats'])} |")
        lines.append("")
    return [*lines, f"_{risk['note']}_", ""]


def _nonce_grinding_section(nr: dict[str, Any]) -> list[str]:
    lines = [
        "## Nonce commitment grinding",
        "",
        "Leading zero bits of every nonce commitment (r, or the x coordinate of R), against a "
        "uniform nonce. Counts well above the expectation mean that some signer searched for "
        "short commitments, to shrink signatures or to reuse values from a small known set. "
        "The test cannot see a biased secret nonce: x(kG) looks uniform whatever the bias of "
        "k, so detecting weak nonces needs the signed message digests, which bho never "
        "computes. ECDSA is tested on signatures whose r is already below 2^255, which "
        "removes the effect of standard low-R grinding.",
        "",
    ]
    if not nr["by_scheme"]:
        return [*lines, "No signatures.", ""]
    lines += [
        "| Scheme | At least | Observed | Expected | Ratio | z score |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for scheme, data in nr["by_scheme"].items():
        lines.append(
            f"| {scheme} | 32 bits or more, left out | "
            f"{data.get('short_nonce_signatures', 0):,} | | | |"
        )
        for t in data["tests"]:
            ratio = "n/a" if t["ratio"] is None else f"{t['ratio']:,.2f}"
            z = "n/a" if t["z_score"] is None else f"{t['z_score']:,.1f}"
            lines.append(
                f"| {scheme} | {t['at_least_zero_bits']} bits | {t['observed']:,} | "
                f"{t['expected']:,.2f} | {ratio} | {z} |"
            )
    return [*lines, "", f"_{nr['note']}_", ""]


def _multisig_section(ms: dict[str, Any]) -> list[str]:
    lines = ["## Multisig composition", ""]
    if not ms["by_context"]:
        return [*lines, "No multisig policies found.", ""]
    lines += [
        "| Where | Occurrences | 1-of-1 | 1-of-many | Uncompressed key | Duplicate key | "
        "Invalid key | Most common policies |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for context, c in ms["by_context"].items():
        common = ", ".join(
            f"{p['policy']} ({format_percent(p['share'], 1)})" for p in c["by_policy"][:3]
        )
        lines.append(
            f"| {context} | {c['occurrences']:,} | {c['one_of_one']:,} | {c['one_of_many']:,} | "
            f"{c['with_uncompressed_key']:,} | {c['with_duplicate_key']:,} | "
            f"{c['with_invalid_key']:,} | {common} |"
        )
    return [*lines, "", f"_{ms['note']}_", ""]


def _shapes_section(sh: dict[str, Any]) -> list[str]:
    lines = ["## Tapscript signatures without a key", ""]
    if not sh["unattributed_signatures"]:
        return [*lines, "Every tapscript signature was tied to the key that checked it.", ""]
    lines += [
        f"{sh['unattributed_signatures']:,} of {sh['tapscript_signatures']:,} tapscript "
        f"signatures ({_pct(sh['unattributed_share'], 2)}), in "
        f"{sh['unattributed_inputs']:,} inputs, have no key.",
        "",
        "| Script shape | Inputs | Signatures | Share | When |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for row in sh["by_shape"]:
        when = (
            row["first_year"]
            if row["first_year"] == row["last_year"]
            else f"{row['first_year']} to {row['last_year']}"
        )
        lines.append(
            f"| `{row['shape']}` | {row['inputs']:,} | {row['signatures']:,} | "
            f"{_pct(row['share'], 2)} | {when} |"
        )
    other = sh["other_shapes"]
    if other["signatures"]:
        lines.append(f"| other shapes | {other['inputs']:,} | {other['signatures']:,} | | |")
    return [*lines, "", f"_{sh['note']}_", ""]


def _special_section(sp: dict[str, Any]) -> list[str]:
    lines = ["## Outputs left to anyone or to no one", ""]
    if not sp["by_kind"]:
        return [*lines, "No anchor, future witness version, or invalid witness v0 outputs.", ""]
    lines += [
        "| Kind | Created | Created value | Spent | Unspent | Unspent value |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for k in sp["by_kind"].values():
        lines.append(
            f"| {k['definition']} | {k['created_outputs']:,} | {_btc(k['created_value_sats'])} | "
            f"{k['spent_outputs']:,} | {k['unspent_outputs']:,} | "
            f"{_btc(k['unspent_value_sats'])} |"
        )
    return [*lines, "", f"_{sp['note']}_", ""]


def _mining_section(mr: dict[str, Any]) -> list[str]:
    lines = [
        "### Mining rewards",
        "",
        f"{_btc(mr['exposed_value_sats'])} of {_btc(mr['value_sats'])} paid in coinbase outputs "
        f"({format_percent(mr['exposed_share'])}) went to keys that were exposed when paid.",
        "",
    ]
    if mr["yearly"]:
        lines += [
            "| Year | Coinbase value | Exposed | Exposed by design | Sent to revealed keys |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
        for y in mr["yearly"]:
            lines.append(
                f"| {y['period']} | {_btc(y['value_sats'])} | "
                f"{format_percent(y['exposed_share'])} | "
                f"{_btc(y['exposed_by_design_value_sats'])} | "
                f"{_btc(y['sent_to_revealed_keys_value_sats'])} |"
            )
    return [*lines, "", f"_{mr['note']}_", ""]


def _holding_section(ht: dict[str, Any]) -> list[str]:
    lines = [
        "### How long value waits before it moves",
        "",
        "Age of tracked outputs when spent, and, for outputs that were exposed when spent, how "
        "long their key had been public. Exposed value that moves quickly leaves a short window "
        "for a long-range attack; exposed value that sits for years leaves a long one.",
        "",
        "| Age | Spent outputs | Value | Exposed for | Exposed outputs | Exposed value |",
        "| --- | ---: | ---: | --- | ---: | ---: |",
    ]
    for a, e in zip(ht["age_at_spend"], ht["exposed_before_spend"], strict=True):
        lines.append(
            f"| {a['age']} | {a['outputs']:,} | {_btc(a['value_sats'])} | {e['exposed_for']} | "
            f"{e['outputs']:,} | {_btc(e['value_sats'])} |"
        )
    short = ht.get("short_exposure_yearly", [])
    if short:
        lines += [
            "",
            "Value spent each year, split by when its key became public: before the spend "
            "(long exposure) or only in the spend itself (short exposure, the window between "
            "broadcast and confirmation).",
            "",
            "| Year | Spent value | Long exposure | Short exposure | Short share |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
        for row in short:
            lines.append(
                f"| {row['period']} | {_btc(row['spent_value_sats'])} | "
                f"{_btc(row['long_exposure_value_sats'])} | "
                f"{_btc(row['short_exposure_value_sats'])} | "
                f"{format_percent(row['short_exposure_share'])} |"
            )
    return [*lines, "", f"_{ht['note']}_", ""]


def _dust_section(dust: dict[str, Any]) -> list[str]:
    lines = [
        "### Dust and uneconomical outputs",
        "",
        "Unspent outputs worth less than the fee to spend them. They are unlikely to move, so "
        "exposed ones among them are unlikely ever to migrate.",
        "",
        "| Threshold | Outputs | Value | Exposed outputs | Exposed value |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    labels = {
        "dust": "Dust (Bitcoin Core rule, 3 sat/vB)",
        "uneconomical_at_10_sat_per_vb": "Worth less than spending at 10 sat/vB",
        "uneconomical_at_50_sat_per_vb": "Worth less than spending at 50 sat/vB",
    }
    for name, label in labels.items():
        t = dust[name]["total"]
        lines.append(
            f"| {label} | {t['outputs']:,} | {_btc(t['value_sats'])} | {t['exposed_outputs']:,} | "
            f"{_btc(t['exposed_value_sats'])} |"
        )
    return [*lines, "", f"_{dust['note']}_", ""]


def _usage_section(usage: dict[str, Any]) -> list[str]:
    lines = [
        "## Key usage",
        "",
        f"{usage['attributed_keys']:,} attributed keys made "
        f"{usage['attributed_signatures']:,} signatures. "
        f"{usage['single_use_keys']:,} keys signed in a single transaction; "
        f"{usage['reused_keys']:,} ({_pct(usage['reused_share_of_keys'], 2)}) signed in two "
        f"or more and made {_pct(usage['signatures_by_reused_keys_share'], 2)} of the "
        f"signatures. {usage['cross_scheme_keys']:,} keys signed with both ECDSA and Schnorr.",
        "",
        "| Transactions signed per key | Keys | Share of keys | Signatures | Share of signatures |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for b in usage["by_transactions_per_key"]:
        lines.append(
            f"| {b['transactions_per_key']} | {b['keys']:,} | {_pct(b['share_of_keys'], 2)} | "
            f"{b['signatures']:,} | {_pct(b['share_of_signatures'], 2)} |"
        )
    return [*lines, ""]


def _coverage_table(stats: dict[str, Any]) -> list[str]:
    cov = stats["extraction_coverage"]
    lines = [
        "## Extraction coverage",
        "",
        "Share of inputs, by the class of the output they spend, from which at least one "
        "signature was extracted.",
        "",
        "| Spent output class | Inputs | With signature | Share |",
        "| --- | ---: | ---: | ---: |",
    ]
    for cls, c in cov["by_spent_output_class"].items():
        lines.append(
            f"| {cls} | {c['inputs']:,} | {c['with_signature']:,} | "
            f"{_pct(c['share_with_signature'], 2)} |"
        )
    lines += [
        f"| total | {cov['inputs']:,} | {cov['with_signature']:,} | "
        f"{_pct(cov['share_with_signature'], 2)} |",
        "",
        f"_{cov['note']}_",
        "",
    ]
    return lines


def _rates_table(stats: dict[str, Any]) -> list[str]:
    lines = [
        "## Signature practice rates",
        "",
        "| Metric | Count | Denominator | Rate | Per million |",
        "| --- | ---: | --- | ---: | ---: |",
    ]
    for m in stats["signatures"]["metrics"].values():
        per_million = "n/a" if m["per_million"] is None else f"{m['per_million']:,.1f}"
        lines.append(
            f"| {m['label']} | {m['count']:,} | {m['denominator']} | {_pct(m['rate'])} | "
            f"{per_million} |"
        )
    return [*lines, ""]


def _distribution(title: str, table: dict[str, dict[str, Any]]) -> list[str]:
    lines = [f"## {title}", "", "| Type | Signatures | Share |", "| --- | ---: | ---: |"]
    for name, row in sorted(table.items(), key=lambda kv: -kv[1]["signatures"]):
        lines.append(f"| {name} | {row['signatures']:,} | {_pct(row['share'], 2)} |")
    return [*lines, ""]


def _rule_summary(report: dict[str, Any]) -> list[str]:
    lines = [
        "## Rule summary",
        "",
        "| Rule | Severity | Title | Findings |",
        "| --- | --- | --- | ---: |",
    ]
    for rule in report["rules"]:
        lines.append(
            f"| {rule['id']} | {rule['severity']} | {rule['title']} | {rule['findings']:,} |"
        )
    return [*lines, ""]


def _nonce_sections(report: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for rule in report["rules"]:
        if rule["category"] != "nonce" or not rule["findings"]:
            continue
        lines += [f"## {rule['id']}: {rule['title']}", ""]
        if "groups" in rule["result"]:
            lines += [
                "| Group | Occurrences | Distinct s | Keys | Unattributed | When | Schemes "
                "| Known nonce |",
                "| --- | ---: | ---: | ---: | ---: | --- | --- | --- |",
            ]
            for g in rule["result"]["groups"]:
                lines.append(
                    f"| `{g['group_id']}` | {g['occurrences']} | {g['distinct_s']} | "
                    f"{g['distinct_pubkeys']} | {g['unattributed']} | "
                    f"{_span(g)} | {', '.join(g['schemes'])} | "
                    f"{g['known_nonce'] or ''} |"
                )
        elif "by_nonce" in rule["result"]:
            lines += [
                "| Known nonce | Signatures | Distinct keys | When |",
                "| --- | ---: | ---: | --- |",
            ]
            for g in rule["result"]["by_nonce"]:
                lines.append(
                    f"| {g['nonce']} | {g['signatures']:,} | {g['distinct_keys']:,} | {_span(g)} |"
                )
        else:
            # Signature count rules (KH-NR-005): totals, period, and input types.
            result = rule["result"]
            types = result.get("by_input_type") or {}
            lines += [
                "| Signatures | When | By input type |",
                "| ---: | --- | --- |",
                f"| {result.get('signatures', rule['findings']):,} | {_span(result)} | "
                + (", ".join(f"{t} {n:,}" for t, n in sorted(types.items())) or "n/a")
                + " |",
            ]
        lines.append("")
    return lines


def _quantum_section(qx: dict[str, Any]) -> list[str]:
    total = qx["exposed_unspent_total"]
    mech = qx["exposed_by_mechanism"]
    protected = qx["hash_protected_unspent_total"]
    lines = [
        "## Quantum exposure (KH-QX-001)",
        "",
        "Unspent value whose public key is already visible on chain. A cryptographically "
        "relevant quantum computer could derive those keys; value behind an unrevealed hash "
        "would stay protected until it is spent.",
        "",
        "| Measure | Outputs | Value |",
        "| --- | ---: | ---: |",
        f"| Exposed, total | {total['outputs']:,} | {_btc(total['value_sats'])} |",
        f"| Exposed by design (P2PK, bare multisig, Taproot) | "
        f"{mech['inherent']['outputs']:,} | {_btc(mech['inherent']['value_sats'])} |",
        f"| Exposed by key or script reuse after a spend | "
        f"{mech['revealed_by_spend']['outputs']:,} | "
        f"{_btc(mech['revealed_by_spend']['value_sats'])} |",
        f"| Hash protected (tracked, not exposed) | {protected['outputs']:,} | "
        f"{_btc(protected['value_sats'])} |",
        f"| Burned to invalid keys (excluded) | {qx['burned_invalid_key_total']['outputs']:,} | "
        f"{_btc(qx['burned_invalid_key_total']['value_sats'])} |",
        "",
        f"- Distinct exposed keys or scripts: {qx['distinct_exposed_keys_or_scripts']:,}",
        f"- Issued supply through the last scanned block: {_btc(qx['issued_supply_sats'])}",
        f"- Exposed share of issued supply: {_pct(qx['exposed_share_of_issued_supply'], 2)}",
        f"- Exposed share of tracked unspent value: "
        f"{_pct(qx['exposed_share_of_tracked_value'], 2)}",
        "",
        "### By output class",
        "",
        "Tracked unspent outputs by class, their share of tracked value, and how much of "
        "each class is exposed.",
        "",
        "| Class | Tracked outputs | Tracked value | Share of tracked value | Exposed outputs "
        "| Exposed value | Exposed share of class |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cls, tracked in qx["tracked_unspent_by_class"].items():
        exp = qx["exposed_unspent_by_class"].get(cls, {"outputs": 0, "value_sats": 0})
        lines.append(
            f"| {cls} | {tracked['outputs']:,} | {_btc(tracked['value_sats'])} | "
            f"{_pct(tracked['share_of_tracked_value'], 2)} | {exp['outputs']:,} | "
            f"{_btc(exp['value_sats'])} | {_pct(tracked['exposed_share_of_class_value'], 2)} |"
        )
    total_tracked = qx["tracked_unspent_total"]
    lines.append(
        f"| total | {total_tracked['outputs']:,} | {_btc(total_tracked['value_sats'])} | "
        f"100.00% | {total['outputs']:,} | {_btc(total['value_sats'])} | "
        f"{_pct(qx['exposed_share_of_tracked_value'], 2)} |"
    )
    lines += [
        "",
        "### By output value",
        "",
        "| Value range | Exposed outputs | Exposed value |",
        "| --- | ---: | ---: |",
    ]
    for b in qx["exposed_by_value"]:
        lines.append(f"| {b['bucket']} | {b['outputs']:,} | {_btc(b['value_sats'])} |")
    lines += [
        "",
        "### By time unspent (dormancy)",
        "",
        "Time between the block that created the output and the last scanned block. Long "
        "dormant exposed value may belong to lost keys that can never migrate.",
        "",
        "| Unspent for | Exposed outputs | Exposed value |",
        "| --- | ---: | ---: |",
    ]
    for b in qx["exposed_by_dormancy"]:
        lines.append(f"| {b['unspent_for']} | {b['outputs']:,} | {_btc(b['value_sats'])} |")
    lines += [
        "",
        "### By year the output was created",
        "",
        "| Year | Exposed outputs | Exposed value |",
        "| --- | ---: | ---: |",
    ]
    for y in qx["exposed_by_creation_year"]:
        lines.append(f"| {y['year']} | {y['outputs']:,} | {_btc(y['value_sats'])} |")
    lines += ["", f"_{qx['scope_note']}_", ""]
    return lines


def _readiness_section(q: dict[str, Any]) -> list[str]:
    lines = [
        "## Quantum readiness",
        "",
        "How exposure formed and changed over time, what creates it today, how concentrated "
        "it is, and how much block space a migration would need. Definitions are in "
        "`docs/quantum-analysis.md`.",
        "",
        "### Exposure over time",
        "",
        "Year-end values (the last point is the last scanned block). Monthly values are in "
        "the JSON report.",
        "",
        "| Year | By design | By reuse | Exposed total | Hash protected | Share of issued "
        "supply | Share of tracked value |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in q["history"]["yearly"]:
        lines.append(
            f"| {p['period']} | {_btc(p['inherent_value_sats'])} | "
            f"{_btc(p['revealed_value_sats'])} | {_btc(p['exposed_value_sats'])} | "
            f"{_btc(p['hash_protected_value_sats'])} | "
            f"{_pct(p['exposed_share_of_issued_supply'], 2)} | "
            f"{_pct(p['exposed_share_of_tracked_value'], 2)} |"
        )
    if q.get("exposure_age"):
        lines += [
            "",
            "How long the keys behind today's exposed value have been public: since creation "
            "for outputs exposed by design, since the later of creation and the first reveal "
            "for outputs exposed by reuse.",
            "",
            "| Exposed for | Outputs | Value | By design | By reuse |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
        for a in q["exposure_age"]:
            lines.append(
                f"| {a['exposed_for']} | {a['outputs']:,} | {_btc(a['value_sats'])} | "
                f"{_btc(a['by_design_value_sats'])} | {_btc(a['by_reuse_value_sats'])} |"
            )
    lines += [
        "",
        "### What makes value exposed",
        "",
        "Value that became exposed per year, by cause, and exposed value that was spent.",
        "",
        "| Year | Created by design | Sent to a revealed key | Revealed by a spend | "
        "Exposed and spent | Net change |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for f in q["flows"]["yearly"]:
        lines.append(
            f"| {f['period']} | {_btc(f['created_by_design_value_sats'])} | "
            f"{_btc(f['created_reused_value_sats'])} | {_btc(f['revealed_value_sats'])} | "
            f"{_btc(f['spent_exposed_value_sats'])} | {_btc(f['net_change_value_sats'])} |"
        )
    lines += [
        "",
        "### New outputs",
        "",
        "Share of newly created value per year that is exposed from the start: by design "
        "(P2PK, bare multisig, Taproot) or because it goes to a key or script hash already "
        "revealed (share of new hash protected value). Value in flight is the value spent "
        "from hash protected outputs, whose keys appear only at broadcast and are open to a "
        "short-range attack until confirmation.",
        "",
        "| Year | New value | Exposed by design | Sent to revealed hashes | Taproot share | "
        "Value in flight per block |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    flight = {r["period"]: r for r in q["value_in_flight"]["yearly"]}
    for r in q["new_outputs"]["yearly"]:
        per_block = flight.get(r["period"], {}).get("value_sats_per_block")
        lines.append(
            f"| {r['period']} | {_btc(r['new_value_sats'])} | "
            f"{_pct(r['exposed_by_design_share'], 2)} | "
            f"{_pct(r['reused_at_creation_share_of_hashed'], 2)} | "
            f"{_pct(r['taproot_share'], 2)} | "
            f"{_btc(per_block) if per_block is not None else 'n/a'} |"
        )
    if q["taproot_spend_paths"]:
        lines += [
            "",
            "Taproot spends by path (BIP-360 P2MR keeps only the script path):",
            "",
            "| Year | Key path | Script path | Key path share |",
            "| --- | ---: | ---: | ---: |",
        ]
        for t in q["taproot_spend_paths"]:
            lines.append(
                f"| {t['period']} | {t['key_path_signatures']:,} | "
                f"{t['script_path_signatures']:,} | {_pct(t['key_path_share'], 2)} |"
            )
    conc = q["concentration"]
    needed = conc["units_holding_share_of_exposed_value"]
    lines += [
        "",
        "### Concentration of exposed value",
        "",
        f"Exposed value is held by {conc['units']:,} units "
        f"({conc['units_identified_by_key']:,} identified by public key, "
        f"{conc['units'] - conc['units_identified_by_key']:,} by locking script). Half of it "
        f"sits behind {needed['50%'] or 0:,} of them, 90% behind {needed['90%'] or 0:,}, and "
        f"99% behind {needed['99%'] or 0:,}: the number of keys an attacker would need to "
        "break for each share. No key is identified.",
        "",
        "| Largest units | Share of exposed value |",
        "| --- | ---: |",
        *(f"| {k} | {_pct(v, 2)} |" for k, v in conc["share_held_by_top_units"].items()),
        "",
        "| Exposed value per key or script | Units | Value |",
        "| --- | ---: | ---: |",
    ]
    for b in conc["by_value_per_unit"]:
        lines.append(f"| {b['bucket']} | {b['units']:,} | {_btc(b['value_sats'])} |")
    early = q["early_coinbase_p2pk"]
    lines += [
        "",
        f"_{conc['note']}_",
        "",
        "### Early mining outputs and long dormant value",
        "",
        f"Unspent P2PK coinbase outputs created before 2011: {early['outputs']:,} outputs, "
        f"{_btc(early['value_sats'])}, all with visible keys. Under a legacy signature sunset "
        "(BIP-361), long dormant value is the part least likely to migrate:",
        "",
        "| Unspent for | Outputs | Value | Of which exposed |",
        "| --- | ---: | ---: | ---: |",
    ]
    for a in q["whole_set_dormancy"]:
        lines.append(
            f"| {a['unspent_for']} | {a['outputs']:,} | {_btc(a['value_sats'])} | "
            f"{_btc(a['exposed_value_sats'])} |"
        )
    mig = q["migration"]
    lines += [
        "",
        "### Migration capacity model",
        "",
        "Days of block space needed to move outputs into post-quantum outputs, one output per "
        "transaction, at three shares of block space. Outputs locked to a point that is not "
        "on the curve are left out: no one can move them.",
        "",
        "| Set | Outputs | Count | Value | Full blocks | 100% of blocks | 25% | 10% |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for sc in mig["scenarios"]:
        d = sc["days_of_blocks"]
        lines.append(
            f"| {sc['set']} | {sc['threshold']} | {sc['outputs']:,} | {_btc(sc['value_sats'])} | "
            f"{sc['full_blocks']:,.2f} | {format_duration(d['100%'])} | "
            f"{format_duration(d['25%'])} | {format_duration(d['10%'])} |"
        )
    lines += [
        "",
        "Cost of spending a post-quantum output afterwards (one input, two outputs):",
        "",
        "| Scheme | Public key | Signature | Input vbytes | Transactions per block | "
        "Throughput vs today |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for c in mig["post_quantum_spend_cost"]:
        lines.append(
            f"| {c['scheme']} | {c['public_key_bytes']:,} B | {c['signature_bytes']:,} B | "
            f"{c['input_vbytes']:,} | {c['transactions_per_block']:,} | "
            f"{_pct(c['throughput_vs_today'], 1)} |"
        )
    return [*lines, "", f"_{mig['assumptions']['note']}_", ""]


def _yearly_table(yearly: list[dict[str, Any]]) -> list[str]:
    lines = [
        "## Yearly series",
        "",
        "Years are UTC calendar years of the block timestamp. The monthly series is in the "
        "JSON report and in `--format csv --period month`.",
        "",
        "| Year | Blocks | Signatures | Schnorr | Low-R | High-S | Repeated nonce | "
        "Known nonce | SIGHASH_NONE | Exposed value created |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for y in yearly:
        m = y["metrics"]
        lines.append(
            f"| {y['period']} | {y['blocks']:,} | {y['signatures']:,} | "
            f"{_pct(y['schnorr_share'], 2)} | {_pct(m['low_r']['rate'], 2)} | "
            f"{_pct(m['high_s']['rate'])} | {m['repeated_nonce']['count']:,} | "
            f"{m['known_nonce']['count']:,} | {m['sighash_none']['count']:,} | "
            f"{_btc(y['exposed_unspent_value_sats_created'])} |"
        )
    if yearly:

        def total(key: str) -> int:
            return sum(int(y[key]) for y in yearly)

        def count(metric: str) -> int:
            return sum(int(y["metrics"][metric]["count"]) for y in yearly)

        lines.append(
            f"| **All years** | {total('blocks'):,} | {total('signatures'):,} | | | | "
            f"{count('repeated_nonce'):,} | {count('known_nonce'):,} | "
            f"{count('sighash_none'):,} | {_btc(total('exposed_unspent_value_sats_created'))} |"
        )
    return [*lines, ""]


YEARLY_RATE_COLUMNS = (
    ("high_s", "High-S"),
    ("non_strict_der", "Non-strict DER"),
    ("uncompressed_key", "Uncompressed keys"),
    ("sighash_single_bug", "SIGHASH_SINGLE bug"),
    ("nonstandard_sighash", "Non-standard sighash"),
    ("short_nonce", "Short nonce"),
    ("repeated_nonce", "Repeated nonce"),
)


def _yearly_rates(yearly: list[dict[str, Any]]) -> list[str]:
    if not yearly:
        return []
    lines = [
        "## Practice rates per year",
        "",
        "Rates per million signatures in the metric's denominator (see Signature practice "
        "rates). Exact counts and rates for every metric and month are in the CSV files.",
        "",
        "| Year | " + " | ".join(label for _, label in YEARLY_RATE_COLUMNS) + " |",
        "| --- | " + " | ".join("---:" for _ in YEARLY_RATE_COLUMNS) + " |",
    ]
    for y in yearly:
        cells = []
        for key, _ in YEARLY_RATE_COLUMNS:
            rate = y["metrics"][key]["rate"]
            cells.append("n/a" if rate is None else f"{rate * 1_000_000:,.1f}")
        lines.append(f"| {y['period']} | " + " | ".join(cells) + " |")
    return [*lines, ""]


def _yearly_types(yearly: list[dict[str, Any]]) -> list[str]:
    types = sorted({t for y in yearly for t in y["by_input_type"]})
    if not types:
        return []
    lines = [
        "## Signatures by input type per year",
        "",
        "| Year | " + " | ".join(types) + " |",
        "| --- | " + " | ".join("---:" for _ in types) + " |",
    ]
    for y in yearly:
        cells = " | ".join(f"{y['by_input_type'].get(t, 0):,}" for t in types)
        lines.append(f"| {y['period']} | {cells} |")
    return [*lines, ""]


def csv_columns() -> tuple[str, ...]:
    from .store import INPUT_TYPES

    return (
        "period",
        "blocks",
        "transactions",
        "inputs",
        "signatures",
        "schnorr_share",
        "attributed_share",
        *(f"{k}_count" for k, _, _, _ in SIGNATURE_METRICS),
        *(f"{k}_rate" for k, _, _, _ in SIGNATURE_METRICS),
        *(f"type_{t}" for t in INPUT_TYPES),
        "exposed_unspent_outputs_created",
        "exposed_unspent_value_sats_created",
        *QUANTUM_CSV_COLUMNS,
    )


# (column, quantum section, key); values are taken at the matching period
QUANTUM_CSV_COLUMNS: tuple[str, ...] = (
    "q_inherent_value_sats",
    "q_revealed_value_sats",
    "q_exposed_value_sats",
    "q_hash_protected_value_sats",
    "q_exposed_share_of_issued_supply",
    "q_exposed_share_of_tracked_value",
    "q_created_by_design_value_sats",
    "q_created_reused_value_sats",
    "q_revealed_by_spend_value_sats",
    "q_spent_exposed_value_sats",
    "q_net_change_value_sats",
    "q_new_value_sats",
    "q_exposed_by_design_share",
    "q_reused_at_creation_share_of_hashed",
    "q_taproot_share",
    "q_value_in_flight_sats",
)
_QUANTUM_SOURCES: tuple[tuple[str, str], ...] = (
    ("history", "inherent_value_sats"),
    ("history", "revealed_value_sats"),
    ("history", "exposed_value_sats"),
    ("history", "hash_protected_value_sats"),
    ("history", "exposed_share_of_issued_supply"),
    ("history", "exposed_share_of_tracked_value"),
    ("flows", "created_by_design_value_sats"),
    ("flows", "created_reused_value_sats"),
    ("flows", "revealed_value_sats"),
    ("flows", "spent_exposed_value_sats"),
    ("flows", "net_change_value_sats"),
    ("new_outputs", "new_value_sats"),
    ("new_outputs", "exposed_by_design_share"),
    ("new_outputs", "reused_at_creation_share_of_hashed"),
    ("new_outputs", "taproot_share"),
    ("value_in_flight", "value_sats"),
)


def _quantum_cells(report: dict[str, Any], series: str, period: str) -> list[Any]:
    quantum = report.get("quantum")
    if not quantum:
        return [""] * len(QUANTUM_CSV_COLUMNS)
    cells: list[Any] = []
    for section, key in _QUANTUM_SOURCES:
        rows = {r["period"]: r for r in quantum[section][series]}
        value = rows.get(period, {}).get(key)
        cells.append("" if value is None else value)
    return cells


def render_csv(report: dict[str, Any], period: str = "year") -> str:
    """Render the yearly or monthly series as CSV, one row per period."""
    import csv
    import io

    from .store import INPUT_TYPES

    name = "yearly" if period == "year" else "monthly"
    series = report["statistics"][name]
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(csv_columns())
    for y in series:
        m = y["metrics"]
        writer.writerow(
            [
                y["period"],
                y["blocks"],
                y["transactions"],
                y["inputs"],
                y["signatures"],
                "" if y["schnorr_share"] is None else y["schnorr_share"],
                "" if y["attributed_share"] is None else y["attributed_share"],
                *(m[k]["count"] for k, _, _, _ in SIGNATURE_METRICS),
                *("" if m[k]["rate"] is None else m[k]["rate"] for k, _, _, _ in SIGNATURE_METRICS),
                *(y["by_input_type"].get(t, 0) for t in INPUT_TYPES),
                y["exposed_unspent_outputs_created"],
                y["exposed_unspent_value_sats_created"],
                *_quantum_cells(report, name, y["period"]),
            ]
        )
    return buffer.getvalue()


BUNDLE_FILES = ("report.md", "report.json", "yearly.csv", "monthly.csv")


def export_bundle(store: Store, out_dir: str, node: Any = None) -> dict[str, Any]:
    """Write a publishable results bundle and return its manifest.

    The bundle always uses redacted evidence. It contains the Markdown and
    JSON reports, the yearly and monthly CSV series, ``manifest.json`` with
    provenance, and ``SHA256SUMS`` for verification with ``sha256sum -c``.
    """
    import hashlib
    import json
    from pathlib import Path

    target = Path(out_dir)
    if target.exists() and any(target.iterdir()):
        raise RuntimeError(f"output folder {out_dir} is not empty")
    # Ask the node first: if it does not answer, no half-written folder is left.
    node_info = None
    verification = None
    if node is not None:
        from .verify import run_checks

        network = node.call("getnetworkinfo")
        chain = node.call("getblockchaininfo")
        node_info = {
            "version": network.get("version"),
            "subversion": network.get("subversion"),
            "chain": chain.get("chain"),
            "tip_height": chain.get("blocks"),
        }
        verification = run_checks(store, node)

    report = build_report(store, evidence="redacted")
    target.mkdir(parents=True, exist_ok=True)
    contents = {
        "report.md": render_markdown(report),
        "report.json": json.dumps(report, indent=2) + "\n",
        "yearly.csv": render_csv(report, "year"),
        "monthly.csv": render_csv(report, "month"),
    }
    files = {}
    for name in BUNDLE_FILES:
        data = contents[name].encode("utf-8")
        (target / name).write_bytes(data)
        files[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}

    manifest = {
        "bundle_format": "1",
        "tool": report["tool"],
        "report_schema_version": report["report_schema_version"],
        "database_schema_version": report["database_schema_version"],
        "generated_at": report["generated_at"],
        "chain": report["chain"],
        "coverage": report["coverage"],
        "evidence_mode": "redacted",
        "caveats": report["caveats"],
        "node": node_info,
        "verification": verification,
        "files": files,
    }
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    sums = "".join(f"{files[name]['sha256']}  {name}\n" for name in BUNDLE_FILES)
    (target / "SHA256SUMS").write_text(sums, encoding="utf-8")
    return manifest
