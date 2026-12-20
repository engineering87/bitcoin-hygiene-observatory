"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, keyforms
from .diff import compare, render_diff
from .extract import MissingPrevoutError
from .report import build_report, export_bundle, render_csv, render_markdown, resolve_locators
from .rpc import RpcClient, RpcError, credentials_from_env, read_cookie
from .rules import CATALOG
from .scanner import GB, DiskSpaceLow, ScanError, plan_scan, run_scan
from .site import build_site
from .store import Store
from .verify import run_checks

DEFAULT_COOKIE = "~/.bitcoin/.cookie"


def _default_workers() -> int:
    return max(1, min(4, (os.cpu_count() or 2) - 1))


def _add_rpc_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rpc-url",
        default=os.environ.get("BHO_RPC_URL", "http://127.0.0.1:8332"),
        help="node RPC URL (default: BHO_RPC_URL or http://127.0.0.1:8332)",
    )
    parser.add_argument(
        "--rpc-cookie",
        default=os.environ.get("BHO_RPC_COOKIE"),
        help=f"cookie file (default: BHO_RPC_COOKIE, then {DEFAULT_COOKIE} unless "
        "BHO_RPC_USER and BHO_RPC_PASSWORD are set)",
    )


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bho",
        description="Bitcoin Hygiene Observatory: census of key and signature hygiene.",
    )
    p.add_argument("--version", action="version", version=f"bho {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan blocks from a Bitcoin Core node")
    scan.add_argument("--db", required=True, help="SQLite database path")
    _add_rpc_options(scan)
    scan.add_argument("--from", dest="start", type=int, help="first height (new databases)")
    scan.add_argument("--to", dest="stop", type=int, help="last height (default: safe tip)")
    scan.add_argument("--min-confirmations", type=int, default=6)
    scan.add_argument(
        "--workers",
        type=int,
        default=_default_workers(),
        help="processes that fetch and decode blocks in parallel (default: %(default)s)",
    )
    scan.add_argument("--sqlite-cache-mb", type=int, default=256)
    scan.add_argument("--progress-every", type=int, default=500)
    scan.add_argument(
        "--min-free-gb",
        type=float,
        default=2.0,
        help="stop cleanly when a watched disk has less free space (default 2; 0 disables)",
    )
    scan.add_argument(
        "--watch-disk",
        action="append",
        default=[],
        metavar="PATH",
        help="also watch the disk of PATH, such as the node data folder (repeatable)",
    )

    rep = sub.add_parser("report", help="evaluate rules and write a report")
    rep.add_argument("--db", required=True)
    rep.add_argument(
        "--format",
        choices=("json", "markdown", "csv"),
        default="markdown",
        help="csv writes the yearly or monthly series only (see --period)",
    )
    rep.add_argument(
        "--evidence",
        choices=("redacted", "full"),
        default="redacted",
        help="redacted (default) omits input references for nonce findings",
    )
    rep.add_argument(
        "--period",
        choices=("year", "month"),
        default="year",
        help="series granularity for --format csv (default: year)",
    )
    rep.add_argument("--max-evidence", type=int, default=25)
    rep.add_argument(
        "--resolve-txids",
        action="store_true",
        help="with full evidence, ask the node to turn locators into txid:vin",
    )
    _add_rpc_options(rep)
    rep.add_argument("--sqlite-cache-mb", type=int, default=1024)
    rep.add_argument("--output", help="write to this file instead of stdout")

    exp = sub.add_parser(
        "export",
        help="write a publishable results bundle (redacted evidence only)",
    )
    exp.add_argument("--db", required=True)
    exp.add_argument("--out", required=True, help="new or empty output folder")
    exp.add_argument(
        "--node-info",
        action="store_true",
        help="record the Bitcoin Core version and the bho verify checks in the manifest "
        "(needs RPC access)",
    )
    _add_rpc_options(exp)
    exp.add_argument("--sqlite-cache-mb", type=int, default=1024)

    ver = sub.add_parser("verify", help="cross-check the census against the node")
    ver.add_argument("--db", required=True)
    _add_rpc_options(ver)
    ver.add_argument("--json", action="store_true", help="print the checks as JSON")

    dif = sub.add_parser("diff", help="compare two JSON reports")
    dif.add_argument("old", help="earlier report.json")
    dif.add_argument("new", help="later report.json")
    dif.add_argument("--format", choices=("markdown", "json"), default="markdown")
    dif.add_argument("--output", help="write to this file instead of stdout")

    site = sub.add_parser("site", help="build the static results site from export bundles")
    site.add_argument("--results", default="results", help="folder with export bundles")
    site.add_argument("--out", required=True, help="output folder for the site")

    sub.add_parser("rules", help="list the rule catalog")

    st = sub.add_parser("status", help="show database coverage")
    st.add_argument("--db", required=True)
    return p


def _node(args: argparse.Namespace) -> RpcClient:
    if args.rpc_cookie:
        user, password = read_cookie(args.rpc_cookie)
    else:
        user, password = credentials_from_env() or read_cookie(DEFAULT_COOKIE)
    return RpcClient(args.rpc_url, user, password)


def _cmd_scan(args: argparse.Namespace) -> int:
    node = _node(args)
    with Store(args.db, cache_mb=args.sqlite_cache_mb) as store:
        plan = plan_scan(node, store, args.start, args.stop, args.min_confirmations)
        if plan.start > plan.stop:
            print(f"nothing to scan: next height {plan.start}, safe tip {plan.stop}")
            return 0
        print(
            f"scanning {plan.chain} {plan.start} to {plan.stop} (tip {plan.tip}), "
            f"{args.workers} worker(s); Ctrl+C stops, a rerun resumes",
            file=sys.stderr,
            flush=True,
        )
        if not keyforms.fast():
            print(
                "warning: OpenSSL has no RIPEMD-160 here; using the pure Python fallback, "
                "which slows the scan (enable the OpenSSL legacy provider to avoid it)",
                file=sys.stderr,
                flush=True,
            )
        try:
            written = run_scan(
                node,
                store,
                plan,
                progress_every=args.progress_every,
                workers=args.workers,
                min_free_bytes=int(args.min_free_gb * GB),
                watch_paths=args.watch_disk,
            )
        except DiskSpaceLow as exc:
            print(str(exc), file=sys.stderr)
            return 3
    print(f"done: {written} blocks written to {args.db}")
    return 0


def _require_db(path: str) -> None:
    if not Path(path).is_file():
        raise ScanError(f"database {path} does not exist; run bho scan first")


def _cmd_report(args: argparse.Namespace) -> int:
    _require_db(args.db)
    if args.evidence == "full":
        print(
            "warning: full evidence lists the inputs and block heights behind nonce findings. "
            "Use it only for research and coordinated disclosure, never publish it while the "
            "keys hold funds, and never use it to move funds you do not own. See ETHICS.md "
            "and DISCLAIMER.md.",
            file=sys.stderr,
        )
    if args.resolve_txids and args.evidence != "full":
        print("error: --resolve-txids requires --evidence full", file=sys.stderr)
        return 2
    with Store(args.db, cache_mb=args.sqlite_cache_mb) as store:
        if not store.indexes_ready():
            print(
                "building indexes (one time after each scan; hours on a full chain)",
                file=sys.stderr,
                flush=True,
            )
        report = build_report(store, evidence=args.evidence, max_evidence=args.max_evidence)
    if args.resolve_txids:
        resolve_locators(report, _node(args))
    if args.format == "json":
        text = json.dumps(report, indent=2) + "\n"
    elif args.format == "csv":
        text = render_csv(report, args.period)
    else:
        text = render_markdown(report)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    _require_db(args.db)
    node = _node(args) if args.node_info else None
    with Store(args.db, cache_mb=args.sqlite_cache_mb) as store:
        if not store.indexes_ready():
            print("building indexes (one time after each scan)", file=sys.stderr, flush=True)
        manifest = export_bundle(store, args.out, node)
    cov = manifest["coverage"]
    print(
        f"bundle written to {args.out}: heights {cov['from_height']} to {cov['to_height']}, "
        f"{len(manifest['files'])} files, verify with: sha256sum -c SHA256SUMS"
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    _require_db(args.db)
    with Store(args.db) as store:
        result = run_checks(store, _node(args))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for c in result["checks"]:
            print(f"[{c['status'].upper():4}] {c['check']}: {c['detail']}")
        print(f"overall: {result['status']}")
    return 0 if result["status"] == "pass" else 1


def _cmd_diff(args: argparse.Namespace) -> int:
    try:
        old = json.loads(Path(args.old).read_text(encoding="utf-8"))
        new = json.loads(Path(args.new).read_text(encoding="utf-8"))
        result = compare(old, new)
    except (ValueError, KeyError) as exc:
        raise RuntimeError(f"cannot compare the reports: {exc!r}") from exc
    text = json.dumps(result, indent=2) + "\n" if args.format == "json" else render_diff(result)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_site(args: argparse.Namespace) -> int:
    runs = build_site(args.results, args.out)
    print(f"site written to {args.out} with {len(runs)} run(s)")
    return 0


def _cmd_rules(_: argparse.Namespace) -> int:
    for rule in CATALOG:
        print(f"{rule.id}  [{rule.severity}]  {rule.title}")
        print(f"    {rule.summary}")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    _require_db(args.db)
    with Store(args.db) as store:
        cov = store.coverage()
        cov["chain"] = store.get_meta("chain")
        cov["schema_version"] = store.get_meta("schema_version")
        cov["indexes_ready"] = store.indexes_ready()
        cov["database_bytes"] = sum(
            p.stat().st_size
            for p in (Path(args.db), Path(f"{args.db}-wal"), Path(f"{args.db}-shm"))
            if p.exists()
        )
    print(json.dumps(cov, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    handlers = {
        "scan": _cmd_scan,
        "report": _cmd_report,
        "export": _cmd_export,
        "verify": _cmd_verify,
        "diff": _cmd_diff,
        "site": _cmd_site,
        "rules": _cmd_rules,
        "status": _cmd_status,
    }
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        print("interrupted; completed blocks are saved, run scan again to resume", file=sys.stderr)
        return 130
    except (
        RpcError,
        ScanError,
        MissingPrevoutError,
        OSError,
        RuntimeError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
