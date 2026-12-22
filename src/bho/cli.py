"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from pathlib import Path

from . import __version__, keyforms, notify
from .diff import compare, render_diff
from .extract import MissingPrevoutError
from .report import build_report, export_bundle, render_csv, render_markdown, resolve_locators
from .rpc import RpcClient, RpcError, credentials_from_env, read_cookie
from .rules import CATALOG
from .scanner import GB, DiskSpaceLow, ScanError, plan_scan, run_scan
from .site import build_site
from .store import Store, default_scan_cache_mb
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


def _add_notify_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--notify",
        metavar="URL",
        help="ntfy topic URL for push notifications (default: BHO_NOTIFY_URL, preferred "
        "because a command line shows up in the process list and shell history; an "
        "access token, if needed, goes in BHO_NOTIFY_TOKEN)",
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
    scan.add_argument(
        "--sqlite-cache-mb",
        type=int,
        default=default_scan_cache_mb(),
        help="SQLite page cache (default: a quarter of memory, 256 MB to 32 GB; here %(default)s)",
    )
    scan.add_argument(
        "--sqlite-mmap-mb",
        type=int,
        default=0,
        help="memory-map this much of the database (default 0: off); helps when the "
        "machine has memory to spare",
    )
    scan.add_argument(
        "--batch-blocks",
        type=int,
        default=500,
        help="blocks per transaction; outputs created and spent within a batch never "
        "reach the disk, and a crash loses at most one batch (default %(default)s)",
    )
    scan.add_argument(
        "--output-cache-mb",
        type=int,
        default=1024,
        help="memory for outputs held by the open batch; the batch commits early when "
        "full (default %(default)s)",
    )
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
    _add_notify_option(scan)
    scan.add_argument(
        "--notify-every-hours",
        type=float,
        default=24.0,
        help="also send the latest progress line this often (default 24; 0 disables)",
    )

    rep = sub.add_parser("report", help="evaluate rules and write a report")
    rep.add_argument("--db", required=True)
    _add_notify_option(rep)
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
        "--no-cache",
        action="store_true",
        help="rebuild the report even if one was built for the same data and options",
    )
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
    _add_notify_option(exp)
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
    _add_notify_option(ver)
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

    note = sub.add_parser("notify", help="send one notification (for scripts and tests)")
    note.add_argument("message")
    note.add_argument("--title", default="bho")
    note.add_argument("--priority", choices=notify.PRIORITIES, default="default")
    note.add_argument("--tags", default="", help="comma separated ntfy tags or emoji names")
    _add_notify_option(note)

    st = sub.add_parser("status", help="show database coverage")
    st.add_argument("--db", required=True)
    return p


def _node(args: argparse.Namespace) -> RpcClient:
    if args.rpc_cookie:
        user, password = read_cookie(args.rpc_cookie)
        return RpcClient(args.rpc_url, user, password, cookie_path=args.rpc_cookie)
    credentials = credentials_from_env()
    if credentials:
        return RpcClient(args.rpc_url, *credentials)
    user, password = read_cookie(DEFAULT_COOKIE)
    return RpcClient(args.rpc_url, user, password, cookie_path=DEFAULT_COOKIE)


def _cmd_scan(args: argparse.Namespace) -> int:
    node = _node(args)
    with Store(
        args.db,
        cache_mb=args.sqlite_cache_mb,
        mmap_mb=args.sqlite_mmap_mb,
        batch_blocks=args.batch_blocks,
        output_cache_mb=args.output_cache_mb,
    ) as store:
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
        notifier = args.notifier
        notifier.send(
            "bho scan started",
            f"{plan.chain} heights {plan.start} to {plan.stop}, {args.workers} worker(s)",
            "low",
            "arrow_forward",
        )
        heartbeat = notify.Heartbeat(notifier, "bho scan progress", args.notify_every_hours)

        def progress(line: str) -> None:
            print(line, file=sys.stderr, flush=True)
            if not line.startswith(" "):
                # Indented lines break down timings; notifications carry totals.
                heartbeat(line)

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
                progress=progress,
                progress_every=args.progress_every,
                workers=args.workers,
                min_free_bytes=int(args.min_free_gb * GB),
                watch_paths=args.watch_disk,
            )
        except DiskSpaceLow as exc:
            print(str(exc), file=sys.stderr)
            notifier.send(
                "bho scan stopped: disk space low", notify.scrub(str(exc)), "high", "warning"
            )
            return 3
    print(f"done: {written} blocks written to {args.db}")
    notifier.send(
        "bho scan finished",
        f"{plan.chain}: {written:,} blocks written, heights {plan.start} to {plan.stop}. "
        "Next: bho verify, then bho report.",
        "default",
        "white_check_mark",
    )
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
        report = build_report(
            store,
            evidence=args.evidence,
            max_evidence=args.max_evidence,
            cache=not args.no_cache,
        )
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
        args.notifier.send(
            "bho report written",
            f"{args.format} report for heights {report['coverage']['from_height']} to "
            f"{report['coverage']['to_height']}: {Path(args.output).name}",
            "default",
            "page_facing_up",
        )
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
    args.notifier.send(
        "bho export finished",
        f"bundle {Path(args.out).name}: heights {cov['from_height']} to {cov['to_height']}, "
        f"{len(manifest['files'])} files",
        "default",
        "package",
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
    failed = [c["check"] for c in result["checks"] if c["status"] == "fail"]
    if failed:
        args.notifier.send("bho verify failed", "failed: " + ", ".join(failed), "high", "x")
    else:
        args.notifier.send(
            "bho verify passed",
            f"{sum(c['status'] == 'pass' for c in result['checks'])} checks passed",
            "default",
            "white_check_mark",
        )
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


def _cmd_notify(args: argparse.Namespace) -> int:
    if not args.notifier.enabled:
        print(f"error: no notification URL; set {notify.ENV_URL} or pass --notify", file=sys.stderr)
        return 2
    delivered = args.notifier.send(args.title, args.message, args.priority, args.tags)
    return 0 if delivered else 1


def _stop_like_ctrl_c(signum: int, frame: object) -> None:
    # Service managers (systemd, docker stop) ask a process to stop with
    # SIGTERM. Treat it as Ctrl+C, so a scan commits every completed block
    # and says it was interrupted instead of dying with an open batch.
    raise KeyboardInterrupt


def main(argv: list[str] | None = None) -> int:
    # Only the main thread may install signal handlers (tests call main from others).
    installed = threading.current_thread() is threading.main_thread()
    previous = signal.signal(signal.SIGTERM, _stop_like_ctrl_c) if installed else None
    try:
        return _main(argv)
    finally:
        if installed:
            signal.signal(signal.SIGTERM, previous if previous is not None else signal.SIG_DFL)


def _main(argv: list[str] | None) -> int:
    args = _parser().parse_args(argv)
    if args.command in ("scan", "verify", "report", "export", "notify"):
        try:
            args.notifier = notify.from_env(args.notify)
        except notify.NotifyConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        args.notifier = notify.Silent()
    handlers = {
        "scan": _cmd_scan,
        "report": _cmd_report,
        "export": _cmd_export,
        "verify": _cmd_verify,
        "diff": _cmd_diff,
        "site": _cmd_site,
        "rules": _cmd_rules,
        "status": _cmd_status,
        "notify": _cmd_notify,
    }
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        print("interrupted; completed blocks are saved, run scan again to resume", file=sys.stderr)
        args.notifier.send(f"bho {args.command} interrupted", "stopped by the operator", "low")
        return 130
    except (
        RpcError,
        ScanError,
        MissingPrevoutError,
        OSError,
        RuntimeError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        args.notifier.send(f"bho {args.command} failed", _brief(exc), "high", "x")
        return 2
    except Exception as exc:
        # A bug: notify, then let the traceback through for the log.
        args.notifier.send(f"bho {args.command} crashed", _brief(exc), "urgent", "rotating_light")
        raise


def _brief(exc: BaseException) -> str:
    return notify.scrub(f"{type(exc).__name__}: {exc}")
