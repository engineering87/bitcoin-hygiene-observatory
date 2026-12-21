"""Checks that matter for a long mainnet run."""

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from chainkit import (
    FakeNode,
    coinbase,
    ecdsa_sign,
    multisig_script,
    p2sh_script,
    p2wsh_script,
    pubkey,
    push,
    tx,
    vin,
    vout,
)
from test_census import node_for_chain

from bho.cli import main
from bho.report import REPORT_SCHEMA_VERSION, build_report
from bho.rpc import RpcClient, RpcError
from bho.scanner import ScanError, plan_scan, run_scan
from bho.store import SCHEMA_VERSION, Store


def _scan(path, node, workers):
    with Store(path) as store:
        plan = plan_scan(node, store, None, None, 1)
        run_scan(node, store, plan, progress=lambda _: None, workers=workers)
        report = build_report(store)
    report.pop("generated_at")
    return report


def test_parallel_scan_matches_sequential(tmp_path):
    sequential = _scan(tmp_path / "a.sqlite", node_for_chain(), 1)
    parallel = _scan(tmp_path / "b.sqlite", node_for_chain(), 3)
    assert json.dumps(sequential, sort_keys=True) == json.dumps(parallel, sort_keys=True)


def test_rows_identical_between_modes(tmp_path):
    _scan(tmp_path / "a.sqlite", node_for_chain(), 1)
    _scan(tmp_path / "b.sqlite", node_for_chain(), 2)
    from contextlib import closing

    def dump(name):
        with closing(sqlite3.connect(tmp_path / name)) as conn:
            tables = [
                t
                for (t,) in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
                )
            ]
            return {
                t: sorted(map(repr, conn.execute(f"SELECT * FROM {t}").fetchall()))
                for t in tables
                # The report cache stores when each report was built, not scanned data.
                if t not in ("meta", "report_cache")
            }

    a, b = dump("a.sqlite"), dump("b.sqlite")
    assert a == b
    assert len(a["signatures"]) == 7 and a["exposure_totals"] and a["output_creation"]


def test_pruned_and_syncing_nodes_are_rejected(tmp_path):
    with Store(tmp_path / "c.sqlite") as store:
        node = node_for_chain()
        node.pruned = True
        with pytest.raises(ScanError, match="pruned"):
            plan_scan(node, store, None, None, 1)
        node = node_for_chain()
        node.ibd = True
        with pytest.raises(ScanError, match="initial block download"):
            plan_scan(node, store, None, None, 1)


def test_indexes_dropped_for_scan_and_rebuilt_for_report(tmp_path):
    path = tmp_path / "c.sqlite"
    node = node_for_chain()
    with Store(path) as store:
        run_scan(node, store, plan_scan(node, store, None, 1, 1), progress=lambda _: None)
        build_report(store)
        assert store.indexes_ready()
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        assert not store.indexes_ready()
        build_report(store)
        assert store.indexes_ready()


def test_old_schema_is_rejected(tmp_path):
    path = tmp_path / "old.sqlite"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("INSERT INTO meta VALUES ('schema_version', '2')")
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="schema 2"):
        Store(path)


def test_script_hash_exposure_end_to_end(tmp_path):
    keys = [pubkey(1), pubkey(2)]
    redeem = multisig_script(1, keys)
    sh = bytes([7]) * 20
    wsh = bytes([8]) * 32
    cb = coinbase(
        "cbx",
        [
            vout(0, p2sh_script(sh), "1"),
            vout(1, p2sh_script(sh), "2"),
            vout(2, p2wsh_script(wsh), "3"),
            vout(3, p2wsh_script(wsh), "4"),
            vout(4, p2sh_script(bytes([9]) * 20), "5"),
        ],
    )
    spend = tx(
        "spend",
        [
            vin(cb["txid"], 0, p2sh_script(sh), b"\x00" + push(ecdsa_sign(1, 1, 3)) + push(redeem)),
            vin(cb["txid"], 2, p2wsh_script(wsh), witness=[b"", ecdsa_sign(1, 2, 4), redeem]),
        ],
        [],
    )
    node = FakeNode([[cb], [coinbase("cby", []), spend]])
    with Store(tmp_path / "c.sqlite") as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        report = build_report(store)
    exposure = next(r for r in report["rules"] if r["id"] == "KH-QX-001")["result"]
    assert exposure["exposed_unspent_by_class"] == {
        "p2sh": {"outputs": 1, "value_sats": 200_000_000},
        "p2wsh": {"outputs": 1, "value_sats": 400_000_000},
    }
    assert exposure["tracked_unspent_by_class"]["p2sh"]["outputs"] == 2


class _Flaky(BaseHTTPRequestHandler):
    calls = 0

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).calls += 1
        if type(self).calls == 1:
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(self).calls == 2:
            payload = {"result": None, "error": {"code": -28, "message": "Loading"}}
        else:
            payload = {"result": "ok", "error": None, "id": body["id"]}
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


def test_rpc_retries_transient_failures():
    httpd = HTTPServer(("127.0.0.1", 0), _Flaky)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{httpd.server_port}"
        assert RpcClient(url, "u", "p", backoff=0.01).call("x") == "ok"
        assert _Flaky.calls == 3
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_rpc_gives_up_on_unreachable_node():
    client = RpcClient("http://127.0.0.1:9", "u", "p", timeout=1, retries=1, backoff=0.01)
    with pytest.raises(RpcError, match="gave up"):
        client.call("getblockcount")


def test_cli_status(tmp_path, capsys):
    path = tmp_path / "c.sqlite"
    _scan(path, node_for_chain(), 1)
    assert main(["status", "--db", str(path)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["blocks_scanned"] == 4 and status["indexes_ready"] is True
    assert status["schema_version"] == SCHEMA_VERSION


class _CoreLike(BaseHTTPRequestHandler):
    """JSON-RPC front for FakeNode with Basic auth, like bitcoind."""

    node = None
    auth = "Basic X19jb29raWVfXzpzZWNyZXQ="  # __cookie__:secret

    def do_POST(self):
        if self.headers.get("Authorization") != self.auth:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        status, error, result = 200, None, None
        try:
            result = type(self).node.call(body["method"], *body["params"])
        except RpcError as exc:
            # Bitcoin Core answers RPC errors with HTTP 500 and a JSON body.
            status, error = 500, {"code": -1, "message": str(exc)}
        raw = json.dumps(
            {"result": result, "error": error, "id": body["id"]},
            default=lambda d: float(d),
        ).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


def test_cli_end_to_end_over_http(tmp_path, capsys):
    from http.server import ThreadingHTTPServer

    _CoreLike.node = node_for_chain()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CoreLike)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    cookie = tmp_path / ".cookie"
    cookie.write_text("__cookie__:secret")
    db = str(tmp_path / "census.sqlite")
    rpc = ["--rpc-url", f"http://127.0.0.1:{httpd.server_port}", "--rpc-cookie", str(cookie)]
    try:
        scan = ["scan", "--db", db, *rpc, "--min-confirmations", "1", "--workers", "2"]
        assert main(scan) == 0
        assert main(scan) == 0  # nothing left to scan, exits cleanly
        out = tmp_path / "full.json"
        report_args = ["report", "--db", db, "--format", "json", "--evidence", "full"]
        report_args += ["--resolve-txids", *rpc, "--output", str(out)]
        assert main(report_args) == 0
        assert main(["report", "--db", db, "--format", "csv"]) == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
    report = json.loads(out.read_text())
    nr1 = next(r for r in report["rules"] if r["id"] == "KH-NR-001")
    assert nr1["findings"] == 1
    assert all(len(i.split(":")[0]) == 64 for i in nr1["result"]["groups"][0]["inputs"])
    assert "2024" in capsys.readouterr().out


def test_cli_reports_wrong_credentials(tmp_path, capsys):
    _CoreLike.node = node_for_chain()
    httpd = HTTPServer(("127.0.0.1", 0), _CoreLike)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    cookie = tmp_path / ".cookie"
    cookie.write_text("__cookie__:wrong")
    try:
        code = main(
            [
                "scan",
                "--db",
                str(tmp_path / "c.sqlite"),
                "--rpc-url",
                f"http://127.0.0.1:{httpd.server_port}",
                "--rpc-cookie",
                str(cookie),
            ]
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert code == 2
    assert "401" in capsys.readouterr().err


def test_report_and_status_need_existing_database(tmp_path, capsys):
    missing = str(tmp_path / "missing.sqlite")
    assert main(["status", "--db", missing]) == 2
    assert main(["report", "--db", missing]) == 2
    assert "does not exist" in capsys.readouterr().err
    assert not (tmp_path / "missing.sqlite").exists()


def test_export_bundle(tmp_path, capsys):
    import hashlib

    db = tmp_path / "c.sqlite"
    _scan(db, node_for_chain(), 1)
    out = tmp_path / "bundle"
    assert main(["export", "--db", str(db), "--out", str(out)]) == 0
    names = sorted(p.name for p in out.iterdir())
    assert names == [
        "SHA256SUMS",
        "manifest.json",
        "monthly.csv",
        "report.json",
        "report.md",
        "yearly.csv",
    ]
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["evidence_mode"] == "redacted" and manifest["node"] is None
    for line in (out / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ")
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest
    report = json.loads((out / "report.json").read_text())
    assert report["evidence_mode"] == "redacted"
    assert all("inputs" not in g for r in report["rules"] for g in r["result"].get("groups", []))
    # A second export into the same folder is refused.
    assert main(["export", "--db", str(db), "--out", str(out)]) == 2
    assert "not empty" in capsys.readouterr().err


def test_export_records_node_info(tmp_path):
    from bho.report import export_bundle

    db = tmp_path / "c.sqlite"
    _scan(db, node_for_chain(), 1)

    real = node_for_chain()

    class Node:
        def call(self, method, *params):
            if method == "getnetworkinfo":
                return {"version": 310100, "subversion": "/Satoshi:31.1.0/"}
            return real.call(method, *params)

    with Store(db) as store:
        manifest = export_bundle(store, str(tmp_path / "b"), Node())
    assert manifest["node"]["subversion"] == "/Satoshi:31.1.0/"
    assert manifest["verification"]["status"] == "pass"


def test_verify_passes_on_consistent_census(tmp_path, capsys):
    from bho.verify import run_checks

    db = tmp_path / "c.sqlite"
    node = node_for_chain()
    _scan(db, node, 1)
    with Store(db) as store:
        result = run_checks(store, node)
    by_name = {c["check"]: c for c in result["checks"]}
    assert result["status"] == "pass"
    assert by_name["transaction_count"]["scanned"] == by_name["transaction_count"]["node"] == 10
    assert by_name["tracked_within_utxo_set"]["status"] == "pass"
    assert by_name["utxo_snapshot_height"]["detail"].startswith("taken at the node tip")


def test_verify_uses_coinstatsindex_and_detects_mismatch(tmp_path):
    from bho.verify import run_checks

    db = tmp_path / "c.sqlite"
    node = node_for_chain()
    with Store(db) as store:
        run_scan(node, store, plan_scan(node, store, None, 2, 1), progress=lambda _: None)
    node.coinstatsindex = True
    with Store(db) as store:
        result = run_checks(store, node)
        by_name = {c["check"]: c for c in result["checks"]}
        assert by_name["tracked_within_utxo_set"]["status"] == "pass"
        assert "coinstatsindex" in by_name["utxo_snapshot_height"]["detail"]
        store.conn.execute("UPDATE scanned_blocks SET transactions = transactions + 1")
        store.conn.commit()
        assert run_checks(store, node)["status"] == "fail"


def test_verify_skips_utxo_comparison_for_partial_scans(tmp_path):
    from bho.verify import run_checks

    db = tmp_path / "c.sqlite"
    node = node_for_chain()
    with Store(db) as store:
        run_scan(node, store, plan_scan(node, store, 2, None, 1), progress=lambda _: None)
        result = run_checks(store, node)
    by_name = {c["check"]: c for c in result["checks"]}
    assert by_name["transaction_count"]["status"] == "pass"
    assert by_name["tracked_within_utxo_set"]["status"] == "skip"


def test_diff_between_two_scans(tmp_path, capsys):
    early, late = tmp_path / "early.sqlite", tmp_path / "late.sqlite"
    node = node_for_chain()
    with Store(early) as store:
        run_scan(node, store, plan_scan(node, store, None, 1, 1), progress=lambda _: None)
    _scan(late, node_for_chain(), 1)
    for db in (early, late):
        assert main(["report", "--db", str(db), "--format", "json", "--output", f"{db}.json"]) == 0
    out = tmp_path / "diff.json"
    assert (
        main(["diff", f"{early}.json", f"{late}.json", "--format", "json", "--output", str(out)])
        == 0
    )
    diff = json.loads(out.read_text())
    by_id = {r["id"]: r for r in diff["rules"]}
    assert by_id["KH-NR-001"]["before"] == 0 and by_id["KH-NR-001"]["change"] == 1
    assert diff["exposure"]["value_sats_after"] == 3_540_000_000
    assert main(["diff", f"{early}.json", f"{late}.json"]) == 0
    assert "| KH-NR-001 |" in capsys.readouterr().out


def test_site_from_bundles(tmp_path):
    from html.parser import HTMLParser

    db = tmp_path / "c.sqlite"
    node = node_for_chain()
    _scan(db, node, 1)
    results = tmp_path / "results"
    from bho.report import export_bundle

    with Store(db) as store:
        export_bundle(store, str(results / "regtest-0-3-2026-12-14"), node)
    (results / "README.md").write_text("not a bundle")
    site = tmp_path / "site"
    assert main(["site", "--results", str(results), "--out", str(site)]) == 0
    index = (site / "index.html").read_text()
    page = (site / "regtest-0-3-2026-12-14" / "index.html").read_text()
    assert "regtest-0-3-2026-12-14/" in index and "badge pass" in index
    assert page.count("<svg") == 7 and "Quantum exposure" in page and "Multisig composition" in page
    assert (site / "regtest-0-3-2026-12-14" / "SHA256SUMS").is_file()

    class Checker(HTMLParser):
        def __init__(self):
            super().__init__()
            self.stack = []

        def handle_starttag(self, tag, attrs):
            if tag not in ("meta", "line", "rect", "polyline", "br", "circle"):
                self.stack.append(tag)

        def handle_endtag(self, tag):
            if tag in ("line", "rect", "polyline", "circle"):
                return
            assert self.stack and self.stack[-1] == tag, (self.stack[-3:], tag)
            self.stack.pop()

    for text in (index, page):
        checker = Checker()
        checker.feed(text)
        assert checker.stack == []


def test_results_checker(tmp_path):
    import importlib.util

    from bho.report import export_bundle

    spec = importlib.util.spec_from_file_location(
        "check_results", Path(__file__).resolve().parents[1] / "scripts" / "check_results.py"
    )
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)

    db = tmp_path / "c.sqlite"
    _scan(db, node_for_chain(), 1)
    bundle = tmp_path / "results" / "run"
    with Store(db) as store:
        export_bundle(store, str(bundle))
    assert checker.check_bundle(bundle) == []
    assert checker.main(["x", str(tmp_path / "results")]) == 0

    report = json.loads((bundle / "report.json").read_text())
    report["rules"][0]["result"]["groups"] = [{"inputs": ["1:1:0"]}]
    (bundle / "report.json").write_text(json.dumps(report))
    problems = checker.check_bundle(bundle)
    assert "report.json: checksum mismatch" in problems
    assert any("report.json contains full evidence" in p for p in problems)
    assert checker.main(["x", str(tmp_path / "results")]) == 1


def test_verify_matches_core_genesis_handling(tmp_path):
    """Regression: Core never adds the genesis coinbase to the UTXO set."""
    from chainkit import p2pk_script, p2wpkh_script, pubkey

    from bho.verify import run_checks

    blocks = [
        [coinbase("genesis", [vout(0, p2pk_script(pubkey(9)), "50")])],
        [coinbase("b1", [vout(0, p2wpkh_script(bytes(20)), "50")])],
        [coinbase("b2", [vout(0, p2pk_script(pubkey(10)), "50")])],
    ]
    node = FakeNode(blocks, real_genesis=True)
    db = tmp_path / "c.sqlite"
    with Store(db) as store:
        run_scan(node, store, plan_scan(node, store, None, None, 1), progress=lambda _: None)
        result = run_checks(store, node)
        tracked = store.conn.execute("SELECT COUNT(*), SUM(value_sats) FROM outputs").fetchone()
    by_name = {c["check"]: c for c in result["checks"]}
    assert result["status"] == "pass", by_name
    assert tracked == (2, 10_000_000_000)
    assert node.utxo_stats(2)["txouts"] == 2


def test_cli_verify_export_site_and_diff_over_http(tmp_path, capsys):
    """Every command against a node that answers like Bitcoin Core, without coinstatsindex."""
    import importlib.util
    import time
    from http.server import ThreadingHTTPServer

    _CoreLike.node = node_for_chain()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CoreLike)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    cookie = tmp_path / ".cookie"
    cookie.write_text("__cookie__:secret")
    db = str(tmp_path / "census.sqlite")
    rpc = ["--rpc-url", f"http://127.0.0.1:{httpd.server_port}", "--rpc-cookie", str(cookie)]
    results = tmp_path / "results"
    started = time.monotonic()
    try:
        assert main(["scan", "--db", db, *rpc, "--min-confirmations", "1"]) == 0
        capsys.readouterr()
        assert main(["verify", "--db", db, *rpc, "--json"]) == 0
        checks = json.loads(capsys.readouterr().out)
        assert checks["status"] == "pass"
        names = {c["check"] for c in checks["checks"]}
        assert {"exposure_incremental_matches_recomputed", "exposure_totals_consistent"} <= names
        bundle = results / "regtest-run"
        assert main(["export", "--db", db, "--out", str(bundle), "--node-info", *rpc]) == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
    # A refused height query must fall back at once, not be retried as a network fault.
    assert time.monotonic() - started < 30
    manifest = json.loads((bundle / "manifest.json").read_text())
    assert manifest["verification"]["status"] == "pass"
    assert manifest["node"]["chain"] == "regtest"
    report = json.loads((bundle / "report.json").read_text())
    assert report["report_schema_version"] == REPORT_SCHEMA_VERSION and "quantum" in report

    spec = importlib.util.spec_from_file_location(
        "check_results", Path(__file__).parent.parent / "scripts" / "check_results.py"
    )
    assert spec and spec.loader
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    assert checker.main(["check_results", str(results)]) == 0

    site = tmp_path / "site"
    assert main(["site", "--results", str(results), "--out", str(site)]) == 0
    assert "Quantum readiness" in (site / "regtest-run" / "index.html").read_text()
    out = tmp_path / "diff.md"
    report_json = str(bundle / "report.json")
    assert main(["diff", report_json, report_json, "--output", str(out)]) == 0
    assert out.read_text()
    assert main(["status", "--db", db]) == 0
    assert main(["rules"]) == 0
    listed = capsys.readouterr().out
    assert "KH-NR-005" in listed and "KH-KEY-005" in listed


def test_old_sqlite_is_rejected():
    from bho.store import check_sqlite_version

    with pytest.raises(RuntimeError, match=r"3\.35\.0 or later"):
        check_sqlite_version("3.31.1")
    check_sqlite_version("3.35.0")
    check_sqlite_version("3.53.1")
