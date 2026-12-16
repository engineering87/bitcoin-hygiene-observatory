"""A stand-in for the bitcoind and bitcoin-cli binaries, for scripts/network_test.sh.

It reproduces the Bitcoin Core 31.1 behaviour the script depends on, checked
against the 31.1 sources:

- options are validated, and unknown ones are rejected before daemonizing;
- the PID file and the RPC cookie live in the network folder of -datadir;
- a second node on the same data folder fails to obtain the lock;
- -stopatheight may connect blocks past the target before shutting down;
- after a restart, the node stays in initial block download unless both
  -maxtipage and -minimumchainwork make an old tip acceptable;
- coinstatsindex reports synced only after a short delay;
- RPC errors are HTTP 500 with a JSON body, and bitcoin-cli prints a result
  as plain text for strings and numbers and as JSON otherwise.

The chain served is test_security.chain(): heights 0 to 2. With HEIGHT=1 the
node overshoots to 2, which the script must handle.

Usage (through shims named bitcoind and bitcoin-cli):
  python fake_core.py bitcoind -testnet4 -datadir=DIR -daemon ...
  python fake_core.py bitcoin-cli -testnet4 -datadir=DIR METHOD [PARAMS...]
  python fake_core.py serve DIR SUB PORT MODE
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
NETWORKS = {"-testnet4": ("testnet4", 48332), "-signet": ("signet", 38332)}
KNOWN = {
    "testnet4", "signet", "datadir", "daemon", "stopatheight", "prune", "txindex",
    "coinstatsindex", "dbcache", "listen", "printtoconsole", "connect", "dnsseed",
    "maxtipage", "minimumchainwork", "rpcworkqueue",
}  # fmt: skip


def _parse(args: list[str]) -> tuple[str, int, Path, dict[str, str], list[str]]:
    sub, port = "", 0
    options: dict[str, str] = {}
    rest: list[str] = []
    for arg in args:
        if arg in NETWORKS:
            sub, port = NETWORKS[arg]
        elif arg.startswith("-") and not rest:
            name, _, value = arg[1:].partition("=")
            options[name] = value
        else:
            rest.append(arg)
    if not sub:
        raise SystemExit("fake core: pass -testnet4 or -signet")
    return sub, port, Path(options["datadir"]), options, rest


def _locked(folder: Path) -> bool:
    """True while a running node holds the data folder lock, as Bitcoin Core does."""
    with (folder / ".lock").open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(handle, fcntl.LOCK_UN)
    return False


def bitcoind(args: list[str]) -> int:
    sub, port, datadir, options, _ = _parse(args)
    unknown = sorted(set(options) - KNOWN)
    if unknown:
        print(f"Error: Invalid parameter -{unknown[0]}", file=sys.stderr)
        return 1
    folder = datadir / sub
    folder.mkdir(parents=True, exist_ok=True)
    if _locked(folder):
        print(f"Error: Cannot obtain a lock on directory {datadir}", file=sys.stderr)
        return 1
    if "stopatheight" in options:
        mode = "sync"
    elif "maxtipage" in options and "minimumchainwork" in options:
        mode = "offline"
    else:
        mode = "offline-ibd"
    if options.get("coinstatsindex") == "1":
        mode += "+index"
    subprocess.Popen(
        [sys.executable, __file__, "serve", str(datadir), sub, str(port), mode],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(100):
        if (folder / "bitcoind.pid").exists():
            return 0
        time.sleep(0.05)
    return 1


def serve(datadir: str, sub: str, port: str, mode: str) -> None:
    sys.path.insert(0, str(HERE))
    sys.path.insert(0, str(HERE.parent / "src"))
    import test_security

    from bho.rpc import RpcError

    folder = Path(datadir) / sub
    lock = (folder / ".lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # held until the process exits
    log = (folder / "debug.log").open("a", encoding="utf-8")
    node = test_security.chain()
    node.chain = sub
    node.coinstatsindex = mode.endswith("+index")
    node.ibd = not mode.startswith("offline") or mode.startswith("offline-ibd")
    started = time.monotonic()
    log.write(f"fake bitcoind started in mode {mode}\n")
    log.flush()

    def shutdown() -> None:
        time.sleep(0.2)
        # Like Bitcoin Core: the PID file goes first, the process a moment later.
        (folder / "bitcoind.pid").unlink(missing_ok=True)
        log.write("Shutdown: done\n")
        log.flush()
        time.sleep(0.5)
        os._exit(0)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            expected = "Basic " + base64.b64encode(cookie.encode()).decode()
            if self.headers.get("Authorization") != expected:
                self.send_response(401)
                self.end_headers()
                return
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method, params = body["method"], body.get("params", [])
            status, error, result = 200, None, None
            try:
                if method == "stop":
                    result = "Bitcoin Core stopping"
                    threading.Thread(target=shutdown, daemon=True).start()
                elif method == "getblockcount":
                    result = len(node.blocks) - 1
                elif method == "getindexinfo":
                    synced = time.monotonic() - started > 1.5
                    result = (
                        {"coinstatsindex": {"synced": synced, "best_block_height": 2}}
                        if node.coinstatsindex
                        else {}
                    )
                else:
                    result = node.call(method, *params)
            except RpcError as exc:
                status, error = 500, {"code": -1, "message": str(exc)}
            raw = json.dumps(
                {"result": result, "error": error, "id": body.get("id")},
                default=lambda d: float(d) if isinstance(d, Decimal) else str(d),
            ).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    cookie = "__cookie__:" + os.urandom(8).hex()
    (folder / ".cookie").write_text(cookie, encoding="utf-8")
    httpd = ThreadingHTTPServer(("127.0.0.1", int(port)), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    (folder / "bitcoind.pid").write_text(str(os.getpid()), encoding="utf-8")
    if mode.startswith("sync"):
        # Reach the target, connect one more block while shutting down, stop.
        time.sleep(2)
        log.write("UpdateTip: height=2 (past -stopatheight)\n")
        shutdown()
    while True:
        time.sleep(1)


def bitcoin_cli(args: list[str]) -> int:
    sub, port, datadir, _, rest = _parse(args)
    method, params = rest[0], [json.loads(p) if p[:1] in "[{0123456789" else p for p in rest[1:]]
    try:
        cookie = (datadir / sub / ".cookie").read_text(encoding="utf-8")
    except OSError:
        print("error: Could not locate RPC credentials", file=sys.stderr)
        return 1
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/",
        data=json.dumps({"method": method, "params": params, "id": 1}).encode(),
        headers={"Authorization": "Basic " + base64.b64encode(cookie.encode()).decode()},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            reply = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        reply = json.loads(exc.read() or b"{}")
    except OSError:
        print("error: Could not connect to the server", file=sys.stderr)
        return 1
    if reply.get("error"):
        print(f"error code: {reply['error']['code']}", file=sys.stderr)
        return 1
    result = reply["result"]
    print(result if isinstance(result, (str, int, float)) else json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    command, argv = sys.argv[1], sys.argv[2:]
    if command == "bitcoind":
        raise SystemExit(bitcoind(argv))
    if command == "bitcoin-cli":
        raise SystemExit(bitcoin_cli(argv))
    if command == "serve":
        serve(*argv)
