import json
import threading
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from bho.rpc import RpcClient, RpcError, read_cookie


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers.get("Authorization") != "Basic dXNlcjpwYXNz":
            self.send_response(401)
            self.end_headers()
            return
        if body["method"] == "fail":
            payload = {"result": None, "error": {"code": -1, "message": "boom"}, "id": body["id"]}
        else:
            payload = {"result": {"value": 0.1, "echo": body["params"]}, "error": None}
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


def test_call_decodes_decimals(server):
    result = RpcClient(server, "user", "pass").call("echo", 1, "a")
    assert result["value"] == Decimal("0.1")
    assert result["echo"] == [1, "a"]


def test_errors(server):
    with pytest.raises(RpcError, match="boom"):
        RpcClient(server, "user", "pass").call("fail")
    with pytest.raises(RpcError, match="401"):
        RpcClient(server, "user", "wrong").call("echo")


def test_read_cookie(tmp_path):
    cookie = tmp_path / ".cookie"
    cookie.write_text("__cookie__:secret\n")
    assert read_cookie(cookie) == ("__cookie__", "secret")
    cookie.write_text("broken")
    with pytest.raises(RpcError):
        read_cookie(cookie)


def test_a_restarted_node_is_reached_with_its_new_cookie(server, tmp_path, capsys):
    """Bitcoin Core writes a new cookie at every start: a scan must not stop on it."""
    cookie = tmp_path / ".cookie"
    cookie.write_text("user:stale\n")
    client = RpcClient(server, *read_cookie(cookie), backoff=0.01, cookie_path=cookie)
    cookie.write_text("user:pass\n")  # the node restarted
    assert client.call("echo", 2)["echo"] == [2]
    assert "new cookie" in capsys.readouterr().err


def test_cookie_waits_while_the_node_restarts_then_gives_up_on_a_bad_one(server, tmp_path):
    cookie = tmp_path / ".cookie"
    cookie.write_text("user:stale\n")
    client = RpcClient(server, *read_cookie(cookie), retries=2, backoff=0.01, cookie_path=cookie)
    cookie.unlink()  # node shutting down: no cookie yet
    with pytest.raises(RpcError, match="gave up"):
        client.call("echo")
    cookie.write_text("user:stale\n")  # same rejected cookie: no point in waiting
    with pytest.raises(RpcError, match="401 with the current cookie"):
        client.call("echo")


def _serve(answers):
    """A server that gives each (status, body) once, then repeats the last."""
    left = list(answers)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            status, body = left.pop(0) if len(left) > 1 else left[0]
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_port}"


@pytest.mark.parametrize("body", [b"Work queue depth exceeded", b""])
def test_busy_node_is_retried(body):
    # Bitcoin Core answers in plain text when its RPC queue is full.
    httpd, url = _serve([(503, body), (200, b'{"result": 7, "error": null}')])
    try:
        assert RpcClient(url, "u", "p", backoff=0.01).call("getblockcount") == 7
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.parametrize("status", [200, 403])
def test_an_answer_that_is_not_json_is_a_clear_error(status):
    httpd, url = _serve([(status, b"<html>not a node</html>")])
    try:
        with pytest.raises(RpcError, match="not a JSON-RPC answer"):
            RpcClient(url, "u", "p", backoff=0.01).call("getblockcount")
    finally:
        httpd.shutdown()
        httpd.server_close()
