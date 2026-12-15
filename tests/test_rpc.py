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
