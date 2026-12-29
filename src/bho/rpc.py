"""Minimal Bitcoin Core JSON-RPC client built on the standard library."""

from __future__ import annotations

import base64
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol

# Bitcoin Core error codes that indicate a temporary condition.
RPC_IN_WARMUP = -28
TRANSIENT_RPC_CODES = frozenset({RPC_IN_WARMUP})


class RpcError(RuntimeError):
    """Raised when the node returns an error or cannot be reached."""


class NodeApi(Protocol):
    """The subset of the node interface used by the scanner."""

    def call(self, method: str, *params: Any) -> Any: ...


def read_cookie(path: str | Path) -> tuple[str, str]:
    """Read a Bitcoin Core ``.cookie`` file and return user and password."""
    content = Path(path).expanduser().read_text(encoding="utf-8").strip()
    user, _, password = content.partition(":")
    if not password:
        raise RpcError(f"cookie file {path} is malformed")
    return user, password


def credentials_from_env() -> tuple[str, str] | None:
    """Read credentials from BHO_RPC_USER and BHO_RPC_PASSWORD."""
    user = os.environ.get("BHO_RPC_USER")
    password = os.environ.get("BHO_RPC_PASSWORD")
    if user and password:
        return user, password
    return None


class _Transient(Exception):
    pass


class RpcClient:
    """Blocking JSON-RPC 1.0 client for Bitcoin Core.

    Amounts are decoded as :class:`decimal.Decimal` so that satoshi values
    are exact. Connection failures, timeouts, HTTP 5xx answers, and the
    warm-up error are retried with exponential backoff, because a full
    chain scan runs for days and must survive node restarts. With
    ``cookie_path``, a rejected login reads the cookie again: Bitcoin Core
    writes a new one at every start, so a restarted node is reached again
    instead of stopping the scan.
    """

    def __init__(
        self,
        url: str,
        user: str,
        password: str,
        timeout: float = 600.0,
        retries: int = 8,
        backoff: float = 2.0,
        max_backoff: float = 120.0,
        cookie_path: str | Path | None = None,
    ):
        self.url = url
        self.cookie_path = cookie_path
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.max_backoff = max_backoff
        self._auth = self._basic(user, password)
        self._next_id = 0

    @staticmethod
    def _basic(user: str, password: str) -> str:
        return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def _reread_cookie(self, method: str) -> None:
        """After a rejected login: take a new cookie, or wait for one."""
        if self.cookie_path is None:
            raise RpcError(f"{method}: HTTP 401, check RPC credentials")
        try:
            auth = self._basic(*read_cookie(self.cookie_path))
        except (OSError, RpcError) as exc:
            # A node that is restarting deletes its cookie before writing a new one.
            raise _Transient(f"{method}: waiting for the node's new cookie ({exc})") from exc
        if auth == self._auth:
            raise RpcError(f"{method}: HTTP 401 with the current cookie, check RPC access")
        self._auth = auth
        raise _Transient(f"{method}: the node restarted with a new cookie")

    def _once(self, method: str, params: tuple[Any, ...]) -> Any:
        self._next_id += 1
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": self._next_id, "method": method, "params": list(params)}
        ).encode()
        request = urllib.request.Request(
            self.url,
            data=payload,
            headers={"Content-Type": "application/json", "Authorization": self._auth},
        )
        status = 200
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                self._reread_cookie(method)
            status = exc.code
            try:
                body = exc.read()
            except (http.client.HTTPException, OSError):
                body = b""
        except (TimeoutError, urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            raise _Transient(f"{method}: cannot reach node at {self.url}: {exc}") from exc
        try:
            decoded = json.loads(body, parse_float=Decimal)
        except ValueError as exc:
            # Not a JSON-RPC answer. A busy node says "Work queue depth
            # exceeded" in plain text with a 503, and one that is shutting
            # down may send an empty body: both pass.
            if status >= 500:
                raise _Transient(f"{method}: HTTP {status}") from exc
            raise RpcError(f"{method}: HTTP {status}, not a JSON-RPC answer") from exc
        error = decoded.get("error")
        if error:
            if isinstance(error, dict) and error.get("code") in TRANSIENT_RPC_CODES:
                raise _Transient(f"{method}: {error}")
            raise RpcError(f"{method}: {error}")
        return decoded["result"]

    def call(self, method: str, *params: Any) -> Any:
        delay = self.backoff
        for attempt in range(self.retries + 1):
            try:
                return self._once(method, params)
            except _Transient as exc:
                if attempt == self.retries:
                    raise RpcError(f"{exc} (gave up after {self.retries} retries)") from exc
                print(
                    f"warning: {exc}; retry {attempt + 1}/{self.retries} in {delay:.0f} s",
                    file=sys.stderr,
                    flush=True,
                )
                time.sleep(delay)
                delay = min(delay * 2, self.max_backoff)
        raise AssertionError("unreachable")
