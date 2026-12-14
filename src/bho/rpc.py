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
    chain scan runs for days and must survive node restarts.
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
    ):
        self.url = url
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.max_backoff = max_backoff
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self._auth = f"Basic {token}"
        self._next_id = 0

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
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read()
            if exc.code == 401:
                raise RpcError(f"{method}: HTTP 401, check RPC credentials") from exc
            if exc.code >= 500 and not body:
                raise _Transient(f"{method}: HTTP {exc.code}") from exc
            if not body:
                raise RpcError(f"{method}: HTTP {exc.code}") from exc
        except (TimeoutError, urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            raise _Transient(f"{method}: cannot reach node at {self.url}: {exc}") from exc
        decoded = json.loads(body, parse_float=Decimal)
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
