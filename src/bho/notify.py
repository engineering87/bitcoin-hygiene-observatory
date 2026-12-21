"""Optional push notifications through ntfy (https://ntfy.sh or a self-hosted server).

A full mainnet scan takes weeks, so the operator wants to hear when it ends,
fails, or stops for lack of disk space, without watching a terminal.

Configuration never lives in the repository:

- ``BHO_NOTIFY_URL`` (or ``--notify URL``): the full topic URL, for example
  ``https://ntfy.sh/<topic>``. On the public server the topic name works as a
  password, so use a long random one (``python -c "import secrets;
  print(secrets.token_urlsafe(24))"``) and keep it out of shared files.
- ``BHO_NOTIFY_TOKEN`` (optional, environment only): an ntfy access token for
  servers or reserved topics with access control, sent as a bearer token.

Messages carry progress and aggregate counts only: never findings, keys,
transaction ids, or the topic URL itself. A notification that fails is
reported once on stderr and never stops the work.
"""

from __future__ import annotations

import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

ENV_URL = "BHO_NOTIFY_URL"
ENV_TOKEN = "BHO_NOTIFY_TOKEN"
TIMEOUT_SECONDS = 10
PRIORITIES = ("min", "low", "default", "high", "urgent")


class NotifyConfigError(ValueError):
    """The notification URL is not usable."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirected POST turns into a GET that publishes nothing but returns 200.

    Refusing redirects makes that case a visible failure (for example an
    http URL on a server that redirects to https) instead of a false success.
    """

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
# Statuses worth a second try; any other 4xx (bad topic, token, size) will not improve.
_RETRY = {408, 429, 500, 502, 503, 504}


class Silent:
    """Used when no URL is configured: every call does nothing."""

    enabled = False

    def send(self, title: str, message: str, priority: str = "default", tags: str = "") -> bool:
        return False


class Ntfy:
    """Publish short messages to one ntfy topic."""

    enabled = True

    def __init__(
        self,
        url: str,
        token: str | None = None,
        opener: Callable[..., Any] = _OPENER.open,
    ) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http") or not parts.netloc:
            raise NotifyConfigError("the notification URL must be an http or https URL")
        if len(parts.path.strip("/")) == 0:
            raise NotifyConfigError("the notification URL must name a topic")
        if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
            print(
                "warning: the notification URL is not https; messages travel unencrypted",
                file=sys.stderr,
            )
        self._url = url
        self._token = token
        self._opener = opener
        self._warned = False

    def __repr__(self) -> str:  # never show the topic
        return "Ntfy(<configured>)"

    def send(self, title: str, message: str, priority: str = "default", tags: str = "") -> bool:
        """Send one message; return ``True`` on success. Never raises."""
        try:
            return self._send(title, message, priority, tags)
        except Exception as exc:  # a notification must never stop the work
            self._warn(type(exc).__name__)
            return False

    def _send(self, title: str, message: str, priority: str, tags: str) -> bool:
        headers = {
            "Title": _ascii(title),
            "Priority": priority if priority in PRIORITIES else "default",
            "Content-Type": "text/plain; charset=utf-8",
        }
        if tags:
            headers["Tags"] = _ascii(tags)
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        request = urllib.request.Request(
            self._url, data=message.encode("utf-8"), headers=headers, method="POST"
        )
        reason = "no attempt"
        for attempt in range(2):
            retry = True
            try:
                with self._opener(request, timeout=TIMEOUT_SECONDS) as response:
                    if 200 <= response.status < 300:
                        return True
                    reason = f"HTTP {response.status}"
            except urllib.error.HTTPError as exc:
                reason = f"HTTP {exc.code}"
                if 300 <= exc.code < 400:
                    reason += ", a redirect: use the final https URL of the topic"
                retry = exc.code in _RETRY
                exc.close()
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                reason = type(exc).__name__
            if attempt == 0 and retry:
                time.sleep(2)
                continue
            break
        self._warn(reason)
        return False

    def _warn(self, reason: str) -> None:
        if not self._warned:
            # The URL is a secret: say what failed, not where.
            print(f"warning: notification not delivered ({reason}); continuing", file=sys.stderr)
            self._warned = True


def _ascii(text: str) -> str:
    """HTTP header values must be one line of plain ASCII."""
    return " ".join(text.split()).encode("ascii", "replace").decode("ascii")[:250]


_USERINFO = re.compile(r"(\w+://)[^/@\s]+@")
_HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")


def scrub(text: str, limit: int = 300) -> str:
    """Make an error message safe to send: no credentials, no ids, short.

    Removes ``user:password@`` from URLs and replaces 64 hex digit strings
    (transaction ids, block hashes) so that messages never carry chain
    coordinates.
    """
    text = _HEX64.sub("<id>", _USERINFO.sub(r"\1<credentials>@", text))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def from_env(url: str | None = None) -> Ntfy | Silent:
    """Build a notifier from ``--notify`` or the environment; silent if unset."""
    url = url or os.environ.get(ENV_URL)
    if not url:
        return Silent()
    return Ntfy(url, token=os.environ.get(ENV_TOKEN) or None)


class Heartbeat:
    """Forward a progress line at most once per interval (0 disables)."""

    def __init__(
        self,
        notifier: Ntfy | Silent,
        title: str,
        every_hours: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._notifier = notifier
        self._title = title
        self._interval = every_hours * 3600
        self._clock = clock
        self._last = clock()

    def __call__(self, line: str) -> None:
        if not self._notifier.enabled or self._interval <= 0:
            return
        now = self._clock()
        if now - self._last >= self._interval:
            self._last = now
            self._notifier.send(self._title, line, "low", "hourglass_flowing_sand")
