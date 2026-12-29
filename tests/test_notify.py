"""Push notifications through ntfy: delivery, failure handling, CLI events, pipeline."""

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import test_census

from bho import cli, notify

ROOT = Path(__file__).resolve().parent.parent


def fake_bho(tmp_path: Path) -> str:
    """An executable ``bho`` that runs tests/fake_bho.py with this interpreter.

    A wrapper avoids depending on the executable bit of the test file, which
    a checkout does not always keep, and on which ``python3`` is on PATH.
    """
    wrapper = tmp_path / "bho"
    wrapper.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" "{ROOT / "tests" / "fake_bho.py"}" "$@"\n'
    )
    wrapper.chmod(0o755)
    return str(wrapper)


TOPIC = "bho-test-topic-ZQ7x"


class Inbox:
    """A local ntfy stand-in that records every published message."""

    def __init__(self, status: int = 200, location: str = ""):
        self.messages: list[dict[str, str]] = []
        inbox = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                inbox.messages.append(
                    {
                        "path": self.path,
                        "title": self.headers.get("Title", ""),
                        "priority": self.headers.get("Priority", ""),
                        "tags": self.headers.get("Tags", ""),
                        "auth": self.headers.get("Authorization", ""),
                        "body": body.decode("utf-8"),
                    }
                )
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.end_headers()

            def do_GET(self):
                inbox.messages.append({"path": self.path, "title": "GET", "body": ""})
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/{TOPIC}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def titles(self) -> list[str]:
        return [m["title"] for m in self.messages]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def inbox():
    box = Inbox()
    yield box
    box.close()


@pytest.fixture(autouse=True)
def no_retry_delay(monkeypatch):
    monkeypatch.setattr(notify.time, "sleep", lambda _: None)


def test_message_reaches_the_topic_with_headers(inbox, monkeypatch):
    monkeypatch.setenv(notify.ENV_TOKEN, "tk_secret")
    sender = notify.from_env(inbox.url)
    assert sender.send("bho scan finished", "100 blocks", "high", "white_check_mark")
    (msg,) = inbox.messages
    assert msg["path"] == f"/{TOPIC}" and msg["body"] == "100 blocks"
    assert msg["title"] == "bho scan finished" and msg["priority"] == "high"
    assert msg["tags"] == "white_check_mark" and msg["auth"] == "Bearer tk_secret"
    assert TOPIC not in repr(sender)


def test_failures_never_raise_and_never_print_the_url(capsys):
    box = Inbox(status=500)
    try:
        sender = notify.Ntfy(box.url)
        assert sender.send("t", "m") is False
        assert sender.send("t", "m") is False
    finally:
        box.close()
    unreachable = notify.Ntfy("http://127.0.0.1:9/" + TOPIC)
    assert unreachable.send("t", "m") is False
    err = capsys.readouterr().err
    assert err.count("notification not delivered (HTTP 500)") == 1
    assert TOPIC not in err and "127.0.0.1" not in err
    assert len(box.messages) == 4  # two messages, each tried twice


def test_redirects_fail_visibly_instead_of_publishing_nothing(capsys):
    """A redirected POST becomes a GET that publishes nothing; it must not count as sent."""
    target = Inbox()
    box = Inbox(status=301, location=target.url)
    try:
        assert notify.Ntfy(box.url).send("t", "m") is False
    finally:
        box.close()
        target.close()
    assert target.messages == []  # never followed
    assert len(box.messages) == 1  # and never retried
    assert "redirect" in capsys.readouterr().err


@pytest.mark.parametrize(("status", "attempts"), [(404, 1), (401, 1), (429, 2), (503, 2)])
def test_only_transient_failures_are_retried(status, attempts):
    box = Inbox(status=status)
    try:
        assert notify.Ntfy(box.url).send("t", "m") is False
    finally:
        box.close()
    assert len(box.messages) == attempts


def test_header_values_are_one_ascii_line(inbox):
    sender = notify.Ntfy(inbox.url)
    assert sender.send("scan\r\nX-Injected: 1 \u00e8 finito", "corpo \u00e8 UTF-8", tags="a,\nb")
    (msg,) = inbox.messages
    assert msg["title"] == "scan X-Injected: 1 ? finito" and msg["tags"] == "a, b"
    assert msg["body"] == "corpo \u00e8 UTF-8"


def test_send_never_raises(capsys):
    def broken(*args, **kwargs):
        raise ValueError("unexpected")

    assert notify.Ntfy("https://example.invalid/" + TOPIC, opener=broken).send("t", "m") is False
    assert "ValueError" in capsys.readouterr().err


def test_scrub_removes_credentials_and_ids():
    txid = "ab" * 32
    text = f"cannot reach node at http://user:pa55@10.0.0.2:8332: input {txid}:0 failed"
    clean = notify.scrub(text)
    assert "pa55" not in clean and "user" not in clean and txid not in clean
    assert "http://<credentials>@10.0.0.2:8332" in clean and "<id>:0" in clean
    assert len(notify.scrub("x" * 1000)) == 300


def test_configuration(monkeypatch):
    monkeypatch.delenv(notify.ENV_URL, raising=False)
    assert notify.from_env(None).enabled is False
    monkeypatch.setenv(notify.ENV_URL, "")
    assert notify.from_env(None).enabled is False
    monkeypatch.setenv(notify.ENV_URL, "https://ntfy.sh/" + TOPIC)
    assert notify.from_env(None).enabled is True
    for bad in ("ntfy.sh/topic", "ftp://ntfy.sh/topic", "https://ntfy.sh/"):
        with pytest.raises(notify.NotifyConfigError):
            notify.from_env(bad)


def test_heartbeat_sends_at_most_once_per_interval(inbox):
    now = [0.0]
    sender = notify.Ntfy(inbox.url)
    beat = notify.Heartbeat(sender, "progress", 1, clock=lambda: now[0])
    for t in (10, 1800, 3600, 3700, 7300):
        now[0] = float(t)
        beat(f"line at {t}")
    assert [m["body"] for m in inbox.messages] == ["line at 3600", "line at 7300"]
    off = notify.Heartbeat(sender, "progress", 0, clock=lambda: 10**9)
    off("never")
    assert len(inbox.messages) == 2


def test_cli_events(inbox, tmp_path, monkeypatch):
    node = test_census.node_for_chain()
    monkeypatch.setattr(cli, "_node", lambda args: node)
    monkeypatch.setenv(notify.ENV_URL, inbox.url)
    db = str(tmp_path / "c.sqlite")
    assert cli.main(["scan", "--db", db, "--min-confirmations", "1", "--workers", "1"]) == 0
    assert cli.main(["verify", "--db", db]) == 0
    assert cli.main(["report", "--db", db, "--output", str(tmp_path / "r.md")]) == 0
    assert cli.main(["status", "--db", db]) == 0  # status never notifies
    assert inbox.titles() == [
        "bho scan started",
        "bho scan finished",
        "bho verify passed",
        "bho report written",
    ]
    assert "regtest: 4 blocks written" in inbox.messages[1]["body"]
    # A failing command says so, with the error but not the topic.
    assert cli.main(["report", "--db", str(tmp_path / "missing.sqlite")]) == 2
    assert inbox.titles()[-1] == "bho report failed"
    assert inbox.messages[-1]["priority"] == "high"
    # Findings never travel: no nonce, key, or transaction ids in any message.
    bodies = " ".join(m["body"] for m in inbox.messages)
    assert "KH-" not in bodies and "txid" not in bodies


def test_notify_command(inbox, monkeypatch, capsys):
    monkeypatch.delenv(notify.ENV_URL, raising=False)
    assert cli.main(["notify", "hello"]) == 2
    assert "BHO_NOTIFY_URL" in capsys.readouterr().err
    assert cli.main(["notify", "--notify", inbox.url, "--title", "t", "hello"]) == 0
    assert cli.main(["notify", "--notify", "not a url", "hello"]) == 2
    assert inbox.messages[-1]["body"] == "hello"


@pytest.mark.skipif(sys.platform == "win32", reason="bash pipeline")
def test_pipeline_script_runs_every_step_and_reports(inbox, tmp_path):
    env = {
        **os.environ,
        "BHO": fake_bho(tmp_path),
        "BHO_DB": str(tmp_path / "census.sqlite"),
        "BHO_OUT": str(tmp_path / "out"),
        "BHO_WORKERS": "1",
        "BHO_NOTIFY_URL": inbox.url,
    }
    # The fake node has 4 blocks: allow scanning to the tip.
    env_file = tmp_path / "bho.env"
    env_file.write_text("export BHO_EXTRA=1\n")
    env["BHO_ENV_FILE"] = str(env_file)
    script = ROOT / "scripts" / "run_census.sh"
    text = script.read_text().replace(
        'scan_args=(scan --db "$BHO_DB")', 'scan_args=(scan --db "$BHO_DB" --min-confirmations 1)'
    )
    patched = tmp_path / "run_census.sh"
    patched.write_text(text)
    done = subprocess.run(["bash", str(patched)], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    bundle = tmp_path / "out" / "regtest-0-3"
    assert (bundle / "SHA256SUMS").is_file()
    # An unattended bundle records the verification and the node version.
    manifest = json.loads((bundle / "manifest.json").read_text())
    assert manifest["verification"]["status"] == "pass" and manifest["node"]["version"]
    titles = inbox.titles()
    assert titles[0] == "bho pipeline started" and titles[-1] == "bho pipeline finished"
    for expected in ("bho scan finished", "bho verify passed", "bho export finished"):
        assert expected in titles
    assert titles.count("bho report written") == 1
    assert TOPIC not in done.stdout + done.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="bash pipeline")
def test_pipeline_script_names_the_failing_step(inbox, tmp_path):
    env = {
        **os.environ,
        "BHO": fake_bho(tmp_path),
        "BHO_DB": str(tmp_path / "missing-dir" / "x" / "census.sqlite"),
        "BHO_OUT": str(tmp_path / "out"),
        "BHO_NOTIFY_URL": inbox.url,
    }
    done = subprocess.run(
        ["bash", str(ROOT / "scripts" / "run_census.sh")], env=env, capture_output=True, text=True
    )
    assert done.returncode != 0
    assert "stopped at step 'scan'" in done.stderr
    assert inbox.titles()[-1] == "bho pipeline stopped"


@pytest.mark.skipif(sys.platform == "win32", reason="bash pipeline")
def test_pipeline_treats_an_interrupted_step_as_a_stop_not_a_failure(inbox, tmp_path):
    real = fake_bho(tmp_path)
    calls = tmp_path / "calls.txt"
    wrapper = tmp_path / "bho-interrupted"
    # The scan behaves as bho does after Ctrl+C or SIGTERM: it saves and exits 130.
    wrapper.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{calls}"\n'
        'if [ "$1" = scan ]; then exit 130; fi\n'
        f'exec "{real}" "$@"\n'
    )
    wrapper.chmod(0o755)
    env = {
        **os.environ,
        "BHO": str(wrapper),
        "BHO_DB": str(tmp_path / "census.sqlite"),
        "BHO_OUT": str(tmp_path / "out"),
        "BHO_NOTIFY_URL": inbox.url,
        "BHO_SCAN_ARGS": "--sqlite-cache-mb 512 --batch-blocks 50",
    }
    done = subprocess.run(
        ["bash", str(ROOT / "scripts" / "run_census.sh")], env=env, capture_output=True, text=True
    )
    assert done.returncode == 130
    assert "stopped by a signal during step 'scan'" in done.stderr
    titles = inbox.titles()
    assert titles[-1] == "bho pipeline stopped" and titles.count("bho pipeline stopped") == 1
    scan_line = next(line for line in calls.read_text().splitlines() if line.startswith("scan"))
    assert scan_line.endswith("--sqlite-cache-mb 512 --batch-blocks 50")
    assert not any(line.startswith("verify") for line in calls.read_text().splitlines())


@pytest.mark.skipif(sys.platform == "win32", reason="bash pipeline")
def test_pipeline_keeps_a_finished_bundle_on_a_rerun(inbox, tmp_path):
    env = {
        **os.environ,
        "BHO": fake_bho(tmp_path),
        "BHO_DB": str(tmp_path / "census.sqlite"),
        "BHO_OUT": str(tmp_path / "out"),
        "BHO_WORKERS": "1",
        "BHO_SCAN_ARGS": "--min-confirmations 1",
    }
    script = str(ROOT / "scripts" / "run_census.sh")
    first = subprocess.run(["bash", script], env=env, capture_output=True, text=True)
    assert first.returncode == 0, first.stderr
    sums = tmp_path / "out" / "regtest-0-3" / "SHA256SUMS"
    before = sums.read_bytes()
    again = subprocess.run(["bash", script], env=env, capture_output=True, text=True)
    assert again.returncode == 0, again.stderr
    assert "already exists" in again.stdout and sums.read_bytes() == before
