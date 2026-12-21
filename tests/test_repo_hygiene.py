"""Nothing private belongs in the repository: no data files, keys, topics, or addresses."""

import ipaddress
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    "build",
    "dist",
}
FORBIDDEN_SUFFIXES = (
    ".sqlite",
    ".sqlite-wal",
    ".sqlite-shm",
    ".env",
    ".pem",
    ".key",
    ".whl",
    ".log",
    ".zip",
)
# Full evidence lists the inputs behind nonce findings (ETHICS.md).
FORBIDDEN_NAMES = re.compile(r"(full|evidence).*\.json$")
SECRETS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[abp]-[0-9A-Za-z-]+"
    r"|AccountKey=|SharedAccessSignature=|tk_[a-z0-9]{29}\b"
)
# A notification topic is a secret: only placeholders may appear.
TOPIC = re.compile(r"ntfy\.sh/(?!bho-['<]|<|\s|$|\))[A-Za-z0-9_-]{6,}")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Loopback, private, unspecified, and the documentation range 203.0.113.0/24.
ALLOWED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "0.0.0.0/32",
        "203.0.113.0/24",
        "198.51.100.0/24",
        "192.0.2.0/24",
    )
]


def files():
    """What could be committed: in a git checkout, tracked files and untracked ones that
    .gitignore does not exclude (a local census.sqlite is fine); otherwise every file."""
    if (ROOT / ".git").exists() and shutil.which("git"):
        listed = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        # A file deleted from disk but still tracked is still in the next checkout
        # (and in CI), so it is listed too: commit the deletion to clear it.
        for name in filter(None, listed.split("\0")):
            yield ROOT / name
        return
    for path in ROOT.rglob("*"):
        if path.is_file() and not SKIP_DIRS.intersection(path.relative_to(ROOT).parts):
            yield path


def texts():
    for path in files():
        try:
            yield path, path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue


def test_no_data_files_or_credentials_are_in_the_tree():
    bad = [
        p.relative_to(ROOT).as_posix()
        for p in files()
        if p.name.endswith(FORBIDDEN_SUFFIXES) or FORBIDDEN_NAMES.search(p.name)
    ]
    assert not bad


def test_no_secrets_topics_or_public_addresses_in_text_files():
    problems = []
    for path, text in texts():
        # as_posix: the same names on Windows, and this file holds the patterns themselves.
        name = path.relative_to(ROOT).as_posix()
        if path.resolve() == Path(__file__).resolve():
            continue
        problems += [f"{name}: secret {m.group(0)[:12]}" for m in SECRETS.finditer(text)]
        problems += [f"{name}: topic {m.group(0)}" for m in TOPIC.finditer(text)]
        for m in IPV4.finditer(text):
            try:
                address = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue  # version numbers such as 1.2.3.4000
            if not any(address in net for net in ALLOWED_NETWORKS):
                problems.append(f"{name}: address {address}")
    assert not problems, problems
