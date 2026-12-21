#!/usr/bin/env python3
"""``bho`` against the in-process census chain, for testing scripts/run_census.sh."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]

import test_census  # noqa: E402

from bho import cli  # noqa: E402

node = test_census.node_for_chain()
cli._node = lambda args: node  # type: ignore[assignment]
sys.exit(cli.main(sys.argv[1:]))
