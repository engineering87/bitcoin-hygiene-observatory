#!/usr/bin/env bash
# End to end test on a public Bitcoin test network with real transactions.
#
# 1. Syncs Bitcoin Core from scratch up to HEIGHT and lets it stop there
#    (-stopatheight), so every run scans the same blocks.
# 2. Restarts the node without network access. -maxtipage and
#    -minimumchainwork tell it that a chain ending at an old block is
#    complete, so it leaves initial block download and bho accepts it.
# 3. Runs bho scan, verify (against the node's own totals), report in every
#    format, export, the results bundle check, the report invariants, site,
#    and diff.
#
# Environment:
#   NETWORK  testnet4 (default) or signet
#   HEIGHT   last block to sync and scan (default 30000)
#   WORK     work directory (default: a new temporary directory)
#   WORKERS  scan worker processes (default 4)
#
# Requirements: bitcoind and bitcoin-cli 28.0 or later (testnet4 support) on
# PATH, bho installed, and disk space for the chain up to HEIGHT.
#
# Usage: NETWORK=testnet4 HEIGHT=30000 bash scripts/network_test.sh

set -euo pipefail

NETWORK="${NETWORK:-testnet4}"
HEIGHT="${HEIGHT:-30000}"
WORK="${WORK:-$(mktemp -d)}"
WORKERS="${WORKERS:-4}"
HERE="$(cd "$(dirname "$0")" && pwd)"

case "$NETWORK" in
  testnet4) FLAG="-testnet4"; SUB="testnet4"; PORT=48332 ;;
  signet) FLAG="-signet"; SUB="signet"; PORT=38332 ;;
  *) echo "NETWORK must be testnet4 or signet" >&2; exit 2 ;;
esac

DATADIR="$WORK/node"
DB="$WORK/census.sqlite"
RUN="$NETWORK-0-$HEIGHT"
mkdir -p "$DATADIR"
cli() { bitcoin-cli "$FLAG" -datadir="$DATADIR" "$@"; }

stop_node() {
  cli stop >/dev/null 2>&1 || true
  for _ in $(seq 1 120); do
    [ -f "$DATADIR/$SUB/bitcoind.pid" ] || return 0
    sleep 1
  done
}
trap stop_node EXIT

wait_for_rpc() {
  for _ in $(seq 1 300); do
    if cli getblockchaininfo >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "node did not answer RPC" >&2
  exit 1
}

echo "== syncing $NETWORK to height $HEIGHT in $DATADIR"
bitcoind "$FLAG" -datadir="$DATADIR" -daemon -stopatheight="$HEIGHT" -prune=0 \
  -txindex=0 -dbcache=2000 -listen=0 -printtoconsole=0
wait_for_rpc
started=$(date +%s)
while [ -f "$DATADIR/$SUB/bitcoind.pid" ]; do
  blocks=$(cli getblockcount 2>/dev/null || echo "?")
  echo "  $(( ($(date +%s) - started) / 60 )) min: block $blocks of $HEIGHT"
  sleep 60
done
echo "node stopped at the target height after $(( ($(date +%s) - started) / 60 )) min"
du -sh "$DATADIR"

echo "== restarting the node offline"
bitcoind "$FLAG" -datadir="$DATADIR" -daemon -connect=0 -listen=0 -dnsseed=0 \
  -maxtipage=2000000000 -minimumchainwork=0x00 -rpcworkqueue=64 -printtoconsole=0
wait_for_rpc
info="$(cli getblockchaininfo)"
echo "$info" | python3 -c '
import json, sys
info = json.load(sys.stdin)
height = int(sys.argv[1])
blocks, ibd = info["blocks"], info["initialblockdownload"]
print("chain", info["chain"], "blocks", blocks, "initial block download", ibd)
if blocks != height:
    sys.exit(f"expected the node to stop at {height}, it is at {blocks}")
if info["initialblockdownload"]:
    sys.exit("the node still reports initial block download")
' "$HEIGHT"

RPC=(--rpc-url "http://127.0.0.1:$PORT" --rpc-cookie "$DATADIR/$SUB/.cookie")

echo "== bho scan"
bho scan --db "$DB" "${RPC[@]}" --min-confirmations 1 --workers "$WORKERS" --progress-every 5000
echo "== bho verify"
bho verify --db "$DB" "${RPC[@]}"
bho verify --db "$DB" "${RPC[@]}" --json > "$WORK/verify.json"
echo "== bho report"
bho report --db "$DB" --format json --output "$WORK/report.json"
bho report --db "$DB" --format markdown --output "$WORK/report.md"
bho report --db "$DB" --format csv --output "$WORK/yearly.csv"
bho report --db "$DB" --format csv --period month --output "$WORK/monthly.csv"
# Full evidence stays on the runner: it is checked, never uploaded.
bho report --db "$DB" --format json --evidence full --output "$WORK/full.json"
echo "== bho export"
rm -rf "$WORK/results"
bho export --db "$DB" --out "$WORK/results/$RUN" --node-info "${RPC[@]}"
python3 "$HERE/check_results.py" "$WORK/results"
echo "== report invariants"
python3 "$HERE/check_invariants.py" "$WORK/report.json" "$WORK/full.json" \
  "$WORK/results/$RUN/report.json"
echo "== bho site and diff"
bho site --results "$WORK/results" --out "$WORK/site"
bho diff "$WORK/report.json" "$WORK/results/$RUN/report.json" --output "$WORK/diff.md"
bho status --db "$DB"
rm -f "$WORK/full.json"
du -sh "$DB"
echo "NETWORK TEST PASSED: $NETWORK heights 0 to $HEIGHT, work directory $WORK"
