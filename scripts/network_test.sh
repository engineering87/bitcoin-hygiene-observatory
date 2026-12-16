#!/usr/bin/env bash
# End to end test on a public Bitcoin test network with real transactions.
#
# 1. Syncs Bitcoin Core from scratch up to HEIGHT and lets it stop there
#    (-stopatheight). The node may connect a few blocks past HEIGHT while it
#    shuts down, so the scan is bounded with --to HEIGHT and coinstatsindex
#    gives the UTXO set at exactly that height: every run checks the same
#    blocks.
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
#   DBDIR    folder for the census database (default: WORK); put it on
#            another disk than the node when space is tight
#   WORKERS  scan worker processes (default 4)
#   POLL     seconds between progress lines while syncing (default 60)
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
POLL="${POLL:-60}"
HERE="$(cd "$(dirname "$0")" && pwd)"

case "$NETWORK" in
  testnet4) FLAG="-testnet4"; SUB="testnet4"; PORT=48332 ;;
  signet) FLAG="-signet"; SUB="signet"; PORT=38332 ;;
  *) echo "NETWORK must be testnet4 or signet" >&2; exit 2 ;;
esac

DBDIR="${DBDIR:-$WORK}"
DATADIR="$WORK/node"
DB="$DBDIR/census.sqlite"
mkdir -p "$DBDIR"
RUN="$NETWORK-0-$HEIGHT"
mkdir -p "$DATADIR"
cli() { bitcoin-cli "$FLAG" -datadir="$DATADIR" "$@"; }


show_log() {
  local log="$DATADIR/$SUB/debug.log"
  if [ -f "$log" ]; then
    echo "---- last lines of $log ----" >&2
    tail -n 40 "$log" >&2
  fi
}
trap 'echo "network test failed at line $LINENO" >&2; show_log' ERR

node_pid() { cat "$DATADIR/$SUB/bitcoind.pid" 2>/dev/null || true; }

# Stop the node and wait until the process is gone: the PID file disappears
# before Bitcoin Core releases the data folder lock and the RPC port.
stop_node() {
  local pid
  pid="$(node_pid)"
  cli stop >/dev/null 2>&1 || true
  wait_for_exit "$pid" || true
}

wait_for_exit() {
  local pid="$1"
  for _ in $(seq 1 600); do
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "node process $pid did not exit" >&2
  return 1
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
  -txindex=0 -coinstatsindex=1 -dbcache=2000 -listen=0 -printtoconsole=0
wait_for_rpc
pid="$(node_pid)"
started=$(date +%s)
while [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; do
  blocks=$(cli getblockcount 2>/dev/null || echo "?")
  echo "  $(( $(date +%s) - started )) s: block $blocks of $HEIGHT"
  sleep "$POLL"
done
wait_for_exit "$pid"
echo "node stopped after $(( $(date +%s) - started )) s"
du -sh "$DATADIR"

echo "== restarting the node offline"
bitcoind "$FLAG" -datadir="$DATADIR" -daemon -connect=0 -listen=0 -dnsseed=0 \
  -coinstatsindex=1 -maxtipage=2000000000 -minimumchainwork=0x00 -rpcworkqueue=64 \
  -printtoconsole=0
wait_for_rpc
echo "waiting for coinstatsindex"
for _ in $(seq 1 600); do
  synced=$(cli getindexinfo coinstatsindex 2>/dev/null | python3 -c '
import json, sys
info = json.load(sys.stdin).get("coinstatsindex", {})
print("yes" if info.get("synced") else "no")' 2>/dev/null || echo no)
  [ "$synced" = "yes" ] && break
  sleep 2
done
[ "$synced" = "yes" ] || { echo "coinstatsindex did not finish" >&2; exit 1; }
info="$(cli getblockchaininfo)"
echo "$info" | python3 -c '
import json, sys
info = json.load(sys.stdin)
height = int(sys.argv[1])
blocks, ibd = info["blocks"], info["initialblockdownload"]
print("chain", info["chain"], "blocks", blocks, "initial block download", ibd)
if blocks < height:
    sys.exit(f"the node stopped at {blocks}, below the target height {height}")
if info["initialblockdownload"]:
    sys.exit("the node still reports initial block download")
' "$HEIGHT"

RPC=(--rpc-url "http://127.0.0.1:$PORT" --rpc-cookie "$DATADIR/$SUB/.cookie")

df -h "$DATADIR" "$DBDIR" || true
echo "== bho scan"
# --watch-disk stops the scan before the node's disk fills up: Bitcoin Core
# shuts itself down when it runs out of space.
bho scan --db "$DB" "${RPC[@]}" --to "$HEIGHT" --min-confirmations 1 --workers "$WORKERS" \
  --progress-every 5000 --watch-disk "$DATADIR"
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
