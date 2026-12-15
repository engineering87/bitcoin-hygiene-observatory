#!/usr/bin/env bash
# Regtest smoke test against a real Bitcoin Core node.
#
# Starts a throwaway regtest node, creates transactions that spend every
# wallet address type (legacy, p2sh-segwit, bech32, bech32m), runs a full
# bho scan and report, and checks the results. Takes a few minutes.
#
# Requirements: bitcoind and bitcoin-cli (version 25.0 or later) on PATH,
# and bho installed (pip install .).
#
# Usage: bash scripts/regtest_smoke.sh

set -euo pipefail

WORK="$(mktemp -d)"
DATADIR="$WORK/node"
DB="$WORK/census.sqlite"
REPORT="$WORK/report.json"
mkdir -p "$DATADIR"

cli() { bitcoin-cli -regtest -datadir="$DATADIR" "$@"; }

cleanup() {
  cli stop >/dev/null 2>&1 || true
  sleep 2
  echo "work directory kept for inspection: $WORK"
}
trap cleanup EXIT

echo "starting regtest node in $DATADIR"
bitcoind -regtest -datadir="$DATADIR" -daemon -fallbackfee=0.0002 -txindex=0 -listen=0
for _ in $(seq 1 60); do
  if cli getblockchaininfo >/dev/null 2>&1; then break; fi
  sleep 1
done

cli createwallet miner >/dev/null
MINER_ADDR="$(cli -rpcwallet=miner getnewaddress "" bech32)"
cli generatetoaddress 110 "$MINER_ADDR" >/dev/null

declare -A ADDRS
for TYPE in legacy p2sh-segwit bech32 bech32m; do
  cli createwallet "w_$TYPE" >/dev/null
  ADDR="$(cli -rpcwallet="w_$TYPE" getnewaddress "" "$TYPE")"
  ADDRS[$TYPE]="$ADDR"
  # Pay the same address twice, so the key is reused and revealed.
  cli -rpcwallet=miner sendtoaddress "$ADDR" 1.0 >/dev/null
  cli -rpcwallet=miner sendtoaddress "$ADDR" 0.5 >/dev/null
done
cli generatetoaddress 1 "$MINER_ADDR" >/dev/null

for TYPE in legacy p2sh-segwit bech32 bech32m; do
  # Spend from each wallet: its inputs are of exactly that address type.
  cli -rpcwallet="w_$TYPE" sendtoaddress "$MINER_ADDR" 0.3 >/dev/null
  cli generatetoaddress 1 "$MINER_ADDR" >/dev/null
  cli -rpcwallet="w_$TYPE" sendtoaddress "$MINER_ADDR" 0.2 >/dev/null
  cli generatetoaddress 1 "$MINER_ADDR" >/dev/null
done
# Fresh unspent outputs to addresses whose keys are now revealed (and a
# Taproot output, which always exposes its key) for the exposure census.
for TYPE in legacy p2sh-segwit bech32 bech32m; do
  cli -rpcwallet=miner sendtoaddress "${ADDRS[$TYPE]}" 0.1 >/dev/null
done
cli generatetoaddress 6 "$MINER_ADDR" >/dev/null

COOKIE="$DATADIR/regtest/.cookie"
PORT=18443
echo "running bho scan"
bho scan --db "$DB" --rpc-url "http://127.0.0.1:$PORT" --rpc-cookie "$COOKIE" \
  --min-confirmations 1 --workers 2 --progress-every 50
echo "running bho verify"
bho verify --db "$DB" --rpc-url "http://127.0.0.1:$PORT" --rpc-cookie "$COOKIE"
echo "running bho report"
bho report --db "$DB" --format json --output "$REPORT"
bho report --db "$DB" --format markdown --output "$WORK/report.md"
bho report --db "$DB" --format json --evidence full --resolve-txids \
  --rpc-url "http://127.0.0.1:$PORT" --rpc-cookie "$COOKIE" --output "$WORK/full.json"

echo "running bho export, check_results, site, and diff"
bho export --db "$DB" --out "$WORK/results/regtest-smoke" --node-info \
  --rpc-url "http://127.0.0.1:$PORT" --rpc-cookie "$COOKIE"
python3 "$(dirname "$0")/check_results.py" "$WORK/results"
bho site --results "$WORK/results" --out "$WORK/site"
bho diff "$REPORT" "$WORK/results/regtest-smoke/report.json" --output "$WORK/diff.md"

python3 - "$REPORT" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1]))
stats = report["statistics"]
types = stats["signatures_by_input_type"]
problems = []
for expected in ("p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr-key"):
    if expected not in types:
        problems.append(f"no signatures of input type {expected}")
if report["coverage"]["gaps"]:
    problems.append("coverage has gaps")
if stats["population"]["inputs"] == 0:
    problems.append("no inputs counted")
rules = {r["id"]: r for r in report["rules"]}
cov = stats["extraction_coverage"]["share_with_signature"]
if cov != 1.0:
    problems.append(f"only {cov} of wallet inputs yielded a signature (expected all)")
low_r = stats["signatures"]["metrics"]["low_r"]["rate"]
if low_r is None or low_r < 0.99:
    problems.append(f"low-R share {low_r}; Bitcoin Core grinds low-R ECDSA signatures")
for rule_id in (
    "KH-NR-001",
    "KH-NR-002",
    "KH-NR-004",
    "KH-SIG-001",
    "KH-SIG-002",
    "KH-SIG-004",
    "KH-SIG-006",
    "KH-NR-005",
    "KH-KEY-003",
    "KH-KEY-004",
    "KH-KEY-005",
):
    if rules[rule_id]["findings"]:
        problems.append(f"unexpected finding for {rule_id} in a fresh Bitcoin Core wallet")
exposure = rules["KH-QX-001"]["result"]["exposed_unspent_by_class"]
for cls in ("p2pkh", "p2sh", "p2wpkh", "p2tr"):
    if cls not in exposure:
        problems.append(f"no exposed {cls} outputs counted after key reuse")
# Quantum readiness must agree with the exposure rule, which is computed
# independently from the revealed hash tables.
quantum = report["quantum"]
total = rules["KH-QX-001"]["result"]["exposed_unspent_total"]
last = quantum["history"]["monthly"][-1]
if last["exposed_value_sats"] != total["value_sats"]:
    problems.append(
        f"exposure history ends at {last['exposed_value_sats']}, rule says {total['value_sats']}"
    )
net = sum(f["net_change_value_sats"] for f in quantum["flows"]["monthly"])
if net != total["value_sats"]:
    problems.append(f"exposure flows sum to {net}, rule says {total['value_sats']}")
if not any(r["value_sats"] for r in quantum["value_in_flight"]["monthly"]):
    problems.append("no value in flight from hash protected outputs")
if not any(r["taproot_share"] for r in quantum["new_outputs"]["monthly"]):
    problems.append("no new Taproot value counted")
exposed_all = next(
    s for s in quantum["migration"]["scenarios"]
    if s["set"] == "exposed" and s["threshold"] == "all outputs"
)
if exposed_all["outputs"] != total["outputs"]:
    problems.append("migration model and exposure rule count different exposed outputs")
risk = stats["value_at_risk"]["total"]
if risk["keys"] or risk["unspent_outputs"]:
    problems.append(f"fresh wallets reported compromised keys: {risk}")
aged = sum(a["value_sats"] for a in quantum["exposure_age"])
if aged != total["value_sats"]:
    problems.append(f"exposure age sums to {aged}, rule says {total['value_sats']}")
if stats["key_usage"]["attributed_keys"] != stats["population"]["distinct_attributed_keys"]:
    problems.append("key usage and population disagree on attributed keys")
print(json.dumps({"input_types": types, "exposed": exposure, "low_r": low_r}, indent=2))
if problems:
    print("SMOKE TEST FAILED:")
    for p in problems:
        print(" -", p)
    sys.exit(1)
print("SMOKE TEST PASSED")
PY
