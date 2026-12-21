#!/usr/bin/env bash
# Wait until Bitcoin Core has finished its initial sync and the coin
# statistics index, so a census started at boot does not fail and retry.
#
# bho-census.service runs it before the pipeline. It can also be run by hand.
#
#   BITCOIN_CLI     command that reaches the node
#                   [bitcoin-cli -datadir=/data/bitcoin -conf=/etc/bitcoin/bitcoin.conf]
#   WAIT_INTERVAL   seconds between checks [300]
#   NEED_COINSTATS  1 to also wait for coinstatsindex, 0 to skip it [1]
set -euo pipefail

read -r -a cli <<<"${BITCOIN_CLI:-bitcoin-cli -datadir=/data/bitcoin -conf=/etc/bitcoin/bitcoin.conf}"
interval="${WAIT_INTERVAL:-300}"
need_coinstats="${NEED_COINSTATS:-1}"

while true; do
  if info=$("${cli[@]}" getblockchaininfo 2>/dev/null); then
    ibd=$(jq -r '.initialblockdownload' <<<"$info")
    blocks=$(jq -r '.blocks' <<<"$info")
    progress=$(jq -r '.verificationprogress * 100 | floor' <<<"$info")
    if [[ "$ibd" == "false" ]]; then
      if [[ "$need_coinstats" != "1" ]]; then
        echo "node synced at height $blocks"
        exit 0
      fi
      index=$("${cli[@]}" getindexinfo coinstatsindex 2>/dev/null || echo '{}')
      # Not `.synced // "missing"`: jq's // also replaces false.
      synced=$(jq -r 'if .coinstatsindex == null then "missing" else (.coinstatsindex.synced | tostring) end' <<<"$index")
      if [[ "$synced" == "true" ]]; then
        echo "node synced at height $blocks, coinstatsindex ready"
        exit 0
      fi
      if [[ "$synced" == "missing" ]]; then
        echo "coinstatsindex is not enabled; set coinstatsindex=1 or NEED_COINSTATS=0" >&2
        exit 2
      fi
      best=$(jq -r '.coinstatsindex.best_block_height' <<<"$index")
      echo "node synced at height $blocks, coinstatsindex at $best; waiting"
    else
      echo "initial sync: height $blocks, about $progress% verified; waiting"
    fi
  else
    echo "node not answering yet; waiting"
  fi
  sleep "$interval"
done
