#!/usr/bin/env bash
# Run the whole census pipeline unattended: scan, verify, report, export.
#
# Every setting comes from the environment, so nothing private lives in the
# repository or in the command line:
#
#   BHO_DB             database path (required)
#   BHO_OUT            folder for reports and the export bundle (default: results)
#   BHO_WORKERS        scan workers (default: bho's own default)
#   BHO_WATCH_DISK     also watch this disk, such as the node data folder
#   BHO_SCAN_ARGS      extra scan options, such as "--sqlite-cache-mb 24000"
#   BHO_RPC_URL, BHO_RPC_COOKIE, BHO_RPC_USER, BHO_RPC_PASSWORD   node access
#   BHO_NOTIFY_URL     ntfy topic URL; unset means no notifications
#   BHO_NOTIFY_TOKEN   ntfy access token, only for servers with access control
#   BHO_ENV_FILE       optional file with the variables above, sourced first;
#                      keep it outside the repository and readable only by you
#
# Each bho command reports its own start, end, and failure. This script adds
# a summary when the pipeline ends and names the step where it stopped.
# Exit codes: 0 done, 3 disk space low during the scan, 130 stopped by a
# signal (Ctrl+C, or SIGINT or SIGTERM from a service manager; completed
# blocks are saved and a rerun resumes), other values as the failing step
# returned.
set -euo pipefail

if [[ -n "${BHO_ENV_FILE:-}" ]]; then
  # shellcheck source=/dev/null
  source "$BHO_ENV_FILE"
fi

: "${BHO_DB:?set BHO_DB to the database path}"
OUT="${BHO_OUT:-results}"
BHO="${BHO:-bho}"
STEP="setup"
mkdir -p "$OUT"

notify() {
  # Notifications are best effort and never stop the pipeline.
  if [[ -n "${BHO_NOTIFY_URL:-}" ]]; then
    "$BHO" notify "$@" >/dev/null 2>&1 || true
  fi
}

stopping=0

on_signal() {
  # Bash runs this once the current step has exited; bho itself saved its work.
  stopping=1
  echo "census pipeline stopped by a signal during step '$STEP'" >&2
  notify --title "bho pipeline stopped" --priority low --tags pause_button \
    "stopped during step $STEP by the operator or the service manager; a rerun resumes"
  exit 130
}

on_error() {
  local code=$?
  if (( stopping )); then exit "$code"; fi
  if (( code == 130 )); then
    # The step was interrupted (Ctrl+C or a service stop): not a failure.
    on_signal
  fi
  echo "census pipeline stopped at step '$STEP' (exit $code)" >&2
  notify --title "bho pipeline stopped" --priority high --tags x \
    "stopped at step $STEP with exit code $code; see the log on the machine"
  exit "$code"
}
trap on_error ERR
trap on_signal INT TERM

started=$(date +%s)
notify --title "bho pipeline started" --priority low --tags arrow_forward \
  "scan, verify, report, export"

STEP="scan"
scan_args=(scan --db "$BHO_DB")
if [[ -n "${BHO_WORKERS:-}" ]]; then scan_args+=(--workers "$BHO_WORKERS"); fi
if [[ -n "${BHO_WATCH_DISK:-}" ]]; then scan_args+=(--watch-disk "$BHO_WATCH_DISK"); fi
if [[ -n "${BHO_SCAN_ARGS:-}" ]]; then
  read -r -a extra <<<"$BHO_SCAN_ARGS"
  scan_args+=("${extra[@]}")
fi
"$BHO" "${scan_args[@]}"

STEP="verify"
"$BHO" verify --db "$BHO_DB" --json >"$OUT/verify.json"

STEP="report"
# One "report written" message is enough: the JSON report stays quiet.
BHO_NOTIFY_URL="" "$BHO" report --db "$BHO_DB" --format json --output "$OUT/report.json"
"$BHO" report --db "$BHO_DB" --output "$OUT/report.md"

STEP="export"
name=$("$BHO" status --db "$BHO_DB" | python3 -c \
  'import json, sys; c = json.load(sys.stdin); print("{}-{}-{}".format(c["chain"], c["from_height"], c["to_height"]))')
if [[ -f "$OUT/$name/SHA256SUMS" ]]; then
  echo "bundle $OUT/$name already exists; kept as it is"
else
  # --node-info puts the node version and the verify results in the manifest.
  "$BHO" export --db "$BHO_DB" --out "$OUT/$name" --node-info
fi

hours=$(( ($(date +%s) - started) / 3600 ))
notify --title "bho pipeline finished" --tags tada \
  "bundle $name ready after about $hours h; review it before publishing"
echo "census pipeline finished: $OUT/$name"
