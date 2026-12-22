#!/usr/bin/env bash
# Estimate what the census machine costs, from Azure's public retail prices.
#
# create_vm.sh runs it before creating anything. It can also run alone:
#
#   LOCATION=<region> bash scripts/azure/estimate_cost.sh
#
# Prices come from the Azure Retail Prices API (no sign-in needed) and are
# list prices: an enterprise agreement or a discount changes them, and taxes
# are not included. Each line names the meter it used, so it can be checked.
#
# Settings (defaults in brackets; the first ones match create_vm.sh):
#   LOCATION                         region (required)
#   VM_SIZE                          machine during the sync [Standard_E8s_v5]
#   NODE_DISK_GB/IOPS/MBPS           [1024, 5000, 200]
#   DB_DISK_GB/IOPS/MBPS             [2048, 3000, 125]
#   SCAN_VM_SIZE                     machine during the scan [Standard_E8s_v5]
#   SCAN_DB_DISK_GB/IOPS/MBPS        database disk during the scan [2048, 20000, 600]
#   SYNC_DAYS, SCAN_DAYS             days in each phase, for the total [4, 21]
#   CURRENCY                         [EUR]
#   PRICES_URL                       [https://prices.azure.com/api/retail/prices]
set -euo pipefail

: "${LOCATION:?set LOCATION to the Azure region}"
VM_SIZE="${VM_SIZE:-Standard_E8s_v5}"
NODE_DISK_GB="${NODE_DISK_GB:-1024}"
NODE_DISK_IOPS="${NODE_DISK_IOPS:-5000}"
NODE_DISK_MBPS="${NODE_DISK_MBPS:-200}"
DB_DISK_GB="${DB_DISK_GB:-2048}"
DB_DISK_IOPS="${DB_DISK_IOPS:-3000}"
DB_DISK_MBPS="${DB_DISK_MBPS:-125}"
SCAN_VM_SIZE="${SCAN_VM_SIZE:-Standard_E8s_v5}"
SCAN_DB_DISK_GB="${SCAN_DB_DISK_GB:-2048}"
SCAN_DB_DISK_IOPS="${SCAN_DB_DISK_IOPS:-20000}"
SCAN_DB_DISK_MBPS="${SCAN_DB_DISK_MBPS:-600}"
SYNC_DAYS="${SYNC_DAYS:-4}"
SCAN_DAYS="${SCAN_DAYS:-21}"
CURRENCY="${CURRENCY:-EUR}"
PRICES_URL="${PRICES_URL:-https://prices.azure.com/api/retail/prices}"
# Premium SSD v2 includes this much performance in the capacity price.
FREE_IOPS=3000
FREE_MBPS=125
HOURS_PER_DAY=24

command -v jq >/dev/null || { echo "jq is needed for the estimate" >&2; exit 2; }

prices() {
  # Every retail price item that matches an OData filter, across pages.
  local filter=$1 next page items='[]'
  next="$PRICES_URL?currencyCode='$CURRENCY'&\$filter=$(jq -rn --arg f "$filter" '$f | @uri')"
  while [[ -n "$next" ]]; do
    page=$(curl -fsS --max-time 30 "$next") || return 1
    items=$(jq -c --argjson acc "$items" '$acc + (.Items // [])' <<<"$page")
    next=$(jq -r '.NextPageLink // empty' <<<"$page")
  done
  printf '%s\n' "$items"
}

hourly() {
  # Price per hour of the first item whose meter matches, from an hourly or
  # monthly unit; prints "price<TAB>meter" or nothing. Tiered meters list a
  # free tier at price 0 (the Premium SSD v2 baseline of 3000 IOPS and
  # 125 MB/s) next to the paid one; the rows here only price the units above
  # that baseline, so the paid tier is the one to use. The API rounds prices
  # to four decimals, so a paid tier can read 0 (Premium SSD v2 IOPS do):
  # that prints "below<TAB>meter", which the row reports instead of 0.00.
  local items=$1 meter=$2
  jq -r --arg m "$meter" '
    [ .[] | select(.type == "Consumption")
          | select((.productName + " " + .skuName) | test("Windows|Spot|Low Priority") | not)
          | select(.meterName | test($m; "i")) ]
    | if (map(select((.tierMinimumUnits // 0) > 0)) | length) > 0
         and (map(select(.retailPrice > 0)) | length) == 0
      then "below\t\(.[0].meterName) (\(.[0].unitOfMeasure))"
      else
        ((map(select(.retailPrice > 0)) | sort_by(-(.tierMinimumUnits // 0)) | .[0]) // .[0])
        | select(. != null)
        | (if (.unitOfMeasure | test("Month"; "i")) then .retailPrice / 730 else .retailPrice end)
          as $p
        | "\($p)\t\(.meterName) (\(.unitOfMeasure))"
      end' <<<"$items"
}

missing=0
# Running totals per phase in day_Sync and day_Scan (no associative arrays:
# macOS still ships bash 3.2).
day_Sync=0
day_Scan=0

vm_price() {
  local size=$1 items line
  items=$(prices "serviceName eq 'Virtual Machines' and armRegionName eq '$LOCATION' and armSkuName eq '$size' and priceType eq 'Consumption'") || items='[]'
  line=$(hourly "$items" '.')
  printf '%s\n' "$line"
}

disk_items=$(prices "serviceName eq 'Storage' and armRegionName eq '$LOCATION' and productName eq 'Azure Premium SSD v2'" || echo '[]')
capacity=$(hourly "$disk_items" 'capacity')
iops=$(hourly "$disk_items" 'iops')
throughput=$(hourly "$disk_items" 'throughput|mbps')
os_items=$(prices "serviceName eq 'Storage' and armRegionName eq '$LOCATION' and skuName eq 'P6 LRS'" || echo '[]')
os_disk=$(hourly "$os_items" '^P6 LRS Disk$')
ip_items=$(prices "serviceName eq 'Virtual Network' and armRegionName eq '$LOCATION' and meterName eq 'Standard IPv4 Static Public IP'" || echo '[]')
public_ip=$(hourly "$ip_items" 'Static Public IP')

per_day() {
  # Cost per day of QUANTITY units at a "price<TAB>meter" line.
  local line=$1 quantity=$2
  if [[ -z "$line" ]]; then
    echo ""
    return
  fi
  awk -v p="${line%%$'\t'*}" -v q="$quantity" -v h="$HOURS_PER_DAY" 'BEGIN { printf "%.2f", p * q * h }'
}

row() {
  local phase=$1 label=$2 line=$3 quantity=$4 cost
  if [[ "${line%%$'\t'*}" == below ]]; then
    printf '  %-40s %12s   %s\n' "$label" "n/a" "price below the API's 4 decimals: check the Azure pricing calculator"
    missing=1
    return
  fi
  cost=$(per_day "$line" "$quantity")
  if [[ -z "$cost" ]]; then
    printf '  %-40s %12s   %s\n' "$label" "n/a" "price not found: check the Azure pricing calculator"
    missing=1
    return
  fi
  local var="day_$phase"
  printf -v "$var" '%s' "$(awk -v a="${!var}" -v b="$cost" 'BEGIN { printf "%.2f", a + b }')"
  printf '  %-40s %8s %s/d   %s\n' "$label" "$cost" "$CURRENCY" "${line#*$'\t'}"
}

disk_rows() {
  local phase=$1 name=$2 gb=$3 disk_iops=$4 mbps=$5
  row "$phase" "$name disk, $gb GiB" "$capacity" "$gb"
  if (( disk_iops > FREE_IOPS )); then
    row "$phase" "$name disk, $(( disk_iops - FREE_IOPS )) IOPS above $FREE_IOPS" "$iops" $(( disk_iops - FREE_IOPS ))
  fi
  if (( mbps > FREE_MBPS )); then
    row "$phase" "$name disk, $(( mbps - FREE_MBPS )) MB/s above $FREE_MBPS" "$throughput" $(( mbps - FREE_MBPS ))
  fi
}

phase() {
  local name=$1 size=$2 db_gb=$3 db_iops=$4 db_mbps=$5
  echo "$name"
  row "$name" "VM $size (Linux)" "$(vm_price "$size")" 1
  row "$name" "OS disk, Premium SSD P6" "$os_disk" 1
  disk_rows "$name" "Node" "$NODE_DISK_GB" "$NODE_DISK_IOPS" "$NODE_DISK_MBPS"
  disk_rows "$name" "Database" "$db_gb" "$db_iops" "$db_mbps"
  row "$name" "Public IPv4, static" "$public_ip" 1
  local var="day_$name"
  printf '  %-40s %8.2f %s/d\n\n' "per day" "${!var}" "$CURRENCY"
}

echo "Estimated list prices in $LOCATION, in $CURRENCY, without taxes or discounts"
echo
phase "Sync" "$VM_SIZE" "$DB_DISK_GB" "$DB_DISK_IOPS" "$DB_DISK_MBPS"
phase "Scan" "$SCAN_VM_SIZE" "$SCAN_DB_DISK_GB" "$SCAN_DB_DISK_IOPS" "$SCAN_DB_DISK_MBPS"
total=$(awk -v a="$day_Sync" -v b="$day_Scan" -v s="$SYNC_DAYS" -v c="$SCAN_DAYS" \
  'BEGIN { printf "%.2f", a * s + b * c }')
echo "Whole run: $SYNC_DAYS days of sync and pilot, $SCAN_DAYS days of scan and reports: about $total $CURRENCY"
echo "Not included: outbound traffic (bitcoind uploads are capped by maxuploadtarget), snapshots, taxes."
echo "Disk prices per GiB, IOPS, and MB/s are tiny and the API rounds them to four decimals, so those lines are approximate."
if (( missing )); then
  echo "Some prices were not found, so the total is incomplete." >&2
fi
