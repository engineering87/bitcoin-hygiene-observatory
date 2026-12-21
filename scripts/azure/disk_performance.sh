#!/usr/bin/env bash
# Change the performance of a Premium SSD v2 disk while it stays attached.
#
#   RESOURCE_GROUP=<group> bash scripts/azure/disk_performance.sh <vm name>-db IOPS MBPS
#
# Raise the database disk for the weeks of the scan (for example 20000 IOPS
# and 600 MB/s) and lower it afterwards (3000 and 125 are the baseline that
# comes with every Premium SSD v2 disk). Azure allows a few changes a day per
# disk and applies each one within minutes; the machine keeps running.
set -euo pipefail

: "${RESOURCE_GROUP:?set RESOURCE_GROUP}"
if [[ $# -ne 3 ]]; then
  echo "usage: RESOURCE_GROUP=... $0 DISK_NAME IOPS MBPS" >&2
  exit 2
fi
disk=$1 iops=$2 mbps=$3
for value in "$iops" "$mbps"; do
  [[ "$value" =~ ^[0-9]+$ ]] || { echo "IOPS and MBPS must be whole numbers" >&2; exit 2; }
done

sku=$(az disk show -g "$RESOURCE_GROUP" -n "$disk" --query sku.name -o tsv)
if [[ "$sku" != "PremiumV2_LRS" ]]; then
  echo "$disk is $sku; only Premium SSD v2 disks change performance in place" >&2
  exit 2
fi
az disk update -g "$RESOURCE_GROUP" -n "$disk" \
  --disk-iops-read-write "$iops" --disk-mbps-read-write "$mbps" -o none
az disk show -g "$RESOURCE_GROUP" -n "$disk" \
  --query "{disk:name, iops:diskIOPSReadWrite, mbps:diskMBpsReadWrite, gb:diskSizeGB}" -o table
