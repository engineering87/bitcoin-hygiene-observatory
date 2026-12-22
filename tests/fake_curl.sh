#!/usr/bin/env bash
# curl for the Azure scripts' tests: answers queries to the Azure Retail Prices
# API with a few list prices, including Windows and Spot prices the estimate
# must skip, and a second page for the machines to exercise NextPageLink.
url="${*: -1}"
echo "$url" >> "$CURL_LOG"
item() {
  printf '{"type":"Consumption","productName":"%s","skuName":"%s","meterName":"%s","unitOfMeasure":"%s","retailPrice":%s,"tierMinimumUnits":%s}' \
    "$1" "$2" "$3" "$4" "$5" "${6:-0}"
}
items() { local IFS=,; echo "{\"Items\": [$*]}"; }
case "$url" in
  *nowhere*) items ;;
  *page2*) items "$(item 'Virtual Machines Esv5 Series' 'E8s v5' 'E8s v5' '1 Hour' 0.5)" ;;
  *Machines*E4s*)
    items "$(item 'Virtual Machines Esv5 Series Windows' 'E4s v5' 'E4s v5' '1 Hour' 0.9)" \
      "$(item 'Virtual Machines Esv5 Series' 'E4s v5 Spot' 'E4s v5 Spot' '1 Hour' 0.05)" \
      "$(item 'Virtual Machines Esv5 Series' 'E4s v5' 'E4s v5' '1 Hour' 0.25)" ;;
  *Machines*) echo '{"Items": [], "NextPageLink": "https://prices.test/page2"}' ;;
  *Premium%20SSD%20v2*)
    items "$(item 'Azure Premium SSD v2' 'Premium LRS' 'Premium LRS Provisioned Capacity' '1 GiB/Hour' 0.0001)" \
      "$(item 'Azure Premium SSD v2' 'Premium LRS' 'Premium LRS Provisioned IOPS' '1/Hour' 0)" \
      "$(item 'Azure Premium SSD v2' 'Premium LRS' 'Premium LRS Provisioned IOPS' '1/Hour' "${IOPS_PRICE:-0.00001}" 3000)" \
      "$(item 'Azure Premium SSD v2' 'Premium LRS' 'Premium LRS Provisioned Throughput (MBps)' '1/Hour' 0)" \
      "$(item 'Azure Premium SSD v2' 'Premium LRS' 'Premium LRS Provisioned Throughput (MBps)' '1/Hour' 0.0001 125)" ;;
  *P6%20LRS*) items "$(item 'Premium SSD Managed Disks' 'P6 LRS' 'P6 LRS Disk' '1/Month' 7.3)" ;;
  *Public%20IP*) items "$(item 'IP Addresses' 'Standard' 'Standard IPv4 Static Public IP' '1 Hour' 0.005)" ;;
  *) items ;;
esac
