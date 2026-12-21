#!/usr/bin/env bash
# Create the Azure virtual machine for a mainnet census, from your own computer.
#
# Needs the Azure CLI (az), signed in with `az login`. Every setting comes
# from the environment; nothing about your subscription lives in the
# repository. Safe to run again: existing resources are kept as they are.
#
# Required:
#   RESOURCE_GROUP   resource group to create or reuse, such as bho-census
#   LOCATION         Azure region, such as westeurope
#   SSH_SOURCE       address range allowed to reach SSH, such as 203.0.113.7/32
#
# Optional (defaults in brackets):
#   ZONE             availability zone; Premium SSD v2 needs one [1]
#   VM_NAME          [bho-census]
#   VM_SIZE          8 vCPUs and 64 GB suit a full scan [Standard_E8s_v5]
#   IMAGE            [Canonical:ubuntu-24_04-lts:server:latest]
#   ADMIN_USER       [azureuser]
#   SSH_PUBLIC_KEY   public key file [~/.ssh/id_ed25519.pub]
#   OS_DISK_GB       [64]
#   DISK_SKU         data disk type [PremiumV2_LRS]
#   NODE_DISK_GB, NODE_DISK_IOPS, NODE_DISK_MBPS   node disk [1024, 5000, 200]
#   DB_DISK_GB, DB_DISK_IOPS, DB_DISK_MBPS         database disk [2048, 3000, 125]
#   TAGS             resource tags, space separated [project=bitcoin-hygiene-observatory]
#   DRY_RUN=1        print the az commands instead of running them
#
# The database disk starts at the baseline performance of Premium SSD v2;
# raise it before the scan with scripts/azure/disk_performance.sh.
set -euo pipefail

: "${RESOURCE_GROUP:?set RESOURCE_GROUP, such as bho-census}"
: "${LOCATION:?set LOCATION, such as westeurope}"
: "${SSH_SOURCE:?set SSH_SOURCE to the address range allowed to reach SSH, such as 203.0.113.7/32}"
ZONE="${ZONE:-1}"
VM_NAME="${VM_NAME:-bho-census}"
VM_SIZE="${VM_SIZE:-Standard_E8s_v5}"
IMAGE="${IMAGE:-Canonical:ubuntu-24_04-lts:server:latest}"
ADMIN_USER="${ADMIN_USER:-azureuser}"
SSH_PUBLIC_KEY="${SSH_PUBLIC_KEY:-$HOME/.ssh/id_ed25519.pub}"
OS_DISK_GB="${OS_DISK_GB:-64}"
DISK_SKU="${DISK_SKU:-PremiumV2_LRS}"
NODE_DISK_GB="${NODE_DISK_GB:-1024}"
NODE_DISK_IOPS="${NODE_DISK_IOPS:-5000}"
NODE_DISK_MBPS="${NODE_DISK_MBPS:-200}"
DB_DISK_GB="${DB_DISK_GB:-2048}"
DB_DISK_IOPS="${DB_DISK_IOPS:-3000}"
DB_DISK_MBPS="${DB_DISK_MBPS:-125}"
TAGS="${TAGS:-project=bitcoin-hygiene-observatory}"
read -r -a TAG_ARGS <<<"$TAGS"
NSG="${VM_NAME}-nsg"
NODE_DISK="${VM_NAME}-node"
DB_DISK="${VM_NAME}-db"

if [[ "$SSH_SOURCE" == "*" || "$SSH_SOURCE" == "0.0.0.0/0" || "$SSH_SOURCE" == "Internet" ]]; then
  echo "SSH_SOURCE must be your own address range, not the whole internet" >&2
  exit 2
fi

run() {
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    printf 'az'
    printf ' %q' "$@"
    printf '\n'
  else
    az "$@"
  fi
}

# Read-only queries run even in a dry run, so it shows what would change.
query() { az "$@"; }

exists() { az "$@" >/dev/null 2>&1; }

step() { printf '== %s\n' "$*"; }

command -v az >/dev/null || { echo "the Azure CLI (az) is not installed" >&2; exit 2; }
query account show --query name -o tsv >/dev/null || { echo "run az login first" >&2; exit 2; }
if [[ ! -r "$SSH_PUBLIC_KEY" ]]; then
  echo "no SSH public key at $SSH_PUBLIC_KEY; set SSH_PUBLIC_KEY or run ssh-keygen -t ed25519" >&2
  exit 2
fi

step "checking that $VM_SIZE and $DISK_SKU are offered in $LOCATION zone $ZONE"
vm_zones=$(query vm list-skus --location "$LOCATION" --size "$VM_SIZE" --resource-type virtualMachines \
  --query "[?name=='$VM_SIZE'].locationInfo[0].zones[]" -o tsv | tr '\n' ' ')
if [[ " $vm_zones " != *" $ZONE "* ]]; then
  echo "$VM_SIZE is not offered in $LOCATION zone $ZONE (zones: ${vm_zones:-none}); set VM_SIZE, LOCATION, or ZONE" >&2
  exit 2
fi
if [[ "$DISK_SKU" == "PremiumV2_LRS" ]]; then
  disk_zones=$(query vm list-skus --location "$LOCATION" --resource-type disks \
    --query "[?name=='PremiumV2_LRS'].locationInfo[0].zones[]" -o tsv | tr '\n' ' ')
  if [[ " $disk_zones " != *" $ZONE "* ]]; then
    echo "Premium SSD v2 is not offered in $LOCATION zone $ZONE (zones: ${disk_zones:-none}); pick another region or zone, or set DISK_SKU=Premium_LRS" >&2
    exit 2
  fi
fi

step "resource group $RESOURCE_GROUP"
run group create --name "$RESOURCE_GROUP" --location "$LOCATION" --tags "${TAG_ARGS[@]}" -o none

step "network security group $NSG: SSH from $SSH_SOURCE only"
if ! exists network nsg show -g "$RESOURCE_GROUP" -n "$NSG"; then
  run network nsg create -g "$RESOURCE_GROUP" -n "$NSG" --location "$LOCATION" --tags "${TAG_ARGS[@]}" -o none
fi
# Creating a rule with the same name replaces it, so a new SSH_SOURCE applies.
run network nsg rule create -g "$RESOURCE_GROUP" --nsg-name "$NSG" -n allow-ssh \
  --priority 1000 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes "$SSH_SOURCE" --destination-port-ranges 22 -o none

step "virtual machine $VM_NAME ($VM_SIZE, zone $ZONE)"
if ! exists vm show -g "$RESOURCE_GROUP" -n "$VM_NAME"; then
  # Regular priority: a Spot machine can be evicted in the middle of the scan.
  run vm create -g "$RESOURCE_GROUP" -n "$VM_NAME" --location "$LOCATION" --zone "$ZONE" \
    --image "$IMAGE" --size "$VM_SIZE" --priority Regular \
    --admin-username "$ADMIN_USER" --ssh-key-values "$SSH_PUBLIC_KEY" --authentication-type ssh \
    --os-disk-size-gb "$OS_DISK_GB" --storage-sku Premium_LRS \
    --nsg "$NSG" --public-ip-sku Standard --tags "${TAG_ARGS[@]}" -o none
fi

attach_disk() {
  local name=$1 size=$2 iops=$3 mbps=$4 lun=$5
  local perf=()
  if [[ "$DISK_SKU" == "PremiumV2_LRS" ]]; then
    perf=(--disk-iops-read-write "$iops" --disk-mbps-read-write "$mbps")
  fi
  if ! exists disk show -g "$RESOURCE_GROUP" -n "$name"; then
    run disk create -g "$RESOURCE_GROUP" -n "$name" --location "$LOCATION" --zone "$ZONE" \
      --sku "$DISK_SKU" --size-gb "$size" ${perf[@]+"${perf[@]}"} --tags "${TAG_ARGS[@]}" -o none
  fi
  local attached
  attached=$(query vm show -g "$RESOURCE_GROUP" -n "$VM_NAME" \
    --query "length(storageProfile.dataDisks[?name=='$name'])" -o tsv 2>/dev/null || echo 0)
  if [[ "$attached" != "1" ]]; then
    # Premium SSD v2 supports no host caching.
    run vm disk attach -g "$RESOURCE_GROUP" --vm-name "$VM_NAME" --name "$name" --lun "$lun" \
      --caching None -o none
  fi
}

step "data disks: $NODE_DISK (LUN 0, node) and $DB_DISK (LUN 1, database)"
attach_disk "$NODE_DISK" "$NODE_DISK_GB" "$NODE_DISK_IOPS" "$NODE_DISK_MBPS" 0
attach_disk "$DB_DISK" "$DB_DISK_GB" "$DB_DISK_IOPS" "$DB_DISK_MBPS" 1

step "no scheduled shutdown, boot diagnostics on"
run vm auto-shutdown -g "$RESOURCE_GROUP" -n "$VM_NAME" --off -o none 2>/dev/null || true
run vm boot-diagnostics enable -g "$RESOURCE_GROUP" -n "$VM_NAME" -o none

ip=$(query vm show -d -g "$RESOURCE_GROUP" -n "$VM_NAME" --query publicIps -o tsv 2>/dev/null || true)
cat <<EOF

The machine is ready${ip:+ at $ip}. Next, from the repository folder:

  rsync -a --exclude .git ./ ${ADMIN_USER}@${ip:-<public ip>}:bitcoin-hygiene-observatory/
  ssh ${ADMIN_USER}@${ip:-<public ip>}
  sudo bash bitcoin-hygiene-observatory/scripts/azure/setup_vm.sh

Before the scan, raise the database disk, for example:

  RESOURCE_GROUP=$RESOURCE_GROUP bash scripts/azure/disk_performance.sh ${DB_DISK} 20000 600
EOF
