#!/usr/bin/env bash
# Remove the census machine and everything create_vm.sh made for it, and
# nothing else: the resource group stays, with whatever else it holds.
#
#   RESOURCE_GROUP=<group> VM_NAME=<name> bash scripts/azure/destroy_vm.sh
#
# It lists the resources it is about to delete, asks you to type the machine
# name, deletes them in dependency order, and checks that none is left. The
# data disks hold the census database and the node; copy the bundle out
# first (docs/mainnet-runbook.md, section 12). Deleted managed disks cannot
# be recovered.
#
#   CONFIRM=yes   skip the question
#   DRY_RUN=1     print the az commands instead of running them
set -euo pipefail

: "${RESOURCE_GROUP:?set RESOURCE_GROUP to the group that holds the machine}"
: "${VM_NAME:?set VM_NAME to the machine name}"

run() {
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    printf 'az'
    printf ' %q' "$@"
    printf '\n'
  else
    az "$@"
  fi
}

exists() {
  # az exits with 3 when a resource does not exist. Any other failure (no
  # permission, no network) must not read as "already deleted".
  local code=0
  az "$@" >/dev/null 2>&1 || code=$?
  case "$code" in
    0) return 0 ;;
    3) return 1 ;;
    *) echo "cannot check: az $* failed with exit code $code; nothing more was done" >&2; exit 1 ;;
  esac
}

command -v az >/dev/null || { echo "the Azure CLI (az) is not installed" >&2; exit 2; }
az account show --query name -o tsv >/dev/null || { echo "run az login first" >&2; exit 2; }

# kind|show command|delete command, in the order they can be deleted.
resources=(
  "virtual machine $VM_NAME|vm show -g $RESOURCE_GROUP -n $VM_NAME|vm delete -g $RESOURCE_GROUP -n $VM_NAME --yes"
  "disk $VM_NAME-os|disk show -g $RESOURCE_GROUP -n $VM_NAME-os|disk delete -g $RESOURCE_GROUP -n $VM_NAME-os --yes"
  "disk $VM_NAME-node|disk show -g $RESOURCE_GROUP -n $VM_NAME-node|disk delete -g $RESOURCE_GROUP -n $VM_NAME-node --yes"
  "disk $VM_NAME-db|disk show -g $RESOURCE_GROUP -n $VM_NAME-db|disk delete -g $RESOURCE_GROUP -n $VM_NAME-db --yes"
  "network interface $VM_NAME-nic|network nic show -g $RESOURCE_GROUP -n $VM_NAME-nic|network nic delete -g $RESOURCE_GROUP -n $VM_NAME-nic"
  "public IP $VM_NAME-ip|network public-ip show -g $RESOURCE_GROUP -n $VM_NAME-ip|network public-ip delete -g $RESOURCE_GROUP -n $VM_NAME-ip"
  "virtual network $VM_NAME-vnet|network vnet show -g $RESOURCE_GROUP -n $VM_NAME-vnet|network vnet delete -g $RESOURCE_GROUP -n $VM_NAME-vnet"
  "security group $VM_NAME-nsg|network nsg show -g $RESOURCE_GROUP -n $VM_NAME-nsg|network nsg delete -g $RESOURCE_GROUP -n $VM_NAME-nsg"
)

found=()
echo "In resource group $RESOURCE_GROUP:"
for entry in "${resources[@]}"; do
  IFS='|' read -r kind show _ <<<"$entry"
  read -r -a show_args <<<"$show"
  if exists "${show_args[@]}"; then
    echo "  delete  $kind"
    found+=("$entry")
  else
    echo "  absent  $kind"
  fi
done
if [[ ${#found[@]} -eq 0 ]]; then
  echo "nothing to delete"
  exit 0
fi
echo "Everything else in the group is left alone, and so is the group itself."

if [[ "${DRY_RUN:-0}" != "1" && "${CONFIRM:-}" != "yes" ]]; then
  read -r -p "Type the machine name ($VM_NAME) to delete these resources and their data: " answer
  if [[ "$answer" != "$VM_NAME" ]]; then
    echo "stopped; nothing was deleted"
    exit 1
  fi
fi

for entry in "${found[@]}"; do
  IFS='|' read -r kind _ delete <<<"$entry"
  read -r -a delete_args <<<"$delete"
  echo "== deleting $kind"
  run "${delete_args[@]}" -o none
done

if [[ "${DRY_RUN:-0}" == "1" ]]; then
  exit 0
fi
left=0
for entry in "${found[@]}"; do
  IFS='|' read -r kind show _ <<<"$entry"
  read -r -a show_args <<<"$show"
  if exists "${show_args[@]}"; then
    echo "still present: $kind" >&2
    left=1
  fi
done
if (( left )); then
  echo "some resources are still there; run the script again or delete them in the portal" >&2
  exit 1
fi
echo "Done: the machine and its resources are gone. On your computer, run ssh-keygen -R <its address>."
