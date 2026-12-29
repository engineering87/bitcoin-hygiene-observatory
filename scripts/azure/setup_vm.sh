#!/usr/bin/env bash
# Prepare an Ubuntu virtual machine for a mainnet census, as root:
#
#   sudo bash scripts/azure/setup_vm.sh
#
# It formats and mounts the two data disks (only if they are empty), creates
# the service users, installs a verified Bitcoin Core and bho, writes the node
# and census settings, and installs two systemd services that survive logouts
# and reboots: bitcoind (started now) and bho-census (installed, started when
# you choose). Safe to run again: it keeps disks, settings, and data that
# already exist, and reinstalls bho from this repository folder.
#
# Settings (defaults in brackets):
#   BITCOIN_VERSION   [31.1]
#   VERIFY_SIGNATURES 1 checks SHA256SUMS against the Bitcoin Core builder keys [1]
#   MIN_SIGNATURES    good builder signatures required [3]
#   NODE_LUN, DB_LUN  Azure LUNs of the node and database disks [0, 1]
#   NODE_DIR, DB_DIR  their mount points [/data/bitcoin, /data/bho]
#   DBCACHE           Bitcoin Core cache in MB for the initial sync [half of RAM, at most 16000]
#   WORKERS           scan workers [vCPUs minus 2, at least 1]
#   INSTALL_DIR       bho installation [/opt/bho]
#   FIREWALL          1 enables ufw with SSH only [1]
#   START_CENSUS      1 also enables and starts bho-census (it waits for the sync) [0]
#
#   sudo bash scripts/azure/setup_vm.sh --print-units DIR
#     writes the rendered systemd units to DIR and changes nothing else.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${REPO_DIR:-$(cd "$HERE/../.." && pwd)}"
BITCOIN_VERSION="${BITCOIN_VERSION:-31.1}"
VERIFY_SIGNATURES="${VERIFY_SIGNATURES:-1}"
MIN_SIGNATURES="${MIN_SIGNATURES:-3}"
NODE_LUN="${NODE_LUN:-0}"
DB_LUN="${DB_LUN:-1}"
NODE_DIR="${NODE_DIR:-/data/bitcoin}"
DB_DIR="${DB_DIR:-/data/bho}"
INSTALL_DIR="${INSTALL_DIR:-/opt/bho}"
FIREWALL="${FIREWALL:-1}"
START_CENSUS="${START_CENSUS:-0}"
BITCOIN_CONF=/etc/bitcoin/bitcoin.conf
ENV_FILE=/etc/bho/census.env

ram_mb=$(awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 8192)
cpus=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
DBCACHE="${DBCACHE:-$(( ram_mb / 2 < 16000 ? ram_mb / 2 : 16000 ))}"
WORKERS="${WORKERS:-$(( cpus > 3 ? cpus - 2 : 1 ))}"

step() { printf '\n== %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

render() {
  # Fill the @NAME@ placeholders of a template.
  sed -e "s|@NODE_DIR@|$NODE_DIR|g" -e "s|@DB_DIR@|$DB_DIR|g" \
    -e "s|@INSTALL_DIR@|$INSTALL_DIR|g" -e "s|@BITCOIN_CONF@|$BITCOIN_CONF|g" \
    -e "s|@ENV_FILE@|$ENV_FILE|g" -e "s|@WORKERS@|$WORKERS|g" "$1"
}

if [[ "${1:-}" == "--print-units" ]]; then
  out="${2:?usage: $0 --print-units DIR}"
  mkdir -p "$out"
  for unit in bitcoind bho-census; do
    render "$HERE/systemd/$unit.service.in" >"$out/$unit.service"
  done
  render "$HERE/census.env.example" >"$out/census.env"
  echo "units written to $out"
  exit 0
fi

[[ $EUID -eq 0 ]] || die "run as root: sudo bash $0"
# shellcheck source=/dev/null
. /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || echo "warning: tested on Ubuntu, this is ${PRETTY_NAME:-unknown}" >&2
case "$(uname -m)" in
  x86_64) arch=x86_64-linux-gnu ;;
  aarch64) arch=aarch64-linux-gnu ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
[[ -f "$REPO_DIR/pyproject.toml" ]] || die "no bho repository at $REPO_DIR; set REPO_DIR"

step "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3 python3-venv sqlite3 jq curl gnupg git tmux rsync ufw ca-certificates

step "service users"
getent group bitcoin >/dev/null || groupadd --system bitcoin
id bitcoin >/dev/null 2>&1 || useradd --system --gid bitcoin --home-dir "$NODE_DIR" --no-create-home \
  --shell /usr/sbin/nologin bitcoin
getent group bho >/dev/null || groupadd --system bho
id bho >/dev/null 2>&1 || useradd --system --gid bho --home-dir /var/lib/bho --create-home \
  --shell /bin/bash bho
# bho reads the node's RPC cookie through the bitcoin group, and so does the
# admin user who ran this script (for the fixture tests and bitcoin-cli),
# who also joins the bho group to copy the results off the machine.
usermod -a -G bitcoin bho
if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
  usermod -a -G bitcoin,bho "$SUDO_USER"
fi

disk_device() {
  local lun=$1 path
  for path in "/dev/disk/azure/data/by-lun/$lun" "/dev/disk/azure/scsi1/lun$lun"; do
    if [[ -e "$path" ]]; then
      readlink -f "$path"
      return 0
    fi
  done
  return 1
}

prepare_disk() {
  local lun=$1 dir=$2 label=$3 owner=$4 device uuid
  device=$(disk_device "$lun") || die "no data disk at LUN $lun; attach it (create_vm.sh does) or set the LUN"
  if [[ -z "$(blkid -p -o value -s TYPE "$device" 2>/dev/null || true)" ]]; then
    if [[ -n "$(blkid -p -o value -s PTTYPE "$device" 2>/dev/null || true)" ]]; then
      die "$device (LUN $lun) has a partition table; mount it yourself or wipe it on purpose"
    fi
    echo "formatting the empty disk $device (LUN $lun) as ext4"
    mkfs.ext4 -q -L "$label" -m 0 "$device"
  fi
  uuid=$(blkid -p -o value -s UUID "$device")
  mkdir -p "$dir"
  if ! grep -q "UUID=$uuid " /etc/fstab; then
    echo "UUID=$uuid $dir ext4 defaults,noatime,nofail,x-systemd.device-timeout=60 0 2" >>/etc/fstab
  fi
  systemctl daemon-reload
  mountpoint -q "$dir" || mount "$dir"
  chown "$owner" "$dir"
  chmod 0750 "$dir"
  echo "$dir: $device, $(df -h --output=size "$dir" | tail -1 | tr -d ' ')"
}

step "data disks"
prepare_disk "$NODE_LUN" "$NODE_DIR" bitcoin bitcoin:bitcoin
prepare_disk "$DB_LUN" "$DB_DIR" bho bho:bho
install -d -o bho -g bho -m 0750 "$DB_DIR/results" "$DB_DIR/tmp"

step "Bitcoin Core $BITCOIN_VERSION"
if /usr/local/bin/bitcoind -version 2>/dev/null | grep -q "v$BITCOIN_VERSION\b"; then
  echo "already installed"
else
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  base="https://bitcoincore.org/bin/bitcoin-core-$BITCOIN_VERSION"
  file="bitcoin-$BITCOIN_VERSION-$arch.tar.gz"
  (
    cd "$work"
    curl -fsSLO "$base/$file"
    curl -fsSLO "$base/SHA256SUMS"
    grep " $file\$" SHA256SUMS | sha256sum -c -
    if [[ "$VERIFY_SIGNATURES" == "1" ]]; then
      curl -fsSLO "$base/SHA256SUMS.asc"
      git clone -q --depth 1 https://github.com/bitcoin-core/guix.sigs.git
      export GNUPGHOME="$work/gnupg"
      install -d -m 0700 "$GNUPGHOME"
      gpg --quiet --import guix.sigs/builder-keys/*.gpg 2>/dev/null || true
      good=$(gpg --verify --status-fd 1 SHA256SUMS.asc SHA256SUMS 2>/dev/null | grep -c '^\[GNUPG:\] GOODSIG' || true)
      echo "good builder signatures: $good (need $MIN_SIGNATURES)"
      (( good >= MIN_SIGNATURES )) || die "SHA256SUMS has $good good signatures, fewer than $MIN_SIGNATURES"
    fi
    tar -xzf "$file"
    install -m 0755 "bitcoin-$BITCOIN_VERSION"/bin/bitcoind "bitcoin-$BITCOIN_VERSION"/bin/bitcoin-cli /usr/local/bin/
  )
  rm -rf "$work"
  trap - EXIT
  /usr/local/bin/bitcoind -version | head -1
fi

step "node settings ($BITCOIN_CONF)"
install -d -m 0750 -o root -g bitcoin /etc/bitcoin
if [[ -f "$BITCOIN_CONF" ]]; then
  echo "kept the existing file"
else
  cat >"$BITCOIN_CONF" <<EOF
# Written by setup_vm.sh. See docs/mainnet-runbook.md, section 2.
server=1
# bho needs every block and its undo data.
prune=0
# Lets bho verify compare the UTXO set at the exact scanned height.
coinstatsindex=1
disablewallet=1
# A large cache speeds up the initial sync. Lower it (for example to 4000)
# before the scan, so that memory goes to the census database, then run
# sudo systemctl restart bitcoind.
dbcache=$DBCACHE
# Parallel getblock calls from the bho workers.
rpcthreads=$(( WORKERS + 4 ))
rpcworkqueue=64
# RPC answers on this machine only; the cookie is readable by the bitcoin group.
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpccookieperms=group
# Uploads to other nodes are billed as outbound traffic: about 2 GB a day at most.
maxuploadtarget=2000
EOF
  chown root:bitcoin "$BITCOIN_CONF"
  chmod 0640 "$BITCOIN_CONF"
  echo "written with dbcache=$DBCACHE"
fi

step "bho in $INSTALL_DIR"
install -d -m 0755 "$INSTALL_DIR"
rsync -a --delete --exclude .git --exclude .venv --exclude '__pycache__' --exclude '*.sqlite*' \
  "$REPO_DIR/" "$INSTALL_DIR/src/"
[[ -x "$INSTALL_DIR/venv/bin/python" ]] || python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install -q --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install -q "$INSTALL_DIR/src"
chown -R root:root "$INSTALL_DIR"
"$INSTALL_DIR/venv/bin/bho" --version

step "census settings ($ENV_FILE)"
install -d -m 0750 -o root -g bho /etc/bho
if [[ -f "$ENV_FILE" ]]; then
  echo "kept the existing file"
else
  render "$HERE/census.env.example" >"$ENV_FILE"
  chown root:bho "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
  echo "written with $WORKERS workers; add your ntfy topic to BHO_NOTIFY_URL"
fi

step "helper commands"
cat >/usr/local/bin/node-cli <<EOF
#!/bin/sh
# bitcoin-cli for the census node, for example: node-cli getblockchaininfo
exec sudo -u bho /usr/local/bin/bitcoin-cli -datadir=$NODE_DIR -conf=$BITCOIN_CONF "\$@"
EOF
cat >/usr/local/bin/bho-run <<EOF
#!/bin/sh
# bho as the service user with the census settings, for example: bho-run status --db \$BHO_DB
exec sudo -u bho /bin/bash -c 'set -a; . $ENV_FILE; set +a; cd $DB_DIR; exec $INSTALL_DIR/venv/bin/bho "\$@"' bho "\$@"
EOF
chmod 0755 /usr/local/bin/node-cli /usr/local/bin/bho-run

step "systemd services"
render "$HERE/systemd/bitcoind.service.in" >/etc/systemd/system/bitcoind.service
render "$HERE/systemd/bho-census.service.in" >/etc/systemd/system/bho-census.service
systemctl daemon-reload
systemctl enable --now bitcoind.service
if [[ "$START_CENSUS" == "1" ]]; then
  systemctl enable --now bho-census.service
fi

step "logs and updates"
install -d /etc/systemd/journald.conf.d
cat >/etc/systemd/journald.conf.d/bho.conf <<EOF
# Keep logs across reboots, within 2 GB.
[Journal]
Storage=persistent
SystemMaxUse=2G
EOF
systemctl restart systemd-journald
# Security updates install themselves, but the machine never reboots on its
# own in the middle of a scan; reboot when it suits you.
cat >/etc/apt/apt.conf.d/52bho-no-automatic-reboot <<EOF
Unattended-Upgrade::Automatic-Reboot "false";
EOF

if [[ "$FIREWALL" == "1" ]]; then
  step "firewall: SSH only"
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw allow OpenSSH >/dev/null
  ufw --force enable >/dev/null
  ufw status | head -5
fi

cat <<EOF

Setup complete. Bitcoin Core is syncing; it survives logouts and reboots.

  node-cli getblockchaininfo          sync progress
  journalctl -u bitcoind -f           node service log
  sudo tail -f $NODE_DIR/debug.log    node log

When the node has synced (one to three days):
  1. Lower dbcache in $BITCOIN_CONF (for example to 4000) and run
     sudo systemctl restart bitcoind.
  2. Capture the mainnet fixtures and run their tests, then the pilot
     (docs/mainnet-runbook.md, sections 3 and 4), with bho-run, for example:
       bho-run status --db $DB_DIR/census.sqlite
  3. Put your ntfy topic in $ENV_FILE (sudo editor) and start the census:
       sudo systemctl enable --now bho-census
       journalctl -u bho-census -f
EOF
