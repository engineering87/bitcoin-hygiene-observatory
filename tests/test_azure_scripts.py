"""The Azure scripts: VM creation against a fake az, units, and the sync wait."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AZURE = ROOT / "scripts" / "azure"
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="bash scripts")

FAKE_AZ = """#!/usr/bin/env bash
# Records every call; answers like a subscription with nothing of ours in it.
# GROUP_EXISTS=1 stands for a shared group that is already there.
echo "$*" >> "$AZ_LOG"
case "$*" in
  "account show"*) echo "test subscription" ;;
  "group show"*) [ "${GROUP_EXISTS:-0}" = 1 ] || exit 3 ;;
  "vm list-skus"*"virtualMachines"*) printf '1\\n2\\n3\\n' ;;
  "vm list-skus"*"disks"*) printf '%s\\n' $V2_ZONES ;;
  "network public-ip show"*"ipAddress"*) echo 203.0.113.10 ;;
  "network"*" show"*|"disk show"*) exit 3 ;;
  "vm show"*"--query"*) echo 0 ;;
  "vm show"*) exit 3 ;;
esac
exit 0
"""


def fake_az(tmp_path, v2_zones="1 2 3"):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    az = bin_dir / "az"
    az.write_text(FAKE_AZ)
    az.chmod(0o755)
    curl = bin_dir / "curl"
    curl.write_text((ROOT / "tests" / "fake_curl.sh").read_text())
    curl.chmod(0o755)
    key = tmp_path / "id.pub"
    key.write_text("ssh-ed25519 AAAATEST test\n")
    log = tmp_path / "az.log"
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "AZ_LOG": str(log),
        "V2_ZONES": v2_zones,
        "RESOURCE_GROUP": "rg-test",
        "VM_NAME": "test-vm",
        "LOCATION": "westeurope",
        "SSH_SOURCE": "203.0.113.7/32",
        "SSH_PUBLIC_KEY": str(key),
        "CURL_LOG": str(tmp_path / "curl.log"),
        "CONFIRM": "yes",
    }
    return env, log


def run(script, env, *args, answer=None):
    return subprocess.run(
        ["bash", str(AZURE / script), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        input=answer,
    )


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_shell_scripts_pass_shellcheck():
    scripts = [*sorted(AZURE.glob("*.sh")), ROOT / "scripts" / "run_census.sh"]
    done = subprocess.run(["shellcheck", *map(str, scripts)], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout


def test_create_vm_builds_a_regular_zonal_machine_with_two_unshared_disks(tmp_path):
    env, log = fake_az(tmp_path)
    done = run("create_vm.sh", env)
    assert done.returncode == 0, done.stderr
    calls = log.read_text().splitlines()

    def call(prefix):
        return next(c for c in calls if c.startswith(prefix))

    vm = call("vm create")
    for part in (
        "--zone 1",
        "--priority Regular",
        "--nics test-vm-nic",
        "--os-disk-name test-vm-os",
        "--size Standard_E8s_v5",
    ):
        assert part in vm
    # Its own network, never one that happens to be in the group.
    assert "-n test-vm-vnet" in call("network vnet create")
    assert "--network-security-group test-vm-nsg" in call("network vnet create")
    nic = call("network nic create")
    assert "--vnet-name test-vm-vnet" in nic and "--public-ip-address test-vm-ip" in nic
    assert "--zone 1" in call("network public-ip create")
    assert "tags.project=bitcoin-hygiene-observatory" in call(
        "disk update -g rg-test -n test-vm-os"
    )
    assert any(c.startswith("group create") for c in calls)
    rule = call("network nsg rule create")
    assert (
        "--source-address-prefixes 203.0.113.7/32" in rule
        and "--destination-port-ranges 22" in rule
    )
    disks = [c for c in calls if c.startswith("disk create")]
    assert len(disks) == 2 and all("--sku PremiumV2_LRS" in d and "--zone 1" in d for d in disks)
    assert "--size-gb 2048" in disks[1] and "--disk-iops-read-write 3000" in disks[1]
    attaches = [c for c in calls if c.startswith("vm disk attach")]
    assert ["--lun 0" in attaches[0], "--lun 1" in attaches[1]] == [True, True]
    assert all("--caching None" in a for a in attaches)
    assert any(c.startswith("vm auto-shutdown") and "--off" in c for c in calls)
    assert "203.0.113.10" in done.stdout


def test_create_vm_refuses_ssh_from_everywhere_and_missing_premium_v2(tmp_path):
    env, log = fake_az(tmp_path)
    done = run("create_vm.sh", {**env, "SSH_SOURCE": "0.0.0.0/0"})
    assert done.returncode == 2 and "not the whole internet" in done.stderr
    env, log = fake_az(tmp_path, v2_zones="2 3")
    done = run("create_vm.sh", env)
    assert done.returncode == 2 and "Premium SSD v2 is not offered" in done.stderr
    assert not any(
        line.startswith(("vm create", "disk create")) for line in log.read_text().splitlines()
    )


def test_dry_run_creates_nothing(tmp_path):
    env, log = fake_az(tmp_path)
    done = run("create_vm.sh", {**env, "DRY_RUN": "1"})
    assert done.returncode == 0, done.stderr
    assert "az vm create" in done.stdout
    changes = (
        "group create",
        "network nsg create",
        "network nsg rule create",
        "vm create",
        "disk create",
        "vm disk attach",
        "vm auto-shutdown",
        "vm boot-diagnostics",
    )
    assert not [c for c in log.read_text().splitlines() if c.startswith(changes)]


def test_rendered_units_have_no_placeholders(tmp_path):
    done = subprocess.run(
        ["bash", str(AZURE / "setup_vm.sh"), "--print-units", str(tmp_path)],
        capture_output=True,
        text=True,
        env={**os.environ, "WORKERS": "6"},
    )
    assert done.returncode == 0, done.stderr
    census = (tmp_path / "bho-census.service").read_text()
    node = (tmp_path / "bitcoind.service").read_text()
    env_file = (tmp_path / "census.env").read_text()
    for text in (census, node, env_file):
        assert "@" not in text
    for directive in (
        "KillSignal=SIGINT",
        "SuccessExitStatus=130",
        "RestartPreventExitStatus=3",
        "Restart=on-failure",
        "ExecStartPre=/bin/bash /opt/bho/src/scripts/azure/wait_for_node.sh",
        "EnvironmentFile=/etc/bho/census.env",
        "RequiresMountsFor=/data/bitcoin /data/bho",
    ):
        assert directive in census
    assert "TimeoutStopSec=900" in node and "User=bitcoin" in node
    assert "BHO_WORKERS=6" in env_file and "BHO_NOTIFY_URL=\n" in env_file
    if shutil.which("systemd-analyze"):
        check = subprocess.run(
            ["systemd-analyze", "verify", "--man=no", str(tmp_path / "bho-census.service")],
            capture_output=True,
            text=True,
        )
        # verify also reports on units already installed on the host (such as
        # warnings in Azure's own agent units); only our file matters here.
        problems = [
            line
            for line in check.stderr.splitlines()
            if "bho-census.service" in line and "not executable" not in line
        ]
        assert not problems, problems


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq not installed")
def test_wait_for_node_waits_for_the_sync_and_the_index(tmp_path):
    state = tmp_path / "calls"
    cli = tmp_path / "fake-cli"
    # Two answers during the initial sync, one with the index behind, then ready.
    cli.write_text(
        "#!/usr/bin/env bash\n"
        f'n=$(cat "{state}" 2>/dev/null || echo 0)\n'
        'if [ "$1" = getblockchaininfo ]; then\n'
        f'  n=$((n + 1)); echo "$n" > "{state}"\n'
        '  if [ "$n" -le 2 ]; then ibd=true; else ibd=false; fi\n'
        '  echo "{\\"blocks\\": $((n * 100)), \\"initialblockdownload\\": $ibd, '
        '\\"verificationprogress\\": 0.5}"\n'
        "else\n"
        '  if [ "$n" -le 3 ]; then s=false; else s=true; fi\n'
        '  echo "{\\"coinstatsindex\\": {\\"synced\\": $s, \\"best_block_height\\": 250}}"\n'
        "fi\n"
    )
    cli.chmod(0o755)
    env = {**os.environ, "BITCOIN_CLI": str(cli), "WAIT_INTERVAL": "0"}
    done = run("wait_for_node.sh", env)
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert lines[0].startswith("initial sync: height 100")
    assert "coinstatsindex at 250" in lines[2]
    assert lines[-1] == "node synced at height 400, coinstatsindex ready"


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq not installed")
def test_wait_for_node_stops_when_the_index_is_off(tmp_path):
    cli = tmp_path / "fake-cli"
    cli.write_text(
        "#!/usr/bin/env bash\n"
        'if [ "$1" = getblockchaininfo ]; then\n'
        '  echo "{\\"blocks\\": 7, \\"initialblockdownload\\": false, '
        '\\"verificationprogress\\": 1}"\n'
        "else echo '{}'; fi\n"
    )
    cli.chmod(0o755)
    done = run("wait_for_node.sh", {**os.environ, "BITCOIN_CLI": str(cli), "WAIT_INTERVAL": "0"})
    assert done.returncode == 2 and "coinstatsindex is not enabled" in done.stderr


def test_disk_performance_checks_its_arguments(tmp_path):
    env, _ = fake_az(tmp_path)
    done = run("disk_performance.sh", env, "test-vm-db", "fast", "600")
    assert done.returncode == 2 and "whole numbers" in done.stderr


def test_estimate_adds_up_list_prices_and_skips_windows_and_spot(tmp_path):
    env, _ = fake_az(tmp_path)
    env.update(
        VM_SIZE="Standard_E4s_v5",
        NODE_DISK_IOPS="3000",
        NODE_DISK_MBPS="125",
        DB_DISK_GB="1024",
        SYNC_DAYS="4",
        SCAN_DAYS="21",
    )
    done = run("estimate_cost.sh", env)
    assert done.returncode == 0, done.stderr
    out = done.stdout
    # Sync: VM 0.25 x 24 = 6.00; OS disk 7.3 / 730 x 24 = 0.24; two 1024 GiB disks at
    # 0.0001 x 24 = 2.4576 each; no performance above the baseline; IP 0.12.
    assert "VM Standard_E4s_v5 (Linux)" in out and "    6.00 EUR/d" in out
    sync_total = 6.00 + 0.24 + 2 * 2.46 + 0.12
    days = re.findall(r"per day\s+([\d.]+) EUR/d", out)
    assert days[0] == f"{sync_total:.2f}"
    # Scan: 12.00 + 0.24 + 2.46 + 4.92 + 17,000 x 0.00001 x 24 + 475 x 0.0001 x 24 + 0.12.
    assert days[1] == f"{12.00 + 0.24 + 2.46 + 4.92 + 4.08 + 1.14 + 0.12:.2f}"
    whole = 4 * float(days[0]) + 21 * float(days[1])
    assert f"about {whole:.2f} EUR" in out
    # Scan: the machine price is on the second page; the database disk pays for
    # 17,000 IOPS and 475 MB/s above the baseline.
    assert "VM Standard_E8s_v5 (Linux)" in out and "   12.00 EUR/d" in out
    assert "17000 IOPS above 3000" in out and "475 MB/s above 125" in out
    assert "Whole run: 4 days of sync and pilot, 21 days of scan" in out
    assert "n/a" not in out


def test_estimate_does_not_price_a_paid_tier_rounded_to_zero(tmp_path):
    # The Retail Prices API rounds to four decimals: Premium SSD v2 IOPS above
    # the baseline read 0.0000, which must not become 0.00 EUR a day.
    env, _ = fake_az(tmp_path)
    done = run("estimate_cost.sh", {**env, "IOPS_PRICE": "0"})
    assert done.returncode == 0, done.stderr
    line = next(x for x in done.stdout.splitlines() if "IOPS above" in x)
    assert "n/a" in line and "4 decimals" in line
    assert "total is incomplete" in done.stderr


def test_estimate_marks_prices_it_cannot_find(tmp_path):
    env, _ = fake_az(tmp_path)
    done = run("estimate_cost.sh", {**env, "LOCATION": "nowhere", "VM_SIZE": "Standard_X1"})
    assert done.returncode == 0
    assert "n/a" in done.stdout and "total is incomplete" in done.stderr


def test_create_vm_asks_before_creating(tmp_path):
    env, log = fake_az(tmp_path)
    env = {k: v for k, v in env.items() if k != "CONFIRM"}
    stopped = run("create_vm.sh", env, answer="no\n")
    assert stopped.returncode == 1 and "nothing was created" in stopped.stdout
    assert "Whole run" in stopped.stdout
    assert not [
        c for c in log.read_text().splitlines() if c.startswith(("vm create", "group create"))
    ]
    go = run("create_vm.sh", env, answer="test-vm\n")
    assert go.returncode == 0, go.stderr
    assert any(c.startswith("vm create") for c in log.read_text().splitlines())


@pytest.mark.parametrize("name", ["RESOURCE_GROUP", "VM_NAME", "LOCATION", "SSH_SOURCE"])
def test_create_vm_has_no_built_in_deployment_names(tmp_path, name):
    env, log = fake_az(tmp_path)
    env.pop(name)
    done = run("create_vm.sh", env)
    assert done.returncode != 0 and f"set {name}" in done.stderr
    assert not log.exists()


def test_create_vm_leaves_an_existing_group_alone(tmp_path):
    env, log = fake_az(tmp_path)
    done = run("create_vm.sh", {**env, "GROUP_EXISTS": "1"})
    assert done.returncode == 0, done.stderr
    assert "using the existing group" in done.stdout
    calls = log.read_text().splitlines()
    assert not [c for c in calls if c.startswith(("group create", "group update", "group delete"))]
    assert "destroy_vm.sh" in done.stdout


FAKE_AZ_DESTROY = """#!/usr/bin/env bash
# Resources exist until deleted; every call goes to the log.
echo "$*" >> "$AZ_LOG"
name=""
prev=""
for a in "$@"; do [ "$prev" = "-n" ] && name="$a"; prev="$a"; done
case "$*" in
  "account show"*) echo "test subscription" ;;
  *" show "*)
    grep -qx "$name" "$GONE" 2>/dev/null && exit 3
    case " $EXISTING " in *" $name "*) exit 0 ;; *) exit 3 ;; esac ;;
  *" delete "*) echo "$name" >> "$GONE" ;;
esac
exit 0
"""


def fake_destroy_az(tmp_path, existing):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    az = bin_dir / "az"
    az.write_text(FAKE_AZ_DESTROY)
    az.chmod(0o755)
    log = tmp_path / "az.log"
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "AZ_LOG": str(log),
        "GONE": str(tmp_path / "gone"),
        "EXISTING": " ".join(existing),
        "RESOURCE_GROUP": "shared-rg",
        "VM_NAME": "test-vm",
    }
    return env, log


def _deletes(log):
    return [c for c in log.read_text().splitlines() if " delete " in f" {c} "]


def test_destroy_deletes_only_the_machine_s_resources_in_order(tmp_path):
    suffixes = ("", "-os", "-node", "-db", "-nic", "-ip", "-vnet", "-nsg")
    ours = [f"test-vm{suffix}" for suffix in suffixes]
    env, log = fake_destroy_az(tmp_path, [*ours, "someone-elses-vm"])
    refused = run("destroy_vm.sh", env, answer="no\n")
    assert refused.returncode == 1 and "nothing was deleted" in refused.stdout
    assert not _deletes(log)
    done = run("destroy_vm.sh", env, answer="test-vm\n")
    assert done.returncode == 0, done.stderr
    deletes = _deletes(log)
    assert [c.split(" -n ")[1].split()[0] for c in deletes] == ours
    assert not [c for c in deletes if "someone-elses-vm" in c or c.startswith("group")]
    assert "the machine and its resources are gone" in done.stdout


def test_destroy_dry_run_deletes_nothing(tmp_path):
    env, log = fake_destroy_az(tmp_path, ["test-vm", "test-vm-db"])
    done = run("destroy_vm.sh", {**env, "DRY_RUN": "1"})
    assert done.returncode == 0, done.stderr
    assert not _deletes(log)
    assert "az vm delete -g shared-rg -n test-vm --yes -o none" in done.stdout


def test_destroy_with_nothing_left_does_nothing(tmp_path):
    env, _log = fake_destroy_az(tmp_path, [])
    done = run("destroy_vm.sh", env)
    assert done.returncode == 0 and "nothing to delete" in done.stdout


@pytest.mark.parametrize("name", ["RESOURCE_GROUP", "VM_NAME"])
def test_destroy_needs_explicit_names(tmp_path, name):
    env, log = fake_destroy_az(tmp_path, ["test-vm"])
    env.pop(name)
    done = run("destroy_vm.sh", env)
    assert done.returncode != 0 and f"set {name}" in done.stderr
    assert not log.exists()


def test_destroy_stops_when_azure_cannot_be_asked(tmp_path):
    # A denied or failed lookup must not read as "already deleted".
    env, log = fake_destroy_az(tmp_path, ["test-vm"])
    az = tmp_path / "bin" / "az"
    az.write_text(az.read_text().replace('*" show "*)', '*" show "*) exit 1'))
    done = run("destroy_vm.sh", env)
    assert done.returncode == 1 and "cannot check" in done.stderr
    assert "nothing to delete" not in done.stdout and not _deletes(log)
