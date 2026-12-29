# Mainnet runbook

This runbook takes a run from an empty machine to a full-history report. Throughput and size figures come from a measured testnet4 run and are projected to mainnet; no mainnet run has been measured yet. The pilot in step 4 replaces them with your own numbers.

## 1. Hardware

| Resource | Recommendation | Reason |
| --- | --- | --- |
| Node disk | SSD with at least 1 TB free | Unpruned Bitcoin Core with full block and undo data |
| Database disk | SSD with at least 1.5 TB free, a separate disk, and as many IOPS as you can get | The database reaches 700 GB to 1 TB with the report indexes, building them needs temporary space, and writes slow down once the database outgrows memory (see "Speed" below) |
| CPU | 4 cores or more | Block decoding runs in parallel worker processes |
| RAM | 32 to 64 GB | A quarter goes to the SQLite cache by default; the rest serves the node, the workers, the batch of outputs in memory, and the operating system cache |

### Speed

Measured on testnet4 to height 100000 with the progress breakdown (section 5). In a first run, the single writer spent about half its time waiting for the workers, which took 0.6 to 1.3 s to decode a full block against 0.1 s of RPC; half of the decoding went into checking that keys are points on the curve. Each worker now caches those checks, and with batches of 500 blocks decoding fell to about 0.35 s per block and the scan from 2 h 24 min to 1 h 40 min. The writer is now the limit: it spends about 85% of its time writing, most of it committing batches, that is, inserting the outputs still unspent at the end of a batch into the outputs table and its key index. Four settings shorten the scan:

- **Batches.** `bho scan` writes `--batch-blocks` blocks (default 500) in one transaction and keeps the outputs they create in memory, so an output created and spent within a batch never reaches the disk, and survivors are written in key order. On a synthetic database of 4 million outputs this cut the cost per block from 334 ms to 127 ms when 40% of spends hit recent outputs, and from 729 ms to 147 ms at 20%. Raising the batch from 100 to 500 blocks cut it by a further 12 to 20% (98 against 115 ms at 40%, 80 against 91 ms at 60%), while a less frequent WAL checkpoint made no measurable difference. Ctrl+C, SIGTERM, and a stop for low disk commit every completed block first; a crash or a power loss loses at most the open batch, which the next scan writes again. `--output-cache-mb` (default 1024) caps the memory of a batch.
- **Workers.** Decoding is pure Python and runs in parallel, so with 8 vCPUs use 6 to 7 workers; Bitcoin Core and the writer need a core each.
- **Memory.** The SQLite cache defaults to a quarter of the machine's memory (between 256 MB and 32 GB; `--sqlite-cache-mb`). With batches and a 3 GB cache the same test ran at 92 ms per block. `--sqlite-mmap-mb` also maps the database file into memory when there is memory to spare.
- **Disk.** Every lookup that misses memory is one disk read. On Azure, a Premium SSD P30 is fixed at 5,000 IOPS; a Premium SSD v2 disk can be provisioned up to 80,000 IOPS and changed while attached, so raise it for the weeks of the scan and lower it afterwards. Keep the database and the node on separate disks.

## 2. Bitcoin Core

Use a current release. `bho` needs `getblock` verbosity 3 with prevout data and refuses nodes older than 25.0; the CI tests 31.1. Example `bitcoin.conf`:

```ini
server=1
prune=0
# Large cache speeds up the initial sync; lower it after the sync.
dbcache=8000
# Parallel getblock calls from bho workers.
rpcthreads=8
rpcworkqueue=64
# Optional: lets bho verify compare the UTXO set at the exact scanned height.
coinstatsindex=1
# On a cloud machine, where outbound traffic is billed: about 2 GB a day of uploads.
maxuploadtarget=2000
```

`txindex` is not required. Wait until the node reports `initialblockdownload: false` in `bitcoin-cli getblockchaininfo`; `bho scan` refuses to start before that and refuses pruned nodes.

## 3. Install and smoke test

Alternatively, `docker compose` runs both the node and the tool in containers (see `docker-compose.yml`); set `BITCOIN_DATA` and `BHO_DATA` to folders on the large disks.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install .
bash scripts/regtest_smoke.sh
```

The smoke test starts a throwaway regtest node, spends every wallet address type, scans, reports, and checks the results against what a fresh Bitcoin Core wallet must produce. It must print `SMOKE TEST PASSED` before you continue.

Optionally, rehearse on a public network with real wallets on the same machine. This syncs testnet4 to the given height in its own data directory, runs every command, and needs no mainnet data:

```bash
NETWORK=testnet4 HEIGHT=30000 WORK=/data/bho-testnet4 bash scripts/network_test.sh
```

It must print `NETWORK TEST PASSED`. Delete the work directory afterwards.

Once the mainnet node is synced, check the decoder on real mainnet blocks before the pilot. This captures five blocks from your node (the first payment between two people, a coinbase that repeats an earlier txid, the SegWit and Taproot activations, and a block with an inscription of almost 4 MB) and runs the fixture tests on them:

```bash
pip install '.[dev]'
python scripts/capture_fixtures.py --rpc-cookie ~/.bitcoin/.cookie --max-tx 0
python -m pytest tests/test_mainnet_fixtures.py
```

Every test must pass, none skipped except those whose block you did not capture. The files hold public chain data and stay on the machine unless you choose to commit them.

## 4. Pilot: the last year of blocks

```bash
TIP=$(bitcoin-cli getblockcount)
bho scan --db pilot.sqlite --from $((TIP - 52560)) --workers 4 \
  --watch-disk ~/.bitcoin
bho status --db pilot.sqlite
bho report --db pilot.sqlite --format markdown --output pilot.md
```

Record three numbers: blocks per second from the progress lines, `database_bytes` from `bho status` divided by the signature count in the report, and the time the report took (it includes the index build). These give you a real projection for the full run.

The pilot already answers the question of current practice: rates of high-S signatures, unsafe sighash types, nonce reuse, and the Schnorr share over the last year. Its exposure figures cover only outputs created during that year, and the report says so.

## 5. Full history

`tmux` keeps the scan going when you log out, but not across a reboot. On a server that runs for weeks, prefer the systemd services of section 12, which survive both and restart after a crash.

```bash
export SQLITE_TMPDIR=/data/bho-tmp   # optional, defaults to the database folder
tmux new -s bho
bho scan --db /data/census.sqlite --workers 4 --watch-disk ~/.bitcoin 2>&1 | tee -a scan.log
# On a 64 GB machine, for example: --sqlite-cache-mb 24000 --sqlite-mmap-mb 16000
```

- The scan starts at genesis on a new database and stops six blocks below the tip.
- Ctrl+C, SIGTERM, or a low disk stop commits every completed block; a crash or a power loss loses at most the open batch (`--batch-blocks`, 500 by default). Run the same command again to resume.
- Node restarts and timeouts are retried automatically with backoff (up to about 8 minutes per call). With cookie authentication, the new cookie that a restarted node writes is read again, so restarting `bitcoind` (for example after lowering `dbcache`) does not stop the scan.
- Measured on testnet4 (heights 0 to 100000, 29.4 million signatures, 4 workers on a 4-vCPU GitHub runner, schema 9): with the defaults the scan took 1 h 40 min, verify 43 seconds, the index build 14 minutes, and the reports and the export about 8 minutes. The database was 5.66 GB at the end of the scan (about 190 bytes per signature, including the unspent output and key hash tables) and 7.8 GB with the report indexes. The scan ran at about 18,000 signatures per second while the database was under 1 GB and slowed to a few thousand once it passed 1.5 GB, when lookups start to miss memory.
- Projected for mainnet from that rate: with 2.5 to 3.5 billion signatures, two to three weeks with four workers, and roughly 500 to 700 GB before indexes and 700 GB to 1 TB with them (the indexes added about 40% on testnet4). These are projections from a test network; the pilot gives the real numbers for your machine. More vCPUs and workers shorten the scan if the node keeps up with the requests.
- Early blocks are tiny, so the progress rate falls as the scan reaches recent years.

Each progress line shows the database size and the lowest free space across the watched disks. Three indented lines follow it and break down the interval since the previous line:

```
height 74999: 22,325,466 signatures, 11.6 blocks/s, 25,001 to go (>= 0.6 h), 4.58 GB db, 20.7 GB free
  last 5,000 blocks in 2,568 s: waiting for blocks 49%, writing 51%
  writing: signatures 2%, outputs 8%, spends 14%, reveals 12%, tables 0%, commit 63%
  per block: 162 ms RPC and 1,316 ms decoding in a worker; 6,494,723 spends, 66% found in memory
```

(From the testnet4 run above, before the key validity cache.) **Waiting for blocks** is time the writer spent waiting for workers: when it dominates, add workers or check that the node keeps up. **Writing** splits into its phases: `outputs` inserts new outputs and checks whether their key or script hash was revealed before; `spends` removes spent outputs, from the batch in memory or from the outputs table on disk; `reveals` records newly revealed hashes and marks outputs that share them; `commit` writes the outputs still unspent at the end of a batch. When `commit` dominates, raise `--batch-blocks` (and `--output-cache-mb` if batches end early) so more outputs die in memory and fewer survivors are written. When `spends` dominates and few spends are found in memory, the outputs table no longer fits in memory: raise `--sqlite-cache-mb` or the disk's IOPS. The RPC and decoding times are per block inside one worker, so with four workers the writer receives blocks up to four times faster than one worker would deliver them; when waiting dominates and decoding is far above RPC, more vCPUs and workers help, when RPC is high the node is the limit.

The scan stops cleanly, with exit status 3, when the database disk or the disk of a `--watch-disk` folder falls below `--min-free-gb` (2 GB by default). Bitcoin Core shuts itself down when its own disk runs out, so watch the node's data folder too if it shares a disk with anything that grows. Every block written before the stop is kept: free space or move the database, then run the same command to resume.

## 6. Verify

```bash
bho verify --db /data/census.sqlite
```

Compares the census with the node: transaction count (`getchaintxstats`), last block on the best chain, internal input totals, and the UTXO set (`gettxoutsetinfo`). Every check must pass before publishing. With `coinstatsindex=1` the UTXO comparison is exact at the scanned height; otherwise run it right after a scan that reached the tip.

## 7. Reports

```bash
bho report --db /data/census.sqlite --format markdown --output census.md
bho report --db /data/census.sqlite --format json --output census.json
bho report --db /data/census.sqlite --format csv --output yearly.csv
```

The first report after a scan builds the indexes, which takes hours on a full chain and needs temporary space in `SQLITE_TMPDIR`. Later reports reuse them. A new scan drops the indexes again, so finish scanning before reporting.

Building a report reads the signatures table about six times (rare signatures copied once into a temporary table, one aggregate pass for frequent flags, the per-block series, key usage, nonce groups, and uncompressed keys), so on a full chain one build takes hours, like the indexes. The result is kept in the database until the next block is written: the other formats and `bho export` reuse it within seconds, as long as the evidence mode and `--max-evidence` match. `--no-cache` forces a rebuild. On testnet4 at 100,000 blocks the earlier design read the table about twenty times per report, and six reports did not finish within the six-hour limit of the network test; the current design builds all of them in minutes, after an index build of about a quarter of an hour.

## 8. Publishing

```bash
bho export --db /data/census.sqlite --node-info --rpc-cookie /data/bitcoin/.cookie \
  --out results/main-0-<last height>-<YYYY-MM-DD>
```

The bundle holds redacted reports, yearly and monthly CSV series, `manifest.json`, and `SHA256SUMS`. Commit it under `results/` and add a line to the table in `results/README.md`. `python scripts/check_results.py results` must pass. The results site is rebuilt and published by the Pages workflow; to preview it locally run `bho site --results results --out site` and open `site/index.html`.

To compare with the previous run: `bho diff results/<old>/report.json results/<new>/report.json`.

## 9. Evidence for disclosure

```bash
bho report --db /data/census.sqlite --format json --evidence full \
  --resolve-txids --output evidence.json
```

This lists the inputs behind each finding as `txid:vin`. Read [ETHICS.md](../ETHICS.md) first: share it only privately with affected vendors, never publicly.

## 10. Keeping it current

Run `bho scan` again on the same database at any time; it continues from the last scanned height. Then rebuild the reports.

A tool release that changes the database schema (the version is shown by `bho status` and recorded in every manifest) refuses older databases with an error that names both versions. Start a new database and scan again from genesis; the report schema version tells readers which statistics a bundle contains.

## 11. Notifications

A full scan runs for weeks, so `bho` can push a short message to your phone through [ntfy](https://ntfy.sh) when something happens: scan started, a daily progress line, scan finished, disk space low, `verify` passed or failed, report written, export finished, a command failed or crashed. Messages carry progress and aggregate counts only, never findings, keys, or transaction ids.

Nothing about the topic lives in the repository. Configure it in the environment of the machine:

```bash
# Once: a long random topic name, because on the public server the name is the password.
python3 -c "import secrets; print('https://ntfy.sh/bho-' + secrets.token_urlsafe(24))"

# Keep it in a private file outside the repository.
mkdir -p ~/.config/bho && install -m 600 /dev/null ~/.config/bho/notify.env
echo 'export BHO_NOTIFY_URL=https://ntfy.sh/bho-<the generated name>' >> ~/.config/bho/notify.env
# Only for a self-hosted server or a reserved topic with access control:
echo 'export BHO_NOTIFY_TOKEN=tk_<token>' >> ~/.config/bho/notify.env
```

Install the ntfy app on the phone and subscribe to the same topic, then test the whole path:

```bash
source ~/.config/bho/notify.env
bho notify "test from the census machine"
```

`bho scan`, `verify`, `report`, `export`, and `notify` read `BHO_NOTIFY_URL` (or `--notify URL`); with neither set they send nothing. `bho scan --notify-every-hours 24` sets how often the latest progress line is forwarded (0 turns it off). A notification that cannot be delivered prints one warning and never stops the work; the URL is never printed, and error messages lose credentials and transaction ids before they are sent. Redirects are not followed, because a redirected POST publishes nothing: use the final `https` URL of the topic.

To run the whole pipeline unattended, with a summary at the end and the name of the step where it stopped if something fails:

```bash
BHO_ENV_FILE=~/.config/bho/notify.env BHO_DB=/data/census.sqlite BHO_OUT=/data/results \
BHO_WORKERS=4 BHO_WATCH_DISK=~/.bitcoin bash scripts/run_census.sh 2>&1 | tee -a census.log
```

Notifications report events; they cannot report a machine that stopped without a word (power loss, a deleted VM). Check the log or `bho status` if the daily progress message does not arrive.

To get one message when the public network test in GitHub Actions ends, with its status and a link to the run, create an environment named `notify` (Settings, Environments) whose deployment branches are limited to the default branch, and add `BHO_NOTIFY_URL` as a secret of that environment, not of the repository. A collaborator with write access can push a workflow to any other branch, and a repository secret would reach it; an environment secret limited to the default branch does not. GitHub offers environments on public repositories, and on private ones only with a paid plan. Set the branch limit before adding the secret; without the secret, the workflow sends nothing.

## 12. Containers and cloud virtual machines

`docker-compose.yml` runs a checksum-verified Bitcoin Core node (`docker/bitcoind.Dockerfile`, configuration in `docker/bitcoin.conf`) and the `bho` container on one internal network; the RPC port is never published to the host. Point `BITCOIN_DATA` and `BHO_DATA` at two large disks:

```bash
export BITCOIN_DATA=/data/bitcoin BHO_DATA=/db
docker compose up -d bitcoind
docker compose run --rm bho scan --db /db/census.sqlite --workers 4 --watch-disk /node
```

On a cloud virtual machine, size it as in section 1: at least 4 vCPUs and 32 to 64 GB of RAM, and two separate SSD data disks, at least 1 TB for the node and 1.5 TB for the database. Keep the RPC port closed in the network security rules, and take a disk snapshot of the database after the scan and after the first report, which builds the indexes.

### Azure, step by step

`scripts/azure/` sets up a census machine on Azure with nothing private in the repository:

| Script | Runs on | Does |
| --- | --- | --- |
| `create_vm.sh` | your computer, with the Azure CLI | Checks that the size and Premium SSD v2 are offered in the zone, then creates the resource group if it does not exist (an existing, possibly shared, group is used as it is), the machine's own virtual network, public IP, and network interface, a network security group that admits SSH from your address range only, a regular (not Spot) zonal Ubuntu 24.04 machine (default `Standard_E8s_v5`, 8 vCPUs, 64 GB), and two Premium SSD v2 data disks (node on LUN 0, database on LUN 1, no host caching). It turns scheduled shutdown off. Before creating anything it prints a cost estimate and asks you to type the machine name; `DRY_RUN=1` prints the estimate and the commands. |
| `setup_vm.sh` | the machine, as root | Formats and mounts the data disks by UUID (only if empty), creates the `bitcoin` and `bho` users, installs Bitcoin Core after checking `SHA256SUMS` and at least three builder signatures, writes `bitcoin.conf` (with uploads to other nodes capped at about 2 GB a day, since outbound traffic is billed) and `/etc/bho/census.env`, installs bho in `/opt/bho`, installs the services below, starts the node, keeps logs across reboots, stops automatic reboots after updates, and allows only SSH through the firewall. |
| `estimate_cost.sh` | your computer or Cloud Shell | Estimates the cost per day of the sync and the scan phases, and of the whole run, from the public Azure retail prices of the region (list prices, before discounts and taxes), naming the meter behind every line. |
| `destroy_vm.sh` | your computer or Cloud Shell | Deletes the machine and the resources named after it (`<name>`, `<name>-os`, `<name>-node`, `<name>-db`, `<name>-nic`, `<name>-ip`, `<name>-vnet`, `<name>-nsg`), in that order, after you type the machine name; never the resource group or anything else in it. |
| `disk_performance.sh` | your computer | Raises or lowers the IOPS and throughput of a Premium SSD v2 disk while it stays attached. |
| `wait_for_node.sh` | the machine | Waits for the initial sync and `coinstatsindex`; the census service runs it first. |

```bash
# On your computer, or in Azure Cloud Shell (choose Bash), where the Azure CLI is already signed in.
git clone https://github.com/engineering87/bitcoin-hygiene-observatory.git
cd bitcoin-hygiene-observatory
RESOURCE_GROUP=<group> VM_NAME=<name> LOCATION=<region> SSH_SOURCE=<your ip>/32 \
  SSH_PUBLIC_KEY=<your public key file> bash scripts/azure/create_vm.sh

# From your computer: the machine admits SSH from SSH_SOURCE only.
ssh azureuser@<ip>
git clone --branch <release tag> https://github.com/engineering87/bitcoin-hygiene-observatory.git
sudo bash bitcoin-hygiene-observatory/scripts/azure/setup_vm.sh
```

Pin a release tag on the machine, so the bundle's tool version names the code that produced it. Your Azure account needs the Contributor role on the resource group, or at least the right to create machines, disks, networks, and public IPs. `SSH_SOURCE` is the public address of the computer you connect from (not of Cloud Shell), and `SSH_PUBLIC_KEY` the public key of that computer.

To pay less while the node syncs, start with a smaller machine (`VM_SIZE=Standard_E4s_v5`, 4 vCPUs and 32 GB), the node disk at its baseline performance (`NODE_DISK_IOPS=3000 NODE_DISK_MBPS=125`), and a 1 TB database disk (`DB_DISK_GB=1024`); the estimate takes the scan phase from `SCAN_VM_SIZE` and `SCAN_DB_DISK_*`. Before the pilot, grow both:

```bash
az vm deallocate -g <group> -n <name>
az vm resize -g <group> -n <name> --size Standard_E8s_v5
az disk update -g <group> -n <name>-db --size-gb 2048
az vm start -g <group> -n <name>
# Then on the machine: sudo resize2fs "$(findmnt -no SOURCE /data/bho)"
```

The resource group, machine name, region, and SSH address have no defaults and come only from your environment, so nothing about your deployment lives in the repository; every other setting has a default listed at the top of each script, and both can run again safely. Check that the blockchain still fits the node disk (`NODE_DISK_GB`) when you create the machine.

**Staying up after you log out.** Two systemd services keep the work going across logouts, crashes, and reboots:

- `bitcoind` starts at boot once the node disk is mounted, restarts after a crash, and gets up to 15 minutes to flush its state when it stops.
- `bho-census` runs `scripts/run_census.sh` (scan, verify, report, export, with notifications) as the `bho` user with the settings in `/etc/bho/census.env`. It first waits for the node to finish its sync. Stopping it sends SIGINT, as Ctrl+C does, so bho commits every completed block (bho treats SIGTERM the same way, for `docker stop`); after a crash or a reboot it starts again and the scan resumes. It does not restart after a clean finish, after a stop for low disk space (exit 3, which needs you), or after five failures in six hours.

`setup_vm.sh` starts the node and installs `bho-census` without starting it, so you can run the fixture tests and the pilot first (sections 3 and 4). It adds your admin user to the `bitcoin` group, which can read the node's RPC cookie, and to the `bho` group, which can read the results (log in again for both to apply): run the fixture tests from your clone with `--rpc-cookie /data/bitcoin/.cookie`, and the pilot with `bho-run`, which runs bho as the service user with the census settings, for example `bho-run scan --db /data/bho/pilot.sqlite --from <height>`. Then:

1. Lower `dbcache` in `/etc/bitcoin/bitcoin.conf` to about 4000 and run `sudo systemctl restart bitcoind`, so memory goes to the census database.
2. Raise the database disk, for example `RESOURCE_GROUP=<group> bash scripts/azure/disk_performance.sh <name>-db 20000 600`, and put your ntfy topic and any `BHO_SCAN_ARGS` from the pilot in `/etc/bho/census.env`.
3. `sudo systemctl enable --now bho-census`, then log out.

Follow it with `journalctl -u bho-census -f`, `bho-run status --db /data/bho/census.sqlite`, `node-cli getblockchaininfo`, and the notifications. An enabled service runs the pipeline again at every boot (the scan then only adds the new blocks), so run `sudo systemctl disable bho-census` once the bundle is out, and lower the disk performance again. Two things no service can handle: a machine deallocated from the portal (the services start again when it is started) and a full disk (bho stops cleanly and notifies you).

**Cleaning up.** Every resource the scripts create is named after the machine and tagged `project=bitcoin-hygiene-observatory`, and the machine has its own virtual network, so it can live in a resource group shared with other work. Before creating the machine, note the resource groups that exist (`az group list --query "[].name" -o tsv | sort > groups-before.txt`), because Azure may add a shared `NetworkWatcherRG` with the first virtual network of a region. At the end:

```bash
scp -r azureuser@<ip>:/data/bho/results/<bundle> .     # then check it: sha256sum -c SHA256SUMS
RESOURCE_GROUP=<group> VM_NAME=<name> bash scripts/azure/destroy_vm.sh
az resource list --tag project=bitcoin-hygiene-observatory -o table
az group list --query "[].name" -o tsv | sort | diff groups-before.txt -
ssh-keygen -R <ip>
```

The resource list and the `diff` must both be empty (use your own tag if you set `TAGS`). Never run `az group delete` on a group that holds anything else. If the group was created only for the census and is now empty, `az group delete -n <group>` removes it too. Delete `NetworkWatcherRG` only if it was not in `groups-before.txt` and nobody else uses the subscription's network monitoring. The full evidence on the machine goes with its disks, as it should; Azure's activity log and billing keep a record of the resources, which no script can remove.
