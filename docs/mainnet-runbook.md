# Mainnet runbook

This runbook takes a run from an empty machine to a full history report. Throughput and size figures come from a measured testnet4 run and are projected to mainnet; no mainnet run has been measured yet. The pilot in step 4 replaces them with your own numbers.

## 1. Hardware

| Resource | Recommendation | Reason |
| --- | --- | --- |
| Node disk | SSD with at least 1 TB free | Unpruned Bitcoin Core with full block and undo data |
| Database disk | SSD with at least 1 TB free, preferably a separate disk | Census database plus temporary files for index builds (estimate) |
| CPU | 4 cores or more | Block decoding runs in parallel worker processes |
| RAM | 16 GB | Node cache plus workers holding decoded blocks |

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

```bash
export SQLITE_TMPDIR=/data/bho-tmp   # optional, defaults to the database folder
tmux new -s bho
bho scan --db /data/census.sqlite --workers 4 --watch-disk ~/.bitcoin 2>&1 | tee -a scan.log
```

- The scan starts at genesis on a new database and stops six blocks below the tip.
- Ctrl+C, a crash, or a reboot loses at most the block in progress. Run the same command again to resume.
- Node restarts and timeouts are retried automatically with backoff (up to about 8 minutes per call).
- Measured on testnet4 (heights 0 to 100000, 29.4 million signatures, 4 workers on a 4 vCPU GitHub runner): about 2,000 signatures per second once blocks are full, and a database of 4.74 GB before the report builds its indexes, about 160 bytes per signature including the unspent output and key hash tables.
- Projected for mainnet from that rate: with 2.5 to 3.5 billion signatures, two to three weeks with four workers, and roughly 400 to 600 GB before indexes, more with them. These are projections from a test network; the pilot gives the real numbers for your machine. More vCPUs and workers shorten the scan if the node keeps up with the requests.
- Early blocks are tiny, so the progress rate falls as the scan reaches recent years.

Each progress line shows the database size and the lowest free space across the watched disks. The scan stops cleanly, with exit status 3, when the database disk or the disk of a `--watch-disk` folder falls below `--min-free-gb` (2 GB by default). Bitcoin Core shuts itself down when its own disk runs out, so watch the node's data folder too if it shares a disk with anything that grows. Every block written before the stop is kept: free space or move the database, then run the same command to resume.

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

## 11. Containers and cloud virtual machines

`docker-compose.yml` runs a checksum-verified Bitcoin Core node (`docker/bitcoind.Dockerfile`, configuration in `docker/bitcoin.conf`) and the `bho` container on one internal network; the RPC port is never published to the host. Point `BITCOIN_DATA` and `BHO_DATA` at two large disks:

```bash
export BITCOIN_DATA=/data/bitcoin BHO_DATA=/db
docker compose up -d bitcoind
docker compose run --rm bho scan --db /db/census.sqlite --workers 4 --watch-disk /node
```

On a cloud virtual machine, size it as in section 1: at least 4 vCPUs and 16 GB of RAM, and two separate SSD data disks of at least 1 TB, one for the node and one for the database. Run the scan inside `tmux` or as a service so that a closed SSH session does not stop it, keep the RPC port closed in the network security rules, and take a disk snapshot of the database after the scan and after the first report, which builds the indexes.
