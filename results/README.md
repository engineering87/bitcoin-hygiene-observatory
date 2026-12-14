# Published results

Each subfolder holds one census run, written by `bho export` and never edited by hand.

## Naming

`<chain>-<from height>-<to height>-<YYYY-MM-DD>`, for example `main-0-930000-2027-01-15`.

## Contents of a run

| File | Content |
| --- | --- |
| `report.md` | Human readable report |
| `report.json` | Full report object, layout in [docs/report-schema.md](../docs/report-schema.md) |
| `yearly.csv` | Series per UTC year |
| `monthly.csv` | Series per UTC month |
| `manifest.json` | Tool version, schema versions, chain, height range, last block hash, Bitcoin Core version, `bho verify` results, file checksums |
| `SHA256SUMS` | Checksums for `sha256sum -c SHA256SUMS` |

## Producing a run

```bash
bho export --db /data/census.sqlite --node-info --rpc-cookie /data/bitcoin/.cookie \
  --out results/main-0-930000-2027-01-15
cd results/main-0-930000-2027-01-15 && sha256sum -c SHA256SUMS
```

Check every bundle before committing it (CI runs the same check):

```bash
python scripts/check_results.py results
```

Results are licensed under CC BY 4.0 (see [LICENSE.md](LICENSE.md)); the code stays under Apache-2.0.

All bundles use redacted evidence. Full evidence for coordinated disclosure is never committed to this repository (see [ETHICS.md](../ETHICS.md)).

## Runs

| Run | Heights | Tool version | Notes |
| --- | --- | --- | --- |
| No runs published yet | | | |
