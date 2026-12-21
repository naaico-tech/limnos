# Operations

Lake maintenance, catalog backups and restores, and upgrades.

## Lake maintenance

Every write adds files and a snapshot. After a dbt run succeeds, once no run is running, the control plane runs DuckLake's maintenance through the gateway:

- it merges small adjacent files;
- it expires snapshots older than `LAKE_SNAPSHOT_DAYS` (default 7, so time travel reaches back a week);
- it deletes files that only expired snapshots used and files no snapshot references. It deletes files only once they are a day old, so a reader on an older snapshot or a write in progress keeps its files.

It runs at most every `LAKE_MAINTENANCE_HOURS` (default 24, `0` turns it off; `control.lakeMaintenanceHours` and `control.snapshotDays` in the Helm chart), one control plane at a time. Each pass goes into the audit log as `lake.maintenance`, with how long it took and any step that failed; a failed step is tried again on the next pass.

Snapshot expiry limits how far back a [catalog backup](#what-a-backup-holds) can restore fully.

## Backing up the catalog

The catalog database holds DuckLake's metadata, the list of tables, snapshots and data files, and the control plane's `control` schema with users, projects and runs.

### With Docker Compose

To dump it with `pg_dump` and upload it to the lake bucket as `backups/catalog/ducklake-<UTC time>.dump`:

```bash
make backup
```

To restore the latest backup, or a named one with `BACKUP=ducklake-20261205T184035Z.dump`:

```bash
make restore
```

`make restore` stops every service that uses the catalog, downloads the backup, and replaces the catalog's tables with `pg_restore --clean --single-transaction`. It then runs `make up`. The restore leaves out the dump's grants, so it works in an empty database: the control plane gives the gateway's login its grants again when it starts. If the restore fails, nothing is changed; run `make up` to start the services again.

### On Kubernetes

The `<release>-limnos-backup` CronJob dumps the catalog to the lake bucket every night at 03:00 UTC, the same way `make backup` does (`backup.schedule`; `backup.enabled=false` turns it off). To take a backup now:

```bash
kubectl create job --from=cronjob/limnos-backup limnos-backup-now
```

To restore one, stop the catalog's users first. Then run a Job from the suspended `<release>-limnos-restore` CronJob, which restores the latest backup. To restore a named one, first run `kubectl set env cronjob/limnos-restore -c download BACKUP=<file name>`. Then start everything again:

```bash
kubectl scale deploy/limnos-edge deploy/limnos-control deploy/limnos-worker statefulset/limnos-gateway statefulset/limnos-quack --replicas 0
```

```bash
kubectl create job --from=cronjob/limnos-restore limnos-restore-1 && kubectl wait --for=condition=complete job/limnos-restore-1 --timeout 5m
```

```bash
helm upgrade limnos deploy/helm/limnos --reuse-values
```

With pools, scale their StatefulSets too (`limnos-quack-<pool>`, `limnos-gateway-<pool>`).

### What a backup holds

- Connector passwords and keys in the dump are encrypted with `CONNECTOR_KEY` (in `deploy/compose/.env`, or the chart's Secret). Keep the key with the backups: a restored catalog's connectors can't reach their systems without it.
- The backup holds the catalog, not the data. Data files stay in the bucket, and a restored catalog points at the files of its own snapshots. So a backup restores fully only while those files still exist. Don't expire snapshots or delete old files further back than your oldest backup you might restore. Files written after the backup are left in the bucket, unreferenced.
- Backups aren't deleted automatically.

## Upgrading

[docs/upgrade.md](upgrade.md) is the runbook for Kubernetes: back up the catalog, try the new version on a shadow copy, then roll it out. Every component rolls without stopping the service. `make kind-upgrade-test` measures a rolling upgrade under load; see [Testing](testing.md#rolling-upgrade-and-shadow-copy).

Upgrading from a version whose workers attached the lake directly: give each project's service account a role with *Run SQL* (or set the workers to direct attach), or its runs fail with a message saying so. See [dbt and workers](dbt.md#direct-attach).
