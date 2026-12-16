# Testing

[CONTRIBUTING.md](../CONTRIBUTING.md) has the table of every test suite, what it needs and whether CI runs it. This page describes what each one checks.

## Compose stack

These run against the stack `make up` starts (see [Docker Compose](compose.md)).

### Quack and gateway (`make smoke`)

```bash
make smoke
```

It runs two sets of checks:

- **Inside the Quack server:** lake reads and writes, statement planning and spilling to disk work, and local files, URLs, other buckets, extension installs and setting changes are refused. It also records a current Quack limit: bound query parameters are refused on a connected session.
- **Through the edge over TLS, like any SQL client:** queries, lake writes and large results work, prepared statements take bound parameters (quotes, NULLs and dates included, with an injection attempt staying a plain value), more queries than the gateway's cap at once all succeed by queueing, and a missing or wrong token is refused. These checks use the break-glass admin token; per-user access is tested by `make control-smoke`.

### dbt workers (`make worker-smoke`)

```bash
make worker-smoke
```

It starts two workers, serves the sample project in `examples/shop` over Git, and checks:

- a good run succeeds with its models readable in the lake, and a run with a broken model fails with that model's error in the stored log. Both go through the gateway;
- a run whose post-hook macro writes a schema the service account may not write is refused by the gateway and fails with the refusal in its log. A worker started with `DIRECT_ATTACH=true` runs the same hook unchecked;
- each run's token is gone once it ends and shows in none of its logs or artifacts;
- two runs of one project go one after the other while runs of two projects go side by side;
- a run whose worker is gone is marked failed;
- a worker given SIGTERM mid-run finishes the run and exits.

It also builds a model with a [partitioned and sorted layout](dbt.md#partitioning-and-sort-order) through the gateway.

### Control plane and access (`make control-smoke`)

```bash
make control-smoke
```

It runs over HTTPS and Flight SQL through the edge.

- It signs in as the first admin, adds the sample project in `examples/shop` with a schedule, checks that a run with a broken model fails with its log readable, and checks that the lake page shows the project's tables and their snapshots.
- It checks that a CI token queues a run and polls it to success, and that a token without *Run and retry projects*, another project's token, and a revoked or expired token are refused.
- It has a security admin create a Viewer, and checks that the Viewer can read every page but can't change anything.

Then the [access checks](security.md):

- A project's run is refused until its service account has a write grant.
- A user with a read-only role creates a token in the panel and reads the granted schema.
- That token is refused when it writes, reads another schema directly or through a CTE, join or prepared statement, calls `read_csv`, or reads the Quack server's token table.
- Its `SHOW ALL TABLES`, `information_schema`, `duckdb_schemas()`, `duckdb_columns()` and `DESCRIBE` show the granted schema and nothing else.
- A ticket the client made up is checked like any statement.
- Its statements, refused ones included, show in that user's Queries page history, and in a platform admin's.
- The token stops working within the cache window once revoked, and a token given a one-minute expiry stops once it expires, with its last use shown.
- On Compose only, a second control plane signs people in through a mock OpenID Connect provider (`control/smoke/oidc_mock.py`): the account is created with the role its group maps to, the roles follow the groups at the next sign-in, unmapped groups and a local user's name are refused, and the account can't sign in with a password. It also checks that the gateway's database role can't read password hashes or any whole table.

The plan checks themselves are unit-tested in `gateway/access_test.go` against real plans from an embedded DuckDB.

### Scheduled imports (`make import-smoke`)

```bash
make import-smoke
```

It makes a throwaway PostgreSQL database beside the catalog, adds it as a source, and restarts the Quack servers so they mount it. Then it [imports it on a schedule](connectors.md#on-a-schedule) and checks that runs copy the tables, add only changed rows, stop at a table whose column was dropped, and go on after a run in full, and that the schedule starts a run by itself. It removes the source, its copies and the database at the end.

### dbt through the gateway

```bash
make dbt-gateway-smoke
```

It tests [`dbt-limnos`](dbt.md#dbt-from-outside-limnos-prototype) from a container on a network of its own that reaches only the edge. It signs in as the first admin through the edge, adds a project with a CI token, and gives the project's service account *Run SQL* and *write* on one schema. It then builds `examples/shop` twice with extra models and checks the results:

- every model must hold the seed's rows exactly once, with no staging tables left behind;
- a model in a schema without a grant must fail with the gateway's refusal;
- the statements must show in the statement log;
- the gateway, control plane, PostgreSQL and Quack server can't be reached from that network.

### Distributed dbt

```bash
make dbt-distributed-test
```

It tests [one run over several Quack servers](dbt.md#one-run-over-several-quack-servers). It builds a 20-model project with four layers of dependencies (tables, two views and an incremental model) twice, each time through a gateway with both Quack servers and through `gateway-single`, which has only the first.

- Both servers must have models pinned at the same moment, and every table must match the single-server run.
- No model may read stale data: each run writes a new salt in the base models, and every model passes it on only when all its inputs carry it.
- It also checks the adapter's refusals.
- Then it kills `quack-1` as soon as a model is pinned to it: the run must fail those models, `dbt retry` must finish it, and the tables must still match.

`make kind-distributed-test` runs the same test on kind, through the edge, against a release with two Quack servers and two gateways (and a one-server pool for the comparison run). It also checks from the gateways' logs that models ran through both gateways and that each dbt session stayed on one. Then it deletes a Quack pod mid-run, and then a gateway pod, and `dbt retry` must finish each run with matching tables.

### Quack draining (`make drain-test`)

`make drain-test`, run in CI, stops `quack-1` while statements run on both servers and checks that none fails. See [Quack restarts and draining](gateway.md#quack-restarts-and-draining).

## Timed install test

The install test goes from nothing to a Python ADBC client running a query through the edge over TLS, with a goal of ten minutes. One `make` target runs it for each target and prints the time taken:

```bash
make exit-test
```

```bash
make kind-exit-test
```

- `make exit-test` uses a fresh Compose project, `limnos-exit` by default (set `COMPOSE_PROJECT_NAME` to change it), and deletes its volumes first.
- `make kind-exit-test` creates a fresh kind cluster, also `limnos-exit` by default (set `KIND_CLUSTER`), deleting any cluster of that name first.
- Both build the images without the build cache, as on a new machine. With `PREBUILT=1`, `make kind-exit-test` instead loads `limnos/<name>:exit` images built beforehand, as a stand-in for pulling the published ones.
- They then install the client into a new virtual environment, and write and read a lake table through the edge.
- Both leave the stack running: stop it with `make down` or `make kind-down` with the same name.

Measured on 6 December 2026 on an Apple-silicon Mac with Docker Desktop:

| Target | Install to first query | Goal |
|---|---|---|
| Docker Compose, images built | 7m11s: image builds 6m15s, start 42s, client and query 14s | met |
| kind, images loaded (`PREBUILT=1`) | 4m23s: cluster 42s, image load and `helm install --wait` 3m29s, client and query 12s | met |

Building the images from source takes most of the Compose time, set by the package mirrors; an earlier kind run that built them took 13m07s. The kind run loads the four images (2.7 GB unpacked) from the local Docker into the cluster instead of pulling them from GHCR, so a real install adds the download time on top. Neither run is on a fresh machine: the base images and the client's packages may be in local caches.

## Kubernetes on kind

To try the [Helm chart](kubernetes.md) on a throwaway [kind](https://kind.sigs.k8s.io) cluster you need Docker, `kind`, `helm` and `kubectl`:

```bash
make kind-smoke
```

```bash
make kind-down
```

`make kind-smoke` creates the cluster, builds the images and loads them into the cluster, then installs the chart with the trial values and two workers, and waits until everything is ready.

- It runs the Quack smoke tests inside the Quack pod.
- The gateway, control plane and worker smoke tests then run as `helm test` Pods; the gateway and control plane tests go through the edge over TLS.
- Then it runs a catalog backup from the CronJob, and last checks the network policies: a pod that isn't allowed to connect fails, and an allowed one succeeds.

The cluster uses its own kubeconfig in `~/.kube/`, so your current `kubectl` context is left alone. `make kind-down` deletes the cluster.

The tests below run on the same cluster, each in namespaces of its own that it deletes at the end.

kindnet enforces the network policies with two gaps the tests work around: a new pod's first second or two isn't filtered yet, and traffic to the node's own addresses, such as the Kubernetes API, is never filtered.

### Rolling upgrade and shadow copy

```bash
make kind-upgrade-test
```

```bash
make kind-shadow-test
```

`make kind-upgrade-test` tests a rolling upgrade under load. It installs the chart, starts six dbt runs of over a minute each, and queries through the edge every second. Mid-run, it upgrades to the next patch version of the chart with new image tags and a changed Quack setting. It passes if the upgrade completes, every pod runs the new images, PostgreSQL wasn't restarted, and every dbt run succeeds. Set `QUACK_REPLICAS=2` to run it with two Quack servers.

`make kind-shadow-test` runs the [upgrade runbook](upgrade.md)'s shadow-copy step and checks the copy.

Measured on 7 December 2026 on kind on an Apple-silicon Mac, with dbt runs of about 66 seconds:

| Quack servers | Upgrade took | dbt runs | Queries through the edge during the upgrade |
|---|---|---|---|
| 1 (the default) | 45s: `helm upgrade` 37s, then the old workers finishing their runs | 6 of 6 succeeded | 35 ok, 2 failed while the Quack server restarted |
| 2 (`QUACK_REPLICAS=2`) | 1m09s; the old workers had finished by the time `helm upgrade` returned | 6 of 6 succeeded | 58 ok, 0 failed |

Both times two runs finished on old workers during the upgrade and four ran on the new ones.

### Worker autoscaling

```bash
make kind-autoscale-test
```

It installs metrics-server, which kind lacks, and queues six dbt runs that each keep a CPU busy for two minutes. On 6 December 2026 the autoscaler added a second worker 26 seconds after the runs were queued and a third after 56 seconds. Every run succeeded, and it went back to one worker 5½ minutes after the last run ended, the autoscaler's default scale-down delay. The test caps the autoscaler at three workers (`MAX_WORKERS`): four dbt runs at once plus the rest of the stack overran a shared 8 GB Docker VM.

### PgBouncer

```bash
make kind-pgbouncer-test
```

It installs the chart with `pgbouncer.enabled=true` and runs `make kind-smoke`'s suites through it, including the gateway's own database role and the statement log. It checks that every connection to PostgreSQL comes from PgBouncer and that the gateway logs in as its own role. Then it runs a load: 32 SQL clients through the edge, 100 queries each, while two dbt runs go. It turns PgBouncer off and runs the same load again. On 6 December 2026, with two gateways and two workers:

| | Peak PostgreSQL connections | Queries |
|---|---|---|
| With PgBouncer | 5 (gateway 2, catalog user 3) | 3,200 ok in 22s, median 0.18s |
| Without | 12 (gateway 2, catalog user 10) | 3,200 ok in 23s, median 0.19s |

Every connection the Quack server, the workers and the control plane hold for the catalog goes to PostgreSQL itself without PgBouncer. That count grows with each replica, while PgBouncer's stays at what is in use at once (at most `pgbouncer.defaultPoolSize` per user).

### External PostgreSQL and bucket

```bash
make kind-external-test
```

It runs PostgreSQL and an S3 service (RustFS) as plain manifests in a namespace of their own, then installs the chart against them with the production defaults, not `values-trial.yaml`. Its PostgreSQL login is like a managed database's admin: not a superuser, but it owns the database and may create roles, so the control plane can create the gateway's login. `networkPolicy.postgresql.to` and `networkPolicy.s3.to` allow only those two pods, and the network policy probes check that a decoy pod listening on both ports in the same namespace can't be reached. Then it runs `make kind-smoke`'s suites.

## Benchmarks

The Quack concurrency benchmark (TPC-H and a dashboard mix) is in [bench/README.md](../bench/README.md).
