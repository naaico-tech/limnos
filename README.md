# Limnos

**An open-source, self-hosted lakehouse on DuckDB 2.0 and DuckLake, with one governed SQL gateway for every client.**

[![CI](https://github.com/naaico-tech/limnos/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/naaico-tech/limnos/actions/workflows/ci.yml)
[![Images](https://github.com/naaico-tech/limnos/actions/workflows/images.yml/badge.svg?event=release)](https://github.com/naaico-tech/limnos/actions/workflows/images.yml)
[![Bench](https://github.com/naaico-tech/limnos/actions/workflows/bench.yml/badge.svg?branch=master)](https://github.com/naaico-tech/limnos/actions/workflows/bench.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/naaico-tech/limnos?filename=gateway%2Fgo.mod)](gateway/go.mod)
[![Helm chart](https://img.shields.io/badge/dynamic/yaml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fnaaico-tech%2Flimnos%2Fmaster%2Fdeploy%2Fhelm%2Flimnos%2FChart.yaml&query=%24.version&label=helm%20chart&color=0f1689)](deploy/helm/limnos)
[![DuckDB 2.0.1](https://img.shields.io/badge/DuckDB-2.0.1-fff000)](quack/Dockerfile)

Limnos runs on Docker Compose or Kubernetes and gives a team:

- one Arrow Flight SQL gateway that every SQL client connects through, with per-user table grants;
- optional scheduled dbt runs against the same lake;
- a central admin panel for users, roles, servers and projects.

> **Status: 0.2.0 is the latest release.** Limnos is young, so expect changes between minor versions; the [changelog](CHANGELOG.md) says how to upgrade. The [release notes](https://github.com/naaico-tech/limnos/releases) list what each release contains and its known limits. The stack is a DuckLake catalog in PostgreSQL, S3-compatible storage, locked-down Quack servers, a Flight SQL gateway that checks every statement against the caller's grants, optional dbt workers and an admin panel. Images for linux/amd64 and linux/arm64 are on ghcr.io, and [docs/kubernetes.md](docs/kubernetes.md) covers the Helm chart.

## Architecture

```mermaid
flowchart LR
  clients["SQL clients, BI tools, dbt"] --> edge["Edge (Caddy, TLS)"]
  browser["Browser"] --> edge
  edge --> gateway["Gateway (coordinator)"]
  edge --> control["Control plane and admin panel"]
  workers["dbt workers"] --> gateway
  gateway --> q1["Quack server (DuckDB)"]
  gateway --> q2["Quack server (DuckDB)"]
  q1 --> s3[("S3: Parquet data")]
  q2 --> s3
  q1 --> pg[("PostgreSQL: DuckLake catalog, users, grants, run queue")]
  gateway --> pg
  control --> gateway
  control --> pg
  workers --> pg
```

| Component | Language | Role |
|---|---|---|
| Edge | Caddy | The only way in: one TLS port for Flight SQL and the admin panel |
| Gateway (coordinator) | Go | Speaks Arrow Flight SQL to clients, checks tokens and table grants, sends each statement to the least busy of its Quack servers, and streams results back |
| Quack servers (workers) | DuckDB 2.0 (configured) | Stock DuckDB processes that attach the lake and accept only the gateway's service token, locked down: no local files, URLs or extension installs, only the lake's bucket |
| Control plane | Python | REST API, admin panel, user and role store, and the scheduler |
| dbt worker | Python | Claims dbt jobs from a PostgreSQL queue, clones the project, and runs dbt through the gateway as the project's service account |
| Catalog and state | PostgreSQL | DuckLake catalog plus users, roles, grants, job queue and audit log |
| Data | Object storage (S3-compatible) | Parquet data files, dbt logs and artifacts |

## Features

- **Governed SQL:** every statement is planned and checked against the caller's read and write grants, including tables reached through views, CTEs and joins; catalog metadata shows only what you may read. Fails closed.
- **Personal tokens, roles and single sign-on** (OpenID Connect), with an audit log and a statement log.
- **Load spreading** over several Quack servers, with query slots, queueing and short-statement priority; one dbt run's models spread over servers too.
- **Result cache** at the gateway, in memory or Redis, keyed on the lake snapshot.
- **Connectors** to PostgreSQL sources, with grants and filter pushdown.
- **dbt** on Limnos's own workers or from your laptop through the `dbt-limnos` adapter, with every statement checked.
- **Kubernetes-ready:** Helm chart with pools, KEDA autoscaling of Quack servers, draining on shutdown, PgBouncer, network policies and nightly catalog backups.
- **Lake maintenance:** file merging and snapshot expiry after dbt runs.

## Quick start

You need Docker with Compose v2 (give it at least 8 GB of memory), `make`, `git` and Python 3.10 or later. The first start builds the images, which takes a few minutes.

```bash
git clone https://github.com/naaico-tech/limnos.git && cd limnos
```

```bash
make up
```

`make up` writes `deploy/compose/.env` with random secrets, starts the stack and prints the admin panel's first password, once. Write the development CA's certificate for clients, and install a Flight SQL client:

```bash
make ca
```

```bash
python3 -m venv .venv && .venv/bin/pip install adbc-driver-flightsql pyarrow
```

Then write and read a lake table through the gateway. This first query uses the gateway's break-glass admin token from `.env`, which skips grant checks; for anything else, sign in to the admin panel at <https://localhost:8443> as `admin` and create a personal token on the **SQL tokens** page.

```bash
GATEWAY_TOKEN=$(sed -n 's/^GATEWAY_ADMIN_TOKEN=//p' deploy/compose/.env) .venv/bin/python deploy/exit-test/client.py grpc+tls://localhost:8443 deploy/compose/ca.pem
```

Run the smoke tests against the stack:

```bash
make smoke
```

```bash
make worker-smoke
```

```bash
make control-smoke
```

`make down` stops the stack and deletes its data.

## Documentation

| Page | What it covers |
|---|---|
| [Docker Compose](docs/compose.md) | What the development stack runs, secrets, published images, the edge and a real hostname |
| [Kubernetes (Helm)](docs/kubernetes.md) | The chart, pools, Quack autoscaling, generated secrets, the edge, network policies |
| [Gateway and Quack servers](docs/gateway.md) | Routing and query slots, sizing, Quack settings, result cache, kills, metrics, restarts and draining |
| [Security and access control](docs/security.md) | Tokens, roles and grants, how the gateway enforces them, the break-glass token |
| [Admin panel](docs/admin-panel.md) | The control plane's pages, the API, single sign-on, triggering runs from CI |
| [Connectors](docs/connectors.md) | PostgreSQL sources, filter pushdown, discovery |
| [dbt and workers](docs/dbt.md) | Workers, service accounts and run tokens, `dbt-limnos`, partitioning, distributed runs |
| [Operations](docs/operations.md) | Lake maintenance, catalog backups and restores |
| [Upgrading](docs/upgrade.md) | The upgrade runbook for Kubernetes |
| [Testing](docs/testing.md) | Every smoke and kind test, with measured timings |
| [Benchmarks](bench/README.md) | The Quack concurrency benchmark |
| [Design system](docs/design-system.md) | The admin panel's design system |

## Dependencies

- [DuckDB](https://duckdb.org) 2.0, including its Quack client-server protocol, which is currently experimental
- [DuckLake](https://ducklake.select), the lakehouse table format
- [dbt](https://www.getdbt.com) v2 or dbt-core with dbt-duckdb, for transformations
- [Apache Arrow](https://arrow.apache.org) Flight SQL, for client connections

## Contributing

Bug reports from trying the development stack are the most useful help right now. Issues labelled [`good first issue`](https://github.com/naaico-tech/limnos/labels/good%20first%20issue) are a place to start. [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, how to run each test suite and how to send a change. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). Report security problems privately, as [SECURITY.md](SECURITY.md) describes. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Trademarks

Limnos is an independent project. It is not affiliated with DuckDB Labs, the DuckDB Foundation, or dbt Labs. DuckDB, DuckLake and dbt are the names of their respective owners.

## Licence

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
