# Changelog

All notable changes to Limnos are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org). Until 1.0.0, a minor version may break compatibility; each such change says how to upgrade.

## [Unreleased]

## [0.2.0] - 2026-12-21

- **Imports:** a PostgreSQL source's tables can be copied into the lake from its Tables page, by hand or [on a schedule](docs/connectors.md#on-a-schedule). A scheduled import is a project whose runs replace each copy, or add only the rows changed by a last-updated column you nominate. An import by hand is a run too, on a worker, as the user who asked for it, so the page doesn't wait for the copy. Home lists imports that failed. The admin panel's dbt projects page is now called Projects.
- **Restores:** a catalog backup now restores into an empty database, such as the shadow copy in the [upgrade runbook](docs/upgrade.md). The restore used to fail on the dump's grants to the gateway's login, which an empty database lacks; it now leaves them out, and the control plane grants them again when it starts.
- **Images:** container images are published only when a GitHub release is published, tagged with its version (`0.2.0`, `0.2` and `latest`; `X` too from 1.0.0 on). Pushes to `master` no longer publish images tagged with the commit SHA, and pushing a tag alone publishes nothing.

## [0.1.0] - 2026-12-12

The first release. It contains:

- **Gateway:** an Arrow Flight SQL server that checks every statement against the caller's table grants, spreads statements over its Quack servers by free query slots, queues the rest, and takes unreachable servers out of rotation.
  - Routing keeps a slot free for short statements while long ones run, breaks ties by the memory running statements use, and sends a statement back to the server that last read its tables.
  - A lake read reuses its grant check while the lake snapshot is unchanged, and ends its result stream before its COMMIT.
  - Reads can opt in to a result cache.
  - Filters on PostgreSQL connector tables are pushed into the queries sent to PostgreSQL.
  - Prometheus metrics time each stage of a statement and report each Quack server's memory, threads and spill.
- **Quack servers:** DuckDB 2.0 with DuckLake, locked down to the lake's bucket, with no local files, URLs or extension installs.
  - Sized to their container, with the S3 metadata and Parquet footer caches on by default.
  - A stopping server lets its running statements finish, up to a grace period, while the gateway sends new ones elsewhere.
- **Control plane and admin panel:** users, roles and grants, personal and CI tokens, single sign-on over OpenID Connect, dbt projects with cron schedules and webhooks, run logs, and an audit log.
  - Pages are grouped by job: a Data explorer for lake tables and PostgreSQL sources (preview, columns, lineage and access), a SQL workspace (editor with completion, query tabs, Cancel, column statistics, history and a page per query), a Compute page for Quack servers, gateways, dbt workers and running queries, and pages for each project, user and role.
- **dbt workers:** scheduled dbt runs through the gateway as each project's service account, with retries when the gateway or a Quack server is briefly unreachable, and DuckLake maintenance after runs.
- **dbt-limnos:** a prototype dbt adapter for running dbt from outside Limnos through the gateway, including one run spread over several Quack servers.
- **Deployment:** a Docker Compose stack with a Caddy edge serving TLS, catalog backup and restore, and a Helm chart with pools, PgBouncer, network policies and dbt worker autoscaling.
  - Experimental: autoscaling Quack servers on the gateway's queue depth with KEDA. The chart renders and lints, but it hasn't been run against a cluster.
- **Benchmarks:** a TPC-H and dashboard benchmark suite with JSON results, a nightly workflow, and a recorded baseline.

Known limits and upgrade notes:

- A Quack server short on memory fails a statement with an Out of Memory error; the gateway doesn't hold statements back by memory.
- The Compose stack's development CA is replaced once if it lacks key usage, which Python 3.13 and later require: run `make ca` again afterwards to give clients the new certificate.

[Unreleased]: https://github.com/naaico-tech/limnos/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/naaico-tech/limnos/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/naaico-tech/limnos/releases/tag/v0.1.0
