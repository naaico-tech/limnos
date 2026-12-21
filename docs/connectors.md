# Connectors

A platform admin names the databases and buckets outside the lake on the admin panel's **Connectors** page. Each is mounted as a catalog of the same name.

## Types and roles

- Supported types: PostgreSQL, MySQL, an Iceberg REST catalog, or files in S3.
- Each is a *source* (read-only) or a *destination* (written by service accounts).
- Options are checked against strict patterns, and passwords and keys are encrypted in the catalog database with `CONNECTOR_KEY` and never shown again. Keep that key with your [backups](operations.md#backing-up-the-catalog).
- Give a source a read-only login.

Today only PostgreSQL sources are mounted. Other types and destinations are stored but not mounted yet, and workers with `DIRECT_ATTACH=true` don't see connectors.

## PostgreSQL sources

PostgreSQL sources are mounted read-only on every Quack server, and a role can be let read a source's catalog. Each table is a view that reads PostgreSQL through `postgres_query`, so the gateway can check every read against those grants. A connector's tables can be queried, joined with lake tables or copied into the lake:

```sql
CREATE TABLE lake.crm.customers AS SELECT * FROM pos.public.customers
```

or with a dbt model.

### Filter pushdown

DuckDB doesn't push filters down to PostgreSQL through these views, so on its own each read would fetch whole tables. Before a read runs, the gateway moves the simple conditions of the `WHERE` that filters a single connector table into the SQL sent to PostgreSQL, so only matching rows cross the network:

- comparisons of a column with a constant: integers, decimals, dates and timestamps with any comparison or `IN`, text with `=` or `IN`;
- `IS [NOT] NULL`;
- joined by `AND`.

The conditions also stay in DuckDB, and the rewritten statement is checked against the caller's grants like any other. Whatever the gateway can't move, such as an `OR`, a function or a join, runs in DuckDB as before.

## Discovery: the Tables and Catalog pages

A source's **Tables** page (for connector managers) lists what its login can read, with kinds, columns and row estimates, read from the control plane with that login (the password never reaches the browser). It lets you mount every table, including ones added later, or only those ticked. The pick is enforced: the gateway lets a role read only a ticked table's view, and refuses `postgres_query` with any other SQL, so an unticked table can't be read even with a grant on the connector.

The **Catalog** page lists every source for everyone with the View permission: its state on the Quack servers and the roles that may read it, so people know whom to ask. Only those who may read a source, or manage connectors, see its tables and columns; where and as whom it connects is never shown there.

There's no scanning the network for databases, on purpose: a connector names one database an admin chose.

## Importing into the lake

From a PostgreSQL database to a table in the lake:

1. In PostgreSQL, make a login that can only read: `CREATE ROLE limnos_reader LOGIN PASSWORD '…'`, then `GRANT USAGE ON SCHEMA public` and `GRANT SELECT ON ALL TABLES IN SCHEMA public` to it.
2. On **Connectors**, add a PostgreSQL connector with the role *source* and that login. Its name, say `pos`, is what you type in SQL: `pos.public.orders`.
3. Restart the Quack servers, which mount a new source only as they start (Compose: `docker compose restart quack quack-1` in `deploy/compose`).
4. Unless you are a platform admin, whom grants don't limit: have one of your roles given, on **Roles**, *Run SQL*, the source (**Let it read the source**), and *read and write* on the schema `src_pos`.
5. Back on **Connectors**, open the source's Tables page, tick the tables and **Save**.
6. Press **Import ticked tables**, which opens the import's run. Once it finishes, the copies are `lake.src_pos.orders` and so on, and the In lake column links to them.

To keep the copies up to date, [import on a schedule](#on-a-schedule) instead of step 6.

The Tables page also lists each column's type, with the primary key in bold, and can copy the ticked tables into the lake. **Import ticked tables** copies them into one lake schema, `src_<source>` unless you name another. Every source then keeps its files in a folder of its own, `s3://<bucket>/data/src_<source>/<table>/`, since DuckLake stores each schema and table under the lake's data path. A table outside the source's `public` schema is named `<schema>_<table>`.

- The import is a run of the project `import pos into src_pos`, made the first time, which a worker picks up: the page doesn't wait for the copy, and the run's page shows each table's outcome. The run goes through the gateway as you, with a token of yours that lasts only as long as the run. Your grants apply, so you need write on the lake schema, and the statements show in the query history under your name.
- Each table is copied by one `CREATE OR REPLACE TABLE lake.src_pos.orders AS SELECT * FROM pos.public.orders`. A table that is also [on a schedule](#on-a-schedule) is copied the way its schedule copies it.
- Tables must be mounted first: tick them and Save. Until the Quack servers serve them, the import is refused and says why: within 30 seconds of saving, or not until a restart for a source added since they started.
- Importing again replaces each copy. An import never replaces a lake table it didn't make; pick another lake schema for that one.
- A failure stops the import at that table. The tables before it stay imported, and the Tables page shows the error next to the table. Home lists the failed run; once a later run of that project succeeds, it lists the table under **Needs attention** instead, for those who manage connectors, until the table is imported again.
- A view is copied as a table: its rows at that moment, not its definition.
- The copy's page in the Explorer says where it came from, how many rows it had and when, and the source's page links each imported table to its copy. Link to an import by its lake name or that page, not by its files: DuckLake replaces files as it compacts.

### On a schedule

**Import on a schedule**, under the same table, copies the ticked tables by a cron expression (UTC). It needs the permission to manage projects too, since it makes a project, `import <source> into <schema>`, listed with the dbt projects: its page shows its tables, runs and schedule, and has **Run now** and **Run in full**. Save it again to change the schedule, the tables or how they are copied; the tables ticked then are the ones it copies.

Its runs go through the gateway as the project's own service account, `import-project-<id>`, which starts without any role. Give it one with Run SQL, read on the source and write on the lake schema; until then its runs fail and say which is missing.

Under **Each scheduled run**, choose for each table what a run does:

- **Replace the copy** (the default) reads the whole table. New and dropped columns follow the source, and the run says what changed.
- **Add rows changed by** a column you nominate reads only the rows whose column is past the newest value in the copy, and puts them in the place of their old versions by primary key. Only the rows it needs leave PostgreSQL, so index that column there. The table needs a primary key and a date or timestamp column.

For the second, nominate a column that changes on **every** edit, such as `updated_at`. Limnos can't see anything else:

- an edit that leaves the column alone is missed, which is why a name like `created_at` gets a warning, and so is a row where it is empty;
- a row deleted in the source stays in the copy;
- a change committed more than 10 minutes after its transaction began can be missed, since PostgreSQL's `now()` is when the transaction began. Each run reads the last 10 minutes again to cover shorter ones.

**Run in full** copies every table of the project whole again, which puts all of those right. It is also how to go on after the source's columns change: adding rows can't change the copy's columns, so the run stops at that table and says so.

A run copies its tables one after the other and stops at the first that fails; the ones after it are skipped. Workers with `DIRECT_ATTACH=true` don't see connectors, so they leave these runs to the others.

## When changes take effect

Each Quack server re-reads the connectors every `CONNECTOR_REFRESH_SECONDS` (30). Ticked tables, tables added to PostgreSQL and disabled connectors take effect without a restart, and at the gateway within its 30-second grant cache.

Attaching a database is refused once a server has locked its configuration, so a newly added connector, or one whose host, database, login or password changed, needs the Quack servers restarted. The Catalog page says so (`restart needed`).
