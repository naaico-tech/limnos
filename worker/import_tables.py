"""Copies a source's tables into the lake through the gateway: one run of a project of kind `import`.

The worker runs this as a process of its own, as it runs dbt, so a stopping worker can kill it and it sees no
lake, bucket or PostgreSQL credentials: only the gateway and the run's token. argv[1] is a file with the job:
{"connector", "schema", "tables": [{"source_schema", "source_table", "lake_table", "updated_column",
"key_columns", "made", "reload"}]}. Results go to target/run_results.json, rewritten after every table, in the
shape dbt's have, so the panel shows both kinds of run the same way.

A table without updated_column is replaced whole. One with it is copied whole the first time (or with reload);
after that only rows whose column is at or past the copy's newest value are read, and merged in by primary key.
A failure stops the run at that table: the ones before it stay copied, the ones after it are marked skipped.
"""
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Rows changed this close to the copy's newest value are read again: PostgreSQL's now() is when a transaction
# began, so one that commits late writes a value older than rows already copied.
# shortcut: a source transaction open longer than this can be missed until the next full copy.
OVERLAP = "INTERVAL 10 MINUTE"


def ident(*parts):
    return ".".join('"' + p.replace('"', '""') + '"' for p in parts)


def lit(value):
    return "'" + value.replace("'", "''") + "'"


def source(connector, t, since=None):
    """The source table as PostgreSQL reads it. This exact form, filter included, is what the gateway can check
    against a grant on the one table (gateway/access.go oneTable); it pushes no filter down by itself for a
    statement that writes. Unlike the connector's view it sees the columns the table has now."""
    sql = f"SELECT * FROM {ident(t['source_schema'], t['source_table'])}"
    if since is not None:
        sql += f" WHERE {ident(t['updated_column'])} >= {lit(since)}"
    return f"postgres_query({lit(connector + '__pg')}, {lit(sql)})"


def column_changes(before, after):
    """What changed between two {name: type}, as text, or ''."""
    return ", ".join([f"added {c}" for c in after if c not in before] + [f"dropped {c}" for c in before if c not in after]
                     + [f"{c} is now {after[c]}, was {before[c]}" for c in after if c in before and after[c] != before[c]])


def copy_table(run, columns, connector, schema, t):
    """Bring one lake table up to date. Returns (rows in the copy, what to say about it)."""
    target = ident("lake", schema, t["lake_table"])
    whole = f"SELECT * FROM {source(connector, t)}"

    def count():
        return run(f"SELECT count(*) FROM {target}")[0][0]

    if not t["made"]:
        # Not OR REPLACE: a table of that name someone made since the sync was set up is not ours to replace.
        try:
            run(f"CREATE TABLE {target} AS {whole}")
        except Exception as e:
            if "already exists" in str(e):
                raise ValueError(f"lake.{schema}.{t['lake_table']} already exists and no finished import made it. If it is "
                                 "left from a first copy that was cut off, import the table by hand once, which "
                                 "replaces it") from e
            raise
        rows = count()
        return rows, f"{rows:,} rows, first copy"
    changes = column_changes(columns(f"SELECT * FROM {target}"), columns(whole))
    since = None
    if t["updated_column"] and not t["reload"]:
        if changes:
            raise ValueError(f"the source's columns changed ({changes}), and adding changed rows can't change the "
                             "copy's columns: use Run in full to copy the table again")
        updated = ident(t["updated_column"])
        # Not past now: one row dated in the future would otherwise hide every later change.
        since = run(f"SELECT (max({updated}) - {OVERLAP})::VARCHAR FROM {target} WHERE {updated} <= now()")[0][0]
    if since is None:  # replaced each run, asked for in full, or a copy without any value to go on from
        run(f"CREATE OR REPLACE TABLE {target} AS {whole}")
        rows = count()
        return rows, f"{rows:,} rows, copied in full" + (f"; columns changed: {changes}" if changes else "")
    changed = run(f"MERGE INTO {target} AS t USING (SELECT * FROM {source(connector, t, since)}) AS s ON "
                  + " AND ".join(f"t.{ident(k)} = s.{ident(k)}" for k in t["key_columns"])
                  + f" WHEN MATCHED AND t.{updated} IS DISTINCT FROM s.{updated} THEN UPDATE BY NAME"
                    " WHEN NOT MATCHED THEN INSERT BY NAME")[0][0]
    rows = count()
    return rows, f"{changed:,} rows added or changed, {rows:,} in all"


def import_all(run, columns, job, save):
    """Copy the job's tables in order, calling save(results) after each. Returns whether all were copied."""
    results, failed = [], False
    for i, t in enumerate(job["tables"]):
        result = {"unique_id": f"import.{job['schema']}.{t['lake_table']}", "status": "skipped", "message": None,
                  "execution_time": 0, "thread_id": None, "rows": None, "started_at": None, "completed_at": None}
        results.append(result)
        if failed:
            continue
        began, result["started_at"] = time.monotonic(), datetime.now(timezone.utc).isoformat()
        try:
            if i == 0:
                run(f"CREATE SCHEMA IF NOT EXISTS {ident('lake', job['schema'])}")
            result["rows"], result["message"] = copy_table(run, columns, job["connector"], job["schema"], t)
            result["status"] = "success"
        except Exception as e:
            failed = True
            result["status"], result["message"] = "error", str(e).strip() or type(e).__name__
        result["execution_time"] = time.monotonic() - began
        result["completed_at"] = datetime.now(timezone.utc).isoformat()
        print(f"{result['status']}  {t['source_schema']}.{t['source_table']} -> lake.{job['schema']}.{t['lake_table']}: "
              f"{result['message']}", flush=True)
        save(results)
    save(results)
    return not failed


def main():
    import adbc_driver_flightsql.dbapi as flightsql

    job = json.loads(Path(sys.argv[1]).read_text())
    out = Path("target", "run_results.json")
    out.parent.mkdir(exist_ok=True)

    def save(results):  # whole or not at all: the worker reads it even when this process was killed
        tmp = out.with_suffix(".tmp")
        tmp.write_text(json.dumps({"results": results}))
        tmp.replace(out)

    with flightsql.connect(os.environ["GATEWAY_URI"], autocommit=True, db_kwargs={
            "adbc.flight.sql.authorization_header": f"Bearer {os.environ['LIMNOS_TOKEN']}"}) as conn:
        def run(sql):
            with conn.cursor() as cur:
                cur.execute(sql)
                return cur.fetchall()

        def columns(sql):
            with conn.cursor() as cur:
                cur.execute(f"{sql} LIMIT 0")
                return {f.name: str(f.type) for f in cur.fetch_arrow_table().schema}

        ok = import_all(run, columns, job, save)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
