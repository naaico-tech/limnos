"""The lake as the control plane reads it: SQL through the gateway, like any client, and the object store
under it."""
import functools
import math
import os

import adbc_driver_flightsql.dbapi as flightsql
from pyarrow import fs as pafs

env = os.environ


def lake_query(sql):
    """Run a statement through the gateway, like any SQL client, and return its rows as dicts."""
    with flightsql.connect(env["GATEWAY_URI"], autocommit=True, db_kwargs={
            "adbc.flight.sql.authorization_header": f"Bearer {env['GATEWAY_TOKEN']}"}) as c, c.cursor() as cur:
        cur.execute(sql)
        return cur.fetch_arrow_table().to_pylist()


@functools.cache
def s3():
    """The object store holding the lake bucket. Plain HTTP, like the worker's and the Quack servers' S3 secret."""
    return pafs.S3FileSystem(access_key=env["S3_ACCESS_KEY"], secret_key=env["S3_SECRET_KEY"],
                             endpoint_override=env["S3_ENDPOINT"], scheme="http", region="us-east-1")


def lit(value):
    """Quote a value as a SQL string literal (the gateway has no bound parameters yet)."""
    return "'" + value.replace("'", "''") + "'"


def lake_tables():
    return lake_query("SELECT schema_name, table_name, 'table' AS kind, estimated_size FROM duckdb_tables() "
                      "WHERE database_name = 'lake' UNION ALL "
                      "SELECT schema_name, view_name, 'view', NULL FROM duckdb_views() "
                      "WHERE database_name = 'lake' AND NOT internal ORDER BY 1, 2")


QUERY_ROWS = 1000  # rows the page shows; the rest of a result is never fetched


def shown(value):
    """A result value as the page and JSON can show it."""
    if value is None or isinstance(value, (bool, int, str)) or isinstance(value, float) and math.isfinite(value):
        return value
    return str(value)


def run_query(token, sql):
    """Run sql through the gateway with token. Returns (column names, up to QUERY_ROWS rows, whether there were more)."""
    with flightsql.connect(env["GATEWAY_URI"], autocommit=True, db_kwargs={
            "adbc.flight.sql.authorization_header": f"Bearer {token}"}) as c, c.cursor() as cur:
        cur.execute(sql)
        reader, rows = cur.fetch_record_batch(), []
        for batch in reader:
            rows.extend(zip(*(col.to_pylist() for col in batch.columns)))
            if len(rows) > QUERY_ROWS:
                break
        return reader.schema.names, [[shown(v) for v in r] for r in rows[:QUERY_ROWS]], len(rows) > QUERY_ROWS
