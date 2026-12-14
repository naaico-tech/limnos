"""The lake as the control plane reads it: SQL through the gateway, like any client, and the object store
under it."""
import functools
import json
import os
from urllib.parse import quote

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


LINEAGE_KINDS = ("model", "seed", "snapshot", "source")
NODE_W, NODE_H, COL_GAP, ROW_GAP = 190, 30, 70, 12  # lineage boxes and the space between them, in pixels


@functools.lru_cache(maxsize=32)
def manifest_graph(prefix):
    """The run's models, seeds, snapshots and sources from its manifest.json, laid out left to right: each column one
    step further from the sources than the furthest thing it depends on. A run's artifacts never change, so it's cached."""
    with s3().open_input_stream(prefix.removeprefix("s3://") + "manifest.json") as f:
        manifest = json.loads(f.read())
    every = {**manifest["nodes"], **manifest.get("sources", {})}
    nodes = {uid: n for uid, n in every.items() if n.get("resource_type") in LINEAGE_KINDS}
    parents = {uid: [p for p in (n.get("depends_on") or {}).get("nodes", []) if p in nodes] for uid, n in nodes.items()}
    tested = {}  # node -> the tests on it, so a failed test can mark what it tests
    for uid, n in every.items():
        if n.get("resource_type") == "test":
            for p in (n.get("depends_on") or {}).get("nodes", []):
                tested.setdefault(p, []).append(uid)
    rank = {}

    def depth(uid, seen=()):
        if uid not in rank:
            rank[uid] = 1 + max((depth(p, seen + (uid,)) for p in parents[uid] if p not in seen), default=-1)
        return rank[uid]
    columns = {}
    for uid in sorted(nodes):
        columns.setdefault(depth(uid), []).append(uid)
    row = {}
    for c in sorted(columns):  # within a column, sit each node near the average row of what it depends on
        columns[c].sort(key=lambda u: (sum(row[p] for p in parents[u]) / len(parents[u]) if parents[u] else -1, u))
        row.update((u, i) for i, u in enumerate(columns[c]))
    at = {u: (rank[u] * (NODE_W + COL_GAP), row[u] * (NODE_H + ROW_GAP)) for u in nodes}
    boxes = []
    for uid, n in nodes.items():
        kind = n["resource_type"]
        name = f"{n['source_name']}.{n['name']}" if kind == "source" else n["name"]
        table = (n.get("config") or {}).get("materialized") != "ephemeral" and n.get("database") == "lake"  # views have pages too
        boxes.append({"uid": uid, "kind": kind, "x": at[uid][0], "y": at[uid][1], "tests": tested.get(uid, []),
                      "parents": parents[uid], "name": name,
                      "relation": f"{n['schema']}.{n.get('identifier') or n.get('alias') or n['name']}".lower()
                                  if n.get("database") == "lake" else None,  # what it builds in the lake, view or table
                      "label": name if len(name) <= 22 else name[:21] + "…",  # what fits in a box at 12px mono
                      "href": f"/data/lake/{quote(n['schema'], safe='')}/{quote(n.get('identifier') or n.get('alias') or n['name'], safe='')}"
                              if table else None})
    # shortcut: an edge that skips a column runs straight behind boxes in between; route around them if that misleads
    edges = [f"M{at[p][0] + NODE_W} {at[p][1] + NODE_H / 2} C{at[p][0] + NODE_W + COL_GAP / 2} {at[p][1] + NODE_H / 2} "
             f"{at[u][0] - COL_GAP / 2} {at[u][1] + NODE_H / 2} {at[u][0]} {at[u][1] + NODE_H / 2}"
             for u in nodes for p in parents[u]]
    return {"width": max(x for x, _ in at.values()) + NODE_W if at else 0,
            "height": max(y for _, y in at.values()) + NODE_H if at else 0, "boxes": boxes, "edges": edges}
