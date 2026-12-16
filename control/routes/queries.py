"""Reading data: the Data page's tree of the lake and the sources, the Queries page that runs SQL as the
signed-in user, and the lake and catalog endpoints."""
import base64
import hashlib
import hmac
import io
import math
import os
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

import adbc_driver_flightsql.dbapi as flightsql
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from pyarrow import csv as pacsv

from auth import COOKIE, need, sees_project, sha
from db import DB, audit
from lake import lake_query, lake_tables, lit, manifest_graph
from web import bad, done, page

env = os.environ
router = APIRouter()


# ---------- data sources, as the Data page lists them ----------

def sources_for(conn, user):
    """The data sources outside the lake, for finding what exists and whom to ask for access. Everyone sees each
    source's name, state and the roles that may read it; only those who may read it, or manage connectors, see its
    tables and columns. Where it connects to and how is never shown here."""
    sources = conn.execute(
        "SELECT c.id, c.name, c.type, c.enabled, c.tables IS NOT NULL AS picked, c.checked_at, c.check_error, c.updated_at, "
        "coalesce(array_agg(g.role ORDER BY g.role) FILTER (WHERE g.role IS NOT NULL), '{}') AS roles "
        "FROM control.connectors c LEFT JOIN control.connector_grants g ON g.connector = c.name "
        "WHERE c.role = 'source' GROUP BY c.id ORDER BY c.name").fetchall()
    readable = {r["connector"] for r in conn.execute(
        "SELECT DISTINCT g.connector FROM control.user_roles ur JOIN control.connector_grants g ON g.role = ur.role "
        "WHERE ur.user_id = %s", [user["id"]]).fetchall()}
    sees_all = bool(user["perms"] & {"connectors.manage", "platform.admin"})
    for s in sources:
        s["readable"] = sees_all or s["name"] in readable
    error, mounts, columns = None, {}, {}
    shown = [s["name"] for s in sources if s["readable"] and s["type"] == "postgres"]
    try:
        # shortcut: one Quack server answers for all; they refresh from the same rows, so differ for a moment at most.
        mounts = {m["name"]: m for m in lake_query("SELECT * FROM memory.main.connector_mounts")}
        if shown:
            for r in lake_query("SELECT database_name AS c, schema_name AS s, table_name AS t, column_name, data_type "
                                "FROM duckdb_columns() WHERE database_name IN (" + ", ".join(map(lit, shown)) + ") "
                                "ORDER BY 1, 2, 3, column_index"):
                columns.setdefault(r["c"], {}).setdefault((r["s"], r["t"]), []).append(r)
    except Exception as e:
        error = str(e).splitlines()[0]
    manage = "connectors.manage" in user["perms"]
    in_lake = {(r["connector"], r["source_schema"], r["source_table"]): f'{r["lake_schema"]}.{r["lake_table"]}'
               for r in conn.execute("SELECT connector, source_schema, source_table, lake_schema, lake_table "
                                     "FROM control.imports WHERE rows IS NOT NULL").fetchall()}
    for s in sources:
        s["mount"] = mounts.get(s["name"])
        s["tables"] = [{"schema": k[0], "name": k[1], "columns": v, "in_lake": in_lake.get((s["name"], *k))}
                       for k, v in columns.get(s["name"], {}).items()]
        if not manage:  # errors can name the host and login
            del s["checked_at"], s["check_error"]
            if s["mount"]:
                s["mount"] = {**s["mount"], "error": None}
    return {"sources": sources, "error": error if manage else error and "unavailable", "manage": manage}


# ---------- the lake, read through the gateway ----------


@router.get("/lake")
def lake():
    return RedirectResponse("/data/lake", 307)  # the Data page replaced Lake; old links and bookmarks still land


@router.get("/lake/{schema}/{table}")
def lake_table(schema: str, table: str):
    return RedirectResponse(f"/data/lake/{quote(schema, safe='')}/{quote(table, safe='')}?tab=history", 307)


@router.get("/catalog")
def catalog():
    return RedirectResponse("/data", 307)


# ---------- Data: the lake and the sources as one catalog → schema → table tree ----------

def lake_grants(conn, user):
    """What the user may read in the lake, as the coordinator decides it: None for everything (a platform admin skips
    grant checks there too), else (schema, table) pairs in lower case, with table None for a whole schema."""
    if "platform.admin" in user["perms"]:
        return None
    return {(r["s"], r["t"]) for r in conn.execute(
        "SELECT DISTINCT lower(g.schema_name) AS s, lower(g.table_name) AS t FROM control.user_roles ur "
        "JOIN control.data_grants g ON g.role = ur.role WHERE ur.user_id = %s", [user["id"]]).fetchall()}


def may_read(grants, schema, table):
    return grants is None or (schema.lower(), None) in grants or (schema.lower(), table.lower()) in grants


def explorer(conn, user):
    """The tree: every lake table and view by name, as the Lake page listed them; columns only of what the user may
    read; and the sources as sources_for() shows them. Also a flat list of every column shown, for ⌘K."""
    try:
        tables, lake_error = lake_tables(), None
    except Exception as e:
        tables, lake_error = [], str(e).splitlines()[0]
    grants, lake_columns = lake_grants(conn, user), {}
    for t in tables:
        t["readable"] = may_read(grants, t["schema_name"], t["table_name"])
    if any(t["readable"] for t in tables):
        try:
            # shortcut: reads every lake column and drops the unreadable ones here; filter in SQL if lakes grow large
            for c in lake_query("SELECT schema_name AS s, table_name AS t, column_name, data_type FROM duckdb_columns() "
                                "WHERE database_name = 'lake' ORDER BY 1, 2, column_index"):
                if may_read(grants, c["s"], c["t"]):
                    lake_columns.setdefault((c["s"], c["t"]), []).append(c)
        except Exception as e:
            lake_error = str(e).splitlines()[0]
    for t in tables:
        t["columns"] = lake_columns.get((t["schema_name"], t["table_name"]), [])
    found = sources_for(conn, user)
    schemas = {}
    for t in tables:
        schemas.setdefault(t["schema_name"], []).append(t)
    columns = [{"catalog": "lake", "schema": t["schema_name"], "table": t["table_name"], "column": c["column_name"],
                "type": c["data_type"]} for t in tables for c in t["columns"]]
    columns += [{"catalog": s["name"], "schema": t["schema"], "table": t["name"], "column": c["column_name"],
                 "type": c["data_type"]} for s in found["sources"] for t in s["tables"] for c in t["columns"]]
    return {"tables": tables, "schemas": schemas, "lake_error": lake_error, "columns": columns, **found}


@router.get("/data")
def data(request: Request, conn: DB, user=need("view")):
    return page(request, "data.html", user, current=None, **explorer(conn, user))


@router.get("/data/{catalog}")
def data_catalog(request: Request, conn: DB, catalog: str, user=need("view")):
    tree = explorer(conn, user)
    if catalog != "lake" and catalog not in {s["name"] for s in tree["sources"]}:
        raise HTTPException(404, "No such catalog")
    return page(request, "data.html", user, current=catalog, **tree)


TABLE_TABS = ("columns", "preview", "history", "permissions", "lineage")
PREVIEW_ROWS = 100


@router.get("/data/{catalog}/{schema}/{table}")
def data_table(request: Request, conn: DB, catalog: str, schema: str, table: str, user=need("view")):
    """One table or view, in tabs. Preview runs as the signed-in user, so it shows what their grants allow and no more;
    lineage comes from the manifest of the latest run that built it, for those who may see that run's artifacts."""
    tree = explorer(conn, user)
    source = None
    if catalog == "lake":
        found = next((t for t in tree["tables"] if (t["schema_name"], t["table_name"]) == (schema, table)), None)
        if not found:
            raise HTTPException(404, "No such table in the lake")
        kind, readable, columns = found["kind"], found["readable"], found["columns"]
    else:
        source = next((s for s in tree["sources"] if s["name"] == catalog), None)
        found = source and next((t for t in source["tables"] if (t["schema"], t["name"]) == (schema, table)), None)
        if not found:  # a source's tables show only to those who may read it, so unknown and unreadable look alike
            raise HTTPException(404, "No such table in this source, or you can't read it")
        kind, readable, columns = "table", True, found["columns"]
    tab = request.query_params.get("tab")
    tab = tab if tab in TABLE_TABS else "columns"
    out = {"catalog": catalog, "schema": schema, "table": table, "kind": kind, "readable": readable, "columns": columns,
           "tab": tab, "snapshots": [], "error": None, "preview": None, "preview_error": None, "lineage": None,
           "lineage_error": None, "imported": None}
    if catalog == "lake" and readable:
        out["imported"] = conn.execute(
            "SELECT connector, source_schema, source_table, rows, error, imported_by, imported_at, updated_column, project_id "
            "FROM control.imports "
            "WHERE lake_schema = %s AND lower(lake_table) = lower(%s)", [schema, table]).fetchone()
    if catalog == "lake" and kind == "table":
        try:
            # A snapshot's changes name the table as schema.table when it is created and by its DuckLake
            # table id afterwards; the id comes from the catalog's metadata tables.
            out["snapshots"] = lake_query(f"""
                WITH t AS (
                    SELECT t.table_id::VARCHAR AS id
                    FROM __ducklake_metadata_lake.ducklake_table t
                    JOIN __ducklake_metadata_lake.ducklake_schema s ON s.schema_id = t.schema_id AND s.end_snapshot IS NULL
                    WHERE s.schema_name = {lit(schema)} AND t.table_name = {lit(table)} AND t.end_snapshot IS NULL)
                SELECT snapshot_id, snapshot_time, changes FROM lake.snapshots()
                WHERE list_has_any(flatten(map_values(changes)), [{lit(f'{schema}.{table}')}, (SELECT id FROM t)])
                ORDER BY snapshot_id DESC""")
        except Exception as e:
            out["error"] = str(e).splitlines()[0]
        for s in out["snapshots"]:
            s["changes"] = dict(s["changes"])
    if catalog == "lake":
        out["grants"] = conn.execute(
            "SELECT role, table_name, privilege FROM control.data_grants WHERE lower(schema_name) = lower(%s) "
            "AND (table_name IS NULL OR lower(table_name) = lower(%s)) ORDER BY role, table_name NULLS FIRST",
            [schema, table]).fetchall()
    else:
        out["grants"] = [{"role": r, "table_name": None, "privilege": "read"} for r in source["roles"]]
    if tab == "preview":
        if "sql.run" not in user["perms"]:
            out["preview_error"] = "Previewing runs SQL as you, which needs a role with Run SQL."
        else:
            name = ".".join('"' + p.replace('"', '""') + '"' for p in (catalog, schema, table))
            try:
                cols, rows, _ = run_query(session_token(conn, request, user), f"SELECT * FROM {name} LIMIT {PREVIEW_ROWS}")
                out["preview"] = {"columns": cols, "rows": rows}
            except Exception as e:
                out["preview_error"] = str(e).splitlines()[0]
    if tab == "lineage" and catalog == "lake":
        out["lineage"], out["lineage_error"] = table_lineage(conn, user, schema, table)
    return page(request, "data_table.html", user, **out, **{k: tree[k] for k in ("schemas", "sources", "manage")})


def table_lineage(conn, user, schema, table):
    """What the table is built from and what is built from it, from the manifest of the latest finished run, of any
    project whose run artifacts the user may see, that built it. (None, None) when no such run built it."""
    relation = f"{schema}.{table}".lower()
    for r in conn.execute("SELECT DISTINCT ON (r.project_id) r.id, r.project_id, r.artifact_prefix, r.finished_at, "
                          "p.name AS project, p.target_schema FROM control.runs r JOIN control.projects p ON p.id = r.project_id "
                          "WHERE r.status IN ('success', 'failed') AND 'manifest.json' = ANY (r.artifacts) "
                          "ORDER BY r.project_id, r.id DESC").fetchall():
        if user["kind"] == "service" and user["project_id"] != r["project_id"]:
            continue
        if not sees_project(conn, user, r["target_schema"]):
            continue
        try:
            graph = manifest_graph(r["artifact_prefix"])
        except (OSError, ValueError, KeyError) as e:
            return None, f"run #{r['id']}: " + (str(e).splitlines()[0] if str(e) else type(e).__name__)
        boxes = {b["uid"]: b for b in graph["boxes"]}
        me = next((b for b in graph["boxes"] if b["relation"] == relation), None)
        if me:
            return {"run": r["id"], "project": r["project"], "finished_at": r["finished_at"], "node": me["name"],
                    "upstream": [boxes[p] for p in me["parents"]],
                    "downstream": [b for b in graph["boxes"] if me["uid"] in b["parents"]]}, None
    return None, None


# ---------- the Queries page: SQL as the signed-in user ----------

QUERY_ROWS = 1000  # rows the page shows; the rest of a result is never fetched


def session_token(conn, request, user):
    """The signed-in session's own personal token for the gateway, so the user's grants apply exactly as for a
    SQL client and never the break-glass token. It is derived from the session cookie, so it is never stored,
    and its row is tied to the session: sign-out, expiry or disabling the user removes it."""
    cookie = request.cookies[COOKIE]
    token = "dh_" + base64.urlsafe_b64encode(
        hmac.new(cookie.encode(), b"limnos queries page", hashlib.sha256).digest()).decode().rstrip("=")
    name = "Queries page, signed-in session"
    with conn.transaction():
        if conn.execute("INSERT INTO control.api_tokens (user_id, name, token_hash, hint, session_hash, expires_at) "
                        "SELECT %s, %s, %s, %s, token_hash, expires_at FROM control.sessions WHERE token_hash = %s "
                        "ON CONFLICT (token_hash) DO NOTHING RETURNING id",
                        [user["id"], name, sha(token), token[:7], sha(cookie)]).fetchone():
            audit(conn, user["username"], "token.create", user["username"], name=name)
    return token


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


STATEMENT_LOG_DAYS = int(env.get("STATEMENT_LOG_DAYS") or 30)
HISTORY_ROWS = 100


OUTCOMES = {"ok": "NOT refused AND error IS NULL", "failed": "NOT refused AND error IS NOT NULL", "refused": "refused"}


def history(conn, user, by="", outcome="", worker=""):
    """The latest statements the gateways logged: the user's own, or with platform.admin everyone's, narrowed to
    one user (by), outcome or worker when given."""
    where, args = ["(user_id = %s OR %s)"], [user["id"], "platform.admin" in user["perms"]]
    if by:
        where.append("username = %s"), args.append(by)
    if outcome in OUTCOMES:
        where.append(OUTCOMES[outcome])
    if worker:
        where.append("quack = %s"), args.append(worker)
    return conn.execute("SELECT id, at, username, token_id, sql, rows, duration_ms, refused, error, quack "
                        f"FROM control.statement_log WHERE {' AND '.join(where)} ORDER BY at DESC, id DESC LIMIT %s",
                        args + [HISTORY_ROWS]).fetchall()


def browse(token):
    """The tables and columns the user may read, for the Queries page's side panel. SHOW ALL TABLES answers from the
    gateway's catalog of what the caller's grants allow, so this shows no more than any SQL client would see."""
    with flightsql.connect(env["GATEWAY_URI"], autocommit=True, db_kwargs={
            "adbc.flight.sql.authorization_header": f"Bearer {token}"}) as c, c.cursor() as cur:
        cur.execute("SHOW ALL TABLES")
        rows = cur.fetch_arrow_table().to_pylist()
    return [{"name": f"{t['database']}.{t['schema']}.{t['name']}", "columns": list(zip(t["column_names"], t["column_types"]))}
            for t in sorted(rows, key=lambda t: (t["database"], t["schema"], t["name"]))]


def queries_page(request, conn, user, sql="", result=None, error=None, notice=None):
    f = {k: request.query_params.get(k, "") for k in ("user", "outcome", "worker")}
    try:
        tables, tables_error = browse(session_token(conn, request, user)), None
    except Exception as e:
        tables, tables_error = [], str(e).splitlines()[0]
    saved = conn.execute("SELECT id, name, sql, saved_at FROM control.saved_queries WHERE user_id = %s ORDER BY name",
                         [user["id"]]).fetchall()
    return page(request, "queries.html", user, sql=sql, result=result, error=error, notice=notice, max_rows=QUERY_ROWS,
                tables=tables, tables_error=tables_error, saved=saved,
                history=history(conn, user, f["user"], f["outcome"], f["worker"]), filters=f,
                workers=[r["quack"] for r in conn.execute(
                    "SELECT DISTINCT quack FROM control.statement_log WHERE quack IS NOT NULL AND (user_id = %s OR %s) "
                    "AND at > now() - interval '1 day' ORDER BY 1", [user["id"], "platform.admin" in user["perms"]]).fetchall()],
                everyone="platform.admin" in user["perms"], keep_days=STATEMENT_LOG_DAYS)


@router.get("/queries")
def queries(request: Request, conn: DB, saved: int | None = None, sql: str = "", user=need("sql.run")):
    """With ?saved=<id>, one of the user's saved statements is put in the editor; with ?sql=, that text (not run)."""
    row = saved and conn.execute("SELECT sql FROM control.saved_queries WHERE id = %s AND user_id = %s",
                                 [saved, user["id"]]).fetchone()
    if saved and not row:
        raise HTTPException(404, "No such saved query")
    return queries_page(request, conn, user, sql=row["sql"] if row else sql[:10000])


@router.post("/queries")
def run_sql(request: Request, conn: DB, sql: Annotated[str, Form()], user=need("sql.run")):
    if not sql.strip():
        bad("Write a query to run")
    result = error = None
    try:
        columns, rows, truncated = run_query(session_token(conn, request, user), sql)
        result = {"columns": columns, "rows": rows, "truncated": truncated}
    except Exception as e:
        error = str(e).splitlines()[0]
    return queries_page(request, conn, user, sql=sql, result=result, error=error)


@router.post("/queries/run")
def run_sql_only(request: Request, conn: DB, sql: Annotated[str, Form()], user=need("sql.run")):
    """The Queries page's editor runs through here: the result alone, as JSON, without the rest of the page."""
    if not sql.strip():
        bad("Write a query to run")
    try:
        columns, rows, truncated = run_query(session_token(conn, request, user), sql)
        return JSONResponse(jsonable_encoder({"result": {"columns": columns, "rows": rows, "truncated": truncated}, "error": None}))
    except Exception as e:
        return JSONResponse({"result": None, "error": str(e).splitlines()[0]})


@router.post("/queries/cancel")
def cancel_sql(request: Request, conn: DB, sql: Annotated[str, Form()], user=need("sql.run")):
    """Cancel the user's own running statements with exactly this SQL, as Kill does on Compute. A coordinator reports
    what runs every two seconds, so for a moment after it starts a statement isn't found yet: the page asks again.
    shortcut: the same SQL running twice for the same user, from here and a client, is cancelled in both."""
    live = conn.execute("SELECT g.gateway, q->>'id' AS id FROM control.gateways g, jsonb_array_elements(g.queries) q "
                        "WHERE g.seen_at > now() - interval '10 seconds' AND (q->>'user_id')::bigint = %s AND q->>'sql' = %s",
                        [user["id"], sql[:4000]]).fetchall()
    if not live:
        raise HTTPException(404, "Not running, or not reported by its coordinator yet")
    for q in live:
        conn.execute("INSERT INTO control.query_kills (gateway, query_id, requested_by) VALUES (%s, %s, %s) "
                     "ON CONFLICT DO NOTHING", [q["gateway"], q["id"], user["username"]])
    audit(conn, user["username"], "query.kill", user["username"], sql=sql[:300])
    return JSONResponse({"cancelled": len(live)})


@router.get("/queries/{qid}")
def query_detail(request: Request, conn: DB, qid: int, user=need("sql.run")):
    """One statement from the log, whole: the user's own, or with platform.admin anyone's."""
    row = conn.execute("SELECT l.id, l.at, l.username, l.token_id, t.name AS token, l.sql, l.rows, l.duration_ms, l.refused, "
                       "l.error, l.quack FROM control.statement_log l LEFT JOIN control.api_tokens t ON t.id = l.token_id "
                       "WHERE l.id = %s AND (l.user_id = %s OR %s)",
                       [qid, user["id"], "platform.admin" in user["perms"]]).fetchone()
    if not row:
        raise HTTPException(404, "No such query in your history")
    return page(request, "query.html", user, query=row)


CODEMIRROR = (Path(__file__).parent.parent / "templates" / "vendor" / "codemirror-5.65.21.js").read_bytes()


@router.get("/vendor/codemirror-5.65.21.js")
def codemirror():
    """The SQL editor's library, about 490 KB: served once and cached for good, as its name changes with its version,
    rather than inlined like DataTables into every Queries page."""
    return Response(CODEMIRROR, media_type="text/javascript; charset=utf-8",
                    headers={"Cache-Control": "public, max-age=31536000, immutable", "X-Content-Type-Options": "nosniff"})


@router.post("/queries/csv")
def download_csv(request: Request, conn: DB, sql: Annotated[str, Form()], user=need("sql.run")):
    """The whole result as CSV, streamed batch by batch, so it has no row limit and isn't held in memory."""
    if not sql.strip():
        bad("Write a query to run")
    c = flightsql.connect(env["GATEWAY_URI"], autocommit=True, db_kwargs={
        "adbc.flight.sql.authorization_header": f"Bearer {session_token(conn, request, user)}"})
    try:
        cur = c.cursor()
        cur.execute(sql)
        reader = cur.fetch_record_batch()
    except Exception as e:
        c.close()
        return queries_page(request, conn, user, sql=sql, error=str(e).splitlines()[0])

    def chunks():
        # cur has to stay referenced until this generator finishes. Starlette
        # iterates it only after the endpoint returns, and the connection tracks
        # cursors in a weak set, so an unreferenced cursor is collected and
        # Cursor.__del__ closes the Arrow reader before the first batch.
        buf = io.BytesIO()
        try:
            w = pacsv.CSVWriter(buf, reader.schema)  # writes the header now
            for batch in reader:
                w.write_batch(batch)
                yield buf.getvalue()
                buf.seek(0), buf.truncate()
            yield buf.getvalue()
        finally:
            try:
                cur.close()
            finally:
                c.close()
    return StreamingResponse(chunks(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="query.csv"'})


@router.post("/queries/saved")
def save_query(request: Request, conn: DB, sql: Annotated[str, Form()], name: Annotated[str, Form()],
               user=need("sql.run")):
    """Save the editor's statement under a name; the same name again replaces it."""
    name = name.strip()
    if not sql.strip() or not 1 <= len(name) <= 100:
        bad("Give the query and a name of 1 to 100 characters")
    conn.execute("INSERT INTO control.saved_queries (user_id, name, sql) VALUES (%s, %s, %s) ON CONFLICT (user_id, name) "
                 "DO UPDATE SET sql = excluded.sql, saved_at = now()", [user["id"], name, sql])
    return queries_page(request, conn, user, sql=sql, notice=f"Saved as “{name}”.")


@router.post("/queries/saved/{sid}/delete")
def delete_saved_query(request: Request, conn: DB, sid: int, user=need("sql.run")):
    if not conn.execute("DELETE FROM control.saved_queries WHERE id = %s AND user_id = %s RETURNING id",
                        [sid, user["id"]]).fetchone():
        raise HTTPException(404, "No such saved query")
    return done(request, "/queries", ok=True)
