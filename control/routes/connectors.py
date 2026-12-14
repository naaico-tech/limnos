"""Connectors: the external systems the Quack servers mount as DuckDB catalogs, their checked options and
sealed secrets, and which of a source's tables to mount."""
import base64
import hashlib
import json
import os
import re
from typing import Annotated

import psycopg
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from starlette.concurrency import run_in_threadpool

from auth import need
from db import DB, audit, connect
from lake import lake_query, lake_tables, lit
from routes.queries import run_query, session_token
from web import bad, done, page

env = os.environ
router = APIRouter()


# ---------- connectors ----------
# Each connector names an external system to mount as a DuckDB catalog of the same name: a source is
# mounted read-only, a destination writable. Its options end up in ATTACH statements and connection
# strings, so each is checked against a strict pattern here. Its secrets are encrypted with CONNECTOR_KEY
# and never shown again. The name and type are fixed once made: grants will refer to the name.
RESERVED_CATALOGS = ("lake", "system", "temp", "memory", "main")
HOST = r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
HOST_PORT = HOST + r"(:[0-9]{1,5})?"
PORT = r"[0-9]{1,5}"
WORD = r"[A-Za-z0-9_][A-Za-z0-9_.$-]{0,62}"  # a database, user, schema or warehouse name
URL = r"https?://" + HOST_PORT + r"(/[A-Za-z0-9._~/-]*)?"
BUCKET = r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
PREFIX = r"((?!\.\.?/)[A-Za-z0-9_=.-]+/)*"  # folders, each ending in /; no . or ..
REGION = r"[a-z0-9-]{1,32}"
SECRET_MAX = 4096


def _opt(label, pattern, default="", required=True):
    return {"label": label, "pattern": pattern, "default": default, "required": required}


def _s3(prefix=""):
    return {f"{prefix}endpoint": _opt("S3 endpoint (host:port; empty for AWS)", HOST_PORT, required=False),
            f"{prefix}region": _opt("S3 region", REGION, "us-east-1"),
            f"{prefix}url_style": _opt("S3 URL style", "path|vhost", "vhost"),
            f"{prefix}use_ssl": _opt("S3 over TLS", "true|false", "true")}


def _db(port):
    return {"host": _opt("Host", HOST), "port": _opt("Port", PORT, port), "database": _opt("Database", WORD),
            "user": _opt("User", WORD)}


CONNECTOR_TYPES = {
    "postgres": {"label": "PostgreSQL", "options": {**_db("5432"), "schema": _opt("Only this schema", WORD, required=False)},
                 "secrets": {"password": "Password"}},
    "mysql": {"label": "MySQL", "options": _db("3306"), "secrets": {"password": "Password"}},
    "iceberg": {"label": "Iceberg REST catalog",
                "options": {"endpoint": _opt("Catalog URL", URL), "warehouse": _opt("Warehouse", WORD), **_s3("s3_")},
                "secrets": {"token": "Catalog bearer token", "s3_key_id": "S3 access key", "s3_secret": "S3 secret key"}},
    "s3": {"label": "S3 files",
           "options": {"bucket": _opt("Bucket", BUCKET), "prefix": _opt("Folder", PREFIX, required=False), **_s3()},
           "secrets": {"key_id": "S3 access key", "secret": "S3 secret key"}},
}


def connector_box():
    """The cipher for connector secrets, keyed by CONNECTOR_KEY (any random string of 32 or more characters),
    or None when it is unset: connectors can then be saved only without secrets."""
    key = env.get("CONNECTOR_KEY", "")
    if key and len(key) < 32:
        raise SystemExit("CONNECTOR_KEY must be at least 32 characters")
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest())) if key else None


CONNECTOR_BOX = connector_box()


async def form_fields(request: Request):
    """Every text field of a form, for routes whose fields depend on what was chosen (a connector's type)."""
    return {k: v for k, v in (await request.form()).items() if isinstance(v, str)}


Fields = Annotated[dict, Depends(form_fields)]


def connector_fields(fields, ctype):
    """A connector's options and the secrets given, from form fields named <type>.<key>, checked."""
    spec = CONNECTOR_TYPES[ctype]
    options = {}
    for key, o in spec["options"].items():
        value = fields.get(f"{ctype}.{key}", "").strip() or o["default"]
        if not value:
            if o["required"]:
                bad(f"{spec['label']}: {o['label']} is required")
            continue
        if not re.fullmatch(o["pattern"], value) or (o["pattern"] == PORT and not 0 < int(value) < 65536):
            bad(f"{spec['label']}: {o['label']} is not valid")
        options[key] = value
    given = {k: fields[f"{ctype}.{k}"] for k in spec["secrets"] if fields.get(f"{ctype}.{k}")}
    if any(len(v) > SECRET_MAX for v in given.values()):
        bad("A secret is too long")
    return options, given


def seal(secret):
    if CONNECTOR_BOX is None:
        bad("Set CONNECTOR_KEY on the control plane to store connector secrets")
    return CONNECTOR_BOX.encrypt(json.dumps(secret).encode())


def connector_or_404(conn, cid):
    c = conn.execute("SELECT id, name, type, role, options, enabled FROM control.connectors WHERE id = %s",
                     [cid]).fetchone()
    if not c:
        raise HTTPException(404, "No such connector")
    return c


@router.get("/connectors")
def connectors(request: Request, conn: DB, user=need("connectors.manage")):
    return connectors_page(request, conn, user)


@router.get("/connectors/new")
def new_connector(request: Request, user=need("connectors.manage")):
    return page(request, "connector_form.html", user, editing=None, types=CONNECTOR_TYPES, key_set=CONNECTOR_BOX is not None)


@router.get("/connectors/{cid}")
def connector(request: Request, conn: DB, cid: int, user=need("connectors.manage")):
    return page(request, "connector_form.html", user, editing=connector_or_404(conn, cid), types=CONNECTOR_TYPES,
                key_set=CONNECTOR_BOX is not None)


def connectors_page(request, conn, user):
    rows = conn.execute("SELECT id, name, type, role, options, tables, secret IS NOT NULL AS has_secret, enabled, created_at, "
                        "updated_at FROM control.connectors ORDER BY name").fetchall()
    return page(request, "connectors.html", user, connectors=rows, types=CONNECTOR_TYPES, key_set=CONNECTOR_BOX is not None)


@router.post("/connectors")
def create_connector(request: Request, conn: DB, fields: Fields, user=need("connectors.manage")):
    name, ctype, role = (fields.get(k, "").strip() for k in ("name", "type", "role"))
    # Not starting with _: DuckLake's own catalog database is attached as __ducklake_metadata_lake.
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", name) or name in RESERVED_CATALOGS:
        bad("The name must be lowercase letters, digits and underscores, starting with a letter, and not "
            + ", ".join(RESERVED_CATALOGS))
    if ctype not in CONNECTOR_TYPES:
        bad("Choose a connector type: " + ", ".join(CONNECTOR_TYPES))
    if role not in ("source", "destination"):
        bad("Choose source or destination")
    options, given = connector_fields(fields, ctype)
    with conn.transaction():
        if conn.execute("SELECT 1 FROM control.connectors WHERE name = %s", [name]).fetchone():
            raise HTTPException(409, "A connector with that name exists")
        cid = conn.execute("INSERT INTO control.connectors (name, type, role, options, secret) "
                           "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                           [name, ctype, role, Jsonb(options), seal(given) if given else None]).fetchone()["id"]
        audit(conn, user["username"], "connector.create", name, type=ctype, role=role, options=options,
              secrets=sorted(given))
    return done(request, "/connectors", id=cid)


@router.post("/connectors/{cid}")
def update_connector(request: Request, conn: DB, cid: int, fields: Fields, user=need("connectors.manage")):
    """Change a connector's role, options and enabled state. Secret fields left empty keep their stored value."""
    role = fields.get("role", "").strip()
    if role not in ("source", "destination"):
        bad("Choose source or destination")
    with conn.transaction():
        c = conn.execute("SELECT name, type, secret, enabled FROM control.connectors WHERE id = %s FOR UPDATE",
                         [cid]).fetchone()
        if not c:
            raise HTTPException(404, "No such connector")
        options, given = connector_fields(fields, c["type"])
        enabled = fields["enabled"] in ("true", "on") if "enabled" in fields else c["enabled"]
        secret = c["secret"]
        if given:
            old = {}
            if secret and CONNECTOR_BOX:
                try:
                    old = json.loads(CONNECTOR_BOX.decrypt(secret))
                except InvalidToken:
                    pass  # sealed under another CONNECTOR_KEY: what is given now replaces it
            secret = seal({**old, **given})
        conn.execute("UPDATE control.connectors SET role = %s, options = %s, secret = %s, enabled = %s, "
                     "updated_at = now() WHERE id = %s", [role, Jsonb(options), secret, enabled, cid])
        audit(conn, user["username"], "connector.update", c["name"], role=role, options=options, enabled=enabled,
              secrets=sorted(given))
    return done(request, "/connectors", ok=True)


# What a login may read, as the Quack servers mount it (quack/server.py LIST_TABLES), with what helps pick.
BROWSE = """
SELECT n.nspname AS schema, c.relname AS name,
       CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' WHEN 'f' THEN 'foreign table'
                      ELSE 'table' END AS kind,
       CASE WHEN c.relkind IN ('r', 'm') AND c.reltuples >= 0 THEN c.reltuples::bigint END AS rows,
       (SELECT json_agg(json_build_object('name', a.attname, 'type', format_type(a.atttypid, a.atttypmod),
                                          'key', coalesce(a.attnum = ANY (i.indkey), false)) ORDER BY a.attnum)
        FROM pg_attribute a LEFT JOIN pg_index i ON i.indrelid = c.oid AND i.indisprimary
        WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS columns
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition
  AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%%'
  AND has_table_privilege(c.oid, 'SELECT') AND (%(schema)s::text IS NULL OR n.nspname = %(schema)s)
ORDER BY 1, 2 LIMIT %(limit)s
"""
BROWSE_LIMIT = 5000


def browse_source(c, secret):
    """List what a PostgreSQL connector's login can read, connecting from here with that login, read-only and
    briefly. The password never leaves the server; an error names the host at most."""
    o = c["options"]
    with psycopg.connect(host=o["host"], port=o["port"], dbname=o["database"], user=o["user"],
                         password=secret.get("password") or None, connect_timeout=5, autocommit=True,
                         options="-c default_transaction_read_only=on -c statement_timeout=15000",
                         application_name="limnos-browse", row_factory=dict_row) as pg:
        return pg.execute(BROWSE, {"schema": o.get("schema"), "limit": BROWSE_LIMIT + 1}).fetchall()


@router.get("/connectors/{cid}/tables")
def connector_tables(request: Request, conn: DB, cid: int, user=need("connectors.manage")):
    """Browse a PostgreSQL source and pick the tables to mount. Records when it was checked and what went wrong."""
    c = conn.execute("SELECT id, name, type, role, options, secret, tables FROM control.connectors WHERE id = %s",
                     [cid]).fetchone()
    if not c:
        raise HTTPException(404, "No such connector")
    if c["type"] != "postgres" or c["role"] != "source":
        bad("Only PostgreSQL sources can be browsed")
    tables, error = [], None
    try:
        secret = json.loads(CONNECTOR_BOX.decrypt(c["secret"])) if c["secret"] and CONNECTOR_BOX else {}
        tables = browse_source(c, secret)
    except InvalidToken:
        error = "Its secret was saved under another CONNECTOR_KEY: enter the password again"
    except psycopg.Error as e:
        error = (str(e).strip().splitlines() or [type(e).__name__])[0]
    conn.execute("UPDATE control.connectors SET checked_at = now(), check_error = %s WHERE id = %s", [error, cid])
    picked = {tuple(t) for t in c["tables"]} if c["tables"] is not None else None
    imported = {(r["source_schema"], r["source_table"]): r for r in conn.execute(
        "SELECT source_schema, source_table, lake_schema, lake_table, rows, error, imported_at FROM control.imports "
        "WHERE connector = %s", [c["name"]]).fetchall()}
    for t in tables:
        t["key"] = json.dumps([t["schema"], t["name"]])
        t["picked"] = picked is None or (t["schema"], t["name"]) in picked
        t["imported"] = imported.get((t["schema"], t["name"]))
    gone = sorted(picked - {(t["schema"], t["name"]) for t in tables}) if picked and not error else []
    return page(request, "connector_tables.html", user, connector={k: c[k] for k in ("id", "name", "options")},
                tables=tables[:BROWSE_LIMIT], more=len(tables) > BROWSE_LIMIT, all=picked is None, gone=gone,
                error=error, lake_schema="src_" + c["name"])


@router.post("/connectors/{cid}/tables")
async def pick_tables(request: Request, cid: int, user=need("connectors.manage")):
    """Mount every table the login can read (mode=all), or only the tables ticked (each a JSON [schema, table])."""
    form = await request.form()
    tables = None if form.get("mode") == "all" else ticked(form)
    return await run_in_threadpool(save_tables, request, cid, tables, user)


def ticked(form):
    """The tables ticked on the Tables page, each a JSON [schema, table], checked, sorted and each once."""
    tables = []
    for v in form.getlist("table"):
        try:
            t = json.loads(v)
        except (TypeError, ValueError):
            bad("A picked table is not valid")
        if not (isinstance(t, list) and len(t) == 2 and all(isinstance(x, str) and 0 < len(x) <= 63 for x in t)):
            bad("A picked table is not valid")
        tables.append(t)
    if len(tables) > BROWSE_LIMIT:
        bad(f"Pick at most {BROWSE_LIMIT} tables, or mount them all")
    return sorted(map(list, {tuple(t) for t in tables}))


def save_tables(request, cid, tables, user):
    with connect() as conn, conn.transaction():
        c = conn.execute("UPDATE control.connectors SET tables = %s, updated_at = now() WHERE id = %s "
                         "AND type = 'postgres' AND role = 'source' RETURNING name",
                         [None if tables is None else Jsonb(tables), cid]).fetchone()
        if not c:
            raise HTTPException(404, "No such PostgreSQL source")
        audit(conn, user["username"], "connector.tables", c["name"],
              tables="all" if tables is None else [".".join(t) for t in tables])
    return done(request, f"/connectors/{cid}/tables", ok=True)


def quoted(*parts):
    return ".".join('"' + p.replace('"', '""') + '"' for p in parts)


def lake_name(schema, table):
    """A source table's name in the lake: its own, prefixed with its schema unless that is public."""
    return table if schema == "public" else f"{schema}_{table}"


@router.post("/connectors/{cid}/import")
async def import_tables(request: Request, cid: int, user=need("connectors.manage")):
    """Copy the ticked tables of a source into one lake schema (src_<source> unless another is given)."""
    form = await request.form()
    return await run_in_threadpool(run_import, request, cid, ticked(form), (form.get("schema") or "").strip(), user)


def run_import(request, cid, tables, schema, user):
    """Each table is one CREATE OR REPLACE TABLE … AS, sent through the coordinator as the signed-in user, so their
    grants and the statement log apply as for any query. A failure stops at that table; the ones before it stay.
    An import replaces only lake tables it made itself, as control.imports records them."""
    # shortcut: runs inside the request, so the browser waits for the whole copy; move it to a run for big tables.
    if not tables:
        bad("Tick at least one table to import")
    with connect() as conn:
        c = conn.execute("SELECT name, type, role, tables FROM control.connectors WHERE id = %s", [cid]).fetchone()
        if not c:
            raise HTTPException(404, "No such connector")
        if c["type"] != "postgres" or c["role"] != "source":
            bad("Only PostgreSQL sources can be imported")
        schema = schema or "src_" + c["name"]
        if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", schema):
            bad("The lake schema must be lowercase letters, digits and underscores")
        if c["tables"] is not None and (unmounted := [t for t in tables if t not in c["tables"]]):
            bad("Mount these first, by ticking them and saving: " + ", ".join(".".join(t) for t in unmounted))
        targets = [(s, t, lake_name(s, t)) for s, t in tables]
        if len({n.lower() for *_, n in targets}) < len(targets):
            bad("Two of these tables would get the same name in the lake")
        made = {r["lake_table"].lower(): r for r in conn.execute(
            "SELECT connector, source_schema, source_table, lake_table FROM control.imports WHERE lake_schema = %s",
            [schema]).fetchall()}
        try:
            existing = {r["table_name"].lower() for r in lake_tables() if r["schema_name"].lower() == schema}
        except Exception as e:
            raise HTTPException(502, "Could not read the lake: " + str(e).splitlines()[0])
        for s, t, n in targets:
            m = made.get(n.lower())
            if (m and (m["connector"], m["source_schema"], m["source_table"]) != (c["name"], s, t)) or \
                    (not m and n.lower() in existing):
                raise HTTPException(409, f"lake.{schema}.{n} exists and wasn't imported from {c['name']}.{s}.{t}, "
                                         "so it won't be replaced: give another lake schema")
        not_mounted(c["name"], tables)
        token = session_token(conn, request, user)
        try:
            run_query(token, f"CREATE SCHEMA IF NOT EXISTS {quoted('lake', schema)}")
        except Exception as e:
            bad(f"Could not create lake.{schema}: " + str(e).splitlines()[0])
        results = []
        for s, t, n in targets:
            target = quoted("lake", schema, n)
            try:
                run_query(token, f"CREATE OR REPLACE TABLE {target} AS SELECT * FROM {quoted(c['name'], s, t)}")
                rows, error = run_query(token, f"SELECT count(*) FROM {target}")[1][0][0], None
            except Exception as e:
                rows, error = None, (str(e).strip().splitlines() or [type(e).__name__])[0]
            # A failed run keeps the last good row count and time: CREATE OR REPLACE left that copy in place.
            conn.execute("INSERT INTO control.imports (connector, source_schema, source_table, lake_schema, lake_table, "
                         "rows, error, imported_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                         "ON CONFLICT (lake_schema, lake_table) DO UPDATE SET error = EXCLUDED.error, "
                         "imported_by = EXCLUDED.imported_by, rows = coalesce(EXCLUDED.rows, control.imports.rows), "
                         "imported_at = CASE WHEN EXCLUDED.error IS NULL THEN now() ELSE control.imports.imported_at END",
                         [c["name"], s, t, schema, n, rows, error, user["username"]])
            results.append({"source": f"{s}.{t}", "lake": f"lake.{schema}.{n}", "rows": rows, "error": error})
            if error:
                break
        audit(conn, user["username"], "connector.import", c["name"], schema=schema,
              tables=[r["lake"] for r in results if not r["error"]], failed=[r["lake"] for r in results if r["error"]])
    return done(request, f"/connectors/{cid}/tables", results=results)


def not_mounted(name, tables):
    """Refuse an import whose tables the Quack servers don't serve yet, saying why from their mount state (a source
    added after they started waits for their restart) rather than leaving each table to fail with "does not exist"."""
    try:
        # shortcut: one Quack server answers for all, as on the Catalog page.
        views = {(r["schema_name"], r["view_name"]) for r in lake_query(
            f"SELECT schema_name, view_name FROM duckdb_views() WHERE database_name = {lit(name)}")}
        missing = [t for t in tables if tuple(t) not in views]
        mount = missing and next(iter(lake_query(
            f"SELECT state, error FROM memory.main.connector_mounts WHERE name = {lit(name)}")), None)
    except Exception as e:
        raise HTTPException(502, "Could not read the lake: " + str(e).splitlines()[0])
    if not missing:
        return
    state, error = (mount["state"], mount["error"]) if mount else (None, None)
    if state == "restart needed":
        bad(f"{name} isn't mounted until the Quack servers restart ({error}): restart them, then import")
    if state == "disabled":
        bad(f"{name} is disabled: enable it, then import")
    if state == "error":
        bad(f"{name} can't be mounted: {error}")
    bad("Not mounted yet: " + ", ".join(".".join(t) for t in missing) +
        ". The Quack servers pick up sources and ticked tables within 30 seconds: try again shortly")


@router.post("/connectors/{cid}/delete")
def delete_connector(request: Request, conn: DB, cid: int, user=need("connectors.manage")):
    with conn.transaction():
        c = conn.execute("DELETE FROM control.connectors WHERE id = %s RETURNING name", [cid]).fetchone()
        if not c:
            raise HTTPException(404, "No such connector")
        audit(conn, user["username"], "connector.delete", c["name"])
    return done(request, "/connectors", ok=True)
