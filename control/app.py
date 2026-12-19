"""Control plane: admin panel, REST API, user and role store, and the run scheduler.

Every page answers JSON instead of HTML when the request sends `Accept: application/json`, and every
change is a POST with form fields, so the panel and the API are the same routes with the same checks.

Access to data: roles carry platform permissions and data grants (read or write, per lake schema or
table). Personal tokens let users connect SQL clients to the gateway, which reads the tokens, roles
and grants from these tables itself. Each project runs as its own service account, a user that
can't sign in, whose grants the worker checks before it starts a run.
"""
import hashlib
import hmac
import os
import secrets
import threading
import time
import traceback
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated

from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

import cron
from auth import (
    COOKIE, DUMMY_HASH, MUST_CHANGE, OIDC_GROUPS_CLAIM, OIDC_ISSUER, ROLES, hasher, need,
    oauth, sso_sign_in, start_session,
)
from db import DB, MIGRATE, SCHEMA, audit, connect, gateway_role, lock
from lake import lake_query
from routes import admin, connectors, projects, queries, roles, users
from routes.admin import fleet
from routes.projects import RUNS, add_service_account
from routes.queries import STATEMENT_LOG_DAYS
from web import done, page, templates, wants_json

env = os.environ


def setup():
    with connect() as conn, conn.transaction():
        # Concurrent CREATE ... IF NOT EXISTS can still collide, so control planes take turns. Workers of
        # earlier versions take the same lock around their own copy of the queue tables.
        lock(conn, "limnos.control")
        conn.execute(SCHEMA)
        for key, (label, perms) in ROLES.items():
            conn.execute("INSERT INTO control.roles VALUES (%s, %s, %s, true) ON CONFLICT (name) DO UPDATE "
                         "SET label = EXCLUDED.label, permissions = EXCLUDED.permissions, builtin = true",
                         [key, label, sorted(perms)])
        conn.execute(MIGRATE)
        gateway_role(conn)
        for p in conn.execute("SELECT id, name FROM control.projects WHERE service_user_id IS NULL").fetchall():
            add_service_account(conn, "system", p["id"], p["name"])  # projects from before service accounts
        if conn.execute("SELECT 1 FROM control.users WHERE kind = 'person' LIMIT 1").fetchone():
            return
        name = env.get("CONTROL_ADMIN_USER") or "admin"
        password = env.get("CONTROL_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        uid = conn.execute("INSERT INTO control.users (username, password_hash) VALUES (%s, %s) RETURNING id",
                           [name, hasher.hash(password)]).fetchone()["id"]
        conn.execute("INSERT INTO control.user_roles VALUES (%s, 'platform_admin')", [uid])
        audit(conn, "system", "user.create", name, roles=["platform_admin"])
    if not env.get("CONTROL_ADMIN_PASSWORD"):
        print(f"First platform admin: {name}, one-time password: {password} (change it at first sign-in)", flush=True)


def scheduler():
    """Queue a run for every schedule that is due. Safe with several control planes: rows are locked."""
    prune_at = 0  # when the statement log is next pruned
    while True:
        try:
            with connect() as conn:
                while True:
                    with conn.transaction():
                        due = conn.execute("SELECT id, project_id, cron FROM control.schedules "
                                           "WHERE next_run_at <= now() FOR UPDATE SKIP LOCKED").fetchall()
                        for s in due:
                            conn.execute("INSERT INTO control.runs (project_id, requested_by) VALUES (%s, %s)",
                                         [s["project_id"], f"schedule {s['id']}"])
                            # A schedule missed while the control plane was down fires once, then moves on.
                            conn.execute("UPDATE control.schedules SET next_run_at = %s WHERE id = %s",
                                         [cron.next_after(s["cron"], datetime.now(timezone.utc)), s["id"]])
                    # Expired sessions go, and with them their Queries page tokens.
                    conn.execute("DELETE FROM control.sessions WHERE expires_at < now()")
                    if time.monotonic() >= prune_at:
                        conn.execute("DELETE FROM control.statement_log WHERE at < now() - make_interval(days => %s)",
                                     [STATEMENT_LOG_DAYS])
                        conn.execute("DELETE FROM control.gateways WHERE seen_at < now() - interval '1 day'")
                        conn.execute("DELETE FROM control.query_kills WHERE at < now() - interval '1 hour'")
                        prune_at = time.monotonic() + 3600
                    time.sleep(10)
        except Exception:
            traceback.print_exc()
            time.sleep(10)


MAINTENANCE_HOURS = float(env.get("LAKE_MAINTENANCE_HOURS") or 24)  # 0: never
SNAPSHOT_DAYS = int(env.get("LAKE_SNAPSHOT_DAYS") or 7)
# DuckLake maintenance, in order. Files expired snapshots or merges leave go only once a day old, so a reader
# still on an older snapshot, or a write still adding files, keeps them.
MAINTENANCE = [
    ("merge_adjacent_files", "CALL ducklake_merge_adjacent_files('lake')"),
    ("expire_snapshots", "CALL ducklake_expire_snapshots('lake', older_than => now() - INTERVAL '{days} days')"),
    ("cleanup_old_files", "CALL ducklake_cleanup_old_files('lake', older_than => now() - INTERVAL '1 day')"),
    ("delete_orphaned_files", "CALL ducklake_delete_orphaned_files('lake', older_than => now() - INTERVAL '1 day')"),
]
MAINTENANCE_DUE = """
SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM control.runs WHERE status = 'running')
  AND EXISTS (SELECT 1 FROM control.runs WHERE status = 'success' AND finished_at > coalesce(
      (SELECT max(at) FROM control.audit_log WHERE action = 'lake.maintenance'), '-infinity'))
  AND coalesce((SELECT max(at) FROM control.audit_log WHERE action = 'lake.maintenance'), '-infinity')
      < now() - make_interval(secs => %s)
"""


def maintain():
    """Compact the lake and drop what old snapshots hold, once a dbt run has written since the last time and none
    is running, at most every MAINTENANCE_HOURS. One control plane at a time; the audit log records each pass."""
    while True:
        time.sleep(60)
        try:
            with connect() as conn, conn.transaction():
                if not conn.execute("SELECT pg_try_advisory_xact_lock(hashtext('limnos.maintenance')) AS ok").fetchone()["ok"]:
                    continue
                if not conn.execute(MAINTENANCE_DUE, [MAINTENANCE_HOURS * 3600]).fetchone():
                    continue
                started, failed = time.monotonic(), {}
                for step, sql in MAINTENANCE:
                    try:
                        lake_query(sql.format(days=SNAPSHOT_DAYS))
                    except Exception as e:  # a write that raced a merge fails it; the next pass tries again
                        failed[step] = str(e)[:500]
                audit(conn, "system", "lake.maintenance", "lake",
                      seconds=round(time.monotonic() - started, 1), **({"failed": failed} if failed else {}))
        except Exception:
            traceback.print_exc()


@asynccontextmanager
async def lifespan(_):
    setup()
    threading.Thread(target=scheduler, daemon=True).start()
    if MAINTENANCE_HOURS > 0:
        threading.Thread(target=maintain, daemon=True).start()
    yield


app = FastAPI(title="Limnos control plane", lifespan=lifespan, docs_url=None, redoc_url=None)
if OIDC_ISSUER:
    # Holds the sign-in's state and nonce between the redirect and the callback, in a signed cookie. The key
    # comes from the client secret, so every control plane replica accepts it.
    app.add_middleware(SessionMiddleware, session_cookie="limnos_sso", max_age=600, same_site="lax",
                       secret_key=hmac.new(env["OIDC_CLIENT_SECRET"].encode(), b"limnos sso state",
                                           hashlib.sha256).hexdigest())
app.include_router(users.router)
app.include_router(roles.router)
app.include_router(projects.router)
app.include_router(connectors.router)
app.include_router(queries.router)
app.include_router(admin.router)


# ---------- requests, responses and permissions ----------


@app.exception_handler(HTTPException)
def http_error(request: Request, exc: HTTPException):
    if wants_json(request):
        return JSONResponse({"detail": exc.detail}, exc.status_code)
    if exc.status_code == 401:
        return RedirectResponse("/login", 303)
    if exc.detail == MUST_CHANGE:
        return RedirectResponse("/password", 303)
    return templates.TemplateResponse(request, "error.html", {"error": exc.detail}, exc.status_code)


@app.get("/healthz")
def healthz():
    return {"ok": True}


# ---------- sign-in ----------

@app.get("/login")
def login_page(request: Request):
    return templates.TemplateResponse(request, "login.html", {"me": None})


@app.post("/login")
def login(request: Request, conn: DB, username: Annotated[str, Form()], password: Annotated[str, Form()]):
    user = conn.execute("SELECT id, password_hash, must_change_password FROM control.users "
                        "WHERE username = %s AND NOT disabled AND kind = 'person'", [username.strip().lower()]).fetchone()
    try:
        hasher.verify(user["password_hash"] if user else DUMMY_HASH, password)
        if not user:
            raise VerificationError()
    except (VerificationError, InvalidHashError):  # single sign-on accounts have no password hash
        if wants_json(request):
            raise HTTPException(401, "Wrong username or password")
        return templates.TemplateResponse(request, "login.html", {"me": None, "error": "Wrong username or password"}, 401)
    return start_session(request, conn, user["id"], user["must_change_password"])


@app.post("/logout")
def logout(request: Request, conn: DB):
    if token := request.cookies.get(COOKIE):
        conn.execute("DELETE FROM control.sessions WHERE token_hash = %s", [hashlib.sha256(token.encode()).digest()])
    resp = done(request, "/login", ok=True)
    resp.delete_cookie(COOKIE)
    return resp


@app.get("/login/sso")
async def sso_login(request: Request):
    if not OIDC_ISSUER:
        raise HTTPException(404, "Single sign-on is not set up")
    return await oauth.sso.authorize_redirect(request, str(request.url_for("sso_callback")))


@app.get("/login/sso/callback")
async def sso_callback(request: Request):
    if not OIDC_ISSUER:
        raise HTTPException(404, "Single sign-on is not set up")
    try:
        token = await oauth.sso.authorize_access_token(request)
        claims = token.get("userinfo") or {}
        # Some providers send groups only from the userinfo endpoint, to keep ID tokens small.
        if OIDC_GROUPS_CLAIM not in claims and (await oauth.sso.load_server_metadata()).get("userinfo_endpoint"):
            info = await oauth.sso.userinfo(token=token)
            if info.get("sub") != claims.get("sub"):  # OIDC Core 5.3.2: else the answer isn't about this person
                raise ValueError("the userinfo endpoint answered for another subject")
            claims = {**info, **claims}
    except Exception as e:  # a wrong state or nonce, a refused code, a bad ID token signature or userinfo answer
        raise HTTPException(400, f"Single sign-on failed: {e}")
    return await run_in_threadpool(sso_sign_in, request, claims)


# ---------- overview ----------


@app.get("/")
def overview(request: Request, conn: DB, user=need("view")):
    started = time.monotonic()
    try:
        quack = {"ok": True, "version": lake_query("SELECT version() AS v")[0]["v"],
                 "ms": round((time.monotonic() - started) * 1000)}
    except Exception as e:
        quack = {"ok": False, "error": str(e).splitlines()[0]}
    latest = conn.execute(
        "SELECT * FROM (SELECT DISTINCT ON (r.project_id) r.id, r.status, r.queued_at, r.finished_at, "
        "                      p.id AS project_id, p.name AS project "
        "               FROM control.runs r JOIN control.projects p ON p.id = r.project_id "
        "               ORDER BY r.project_id, r.id DESC) x "
        "ORDER BY status <> 'failed', project").fetchall()
    failed = conn.execute("SELECT count(*) AS n FROM control.runs WHERE status = 'failed' "
                          "AND finished_at > now() - interval '1 day'").fetchone()["n"]
    # Queries in each of the last 24 hours, this one included, oldest first: the user's own, or with platform.admin
    # everyone's, as in history().
    ago = {r["h"]: r["n"] for r in conn.execute(
        "SELECT extract(epoch FROM date_trunc('hour', now()) - date_trunc('hour', at))::int / 3600 AS h, count(*) AS n "
        "FROM control.statement_log WHERE at >= date_trunc('hour', now()) - interval '23 hours' AND (user_id = %s OR %s) "
        "GROUP BY 1", [user["id"], "platform.admin" in user["perms"]]).fetchall()}
    failed_projects = {r["project"] for r in latest if r["status"] == "failed"}
    attention = {
        "sources": conn.execute("SELECT id, name, check_error FROM control.connectors WHERE check_error IS NOT NULL "
                                "ORDER BY name").fetchall() if "connectors.manage" in user["perms"] else [],
        # Except those whose import project's latest run failed, by hand or on schedule: that run is listed already.
        "imports": [i for i in conn.execute(
            "SELECT i.lake_schema, i.source_schema, i.source_table, i.error, c.name AS connector, c.id AS connector_id "
            "FROM control.imports i JOIN control.connectors c ON c.name = i.connector WHERE i.error IS NOT NULL "
            "ORDER BY 5, 2, 3").fetchall() if connectors.sync_name(i["connector"], i["lake_schema"]) not in failed_projects]
        if "connectors.manage" in user["perms"] else [],
        "tokens": conn.execute("SELECT name, expires_at FROM control.api_tokens WHERE user_id = %s AND session_hash IS NULL "
                               "AND name NOT LIKE 'worker run %%' "
                               "AND expires_at > now() AND expires_at < now() + interval '7 days' ORDER BY expires_at",
                               [user["id"]]).fetchall()}
    recent = {
        "saved": conn.execute("SELECT id, name, saved_at FROM control.saved_queries WHERE user_id = %s "
                              "ORDER BY saved_at DESC LIMIT 5", [user["id"]]).fetchall(),
        "runs": conn.execute(RUNS + "WHERE r.requested_by = %s ORDER BY r.id DESC LIMIT 5", [user["username"]]).fetchall()}
    return page(request, "overview.html", user, quack=quack, latest=latest, failed_day=failed,
                queries_by_hour=[ago.get(h, 0) for h in range(23, -1, -1)], attention=attention, recent=recent,
                **fleet(conn, user))
