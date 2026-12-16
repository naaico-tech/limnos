"""Projects, dbt ones and scheduled imports: their pages, webhooks, schedules and project tokens, and the runs
the workers make of them, with each run's log, artifacts, lineage and timeline."""
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

import cron
from auth import issue_token, need, own_project, sees_project
from db import DB, audit, connect
from lake import manifest_graph, s3
from web import bad, done, page, wants_json

router = APIRouter()


# ---------- projects and schedules ----------

def safe_url(url):
    """The Git URL without any password in it, for showing on pages."""
    parts = urlsplit(url)
    return parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1]).geturl() if "@" in parts.netloc else url


def add_service_account(conn, actor, pid, project, kind="dbt"):
    """Create project pid's service account: a user that can't sign in or hold tokens, and has no roles yet."""
    name = f"{kind}-project-{pid}"
    uid = conn.execute("INSERT INTO control.users (username, password_hash, must_change_password, kind) "
                       "VALUES (%s, '!', false, 'service') RETURNING id", [name]).fetchone()["id"]
    conn.execute("UPDATE control.projects SET service_user_id = %s WHERE id = %s", [uid, pid])
    audit(conn, actor, "service_account.create", name, project=project)
    return uid, name


def project_or_404(conn, pid):
    p = conn.execute("SELECT id, name FROM control.projects WHERE id = %s", [pid]).fetchone()
    if not p:
        raise HTTPException(404, "No such project")
    return p


@router.get("/projects")
def projects(request: Request, conn: DB, user=need("view")):
    return projects_page(request, conn, user)


@router.get("/projects/new")
def new_project(request: Request, user=need("projects.manage")):
    return page(request, "project_new.html", user)


@router.get("/schedules/new")
def new_schedule(request: Request, conn: DB, user=need("projects.manage")):
    return page(request, "schedule_new.html", user,
                projects=conn.execute("SELECT id, name FROM control.projects ORDER BY name").fetchall())


PROJECTS = ("SELECT p.id, p.name, p.kind, p.git_url, p.git_ref, p.target_schema, p.created_at, p.service_user_id, "
            "       u.username AS service_account, p.webhook_secret IS NOT NULL AS webhook, "
            "       (SELECT row_to_json(r) FROM (SELECT id, status, queued_at FROM control.runs "
            "        WHERE project_id = p.id ORDER BY id DESC LIMIT 1) r) AS last_run "
            "FROM control.projects p LEFT JOIN control.users u ON u.id = p.service_user_id ")


def projects_page(request, conn, user):
    rows = conn.execute(PROJECTS + "ORDER BY p.name").fetchall()
    for r in rows:
        r["git_url"] = safe_url(r["git_url"])
    schedules = conn.execute("SELECT s.id, s.project_id, p.name AS project, s.cron, s.next_run_at "
                             "FROM control.schedules s JOIN control.projects p ON p.id = s.project_id "
                             "ORDER BY p.name, s.id").fetchall()
    return page(request, "projects.html", user, projects=rows, schedules=schedules)


MATRIX_RUNS = 12


def run_matrix(runs):
    """Each model, seed, snapshot and test of the project by its last runs, oldest first, so one that fails now and
    then shows as a row with red in it. A cell is the node's status in that run, or None where the run didn't have it."""
    runs = runs[::-1]
    rows = {}
    for i, r in enumerate(runs):
        for x in r["results"] or []:
            rows.setdefault(x["unique_id"], [None] * len(runs))[i] = x["status"]
    kind = {"model": 0, "seed": 1, "snapshot": 2, "test": 3}
    order = sorted(rows, key=lambda uid: (kind.get(uid.split(".")[0], 4), uid.split(".")[-1]))
    return {"runs": [{"id": r["id"], "status": r["status"]} for r in runs],
            "rows": [{"uid": uid, "name": uid.split(".")[-1], "kind": uid.split(".")[0], "cells": rows[uid]} for uid in order]}


PROJECT_TABS = ("runs", "tables", "schedule", "lineage", "settings", "tokens")


@router.get("/projects/{pid:int}")
def project(request: Request, conn: DB, pid: int, tab: str = "runs", user=need("view", token=True)):
    own_project(user, pid)
    return project_page(request, conn, user, pid, tab)


def project_page(request, conn, user, pid, tab="runs", webhook=None, new_token=None):
    if tab not in PROJECT_TABS:
        raise HTTPException(404, "No such tab")
    if tab == "tokens" and "users.manage" not in user["perms"]:
        raise HTTPException(403, "CI tokens need the permission to manage users")
    p = conn.execute(PROJECTS + "WHERE p.id = %s", [pid]).fetchone()
    if not p:
        raise HTTPException(404, "No such project")
    p["git_url"] = safe_url(p["git_url"])
    data = {"tab": tab, "webhook": webhook, "new_token": new_token, "visible": sees_project(conn, user, p["target_schema"])}
    if tab == "runs":
        data["runs"] = conn.execute(RUNS + "WHERE r.project_id = %s ORDER BY r.id DESC LIMIT 50", [pid]).fetchall()
        data["matrix"] = run_matrix(conn.execute(
            "SELECT id, status, results FROM control.runs WHERE project_id = %s AND results IS NOT NULL "
            "ORDER BY id DESC LIMIT %s", [pid, MATRIX_RUNS]).fetchall())
    elif tab == "tables":  # what an import copies
        data["imports"] = conn.execute("SELECT connector, source_schema, source_table, lake_table, updated_column, rows, "
                                       "error, imported_at, reload FROM control.imports WHERE project_id = %s "
                                       "ORDER BY source_schema, source_table", [pid]).fetchall()
    elif tab == "schedule":
        data["schedules"] = conn.execute("SELECT id, cron, next_run_at FROM control.schedules WHERE project_id = %s "
                                         "ORDER BY id", [pid]).fetchall()
    elif tab == "lineage" and data["visible"]:  # the manifest shows the project's SQL, as on a run page
        last = conn.execute("SELECT id, results, artifact_prefix FROM control.runs WHERE project_id = %s "
                            "AND 'manifest.json' = ANY(artifacts) ORDER BY id DESC LIMIT 1", [pid]).fetchone()
        data["lineage_run"], data["lineage"], data["lineage_error"] = last and last["id"], None, None
        if last:
            try:
                data["lineage"] = lineage(manifest_graph(last["artifact_prefix"]), last["results"])
            except (OSError, ValueError, KeyError) as e:
                data["lineage_error"] = str(e).splitlines()[0] if str(e) else type(e).__name__
    elif tab == "tokens":
        data["tokens"] = conn.execute("SELECT id, name, hint, created_at, expires_at, expires_at <= now() AS expired, "
                                      "last_used_at FROM control.api_tokens WHERE user_id = %s ORDER BY id DESC",
                                      [p["service_user_id"]]).fetchall()
    return page(request, "project.html", user, project=p, **data)


@router.post("/projects")
def create_project(request: Request, conn: DB, name: Annotated[str, Form()], git_url: Annotated[str, Form()],
                   target_schema: Annotated[str, Form()], git_ref: Annotated[str, Form()] = "main",
                   user=need("projects.manage")):
    name, git_url, git_ref, target_schema = name.strip(), git_url.strip(), git_ref.strip() or "main", target_schema.strip()
    if not name:
        bad("Give the project a name")
    # Network transports only: no local paths or git's command-running transports.
    if not re.match(r"(https?|git|ssh)://|[\w.-]+@[\w.-]+:", git_url):
        bad("The Git URL must start with https://, http://, git://, ssh:// or user@host:")
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", target_schema):
        bad("The target schema must be lowercase letters, digits and underscores")
    with conn.transaction():
        if conn.execute("SELECT 1 FROM control.projects WHERE name = %s", [name]).fetchone():
            raise HTTPException(409, "A project with that name exists")
        pid = conn.execute("INSERT INTO control.projects (name, git_url, git_ref, target_schema) "
                           "VALUES (%s, %s, %s, %s) RETURNING id", [name, git_url, git_ref, target_schema]).fetchone()["id"]
        audit(conn, user["username"], "project.create", name, git_url=safe_url(git_url), git_ref=git_ref,
              target_schema=target_schema)
        sid, sname = add_service_account(conn, user["username"], pid, name)
    return done(request, f"/projects/{pid}", id=pid, service_account={"id": sid, "username": sname})


@router.post("/projects/{pid}/run")
def run_now(request: Request, conn: DB, pid: int, full: Annotated[bool, Form()] = False,
            user=need("runs.trigger", token=True)):
    """Queue a run. full makes an import copy each of its tables whole again, rather than only changed rows."""
    own_project(user, pid)
    p = project_or_404(conn, pid)
    with conn.transaction():
        if full:
            conn.execute("UPDATE control.imports SET reload = true WHERE project_id = %s", [pid])
        rid = conn.execute("INSERT INTO control.runs (project_id, requested_by) VALUES (%s, %s) RETURNING id",
                           [pid, user["username"]]).fetchone()["id"]
        audit(conn, user["username"], "run.queue", p["name"], run=rid, **({"full": True} if full else {}))
    return done(request, f"/runs/{rid}", id=rid)


@router.post("/projects/{pid}/webhook-secret")
def new_webhook_secret(request: Request, conn: DB, pid: int, user=need("projects.manage")):
    """Make (or replace) the project's webhook secret. It is shown once; a new one replaces it."""
    p = project_or_404(conn, pid)
    secret = secrets.token_urlsafe(32)
    with conn.transaction():
        conn.execute("UPDATE control.projects SET webhook_secret = %s WHERE id = %s", [secret, pid])
        audit(conn, user["username"], "project.webhook_secret", p["name"])
    hook = {"project": p["name"], "url": str(request.url_for("webhook", pid=pid)), "secret": secret}
    if wants_json(request):
        return JSONResponse(hook)
    return project_page(request, conn, user, pid, "settings", webhook=hook)


WEBHOOK_MAX_BYTES = 25 * 1024 * 1024  # GitHub's own limit on a webhook payload


@router.post("/projects/{pid}/webhook")
async def webhook(request: Request, pid: int):
    """Queue a run when someone pushes to the project's branch. GitHub signs the body with the project's
    secret (X-Hub-Signature-256); GitLab sends the secret itself (X-Gitlab-Token). No session: the secret
    is the credential. Answers are always JSON, for the Git host's delivery log."""
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > WEBHOOK_MAX_BYTES:
            return JSONResponse({"detail": "The payload is too large"}, 413)
    return await run_in_threadpool(handle_push, request.headers, pid, bytes(body))


def handle_push(headers, pid, body):
    with connect() as conn:
        p = conn.execute("SELECT name, git_ref, webhook_secret FROM control.projects WHERE id = %s", [pid]).fetchone()
        secret = (p and p["webhook_secret"] or "").encode()
        if "x-gitlab-token" in headers:
            given, want = headers["x-gitlab-token"].encode(), secret
        else:
            given = headers.get("x-hub-signature-256", "").encode()
            want = b"sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest().encode()
        # An unknown project, one without a secret and a wrong signature all get the same answer.
        if not secret or not hmac.compare_digest(given, want):
            return JSONResponse({"detail": "Wrong or missing webhook signature"}, 401)
        event = headers.get("x-github-event") or headers.get("x-gitlab-event", "")
        if event == "ping":
            return JSONResponse({"queued": False, "detail": "pong"})
        if event not in ("push", "Push Hook"):
            return JSONResponse({"queued": False, "detail": f"Ignored: a {event or 'unnamed'} event, not a push"})
        try:
            push = json.loads(body)
            ref, commit = str(push["ref"]), str(push.get("after") or "")
        except (ValueError, TypeError, KeyError):
            return JSONResponse({"detail": "Send the push payload as application/json"}, 400)
        if ref not in (f"refs/heads/{p['git_ref']}", p["git_ref"]):
            return JSONResponse({"queued": False, "detail": f"Ignored: a push to {ref}, the project builds {p['git_ref']}"})
        if commit and not commit.strip("0"):
            return JSONResponse({"queued": False, "detail": "Ignored: the branch was deleted"})
        delivery = headers.get("x-github-delivery") or headers.get("x-gitlab-event-uuid") or commit
        if not delivery:
            return JSONResponse({"detail": "The push has no delivery id or commit"}, 400)
        with conn.transaction():
            if not conn.execute("INSERT INTO control.webhook_deliveries (project_id, delivery) VALUES (%s, %s) "
                                "ON CONFLICT DO NOTHING RETURNING 1", [pid, delivery]).fetchone():
                return JSONResponse({"queued": False, "detail": "Already received this delivery"})
            rid = conn.execute("INSERT INTO control.runs (project_id, requested_by) VALUES (%s, %s) RETURNING id",
                               [pid, f"push {commit[:12]}".strip()]).fetchone()["id"]
            conn.execute("UPDATE control.webhook_deliveries SET run_id = %s WHERE project_id = %s AND delivery = %s",
                         [rid, pid, delivery])
            audit(conn, "webhook", "run.queue", p["name"], run=rid, ref=ref, commit=commit, delivery=delivery)
        return JSONResponse({"queued": True, "id": rid}, 202)


@router.post("/schedules")
def create_schedule(request: Request, conn: DB, project_id: Annotated[int, Form()],
                    cron_expr: Annotated[str, Form(alias="cron")], user=need("projects.manage")):
    p = project_or_404(conn, project_id)
    cron_expr = " ".join(cron_expr.split())
    try:
        next_run = cron.next_after(cron_expr, datetime.now(timezone.utc))
    except ValueError as e:
        bad(f"Schedule: {e}")
    with conn.transaction():
        sid = conn.execute("INSERT INTO control.schedules (project_id, cron, next_run_at) VALUES (%s, %s, %s) "
                           "RETURNING id", [project_id, cron_expr, next_run]).fetchone()["id"]
        audit(conn, user["username"], "schedule.create", p["name"], schedule=sid, cron=cron_expr)
    return done(request, f"/projects/{project_id}?tab=schedule", id=sid, next_run_at=next_run)


@router.post("/schedules/{sid}/delete")
def delete_schedule(request: Request, conn: DB, sid: int, user=need("projects.manage")):
    with conn.transaction():
        s = conn.execute("DELETE FROM control.schedules s USING control.projects p WHERE s.id = %s "
                         "AND p.id = s.project_id RETURNING p.id, p.name, s.cron", [sid]).fetchone()
        if not s:
            raise HTTPException(404, "No such schedule")
        audit(conn, user["username"], "schedule.delete", s["name"], schedule=sid, cron=s["cron"])
    return done(request, f"/projects/{s['id']}?tab=schedule", ok=True)


@router.post("/projects/{pid}/tokens")
def create_project_token(request: Request, conn: DB, pid: int, name: Annotated[str, Form()],
                         expires_minutes: Annotated[int | None, Form()] = None, user=need("users.manage")):
    """A token for the project's service account, for CI: it can do what the account's roles allow, on this
    project only in the control plane. Only those who manage users may make one, since they set its roles."""
    p = conn.execute("SELECT p.service_user_id, u.username FROM control.projects p "
                     "JOIN control.users u ON u.id = p.service_user_id WHERE p.id = %s", [pid]).fetchone()
    if not p:
        raise HTTPException(404, "No such project")
    new = issue_token(conn, user["username"], p["service_user_id"], p["username"], name, expires_minutes)
    if wants_json(request):
        return JSONResponse(jsonable_encoder({**new, "username": p["username"]}))
    return project_page(request, conn, user, pid, "tokens", new_token=new)


# ---------- runs ----------

RUNS = ("SELECT r.id, r.status, r.queued_at, r.started_at, r.finished_at, r.worker, r.requested_by, r.retry_of, "
        "       p.id AS project_id, p.name AS project, p.kind FROM control.runs r JOIN control.projects p ON p.id = r.project_id ")


@router.get("/runs")
def runs(request: Request, conn: DB, user=need("view")):
    return page(request, "runs.html", user, runs=conn.execute(RUNS + "ORDER BY r.id DESC LIMIT 200").fetchall())


@router.get("/runs/{rid}")
def run(request: Request, conn: DB, rid: int, user=need("view", token=True)):
    row = conn.execute(RUNS.replace("r.retry_of,", "r.retry_of, r.log, r.results, r.artifacts, r.artifact_prefix, "
                                    "p.target_schema,") + "WHERE r.id = %s", [rid]).fetchone()
    if not row:
        raise HTTPException(404, "No such run")
    own_project(user, row["project_id"])
    row["visible"] = sees_project(conn, user, row["target_schema"])
    if not row["visible"]:
        row["log"] = row["artifacts"] = None
    graph, graph_error = None, None
    if "manifest.json" in (row["artifacts"] or []):  # the manifest shows the project's SQL, so only to those who see it
        try:
            graph = lineage(manifest_graph(row["artifact_prefix"]), row["results"])
        except (OSError, ValueError, KeyError) as e:
            graph_error = str(e).splitlines()[0] if str(e) else type(e).__name__
    del row["artifact_prefix"]
    return page(request, "run.html", user, run=row, timeline=timeline(row["results"]), lineage=graph,
                lineage_error=graph_error)


def lineage(graph, results):
    """The cached layout, with each box coloured by how the node and its tests did in this run. None when empty."""
    if not graph["boxes"]:
        return None
    status = {r["unique_id"]: r["status"] for r in results or []}
    return {**graph, "boxes": [{**b, "status": status.get(b["uid"], b["kind"] if b["kind"] == "source" else "not run"),
                                "failed_tests": [t for t in b["tests"] if status.get(t) in ("fail", "error")]}
                               for b in graph["boxes"]]}


def timeline(results):
    """Each node's start and length as a share of the run, in start order, for the run page's timeline.
    None for runs whose results have no timings (from before the worker kept them, or ephemeral and skipped nodes)."""
    spans = []
    for r in results or []:
        try:
            start, end = (datetime.fromisoformat(r[k]) for k in ("started_at", "completed_at"))
        except (KeyError, TypeError, ValueError):
            continue
        spans.append((start, end, r))
    if not spans:
        return None
    first, last = min(s for s, _, _ in spans), max(e for _, e, _ in spans)
    total = max((last - first).total_seconds(), 1e-3)
    return {"seconds": total, "nodes": [
        {**r, "left": (s - first).total_seconds() / total * 100, "width": max((e - s).total_seconds() / total * 100, .3),
         "offset": (s - first).total_seconds()} for s, e, r in sorted(spans, key=lambda x: x[0])]}


@router.get("/runs/{rid}/artifacts/{name}")
def artifact(conn: DB, rid: int, name: str, user=need("view", token=True)):
    """Serve one of the run's files from object storage: manifest.json, run_results.json or run.log."""
    row = conn.execute("SELECT r.artifact_prefix, r.artifacts, r.project_id, p.target_schema FROM control.runs r "
                       "JOIN control.projects p ON p.id = r.project_id WHERE r.id = %s", [rid]).fetchone()
    if not row:
        raise HTTPException(404, "No such run")
    own_project(user, row["project_id"])
    if not sees_project(conn, user, row["target_schema"]):
        raise HTTPException(403, f"Run logs and artifacts need a read grant on the project's schema {row['target_schema']}")
    if name not in (row["artifacts"] or []):  # only names the worker recorded, so no other key can be asked for
        raise HTTPException(404, "No such artifact")
    try:
        stream = s3().open_input_stream(row["artifact_prefix"].removeprefix("s3://") + name)
    except OSError as e:
        raise HTTPException(502, f"Cannot read the artifact from object storage: {str(e).splitlines()[0]}")

    def chunks():
        with stream:
            while data := stream.read(1 << 20):
                yield data
    return StreamingResponse(chunks(), media_type="application/json" if name.endswith(".json") else "text/plain; charset=utf-8",
                             headers={"Content-Disposition": f'inline; filename="run-{rid}-{name}"',
                                      "X-Content-Type-Options": "nosniff"})


@router.post("/runs/{rid}/retry")
def retry(request: Request, conn: DB, rid: int, user=need("runs.trigger")):
    with conn.transaction():
        old = conn.execute(RUNS + "WHERE r.id = %s", [rid]).fetchone()
        if not old:
            raise HTTPException(404, "No such run")
        if old["status"] != "failed":
            bad("Only failed runs can be retried")
        new = conn.execute("INSERT INTO control.runs (project_id, requested_by, retry_of) VALUES (%s, %s, %s) "
                           "RETURNING id", [old["project_id"], user["username"], rid]).fetchone()["id"]
        audit(conn, user["username"], "run.retry", old["project"], run=new, retry_of=rid)
    return done(request, f"/runs/{new}", id=new)
