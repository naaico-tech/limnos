"""Running the platform: the audit log, the live workers (Quack servers, gateways and dbt workers) and their
queries, the read-only settings page, and how to connect a SQL client."""
import os
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request
from pyarrow import fs as pafs

from auth import OIDC_GROUPS_CLAIM, OIDC_ISSUER, OIDC_ROLE_MAP, need
from db import DB, audit
from lake import lake_query, lit, s3
from web import done, page

env = os.environ
router = APIRouter()


# ---------- the audit log ----------


AUDIT_FILTERS = ("actor", "action", "target")


@router.get("/audit")
def audit_log(request: Request, conn: DB, user=need("audit.view")):
    """The latest 500 entries, filtered by who, what (an action or its kind, as "user") and target, each exactly."""
    f = {k: request.query_params.get(k, "").strip() for k in AUDIT_FILTERS}
    where = ["actor = %(actor)s"] * bool(f["actor"]) + ["target = %(target)s"] * bool(f["target"])
    if f["action"]:
        where.append("(action = %(action)s OR action LIKE %(kind)s)")
    rows = conn.execute("SELECT at, actor, action, target, detail FROM control.audit_log "
                        f"{'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY id DESC LIMIT 500",
                        {**f, "kind": f["action"].replace("%", "").replace("_", r"\_") + ".%"}).fetchall()
    links = audit_links(conn, user)
    for r in rows:
        r["href"] = links(r["action"], r["target"])
    actions = [a["action"] for a in conn.execute("SELECT DISTINCT action FROM control.audit_log ORDER BY 1").fetchall()]
    return page(request, "audit.html", user, entries=rows, filters=f, actions=actions,
                kinds=sorted({a.split(".")[0] for a in actions}))


def audit_links(conn, user):
    """Where an entry's target has a page: users, roles and projects by name, for those who may open those pages."""
    pages = {}
    if "users.manage" in user["perms"]:
        pages["user"] = {r["username"]: f"/users/{r['id']}" for r in conn.execute("SELECT id, username FROM control.users")}
        pages["role"] = {r["name"]: f"/roles/{r['name']}" for r in conn.execute("SELECT name FROM control.roles")}
    if "view" in user["perms"]:
        pages["project"] = {r["name"]: f"/projects/{r['id']}" for r in conn.execute("SELECT id, name FROM control.projects")}
    kinds = {"user": "user", "invite": "user", "token": "user", "service_account": "user",
             "role": "role", "grant": "role", "project": "project", "run": "project", "schedule": "project"}
    return lambda action, target: pages.get(kinds.get(action.split(".")[0]), {}).get(target)


# ---------- workers: what runs SQL and dbt, live ----------

# dbt workers that reported in the last ten minutes, each with the run it is on. A worker touches its seen_at
# while it waits for a run and the run's heartbeat_at during one.
DBT_WORKERS = """
SELECT w.worker, w.versions, w.started_at, greatest(w.seen_at, r.heartbeat_at) AS seen_at,
       coalesce(greatest(w.seen_at, r.heartbeat_at) > now() - interval '1 minute', false) AS up,
       r.id AS run_id, extract(epoch FROM now() - r.started_at)::int AS run_seconds, r.project,
       (SELECT count(*) FROM control.runs d WHERE d.worker = w.worker AND d.finished_at > now() - interval '1 day') AS runs_day,
       (SELECT count(*) FROM control.runs d WHERE d.worker = w.worker AND d.finished_at > now() - interval '1 day'
                                              AND d.status = 'failed') AS failed_day
FROM control.workers w
LEFT JOIN LATERAL (SELECT r.id, r.started_at, r.heartbeat_at, p.name AS project
                   FROM control.runs r JOIN control.projects p ON p.id = r.project_id
                   WHERE r.worker = w.worker AND r.status = 'running' ORDER BY r.id DESC LIMIT 1) r ON true
WHERE greatest(w.seen_at, r.heartbeat_at, w.started_at) > now() - interval '10 minutes'
ORDER BY w.worker
"""


@router.get("/workers")
def workers(request: Request, conn: DB, refresh: int = 5, user=need("view")):
    return page(request, "workers.html", user, **fleet(conn, user), refresh=max(refresh, 0))


def fleet(conn, user):
    """The Quack servers, which run the statements, the gateways in front of them and the dbt workers, as each
    reported in the last ten minutes, and the statements running now: the user's own, or with platform.admin
    everyone's. A Quack server is known only through the gateways that attach it: each gateway attaches every
    server of its pool, so a server's load is the sum over them."""
    everyone, now = "platform.admin" in user["perms"], datetime.now(timezone.utc)
    gateways = conn.execute(
        "SELECT gateway, started_at, seen_at, stats, queries, seen_at > now() - interval '10 seconds' AS up "
        "FROM control.gateways WHERE seen_at > now() - interval '10 minutes' ORDER BY gateway").fetchall()
    queries, servers = [], {}
    for g in gateways:
        live = g.pop("queries") if g["up"] else g.pop("queries")[:0]  # a gateway that is gone runs nothing
        g["servers"] = g["stats"].get("servers") or []
        g["slots"] = sum(srv["slots"] for srv in g["servers"] if srv["up"])
        g["running"] = sum(q["state"] == "running" for q in live)
        g["queued"] = len(live) - g["running"]
        for srv in g["servers"]:
            s = servers.setdefault(srv["uri"], {"quack": srv["uri"], "gateways": [], "running": 0, "slots": 0,
                                                "up": False, "figures": {}})
            if not g["up"]:  # a gone gateway stays in the Gateways table for a while, but attaches nothing now
                continue
            s["gateways"].append(g["gateway"])
            s["running"] += sum(q["state"] == "running" and q["quack"] == srv["uri"] for q in live)
            if srv["up"]:
                s["up"], s["slots"] = True, s["slots"] + srv["slots"]
            # Its own figures, from a gateway that reached it, or else why one couldn't.
            if srv["figures"] and (srv["up"] or not s["figures"]):
                s["figures"] = srv["figures"]
        queries += [{**q, "gateway": g["gateway"],
                     "seconds": max(0, int((now - datetime.fromisoformat(q["started_at"])).total_seconds()))}
                    for q in live if everyone or q["user_id"] == user["id"]]
    runs = conn.execute("SELECT count(*) FILTER (WHERE status = 'running') AS running, "
                        "count(*) FILTER (WHERE status = 'queued') AS queued FROM control.runs "
                        "WHERE status IN ('queued', 'running')").fetchone()
    return {"quack_servers": sorted(servers.values(), key=lambda s: s["quack"]), "gateways": gateways,
            "queries": sorted(queries, key=lambda q: q["started_at"]), "everyone": everyone,
            "dbt_workers": conn.execute(DBT_WORKERS).fetchall(), "runs": runs}


@router.post("/workers/kill")
def kill_query(request: Request, conn: DB, gateway: Annotated[str, Form()], query: Annotated[str, Form()],
               user=need("sql.run")):
    """Ask the gateway running a statement to cancel it: your own, or with platform.admin anyone's. The gateway
    takes the request within a couple of seconds."""
    row = conn.execute("SELECT q FROM control.gateways g, jsonb_array_elements(g.queries) q "
                       "WHERE g.gateway = %s AND q->>'id' = %s", [gateway, query]).fetchone()
    # One answer whether it is gone or someone else's, so ids tell nothing.
    if not row or not ("platform.admin" in user["perms"] or row["q"]["user_id"] == user["id"]):
        raise HTTPException(404, "No such running query: it may have just finished")
    conn.execute("INSERT INTO control.query_kills (gateway, query_id, requested_by) VALUES (%s, %s, %s) "
                 "ON CONFLICT DO NOTHING", [gateway, query, user["username"]])
    audit(conn, user["username"], "query.kill", row["q"]["username"], gateway=gateway, sql=row["q"]["sql"][:300])
    return done(request, "/workers", killed=query)


# ---------- settings, read-only ----------

LOCKDOWN = ("allowed_directories", "enable_external_access", "autoinstall_known_extensions",
            "autoload_known_extensions", "allow_community_extensions", "lock_configuration")


@router.get("/settings")
def settings(request: Request, conn: DB, user=need("projects.manage", "users.manage")):
    """What the platform runs and how it is set up, read where it lives. Shows no secrets."""
    quack, errors = {}, []
    for key, sql in [("version", "SELECT version() AS v"),
                     ("extensions", "SELECT name, version, loaded FROM memory.main.extensions ORDER BY name"),
                     ("settings", "SELECT name, value FROM duckdb_settings() WHERE name IN "
                                  f"({', '.join(map(lit, LOCKDOWN))}) ORDER BY name")]:
        try:
            quack[key] = lake_query(sql)
        except Exception as e:
            errors.append(f"Quack server {key}: {str(e).splitlines()[0]}")
    workers = conn.execute("SELECT worker, versions, started_at FROM control.workers "
                           "ORDER BY started_at DESC LIMIT 10").fetchall()
    bucket = env["LAKE_BUCKET"]
    storage = {"Endpoint": env["S3_ENDPOINT"], "Bucket": bucket, "Region": "us-east-1", "TLS to object storage": "off",
               "Lake data": f"s3://{bucket}/data/", "Run artifacts": f"s3://{bucket}/runs/<run id>/",
               "Catalog backups": f"s3://{bucket}/backups/catalog/"}
    backup = {"schedule": env.get("BACKUP_SCHEDULE") or None, "last": None}
    try:  # a failed backup leaves no file, so this is the last one that succeeded
        files = s3().get_file_info(pafs.FileSelector(f"{bucket}/backups/catalog/", allow_not_found=True))
        last = max((f for f in files if f.type == pafs.FileType.File), key=lambda f: f.mtime, default=None)
        if last:
            backup["last"] = {"name": last.base_name, "bytes": last.size, "at": last.mtime}
    except OSError as e:
        errors.append(f"Catalog backups: {str(e).splitlines()[0]}")
    sso = OIDC_ISSUER and {"Issuer": OIDC_ISSUER, "Client ID": env["OIDC_CLIENT_ID"], "Groups claim": OIDC_GROUPS_CLAIM,
                           "Roles by group": {g: sorted(r) for g, r in sorted(OIDC_ROLE_MAP.items())}}
    return page(request, "settings.html", user, quack=quack, workers=workers, storage=storage, backup=backup, sso=sso,
                errors=errors)


# ---------- connect: client setup ----------

@router.get("/connect")
def connect_page(request: Request, user=need("sql.run")):
    """How to reach the gateway from a SQL client. The edge serves Flight SQL on the same host and port as this panel."""
    url = request.url
    return page(request, "connect.html", user, uri=f"grpc+tls://{url.netloc}", host=url.hostname,
                port=url.port or 443)
