"""Who is asking: sessions, personal and service-account tokens, permissions and roles, passwords, and
single sign-on over OpenID Connect."""
import base64
import hashlib
import hmac
import os
import re
import secrets

from argon2 import PasswordHasher
from authlib.integrations.starlette_client import OAuth
from fastapi import Depends, HTTPException, Request

from db import DB, audit, connect, lock
from web import bad, done, templates

env = os.environ
COOKIE = "limnos_session"
SESSION_HOURS = 12
MUST_CHANGE = "Change your password first"
hasher = PasswordHasher()
DUMMY_HASH = hasher.hash(secrets.token_hex(16))  # verified against when a user is unknown, to keep timing even

PERMISSIONS = {
    "view": "View runs, the lake and dashboards",
    "sql.run": "Run SQL",
    "runs.trigger": "Run and retry projects",
    "projects.manage": "Create projects and schedules",
    "connectors.manage": "Add and change connectors",
    "users.manage": "Manage users and roles",
    "audit.view": "View the audit log",
    "platform.admin": "Grant, remove or change platform admins",
}
# shortcut: dbt.manage became projects.manage; a control plane of the earlier version can still write the old
# name into a built-in role during a rolling upgrade, so both count. Drop after one release.
RENAMED = {"dbt.manage": "projects.manage"}


def perms_of(names):
    return {RENAMED.get(n, n) for n in names}


# Built-in roles, copied into control.roles at start-up. Roles only add access; there are no deny
# rules. Custom roles are made in the panel; only built-in Platform admin carries platform.admin.
ROLES = {
    "platform_admin": ("Platform admin", set(PERMISSIONS)),
    "security_admin": ("Security admin", {"users.manage", "audit.view", "view"}),
    "data_engineer": ("Data engineer", {"projects.manage", "runs.trigger", "sql.run", "view"}),
    "analyst": ("Analyst", {"sql.run", "view"}),
    "viewer": ("Viewer", {"view"}),
}
templates.env.globals.update(ROLES=ROLES, PERMISSIONS=PERMISSIONS)


# Users with their roles and the permissions those roles carry. Append joins, WHERE and GROUP BY u.id.
def all_roles(conn):
    return conn.execute("SELECT name, label, permissions, builtin FROM control.roles ORDER BY NOT builtin, name").fetchall()


USERS = ("SELECT u.id, u.username, u.kind, u.disabled, u.must_change_password, u.created_at, "
         "       (SELECT name FROM control.projects WHERE service_user_id = u.id) AS project, "
         "       (SELECT id FROM control.projects WHERE service_user_id = u.id) AS project_id, "
         "       coalesce(array_agg(DISTINCT ur.role) FILTER (WHERE ur.role IS NOT NULL), '{}') AS roles, "
         "       coalesce(array_agg(DISTINCT p.perm) FILTER (WHERE p.perm IS NOT NULL), '{}') AS permissions "
         "FROM control.users u LEFT JOIN control.user_roles ur ON ur.user_id = u.id "
         "LEFT JOIN control.roles r ON r.name = ur.role LEFT JOIN LATERAL unnest(r.permissions) p(perm) ON true ")


def session_user(request, conn):
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    user = conn.execute(
        USERS + "JOIN control.sessions s ON s.user_id = u.id "
        "WHERE s.token_hash = %s AND s.expires_at > now() AND NOT u.disabled AND u.kind = 'person' GROUP BY u.id",
        [hashlib.sha256(token.encode()).digest()]).fetchone()
    if user:
        user["perms"] = perms_of(user["permissions"])
    return user


def token_user(request, conn):
    """The user of a personal or project service-account token sent as `Authorization: Bearer`, so CI can
    queue runs and wait for them. The database is read on every request, so revoking a token takes effect
    at once. Last use is recorded at most once a minute, as the gateway does."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    digest = sha(token.strip())
    user = conn.execute(
        USERS + "JOIN control.api_tokens t ON t.user_id = u.id "
        "WHERE t.token_hash = %s AND (t.expires_at IS NULL OR t.expires_at > now()) AND NOT u.disabled GROUP BY u.id",
        [digest]).fetchone()
    if user:
        user["perms"] = perms_of(user["permissions"])
        conn.execute("UPDATE control.api_tokens SET last_used_at = now() WHERE token_hash = %s "
                     "AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')", [digest])
    return user


def need(*perms, token=False):
    """A dependency that returns the signed-in user, or refuses unless they hold one of perms. With token=True
    a token works too (see token_user); routes take one only if they say so, so a leaked SQL token can't
    manage users or projects."""
    def check(request: Request, conn: DB):
        user = session_user(request, conn) or (token_user(request, conn) if token else None)
        if user is None:
            raise HTTPException(401, "Sign in first")
        if perms == ("signed_in",):
            return user
        if user["must_change_password"]:
            raise HTTPException(403, MUST_CHANGE)
        if not user["perms"] & set(perms):
            raise HTTPException(403, f"You need the permission to {PERMISSIONS[perms[0]].lower()}")
        return user
    return Depends(check)


def own_project(user, pid):
    """A project service account's token reaches only its own project."""
    if user["kind"] == "service" and user["project_id"] != pid:
        raise HTTPException(403, "This token belongs to another project's service account")


def check_password(password):
    if len(password) < 12:
        bad("Passwords need at least 12 characters")


def clean_username(username):
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", username):
        bad("Usernames use lowercase letters, digits, dots, dashes and underscores")
    return username


def sha(token):
    return hashlib.sha256(token.encode()).digest()


def start_session(request, conn, uid, must_change):
    token = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM control.sessions WHERE expires_at < now()")
    conn.execute(f"INSERT INTO control.sessions VALUES (%s, %s, now() + interval '{SESSION_HOURS} hours')",
                 [hashlib.sha256(token.encode()).digest(), uid])
    resp = done(request, "/password" if must_change else "/", must_change_password=must_change)
    resp.set_cookie(COOKIE, token, max_age=SESSION_HOURS * 3600, httponly=True, samesite="lax",
                    secure=request.url.scheme == "https")
    return resp


# ---------- single sign-on (OpenID Connect) ----------
# Off unless OIDC_ISSUER is set. People who sign in through it get an account of their own, keyed by the
# provider's subject, whose roles come from their groups claim at every sign-in (OIDC_ROLE_MAP). Local
# sign-in keeps working alongside it; SSO accounts have no password, so they can't use it.

OIDC_ISSUER = (env.get("OIDC_ISSUER") or "").rstrip("/")
OIDC_LABEL = env.get("OIDC_LABEL") or "single sign-on"
OIDC_GROUPS_CLAIM = env.get("OIDC_GROUPS_CLAIM") or "groups"


def parse_role_map(text):
    """OIDC_ROLE_MAP: comma-separated group=role pairs, such as `data-team=data_engineer,ops=platform_admin`."""
    mapping = {}
    for pair in filter(None, (p.strip() for p in (text or "").split(","))):
        group, sep, role = pair.partition("=")
        if not sep or not group.strip() or not role.strip():
            raise SystemExit(f"OIDC_ROLE_MAP: {pair!r} is not group=role")
        mapping.setdefault(group.strip(), set()).add(role.strip())
    return mapping


OIDC_ROLE_MAP = parse_role_map(env.get("OIDC_ROLE_MAP"))
oauth = OAuth()
if OIDC_ISSUER:
    oauth.register("sso", server_metadata_url=f"{OIDC_ISSUER}/.well-known/openid-configuration",
                   client_id=env["OIDC_CLIENT_ID"], client_secret=env["OIDC_CLIENT_SECRET"],
                   client_kwargs={"scope": env.get("OIDC_SCOPES") or "openid profile email"})
templates.env.globals["sso_label"] = OIDC_LABEL if OIDC_ISSUER else None


def sso_roles(conn, claims):
    """The roles claims' groups map to, among roles that exist."""
    groups = claims.get(OIDC_GROUPS_CLAIM) or []
    groups = [groups] if isinstance(groups, str) else groups
    wanted = set().union(*(OIDC_ROLE_MAP.get(str(g), set()) for g in groups))
    return sorted(r["name"] for r in conn.execute("SELECT name FROM control.roles WHERE name = ANY(%s)",
                                                  [sorted(wanted)]).fetchall())


def sso_sign_in(request, claims):
    if not claims.get("sub"):
        raise HTTPException(400, "Single sign-on failed: the provider sent no ID token subject")
    subject = f"{OIDC_ISSUER} {claims['sub']}"
    with connect() as conn, conn.transaction():
        lock(conn, "limnos.users")
        roles = sso_roles(conn, claims)
        user = conn.execute("SELECT u.id, u.username, u.disabled, coalesce(array_agg(r.role) FILTER "
                            "(WHERE r.role IS NOT NULL), '{}') AS roles FROM control.users u "
                            "LEFT JOIN control.user_roles r ON r.user_id = u.id WHERE u.oidc_subject = %s GROUP BY u.id",
                            [subject]).fetchone()
        if not roles:
            raise HTTPException(403, "Your groups at the identity provider give you no role here")
        if user is None:
            raw = claims.get("preferred_username") or (claims.get("email") or "").split("@")[0] or claims["sub"]
            username = re.sub(r"[^a-z0-9._-]", "-", str(raw).lower()).strip("-._")[:63] or "sso-user"
            if conn.execute("SELECT 1 FROM control.users WHERE username = %s", [username]).fetchone():
                raise HTTPException(409, f"The username {username} is taken by another account here")
            uid = conn.execute("INSERT INTO control.users (username, password_hash, must_change_password, oidc_subject) "
                               "VALUES (%s, '!', false, %s) RETURNING id", [username, subject]).fetchone()["id"]
            user = {"id": uid, "username": username, "disabled": False, "roles": []}
            audit(conn, "sso", "user.create", username, roles=roles, subject=claims["sub"])
        if user["disabled"]:
            raise HTTPException(403, "Your account here is disabled")
        if set(user["roles"]) != set(roles):
            if "platform_admin" in user["roles"] and "platform_admin" not in roles:
                keep_one_admin(conn, user["id"])
            conn.execute("DELETE FROM control.user_roles WHERE user_id = %s", [user["id"]])
            for r in roles:
                conn.execute("INSERT INTO control.user_roles VALUES (%s, %s)", [user["id"], r])
            audit(conn, "sso", "user.roles", user["username"], roles=roles, was=sorted(user["roles"]))
        audit(conn, user["username"], "user.sso_sign_in", user["username"])
        return start_session(request, conn, user["id"], must_change=False)


def keep_one_admin(conn, uid):
    """Refuse a change that would leave no enabled platform admin besides user uid."""
    others = conn.execute("SELECT count(*) AS n FROM control.users u JOIN control.user_roles r ON r.user_id = u.id "
                          "WHERE r.role = 'platform_admin' AND NOT u.disabled AND u.id <> %s", [uid]).fetchone()["n"]
    if not others:
        raise HTTPException(409, "This is the last platform admin: add another one first")


TOKEN_MAX_MINUTES = 366 * 24 * 60


def issue_token(conn, actor, uid, username, name, expires_minutes):
    name = name.strip()
    if not name or len(name) > 100:
        bad("Give the token a name of up to 100 characters")
    if expires_minutes is not None and not 1 <= expires_minutes <= TOKEN_MAX_MINUTES:
        bad("A token expires after 1 minute to 366 days, or never")
    token = "dh_" + secrets.token_urlsafe(32)
    with conn.transaction():
        row = conn.execute("INSERT INTO control.api_tokens (user_id, name, token_hash, hint, expires_at) "
                           "VALUES (%s, %s, %s, %s, now() + make_interval(mins => %s)) RETURNING id, expires_at",
                           [uid, name, sha(token), token[:7], expires_minutes]).fetchone()
        audit(conn, actor, "token.create", username, token=row["id"], name=name,
              **({"minutes": expires_minutes} if expires_minutes else {}))
    return {"id": row["id"], "name": name, "token": token, "expires_at": row["expires_at"]}  # shown once, never stored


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
