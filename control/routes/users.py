"""Users, invites, your own password, and personal tokens for SQL clients."""
import secrets
from typing import Annotated

from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from auth import USERS, check_password, clean_username, hasher, keep_one_admin, need, sha
from db import DB, audit, lock
from web import bad, done, page, wants_json

router = APIRouter()


# ---------- your password ----------

@router.get("/password")
def password_page(request: Request, user=need("signed_in")):
    return page(request, "password.html", user, must_change_password=user["must_change_password"])


@router.post("/password")
def change_password(request: Request, conn: DB, current: Annotated[str, Form()], new: Annotated[str, Form()],
                    user=need("signed_in")):
    row = conn.execute("SELECT password_hash FROM control.users WHERE id = %s", [user["id"]]).fetchone()
    try:
        hasher.verify(row["password_hash"], current)
    except (VerificationError, InvalidHashError):
        raise HTTPException(403, "The current password is wrong")
    check_password(new)
    if new == current:
        bad("Choose a different password")
    with conn.transaction():
        conn.execute("UPDATE control.users SET password_hash = %s, must_change_password = false WHERE id = %s",
                     [hasher.hash(new), user["id"]])
        audit(conn, user["username"], "user.password_change", user["username"])
    return done(request, "/", ok=True)


# ---------- users and invites ----------

def target_user(conn, uid):
    """Lock user changes for this transaction and load the user being changed."""
    lock(conn, "limnos.users")
    target = conn.execute(USERS + "WHERE u.id = %s GROUP BY u.id", [uid]).fetchone()
    if not target:
        raise HTTPException(404, "No such user")
    return target


def admin_guard(user, target, roles_after=None):
    """Only platform admins may change platform admins or the platform admin role."""
    involves_admin = "platform_admin" in target["roles"] or "platform_admin" in (roles_after or [])
    if involves_admin and "platform.admin" not in user["perms"]:
        raise HTTPException(403, "Only a platform admin can change platform admins")


def all_roles(conn):
    return conn.execute("SELECT name, label, permissions, builtin FROM control.roles ORDER BY NOT builtin, name").fetchall()


def clean_roles(conn, roles):
    unknown = set(roles) - {r["name"] for r in all_roles(conn)}
    if unknown:
        bad(f"Unknown role: {', '.join(sorted(unknown))}")
    return sorted(set(roles))


@router.get("/users")
def users(request: Request, conn: DB, user=need("users.manage")):
    return users_page(request, conn, user)


@router.get("/users/{uid:int}")
def user_detail(request: Request, conn: DB, uid: int, user=need("users.manage")):
    u = conn.execute(USERS + "WHERE u.id = %s GROUP BY u.id", [uid]).fetchone()
    if not u:
        raise HTTPException(404, "No such user")
    tokens = conn.execute("SELECT id, name, hint, created_at, expires_at, expires_at <= now() AS expired, last_used_at, "
                          "session_hash IS NOT NULL AS session FROM control.api_tokens WHERE user_id = %s "
                          "ORDER BY id DESC", [uid]).fetchall()
    events = conn.execute("SELECT at, actor, action, target, detail FROM control.audit_log "
                          "WHERE actor = %s OR target = %s ORDER BY id DESC LIMIT 50", [u["username"]] * 2).fetchall()
    return page(request, "user.html", user, person=u, roles=all_roles(conn), tokens=tokens, events=events)


def users_page(request, conn, user, invite=None):
    rows = conn.execute(USERS + "GROUP BY u.id ORDER BY u.kind, u.username").fetchall()
    invites = conn.execute("SELECT id, username, roles, created_by, created_at, expires_at, used_at, revoked_at, "
                           "       expires_at <= now() AS expired FROM control.invites ORDER BY id DESC LIMIT 50").fetchall()
    return page(request, "users.html", user, users=rows, roles=all_roles(conn), invites=invites, invite=invite)


@router.post("/users")
def create_user(request: Request, conn: DB, username: Annotated[str, Form()], password: Annotated[str, Form()],
                roles: Annotated[list[str], Form()] = [], user=need("users.manage")):
    username, roles = clean_username(username), clean_roles(conn, roles)
    check_password(password)
    if "platform_admin" in roles and "platform.admin" not in user["perms"]:
        raise HTTPException(403, "Only a platform admin can change platform admins")
    with conn.transaction():
        if conn.execute("SELECT 1 FROM control.users WHERE username = %s", [username]).fetchone():
            raise HTTPException(409, "That username is taken")
        uid = conn.execute("INSERT INTO control.users (username, password_hash) VALUES (%s, %s) RETURNING id",
                           [username, hasher.hash(password)]).fetchone()["id"]
        for r in roles:
            conn.execute("INSERT INTO control.user_roles VALUES (%s, %s)", [uid, r])
        audit(conn, user["username"], "user.create", username, roles=roles)
    return done(request, f"/users/{uid}", id=uid)


@router.post("/users/{uid}/roles")
def set_roles(request: Request, conn: DB, uid: int, roles: Annotated[list[str], Form()] = [],
              user=need("users.manage")):
    roles = clean_roles(conn, roles)
    with conn.transaction():
        target = target_user(conn, uid)
        admin_guard(user, target, roles)
        if "platform_admin" in target["roles"] and "platform_admin" not in roles and not target["disabled"]:
            keep_one_admin(conn, uid)
        conn.execute("DELETE FROM control.user_roles WHERE user_id = %s", [uid])
        for r in roles:
            conn.execute("INSERT INTO control.user_roles VALUES (%s, %s)", [uid, r])
        audit(conn, user["username"], "user.roles", target["username"], before=target["roles"], after=roles)
    return done(request, f"/users/{uid}", ok=True)


@router.post("/users/{uid}/{action}")
def change_user(request: Request, conn: DB, uid: int, action: str, user=need("users.manage")):
    if action not in ("disable", "enable", "delete"):
        raise HTTPException(404, "Not found")
    with conn.transaction():
        target = target_user(conn, uid)
        admin_guard(user, target)
        if action != "enable" and "platform_admin" in target["roles"] and not target["disabled"]:
            keep_one_admin(conn, uid)
        if action == "delete" and target["kind"] == "service":
            raise HTTPException(409, "A service account belongs to its project: disable it instead")
        if action == "delete":
            conn.execute("DELETE FROM control.users WHERE id = %s", [uid])
        else:
            conn.execute("UPDATE control.users SET disabled = %s WHERE id = %s", [action == "disable", uid])
            if action == "disable":
                conn.execute("DELETE FROM control.sessions WHERE user_id = %s", [uid])
        audit(conn, user["username"], f"user.{action}", target["username"])
    return done(request, "/users" if action == "delete" else f"/users/{uid}", ok=True)


INVITE_MAX_MINUTES = 7 * 24 * 60


@router.post("/invites")
def create_invite(request: Request, conn: DB, username: Annotated[str, Form()], roles: Annotated[list[str], Form()] = [],
                  expires_minutes: Annotated[int, Form()] = 3 * 24 * 60, user=need("users.manage")):
    """Make a one-time link with which a new user chooses their own password. The link is shown once."""
    username, roles = clean_username(username), clean_roles(conn, roles)
    if not 1 <= expires_minutes <= INVITE_MAX_MINUTES:
        bad("An invite link expires after 1 minute to 7 days")
    if "platform_admin" in roles and "platform.admin" not in user["perms"]:
        raise HTTPException(403, "Only a platform admin can change platform admins")
    token = secrets.token_urlsafe(32)
    with conn.transaction():
        if conn.execute("SELECT 1 FROM control.users WHERE username = %s", [username]).fetchone():
            raise HTTPException(409, "That username is taken")
        inv = conn.execute("INSERT INTO control.invites (token_hash, username, roles, created_by, expires_at) "
                           "VALUES (%s, %s, %s, %s, now() + make_interval(mins => %s)) RETURNING id, expires_at",
                           [sha(token), username, roles, user["username"], expires_minutes]).fetchone()
        audit(conn, user["username"], "invite.create", username, invite=inv["id"], roles=roles, minutes=expires_minutes)
    invite = {"id": inv["id"], "username": username, "expires_at": inv["expires_at"],
              "link": str(request.url_for("invite_page", token=token))}
    if wants_json(request):
        return JSONResponse(jsonable_encoder(invite))
    return users_page(request, conn, user, invite=invite)


@router.post("/invites/{iid}/revoke")
def revoke_invite(request: Request, conn: DB, iid: int, user=need("users.manage")):
    with conn.transaction():
        inv = conn.execute("UPDATE control.invites SET revoked_at = now() WHERE id = %s AND used_at IS NULL "
                           "AND revoked_at IS NULL RETURNING username", [iid]).fetchone()
        if not inv:
            raise HTTPException(404, "No such unused invite")
        audit(conn, user["username"], "invite.revoke", inv["username"], invite=iid)
    return done(request, "/users", ok=True)


def open_invite(conn, token):
    """The invite a link carries, locked for this transaction, or an error saying why it can't be used."""
    inv = conn.execute("SELECT id, username, roles, used_at, revoked_at, expires_at <= now() AS expired "
                       "FROM control.invites WHERE token_hash = %s FOR UPDATE", [sha(token)]).fetchone()
    if not inv:
        raise HTTPException(404, "This invite link is not valid")
    if inv["used_at"]:
        raise HTTPException(410, "This invite link has already been used")
    if inv["revoked_at"]:
        raise HTTPException(410, "This invite link was revoked")
    if inv["expired"]:
        raise HTTPException(410, "This invite link has expired: ask for a new one")
    return inv


@router.get("/invite/{token}")
def invite_page(request: Request, conn: DB, token: str):
    return page(request, "invite.html", None, username=open_invite(conn, token)["username"])


@router.post("/invite/{token}")
def accept_invite(request: Request, conn: DB, token: str, password: Annotated[str, Form()]):
    with conn.transaction():
        inv = open_invite(conn, token)
        check_password(password)
        lock(conn, "limnos.users")
        if conn.execute("SELECT 1 FROM control.users WHERE username = %s", [inv["username"]]).fetchone():
            raise HTTPException(409, "That username was taken after the invite was made: ask for a new one")
        uid = conn.execute("INSERT INTO control.users (username, password_hash, must_change_password) "
                           "VALUES (%s, %s, false) RETURNING id", [inv["username"], hasher.hash(password)]).fetchone()["id"]
        # Roles deleted since the invite was made are left out.
        roles = [r["role"] for r in conn.execute(
            "INSERT INTO control.user_roles SELECT %s, name FROM control.roles WHERE name = ANY(%s) RETURNING role",
            [uid, inv["roles"]]).fetchall()]
        conn.execute("UPDATE control.invites SET used_at = now() WHERE id = %s", [inv["id"]])
        audit(conn, inv["username"], "invite.accept", inv["username"], invite=inv["id"], roles=roles)
    return done(request, "/login", ok=True, username=inv["username"])


@router.get("/users/new")
def new_user(request: Request, conn: DB, user=need("users.manage")):
    return page(request, "user_new.html", user, roles=all_roles(conn))


@router.get("/tokens/new")
def new_token(request: Request, user=need("sql.run")):
    return page(request, "token_new.html", user)


# ---------- personal tokens for SQL clients ----------

@router.get("/tokens")
def tokens(request: Request, conn: DB, user=need("sql.run", "users.manage")):
    return tokens_page(request, conn, user)


def tokens_page(request, conn, user, new_token=None):
    """Your own tokens; with users.manage, everyone's, so they can be revoked."""
    rows = conn.execute("SELECT t.id, t.name, t.hint, t.created_at, t.expires_at, t.expires_at <= now() AS expired, "
                        "       t.last_used_at, t.session_hash IS NOT NULL AS session, u.username "
                        "FROM control.api_tokens t "
                        "JOIN control.users u ON u.id = t.user_id WHERE u.id = %s OR %s "
                        "ORDER BY u.username, t.id", [user["id"], "users.manage" in user["perms"]]).fetchall()
    return page(request, "tokens.html", user, tokens=rows, new_token=new_token)


TOKEN_MAX_MINUTES = 366 * 24 * 60


@router.post("/tokens")
def create_token(request: Request, conn: DB, name: Annotated[str, Form()],
                 expires_minutes: Annotated[int | None, Form()] = None, user=need("sql.run")):
    """A personal token for SQL clients, shown once. It never expires unless given expires_minutes."""
    new = issue_token(conn, user["username"], user["id"], user["username"], name, expires_minutes)
    if wants_json(request):
        return JSONResponse(jsonable_encoder(new))
    return tokens_page(request, conn, user, new_token=new)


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


@router.post("/tokens/{tid}/revoke")
def revoke_token(request: Request, conn: DB, tid: int, user=need("sql.run", "users.manage")):
    with conn.transaction():
        t = conn.execute("DELETE FROM control.api_tokens t USING control.users u WHERE t.id = %s AND u.id = t.user_id "
                         "AND (u.id = %s OR %s) RETURNING t.name, t.session_hash, u.username",
                         [tid, user["id"], "users.manage" in user["perms"]]).fetchone()
        if not t:
            raise HTTPException(404, "No such token")
        if t["session_hash"]:  # a Queries page token comes back while its session lasts, so end the session
            conn.execute("DELETE FROM control.sessions WHERE token_hash = %s", [t["session_hash"]])
        audit(conn, user["username"], "token.revoke", t["username"], token=tid, name=t["name"])
    return done(request, "/tokens", ok=True)
