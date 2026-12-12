"""Roles: their platform permissions, and the data grants that say which lake schemas and tables they may read
or write and which connectors they may use."""
import re
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request

from auth import PERMISSIONS, all_roles, need, perms_of
from db import DB, audit
from lake import lake_tables
from web import bad, done, page

router = APIRouter()


# ---------- custom roles and data grants ----------

NAME = r"[A-Za-z_][A-Za-z0-9_]{0,62}"  # lake schema and table names that grants can name


def role_or_404(conn, name, custom=False):
    role = conn.execute("SELECT name, label, permissions, builtin FROM control.roles WHERE name = %s", [name]).fetchone()
    if not role:
        raise HTTPException(404, "No such role")
    if custom and role["builtin"]:
        raise HTTPException(409, "Built-in roles can't be changed, only given data grants")
    return role


def clean_permissions(perms):
    perms = perms_of(perms)  # the old names are accepted, and stored as the new ones
    unknown = set(perms) - set(PERMISSIONS)
    if unknown:
        bad(f"Unknown permission: {', '.join(sorted(unknown))}")
    if "platform.admin" in perms:  # keeps the last-platform-admin protection about one role
        raise HTTPException(403, "Only the built-in Platform admin role can manage platform admins")
    return sorted(set(perms))


@router.get("/roles")
def roles(request: Request, conn: DB, user=need("users.manage")):
    grants = conn.execute("SELECT id, role, schema_name, table_name, privilege FROM control.data_grants "
                          "ORDER BY role, schema_name, table_name NULLS FIRST, privilege").fetchall()
    sources = conn.execute("SELECT g.role, g.connector FROM control.connector_grants g ORDER BY 1, 2").fetchall()
    rows = all_roles(conn)
    for r in rows:
        r["grants"] = [g for g in grants if g["role"] == r["name"]]
        r["sources"] = [g["connector"] for g in sources if g["role"] == r["name"]]
    connectors = [c["name"] for c in conn.execute(
        "SELECT name FROM control.connectors WHERE role = 'source' ORDER BY name").fetchall()]
    return page(request, "roles.html", user, roles=rows, connectors=connectors)


@router.get("/roles/new")
def new_role(request: Request, user=need("users.manage")):
    return page(request, "role_new.html", user)


@router.get("/roles/{name}")
def role(request: Request, conn: DB, name: str, user=need("users.manage")):
    r = role_or_404(conn, name)
    grants = conn.execute("SELECT id, schema_name, table_name, privilege FROM control.data_grants WHERE role = %s "
                          "ORDER BY schema_name, table_name NULLS FIRST, privilege", [name]).fetchall()
    sources = [g["connector"] for g in conn.execute(
        "SELECT connector FROM control.connector_grants WHERE role = %s ORDER BY 1", [name]).fetchall()]
    members = conn.execute("SELECT u.id, u.username, u.kind, u.disabled FROM control.user_roles ur "
                           "JOIN control.users u ON u.id = ur.user_id WHERE ur.role = %s ORDER BY u.username", [name]).fetchall()
    connectors = [c["name"] for c in conn.execute(
        "SELECT name FROM control.connectors WHERE role = 'source' ORDER BY name").fetchall()]
    reach, reach_error = role_reach(grants), None
    try:
        tables = lake_tables()
    except Exception as e:
        tables, reach_error = [], str(e).splitlines()[0]
    can = [{**t, "privilege": reach(t["schema_name"], t["table_name"])} for t in tables]
    return page(request, "role.html", user, role=r, grants=grants, sources=sources, members=members,
                connectors=connectors, reads=[t for t in can if t["privilege"]], reads_error=reach_error,
                unmatched=[g for g in grants if not any(t["privilege"] and grant_covers(g, t) for t in can)])


def grant_covers(g, t):
    """Whether a data grant reaches a lake table; the coordinator compares names in lower case."""
    return (g["schema_name"].lower() == t["schema_name"].lower()
            and (g["table_name"] is None or g["table_name"].lower() == t["table_name"].lower()))


def role_reach(grants):
    """For a lake table, what the role's grants allow on it: 'write' (read and write), 'read', or None."""
    def reach(schema, table):
        found = {g["privilege"] for g in grants if grant_covers(g, {"schema_name": schema, "table_name": table})}
        return "write" if "write" in found else "read" if found else None
    return reach


@router.post("/roles")
def create_role(request: Request, conn: DB, name: Annotated[str, Form()], label: Annotated[str, Form()],
                permissions: Annotated[list[str], Form()] = [], user=need("users.manage")):
    name, label, permissions = name.strip().lower(), label.strip(), clean_permissions(permissions)
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", name):
        bad("Role names use lowercase letters, digits and underscores, starting with a letter")
    if not label:
        bad("Give the role a label")
    with conn.transaction():
        if conn.execute("SELECT 1 FROM control.roles WHERE name = %s", [name]).fetchone():
            raise HTTPException(409, "A role with that name exists")
        conn.execute("INSERT INTO control.roles (name, label, permissions) VALUES (%s, %s, %s)", [name, label, permissions])
        audit(conn, user["username"], "role.create", name, label=label, permissions=permissions)
    return done(request, f"/roles/{name}", name=name)


@router.post("/roles/{name}/permissions")
def set_role_permissions(request: Request, conn: DB, name: str, permissions: Annotated[list[str], Form()] = [],
                         user=need("users.manage")):
    permissions = clean_permissions(permissions)
    with conn.transaction():
        role = role_or_404(conn, name, custom=True)
        conn.execute("UPDATE control.roles SET permissions = %s WHERE name = %s", [permissions, name])
        audit(conn, user["username"], "role.permissions", name, before=role["permissions"], after=permissions)
    return done(request, f"/roles/{name}", ok=True)


@router.post("/roles/{name}/delete")
def delete_role(request: Request, conn: DB, name: str, user=need("users.manage")):
    with conn.transaction():
        role_or_404(conn, name, custom=True)
        conn.execute("DELETE FROM control.roles WHERE name = %s", [name])  # its grants and memberships go with it
        audit(conn, user["username"], "role.delete", name)
    return done(request, "/roles", ok=True)


@router.post("/roles/{name}/grants")
def add_grant(request: Request, conn: DB, name: str, schema: Annotated[str, Form()],
              privilege: Annotated[str, Form()], table: Annotated[str, Form()] = "", user=need("users.manage")):
    schema, table = schema.strip(), table.strip() or None
    if not re.fullmatch(NAME, schema) or (table and not re.fullmatch(NAME, table)):
        bad("Schema and table names use letters, digits and underscores")
    if privilege not in ("read", "write"):
        bad("The privilege is read or write")
    with conn.transaction():
        role_or_404(conn, name)
        row = conn.execute("INSERT INTO control.data_grants (role, schema_name, table_name, privilege) "
                           "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING id",
                           [name, schema, table, privilege]).fetchone()
        if not row:
            raise HTTPException(409, "The role already has that grant")
        audit(conn, user["username"], "grant.add", name, schema=schema, table=table, privilege=privilege)
    return done(request, f"/roles/{name}", id=row["id"])


@router.post("/roles/{name}/connector-grants")
def add_connector_grant(request: Request, conn: DB, name: str, connector: Annotated[str, Form()],
                        user=need("users.manage")):
    with conn.transaction():
        role_or_404(conn, name)
        if not conn.execute("SELECT 1 FROM control.connectors WHERE name = %s AND role = 'source'", [connector]).fetchone():
            bad("Choose a source connector")
        if not conn.execute("INSERT INTO control.connector_grants (role, connector) VALUES (%s, %s) "
                            "ON CONFLICT DO NOTHING RETURNING role", [name, connector]).fetchone():
            raise HTTPException(409, "The role already reads that connector")
        audit(conn, user["username"], "grant.add", name, connector=connector, privilege="read")
    return done(request, f"/roles/{name}", ok=True)


@router.post("/roles/{name}/connector-grants/{connector}/delete")
def delete_connector_grant(request: Request, conn: DB, name: str, connector: str, user=need("users.manage")):
    with conn.transaction():
        if not conn.execute("DELETE FROM control.connector_grants WHERE role = %s AND connector = %s RETURNING role",
                            [name, connector]).fetchone():
            raise HTTPException(404, "No such grant")
        audit(conn, user["username"], "grant.remove", name, connector=connector, privilege="read")
    return done(request, f"/roles/{name}", ok=True)


@router.post("/grants/{gid}/delete")
def delete_grant(request: Request, conn: DB, gid: int, user=need("users.manage")):
    with conn.transaction():
        g = conn.execute("DELETE FROM control.data_grants WHERE id = %s RETURNING role, schema_name, table_name, privilege",
                         [gid]).fetchone()
        if not g:
            raise HTTPException(404, "No such grant")
        audit(conn, user["username"], "grant.remove", g["role"], schema=g["schema_name"], table=g["table_name"],
              privilege=g["privilege"])
    return done(request, f"/roles/{g['role']}", ok=True)
