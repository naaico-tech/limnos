"""The control plane's PostgreSQL tables and connections: the schema it owns, the gateway's login, the
request dependency DB, and the advisory locks and audit log every part shares."""
import os
from typing import Annotated

import psycopg
from fastapi import Depends
from psycopg import sql as pgsql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

env = os.environ
DSN = env["PG_DSN"]

# Every control table. The control plane owns them; workers wait for them (see worker/worker.py).
SCHEMA = """
CREATE SCHEMA IF NOT EXISTS control;
CREATE TABLE IF NOT EXISTS control.projects (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name          text NOT NULL UNIQUE,
    git_url       text NOT NULL,
    git_ref       text NOT NULL DEFAULT 'main',
    -- becomes a schema name in the lake, so it must be a plain identifier
    target_schema text NOT NULL CHECK (target_schema ~ '^[a-z_][a-z0-9_]*$'),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS control.runs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  bigint NOT NULL REFERENCES control.projects (id),
    status      text NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'running', 'success', 'failed')),
    queued_at   timestamptz NOT NULL DEFAULT now(),
    started_at  timestamptz,
    finished_at timestamptz,
    worker      text,
    log         text,
    results     jsonb
);
CREATE INDEX IF NOT EXISTS runs_queued ON control.runs (queued_at, id) WHERE status = 'queued';
CREATE TABLE IF NOT EXISTS control.workers (
    worker     text PRIMARY KEY,
    versions   jsonb NOT NULL,  -- the DuckDB and dbt versions it runs, for the admin panel's Settings page
    started_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE control.runs
    ADD COLUMN IF NOT EXISTS artifact_prefix text,  -- s3://bucket/runs/<id>/
    ADD COLUMN IF NOT EXISTS artifacts text[],      -- the file names under it
    ADD COLUMN IF NOT EXISTS heartbeat_at timestamptz;  -- the running worker touches it every few seconds
CREATE INDEX IF NOT EXISTS runs_running ON control.runs (project_id) WHERE status = 'running';
-- What runs a project: a worker claims only the kinds it runs.
ALTER TABLE control.projects ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'dbt';
ALTER TABLE control.runs
    ADD COLUMN IF NOT EXISTS requested_by text,
    ADD COLUMN IF NOT EXISTS retry_of bigint REFERENCES control.runs (id);
ALTER TABLE control.runs  -- set for an import by hand: it copies only these control.imports rows, with this user's grants
    ADD COLUMN IF NOT EXISTS run_as bigint,
    ADD COLUMN IF NOT EXISTS tables bigint[];
CREATE TABLE IF NOT EXISTS control.users (
    id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username             text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    password_hash        text NOT NULL,
    must_change_password boolean NOT NULL DEFAULT true,
    disabled             boolean NOT NULL DEFAULT false,
    created_at           timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE control.users
    ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'service'));
ALTER TABLE control.users ADD COLUMN IF NOT EXISTS oidc_subject text UNIQUE;  -- set for single sign-on accounts
CREATE TABLE IF NOT EXISTS control.roles (
    name        text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    label       text NOT NULL,
    permissions text[] NOT NULL DEFAULT '{}',
    builtin     boolean NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS control.user_roles (
    user_id bigint NOT NULL REFERENCES control.users (id) ON DELETE CASCADE,
    role    text NOT NULL REFERENCES control.roles (name) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role)
);
CREATE TABLE IF NOT EXISTS control.data_grants (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    role        text NOT NULL REFERENCES control.roles (name) ON DELETE CASCADE,
    schema_name text NOT NULL,
    table_name  text,  -- NULL: the whole schema
    privilege   text NOT NULL CHECK (privilege IN ('read', 'write')),  -- write includes read
    UNIQUE NULLS NOT DISTINCT (role, schema_name, table_name, privilege)
);
CREATE TABLE IF NOT EXISTS control.api_tokens (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES control.users (id) ON DELETE CASCADE,
    name       text NOT NULL,
    token_hash bytea NOT NULL UNIQUE,  -- sha256 of the token; the token is shown once and never stored
    hint       text NOT NULL,          -- its first characters, to tell tokens apart
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE control.projects ADD COLUMN IF NOT EXISTS service_user_id bigint REFERENCES control.users (id);
-- Kept in the clear: verifying GitHub's HMAC signature needs the secret itself.
ALTER TABLE control.projects ADD COLUMN IF NOT EXISTS webhook_secret text;
CREATE TABLE IF NOT EXISTS control.webhook_deliveries (
    project_id  bigint NOT NULL REFERENCES control.projects (id),
    delivery    text NOT NULL,  -- the delivery's id, so a redelivered push queues no second run
    received_at timestamptz NOT NULL DEFAULT now(),
    run_id      bigint REFERENCES control.runs (id),
    PRIMARY KEY (project_id, delivery)
);
CREATE TABLE IF NOT EXISTS control.sessions (
    token_hash bytea PRIMARY KEY,  -- sha256 of the cookie value; the token itself is never stored
    user_id    bigint NOT NULL REFERENCES control.users (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
-- Set on the token the Queries page uses for one signed-in session; it goes when the session does.
ALTER TABLE control.api_tokens
    ADD COLUMN IF NOT EXISTS session_hash bytea REFERENCES control.sessions (token_hash) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS expires_at   timestamptz,  -- NULL: never; the gateway refuses the token after it
    ADD COLUMN IF NOT EXISTS last_used_at timestamptz;  -- written by each gateway, at most once a minute
CREATE TABLE IF NOT EXISTS control.audit_log (
    id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at     timestamptz NOT NULL DEFAULT now(),
    actor  text NOT NULL,
    action text NOT NULL,
    target text,
    detail jsonb
);
CREATE TABLE IF NOT EXISTS control.invites (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash bytea NOT NULL UNIQUE,  -- sha256 of the link's token; the link is shown once and never stored
    username   text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    roles      text[] NOT NULL DEFAULT '{}',
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    revoked_at timestamptz
);
-- Written by the gateways in batches: every statement they run or refuse. Pruned by the scheduler loop.
CREATE TABLE IF NOT EXISTS control.statement_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL,       -- when the gateway started on it
    user_id     bigint,                     -- NULL for the break-glass token; no foreign keys, so rows outlive
    username    text NOT NULL,              -- users and tokens
    token_id    bigint,
    sql         text NOT NULL,              -- its first 4,000 characters, bound parameters rendered in
    rows        bigint,                     -- returned or changed; NULL if it didn't run
    duration_ms double precision NOT NULL,
    refused     boolean NOT NULL,           -- by the gateway: no grant, the Quack lockdown, or no free query slot
    error       text                        -- why it was refused or failed
);
CREATE INDEX IF NOT EXISTS statement_log_at ON control.statement_log (at);
CREATE INDEX IF NOT EXISTS statement_log_user_at ON control.statement_log (user_id, at);
ALTER TABLE control.statement_log ADD COLUMN IF NOT EXISTS quack text;  -- the worker it ran on; NULL if none
-- Each gateway rewrites its own row every two seconds. stats has finished and failed (statements since it
-- started) and servers: each Quack server it attaches, with uri, up (in rotation), slots, running and figures.
-- queries has the statements it runs now, each with id, user_id (0: the break-glass token), username, sql,
-- quack (the server running it; empty while it waits for a slot), started_at, state and rows.
CREATE TABLE IF NOT EXISTS control.gateways (
    gateway    text PRIMARY KEY,  -- its host name
    started_at timestamptz NOT NULL,
    seen_at    timestamptz NOT NULL,
    stats      jsonb NOT NULL,
    queries    jsonb NOT NULL
);
-- Kills asked for on the Workers page. The gateway running the statement takes its rows and cancels it.
CREATE TABLE IF NOT EXISTS control.query_kills (
    gateway      text NOT NULL,
    query_id     text NOT NULL,
    requested_by text NOT NULL,
    at           timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (gateway, query_id)
);
-- Touched every few seconds while a worker waits for a run, so the panel can tell it is alive.
ALTER TABLE control.workers ADD COLUMN IF NOT EXISTS seen_at timestamptz;
CREATE TABLE IF NOT EXISTS control.schedules (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  bigint NOT NULL REFERENCES control.projects (id),
    cron        text NOT NULL,
    next_run_at timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
-- External systems mounted as DuckDB catalogs named after them. The secret is a Fernet token (CONNECTOR_KEY)
-- of a JSON object; the control plane and the Quack servers (which mount them) read it, never the gateway.
CREATE TABLE IF NOT EXISTS control.connectors (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text NOT NULL UNIQUE CHECK (name ~ '^[a-z_][a-z0-9_]{0,62}$'
                                           AND name NOT IN ('lake', 'system', 'temp', 'memory', 'main')),
    type       text NOT NULL,
    role       text NOT NULL CHECK (role IN ('source', 'destination')),
    options    jsonb NOT NULL DEFAULT '{}',
    secret     bytea,
    enabled    boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
-- The tables picked to mount, as [[schema, table], ...]; NULL mounts every table its login can read. The gateway
-- allows reads of only these. checked_at and check_error: when the panel last browsed it, and what went wrong.
ALTER TABLE control.connectors ADD COLUMN IF NOT EXISTS tables jsonb;
ALTER TABLE control.connectors ADD COLUMN IF NOT EXISTS checked_at timestamptz;
ALTER TABLE control.connectors ADD COLUMN IF NOT EXISTS check_error text;
-- Lets a role's users read a source connector's catalog (its picked tables) through the gateway.
CREATE TABLE IF NOT EXISTS control.connector_grants (
    role      text NOT NULL REFERENCES control.roles (name) ON DELETE CASCADE,
    connector text NOT NULL REFERENCES control.connectors (name) ON DELETE CASCADE,
    PRIMARY KEY (role, connector)
);
-- Source tables copied into the lake from the Tables page: what each lake table came from and how its last import
-- went. An import replaces only lake tables listed here, never one made another way.
CREATE TABLE IF NOT EXISTS control.imports (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    connector     text NOT NULL REFERENCES control.connectors (name) ON DELETE CASCADE,
    source_schema text NOT NULL,
    source_table  text NOT NULL,
    lake_schema   text NOT NULL,
    lake_table    text NOT NULL,
    rows          bigint,
    error         text,
    imported_by   text NOT NULL,
    imported_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (lake_schema, lake_table)
);
-- A scheduled sync is a project of kind import, and these say how its runs copy each table. updated_column is the
-- source column the user nominated as its last-updated one: a run then reads only rows changed since the copy's newest
-- value and merges them in by key_columns, the primary key; NULL replaces the copy. reload: copy it whole next time.
ALTER TABLE control.imports
    ADD COLUMN IF NOT EXISTS updated_column text,
    ADD COLUMN IF NOT EXISTS key_columns    text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS reload         boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS project_id     bigint REFERENCES control.projects (id);  -- NULL: imported by hand only
CREATE TABLE IF NOT EXISTS control.saved_queries (  -- the Queries page's saved statements, each user's own
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES control.users (id) ON DELETE CASCADE,
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    sql        text NOT NULL,
    saved_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, name)
);
"""
# Before custom roles, user_roles checked role names against a fixed list; it now refers to control.roles.
# dbt.manage became projects.manage when dbt became one kind of project.
MIGRATE = """
UPDATE control.roles SET permissions = array_replace(permissions, 'dbt.manage', 'projects.manage')
WHERE 'dbt.manage' = ANY (permissions);
ALTER TABLE control.user_roles DROP CONSTRAINT IF EXISTS user_roles_role_check;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'user_roles_role_fkey') THEN
        ALTER TABLE control.user_roles ADD CONSTRAINT user_roles_role_fkey
            FOREIGN KEY (role) REFERENCES control.roles (name) ON DELETE CASCADE;
    END IF;
END $$;
"""

# What the gateway's own login may do: read tokens, users (not their password hashes), roles and grants,
# record when tokens were last used, write the statement log, report its own status and take the kills
# left for it. Nothing else, not even the lake's catalog.
GATEWAY_GRANTS = """
GRANT USAGE ON SCHEMA control TO {role};
GRANT SELECT (id, user_id, token_hash, expires_at, last_used_at) ON control.api_tokens TO {role};
GRANT SELECT (id, username, disabled, kind) ON control.users TO {role};  -- not password hashes
GRANT SELECT (user_id, role) ON control.user_roles TO {role};
GRANT SELECT (name, permissions) ON control.roles TO {role};
GRANT SELECT (role, schema_name, table_name, privilege) ON control.data_grants TO {role};
GRANT SELECT (role, connector) ON control.connector_grants TO {role};
GRANT SELECT (name, role, enabled, tables) ON control.connectors TO {role};  -- not their options or secrets
GRANT UPDATE (last_used_at) ON control.api_tokens TO {role};
GRANT INSERT ON control.statement_log TO {role};
GRANT INSERT, UPDATE ON control.gateways TO {role};
GRANT SELECT (gateway) ON control.gateways TO {role};  -- to find its own row
GRANT DELETE ON control.query_kills TO {role};
GRANT SELECT (gateway, query_id, requested_by) ON control.query_kills TO {role};
"""


def connect():
    return psycopg.connect(DSN, autocommit=True, row_factory=dict_row)


def lock(conn, name):
    """Take a transaction-scoped advisory lock shared with every control plane and worker."""
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", [name])


def audit(conn, actor, action, target, **detail):
    conn.execute("INSERT INTO control.audit_log (actor, action, target, detail) VALUES (%s, %s, %s, %s)",
                 [actor, action, target, Jsonb(detail) if detail else None])


def gateway_role(conn):
    """Create or update the gateway's own database login: it reads tokens, users, roles and grants, records when
    tokens were last used, and writes the statement log, and nothing else. Skipped without GATEWAY_PG_USER."""
    user, password = env.get("GATEWAY_PG_USER"), env.get("GATEWAY_PG_PASSWORD")
    if not user:
        return
    if not password:
        raise SystemExit("GATEWAY_PG_PASSWORD must be set with GATEWAY_PG_USER")
    role = pgsql.Identifier(user)
    exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", [user]).fetchone()
    can = conn.execute("SELECT rolsuper OR rolcreaterole AS ok FROM pg_roles WHERE rolname = current_user").fetchone()["ok"]
    if can:
        verb = "ALTER" if exists else "CREATE"
        conn.execute(pgsql.SQL(verb + " ROLE {} LOGIN NOINHERIT PASSWORD {}").format(role, pgsql.Literal(password)))
    elif not exists:
        raise SystemExit(f"Create the PostgreSQL role {user} (LOGIN, with GATEWAY_PG_PASSWORD) or give "
                         f"{env.get('PG_USER') or 'this login'} CREATEROLE; or leave GATEWAY_PG_USER empty")
    conn.execute(pgsql.SQL(GATEWAY_GRANTS).format(role=role))


def db():
    with connect() as conn:
        yield conn


DB = Annotated[psycopg.Connection, Depends(db)]
