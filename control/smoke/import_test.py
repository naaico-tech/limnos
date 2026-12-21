"""A scheduled import of a real PostgreSQL source, end to end (`make import-smoke`): replacing, adding changed rows,
stopping on a changed column, running in full, and the schedule itself. `add` makes the source, a throwaway database
beside the catalog; the Quack servers then need a restart to mount it, and `run` does the rest and cleans up."""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import psycopg

URL, ADMIN_DSN = os.environ["CONTROL_URL"], os.environ["SOURCE_ADMIN_DSN"]
NAME, LAKE, READER_PASSWORD = "synctest", "src_synctest", "throwaway-smoke"
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
failures = 0


def check(what, ok, detail=""):
    global failures
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else f": {str(detail)[:600]}"), flush=True)


def call(path, form=None):
    """GET path, or POST form to it. Returns (status, JSON body)."""
    data = None if form is None else urllib.parse.urlencode(form, doseq=True).encode()
    try:
        with opener.open(urllib.request.Request(URL + path, data=data, headers={"Accept": "application/json"})) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def html(path):
    with opener.open(urllib.request.Request(URL + path, headers={"Accept": "text/html"})) as r:
        return r.read().decode()


def source(sql, dbname=NAME):
    with psycopg.connect(ADMIN_DSN, dbname=dbname, autocommit=True) as conn:
        conn.execute(sql)


def sign_in():
    """As the first admin, whose password control-smoke changes at its first sign-in."""
    first = os.environ["CONTROL_ADMIN_PASSWORD"]
    if call("/login", {"username": "admin", "password": first})[0] == 200:
        call("/password", {"current": first, "new": first + "-smoke"})
    if call("/login", {"username": "admin", "password": first + "-smoke"})[0] != 200:
        sys.exit("cannot sign in as admin")


def add():
    for c in call("/connectors")[1]["connectors"]:  # what a run that was cut off left behind
        if c["name"] == NAME:
            call(f"/connectors/{c['id']}/delete", {})
    _, body = call("/queries", {"sql": f"DROP SCHEMA IF EXISTS lake.{LAKE} CASCADE"})
    check("no copies are left from an earlier run", not body.get("error"), body)
    source(f"DROP DATABASE IF EXISTS {NAME} WITH (FORCE)", "ducklake")
    source(f"DROP ROLE IF EXISTS {NAME}_reader", "ducklake")
    source(f"CREATE DATABASE {NAME}", "ducklake")
    # orders has a column of each kind whose type could come back from the lake as another, which would read as a change.
    source(f"""CREATE ROLE {NAME}_reader LOGIN PASSWORD '{READER_PASSWORD}';
        CREATE TYPE mood AS ENUM ('ok', 'bad');
        CREATE TABLE orders (region text, id int, amount numeric(10,2), raw numeric, m mood, u uuid DEFAULT gen_random_uuid(),
            j jsonb, tags text[], ip inet, small smallint, f real, b bytea, t time, created_at timestamptz DEFAULT now(),
            updated_at timestamptz DEFAULT now(), PRIMARY KEY (region, id));
        INSERT INTO orders (region, id, amount, raw, m, j, tags, ip, small, f, b, t, updated_at)
            SELECT 'eu', g, 1, g / 3.0, 'ok', '{{"a": 1}}', '{{x,y}}', '10.0.0.1', 1, 1.5, '\\x01', '10:00', now() - interval '1 day'
            FROM generate_series(1, 5000) g;
        CREATE TABLE days (id int PRIMARY KEY, changed date, n int);
        INSERT INTO days SELECT g, current_date - 5, g FROM generate_series(1, 10) g;
        CREATE TABLE logs (at timestamptz, msg text);
        INSERT INTO logs VALUES (now(), 'one');
        CREATE TABLE plain (id int PRIMARY KEY, changed timestamp, n int);
        INSERT INTO plain SELECT g, now()::timestamp - interval '3 days', g FROM generate_series(1, 10) g;
        GRANT SELECT ON ALL TABLES IN SCHEMA public TO {NAME}_reader""")
    status, body = call("/connectors", {"name": NAME, "type": "postgres", "role": "source", "postgres.host": "postgres",
                                        "postgres.database": NAME, "postgres.user": f"{NAME}_reader",
                                        "postgres.password": READER_PASSWORD})
    check("a PostgreSQL source is added", status == 200, body)


def run():
    cid = next(c["id"] for c in call("/connectors")[1]["connectors"] if c["name"] == NAME)

    def sync(tables, updated, cron="0 2 1 1 *"):
        return call(f"/connectors/{cid}/sync", {"table": [json.dumps(["public", t]) for t in tables], "cron": cron,
                                                "updated": [json.dumps(["public", *u]) for u in updated]})

    for what, *updated in (("a table without a primary key", "logs", "at"),
                           ("a column that isn't a date or timestamp", "orders", "amount")):
        status, body = sync([updated[0]], [updated])
        check(f"adding changed rows is refused for {what}", status == 400 and "primary key" in body["detail"], body)
    _, body = call(f"/connectors/{cid}/tables")
    offered = next(t for t in body["tables"] if t["name"] == "orders")["updated_choices"]
    check("the Tables page offers the time columns and warns about a creation time",
          [(c["name"], c["creation"]) for c in offered] == [("created_at", True), ("updated_at", False)], offered)
    status, body = sync(["orders", "days", "logs", "plain"],
                        [("orders", "updated_at"), ("days", "changed"), ("plain", "changed")])
    check("a scheduled import is created", status == 200, body)
    pid = body["id"]

    account = next(u for u in call("/users")[1]["users"] if u["username"] == f"import-project-{pid}")
    call("/roles", {"name": "synctest", "label": "Import smoke", "permissions": ["sql.run"]})
    call("/roles/synctest/grants", {"schema": LAKE, "privilege": "write"})
    call("/roles/synctest/connector-grants", {"connector": NAME})
    status, body = call(f"/users/{account['id']}/roles", {"roles": ["synctest"]})
    check("its service account gets a role", status == 200, body)

    def finished(rid):
        deadline = time.time() + 180
        while (r := call(f"/runs/{rid}")[1]["run"])["status"] not in ("success", "failed") and time.time() < deadline:
            time.sleep(1)
        return r["status"], {x["unique_id"].split(".")[-1]: (x["status"], x["message"] or "") for x in r["results"] or []}

    def go(**form):
        return finished(call(f"/projects/{pid}/run", form)[1]["id"])

    status, r = go()
    check("the first run copies every table", status == "success" and r["orders"][1] == "5,000 rows, first copy", r)
    source("""UPDATE orders SET amount = 777, updated_at = now() WHERE id <= 3;
              INSERT INTO orders (region, id, amount) VALUES ('us', 1, 5);
              UPDATE days SET n = 99, changed = current_date WHERE id = 1;
              INSERT INTO plain VALUES (11, now()::timestamp, 1);
              INSERT INTO logs VALUES (now(), 'two')""")
    status, r = go()
    check("the next run adds only the changed rows",
          status == "success" and r["orders"][1] == "4 rows added or changed, 5,001 in all"
          and r["days"][1] == "1 rows added or changed, 10 in all" and r["plain"][1] == "1 rows added or changed, 11 in all", r)
    check("and replaces the table without a last-updated column", r.get("logs", ("", ""))[1] == "2 rows, copied in full", r)
    _, body = call("/queries", {"sql": "SELECT count(*), count(*) FILTER (amount = 777), count(DISTINCT (region, id)) "
                                       f"FROM lake.{LAKE}.orders"})
    check("edited rows took their old version's place", (body.get("result") or {}).get("rows") == [[5001, 3, 5001]], body)
    status, r = go()
    check("a run with nothing new changes nothing", status == "success" and r["orders"][1].startswith("0 rows"), r)

    source("ALTER TABLE orders DROP COLUMN small; ALTER TABLE logs ADD COLUMN level int")
    status, r = go()
    check("a replaced table follows the source's columns", r["logs"][0] == "success" and "added level" in r["logs"][1], r)
    check("a dropped column stops the run at that table",
          status == "failed" and r["orders"][0] == "error" and "dropped small" in r["orders"][1], r)
    check("and the tables after it are skipped", r["plain"][0] == "skipped", r)
    status, r = go(full="true")
    check("Run in full copies it again", status == "success" and "columns changed: dropped small" in r["orders"][1], r)
    status, r = go()
    check("after which runs add changed rows again", status == "success" and r["orders"][1].startswith("0 rows"), r)

    def failed_imports():
        return [(i["source_table"], i["connector"]) for i in call("/")[1]["attention"]["imports"] if i["connector"] == NAME]

    def by_hand(*tables):
        status, body = call(f"/connectors/{cid}/import", {"table": [json.dumps(["public", t]) for t in tables],
                                                          "schema": LAKE})
        return finished(body["id"]) if status == 200 else (status, body)

    def newest_copy(by=None):  # of plain, in the statement log: the gateway writes it every few seconds
        return next((q for q in call("/queries")[1]["history"] if f'"{LAKE}"."plain"' in q["sql"]
                     and by in (None, q["username"])), {})

    before = newest_copy().get("id", 0)
    status, r = by_hand("plain")
    check("an import by hand is a run of the same project that copies only the ticked tables",
          status == "success" and list(r) == ["plain"] and call(f"/projects/{pid}")[1]["runs"][0]["requested_by"] == "admin",
          (status, r))
    deadline = time.time() + 30
    while (copied := newest_copy("admin")).get("id", 0) <= before and time.time() < deadline:
        time.sleep(1)
    check("as the user who asked, with a token of the run's", copied.get("id", 0) > before, copied)
    source(f"REVOKE SELECT ON logs FROM {NAME}_reader")
    status, r = by_hand("logs")
    check("an import by hand fails once its login can't read the table", status == "failed" and r["logs"][0] == "error", r)
    check("and Home lists the failed run, not the table as well", failed_imports() == [], failed_imports())
    status, r = by_hand("plain")
    check("once a later run succeeds, Home lists the table", status == "success" and failed_imports() == [("logs", NAME)]
          and f"{NAME}.public.logs" in html("/"), failed_imports())
    source(f"GRANT SELECT ON logs TO {NAME}_reader")
    status, r = by_hand("logs")
    check("until it is imported again", status == "success" and failed_imports() == [], (status, r))

    before = {x["id"] for x in call(f"/projects/{pid}")[1]["runs"]}
    status, body = sync(["orders"], [("orders", "updated_at")], "* * * * *")
    check("saving it again keeps the project", status == 200 and body["id"] == pid, body)
    deadline, new = time.time() + 120, []
    while not new and time.time() < deadline:
        time.sleep(2)
        new = [x for x in call(f"/projects/{pid}")[1]["runs"] if x["id"] not in before]
    status, r = finished(new[-1]["id"]) if new else ("not queued", {})
    check("the schedule runs it by itself, with the tables it has now", status == "success" and list(r) == ["orders"], (status, r))
    for path, text in ((f"/projects/{pid}?tab=tables", "Run in full"), (f"/connectors/{cid}/tables", "a creation time?"),
                       (f"/data/lake/{LAKE}/orders", "adds the rows changed")):
        check(f"the page {path.split('?')[0]} says how it is copied", text in html(path))

    status, body = call(f"/connectors/{cid}/delete", {})
    check("deleting the source stops its schedule",
          status == 200 and call(f"/projects/{pid}?tab=schedule")[1]["schedules"] == [], body)
    _, body = call("/queries", {"sql": f"DROP SCHEMA lake.{LAKE} CASCADE"})
    check("the copies are dropped", not body.get("error"), body)
    source(f"DROP DATABASE {NAME} WITH (FORCE)", "ducklake")
    source(f"DROP ROLE {NAME}_reader", "ducklake")


sign_in()
{"add": add, "run": run}[sys.argv[1]]()
call("/logout", {})  # control-smoke checks that admin has no Queries page session left over
sys.exit(f"{failures} check(s) failed" if failures else 0)
