"""Runs import_tables against a local DuckDB that stands in for the lake and for PostgreSQL:
python3 -m unittest worker/test_import_tables.py (needs duckdb and pytz)."""
import sys
import unittest
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).parent))
from import_tables import import_all  # noqa: E402


class ImportTables(unittest.TestCase):
    def setUp(self):
        self.db = duckdb.connect()
        self.db.execute("""
            ATTACH ':memory:' AS lake;
            CREATE SCHEMA shop;
            CREATE MACRO postgres_query(db, q) AS TABLE FROM query(q);
            CREATE TABLE shop.orders (id INTEGER, total INTEGER, "Updated At" TIMESTAMPTZ);
            INSERT INTO shop.orders VALUES (1, 10, '2026-01-01 10:00+00'), (2, 20, '2026-01-01 11:00+00');
            CREATE TABLE shop.zones AS SELECT 1 AS id""")
        self.orders = {"source_schema": "shop", "source_table": "orders", "lake_table": "shop_orders",
                       "updated_column": "Updated At", "key_columns": ["id"], "made": False, "reload": False}
        self.zones = {**self.orders, "source_table": "zones", "lake_table": "shop_zones", "updated_column": None,
                      "key_columns": []}

    def sync(self, *tables):
        """One run. Returns each table's (status, message), and marks the copied ones made, as the worker does."""
        saved, self.ran = [], []

        def run(sql):
            self.ran.append(sql)
            return self.db.execute(sql).fetchall()

        def columns(sql):
            return {d[0]: str(d[1]) for d in self.db.execute(sql + " LIMIT 0").description}
        ok = import_all(run, columns, {"connector": "pos", "schema": "src_pos", "tables": tables}, saved.append)
        self.assertEqual(ok, all(r["status"] == "success" for r in saved[-1]))
        for t, r in zip(tables, saved[-1]):
            t["made"] = t["made"] or r["status"] == "success"
        return [(r["status"], r["message"]) for r in saved[-1]]

    def lake(self, what="id, total", table="shop_orders"):
        return self.db.execute(f"SELECT {what} FROM lake.src_pos.{table} ORDER BY ALL").fetchall()

    def test_changed_rows_replace_their_old_version(self):
        self.assertEqual(self.sync(self.orders), [("success", "2 rows, first copy")])
        self.db.execute("""UPDATE shop.orders SET total = 25, "Updated At" = '2026-01-02 09:00+00' WHERE id = 2;
                           INSERT INTO shop.orders VALUES (3, 30, '2026-01-02 10:00+00')""")
        self.assertEqual(self.sync(self.orders), [("success", "2 rows added or changed, 3 in all")])
        self.assertEqual(self.lake(), [(1, 10), (2, 25), (3, 30)])
        self.assertEqual(self.sync(self.orders), [("success", "0 rows added or changed, 3 in all")])

    def test_only_rows_past_the_copys_newest_value_are_read(self):
        self.sync(self.orders)
        self.db.execute("UPDATE shop.orders SET total = 99 WHERE id = 1")  # an edit that leaves the column alone
        self.sync(self.orders)
        self.assertEqual(self.lake(), [(1, 10), (2, 20)])
        self.assertIn('WHERE "Updated At" >= ', next(q for q in self.ran if q.startswith("MERGE")))

    def test_a_row_committed_late_is_still_picked_up(self):
        self.sync(self.orders)
        self.db.execute("INSERT INTO shop.orders VALUES (3, 30, '2026-01-01 10:55+00')")
        self.assertEqual(self.sync(self.orders), [("success", "1 rows added or changed, 3 in all")])

    def test_a_row_dated_in_the_future_hides_no_later_change(self):
        self.db.execute("INSERT INTO shop.orders VALUES (9, 90, '2999-01-01 00:00+00')")
        self.sync(self.orders)
        self.db.execute("INSERT INTO shop.orders VALUES (3, 30, '2026-01-02 10:00+00')")
        self.assertEqual(self.sync(self.orders), [("success", "1 rows added or changed, 4 in all")])

    def test_changed_columns_stop_the_run_until_it_is_run_in_full(self):
        self.sync(self.orders, self.zones)
        self.db.execute("ALTER TABLE shop.orders DROP COLUMN total")
        (status, message), zones = self.sync(self.orders, self.zones)
        self.assertEqual((status, zones), ("error", ("skipped", None)))
        self.assertIn("dropped total", message)
        self.assertEqual(self.lake(), [(1, 10), (2, 20)])  # the copy stays as it was
        self.orders["reload"] = True
        self.assertEqual(self.sync(self.orders, self.zones)[0],
                         ("success", "2 rows, copied in full; columns changed: dropped total"))

    def test_a_replaced_table_follows_the_source(self):
        self.sync(self.zones)
        self.db.execute("ALTER TABLE shop.zones ADD COLUMN name VARCHAR; DELETE FROM shop.zones")
        self.assertEqual(self.sync(self.zones), [("success", "0 rows, copied in full; columns changed: added name")])
        self.assertEqual(self.lake("*", "shop_zones"), [])

    def test_a_table_someone_else_made_is_never_replaced(self):
        self.db.execute("CREATE SCHEMA lake.src_pos; CREATE TABLE lake.src_pos.shop_orders AS SELECT 7 AS mine")
        (status, message), = self.sync(self.orders)
        self.assertEqual(status, "error")
        self.assertIn("no finished import made it", message)
        self.assertEqual(self.lake("mine"), [(7,)])


if __name__ == "__main__":
    unittest.main()
