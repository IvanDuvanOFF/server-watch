"""TC-44 and TC-45: event-time retention and atomic size eviction."""
import sqlite3
import tempfile
import unittest

from tests.fixtures.helpers import T, safe_path
from server_watch.config import MAX_BYTES, MAX_PAGES
from server_watch.parser import Event
from server_watch.storage import Store


class RetentionRegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="server-watch-review-")
        self.addCleanup(self.tmp.cleanup)
        self.path = safe_path(self.tmp.name)
        self.store = self.open_store()

    def open_store(self):
        store = Store(self.path)
        self.addCleanup(store.close)
        return store

    def reopen(self):
        self.store.close()
        self.store = self.open_store()

    def rows(self, table):
        return [tuple(row) for row in self.store.db.execute(
            f"SELECT * FROM {table} ORDER BY 1"
        )]

    def seed_near_reserve(self):
        """Create bounded, independent fixture data at the real reserve threshold."""
        self.assertEqual(MAX_BYTES, 52_428_800)
        self.store.save_batch("ssh", [], "ssh-baseline", T - 2_000_000, now=T)
        self.store.save_batch("ufw", [], "ufw-baseline", T - 3_000_000, now=T)
        target = MAX_PAGES - 256
        count = 0
        for batch in range(600):
            entries = []
            for i in range(128):
                identity = f"recent-{batch:04d}-{i:03d}-" + "x" * 900
                entries.append((identity, T - 2_000_000, "ssh", "Failed",
                                "192.0.2.1", "u" * 128, None, None))
            with self.store.db:
                self.store.db.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)", entries)
            count += len(entries)
            pages = self.store.db.execute("PRAGMA page_count").fetchone()[0]
            free = self.store.db.execute("PRAGMA freelist_count").fetchone()[0]
            if pages - free >= target:
                break
        self.assertGreater(count, 0)
        self.assertGreaterEqual(pages - free, target,
                                f"seed failed to reach reserve: pages={pages}, free={free}")
        self.assertLessEqual(self.path.stat().st_size, MAX_BYTES)
        self.assertEqual(self.store.db.execute("PRAGMA max_page_count").fetchone()[0], MAX_PAGES)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], count)
        return self.rows("events")

    def event(self, identity, at, source):
        kind = "Failed" if source == "ssh" else "UFW BLOCK"
        return Event(identity, at, source, kind, "192.0.2.2", "user")

    def test_tc44_older_backfill_preserves_recent_history(self):
        baseline = self.seed_near_reserve()
        baseline_ids = {row[0] for row in baseline}
        self.store.maintain(T)
        old = self.event("old-ufw", T - 3_000_000, "ufw")
        self.store.save_batch("ufw", [old], "ufw-old-cursor", old.at, now=T)
        self.assertEqual(self.rows("events"), baseline)
        self.assertEqual(self.store.source("ssh")["cursor"], "ssh-baseline")
        self.assertEqual(self.store.source("ufw")["cursor"], "ufw-old-cursor")
        self.assertIsNotNone(self.store.db.execute(
            "SELECT value FROM metadata WHERE name='size_trim_at'"
        ).fetchone())
        first_frontier = self.store.db.execute(
            "SELECT value FROM metadata WHERE name='size_trim_event_at'"
        ).fetchone()[0]

        fresh = self.event("fresh-ufw", T - 1_000_000, "ufw")
        self.store.save_batch("ufw", [fresh], "ufw-fresh-cursor", fresh.at, now=T)
        after_fresh = self.rows("events")
        after_ids = {row[0] for row in after_fresh}
        removed = baseline_ids - after_ids
        self.assertTrue(removed, "fresh insertion did not force size eviction")
        self.assertIn(fresh.identity, after_ids)
        self.assertTrue(all(row[1] <= fresh.at for row in baseline if row[0] in removed))
        self.assertGreater(self.store.db.execute("PRAGMA freelist_count").fetchone()[0], 0,
                           "no reusable free pages for the second backfill")
        self.assertLessEqual(self.path.stat().st_size, MAX_BYTES)
        second_frontier = self.store.db.execute(
            "SELECT value FROM metadata WHERE name='size_trim_event_at'"
        ).fetchone()[0]
        self.assertGreaterEqual(second_frontier, first_frontier)

        self.reopen()
        older = self.event("older-ufw", T - 4_000_000, "ufw")
        self.store.save_batch("ufw", [older], "ufw-older-cursor", older.at, now=T)
        self.assertEqual(self.rows("events"), after_fresh)
        self.assertEqual(self.store.source("ufw")["cursor"], "ufw-older-cursor")
        self.assertEqual(self.store.source("ssh")["cursor"], "ssh-baseline")
        self.assertGreaterEqual(self.store.db.execute(
            "SELECT value FROM metadata WHERE name='size_trim_event_at'"
        ).fetchone()[0], second_frontier)
        self.assertIsNotNone(self.store.db.execute(
            "SELECT value FROM metadata WHERE name='size_trim_at'"
        ).fetchone())
        self.reopen()
        self.assertEqual(self.rows("events"), after_fresh)
        self.assertEqual(self.store.source("ssh")["cursor"], "ssh-baseline")
        self.assertEqual(self.store.source("ufw")["cursor"], "ufw-older-cursor")
        self.assertIsNotNone(self.store.db.execute(
            "SELECT value FROM metadata WHERE name='size_trim_event_at'"
        ).fetchone())
        self.assertEqual(self.store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertLessEqual(self.path.stat().st_size, MAX_BYTES)

    def test_tc45_eviction_marker_and_cursor_roll_back(self):
        baseline = self.seed_near_reserve()
        before_sources = self.rows("sources")
        before_meta = self.rows("metadata")
        self.assertNotIn("size_trim_event_at", {row[0] for row in before_meta})
        baseline_count = len(baseline)
        trigger = f"""
            CREATE TRIGGER review_stop_cursor BEFORE UPDATE OF cursor ON sources
            BEGIN
                SELECT CASE
                    WHEN (SELECT count(*) FROM events WHERE identity LIKE 'recent-%') < {baseline_count}
                     AND EXISTS (SELECT 1 FROM metadata WHERE name='size_trim_at')
                     AND EXISTS (SELECT 1 FROM metadata WHERE name='size_trim_event_at')
                    THEN RAISE(ABORT, 'fixture: eviction and marker observed')
                    ELSE RAISE(ABORT, 'fixture: eviction or marker missing')
                END;
            END
        """
        with self.store.db:
            self.store.db.execute(trigger)
        fresh = self.event("fresh-rollback", T - 1_000_000, "ufw")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "fixture: eviction and marker observed"):
            self.store.save_batch("ufw", [fresh], "rollback-cursor", fresh.at, now=T)
        self.reopen()
        self.assertEqual(self.rows("events"), baseline)
        self.assertEqual(self.rows("sources"), before_sources)
        self.assertEqual(self.rows("metadata"), before_meta)
        self.assertIsNone(self.store.db.execute(
            "SELECT identity FROM events WHERE identity=?", (fresh.identity,)
        ).fetchone())
        with self.store.db:
            self.store.db.execute("DROP TRIGGER review_stop_cursor")
        self.store.save_batch("ufw", [fresh], "rollback-cursor", fresh.at, now=T)
        self.reopen()
        after = self.rows("events")
        self.assertIn(fresh.identity, {row[0] for row in after})
        self.assertTrue({row[0] for row in baseline} - {row[0] for row in after})
        self.assertEqual(self.store.source("ufw")["cursor"], "rollback-cursor")
        self.assertEqual(self.store.source("ssh")["cursor"], "ssh-baseline")
        for key in ("size_trim_at", "size_trim_event_at"):
            self.assertIsNotNone(self.store.db.execute(
                "SELECT value FROM metadata WHERE name=?", (key,)
            ).fetchone(), key)
        self.assertEqual(self.store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertLessEqual(self.path.stat().st_size, MAX_BYTES)
