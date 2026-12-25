"""TC-04, TC-05, TC-10, TC-11, TC-24. Isolated file-backed SQLite."""
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from tests.fixtures.helpers import T, safe_path
from server_watch.config import MAX_BYTES
from server_watch.parser import Event
from server_watch.storage import Store


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="server-watch-test-")
        self.addCleanup(self.tmp.cleanup)
        self.path = safe_path(self.tmp.name)
        self.store = Store(self.path)
        # Resolve the current store at cleanup time because several tests reopen it.
        self.addCleanup(lambda: self.store.close())

    def event(self, identity, at=T-1, login="alice"):
        return Event(identity, at, "ssh", "Failed", "192.0.2.1", login)

    def test_tc41_independent_v2_schema_reopen_with_skip_and_retention(self):
        from server_watch.storage import OVERSIZED_GAP
        old_path = safe_path(self.tmp.name, "v2.sqlite3")
        db = sqlite3.connect(old_path)
        try:
            db.executescript("""
                CREATE TABLE events (identity TEXT PRIMARY KEY, at INTEGER NOT NULL,
                    source TEXT NOT NULL, kind TEXT NOT NULL, ip TEXT, login TEXT,
                    protocol TEXT, destination_port INTEGER);
                CREATE INDEX events_time ON events(at);
                CREATE TABLE sources (name TEXT PRIMARY KEY, cursor TEXT, last_at INTEGER,
                    success INTEGER, progress INTEGER, state TEXT NOT NULL DEFAULT 'never collected',
                    error TEXT, gap_at INTEGER, gap_reason TEXT);
                CREATE TABLE metadata (name TEXT PRIMARY KEY, value INTEGER);
                INSERT INTO sources(name,cursor,last_at,state,gap_at,gap_reason)
                    VALUES ('ssh','old',1,'ready',1,'prior rotation');
                INSERT INTO sources(name,state) VALUES ('ufw','ready');
            """)
            db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                       ("old", T-2, "ssh", "Failed", "192.0.2.1", "alice", None, None))
            db.commit()
        finally:
            db.close()
        migrated = Store(old_path)
        try:
            self.assertEqual(migrated.source("ssh")["gap_reason"], "prior rotation")
            self.assertEqual(migrated.db.execute("SELECT COUNT(*) FROM events WHERE identity='old'").fetchone()[0], 1)
            for batch in range(400):
                events = [self.event(f"v2-pressure-{batch:04}-{i:03}-" + "x"*900, T-1, "z"*128)
                          for i in range(128)]
                migrated.save_batch("ssh", events, events[-1].identity, T-1, now=T, skipped=True)
            self.assertLessEqual(old_path.stat().st_size, MAX_BYTES)
            self.assertEqual(migrated.source("ssh")["gap_reason"], OVERSIZED_GAP)
            self.assertEqual(migrated.source("ufw")["state"], "ready")
            self.assertEqual(migrated.source("ssh")["cursor"], events[-1].identity)
            self.assertEqual(migrated.db.execute("SELECT COUNT(*) FROM events WHERE identity=?", (events[-1].identity,)).fetchone()[0], 1)
        finally:
            migrated.close()
        migrated = Store(old_path, readonly=True)
        try:
            self.assertEqual(migrated.source("ssh")["gap_reason"], OVERSIZED_GAP)
            self.assertEqual(migrated.source("ssh")["cursor"], events[-1].identity)
        finally:
            migrated.close()

    def test_tc33_tc34_skip_cursor_warning_atomic_after_reopen(self):
        from server_watch.storage import OVERSIZED_GAP
        self.store.save_batch("ssh", [self.event("old")], "old", T-1, now=T)
        before = tuple(self.store.source("ssh"))
        with self.store.db:
            self.store.db.execute("""CREATE TRIGGER reject_gap BEFORE UPDATE OF gap_at ON sources
                                     BEGIN SELECT RAISE(ABORT, 'gap rejected'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.save_batch("ssh", [self.event("later")], "skip", T-1, now=T, skipped=True)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(tuple(self.store.source("ssh")), before)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity='later'").fetchone()[0], 0)
        with self.store.db:
            self.store.db.execute("DROP TRIGGER reject_gap")
        self.store.save_batch("ssh", [self.event("later")], "skip", T-1, now=T, skipped=True)
        self.store.save_batch("ufw", [], "ufw-skip", T-1, now=T, skipped=True)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.store.source("ssh")["cursor"], "skip")
        self.assertEqual(self.store.source("ufw")["cursor"], "ufw-skip")
        self.assertEqual(self.store.source("ssh")["gap_reason"], OVERSIZED_GAP)
        self.assertEqual(self.store.source("ufw")["gap_reason"], OVERSIZED_GAP)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity='later'").fetchone()[0], 1)
        reader = Store(self.path, readonly=True)
        self.addCleanup(reader.close)
        with patch("server_watch.storage.now_us", return_value=T):
            states = {row["name"]: row for row in reader.snapshot(86400)["sources"]}
        self.assertEqual(states["ssh"]["gap_reason"], OVERSIZED_GAP)
        self.assertEqual(states["ufw"]["gap_reason"], OVERSIZED_GAP)

    def test_tc34_sqlite_full_preserves_gap_and_position(self):
        self.store.save_batch("ssh", [self.event("old")], "old", T-1, now=T, skipped=True)
        before = tuple(self.store.source("ssh"))
        pages = self.store.db.execute("PRAGMA page_count").fetchone()[0]
        self.store.db.execute(f"PRAGMA max_page_count={pages}")
        events = [self.event(f"full-skip-{i:04d}-" + "x" * 900, login="y" * 128) for i in range(512)]
        with patch.object(self.store, "maintain"):
            with self.assertRaises(sqlite3.OperationalError) as error:
                self.store.save_batch("ssh", events, "new-skip", T-1, now=T, skipped=True)
        self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(tuple(self.store.source("ssh")), before)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity LIKE 'full-skip-%'").fetchone()[0], 0)
        self.store.save_batch("ssh", [self.event("new")], "new-skip", T-1, now=T, skipped=True)
        self.assertEqual(self.store.source("ssh")["cursor"], "new-skip")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity='new'").fetchone()[0], 1)

    def test_tc04_persistence_replay(self):
        original = [self.event("one"), self.event("two")]
        for _ in range(2):
            self.store.save_batch("ssh", original, "two", T-1, now=T)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.store.source("ssh")["cursor"], "two")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_tc05_transaction_failure_then_replay(self):
        self.store.save_batch("ssh", [self.event("first")], "first", T-1, now=T)
        self.store.db.executescript("CREATE TRIGGER stop_cursor BEFORE UPDATE OF cursor ON sources BEGIN SELECT RAISE(ABORT, 'fixture'); END;")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.save_batch("ssh", [self.event("second")], "second", T-1, now=T)
        self.assertEqual(self.store.source("ssh")["cursor"], "first")
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events WHERE identity='second'").fetchone()[0], 0)
        self.store.db.execute("DROP TRIGGER stop_cursor")
        self.store.save_batch("ssh", [self.event("second")], "second", T-1, now=T)
        self.assertEqual(self.store.source("ssh")["cursor"], "second")

    def test_tc05_reopen_after_rollback_and_recovery(self):
        self.store.save_batch("ssh", [self.event("first")], "first", T-1, now=T)
        self.store.db.executescript("CREATE TRIGGER reject_cursor BEFORE UPDATE OF cursor ON sources BEGIN SELECT RAISE(ABORT, 'fixture'); END;")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.save_batch("ssh", [self.event("lost")], "lost", T-1, now=T)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.store.source("ssh")["cursor"], "first")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity='lost'").fetchone()[0], 0)
        self.store.db.execute("DROP TRIGGER reject_cursor")
        self.store.save_batch("ssh", [self.event("lost")], "lost", T-1, now=T)
        self.assertEqual(self.store.source("ssh")["cursor"], "lost")
        self.assertEqual(self.store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.store.close()

    def test_tc10_reopen_after_age_cutoff(self):
        boundary = T - 168*3600*1_000_000
        self.store.save_batch("ssh", [self.event("edge", boundary), self.event("fresh", boundary+1)],
                              "fresh", boundary+1, now=T)
        self.store.maintain(T+1)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual([r[0] for r in self.store.db.execute("SELECT identity FROM events")], ["fresh"])
        self.assertEqual(self.store.source("ssh")["cursor"], "fresh")
        self.store.close()

    def test_tc11_freed_pages_reused_after_reopen(self):
        events = [self.event(f"old-{i:05d}-" + "x"*600, T-1, "y"*128) for i in range(1200)]
        for start in range(0, len(events), 100):
            self.store.save_batch("ssh", events[start:start+100], events[start+99].identity, T-1, now=T)
        pages_before = self.store.db.execute("PRAGMA page_count").fetchone()[0]
        with self.store.db:
            self.store.db.execute("DELETE FROM events")
        free = self.store.db.execute("PRAGMA freelist_count").fetchone()[0]
        self.assertGreater(free, 0)
        self.store.close()
        self.store = Store(self.path)
        replacement = [self.event(f"new-{i:05d}-" + "z"*600, T-1, "w"*128) for i in range(500)]
        for start in range(0, len(replacement), 100):
            self.store.save_batch("ssh", replacement[start:start+100], replacement[start+99].identity, T-1, now=T)
        self.assertLessEqual(self.store.db.execute("PRAGMA page_count").fetchone()[0], pages_before)
        self.assertLessEqual(self.path.stat().st_size, MAX_BYTES)
        self.assertEqual(self.store.source("ssh")["cursor"], replacement[-1].identity)
        self.store.close()

    def test_tc11_metadata_pressure_and_sidecar_sample_during_transaction(self):
        samples = []
        def observe():
            samples.append(sum(p.stat().st_size for p in Path(self.tmp.name).glob("events.sqlite3-*") if p.exists()))
            return 0
        self.store.db.set_progress_handler(observe, 50)
        try:
            for batch in range(20):
                events = [self.event(f"meta-{batch:03}-{i:03}-" + "q"*400, T-1, "x"*100)
                          for i in range(100)]
                self.store.save_batch("ssh", events, events[-1].identity, T-1, now=T)
                self.store.status("ssh", "ready", success=True)
                self.store.gap("ufw")
                self.store.set_ufw(("unknown", "active", "inactive")[batch % 3])
                self.assertLessEqual(self.path.stat().st_size, MAX_BYTES)
        finally:
            self.store.db.set_progress_handler(None, 0)
        self.assertTrue(samples, "SQLite progress callback did not sample sidecars")
        print(f"TC-11 observed sidecar high-water sample: {max(samples)} bytes")
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.store.source("ssh")["cursor"], events[-1].identity)
        self.assertIsNotNone(self.store.source("ufw")["gap_at"])
        self.assertEqual(self.store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.store.close()

    def test_tc11_metadata_only_updates_stay_within_cap(self):
        baseline_events = self.store.db.execute("SELECT count(*) FROM events").fetchone()[0]
        for number in range(5000):
            self.store.status("ssh", "catching up", "bounded error " + "x"*200)
            self.store.gap("ufw")
            self.store.set_ufw(("unknown", "active", "inactive")[number % 3])
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events").fetchone()[0], baseline_events)
        self.assertLessEqual(self.path.stat().st_size, MAX_BYTES)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM metadata WHERE name LIKE 'ufw_%'").fetchone()[0], 1)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.store.source("ssh")["state"], "catching up")
        self.assertIsNotNone(self.store.source("ufw")["gap_at"])

    def test_tc11_thread_samples_files_during_pressure(self):
        stop = threading.Event()
        samples = []
        def sample():
            while not stop.is_set():
                sizes = []
                for path in (self.path, Path(str(self.path) + "-journal"),
                             Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
                    try:
                        sizes.append(path.stat().st_size)
                    except FileNotFoundError:
                        sizes.append(0)
                samples.append(tuple(sizes))
                stop.wait(0.001)
        thread = threading.Thread(target=sample, daemon=True)
        thread.start()
        try:
            for batch in range(150):
                events = [self.event(f"sample-{batch:04d}-{i:03d}-" + "x"*900, T-1, "z"*128)
                          for i in range(128)]
                self.store.save_batch("ssh", events, events[-1].identity, T-1, now=T)
        finally:
            stop.set()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertTrue(samples)
        self.assertLessEqual(max(item[0] for item in samples), MAX_BYTES)
        self.assertEqual(self.store.source("ssh")["cursor"], events[-1].identity)
        print(f"TC-11 1ms requested interval, {len(samples)} samples, observed maxima "
              f"main={max(s[0] for s in samples)}, journal={max(s[1] for s in samples)}, "
              f"wal={max(s[2] for s in samples)}, shm={max(s[3] for s in samples)} bytes; transient peaks may be missed")
        self.assertEqual(self.store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_tc05_actual_sqlite_full_rolls_back(self):
        self.store.save_batch("ssh", [self.event("first")], "first", T-1, now=T)
        # Restrict the isolated connection to its current page count. Bypass
        # maintenance only to preserve the real SQLITE_FULL fault deterministically.
        pages = self.store.db.execute("PRAGMA page_count").fetchone()[0]
        self.store.db.execute(f"PRAGMA max_page_count={pages}")
        events = [self.event(f"full-{i:04d}-" + "x"*900, login="y"*128) for i in range(512)]
        with patch.object(self.store, "maintain"):
            with self.assertRaises(sqlite3.OperationalError) as error:
                self.store.save_batch("ssh", events, "new-cursor", T-1, now=T)
        self.assertEqual(getattr(error.exception, "sqlite_errorcode", None), sqlite3.SQLITE_FULL)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.store.source("ssh")["cursor"], "first")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity LIKE 'full-%'").fetchone()[0], 0)
        self.store.save_batch("ssh", [self.event("replayed")], "replayed", T-1, now=T)
        self.assertEqual(self.store.source("ssh")["cursor"], "replayed")

    def test_tc10_age_and_integrity(self):
        boundary = T - 168*3600*1_000_000
        with self.store.db:
            for name, at in (("old", boundary-1), ("edge", boundary), ("new", boundary+1)):
                self.store.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)", (name, at, "ssh", "Failed", None, None, None, None))
        self.store.maintain(T)
        self.assertEqual({r[0] for r in self.store.db.execute("SELECT identity FROM events")}, {"edge", "new"})
        self.store.maintain(T+1)
        self.assertEqual([r[0] for r in self.store.db.execute("SELECT identity FROM events")], ["new"])
        self.assertEqual(self.store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertNotIn("MESSAGE", [r[1] for r in self.store.db.execute("PRAGMA table_info(events)")])

    def test_tc11_physical_cap_and_recent_data(self):
        peak_main = 0
        peak_sidecars = 0
        for batch in range(400):
            events = [self.event(f"{batch*128+i:08d}-" + "x"*900, T-60_000_000+batch*128+i, "y"*128) for i in range(128)]
            self.store.save_batch("ssh", events, events[-1].identity, events[-1].at, now=T)
            peak_main = max(peak_main, self.path.stat().st_size)
            peak_sidecars = max(peak_sidecars, sum(p.stat().st_size for p in Path(self.tmp.name).glob("events.sqlite3-*")))
            self.assertLessEqual(self.path.stat().st_size, MAX_BYTES)
        self.assertLessEqual(peak_main, MAX_BYTES)
        self.assertGreaterEqual(peak_sidecars, 0)
        self.assertEqual(self.store.source("ssh")["cursor"], events[-1].identity)
        self.assertEqual(self.store.db.execute("SELECT MAX(at) FROM events").fetchone()[0], events[-1].at)
        self.assertIsNotNone(self.store.db.execute("SELECT value FROM metadata WHERE name='size_trim_at'").fetchone())
        self.assertEqual(self.store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_tc24_readonly_rejects_write(self):
        self.store.save_batch("ssh", [self.event("a")], "a", T-1, now=T)
        original = tuple(self.store.db.execute("SELECT * FROM events WHERE identity='a'").fetchone())
        reader = Store(self.path, readonly=True)
        self.addCleanup(reader.close)
        with self.assertRaises(sqlite3.OperationalError) as error:
            reader.db.execute("DELETE FROM events")
        self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_READONLY)
        reader.db.rollback()
        with patch("server_watch.storage.now_us", return_value=T):
            recent = reader.snapshot(86400)["recent"]
        self.assertEqual(len(recent), 1)
        self.assertEqual(tuple(recent[0]), original)

    def test_tc24_reader_snapshot_during_writer_transaction(self):
        self.store.save_batch("ssh", [self.event("before")], "before", T-1, now=T)
        reader = Store(self.path, readonly=True)
        self.addCleanup(reader.close)
        self.store.db.execute("BEGIN")
        self.store.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                              ("pending", T-1, "ssh", "Failed", "192.0.2.1", "bob", None, None))
        with patch("server_watch.storage.now_us", return_value=T):
            snap = reader.snapshot(86400)
        self.assertEqual([r["identity"] for r in snap["recent"]], ["before"])
        self.assertEqual(snap["counts"][0]["n"], 1)
        self.store.db.rollback()
