"""TC-04, TC-06, TC-13, TC-14, TC-16, TC-17."""
import tempfile
import unittest
import os
import tracemalloc
from unittest.mock import patch
from tests.fixtures.helpers import T, record, safe_path
from server_watch import collector
from server_watch.journal import BudgetReached, JournalError, OversizedRecord
from server_watch.storage import Store


def ssh(identity, at=T-1):
    return record(identity, "Failed password for alice from 192.0.2.1 port 50000 ssh2", at)


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="server-watch-test-")
        self.addCleanup(self.tmp.cleanup)
        self.path = safe_path(self.tmp.name)
        self.store = Store(self.path)
        self.addCleanup(self.store.close)
        self.clock = patch("server_watch.collector.now_us", return_value=T)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.storage_clock = patch("server_watch.storage.now_us", return_value=T)
        self.storage_clock.start()
        self.addCleanup(self.storage_clock.stop)

    def test_tc35_exact_budget_counts_skip_not_inclusive_replay(self):
        from server_watch.storage import OVERSIZED_GAP
        self.store.save_batch("ssh", [], "old", T-10, now=T, skipped=True)
        old_gap = self.store.source("ssh")["gap_at"]
        consumed = []
        def stream(source, **options):
            self.assertEqual(options["cursor"], "old")
            for value in (OversizedRecord("old", T-10), ssh("one", T-2),
                          OversizedRecord("limit-skip", T-1), ssh("beyond", T)):
                consumed.append(value)
                yield value
        with patch.object(collector, "SOURCE_RECORDS", 2), patch.object(collector, "stream", stream), \
             patch("server_watch.storage.now_us", return_value=T+1):
            collector.collect_source(self.store, "ssh")
        state = self.store.source("ssh")
        self.assertEqual(len(consumed), 3)
        self.assertEqual(state["cursor"], "limit-skip")
        self.assertEqual(state["state"], "catching up")
        self.assertEqual(state["gap_reason"], OVERSIZED_GAP)
        self.assertGreater(state["gap_at"], old_gap)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity='beyond'").fetchone()[0], 0)

    def test_tc37_mismatch_skip_reopen_and_replay_warning_time(self):
        from server_watch.storage import OVERSIZED_GAP
        self.store.save_batch("ssh", [], "lost", T-9, now=T)
        calls = []
        def mismatch(source, **options):
            calls.append(options["cursor"])
            if options["cursor"]:
                yield ssh("different", T-8)
            else:
                yield OversizedRecord("skip", T-2)
                yield ssh("later", T-1)
        with patch.object(collector, "stream", mismatch):
            collector.collect_source(self.store, "ssh")
        self.assertEqual(calls, ["lost", None])
        self.store.close()
        self.store = Store(self.path)
        self.addCleanup(self.store.close)
        state = self.store.source("ssh")
        warning = (state["gap_at"], state["gap_reason"])
        self.assertEqual(warning[1], OVERSIZED_GAP)
        def replay(source, **options):
            self.assertEqual(options["cursor"], "later")
            yield ssh("later", T-1)
        with patch.object(collector, "stream", replay), patch("server_watch.storage.now_us", return_value=T+10):
            collector.collect_source(self.store, "ssh")
        self.assertEqual((self.store.source("ssh")["gap_at"], self.store.source("ssh")["gap_reason"]), warning)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity='later'").fetchone()[0], 1)

    @unittest.skipUnless(os.name == "posix", "collector lock requires POSIX")
    def test_tc36_inactive_ufw_healthy_peer_and_redacted_diagnostic(self):
        import contextlib
        import io
        self.store.close()
        secret = "PRIVATE-PAYLOAD-MARKER"
        def work(source, **options):
            if source == "ssh":
                from server_watch.journal import RecordReader
                reader = RecordReader()
                yield from reader.feed(b'{"MESSAGE":"' + secret.encode() + b"x" * 70000 + b'"}\n')
                reader.finish()
                return
            yield OversizedRecord("ufw-skip", T-2)
            yield record("ufw-later", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22", T-1)
        stderr = io.StringIO()
        with patch.object(collector.os, "umask"), patch.object(collector, "ufw_state", return_value="inactive"), \
             patch.object(collector, "stream", work), contextlib.redirect_stderr(stderr):
            self.assertEqual(collector.collect(self.path), 1)
        self.assertNotIn(secret, stderr.getvalue())
        check = Store(self.path)
        try:
            self.assertEqual(check.source("ssh")["state"], "read error")
            self.assertEqual(check.source("ufw")["state"], "ready")
            self.assertEqual(check.source("ufw")["cursor"], "ufw-later")
            self.assertIn("ufw_inactive", dict(check.db.execute("SELECT name,value FROM metadata")))
        finally:
            check.close()

    def test_tc33_tc35_final_skips_budget_and_inclusive_resume_both_sources(self):
        from server_watch.storage import OVERSIZED_GAP
        for source in ("ssh", "ufw"):
            with self.subTest(source=source):
                def tail(name, **options):
                    self.assertIsNone(options["cursor"])
                    yield OversizedRecord(source + "-one", T-2)
                    yield OversizedRecord(source + "-two", T-1)
                    raise BudgetReached("fixture")
                with patch.object(collector, "stream", tail):
                    collector.collect_source(self.store, source)
                state = self.store.source(source)
                self.assertEqual(state["cursor"], source + "-two")
                self.assertEqual(state["state"], "catching up")
                self.assertEqual(state["gap_reason"], OVERSIZED_GAP)
                old_gap = (state["gap_at"], state["gap_reason"])
                def resume(name, **options):
                    self.assertEqual(options["cursor"], source + "-two")
                    yield OversizedRecord(source + "-two", T-1)
                    message = ("Failed password for alice from 192.0.2.1 port 50000 ssh2"
                               if source == "ssh" else "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22")
                    yield record(source + "-later", message, T)
                with patch.object(collector, "stream", resume), patch("server_watch.storage.now_us", return_value=T+1):
                    collector.collect_source(self.store, source)
                state = self.store.source(source)
                self.assertEqual(state["cursor"], source + "-later")
                self.assertEqual((state["gap_at"], state["gap_reason"]), old_gap)
                self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity=?",
                                                       (source + "-later",)).fetchone()[0], 1)
                self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity LIKE ?",
                                                       (source + "-%one",)).fetchone()[0], 0)

    def test_tc37_rotation_then_skip_warning_replaces_gap(self):
        from server_watch.storage import OVERSIZED_GAP
        self.store.save_batch("ssh", [], "old", T-100, now=T)
        calls = []
        def replay(source, **options):
            calls.append(options["cursor"])
            if options["cursor"]:
                raise JournalError("cursor unavailable", cursor_missing=True)
            yield OversizedRecord("large", T-2)
            yield ssh("later", T-1)
        with patch.object(collector, "stream", replay):
            collector.collect_source(self.store, "ssh")
        self.assertEqual(calls, ["old", None])
        self.assertEqual(self.store.source("ssh")["cursor"], "later")
        self.assertEqual(self.store.source("ssh")["gap_reason"], OVERSIZED_GAP)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity='later'").fetchone()[0], 1)

    def test_tc33_terminal_skip_reopen_replay_and_new_event(self):
        for source in ("ssh", "ufw"):
            with self.subTest(source=source):
                def tail(name, **options):
                    self.assertIsNone(options["cursor"])
                    yield OversizedRecord(source + "-tail1", T-2)
                    yield OversizedRecord(source + "-tail2", T-1)
                with patch.object(collector, "stream", tail):
                    collector.collect_source(self.store, source)
                self.store.close()
                self.store = Store(self.path)
                try:
                    state = self.store.source(source)
                    self.assertEqual(state["cursor"], source + "-tail2")
                    gap = (state["gap_at"], state["gap_reason"])
                    self.assertIsNotNone(gap[0])
                    def confirmation(name, **options):
                        self.assertEqual(options["cursor"], source + "-tail2")
                        yield OversizedRecord(source + "-tail2", T-1)
                    with patch.object(collector, "stream", confirmation), patch("server_watch.storage.now_us", return_value=T+1):
                        collector.collect_source(self.store, source)
                    self.assertEqual((self.store.source(source)["gap_at"], self.store.source(source)["gap_reason"]), gap)
                    def advance(name, **options):
                        self.assertEqual(options["cursor"], source + "-tail2")
                        yield OversizedRecord(source + "-tail2", T-1)
                        message = ("Failed password for alice from 192.0.2.1 port 50000 ssh2"
                                   if source == "ssh" else "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22")
                        yield record(source + "-after-tail", message, T)
                    with patch.object(collector, "stream", advance):
                        collector.collect_source(self.store, source)
                    self.assertEqual(self.store.source(source)["cursor"], source + "-after-tail")
                    self.assertEqual((self.store.source(source)["gap_at"], self.store.source(source)["gap_reason"]), gap)
                    self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events WHERE identity=?",
                                                           (source + "-after-tail",)).fetchone()[0], 1)
                finally:
                    self.store.close()
                    self.store = Store(self.path)
                    self.addCleanup(self.store.close)

    @unittest.skipUnless(os.name == "posix", "collector lock requires POSIX")
    def test_tc36_peer_continues_when_oversized_metadata_invalid(self):
        self.store.close()
        for failed in ("ssh", "ufw"):
            healthy = "ufw" if failed == "ssh" else "ssh"
            with self.subTest(failed=failed):
                def stream(source, **options):
                    if source == failed:
                        if options["cursor"]:
                            yield record(options["cursor"], "replayed", T-2)
                        raise JournalError("Invalid oversized journal JSON or metadata")
                    if options["cursor"]:
                        yield record(options["cursor"], "replayed", T-2)
                    yield OversizedRecord(healthy + "-skip", T-1)
                    message = ("Failed password for alice from 192.0.2.1 port 50000 ssh2"
                               if healthy == "ssh" else "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22")
                    yield record(healthy + "-healthy", message, T)
                with patch.object(collector.os, "umask"), patch.object(collector, "ufw_state", return_value="unknown"), \
                     patch.object(collector, "stream", stream):
                    self.assertEqual(collector.collect(self.path), 1)
                check = Store(self.path)
                try:
                    self.assertEqual(check.source(failed)["state"], "read error")
                    self.assertEqual(check.source(healthy)["state"], "ready")
                    self.assertEqual(check.source(healthy)["cursor"], healthy + "-healthy")
                    self.assertIn("Oversized journal record skipped", check.source(healthy)["gap_reason"])
                    self.assertEqual(check.db.execute("SELECT COUNT(*) FROM events WHERE identity=?",
                                                     (healthy + "-healthy",)).fetchone()[0], 1)
                finally:
                    check.close()

    def test_tc06_budget_and_irrelevant_progress(self):
        calls = []
        def fake(source, **options):
            calls.append(options)
            yield ssh("one")
            yield record("irrelevant", "ordinary message")
            raise BudgetReached("fixture")
        with patch.object(collector, "stream", fake):
            collector.collect_source(self.store, "ssh")
        state = self.store.source("ssh")
        self.assertEqual(state["cursor"], "irrelevant")
        self.assertEqual(state["state"], "catching up")
        self.assertIsNone(state["success"])
        self.assertEqual(calls[0]["since"], T-168*3600*1_000_000)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_tc06_deadline_persists_pending_batch_and_later_resumes(self):
        observed = []
        def partial(source, **options):
            observed.append(options["deadline"])
            yield ssh("first", T-2)
            yield ssh("second", T-1)
            raise BudgetReached("Source time budget reached")
        with patch.object(collector.time, "monotonic", return_value=100), patch.object(collector, "stream", partial):
            collector.collect_source(self.store, "ssh")
        self.assertEqual(observed, [100 + collector.SOURCE_SECONDS])
        self.assertEqual(self.store.source("ssh")["cursor"], "second")
        self.assertEqual(self.store.source("ssh")["state"], "catching up")
        self.assertIsNone(self.store.source("ssh")["success"])
        def resume(source, **options):
            self.assertEqual(options["cursor"], "second")
            yield ssh("second", T-1)
            yield ssh("third", T)
        with patch.object(collector, "stream", resume):
            collector.collect_source(self.store, "ssh")
        self.assertEqual(self.store.source("ssh")["cursor"], "third")
        self.assertEqual(self.store.source("ssh")["success"], T)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events").fetchone()[0], 3)

    def test_tc06_synthetic_stream_memory_observation(self):
        def fake(source, **options):
            for number in range(5000):
                yield record(f"irrelevant-{number}", "ordinary message", T-5000+number)
        tracemalloc.start()
        try:
            with patch.object(collector, "stream", fake):
                collector.collect_source(self.store, "ssh")
            current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(self.store.source("ssh")["cursor"], "irrelevant-4999")
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events").fetchone()[0], 0)
        self.assertGreaterEqual(peak, current)
        print(f"TC-06 Python allocator observation current={current} peak={peak} bytes; RSS is not measured")

    @unittest.skipUnless(os.name == "posix", "collector lock requires POSIX")
    def test_tc05_sqlite_full_orchestrator_health_then_replay(self):
        from server_watch.parser import parse
        self.store.save_batch("ssh", [parse(ssh("first", T-100), "ssh")], "first", T-100, now=T)
        self.store.close()
        def full_store(path):
            store = Store(path)
            pages = store.db.execute("PRAGMA page_count").fetchone()[0]
            store.db.execute(f"PRAGMA max_page_count={pages}")
            store.maintain = lambda *args: None
            return store
        def stream(source, **options):
            if source == "ssh":
                yield ssh("first", T-100)
                for n in range(128):
                    yield ssh(f"full-{n:03d}-" + "x"*900, T-99+n//2)
            else:
                yield record("block", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22", T-1)
        with patch.object(collector, "Store", side_effect=full_store), patch.object(collector.os, "umask"), \
             patch.object(collector, "ufw_state", return_value="unknown"), patch.object(collector, "stream", stream):
            self.assertEqual(collector.collect(self.path), 1)
        check = Store(self.path)
        try:
            self.assertEqual(check.source("ssh")["cursor"], "first")
            self.assertEqual(check.source("ssh")["state"], "read error")
            self.assertEqual(check.db.execute("SELECT count(*) FROM events WHERE identity LIKE 'full-%'").fetchone()[0], 0)
        finally:
            check.close()
        with patch.object(collector.os, "umask"), patch.object(collector, "ufw_state", return_value="unknown"), \
             patch.object(collector, "stream", stream):
            self.assertEqual(collector.collect(self.path), 0)
        check = Store(self.path)
        try:
            self.assertEqual(check.source("ssh")["state"], "ready")
            self.assertEqual(check.source("ssh")["success"], T)
            self.assertEqual(check.source("ssh")["cursor"], "full-127-" + "x"*900)
            self.assertEqual(check.db.execute("SELECT count(*) FROM events WHERE identity LIKE 'full-%'").fetchone()[0], 128)
        finally:
            check.close()

    def test_tc04_tc14_replay_rotation_and_persistent_gap(self):
        def first(source, **options):
            yield ssh("one", T-100_000_000)
        with patch.object(collector, "stream", first):
            collector.collect_source(self.store, "ssh")
        calls = []
        def rotated(source, **options):
            calls.append(options)
            if options["cursor"]:
                yield ssh("different")
            else:
                yield ssh("one", T-100_000_000)
                yield ssh("two", T-1)
        with patch.object(collector, "stream", rotated):
            collector.collect_source(self.store, "ssh")
        self.assertEqual(calls[1]["since"], T-220_000_000)
        self.assertIsNone(calls[1]["cursor"])
        self.assertEqual(self.store.source("ssh")["cursor"], "two")
        self.assertIsNotNone(self.store.source("ssh")["gap_at"])
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_tc06_resume_and_complete_after_budget(self):
        def partial(source, **options):
            yield ssh("one", T-2)
            raise BudgetReached("fixture")
        with patch.object(collector, "stream", partial):
            collector.collect_source(self.store, "ssh")
        self.assertIsNone(self.store.source("ssh")["success"])
        def resumed(source, **options):
            self.assertEqual(options["cursor"], "one")
            yield ssh("one", T-2)
            yield ssh("two", T-1)
        with patch.object(collector, "stream", resumed):
            collector.collect_source(self.store, "ssh")
        self.assertEqual(self.store.source("ssh")["state"], "ready")
        self.assertEqual(self.store.source("ssh")["success"], T)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_tc06_record_limit_commits_partial_batch(self):
        calls = []
        def fake(source, **options):
            calls.append(options)
            for number in range(10_001):
                if number == 0:
                    yield ssh("first", T-10_001)
                else:
                    yield record(f"cursor-{number}", "irrelevant", T-10_001+number)
        with patch.object(collector, "stream", fake):
            collector.collect_source(self.store, "ssh")
        self.assertEqual(calls[0]["since"], T-168*3600*1_000_000)
        self.assertEqual(self.store.source("ssh")["cursor"], "cursor-9999")
        self.assertEqual(self.store.source("ssh")["state"], "catching up")
        self.assertIsNone(self.store.source("ssh")["success"])
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_tc14_empty_saved_cursor_and_failed_fallback(self):
        self.store.save_batch("ssh", [], "old", T-100, now=T)
        calls = []
        def empty_then_failure(source, **options):
            calls.append(options)
            if options["cursor"] is None:
                raise JournalError("fixture fallback read error")
            return
            yield
        with patch.object(collector, "stream", empty_then_failure):
            with self.assertRaises(JournalError):
                collector.collect_source(self.store, "ssh")
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.store.source("ssh")["cursor"], "old")
        self.assertIsNotNone(self.store.source("ssh")["gap_at"])

    def test_tc14_gap_and_cursor_persist_across_restart(self):
        from server_watch.parser import parse
        self.store.save_batch("ssh", [parse(ssh("old", T-100), "ssh")],
                              "old", T-100, now=T)
        def replay(source, **options):
            if options["cursor"]:
                yield ssh("unexpected", T-50)
            else:
                yield ssh("old", T-100)
                yield ssh("new", T-1)
        with patch.object(collector, "stream", replay):
            collector.collect_source(self.store, "ssh")
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.store.source("ssh")["cursor"], "new")
        self.assertIsNotNone(self.store.source("ssh")["gap_at"])
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
        self.store.close()

    @unittest.skipUnless(os.name == "posix", "collector lock requires POSIX")
    def test_tc13_error_state_recovers_without_erasing_other_source(self):
        self.store.close()
        def failed(source, **options):
            if source == "ssh":
                raise JournalError("synthetic read error")
            yield record("block", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22", T-1)
        def recovered(source, **options):
            if source == "ssh":
                yield ssh("recovered")
            else:
                yield record("block", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22", T-1)
        with patch.object(collector.os, "umask"), patch.object(collector, "ufw_state", return_value="unknown"):
            with patch.object(collector, "stream", failed):
                self.assertEqual(collector.collect(self.path), 1)
            check = Store(self.path)
            self.assertEqual(check.source("ssh")["state"], "read error")
            self.assertIsNone(check.source("ssh")["success"])
            check.close()
            with patch.object(collector, "stream", recovered):
                self.assertEqual(collector.collect(self.path), 0)
        check = Store(self.path)
        try:
            self.assertEqual(check.source("ssh")["state"], "ready")
            self.assertIsNone(check.source("ssh")["error"])
            self.assertEqual(check.source("ssh")["cursor"], "recovered")
            self.assertEqual(check.source("ufw")["cursor"], "block")
        finally:
            check.close()

    @unittest.skipUnless(os.name == "posix", "collector lock requires POSIX")
    def test_tc13_partial_commit_is_not_success(self):
        self.store.close()
        def fake(source, **options):
            if source == "ssh":
                yield ssh("one", T-3)
                yield ssh("two", T-2)
                yield ssh("uncommitted", T-1)
                raise JournalError("fixture failure")
            yield record("block", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22", T-1)
        with patch.object(collector, "BATCH_SIZE", 2), patch.object(collector.os, "umask"), patch.object(collector, "ufw_state", return_value="unknown"), patch.object(collector, "stream", fake):
            self.assertEqual(collector.collect(self.path), 1)
        check = Store(self.path)
        try:
            self.assertEqual(check.source("ssh")["cursor"], "two")
            self.assertEqual(check.source("ssh")["state"], "read error")
            self.assertIsNone(check.source("ssh")["success"])
            self.assertEqual(check.source("ufw")["cursor"], "block")
            self.assertEqual(check.db.execute("SELECT count(*) FROM events WHERE identity='uncommitted'").fetchone()[0], 0)
        finally:
            check.close()

    @unittest.skipUnless(os.name == "posix", "collector lock requires POSIX")
    def test_tc13_sources_continue_on_both_failure_directions(self):
        self.store.close()
        for failed in ("ssh", "ufw"):
            def work(store, source):
                if source == failed:
                    raise JournalError("fixture read failure")
                row = ssh("good") if source == "ssh" else record("good", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22")
                from server_watch.parser import parse
                store.save_batch(source, [parse(row, source)], "good", T-1, now=T)
                store.status(source, "ready", success=True)
            with self.subTest(failed=failed), patch.object(collector.os, "umask"), patch.object(collector, "ufw_state", return_value="unknown"), patch.object(collector, "collect_source", work):
                self.assertEqual(collector.collect(self.path), 1)
                check = Store(self.path)
                try:
                    self.assertEqual(check.source(failed)["state"], "read error")
                    self.assertEqual(check.source("ufw" if failed == "ssh" else "ssh")["cursor"], "good")
                finally:
                    check.close()

    @unittest.skipUnless(os.name == "posix", "collector lock requires POSIX")
    def test_tc16_oversized_failure_visibility_without_recovery_claim(self):
        from server_watch.parser import parse
        initial = record("ufw-old", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22", T-10)
        self.store.save_batch("ufw", [parse(initial, "ufw")], "ufw-old", T-10, now=T)
        self.store.close()
        outcome = []
        reached = []
        def fake_stream(source, **options):
            if source == "ufw":
                self.assertEqual(options["cursor"], "ufw-old")
                yield initial
                raise JournalError("Journal record exceeds input limit")
                reached.append("later valid block")  # unreachable in this failure fixture
            yield ssh("ssh-new")
        with patch.object(collector.os, "umask"), patch.object(collector, "ufw_state", return_value="unknown"), patch.object(collector, "stream", fake_stream):
            for _ in range(2):
                outcome.append(collector.collect(self.path))
        check = Store(self.path)
        try:
            self.assertEqual(outcome, [1, 1])
            self.assertEqual(check.source("ssh")["cursor"], "ssh-new")
            self.assertEqual(check.source("ufw")["state"], "read error")
            self.assertEqual(check.source("ufw")["cursor"], "ufw-old")
            self.assertEqual(reached, [])
            self.assertEqual(check.db.execute("SELECT COUNT(*) FROM events WHERE source='ufw'").fetchone()[0], 1)
        finally:
            check.close()
