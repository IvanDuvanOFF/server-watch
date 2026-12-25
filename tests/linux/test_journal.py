"""TC-15 and TC-16. Real subprocess pipes without real journal access."""
import os
import tempfile
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from tests.fixtures.helpers import ROOT, T, record, safe_path
from server_watch import journal
from server_watch import collector
from server_watch.parser import parse
from server_watch.storage import Store


@unittest.skipUnless(os.name == "posix", "POSIX nonblocking pipes required")
class JournalTests(unittest.TestCase):
    def run_child(self, mode, budget=3):
        created = []
        original = subprocess.Popen
        def fake(command, **kwargs):
            self.assertEqual(command[0], "/usr/bin/journalctl")
            child = original([sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"), mode],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            created.append(child)
            return child
        with patch.object(journal.subprocess, "Popen", fake):
            try:
                return list(journal.stream("ufw", since=1, until=2, cursor=None,
                                           deadline=time.monotonic()+budget))
            finally:
                for child in created:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=2)
                    self.assertIsNotNone(child.poll())
                    self.assertTrue(child.stdout.closed)
                    self.assertTrue(child.stderr.closed)

    def test_tc15_split_and_stderr_capacity(self):
        rows = self.run_child("split")
        self.assertEqual([r["__CURSOR"] for r in rows], ["one", "one"])

    def test_tc40_oversized_with_excess_stderr_and_incomplete_nonzero(self):
        rows = self.run_child("oversized-stderr", budget=10)
        self.assertEqual(rows[0], journal.OversizedRecord("pipe-skip", 123))
        self.assertEqual(rows[1]["__CURSOR"], "one")
        with self.assertRaises(journal.JournalError) as error:
            self.run_child("oversized-incomplete-exit", budget=10)
        self.assertNotIn("x" * 100, str(error.exception))
        with self.assertRaises(journal.JournalError) as nonzero:
            self.run_child("oversized-exit", budget=10)
        self.assertIn("exit 7", str(nonzero.exception))
        self.assertNotIn("x" * 100, str(nonzero.exception))

    def test_tc40_errors_preserve_committed_skip_cursor_after_reopen(self):
        original = subprocess.Popen
        for mode in ("error-incomplete", "error-exit"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="server-watch-tc40-") as root:
                children = []
                path = safe_path(root)
                store = Store(path)
                store.save_batch("ssh", [], "ssh-old", T-10, now=T)
                def fake(command, **kwargs):
                    self.assertIn("--cursor=ssh-old", command)
                    child = original([sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"), mode],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    children.append(child)
                    return child
                try:
                    with patch.object(journal.subprocess, "Popen", fake), \
                         patch.object(collector, "BATCH_SIZE", 1), \
                         patch.object(collector, "now_us", return_value=T), \
                         patch("server_watch.storage.now_us", return_value=T):
                        with self.assertRaises(journal.JournalError) as error:
                            collector.collect_source(store, "ssh")
                    self.assertNotIn("x" * 100, str(error.exception))
                    store.close()
                    store = Store(path)
                    self.assertEqual(store.source("ssh")["cursor"], "ssh-skip")
                    self.assertIn("Oversized journal record skipped", store.source("ssh")["gap_reason"])
                    self.assertEqual(store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
                finally:
                    store.close()
                    for child in children:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=2)
                        self.assertIsNotNone(child.poll())
                        self.assertTrue(child.stdout.closed)
                        self.assertTrue(child.stderr.closed)

    def test_tc15_invalid_and_incomplete(self):
        for mode in ("invalid", "array", "incomplete", "permission", "exit"):
            with self.subTest(mode=mode), self.assertRaises(journal.JournalError):
                self.run_child(mode)

    def test_tc16_oversized_is_explicit(self):
        with self.assertRaises(journal.JournalError) as error:
            self.run_child("large")
        self.assertNotIn("x" * 100, str(error.exception))

    def test_tc15_exact_line_size_boundary(self):
        rows = self.run_child("valid-boundaries")
        self.assertEqual([row["__CURSOR"] for row in rows[:2]], ["c65535", "c65536"])
        self.assertEqual(rows[2], journal.OversizedRecord("c65537", 1767225599999999))
        self.assertEqual(rows[3]["__CURSOR"], "one")

    def test_tc15_consumer_close_reaps_child(self):
        created = []
        original = subprocess.Popen
        def fake(command, **kwargs):
            self.assertIn("--cursor=saved", command)
            self.assertIn("_TRANSPORT=kernel", command)
            child = original([sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"), "split"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            created.append(child)
            return child
        with patch.object(journal.subprocess, "Popen", fake):
            stream = journal.stream("ufw", since=1, until=2, cursor="saved",
                                    deadline=time.monotonic()+3)
            try:
                self.assertEqual(next(stream)["__CURSOR"], "one")
            finally:
                stream.close()
                for child in created:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=2)
                    self.assertIsNotNone(child.poll())
                    self.assertTrue(child.stdout.closed)
                    self.assertTrue(child.stderr.closed)

    def test_tc16_real_pipeline_repeated_cycles_observe_later_block(self):
        original = subprocess.Popen
        children = []
        requests = []
        def fake(command, **kwargs):
            source = "ufw" if "_TRANSPORT=kernel" in command else "ssh"
            cursor = next((arg.split("=", 1)[1] for arg in command if arg.startswith("--cursor=")), "")
            since = next((arg.split("@", 1)[1] for arg in command if arg.startswith("--since=@")), "0")
            until = next(arg.split("@", 1)[1] for arg in command if arg.startswith("--until=@"))
            requests.append((source, cursor, since, until))
            child = original([sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"),
                              "valid-pipeline", source, cursor,
                              str(float(since) * 1_000_000), str(float(until) * 1_000_000)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            children.append(child)
            return child
        with tempfile.TemporaryDirectory(prefix="server-watch-pipeline-") as root:
            path = safe_path(root)
            store = Store(path)
            for source in ("ssh", "ufw"):
                store.save_batch(source, [], source + "-old", T-10, now=T)
            store.close()
            try:
                with patch.object(journal.subprocess, "Popen", fake), patch.object(collector.os, "umask"), \
                     patch.object(collector, "ufw_state", return_value="unknown"), \
                     patch.object(collector, "now_us", return_value=T), \
                     patch("server_watch.storage.now_us", return_value=T):
                    self.assertEqual(collector.collect(path), 0)
                    first = Store(path)
                    try:
                        gaps = {s: (first.source(s)["gap_at"], first.source(s)["gap_reason"]) for s in ("ssh", "ufw")}
                        for source in ("ssh", "ufw"):
                            self.assertEqual(first.source(source)["cursor"], source + "-later")
                            self.assertEqual(first.source(source)["state"], "ready")
                            self.assertIsNotNone(gaps[source][0])
                            self.assertIn("Oversized journal record skipped", gaps[source][1])
                    finally:
                        first.close()
                    with patch.object(collector, "now_us", return_value=T + 1_000_000), \
                         patch("server_watch.storage.now_us", return_value=T + 1_000_000):
                        self.assertEqual(collector.collect(path), 0)
                check = Store(path)
                try:
                    for source in ("ssh", "ufw"):
                        self.assertEqual(check.db.execute("SELECT COUNT(*) FROM events WHERE identity=?",
                                                         (source + "-later",)).fetchone()[0], 1)
                        self.assertEqual(check.db.execute("SELECT COUNT(*) FROM events WHERE identity=?",
                                                         (source + "-large",)).fetchone()[0], 0)
                        self.assertEqual(check.source(source)["cursor"], source + "-later")
                        self.assertEqual((check.source(source)["gap_at"], check.source(source)["gap_reason"]),
                                         gaps[source])
                    self.assertEqual([(source, cursor) for source, cursor, _, _ in requests],
                                     [("ssh", "ssh-old"), ("ufw", "ufw-old"),
                                      ("ssh", "ssh-later"), ("ufw", "ufw-later")])
                finally:
                    check.close()
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=2)
                    self.assertIsNotNone(child.poll())
                    self.assertTrue(child.stdout.closed)
                    self.assertTrue(child.stderr.closed)

    def test_tc15_deadline_reaps_child(self):
        with self.assertRaises(journal.BudgetReached):
            self.run_child("stall", budget=0.25)

    def test_tc35_actual_pipe_deadline_commits_complete_skip_and_resumes(self):
        children = []
        requests = []
        original = subprocess.Popen
        with tempfile.TemporaryDirectory(prefix="server-watch-deadline-") as root:
            path = safe_path(root)
            store = Store(path)
            self.addCleanup(store.close)
            store.save_batch("ssh", [], "ssh-old", T-10, now=T)
            def fake(command, **kwargs):
                cursor = next(arg.split("=", 1)[1] for arg in command if arg.startswith("--cursor="))
                requests.append(cursor)
                mode = "valid-stall" if len(requests) == 1 else "valid-pipeline"
                args = [sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"), mode]
                if mode == "valid-pipeline":
                    args += ["ssh", cursor, "0", str(T + 1_000_000)]
                child = original(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                children.append(child)
                return child
            try:
                with patch.object(journal.subprocess, "Popen", fake), \
                     patch.object(collector, "SOURCE_SECONDS", 2), \
                     patch.object(collector, "now_us", return_value=T), \
                     patch("server_watch.storage.now_us", return_value=T):
                    collector.collect_source(store, "ssh")
                    state = store.source("ssh")
                    self.assertEqual(state["cursor"], "ssh-large")
                    self.assertEqual(state["state"], "catching up")
                    gap = (state["gap_at"], state["gap_reason"])
                    self.assertIsNotNone(gap[0])
                    self.assertEqual(store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
                    collector.collect_source(store, "ssh")
                self.assertEqual(requests, ["ssh-old", "ssh-large"])
                self.assertEqual(store.source("ssh")["cursor"], "ssh-later")
                self.assertEqual((store.source("ssh")["gap_at"], store.source("ssh")["gap_reason"]), gap)
                self.assertEqual(store.db.execute("SELECT COUNT(*) FROM events WHERE identity='ssh-later'").fetchone()[0], 1)
            finally:
                store.close()
                for child in children:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=2)
                    self.assertIsNotNone(child.poll())
                    self.assertTrue(child.stdout.closed)
                    self.assertTrue(child.stderr.closed)

    def test_tc13_tc15_partial_commits_survive_pipe_errors_and_restart(self):
        original = subprocess.Popen
        for mode in ("partial-invalid", "partial-incomplete", "partial-exit", "partial-permission"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="server-watch-partial-") as root:
                children = []
                path = safe_path(root)
                def fake(command, **kwargs):
                    selected = mode if "_TRANSPORT=kernel" not in command else "ufw-pipeline"
                    # The unrelated source has a healthy, separate synthetic record.
                    if selected == "ufw-pipeline":
                        selected = "ssh-pipeline"
                    child = original([sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"), selected],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    children.append(child)
                    return child
                try:
                    with patch.object(journal.subprocess, "Popen", fake), patch.object(collector.os, "umask"), \
                         patch.object(collector, "BATCH_SIZE", 2), patch.object(collector, "ufw_state", return_value="unknown"), \
                         patch.object(collector, "now_us", return_value=T), patch("server_watch.storage.now_us", return_value=T):
                        self.assertEqual(collector.collect(path), 1)
                    check = Store(path)
                    try:
                        self.assertEqual(check.source("ssh")["cursor"], "pending")
                        self.assertEqual(check.source("ssh")["state"], "read error")
                        self.assertIsNone(check.source("ssh")["success"])
                        self.assertEqual(check.source("ufw")["state"], "ready")
                        self.assertEqual(check.db.execute("SELECT COUNT(*) FROM events WHERE identity IN ('committed','pending')").fetchone()[0], 2)
                        self.assertEqual(check.db.execute("SELECT COUNT(*) FROM events WHERE identity='uncommitted'").fetchone()[0], 0)
                    finally:
                        check.close()
                finally:
                    for child in children:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=2)
                        self.assertIsNotNone(child.poll())
                        self.assertTrue(child.stdout.closed)
                        self.assertTrue(child.stderr.closed)

    def test_tc13_tc15_ufw_pipe_failure_preserves_ssh_progress(self):
        original = subprocess.Popen
        children = []
        with tempfile.TemporaryDirectory(prefix="server-watch-ufw-partial-") as root:
            path = safe_path(root)
            def fake(command, **kwargs):
                mode = "partial-ufw-invalid" if "_TRANSPORT=kernel" in command else "ssh-pipeline"
                child = original([sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"), mode],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                children.append(child)
                return child
            try:
                with patch.object(journal.subprocess, "Popen", fake), patch.object(collector.os, "umask"), \
                     patch.object(collector, "BATCH_SIZE", 2), patch.object(collector, "ufw_state", return_value="unknown"), \
                     patch.object(collector, "now_us", return_value=T), patch("server_watch.storage.now_us", return_value=T):
                    self.assertEqual(collector.collect(path), 1)
                check = Store(path)
                try:
                    self.assertEqual(check.source("ufw")["cursor"], "pending")
                    self.assertEqual(check.source("ufw")["state"], "read error")
                    self.assertIsNone(check.source("ufw")["success"])
                    self.assertEqual(check.source("ssh")["cursor"], "ssh-new")
                    self.assertEqual(check.source("ssh")["state"], "ready")
                    self.assertEqual(check.db.execute("SELECT COUNT(*) FROM events WHERE identity='uncommitted'").fetchone()[0], 0)
                finally:
                    check.close()
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=2)
                    self.assertIsNotNone(child.poll())
                    self.assertTrue(child.stdout.closed)
                    self.assertTrue(child.stderr.closed)

    def test_tc17_ufw_status_controlled_process(self):
        original = subprocess.Popen
        for mode, expected in (("active", "active"), ("inactive", "inactive"), ("invalid", "unknown")):
            with self.subTest(mode=mode):
                def fake(command, **kwargs):
                    self.assertEqual(command, ["/usr/sbin/ufw", "status"])
                    return original([sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"), mode],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                with patch.object(collector.subprocess, "Popen", fake):
                    self.assertEqual(collector.ufw_state(), expected)

    def test_tc17_missing_ufw_executable(self):
        with patch.object(collector.subprocess, "Popen", side_effect=FileNotFoundError):
            self.assertEqual(collector.ufw_state(), "unknown")

    def test_tc17_unresponsive_ufw_is_unknown_and_reaped(self):
        created = []
        original = subprocess.Popen
        def fake(command, **kwargs):
            child = original([sys.executable, "-B", str(ROOT / "tests/fixtures/child.py"), "stall"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            created.append(child)
            return child
        try:
            with patch.object(collector.subprocess, "Popen", fake):
                self.assertEqual(collector.ufw_state(), "unknown")
        finally:
            for child in created:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=2)
                self.assertIsNotNone(child.poll())
                self.assertTrue(child.stdout.closed)
