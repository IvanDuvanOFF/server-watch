"""TC-07 to TC-09, TC-19 and TC-21 to TC-24. Isolated Linux PTY."""
import importlib.util
import os
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from tests.fixtures.helpers import ROOT, safe_path


@unittest.skipUnless(os.name == "posix", "POSIX PTY required")
class TerminalTests(unittest.TestCase):
    def setUp(self):
        if importlib.util.find_spec("rich") is None:
            self.skipTest("real Rich dependency unavailable")
        import fcntl
        import pty
        import termios
        from server_watch.parser import Event
        from server_watch.storage import Store, now_us
        self.tmp = tempfile.TemporaryDirectory(prefix="server-watch-pty-")
        self.addCleanup(self.tmp.cleanup)
        self.path = safe_path(self.tmp.name)
        store = Store(self.path)
        try:
            t = now_us()
            store.save_batch("ssh", [Event("fixture", t-1_000_000, "ssh", "Failed",
                                           "192.0.2.1", "[bold]alice[/]")], "fixture", t-1_000_000, now=t)
        finally:
            store.close()
        self.master, self.slave = pty.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        self.original = termios.tcgetattr(self.slave)

    def start_ui(self, script=None, path=None):
        if script is None:
            script = ("import sys; sys.path.insert(0,sys.argv[1]); from pathlib import Path; "
                      "from server_watch.ui import view; raise SystemExit(view(Path(sys.argv[2]),Path(sys.argv[3])))")
        env = dict(os.environ, TERM="xterm-256color")
        child = subprocess.Popen([sys.executable, "-B", "-c", script, str(ROOT / "src"),
                                  str(path or self.path), self.tmp.name],
                                 stdin=self.slave, stdout=self.slave, stderr=self.slave,
                                 env=env, close_fds=True)
        def cleanup():
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)
        self.addCleanup(cleanup)
        return child

    def read_until(self, marker, timeout=5):
        output = bytearray()
        end = time.monotonic() + timeout
        while marker not in output and time.monotonic() < end:
            readable, _, _ = select.select([self.master], [], [], 0.1)
            if readable:
                try:
                    output.extend(os.read(self.master, 65536))
                except OSError:
                    break
        self.assertIn(marker, output, f"PTY output did not contain {marker!r}: {bytes(output[-2000:])!r}")
        return bytes(output)

    def test_tc21_navigation_period_and_exit_restores_terminal(self):
        import termios
        child = self.start_ui()
        self.read_until(b"Overview")
        for key, label in ((b"2", b"SSH"), (b"3", b"Firewall"), (b"1", b"Overview"),
                           (b"w", b"3d"), (b"\r", b"IP details"), (b"b", b"Overview")):
            os.write(self.master, key)
            self.read_until(label)
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertEqual(termios.tcgetattr(self.slave), self.original)

    def test_tc23_signals_restore_terminal(self):
        import fcntl
        import pty
        import termios
        for number in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=number):
                # Each child gets a fresh terminal, so unread output from a
                # previous child cannot satisfy the next readiness check.
                self.master, self.slave = pty.openpty()
                self.addCleanup(os.close, self.master)
                self.addCleanup(os.close, self.slave)
                fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                original = termios.tcgetattr(self.slave)
                child = self.start_ui()
                self.read_until(b"Overview")
                self.assertIsNone(child.poll(), f"{number.name} child exited before signal")
                child.send_signal(number)
                self.assertEqual(child.wait(timeout=5), 128+number,
                                 f"{number.name} was not handled by the UI")
                self.assertEqual(termios.tcgetattr(self.slave), original,
                                 f"{number.name} left the terminal altered")

    def test_tc23_non_tty_refuses_interaction(self):
        script = ("import sys;sys.path.insert(0,sys.argv[1]); from pathlib import Path; "
                  "from server_watch.ui import view;raise SystemExit(view(Path(sys.argv[2]),Path(sys.argv[3])))")
        child = subprocess.run([sys.executable, "-B", "-c", script, str(ROOT / "src"), str(self.path), self.tmp.name],
                               input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(child.returncode, 2)
        self.assertIn(b"interactive terminal", child.stderr)

    def test_tc23_control_d_restores_terminal(self):
        import termios
        child = self.start_ui()
        self.read_until(b"Overview")
        os.write(self.master, b"\x04")
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertEqual(termios.tcgetattr(self.slave), self.original)

    def test_tc23_keyboard_interrupt_restores_terminal(self):
        import termios
        child = self.start_ui()
        self.read_until(b"Overview")
        child.send_signal(signal.SIGINT)
        self.assertNotEqual(child.wait(timeout=5), 0)
        self.assertEqual(termios.tcgetattr(self.slave), self.original)

    def test_tc23_exception_after_context_entry_restores_terminal(self):
        import termios
        script = ("import sys;sys.path.insert(0,sys.argv[1]);from pathlib import Path; "
                  "from unittest.mock import patch;from server_watch.ui import view; "
                  "p=patch('server_watch.ui.Store.snapshot',side_effect=RuntimeError('injected'));"
                  "p.start();view(Path(sys.argv[2]),Path(sys.argv[3]))")
        child = self.start_ui(script=script)
        self.assertNotEqual(child.wait(timeout=5), 0)
        self.assertEqual(termios.tcgetattr(self.slave), self.original)

    def test_tc23_missing_database_and_quit_restore_terminal(self):
        import termios
        child = self.start_ui(path=Path(self.tmp.name) / "missing.sqlite3")
        self.read_until(b"Database unavailable")
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 1)
        self.assertEqual(termios.tcgetattr(self.slave), self.original)

    def test_tc07_tc21_periods_screens_and_refresh(self):
        child = self.start_ui()
        self.read_until(b"Overview")
        for screen, title in ((b"2", b"SSH"), (b"3", b"Firewall"), (b"1", b"Overview")):
            os.write(self.master, screen)
            self.read_until(title)
            for label in (b"3d", b"7d", b"1h", b"24h"):
                os.write(self.master, b"w")
                self.read_until(label)
            os.write(self.master, b"r")
            self.read_until(title)
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)

    def test_tc21_small_terminal_section_navigation(self):
        import fcntl
        import termios
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 12, 55, 0, 0))
        child = self.start_ui()
        self.read_until(b"Display 1/")
        os.write(self.master, b" ")
        self.read_until(b"Display 2/")
        os.write(self.master, b"u")
        self.read_until(b"Display 1/")
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertEqual(termios.tcgetattr(self.slave), self.original)

    def test_tc09_tc21_event_paging_and_arrow_ip_selection(self):
        import fcntl
        import termios
        from server_watch.parser import Event
        from server_watch.storage import Store, now_us
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 70, 120, 0, 0))
        store = Store(self.path)
        try:
            at = now_us()-1_000_000
            events = [Event(f"page-{n:02}", at-n, "ssh", "Failed",
                            "203.0.113.9" if n == 0 else "192.0.2.1", "fixture")
                      for n in range(20)]
            store.save_batch("ssh", events, events[-1].identity, events[-1].at, now=at+1_000_000)
        finally:
            store.close()
        child = self.start_ui()
        self.read_until(b"page 1")
        os.write(self.master, b"n")
        self.read_until(b"page 2")
        os.write(self.master, b"p")
        self.read_until(b"page 1")
        os.write(self.master, b"\x1b[B")
        self.read_until(b"Selected IP 203.0.113.9")
        os.write(self.master, b"\r")
        self.read_until(b"IP details")
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertEqual(termios.tcgetattr(self.slave), self.original)

    def test_tc22_rich_output_does_not_execute_log_payload(self):
        from server_watch.parser import Event
        from server_watch.storage import Store, now_us
        store = Store(self.path)
        try:
            at = now_us()-1_000_000
            payload = "[bold]INJECT[/]\x1b]0;UNTRUSTED-TITLE\x07"
            store.save_batch("ssh", [Event("payload", at, "ssh", "Failed", "192.0.2.1", payload)],
                             "payload", at, now=at+1_000_000)
        finally:
            store.close()
        child = self.start_ui()
        captured = bytearray(self.read_until(b"Overview"))
        for _ in range(12):
            os.write(self.master, b" ")
            captured.extend(self.read_until(b"Display "))
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertIn(b"[bold]INJECT[/]", captured)
        self.assertNotIn(b"\x1b]0;UNTRUSTED-TITLE", captured)

    def test_tc20_full_ui_network_guard(self):
        script = ("import sys;sys.path.insert(0,sys.argv[1]);from pathlib import Path; "
                  "from unittest.mock import patch;from server_watch.ui import view;"
                  "a=patch('socket.getaddrinfo',side_effect=AssertionError('DNS'));"
                  "b=patch('socket.socket.connect',side_effect=AssertionError('network'));"
                  "a.start();b.start();raise SystemExit(view(Path(sys.argv[2]),Path(sys.argv[3])))")
        child = self.start_ui(script=script)
        self.read_until(b"Overview")
        os.write(self.master, b"\r")
        self.read_until(b"IP details")
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)

    def test_tc13_tc14_health_and_gap_warning(self):
        from server_watch.storage import Store
        store = Store(self.path)
        try:
            store.status("ssh", "read error", "fixture failure")
            store.gap("ssh")
            store.set_ufw("inactive")
        finally:
            store.close()
        child = self.start_ui()
        captured = bytearray(self.read_until(b"Overview"))
        for _ in range(10):
            os.write(self.master, b" ")
            captured.extend(self.read_until(b"Display "))
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)
        for expected in (b"STALE", b"fixture failure", b"Journal gap detected", b"inactive"):
            self.assertIn(expected, captured)

    def test_tc38_persisted_skip_and_rotation_warning_in_readonly_panel(self):
        import fcntl
        import sqlite3
        import termios
        from server_watch.storage import Store, OVERSIZED_GAP, now_us
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 160, 0, 0))
        store = Store(self.path)
        try:
            at = now_us()
            self.assertIsNone(store.source("ssh")["gap_at"])
            store.save_batch("ssh", [], "skipped", at, now=at, skipped=True)
            store.save_batch("ssh", [], "later", at, now=at + 1)
            store.status("ssh", "ready", success=True)
            store.gap("ufw")
        finally:
            store.close()
        reader = Store(self.path, readonly=True)
        try:
            source = reader.source("ssh")
            self.assertEqual(source["cursor"], "later")
            self.assertEqual(source["gap_reason"], OVERSIZED_GAP)
            self.assertIsNotNone(source["success"])
            self.assertIn("cursor unavailable", reader.source("ufw")["gap_reason"])
            with self.assertRaises(sqlite3.OperationalError) as rejected:
                reader.db.execute("DELETE FROM sources")
            self.assertEqual(rejected.exception.sqlite_errorcode, sqlite3.SQLITE_READONLY)
            reader.db.rollback()
        finally:
            reader.close()
        child = self.start_ui()
        output = self.read_until(b"IP identifies the recorded source")
        self.assertIn(b"Oversized journal record skipped", output)
        self.assertIn(b"Saved journal cursor unavailable", output)
        self.assertIn(b"SSH", output)
        self.assertIn(b"UFW", output)
        self.assertRegex(output, rb"[+-]\d{4}")
        os.write(self.master, b"r")
        self.read_until(b"IP identifies the recorded source")
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)
        check = Store(self.path, readonly=True)
        try:
            self.assertEqual(check.source("ssh")["gap_reason"], OVERSIZED_GAP)
            self.assertEqual(check.source("ssh")["cursor"], "later")
        finally:
            check.close()

    def test_tc38_warning_source_association_across_all_periods(self):
        import fcntl
        import termios
        from server_watch.storage import Store, now_us
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 160, 0, 0))
        store = Store(self.path)
        try:
            at = now_us()
            store.save_batch("ssh", [], "skip", at, now=at, skipped=True)
            store.status("ssh", "ready", success=True)
            store.gap("ufw")
            store.status("ufw", "ready", success=True)
        finally:
            store.close()
        child = self.start_ui()
        for key in (None, b"w", b"w", b"w"):
            if key:
                os.write(self.master, key)
            output = self.read_until(b"IP identifies the recorded source")
            ssh = output.index(b"SSH ready")
            oversize = output.index(b"Oversized journal record skipped", ssh)
            ufw = output.index(b"UFW ready", oversize)
            rotation = output.index(b"Saved journal cursor unavailable", ufw)
            self.assertLess(ssh, oversize)
            self.assertLess(oversize, ufw)
            self.assertLess(ufw, rotation)
            self.assertRegex(output[ssh:ufw], rb"[+-]\d{4}")
            self.assertRegex(output[ufw:rotation], rb"[+-]\d{4}")
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)

    def test_tc02_tc11_missing_fields_and_trimmed_coverage(self):
        import fcntl
        import termios
        from server_watch.parser import Event
        from server_watch.storage import Store, now_us
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 160, 0, 0))
        store = Store(self.path)
        try:
            at = now_us()-1_000_000
            store.save_batch("ufw", [Event("missing", at, "ufw", "UFW BLOCK", None, None, None, None)],
                             "missing", at, now=at+1_000_000)
            with store.db:
                store.db.execute("INSERT OR REPLACE INTO metadata VALUES ('size_trim_at', ?)", (at,))
        finally:
            store.close()
        child = self.start_ui()
        output = self.read_until(b"IP identifies the recorded source")
        self.assertIn(b"Size limit shortened history", output)
        self.assertIn(b"Blocked destination ports", output)
        self.assertIn(b"UFW BLOCK", output)
        self.assertRegex(output, rb"-[^\r\n]{1,30}-[^\r\n]{1,30}1")
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)

    def test_tc13_tc17_health_stale_threshold_boundary(self):
        import fcntl
        import termios
        from server_watch.storage import Store
        from tests.fixtures.helpers import T
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 160, 0, 0))
        script = ("import sys;sys.path.insert(0,sys.argv[1]);from pathlib import Path;"
                  f"import server_watch.storage as s;s.now_us=lambda:{T};"
                  "from server_watch.ui import view;result=view(Path(sys.argv[2]),Path(sys.argv[3]));"
                  "print('STALE_TEST_DONE',flush=True);raise SystemExit(result)")
        for delta, stale in ((180_000_000, False), (180_000_001, True)):
            with self.subTest(delta=delta):
                store = Store(self.path)
                try:
                    with store.db:
                        store.db.execute("UPDATE sources SET state='ready', success=?, error=NULL WHERE name='ssh'", (T-delta,))
                        store.db.execute("UPDATE sources SET state='ready', success=?, error=NULL WHERE name='ufw'", (T-delta,))
                        store.db.execute("INSERT OR REPLACE INTO metadata VALUES ('ufw_inactive', ?)", (T-delta,))
                finally:
                    store.close()
                child = self.start_ui(script=script)
                output = self.read_until(b"Stored events")
                self.assertEqual(b"STALE" in output, stale)
                self.assertIn(b"UFW status inactive (checked", output)
                os.write(self.master, b"q")
                self.read_until(b"STALE_TEST_DONE")
                self.assertEqual(child.wait(timeout=5), 0)

    def test_tc07_tc08_tc21_ip_detail_periods_and_jk(self):
        import fcntl
        import termios
        from server_watch.parser import Event
        from server_watch.storage import Store, now_us
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 160, 0, 0))
        store = Store(self.path)
        try:
            at = now_us()-1_000_000
            store.save_batch("ssh", [Event("second", at, "ssh", "Failed", "203.0.113.9", "second-user")],
                             "second", at, now=at+1_000_000)
        finally:
            store.close()
        child = self.start_ui()
        self.read_until(b"IP identifies the recorded source")
        os.write(self.master, b"j")
        self.assertIn(b"Selected IP 203.0.113.9", self.read_until(b"IP identifies the recorded source"))
        os.write(self.master, b"k")
        self.assertIn(b"Selected IP 192.0.2.1", self.read_until(b"IP identifies the recorded source"))
        os.write(self.master, b"\r")
        self.assertIn(b"IP details", self.read_until(b"IP identifies the recorded source"))
        for label in (b"3d", b"7d", b"1h", b"24h"):
            os.write(self.master, b"w")
            output = self.read_until(b"IP identifies the recorded source")
            self.assertIn(label, output)
            self.assertIn(b"192.0.2.1", output)
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)

    def test_tc22_payload_literal_and_no_untrusted_controls_in_every_view(self):
        import fcntl
        import termios
        from server_watch.parser import Event
        from server_watch.storage import Store, now_us
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 160, 0, 0))
        store = Store(self.path)
        try:
            at = now_us()-1_000_000
            payload = "[bold]INJECT[/]\x1b]0;UNTRUSTED-TITLE\x07"
            events = [Event("ssh-payload", at, "ssh", "Failed", "192.0.2.1", payload),
                      Event("ufw-payload", at, "ufw", "UFW BLOCK", "192.0.2.1", None, payload, 22)]
            store.save_batch("ssh", events, "ssh-payload", at, now=at+1_000_000)
        finally:
            store.close()
        child = self.start_ui()
        for screen in (None, b"2", b"3", b"1", b"\r"):
            if screen is not None:
                os.write(self.master, screen)
            output = self.read_until(b"IP identifies the recorded source")
            self.assertIn(b"[bold]INJECT[/]", output)
            self.assertNotIn(b"\x1b]0;UNTRUSTED-TITLE", output)
        os.write(self.master, b"q")
        self.assertEqual(child.wait(timeout=5), 0)

    def test_tc23_signal_handlers_and_alternate_screen_restored_on_quit(self):
        import termios
        script = ("import sys,signal;sys.path.insert(0,sys.argv[1]);from pathlib import Path;"
                  "from server_watch.ui import view;"
                  "before={s:signal.getsignal(s) for s in (signal.SIGTERM,signal.SIGHUP)};"
                  "result=view(Path(sys.argv[2]),Path(sys.argv[3]));"
                  "assert all(signal.getsignal(s)==h for s,h in before.items());"
                  "print('HANDLERS_RESTORED',flush=True);raise SystemExit(result)")
        child = self.start_ui(script=script)
        output = self.read_until(b"Overview")
        os.write(self.master, b"q")
        output += self.read_until(b"HANDLERS_RESTORED")
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertEqual(termios.tcgetattr(self.slave), self.original)
        self.assertIn(b"\x1b[?1049h", output)
        self.assertIn(b"\x1b[?1049l", output)

    def test_tc22_rich_segment_provenance_across_views(self):
        import fcntl
        import termios
        from server_watch.parser import Event
        from server_watch.storage import Store, now_us
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 160, 0, 0))
        store = Store(self.path)
        try:
            at = now_us()-1_000_000
            payload = "[bold]INJECT[/]\x1b]0;UNTRUSTED-TITLE\x07"
            events = [Event("ssh-segment", at, "ssh", "Failed", "192.0.2.1", payload),
                      Event("ufw-segment", at, "ufw", "UFW BLOCK", "192.0.2.1", None, payload, 22)]
            store.save_batch("ssh", events, "ssh-segment", at, now=at+1_000_000)
        finally:
            store.close()
        script = """
import sys
sys.path.insert(0,sys.argv[1])
from pathlib import Path
from rich.console import Console, Group
from server_watch.ui import view
original = Console.render_lines
observations = []
depth = 0
def inspect(self, renderable, *args, **kwargs):
    global depth
    depth += 1
    try:
        lines = original(self, renderable, *args, **kwargs)
    finally:
        depth -= 1
    # Rich also calls render_lines recursively for tables and panels. The
    # application's outer Group is the complete frame for a selected view.
    if depth == 0 and isinstance(renderable, Group):
        segments = [seg for line in lines for seg in line if not seg.control]
        text = ''.join(seg.text for seg in segments)
        name = next((name for name in ('IP details', 'Overview', 'SSH', 'Firewall')
                     if 'Server Watch / ' + name in text), '<unknown>')
        assert '\x1b]0;UNTRUSTED-TITLE' not in text, f'{name}: injected OSC in text segments'
        assert '[bold]INJECT[/]' in text, f'{name}: literal payload missing from text segments'
        observations.append(name)
    return lines
Console.render_lines = inspect
result = view(Path(sys.argv[2]), Path(sys.argv[3]))
expected = ['Overview', 'SSH', 'Firewall', 'Overview', 'IP details']
assert observations == expected, f'expected frames {expected!r}, observed {observations!r}'
print('SEGMENTS_CHECKED', len(observations), flush=True)
raise SystemExit(result)
"""
        child = self.start_ui(script=script)
        for screen in (None, b"2", b"3", b"1", b"\r"):
            if screen is not None:
                os.write(self.master, screen)
            self.read_until(b"IP identifies the recorded source")
        os.write(self.master, b"q")
        self.read_until(b"SEGMENTS_CHECKED")
        self.assertEqual(child.wait(timeout=5), 0)

    def test_tc23_signal_handlers_and_screen_restored_on_failures(self):
        import termios
        for mode in ("exception", "term", "hup", "interrupt"):
            with self.subTest(mode=mode):
                script = f"""
import signal, sys
sys.path.insert(0,sys.argv[1])
from pathlib import Path
from unittest.mock import patch
from server_watch.ui import view
before = {{s: signal.getsignal(s) for s in (signal.SIGTERM,signal.SIGHUP)}}
fault = patch('server_watch.ui.Store.snapshot', side_effect=RuntimeError('injected')) if {mode!r} == 'exception' else None
if fault:
    fault.start()
try:
    view(Path(sys.argv[2]), Path(sys.argv[3]))
except BaseException:
    pass
finally:
    if fault:
        fault.stop()
    assert all(signal.getsignal(s) == handler for s, handler in before.items())
    print('FAILURE_HANDLERS_RESTORED', flush=True)
"""
                child = self.start_ui(script=script)
                output = b""
                if mode != "exception":
                    output += self.read_until(b"Overview")
                    child.send_signal({"term": signal.SIGTERM, "hup": signal.SIGHUP,
                                       "interrupt": signal.SIGINT}[mode])
                output += self.read_until(b"FAILURE_HANDLERS_RESTORED")
                self.assertEqual(child.wait(timeout=5), 0)
                self.assertEqual(termios.tcgetattr(self.slave), self.original)
                self.assertIn(b"\x1b[?1049h", output)
                self.assertIn(b"\x1b[?1049l", output)
