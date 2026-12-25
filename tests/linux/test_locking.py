"""TC-28. Two processes contend on a test-owned collector lock."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from tests.fixtures.helpers import ROOT, safe_path


@unittest.skipUnless(os.name == "posix", "POSIX advisory locks required")
class LockingTests(unittest.TestCase):
    def test_tc28_second_collector_does_not_open_database(self):
        import fcntl
        with tempfile.TemporaryDirectory(prefix="server-watch-lock-") as root:
            path = safe_path(root)
            lock_path = Path(root) / "collector.lock"
            with lock_path.open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                script = ("import sys; sys.path.insert(0,sys.argv[1]); "
                          "from pathlib import Path; from server_watch.collector import collect; "
                          "raise SystemExit(collect(Path(sys.argv[2])))")
                child = subprocess.run([sys.executable, "-B", "-c", script, str(ROOT / "src"), str(path)],
                                       capture_output=True, timeout=5, check=False)
                self.assertEqual(child.returncode, 0, child.stderr.decode(errors="replace"))
                self.assertFalse(path.exists())
