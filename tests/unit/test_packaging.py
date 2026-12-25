"""TC-25 through TC-29. Static configuration checks only."""
import unittest
from tests.fixtures.helpers import ROOT


class PackagingTests(unittest.TestCase):
    def test_tc27_calendar_timer_and_unit(self):
        timer = (ROOT / "systemd/server-watch.timer").read_text(encoding="utf-8")
        service = (ROOT / "systemd/server-watch.service").read_text(encoding="utf-8")
        self.assertIn("OnCalendar=*-*-* *:*:00", timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("Type=oneshot", service)
        self.assertIn("--collect", service)
        self.assertIn("User=server-watch", service)

    def test_tc25_project_entry_and_install_guidance(self):
        import tomllib
        config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(config["project"]["scripts"]["server-watch"], "server_watch.cli:main")
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("server-watch.timer", installer)
        self.assertIn("GeoLite2", installer)
