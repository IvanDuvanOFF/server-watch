"""TC-01, TC-02, TC-03 and TC-22."""
import unittest
from tests.fixtures.golden import RECORDS
from tests.fixtures.helpers import record
from server_watch.parser import clean, journal_identity, parse


class ParserTests(unittest.TestCase):
    def test_tc01_categories_and_disconnect(self):
        events = [parse(row, source) for source, row in RECORDS[:4]]
        self.assertEqual([(e.kind, e.login, e.ip) for e in events],
                         [("Accepted", "alice", "2001:db8::2"),
                          ("Failed", "bob", "192.0.2.1"),
                          ("Failed", "bob", "192.0.2.1"),
                          ("Invalid user", "bob", "192.0.2.1")])
        self.assertIsNone(parse(record("x", "Connection closed by authenticating user alice 192.0.2.1 port 42 [preauth]"), "ssh"))
        for msg, kind in (("Accepted password for a from 192.0.2.1 port 12 ssh2", "Accepted"),
                          ("Failed publickey for a from 192.0.2.1 port 12 ssh2", "Failed")):
            self.assertEqual(parse(record("k", msg), "ssh").kind, kind)

    def test_tc02_ports_and_ipv6(self):
        for value, expected in (("0", 0), ("65535", 65535), ("-1", None),
                                ("65536", None), ("bad", None), ("１２", None)):
            event = parse(record("x", "[UFW BLOCK] SRC=2001:0db8::2 PROTO=TCP SPT=444 DPT=" + value), "ufw")
            self.assertEqual((event.ip, event.destination_port), ("2001:db8::2", expected))
        event = parse(record("x", "[UFW BLOCK] SRC=bad SPT=22"), "ufw")
        self.assertEqual((event.ip, event.protocol, event.destination_port), (None, None, None))
        self.assertIsNone(parse(record("x", "[UFW ALLOW] SRC=192.0.2.1"), "ufw"))

    def test_tc03_invalid_identity_and_timestamp(self):
        valid = record("ok", "safe")
        for key, value in (("__CURSOR", None), ("__CURSOR", ""), ("__CURSOR", 7),
                           ("__CURSOR", "x" * 1025), ("__REALTIME_TIMESTAMP", None),
                           ("__REALTIME_TIMESTAMP", "-1"), ("__REALTIME_TIMESTAMP", "bad"),
                           ("__REALTIME_TIMESTAMP", str(2**63))):
            with self.subTest(key=key, value=str(value)[:20]):
                row = dict(valid, **{key: value})
                with self.assertRaises(ValueError) as error:
                    journal_identity(row)
                self.assertLess(len(str(error.exception)), 241)
        self.assertIsNone(parse(dict(valid, MESSAGE=5), "ssh"))

    def test_tc03_tc22_controls_and_bounds(self):
        self.assertEqual(clean("\x1b[31mA\x00\u202e[bold]B[/]"), "[31mA[bold]B[/]")
        self.assertEqual(len(clean("a" * 500)), 128)
        event = parse(record("safe", "Failed password for [bold]bob[/]\x00 from 192.0.2.1 port 3 ssh2"), "ssh")
        self.assertEqual(event.login, "[bold]bob[/]")
