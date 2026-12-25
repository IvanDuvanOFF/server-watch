"""TC-04, TC-07, TC-08 and TC-09."""
import unittest
from unittest.mock import patch
from tests.fixtures.helpers import T
from tests.fixtures.golden import RECORDS, EXPECTED_COUNTS, EXPECTED_IPS, EXPECTED_PORTS
from server_watch.parser import Event, parse
from server_watch.storage import Store


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        for source, row in RECORDS:
            self.store.save_batch(source, [parse(row, source)], row["__CURSOR"], int(row["__REALTIME_TIMESTAMP"]), now=T)
        self.clock = patch("server_watch.storage.now_us", return_value=T)
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def test_tc04_tc08_golden_oracles_and_replay(self):
        for source, row in RECORDS:
            self.store.save_batch(source, [parse(row, source)], row["__CURSOR"], int(row["__REALTIME_TIMESTAMP"]), now=T)
        snap = self.store.snapshot(86400)
        self.assertEqual({r["kind"]: r["n"] for r in snap["counts"]}, EXPECTED_COUNTS)
        self.assertEqual([(r["ip"], r["n"]) for r in snap["top_ip"]], EXPECTED_IPS)
        self.assertEqual([(r["login"], r["n"]) for r in snap["logins"]], [("bob", 3)])
        self.assertEqual({(r["protocol"], r["destination_port"], r["n"]) for r in snap["ports"]}, EXPECTED_PORTS)
        self.assertEqual({r["identity"] for r in self.store.snapshot(86400, ip="2001:db8::2")["recent"]}, {"A1", "U2", "U4"})
        self.assertEqual(len(self.store.snapshot(86400, source="ssh")["recent"]), 4)
        self.assertEqual(len(self.store.snapshot(86400, source="ufw")["recent"]), 4)

    def test_tc07_inclusive_boundaries(self):
        for seconds in (3600, 86400, 259200, 604800):
            with self.subTest(seconds=seconds):
                with self.store.db:
                    self.store.db.execute("DELETE FROM events")
                    for ident, at in (("early", T-seconds*1_000_000-1), ("start", T-seconds*1_000_000),
                                      ("inside", T-seconds*1_000_000+1), ("end", T), ("future", T+1)):
                        self.store.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)", (ident, at, "ssh", "Failed", "192.0.2.1", "bob", None, None))
                snap = self.store.snapshot(seconds)
                self.assertEqual({r["identity"] for r in snap["recent"]}, {"start", "inside", "end"})
                self.assertEqual(snap["counts"][0]["n"], 3)
                self.assertEqual(snap["top_ip"][0]["n"], 3)

    def test_tc09_order_and_pages(self):
        with self.store.db:
            self.store.db.execute("DELETE FROM events")
            for n in range(31):
                self.store.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                    (f"id{n:02}", T - (n//2), "ssh", "Failed", f"192.0.2.{n+1}", f"user{n}", None, None))
        expected = sorted(((T-n//2, f"id{n:02}") for n in range(31)), reverse=True)
        rows = [r for offset in (0, 15, 30) for r in self.store.snapshot(3600, offset=offset)["recent"]]
        self.assertEqual([(r["at"], r["identity"]) for r in rows], expected)
        self.assertEqual(len(self.store.snapshot(3600)["top_ip"]), 10)
        self.assertEqual(len(self.store.snapshot(3600)["logins"]), 10)

    def test_tc08_accepted_only_source_excluded_from_rankings(self):
        event = Event("accepted-only", T-1, "ssh", "Accepted", "203.0.113.99", "alice")
        self.store.save_batch("ssh", [event], event.identity, event.at, now=T)
        snap = self.store.snapshot(86400)
        self.assertNotIn("203.0.113.99", [row["ip"] for row in snap["top_ip"]])
        self.assertNotIn("alice", [row["login"] for row in snap["logins"]])
        self.assertEqual(len(self.store.snapshot(86400, ip="203.0.113.99")["recent"]), 1)

    def test_tc09_empty_and_port_ranking_limit(self):
        with self.store.db:
            self.store.db.execute("DELETE FROM events")
        empty = self.store.snapshot(3600)
        self.assertEqual([len(empty[key]) for key in ("recent", "counts", "top_ip", "logins", "ports")], [0]*5)
        with self.store.db:
            for n in range(15):
                self.store.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                    (f"port-{n:02}", T-1, "ufw", "UFW BLOCK", "192.0.2.1", None, "TCP", 1000+n))
        ports = self.store.snapshot(3600)["ports"]
        self.assertEqual(len(ports), 10)
        self.assertEqual([row["destination_port"] for row in ports], list(range(1000, 1010)))

    def test_tc17_ufw_history_remains_accessible_when_inactive(self):
        self.store.set_ufw("inactive")
        snap = self.store.snapshot(86400, source="ufw")
        self.assertIn("ufw_inactive", snap["metadata"])
        self.assertEqual(len(snap["recent"]), 4)
        self.assertEqual({row["identity"] for row in snap["recent"]}, {"U1", "U2", "U3", "U4"})
