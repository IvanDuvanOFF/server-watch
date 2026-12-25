"""TC-18, TC-19 and TC-20. Fake local readers only."""
from pathlib import Path
import socket
import sys
import types
import unittest
from unittest.mock import patch
from tests.fixtures.helpers import T
from server_watch.geo import Geo


class Reader:
    def __init__(self, kind):
        self.kind = kind
        self.closed = False
    def get(self, ip):
        if ip == "9.9.9.9":
            return None
        if self.kind == "Country":
            return {"country": {"names": {"en": "Example\x1b[31m country"}}}
        return {"autonomous_system_number": 64500, "autonomous_system_organization": "[bold]Fixture[/]\u202e"}
    def close(self):
        self.closed = True


class GeoTests(unittest.TestCase):
    def test_tc18_tc20_local_only_cache_and_close(self):
        readers = {}
        def open_database(path):
            kind = "Country" if "Country" in path else "ASN"
            readers[kind] = Reader(kind)
            return readers[kind]
        module = types.SimpleNamespace(open_database=open_database, InvalidDatabaseError=ValueError)
        with patch.dict(sys.modules, {"maxminddb": module}), patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS")), patch.object(socket.socket, "connect", side_effect=AssertionError("network")):
            geo = Geo(Path("fixture"))
            self.assertEqual(geo.lookup("8.8.8.8"), "Example[31m country / AS64500 / [bold]Fixture[/]")
            self.assertEqual(geo.lookup("9.9.9.9"), "unknown")
            self.assertEqual(geo.lookup("127.0.0.1"), "local/reserved address")
            for number in range(1, 257):
                geo.lookup(f"8.8.{number//256}.{number%256}")
            self.assertLessEqual(len(geo.cache), 256)
            geo.close()
        self.assertTrue(all(reader.closed for reader in readers.values()))

    def test_tc19_partial_availability_and_lookup_failure(self):
        reader = Reader("Country")
        def open_database(path):
            if "ASN" in path:
                raise OSError("fixture missing")
            return reader
        module = types.SimpleNamespace(open_database=open_database, InvalidDatabaseError=ValueError)
        with patch.dict(sys.modules, {"maxminddb": module}):
            geo = Geo(Path("fixture"))
            self.assertEqual(geo.status["Country"], "local file ready")
            self.assertEqual(geo.status["ASN"], "file missing or unreadable")
            self.assertEqual(geo.lookup("bad"), "-")
            self.assertEqual(geo.lookup("8.8.8.8"), "Example[31m country")
            with patch.object(reader, "get", side_effect=ValueError("bad file")):
                self.assertEqual(geo.lookup("1.1.1.1"), "unknown")
                self.assertEqual(geo.status["Country"], "lookup failed")
            geo.close()

    def test_tc19_both_missing_and_asn_only(self):
        asn = Reader("ASN")
        for missing in ({"Country", "ASN"}, {"Country"}):
            def open_database(path):
                kind = "Country" if "Country" in path else "ASN"
                if kind in missing:
                    raise OSError("fixture absent")
                return asn
            module = types.SimpleNamespace(open_database=open_database, InvalidDatabaseError=ValueError)
            with self.subTest(missing=missing), patch.dict(sys.modules, {"maxminddb": module}):
                geo = Geo(Path("fixture"))
                try:
                    self.assertEqual(geo.status["Country"], "file missing or unreadable")
                    expected = "unknown" if "ASN" in missing else "AS64500 / [bold]Fixture[/]"
                    self.assertEqual(geo.lookup("8.8.8.8"), expected)
                finally:
                    geo.close()
