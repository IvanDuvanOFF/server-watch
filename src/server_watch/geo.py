"""Optional local MMDB readers. No address ever leaves the machine."""

import ipaddress
from collections import OrderedDict
from pathlib import Path

from .parser import clean


class Geo:
    def __init__(self, directory: Path):
        self.readers = {}
        self.status = {}
        self.cache = OrderedDict()
        try:
            import maxminddb
        except ImportError:
            self.status = {"Country": "reader unavailable", "ASN": "reader unavailable"}
            return
        for kind in ("Country", "ASN"):
            try:
                self.readers[kind] = maxminddb.open_database(str(directory / f"GeoLite2-{kind}.mmdb"))
                self.status[kind] = "local file ready"
            except (OSError, ValueError, maxminddb.InvalidDatabaseError):
                self.status[kind] = "file missing or unreadable"

    def lookup(self, ip: str | None) -> str:
        if not ip:
            return "-"
        if ip in self.cache:
            return self.cache[ip]
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            return "-"
        parts = []
        if not parsed.is_global:
            return "local/reserved address"
        for kind, reader in self.readers.items():
            try:
                data = reader.get(ip) or {}
                if kind == "Country":
                    country = data.get("country", {}).get("names", {}).get("en")
                    if country:
                        parts.append(clean(country, 80))
                else:
                    number = data.get("autonomous_system_number")
                    if isinstance(number, int):
                        parts.append(f"AS{number}")
                    organization = data.get("autonomous_system_organization")
                    if organization:
                        parts.append(clean(organization, 100))
            except (ValueError, OSError):
                self.status[kind] = "lookup failed"
        result = " / ".join(parts) or "unknown"
        if len(self.cache) >= 256:
            self.cache.popitem(last=False)
        self.cache[ip] = result
        return result

    def close(self):
        for reader in self.readers.values():
            reader.close()
