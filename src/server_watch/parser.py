"""Normalize known journal records. Original messages are never persisted."""

import ipaddress
import re
import unicodedata
from dataclasses import dataclass


def clean(value: object, limit: int = 128) -> str:
    """Remove terminal controls, formatting controls and unbounded text."""
    if not isinstance(value, str):
        return ""
    return "".join(c for c in value if not unicodedata.category(c).startswith("C"))[:limit]


def address(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


@dataclass(frozen=True)
class Event:
    identity: str
    at: int
    source: str
    kind: str
    ip: str | None
    login: str | None = None
    protocol: str | None = None
    destination_port: int | None = None


SSH = re.compile(
    r"^(?P<kind>Accepted|Failed) \S+ for (?:(?:invalid user) )?"
    r"(?P<login>.*?) from (?P<ip>\S+)(?: port \d+)?(?:\s|$)"
)
INVALID = re.compile(r"^Invalid user (?P<login>.*?) from (?P<ip>\S+)(?: port \d+)?(?:\s|$)")


def journal_identity(record: dict) -> tuple[str, int]:
    identity = record.get("__CURSOR")
    stamp = record.get("__REALTIME_TIMESTAMP")
    if not isinstance(identity, str) or not identity or len(identity) > 1024:
        raise ValueError("Journal identity unavailable or too long")
    try:
        at = int(stamp)
    except (TypeError, ValueError):
        raise ValueError("Journal timestamp unavailable") from None
    if at < 0 or at > 9_223_372_036_854_775_807:
        raise ValueError("Journal timestamp outside SQLite range")
    return identity, at


def parse(record: dict, source: str) -> Event | None:
    identity, at = journal_identity(record)
    message = record.get("MESSAGE")
    if not isinstance(message, str):
        return None
    if source == "ssh":
        match = SSH.match(message)
        kind = match["kind"] if match else "Invalid user"
        match = match or INVALID.match(message)
        if match:
            return Event(identity, at, source, kind, address(match["ip"]), clean(match["login"]) or None)
    elif source == "ufw" and "[UFW BLOCK]" in message:
        fields = dict(re.findall(r"\b([A-Z]+)=([^\s]*)", message))
        port = fields.get("DPT", "")
        number = int(port) if port.isascii() and port.isdigit() and len(port) <= 5 else None
        if number is not None and not 0 <= number <= 65535:
            number = None
        return Event(identity, at, source, "UFW BLOCK", address(fields.get("SRC", "")),
                     protocol=clean(fields.get("PROTO", ""), 16) or None, destination_port=number)
    return None
