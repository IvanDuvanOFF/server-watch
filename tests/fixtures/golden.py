"""TC-01 through TC-09. Oracles are written independently of parser output."""
from tests.fixtures.helpers import T, record

MESSAGES = (
    ("A1", "ssh", "Accepted publickey for alice from 2001:db8::2 port 55000 ssh2"),
    ("F1", "ssh", "Failed password for invalid user bob from 192.0.2.1 port 55001 ssh2"),
    ("F2", "ssh", "Failed password for invalid user bob from 192.0.2.1 port 55001 ssh2"),
    ("I1", "ssh", "Invalid user bob from 192.0.2.1 port 55001"),
    ("U1", "ufw", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP SPT=60001 DPT=22"),
    ("U2", "ufw", "[UFW BLOCK] SRC=2001:db8::2 PROTO=UDP SPT=60002 DPT=22"),
    ("U3", "ufw", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP SPT=60003 DPT=443"),
    ("U4", "ufw", "[UFW BLOCK] SRC=2001:db8::2 PROTO=ICMP"),
)
RECORDS = tuple((source, record(name, message, T - (8 - i) * 1_000_000))
                for i, (name, source, message) in enumerate(MESSAGES))
EXPECTED_COUNTS = {"Accepted": 1, "Failed": 2, "Invalid user": 1, "UFW BLOCK": 4}
EXPECTED_IPS = [("192.0.2.1", 5), ("2001:db8::2", 2)]
EXPECTED_PORTS = {("TCP", 22, 1), ("UDP", 22, 1), ("TCP", 443, 1), ("ICMP", None, 1)}
