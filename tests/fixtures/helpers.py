"""Shared import setup and safe synthetic records."""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

T = 1_767_225_600_000_000  # 2026-01-01 UTC


def record(identity, message, at=T - 1_000_000):
    return {"__CURSOR": identity, "__REALTIME_TIMESTAMP": str(at), "MESSAGE": message}


def sized_line(size, identity="size", at=T - 1):
    """Build a fixture whose JSON length excludes its terminating newline."""
    prefix = ('{"__CURSOR":' + json.dumps(identity) +
              ',"__REALTIME_TIMESTAMP":' + json.dumps(str(at)) + ',"MESSAGE":"').encode()
    suffix = b'"}'
    assert size >= len(prefix) + len(suffix)
    line = prefix + b"x" * (size - len(prefix) - len(suffix)) + suffix
    assert len(line) == size
    return line + b"\n"


def safe_path(root, filename="events.sqlite3"):
    root = Path(root).resolve()
    target = (root / filename).resolve()
    if target.parent != root or root in (Path("/"), Path("/var/lib/server-watch"),
                                         Path("/usr/local/share/server-watch")):
        raise ValueError("refusing non-isolated test location")
    return target
