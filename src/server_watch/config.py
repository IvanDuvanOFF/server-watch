"""Shared resource limits and local paths."""

from pathlib import Path

STATE_DIR = Path("/var/lib/server-watch")
DATABASE = STATE_DIR / "events.sqlite3"
GEO_DIR = Path("/usr/local/share/server-watch")
MAX_BYTES = 52_428_800
PAGE_SIZE = 4096
MAX_PAGES = MAX_BYTES // PAGE_SIZE
HISTORY_SECONDS = 168 * 3600
BATCH_SIZE = 128
MAX_LINE_BYTES = 65_536
SOURCE_SECONDS = 22
SOURCE_RECORDS = 10_000
PERIODS = (("1h", 3600), ("24h", 86400), ("3d", 259200), ("7d", 604800))
