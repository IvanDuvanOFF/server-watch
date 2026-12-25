"""Bounded SQLite storage, durable source positions and read-only queries."""

import sqlite3
import time
from pathlib import Path

from .config import HISTORY_SECONDS, MAX_PAGES, PAGE_SIZE
from .parser import Event, clean

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
 identity TEXT PRIMARY KEY, at INTEGER NOT NULL, source TEXT NOT NULL,
 kind TEXT NOT NULL, ip TEXT, login TEXT, protocol TEXT, destination_port INTEGER
);
CREATE INDEX IF NOT EXISTS events_time ON events(at);
CREATE TABLE IF NOT EXISTS sources (
 name TEXT PRIMARY KEY, cursor TEXT, last_at INTEGER, success INTEGER,
 progress INTEGER, state TEXT NOT NULL DEFAULT 'never collected', error TEXT,
 gap_at INTEGER, gap_reason TEXT
);
CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value INTEGER);
INSERT OR IGNORE INTO sources(name) VALUES ('ssh'), ('ufw');
"""

OVERSIZED_GAP = "Oversized journal record skipped. Coverage may be incomplete."


def now_us() -> int:
    return time.time_ns() // 1000


class Store:
    def __init__(self, path: Path | str, *, readonly: bool = False):
        self.readonly = readonly
        if readonly:
            uri = Path(path).resolve().as_uri() + "?mode=ro"
            self.db = sqlite3.connect(uri, uri=True, timeout=3)
            self.db.execute("PRAGMA query_only=ON")
            self.db.execute("PRAGMA cache_size=-2048")
            self.db.execute("PRAGMA temp_store=MEMORY")
        else:
            self.db = sqlite3.connect(str(path), timeout=3)
            self.db.execute(f"PRAGMA page_size={PAGE_SIZE}")
            self.db.execute("PRAGMA journal_mode=DELETE")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA temp_store=MEMORY")
            self.db.execute("PRAGMA cache_size=-2048")
            self.db.execute(f"PRAGMA max_page_count={MAX_PAGES}")
            self.db.executescript(SCHEMA)
            self.db.commit()
            if self.db.execute("PRAGMA page_count").fetchone()[0] > MAX_PAGES:
                raise RuntimeError("Existing database exceeds configured limit")
        self.db.row_factory = sqlite3.Row

    def close(self):
        self.db.close()

    def source(self, name: str):
        return self.db.execute("SELECT * FROM sources WHERE name=?", (name,)).fetchone()

    def _delete_oldest(self, count: int, cutoff: int) -> int:
        with self.db:
            result = self.db.execute(
                "DELETE FROM events WHERE identity IN "
                "(SELECT identity FROM events WHERE at < ? ORDER BY at,identity LIMIT ?)",
                (cutoff, count),
            )
        return result.rowcount

    def maintain(self, now: int | None = None):
        cutoff = (now if now is not None else now_us()) - HISTORY_SECONDS * 1_000_000
        while self._delete_oldest(256, cutoff):
            pass

    def _size_trim(self, at: int, current: int):
        # Remember the event-time frontier across batches and sources. Free
        # pages left by eviction must not later admit still older backfill.
        self.db.execute("INSERT OR REPLACE INTO metadata VALUES ('size_trim_at', ?)", (current,))
        self.db.execute(
            "INSERT INTO metadata VALUES ('size_trim_event_at', ?) "
            "ON CONFLICT(name) DO UPDATE SET value=MAX(value,excluded.value)", (at,)
        )

    def _make_room(self, at: int, current: int) -> bool:
        # Reserve 1 MiB before a single bounded event and its metadata. Evict
        # only rows no newer than this event, inside the caller's transaction.
        while True:
            pages = self.db.execute("PRAGMA page_count").fetchone()[0]
            free = self.db.execute("PRAGMA freelist_count").fetchone()[0]
            if pages - free < MAX_PAGES - 256:
                return True
            rows = self.db.execute(
                "SELECT identity,at FROM events WHERE at <= ? ORDER BY at,identity LIMIT 256", (at,)
            ).fetchall()
            if not rows:
                self._size_trim(at, current)
                return False
            self.db.executemany("DELETE FROM events WHERE identity=?", [(row[0],) for row in rows])
            self._size_trim(rows[-1][1], current)

    def save_batch(self, source: str, events: list[Event], cursor: str, last_at: int,
                   now: int | None = None, *, skipped: bool = False):
        current = now if now is not None else now_us()
        cutoff = current - HISTORY_SECONDS * 1_000_000
        self.maintain(current)
        # SQLITE_FULL rolls back both event changes and the durable position.
        with self.db:
            for event in sorted(events, key=lambda e: (e.at, e.identity), reverse=True):
                if not cutoff <= event.at <= current:
                    continue
                if self.db.execute("SELECT 1 FROM events WHERE identity=?", (event.identity,)).fetchone():
                    continue
                frontier = self.db.execute(
                    "SELECT value FROM metadata WHERE name='size_trim_event_at'"
                ).fetchone()
                if frontier and event.at < frontier[0]:
                    self._size_trim(event.at, current)
                    continue
                if not self._make_room(event.at, current):
                    continue
                self.db.execute(
                    "INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                    (event.identity, event.at, event.source, event.kind, event.ip,
                     event.login, event.protocol, event.destination_port),
                )
            self.db.execute(
                "UPDATE sources SET cursor=?,last_at=?,progress=?,state='collecting',error=NULL WHERE name=?",
                (cursor, last_at, current, source),
            )
            if skipped:
                self.db.execute(
                    "UPDATE sources SET gap_at=?,gap_reason=? WHERE name=?",
                    (current, OVERSIZED_GAP, source),
                )

    def status(self, source: str, state: str, error: str | None = None, *, success: bool = False):
        with self.db:
            self.db.execute(
                "UPDATE sources SET state=?,error=?,success=CASE WHEN ? THEN ? ELSE success END WHERE name=?",
                (state, clean(error, 240) if error else None, success, now_us(), source),
            )

    def gap(self, source: str):
        with self.db:
            self.db.execute(
                "UPDATE sources SET gap_at=?,gap_reason='Saved journal cursor unavailable; time overlap replay used' WHERE name=?",
                (now_us(), source),
            )

    def set_ufw(self, state: str):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO metadata VALUES (?,?)", ("ufw_" + state, now_us()))
            self.db.execute("DELETE FROM metadata WHERE name LIKE 'ufw_%' AND name != ?", ("ufw_" + state,))

    def snapshot(self, seconds: int, *, source: str | None = None, ip: str | None = None, offset: int = 0):
        end = now_us()
        start = end - seconds * 1_000_000
        clause = "at >= ? AND at <= ?"
        args: list = [start, end]
        if source:
            clause += " AND source=?"
            args.append(source)
        if ip:
            clause += " AND ip=?"
            args.append(ip)
        self.db.execute("BEGIN")
        with self.db:
            def rows(sql, extra=()):
                return self.db.execute(sql, (*args, *extra)).fetchall()
            counts = rows(f"SELECT kind,COUNT(*) n FROM events WHERE {clause} GROUP BY kind")
            recent = rows(f"SELECT * FROM events WHERE {clause} ORDER BY at DESC,identity DESC LIMIT 15 OFFSET ?", (offset,))
            top_ip = rows(f"SELECT ip,COUNT(*) n FROM events WHERE {clause} AND kind IN ('Failed','Invalid user','UFW BLOCK') AND ip IS NOT NULL GROUP BY ip ORDER BY n DESC,ip LIMIT 10")
            logins = rows(f"SELECT login,COUNT(*) n FROM events WHERE {clause} AND kind IN ('Failed','Invalid user') GROUP BY login ORDER BY n DESC,login LIMIT 10")
            ports = rows(f"SELECT protocol,destination_port,COUNT(*) n FROM events WHERE {clause} AND kind='UFW BLOCK' GROUP BY protocol,destination_port ORDER BY n DESC,protocol,destination_port LIMIT 10")
            sources = self.db.execute("SELECT * FROM sources ORDER BY name").fetchall()
            meta = dict(self.db.execute("SELECT name,value FROM metadata"))
            oldest = self.db.execute("SELECT MIN(at),MAX(at) FROM events").fetchone()
        return dict(counts=counts, recent=recent, top_ip=top_ip, logins=logins, ports=ports,
                    sources=sources, metadata=meta, oldest=oldest, start=start, end=end)
