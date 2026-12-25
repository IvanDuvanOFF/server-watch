"""Single-instance collection. Each source can fail independently."""

import contextlib
import os
import selectors
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from .config import BATCH_SIZE, HISTORY_SECONDS, SOURCE_RECORDS, SOURCE_SECONDS
from .journal import BudgetReached, JournalError, OversizedRecord, stream
from .parser import journal_identity, parse
from .storage import Store, now_us


def ufw_state() -> str:
    try:
        process = subprocess.Popen(["/usr/sbin/ufw", "status"], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL,
                                   env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except OSError:
        return "unknown"
    selector = selectors.DefaultSelector()
    try:
        os.set_blocking(process.stdout.fileno(), False)
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 3
        first = bytearray()
        while time.monotonic() < deadline and len(first) < 1024:
            if not selector.select(0.1):
                continue
            data = os.read(process.stdout.fileno(), 512)
            if not data:
                break
            first.extend(data)
            if b"\n" in first:
                break
        line = bytes(first).split(b"\n", 1)[0].strip()
        return {b"Status: inactive": "inactive", b"Status: active": "active"}.get(line, "unknown")
    finally:
        selector.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        process.stdout.close()


def collect_source(store: Store, source: str):
    state = store.source(source)
    deadline = time.monotonic() + SOURCE_SECONDS
    until = now_us()
    cutoff = until - HISTORY_SECONDS * 1_000_000
    since = max(cutoff, (state["last_at"] or cutoff) - 120_000_000)
    cursor = state["cursor"]
    # Including the saved record lets us verify the exact seek result after rotation.
    for attempt in range(2):
        count = 0
        batch = []
        pending_cursor = None
        pending_time = None
        skipped = False
        first = True
        records = stream(source, since=since, until=until, cursor=cursor, deadline=deadline)
        try:
            with contextlib.closing(records):
                for record in records:
                    oversized = isinstance(record, OversizedRecord)
                    identity, stamp = (record.identity, record.at) if oversized else journal_identity(record)
                    if first and cursor:
                        first = False
                        if identity != cursor:
                            raise JournalError("Saved journal cursor unavailable", cursor_missing=True)
                        continue
                    first = False
                    event = None if oversized else parse(record, source)
                    skipped = skipped or oversized
                    if event:
                        batch.append(event)
                    pending_cursor, pending_time = identity, stamp
                    count += 1
                    if count % BATCH_SIZE == 0:
                        store.save_batch(source, batch, pending_cursor, pending_time, skipped=skipped)
                        batch.clear()
                        pending_cursor = None
                        skipped = False
                    if count >= SOURCE_RECORDS:
                        raise BudgetReached("Source record budget reached")
            if first and cursor:
                raise JournalError("Saved journal cursor unavailable", cursor_missing=True)
        except JournalError as error:
            if error.cursor_missing and cursor and count == 0 and attempt == 0:
                store.gap(source)
                cursor = None
                continue
            raise
        except BudgetReached:
            if pending_cursor:
                store.save_batch(source, batch, pending_cursor, pending_time, skipped=skipped)
            store.status(source, "catching up")
            return
        if pending_cursor:
            store.save_batch(source, batch, pending_cursor, pending_time, skipped=skipped)
        store.status(source, "ready" if count else "no new records", success=True)
        return


def collect(path: Path) -> int:
    import fcntl

    # The installer owns directory creation and permissions. Never create it as root here.
    os.umask(0o027)
    with (path.parent / "collector.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        store = Store(path)
        failed = False
        try:
            store.maintain()
            store.set_ufw(ufw_state())
            for source in ("ssh", "ufw"):
                try:
                    collect_source(store, source)
                except (JournalError, ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as error:
                    failed = True
                    # Diagnostics contain fixed messages, never original log content.
                    reason = str(error) if isinstance(error, (JournalError, ValueError)) else type(error).__name__
                    try:
                        store.status(source, "read error", reason)
                    except sqlite3.Error:
                        pass
                    print(f"server-watch: {source} collection failed ({type(error).__name__})", file=sys.stderr)
        finally:
            store.close()
        return int(failed)
