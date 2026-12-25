"""Bounded journalctl streaming for two independently replayable sources."""

import json
import os
import selectors
import subprocess
import time

from .config import MAX_LINE_BYTES
from .oversized import InvalidRecord, MetadataParser, OversizedRecord

MATCHES = {
    "ssh": ["_SYSTEMD_UNIT=ssh.service", "+", "SYSLOG_IDENTIFIER=sshd", "+", "_COMM=sshd"],
    "ufw": ["_TRANSPORT=kernel"],
}


class JournalError(RuntimeError):
    def __init__(self, message: str, *, cursor_missing: bool = False):
        super().__init__(message)
        self.cursor_missing = cursor_missing


class BudgetReached(RuntimeError):
    pass


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in ("__CURSOR", "__REALTIME_TIMESTAMP") and key in result:
            raise ValueError("Ambiguous journal metadata")
        result[key] = value
    return result


class RecordReader:
    """Frame bounded chunks while discarding oversized message content."""

    def __init__(self):
        self.buffer = bytearray()
        self.oversized = None

    def _append(self, fragment):
        if self.oversized is None and len(self.buffer) + len(fragment) <= MAX_LINE_BYTES:
            self.buffer.extend(fragment)
            return
        try:
            if self.oversized is None:
                self.oversized = MetadataParser()
                self.oversized.feed(self.buffer)
                self.buffer.clear()
            self.oversized.feed(fragment)
        except InvalidRecord as error:
            raise JournalError(str(error)) from None

    def _record(self):
        if self.oversized is not None:
            try:
                value = self.oversized.finish()
            except InvalidRecord as error:
                raise JournalError(str(error)) from None
            self.oversized = None
            return value
        line = bytes(self.buffer)
        self.buffer.clear()
        if not line or line == b"-- No entries --":
            return None
        try:
            value = json.loads(line, object_pairs_hook=_object)
        except (ValueError, UnicodeError, RecursionError):
            raise JournalError("Invalid journal JSON") from None
        if not isinstance(value, dict):
            raise JournalError("Invalid journal record type")
        return value

    def feed(self, chunk: bytes):
        # stream passes at most 8 KiB. Process lines individually so no
        # unconsumed suffix or list of records grows with a long input.
        start = 0
        while start < len(chunk):
            end = chunk.find(b"\n", start)
            self._append(chunk[start:] if end < 0 else chunk[start:end])
            if end < 0:
                break
            value = self._record()
            if value is not None:
                yield value
            start = end + 1

    def finish(self):
        if self.buffer or self.oversized is not None:
            raise JournalError("Incomplete journal JSON record")


def stream(source: str, *, since: int, until: int, cursor: str | None, deadline: float):
    command = ["/usr/bin/journalctl", "--no-pager", "--no-tail", "--all", "--output=json",
               "--output-fields=__CURSOR,__REALTIME_TIMESTAMP,MESSAGE", f"--until=@{until / 1e6:.6f}"]
    command.append(f"--cursor={cursor}" if cursor else f"--since=@{since / 1e6:.6f}")
    command.extend(MATCHES[source])
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    reader = RecordReader()
    errors = bytearray()
    selector = selectors.DefaultSelector()
    try:
        for pipe, label in ((process.stdout, "out"), (process.stderr, "err")):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, label)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BudgetReached("Source time budget reached")
            for key, _ in selector.select(min(remaining, 0.25)):
                chunk = os.read(key.fileobj.fileno(), 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if key.data == "err":
                    errors.extend(chunk[:max(0, 4096 - len(errors))])
                    continue
                yield from reader.feed(chunk)
        reader.finish()
        code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
        if code:
            raise JournalError(f"journalctl read failed (exit {code})",
                               cursor_missing=b"cursor" in errors.lower())
        if b"permission" in errors.lower() or b"not seeing" in errors.lower():
            raise JournalError("Journal read permissions unavailable")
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
        process.stderr.close()
