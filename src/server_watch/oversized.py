"""Validate oversized JSON incrementally, retaining only journal metadata."""

import codecs
import json
from dataclasses import dataclass

from .parser import journal_identity


class InvalidRecord(ValueError):
    """Fixed diagnostics must never contain a discarded payload."""


@dataclass(frozen=True)
class OversizedRecord:
    identity: str
    at: int


class MetadataParser:
    """A bounded JSON grammar and lexer for one top-level object.

    Unknown strings and numbers are validated and discarded incrementally.
    Only top-level journal keys and their scalar values are retained. The
    nesting stack is limited to 64 containers, a key token to 128 characters
    (longer unknown keys are discarded), and metadata tokens to 12,290
    characters, sufficient for 1,024 escaped Unicode surrogate pairs.
    """

    def __init__(self):
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self.stack = []
        self.started = False
        self.done = False
        self.token = None
        self.raw = []
        self.capture = False
        self.target = None
        self.key = False
        self.escape = False
        self.hex_left = 0
        self.number = None
        self.literal = ""
        self.position = 0
        self.metadata = {}
        self.seen = set()

    def _fail(self):
        raise InvalidRecord("Invalid oversized journal JSON or metadata")

    def _complete(self, value=None):
        if self.target is not None:
            self.metadata[self.target] = value
        self.target = None
        self.token = None
        self.raw = []
        if not self.stack or self.stack[-1][1] not in ("value", "value_or_end"):
            self._fail()
        self.stack[-1][1] = "comma_or_end"

    def _retain(self, char):
        if self.capture:
            if len(self.raw) >= (128 if self.key else 12290):
                if not self.key:
                    self._fail()
                self.capture = False
                self.raw = []
            else:
                self.raw.append(char)

    def _string(self, char):
        self._retain(char)
        if self.hex_left:
            if char not in "0123456789abcdefABCDEF":
                self._fail()
            self.hex_left -= 1
        elif self.escape:
            self.escape = False
            if char == "u":
                self.hex_left = 4
            elif char not in '"\\/bfnrt':
                self._fail()
        elif char == "\\":
            self.escape = True
        elif char == '"':
            value = json.loads("".join(self.raw)) if self.capture else None
            if self.key:
                frame = self.stack[-1]
                if len(self.stack) == 1 and value in ("__CURSOR", "__REALTIME_TIMESTAMP"):
                    if value in self.seen:
                        self._fail()
                    self.seen.add(value)
                    frame[2] = value
                else:
                    frame[2] = None
                frame[1] = "colon"
                self.token = None
                self.raw = []
            else:
                self._complete(value)
        elif ord(char) < 32:
            self._fail()

    def _number(self, char):
        state = self.number
        if state == "minus" and char in "0123456789":
            following = "zero" if char == "0" else "integer"
        elif state in ("integer", "fraction", "exponent_digits") and char in "0123456789":
            following = state
        elif state in ("zero", "integer") and char == ".":
            following = "dot"
        elif state == "dot" and char in "0123456789":
            following = "fraction"
        elif state in ("zero", "integer", "fraction") and char in "eE":
            following = "exponent"
        elif state == "exponent" and char in "+-":
            following = "exponent_sign"
        elif state in ("exponent", "exponent_sign") and char in "0123456789":
            following = "exponent_digits"
        elif state in ("zero", "integer", "fraction", "exponent_digits") and char in " \t\r,]}":
            if self.capture:
                raw = "".join(self.raw)
                # journalctl timestamps are decimal microseconds. Reject
                # float conversion and its possible precision loss.
                if self.target != "__REALTIME_TIMESTAMP" or any(c in raw for c in ".eE"):
                    self._fail()
                value = int(raw)
            else:
                value = None
            self._complete(value)
            return False
        else:
            self._fail()
        self.number = following
        self._retain(char)
        if self.capture and len(self.raw) > 32:
            self._fail()
        return True

    def _value(self, char):
        frame = self.stack[-1]
        self.target = frame[2] if len(self.stack) == 1 and frame[0] == "object" else None
        if self.target and char not in '"-0123456789':
            self._fail()
        if char in "{[":
            if len(self.stack) >= 64:
                self._fail()
            self.stack.append(["object", "key_or_end", None] if char == "{" else ["array", "value_or_end", None])
        elif char == '"':
            self.token, self.key = "string", False
            self.capture = self.target is not None
            self.raw = ['"'] if self.capture else []
        elif char in "-0123456789":
            self.token, self.key = "number", False
            self.number = "minus" if char == "-" else "zero" if char == "0" else "integer"
            self.capture = self.target is not None
            self.raw = [char] if self.capture else []
        elif char in "tfn":
            self.token = "literal"
            self.literal = {"t": "true", "f": "false", "n": "null"}[char]
            self.position = 1
        else:
            self._fail()

    def _close(self):
        self.stack.pop()
        if self.stack:
            self._complete()
        else:
            self.done = True

    def _char(self, char):
        if self.token == "string":
            self._string(char)
            return
        if self.token == "number" and self._number(char):
            return
        if self.token == "literal":
            if char != self.literal[self.position]:
                self._fail()
            self.position += 1
            if self.position == len(self.literal):
                self._complete()
            return
        if char in " \t\r":
            return
        if self.done:
            self._fail()
        if not self.started:
            if char != "{":
                self._fail()
            self.started = True
            self.stack.append(["object", "key_or_end", None])
            return
        frame = self.stack[-1]
        state = frame[1]
        if state in ("key", "key_or_end"):
            if char == "}" and state == "key_or_end":
                self._close()
            elif char == '"':
                self.token, self.key = "string", True
                self.capture = len(self.stack) == 1
                self.raw = ['"'] if self.capture else []
            else:
                self._fail()
        elif state == "colon":
            if char != ":":
                self._fail()
            frame[1] = "value"
        elif state in ("value", "value_or_end"):
            if char == "]" and state == "value_or_end":
                self._close()
            else:
                self._value(char)
        elif char == ",":
            frame[1] = "key" if frame[0] == "object" else "value"
        elif char == ("}" if frame[0] == "object" else "]"):
            self._close()
        else:
            self._fail()

    def feed(self, data: bytes | bytearray):
        try:
            decoded = self.decoder.decode(data)
        except UnicodeError:
            self._fail()
        for char in decoded:
            self._char(char)

    def finish(self) -> OversizedRecord:
        try:
            self.decoder.decode(b"", final=True)
        except UnicodeError:
            self._fail()
        if not self.done or self.token or self.stack or len(self.metadata) != 2:
            self._fail()
        try:
            identity, at = journal_identity(self.metadata)
            identity.encode("utf-8")
        except (ValueError, UnicodeError):
            self._fail()
        return OversizedRecord(identity, at)
