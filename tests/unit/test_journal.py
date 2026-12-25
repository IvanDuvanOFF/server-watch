"""TC-15, TC-31, TC-32 and TC-39 bounded journal reader checks."""
import json
import time
import tracemalloc
import unittest

from tests.fixtures.helpers import T, sized_line
from server_watch.journal import JournalError, OversizedRecord, RecordReader


class ReaderTests(unittest.TestCase):
    def decode(self, raw, size):
        reader = RecordReader()
        values = []
        for offset in range(0, len(raw), size):
            values.extend(reader.feed(raw[offset:offset + size]))
        reader.finish()
        return values

    def test_tc31_tc32_ignored_fields_cursor_limits_and_redaction(self):
        for length in (128, 129, 10000):
            with self.subTest(key_length=length):
                raw = (b'{"' + b"k" * length + b'":123456789012345678901234567890,'
                       b'"MESSAGE":"' + b"x" * 70000 +
                       b'","__CURSOR":"good","__REALTIME_TIMESTAMP":"123"}\n')
                self.assertEqual(self.decode(raw, 4096), [OversizedRecord("good", 123)])
        for length in (1023, 1024, 1025):
            cursor = "c" * length
            raw = (b'{"__CURSOR":"' + cursor.encode() +
                   b'","MESSAGE":"' + b"x" * 70000 +
                   b'","__REALTIME_TIMESTAMP":"123"}\n')
            with self.subTest(cursor_length=length):
                if length <= 1024:
                    self.assertEqual(self.decode(raw, 8192), [OversizedRecord(cursor, 123)])
                else:
                    with self.assertRaises(JournalError) as error:
                        self.decode(raw, 8192)
                    self.assertNotIn(cursor, str(error.exception))
                    self.assertLess(len(str(error.exception)), 256)

    def test_tc32_timestamp_types_and_large_token(self):
        # Decimal integer microseconds are independently representable. Fractional,
        # exponential and boolean forms must not be silently rounded to a cursor time.
        for token in (b"123.5", b"1e3", b"true", b"null", b'"' + b"9" * 12291 + b'"'):
            with self.subTest(token=token[:20]):
                raw = (b'{"MESSAGE":"' + b"q" * 70000 +
                       b'","__CURSOR":"secret-marker","__REALTIME_TIMESTAMP":' + token + b'}\n')
                with self.assertRaises(JournalError) as error:
                    self.decode(raw, 8192)
                self.assertNotIn("secret-marker", str(error.exception))
                self.assertNotIn("q" * 100, str(error.exception))
                self.assertLess(len(str(error.exception)), 256)

    def test_tc39_lazy_metadata_before_and_after(self):
        for before in (True, False):
            maxima = []
            for length in (128 * 1024, 1024 * 1024, 4 * 1024 * 1024):
                reader = RecordReader()
                prefix = (b'{"__CURSOR":"bound","__REALTIME_TIMESTAMP":"123","MESSAGE":"'
                          if before else b'{"MESSAGE":"')
                suffix = (b'"}\n' if before else
                          b'","__CURSOR":"bound","__REALTIME_TIMESTAMP":"123"}\n')
                tracemalloc.start()
                start = time.monotonic()
                output = list(reader.feed(prefix))
                maximum = [0, 0, 0]
                try:
                    for offset in range(0, length, 8192):
                        output.extend(reader.feed(b"x" * min(8192, length - offset)))
                        maximum[0] = max(maximum[0], len(reader.buffer))
                        if reader.oversized:
                            maximum[1] = max(maximum[1], len(reader.oversized.raw))
                            maximum[2] = max(maximum[2], len(reader.oversized.stack))
                    output.extend(reader.feed(suffix))
                    reader.finish()
                    _, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                self.assertEqual(output, [OversizedRecord("bound", 123)])
                maxima.append(tuple(maximum))
                print(f"TC-39 before={before} bytes={length} retained={maximum} "
                      f"allocator_peak={peak} duration={time.monotonic()-start:.3f}s")
            self.assertEqual(maxima[0], maxima[-1])

    def test_tc15_byte_limits_and_fragmented_following_record(self):
        raw = b"".join(sized_line(n, "c%d" % n) for n in (65535, 65536, 65537))
        raw += sized_line(100, "after")
        for chunk in (1, 7, 8192, len(raw)):
            with self.subTest(chunk=chunk):
                result = self.decode(raw, chunk)
                self.assertEqual([r["__CURSOR"] for r in result[:2]], ["c65535", "c65536"])
                self.assertEqual(result[2], OversizedRecord("c65537", T - 1))
                self.assertEqual(result[3]["__CURSOR"], "after")

    def test_tc31_metadata_position_escaping_and_false_nested_keys(self):
        values = [
            b'{"__CURSOR":"real","__REALTIME_TIMESTAMP":"123","MESSAGE":"'
            + b"x" * 70000 + b'"}\n',
            b'{"MESSAGE":"fake \\"__CURSOR\\":\\"wrong\\" '
            + b"x" * 70000
            + b'","nested":{"__CURSOR":"wrong"},"__CU\\u0052SOR":"real",'
              b'"__REALTIME_TIMESTAMP":"123"}\n',
        ]
        for raw in values:
            for chunk in (1, 127, 8192):
                with self.subTest(chunk=chunk, tail=raw[-80:]):
                    self.assertEqual(self.decode(raw, chunk), [OversizedRecord("real", 123)])

    def test_tc31_multibyte_cursor_and_nested_array_across_utf8_splits(self):
        cursor = "тест-😀"
        line = (b'{"MESSAGE":"' + b"x" * 70000 +
                b'","nested":[{"__CURSOR":"fake"}],"__CURSOR":' +
                json.dumps(cursor, ensure_ascii=False).encode("utf-8") +
                b',"__REALTIME_TIMESTAMP":"123"}\n')
        for size in (1, 2, 5, 8192):
            with self.subTest(chunk=size):
                self.assertEqual(self.decode(line, size), [OversizedRecord(cursor, 123)])

    def test_tc32_untrusted_metadata_and_incomplete_input(self):
        padding = b"x" * 70000
        prefix = b'{"MESSAGE":"' + padding + b'",'
        tails = (
            b'"value":1}', b'"nested":{"__CURSOR":"x","__REALTIME_TIMESTAMP":"123"}}',
            b'"__CURSOR":"x","__CURSOR":"y","__REALTIME_TIMESTAMP":"123"}',
            b'"__CURSOR":"x","__CU\\u0052SOR":"y","__REALTIME_TIMESTAMP":"123"}',
            b'"__CURSOR":"","__REALTIME_TIMESTAMP":"123"}',
            b'"__CURSOR":"' + b"c" * 1025 + b'","__REALTIME_TIMESTAMP":"123"}',
            b'"__CURSOR":"x","__REALTIME_TIMESTAMP":"-1"}',
            b'"__CURSOR":"x","__REALTIME_TIMESTAMP":"9223372036854775808"}',
            b'"__CURSOR":"\xff","__REALTIME_TIMESTAMP":"123"}',
            b'"__CURSOR":"x","__REALTIME_TIMESTAMP":"123"',
            b'"__CURSOR":"x","__REALTIME_TIMESTAMP":"123"} trailing',
        )
        for tail in tails:
            with self.subTest(tail=tail[:80]):
                with self.assertRaises(JournalError) as error:
                    self.decode(prefix + tail + b"\n", 4096)
                self.assertNotIn("x" * 100, str(error.exception))
        reader = RecordReader()
        list(reader.feed(prefix))
        with self.assertRaises(JournalError):
            reader.finish()

    def test_tc32_duplicate_metadata_below_threshold_and_depth_limit(self):
        duplicate = b'{"__CURSOR":"one","__CU\\u0052SOR":"two","__REALTIME_TIMESTAMP":"123"}\n'
        with self.assertRaises(JournalError):
            self.decode(duplicate, 7)
        prefix = b'{"__CURSOR":"deep","__REALTIME_TIMESTAMP":"123","MESSAGE":"'
        raw = prefix + b"x" * 70000 + b'","nested":' + b"[" * 65 + b"0" + b"]" * 65 + b"}\n"
        with self.assertRaises(JournalError):
            self.decode(raw, 8192)

    def test_tc39_lazy_growth_observations(self):
        maxima = []
        for length in (128 * 1024, 1024 * 1024, 4 * 1024 * 1024):
            reader = RecordReader()
            tracemalloc.start()
            start = time.monotonic()
            output = list(reader.feed(b'{"MESSAGE":"'))
            max_buffer = max_token = max_stack = 0
            for offset in range(0, length, 8192):
                output.extend(reader.feed(b"x" * min(8192, length - offset)))
                max_buffer = max(max_buffer, len(reader.buffer))
                if reader.oversized:
                    max_token = max(max_token, len(reader.oversized.raw))
                    max_stack = max(max_stack, len(reader.oversized.stack))
            output.extend(reader.feed(b'","__CURSOR":"last","__REALTIME_TIMESTAMP":"123"}\n'))
            reader.finish()
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            self.assertEqual(output, [OversizedRecord("last", 123)])
            self.assertLessEqual(max_buffer, 65536)
            self.assertLessEqual(max_token, 12290)
            self.assertLessEqual(max_stack, 64)
            maxima.append((max_buffer, max_token, max_stack))
            print(f"TC-39 bytes={length} chunk=8192 buffer={max_buffer} token={max_token} "
                  f"stack={max_stack} allocator_peak={peak} duration={time.monotonic()-start:.3f}s")
        self.assertEqual(maxima[0], maxima[-1])
