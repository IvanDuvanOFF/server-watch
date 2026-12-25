"""Controlled child process for TC-15. Invoked only by future authorized tests."""
import json
import os
import sys
import time


def main():
    mode = sys.argv[1]
    good = json.dumps({"__CURSOR": "one", "__REALTIME_TIMESTAMP": "1767225599000000", "MESSAGE": "fixture"}).encode()
    if mode == "split":
        os.write(1, good[:5])
        os.write(2, b"e" * 100_000)
        os.write(1, good[5:] + b"\n" + good + b"\n")
    elif mode == "large":
        os.write(1, b'{"value":"' + b"x" * 65537 + b'"}\n')
    elif mode in ("limit", "overlimit"):
        size = 65536 + (mode == "overlimit")
        os.write(1, b'{"x":"' + b"x" * (size - 8) + b'"}\n')
    elif mode == "ufw-pipeline":
        def line(identity, message):
            return (json.dumps({"__CURSOR": identity, "__REALTIME_TIMESTAMP": "1767225599999990",
                                "MESSAGE": message}) + "\n").encode()
        os.write(1, line("ufw-old", "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22"))
        os.write(1, b'{"value":"' + b"x" * 65537 + b'"}\n')
        os.write(1, line("ufw-later", "[UFW BLOCK] SRC=192.0.2.2 PROTO=TCP DPT=443"))
    elif mode == "valid-pipeline":
        source, cursor, since, until = sys.argv[2:6]
        assert source in ("ssh", "ufw") and float(since) <= float(until)
        stamp = 1767225599999990
        message = ("[UFW BLOCK] SRC=192.0.2.2 PROTO=TCP DPT=443"
                   if source == "ufw" else
                   "Failed password for alice from 192.0.2.2 port 50000 ssh2")
        records = [
            {"__CURSOR": source + "-old", "__REALTIME_TIMESTAMP": str(stamp), "MESSAGE": message},
            {"__CURSOR": source + "-large", "__REALTIME_TIMESTAMP": str(stamp + 1), "MESSAGE": "x" * 70000},
            {"__CURSOR": source + "-later", "__REALTIME_TIMESTAMP": str(stamp + 2), "MESSAGE": message},
        ]
        if cursor:
            ids = [row["__CURSOR"] for row in records]
            if cursor not in ids:
                os.write(2, b"cursor unavailable")
                return 1
            records = records[ids.index(cursor):]
        for row in records:
            if float(since) <= int(row["__REALTIME_TIMESTAMP"]) <= float(until):
                data = (json.dumps(row) + "\n").encode()
                for pos in range(0, len(data), 4096):
                    os.write(1, data[pos:pos + 4096])
    elif mode == "valid-boundaries":
        for size in (65535, 65536, 65537):
            prefix = ('{"__CURSOR":"c%d","__REALTIME_TIMESTAMP":"1767225599999999","MESSAGE":"' % size).encode()
            suffix = b'"}'
            line = prefix + b"x" * (size - len(prefix) - len(suffix)) + suffix
            assert len(line) == size
            for pos in range(0, len(line), 4096):
                os.write(1, line[pos:pos + 4096])
            os.write(1, b"\n")
        os.write(1, good + b"\n")
    elif mode == "valid-stall":
        stamp = "1767225599999990"
        def line(identity, message):
            return (json.dumps({"__CURSOR": identity, "__REALTIME_TIMESTAMP": stamp,
                                "MESSAGE": message}) + "\n").encode()
        os.write(1, line("ssh-old", "baseline"))
        raw = line("ssh-large", "x" * 70000)
        for pos in range(0, len(raw), 4096):
            os.write(1, raw[pos:pos + 4096])
        os.write(1, b'{"MESSAGE":"' + b"x" * 70000)
        time.sleep(20)
    elif mode in ("error-incomplete", "error-exit"):
        stamp = "1767225599999990"
        def line(identity, message):
            return (json.dumps({"__CURSOR": identity, "__REALTIME_TIMESTAMP": stamp,
                                "MESSAGE": message}) + "\n").encode()
        os.write(1, line("ssh-old", "baseline"))
        raw = line("ssh-skip", "x" * 70000)
        for pos in range(0, len(raw), 4096):
            os.write(1, raw[pos:pos + 4096])
        if mode == "error-incomplete":
            os.write(1, b'{"MESSAGE":"' + b"x" * 70000)
        return 7
    elif mode in ("oversized-stderr", "oversized-incomplete-exit", "oversized-exit"):
        os.write(2, b"e" * 100000)
        prefix = b'{"__CURSOR":"pipe-skip","__REALTIME_TIMESTAMP":"123","MESSAGE":"'
        os.write(1, prefix)
        for _ in range(18):
            os.write(1, b"x" * 4096)
        if mode == "oversized-incomplete-exit":
            return 7
        os.write(1, b'"}\n' + good + b"\n")
        if mode == "oversized-exit":
            return 7
    elif mode == "ssh-pipeline":
        os.write(1, (json.dumps({"__CURSOR": "ssh-new", "__REALTIME_TIMESTAMP": "1767225599999999",
                                 "MESSAGE": "Failed password for alice from 192.0.2.1 port 50000 ssh2"}) + "\n").encode())
    elif mode.startswith("partial-"):
        first = {"__CURSOR": "committed", "__REALTIME_TIMESTAMP": "1767225599999998",
                 "MESSAGE": "Failed password for alice from 192.0.2.1 port 50000 ssh2"}
        if "-ufw-" in mode:
            first["MESSAGE"] = "[UFW BLOCK] SRC=192.0.2.1 PROTO=TCP DPT=22"
            mode = mode.replace("-ufw-", "-")
        pending = dict(first, __CURSOR="pending", __REALTIME_TIMESTAMP="1767225599999999")
        uncommitted = dict(first, __CURSOR="uncommitted", __REALTIME_TIMESTAMP="1767225600000000")
        os.write(1, (json.dumps(first) + "\n" + json.dumps(pending) + "\n" + json.dumps(uncommitted) + "\n").encode())
        if mode == "partial-invalid":
            os.write(1, b"{bad}\n")
        elif mode == "partial-incomplete":
            os.write(1, b'{"incomplete":')
        elif mode == "partial-exit":
            return 2
        elif mode == "partial-permission":
            os.write(2, b"permission denied")
    elif mode == "incomplete":
        os.write(1, good)
    elif mode == "invalid":
        os.write(1, b"{bad}\n")
    elif mode == "array":
        os.write(1, b"[]\n")
    elif mode == "permission":
        os.write(2, b"permission denied")
    elif mode == "stall":
        time.sleep(20)
    elif mode == "exit":
        return 2
    elif mode in ("active", "inactive"):
        os.write(1, ("Status: " + mode + "\n").encode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
