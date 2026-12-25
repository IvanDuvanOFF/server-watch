"""English terminal views backed exclusively by a read-only database."""

import contextlib
import os
import select
import signal
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

from .config import PERIODS
from .geo import Geo
from .parser import clean
from .storage import Store


def stamp(value: int | None) -> str:
    if value is None:
        return "-"
    try:
        return datetime.fromtimestamp(value / 1e6).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    except (ValueError, OverflowError, OSError):
        return "out of range"


@contextlib.contextmanager
def terminal():
    import termios
    import tty

    descriptor = sys.stdin.fileno()
    original = termios.tcgetattr(descriptor)
    def interrupted(signum, frame):
        raise SystemExit(128 + signum)
    handlers = {number: signal.signal(number, interrupted) for number in (signal.SIGTERM, signal.SIGHUP)}
    try:
        tty.setcbreak(descriptor)
        yield descriptor
    finally:
        termios.tcsetattr(descriptor, termios.TCSADRAIN, original)
        for number, handler in handlers.items():
            signal.signal(number, handler)


def key(descriptor: int) -> str:
    value = os.read(descriptor, 1)
    if value == b"\x1b":
        sequence = value
        while len(sequence) < 8 and select.select([descriptor], [], [], 0.025)[0]:
            sequence += os.read(descriptor, 1)
        return {b"\x1b[A": "k", b"\x1b[B": "j", b"\x1b[D": "p", b"\x1b[C": "n"}.get(sequence, "b")
    return value.decode("ascii", errors="ignore").lower()


def view(path: Path, geo_dir: Path) -> int:
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.segment import Segments
    from rich.table import Table
    from rich.text import Text

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("server-watch requires an interactive terminal", file=sys.stderr)
        return 2
    console = Console(highlight=False)
    geo = Geo(geo_dir)
    period = 1
    screen = "Overview"
    previous = screen
    chosen_ip = None
    selected = 0
    offset = 0

    def text(value, style=None):
        return Text(clean(str(value), 300) if value is not None else "-", style=style)

    def table(title, columns, rows):
        result = Table(title=text(title), expand=True, show_lines=False)
        for column in columns:
            result.add_column(column, overflow="ellipsis")
        for row in rows:
            result.add_row(*(value if isinstance(value, Text) else text(value) for value in row))
        return result

    try:
        with terminal() as descriptor, console.screen():
            while True:
                try:
                    store = Store(path, readonly=True)
                    try:
                        snapshot = store.snapshot(PERIODS[period][1],
                                                  source={"SSH": "ssh", "Firewall": "ufw"}.get(screen),
                                                  ip=chosen_ip if screen == "IP details" else None,
                                                  offset=offset)
                    finally:
                        store.close()
                except (sqlite3.Error, OSError):
                    console.clear()
                    console.print(Text("Database unavailable. Check installation, read-group membership and collector status.", style="red"))
                    console.print("R refresh   Q quit", markup=False)
                    if key(descriptor) in ("q", "\x03", "\x04", ""):
                        return 1
                    continue

                candidates = list(dict.fromkeys(
                    [row["ip"] for row in snapshot["top_ip"]]
                    + [row["ip"] for row in snapshot["recent"] if row["ip"]]
                ))
                selected = min(selected, max(0, len(candidates) - 1))
                focused = candidates[selected] if candidates else None
                counts = {row["kind"]: row["n"] for row in snapshot["counts"]}
                title = f"Server Watch / {screen} / {PERIODS[period][0]}"
                if screen == "IP details":
                    title += f" / {chosen_ip}"
                blocks = [Text(title, style="bold cyan"), Text(
                    "1 Overview   2 SSH   3 Firewall   W period   R refresh   Q quit\n"
                    "J/K or arrows select IP   Enter details   B back   N/P event pages", style="dim")]
                blocks.append(Text(f"Window {stamp(snapshot['start'])} to {stamp(snapshot['end'])}"))
                blocks.append(Text(f"Selected IP {focused or '-'}   Enter opens details", style="cyan"))
                blocks.append(Text("   ".join(f"{kind} {counts.get(kind, 0)}" for kind in ("Accepted", "Failed", "Invalid user", "UFW BLOCK"))))
                health = []
                for source in snapshot["sources"]:
                    stale = source["success"] is None or snapshot["end"] - source["success"] > 180_000_000
                    health.append(f"{source['name'].upper()} {source['state']} / last success {stamp(source['success'])}"
                                  + (" / STALE" if stale else ""))
                    if source["progress"] and (stale or source["state"] == "catching up"):
                        health.append(f"  last progress {stamp(source['progress'])}")
                    if source["error"]:
                        health.append(f"  {source['error']}")
                    if source["gap_at"]:
                        reason = clean(source["gap_reason"], 240) or "Coverage may be incomplete."
                        health.append(f"  Journal gap detected {stamp(source['gap_at'])}. {reason}")
                ufw = next(((name.removeprefix("ufw_"), at) for name, at in snapshot["metadata"].items() if name.startswith("ufw_")), ("unknown", None))
                health.append(f"UFW status {ufw[0]} (checked {stamp(ufw[1])}). Stored history remains visible.")
                blocks.append(Panel(Text("\n".join(health)), title="Collection"))
                oldest, newest = snapshot["oldest"]
                coverage = f"Stored events {stamp(oldest)} to {stamp(newest)}. Retention up to 168h / 50 MiB."
                trimmed = snapshot["metadata"].get("size_trim_at")
                if trimmed:
                    coverage += f" Size limit shortened history (last trim {stamp(trimmed)})."
                blocks.append(Text(coverage, style="yellow" if trimmed else "dim"))
                blocks.append(Text("Records can overlap one attempt. Network metadata is approximate. Firewall records cover logged blocks only.", style="dim"))
                blocks.append(Text("MMDB " + " / ".join(f"{kind} {state}" for kind, state in geo.status.items()), style="dim"))

                if screen in ("Overview", "IP details"):
                    blocks.append(table("Top source IPs (Failed + Invalid user + UFW BLOCK)",
                                        ["IP", "Records", "Country / ASN"],
                                        [(text(row["ip"], "bold cyan" if row["ip"] == focused else None), row["n"], geo.lookup(row["ip"])) for row in snapshot["top_ip"]]))
                if screen in ("Overview", "SSH", "IP details"):
                    blocks.append(table("Requested logins (Failed + Invalid user)", ["Login", "Records"],
                                        [(row["login"], row["n"]) for row in snapshot["logins"]]))
                if screen in ("Overview", "Firewall", "IP details"):
                    blocks.append(table("Blocked destination ports", ["Protocol", "DPT", "Records"],
                                        [(row["protocol"], row["destination_port"], row["n"]) for row in snapshot["ports"]]))
                if screen == "IP details":
                    blocks.append(text(geo.lookup(chosen_ip)))
                blocks.append(table(f"Recent events / page {offset // 15 + 1} / newest first",
                                    ["Local time", "Kind", "IP", "Login", "Protocol", "DPT"],
                                    [(stamp(row["at"]), row["kind"], text(row["ip"], "bold cyan" if row["ip"] == focused else None), row["login"], row["protocol"], row["destination_port"]) for row in snapshot["recent"]]))
                blocks.append(Text(f"Selected IP {focused or '-'}   IP identifies the recorded source, not a person.", style="cyan"))
                console.clear()
                # Pager-like vertical movement keeps every section accessible on small terminals.
                rendered = console.render_lines(Group(*blocks), console.options.update(width=console.width), pad=False)
                height = max(4, console.height - 2)
                total_pages = max(1, (len(rendered) + height - 1) // height)
                scroll = 0
                while True:
                    console.clear(home=True)
                    console.print(Text(f"Display {scroll + 1}/{total_pages}   Space next section   U previous section", style="dim"))
                    for line in rendered[scroll * height:(scroll + 1) * height]:
                        console.print(Segments(line), end="\n", soft_wrap=True)
                    pressed = key(descriptor)
                    if pressed == " ":
                        scroll = (scroll + 1) % total_pages
                    elif pressed == "u":
                        scroll = max(0, scroll - 1)
                    else:
                        break
                if pressed in ("q", "\x03", "\x04", ""):
                    return 0
                if pressed in ("1", "2", "3"):
                    screen = {"1": "Overview", "2": "SSH", "3": "Firewall"}[pressed]
                    chosen_ip, offset, selected = None, 0, 0
                elif pressed == "w":
                    period = (period + 1) % len(PERIODS)
                    offset = 0
                elif pressed == "j" and candidates:
                    selected = (selected + 1) % len(candidates)
                elif pressed == "k" and candidates:
                    selected = (selected - 1) % len(candidates)
                elif pressed in ("\n", "\r") and focused:
                    if screen != "IP details":
                        previous = screen
                    screen, chosen_ip, offset = "IP details", focused, 0
                elif pressed == "b" and screen == "IP details":
                    screen, chosen_ip, offset = previous, None, 0
                elif pressed == "n" and len(snapshot["recent"]) == 15:
                    offset += 15
                elif pressed == "p":
                    offset = max(0, offset - 15)
    finally:
        geo.close()
