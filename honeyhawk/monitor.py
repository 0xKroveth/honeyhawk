"""Interactive full-screen terminal monitor.

Shows live stats and the most recent events, refreshing on a timer while
staying responsive to keys. Reads from the event store; the decoy services
keep running in their own threads. Falls back to a plain console stream when
stdout/stdin is not a TTY.
"""

from __future__ import annotations

import sys
import time

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.align import Align

from .store import EventStore

ACCENT = "#a855f7"
_TAG_STYLE = "on #3b2a52"
_HELP = "[b]q[/] quit   [b]p[/] pause/resume   [b]c[/] clear screen · live view"


def _read_key(timeout: float) -> str | None:
    """Non-blocking single-key read with a timeout (Unix TTY)."""
    import select
    r, _, _ = select.select([sys.stdin], [], [], timeout)
    if not r:
        return None
    ch = sys.stdin.read(1)
    if ch == "\x1b":
        ch += sys.stdin.read(2)
    return ch


def _bars(data: dict, color: str = ACCENT) -> Text:
    if not data:
        return Text("none", style="dim")
    width = 24
    top = max(data.values())
    t = Text()
    for k, v in list(data.items())[:8]:
        fill = int(v / top * width) if top else 0
        t.append(f"{k:<18}", style="white")
        t.append("█" * fill, style=color)
        t.append(f" {v}\n", style="dim")
    return t


class LiveMonitor:
    def __init__(self, store: EventStore, dashboard_url: str,
                 services: list[str], console: Console | None = None) -> None:
        self.store = store
        self.dashboard_url = dashboard_url
        self.services = services
        self.console = console or Console()
        self.paused = False

    def _header(self) -> Panel:
        st = self.store.stats()
        attacks = sum(st["by_tag"].values())
        creds = sum(c["n"] for c in st["top_credentials"])
        title = Text()
        title.append("HoneyHawk", style=f"bold {ACCENT}")
        title.append("  honeypot live monitor · by 0xKroveth", style=ACCENT)
        line = Text()
        line.append(f"\nEvents {st['total']}   ", style="bold")
        line.append(f"Unique IPs {st['unique_ips']}   ")
        line.append(f"Attack hits {attacks}   ", style=f"bold {ACCENT}")
        line.append(f"Creds {creds}")
        line.append(f"\nDecoys: {', '.join(self.services)}   ")
        line.append(f"Dashboard: {self.dashboard_url}", style="dim")
        if self.paused:
            line.append("   [PAUSED]", style="yellow")
        return Panel(Group(title, line), border_style=ACCENT)

    def _panels(self) -> Group:
        st = self.store.stats()
        left = Panel(_bars(st["by_tag"]), title="Attacks by type",
                     border_style="grey30")
        svc = Panel(_bars(st["by_service"]), title="Events by service",
                    border_style="grey30")
        ip_tbl = Table.grid(padding=(0, 2))
        ip_tbl.add_column(style="magenta")
        ip_tbl.add_column(style="dim")
        for r in st["top_ips"][:6]:
            ip_tbl.add_row(r["src_ip"], str(r["n"]))
        ips = Panel(ip_tbl if st["top_ips"] else Text("none", style="dim"),
                    title="Top source IPs", border_style="grey30")
        return Group(left, svc, ips)

    def _events(self) -> Panel:
        table = Table(expand=True, border_style="grey30")
        table.add_column("Time", width=9, style="dim")
        table.add_column("Service", width=8)
        table.add_column("Source", width=16, style="magenta")
        table.add_column("Kind", width=8)
        table.add_column("Detail", ratio=2, overflow="fold")
        table.add_column("Tags", ratio=1, overflow="fold")
        for e in self.store.recent(14):
            tags = Text()
            for t in e["tags"]:
                tags.append(f" {t} ", style=_TAG_STYLE)
            cred = f"{e['username']}:{e['password']} " if e["username"] else ""
            table.add_row(e["ts"][11:19], e["service"], e["src_ip"], e["kind"],
                          (cred + (e["data"] or ""))[:80], tags)
        return Panel(table, title="Recent events", border_style=ACCENT)

    def _render(self) -> Group:
        return Group(self._header(), self._panels(), self._events(),
                     Align.center(Text.from_markup(_HELP)))

    def run(self) -> None:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            self._stream()
            return
        import termios
        import tty
        from rich.live import Live
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            with Live(self._render(), console=self.console, screen=True,
                      auto_refresh=False) as live:
                while True:
                    if not self.paused:
                        live.update(self._render())
                        live.refresh()
                    key = _read_key(1.0)
                    if key in ("q", "\x03"):
                        break
                    elif key == "p":
                        self.paused = not self.paused
                    elif key == "c":
                        live.update(self._render())
                        live.refresh()
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)

    def _stream(self) -> None:
        """Non-TTY fallback: print new events as they arrive, tracked by id."""
        last_id = 0
        try:
            while True:
                rows = [r for r in self.store.recent(200) if r["id"] > last_id]
                for e in reversed(rows):            # oldest first
                    last_id = max(last_id, e["id"])
                    tags = " ".join(e["tags"])
                    cred = f" {e['username']}:{e['password']}" if e["username"] else ""
                    self.console.print(f"[dim]{e['ts'][11:19]}[/] {e['service']} "
                                       f"{e['src_ip']} {e['kind']}{cred} "
                                       f"[{ACCENT}]{tags}[/]")
                time.sleep(1)
        except KeyboardInterrupt:
            pass
