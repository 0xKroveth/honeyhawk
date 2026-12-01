"""Entry point: start the decoy services and the dashboard, then stream events
to the console until interrupted.
"""

from __future__ import annotations

import argparse
import sys
import time

from . import __version__, config
from .store import EventStore
from .events import Event
from .dashboard import Dashboard
from .services.http_pot import HttpHoneypot
from .services.telnet_pot import TelnetHoneypot
from .services.tcp_pot import TcpHoneypot

try:
    from rich.console import Console
    console = Console()
    def out(msg: str) -> None:
        console.print(msg)
except ImportError:                       # rich is optional
    def out(msg: str) -> None:
        import re
        print(re.sub(r"\[/?[^\]]*\]", "", msg))

ACCENT = "#a855f7"
BANNER = r"""
   __  __                      __  __              __
  / / / /__  ___  ___ __ __   / / / /__ __    __ / /__
 / /_/ / _ \/ _ \/ -_) // /  / /_/ / _ `/ |/|/ // '_/
 \____/\___/_//_/\__/\_, /   \____/\_,_/|__,__//_/\_\
                    /___/   honeypot + live dashboard · by 0xKroveth
"""

SERVICE_CLASSES = {
    "http": HttpHoneypot,
    "telnet": TelnetHoneypot,
    "tcp": TcpHoneypot,
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="honeyhawk",
                                description="Defensive honeypot with a live dashboard.")
    p.add_argument("--bind", default=config.BIND_HOST,
                   help="Interface for the decoys (default 127.0.0.1; use 0.0.0.0 to "
                        "expose on a dedicated honeypot host).")
    p.add_argument("--service", action="append", metavar="NAME=PORT",
                   help="Run only these services, e.g. --service http=8080. Repeatable.")
    p.add_argument("--dashboard-port", type=int, default=config.DASHBOARD_PORT)
    p.add_argument("--db", default=config.DB_PATH, help="SQLite database path.")
    p.add_argument("--version", action="version", version=f"HoneyHawk {__version__}")
    return p


def resolve_services(args) -> dict[str, int]:
    if not args.service:
        return dict(config.SERVICES)
    chosen: dict[str, int] = {}
    for item in args.service:
        if "=" not in item:
            out(f"[red]Invalid --service '{item}', expected NAME=PORT[/]")
            sys.exit(2)
        name, port = item.split("=", 1)
        if name not in SERVICE_CLASSES:
            out(f"[red]Unknown service '{name}'. Choices: "
                f"{', '.join(SERVICE_CLASSES)}[/]")
            sys.exit(2)
        chosen[name] = int(port)
    return chosen


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out(f"[bold {ACCENT}]{BANNER}[/]")

    store = EventStore(args.db)

    def on_event(e: Event) -> None:
        tags = f" [{ACCENT}]{' '.join(e.tags)}[/]" if e.tags else ""
        cred = f" {e.username}:{e.password}" if e.username else ""
        out(f"[dim]{e.ts[11:19]}[/] [bold]{e.service}[/] "
            f"{e.src_ip} {e.kind}{cred}{tags}")

    services = []
    for name, port in resolve_services(args).items():
        svc = SERVICE_CLASSES[name](args.bind, port, store, on_event)
        try:
            svc.start()
        except OSError as ex:
            out(f"[red]Could not bind {name} on {args.bind}:{port} ({ex}). Skipping.[/]")
            continue
        services.append(svc)
        out(f"[{ACCENT}]  decoy up[/] {name:<7} {args.bind}:{svc.bound_port}")

    if not services:
        out("[red]No decoy services started. Aborting.[/]")
        return 1

    dash = Dashboard(store, config.DASHBOARD_HOST, args.dashboard_port)
    dash.start()
    out(f"[{ACCENT}]  dashboard[/] http://{config.DASHBOARD_HOST}:{dash.port}\n")
    if args.bind == "127.0.0.1":
        out("[yellow]Decoys bound to localhost (safe). Use --bind 0.0.0.0 on a "
            "dedicated honeypot host to catch real traffic.[/]")
    out("[dim]Logging attacks. Press Ctrl-C to stop.[/]\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        out("\n[dim]Shutting down...[/]")
    finally:
        for svc in services:
            svc.stop()
        dash.stop()
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
