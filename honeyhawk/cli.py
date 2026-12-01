"""Interactive entry point.

Run `honeyhawk` with no flags and it asks you what to launch (bind interface,
services/ports, dashboard port), starts the decoys and the web dashboard, then
opens a full-screen live terminal monitor. Flags can pre-answer any prompt for
automation.
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console

from . import __version__, config
from .store import EventStore
from .dashboard import Dashboard
from .monitor import LiveMonitor
from .services.http_pot import HttpHoneypot
from .services.telnet_pot import TelnetHoneypot
from .services.tcp_pot import TcpHoneypot

console = Console()
ACCENT = "#a855f7"
BANNER = r"""
⠀⠀⠀⣀⡠⢤⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡴⠟⠃⠀⠀⠙⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⠋⠀⠀⠀⠀⠀⠀⠘⣆⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⠾⢛⠒⠀⠀⠀⠀⠀⠀⠀⢸⡆⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⣷⣄⡈⠓⢄⠠⡀⠀⠀⠀⣄⣷⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⡿⠳⡆⠐⢿⣆⠈⢿⠀⠀⡇⠘⡆⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢿⣿⣷⡇⠀⠀⠈⢆⠈⠆⢸⠀⠀⢣⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⣿⣿⣿⣧⠀⠀⠈⢂⠀⡇⠀⠀⢨⠓⣄⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣸⣿⣿⣿⣦⣤⠖⡏⡸⠀⣀⡴⠋⠀⠈⠢⡀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⣾⠁⣹⣿⣿⣿⣷⣾⠽⠖⠊⢹⣀⠄⠀⠀⠀⠈⢣⡀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡟⣇⣰⢫⢻⢉⠉⠀⣿⡆⠀⠀⡸⡏⠀⠀⠀⠀⠀⠀⢇
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢨⡇⡇⠈⢸⢸⢸⠀⠀⡇⡇⠀⠀⠁⠻⡄⡠⠂⠀⠀⠀⠘
⢤⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⠛⠓⡇⠀⠸⡆⢸⠀⢠⣿⠀⠀⠀⠀⣰⣿⣵⡆⠀⠀⠀⠀
⠈⢻⣷⣦⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⡿⣦⣀⡇⠀⢧⡇⠀⠀⢺⡟⠀⠀⠀⢰⠉⣰⠟⠊⣠⠂⠀⡸
⠀⠀⢻⣿⣿⣷⣦⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⢧⡙⠺⠿⡇⠀⠘⠇⠀⠀⢸⣧⠀⠀⢠⠃⣾⣌⠉⠩⠭⠍⣉⡇
⠀⠀⠀⠻⣿⣿⣿⣿⣿⣦⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣞⣋⠀⠈⠀⡳⣧⠀⠀⠀⠀⠀⢸⡏⠀⠀⡞⢰⠉⠉⠉⠉⠉⠓⢻⠃
⠀⠀⠀⠀⠹⣿⣿⣿⣿⣿⣿⣷⡄⠀⠀⢀⣀⠠⠤⣤⣤⠤⠞⠓⢠⠈⡆⠀⢣⣸⣾⠆⠀⠀⠀⠀⠀⢀⣀⡼⠁⡿⠈⣉⣉⣒⡒⠢⡼⠀
⠀⠀⠀⠀⠀⠘⣿⣿⣿⣿⣿⣿⣿⣎⣽⣶⣤⡶⢋⣤⠃⣠⡦⢀⡼⢦⣾⡤⠚⣟⣁⣀⣀⣀⣀⠀⣀⣈⣀⣠⣾⣅⠀⠑⠂⠤⠌⣩⡇⠀
⠀⠀⠀⠀⠀⠀⠘⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡁⣺⢁⣞⣉⡴⠟⡀⠀⠀⠀⠁⠸⡅⠀⠈⢷⠈⠏⠙⠀⢹⡛⠀⢉⠀⠀⠀⣀⣀⣼⡇⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⣿⣿⣿⣿⣿⣿⣿⣿⣽⣿⡟⢡⠖⣡⡴⠂⣀⣀⣀⣰⣁⣀⣀⣸⠀⠀⠀⠀⠈⠁⠀⠀⠈⠀⣠⠜⠋⣠⠁⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠙⢿⣿⣿⣿⡟⢿⣿⣿⣷⡟⢋⣥⣖⣉⠀⠈⢁⡀⠤⠚⠿⣷⡦⢀⣠⣀⠢⣄⣀⡠⠔⠋⠁⠀⣼⠃⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⣿⣿⡄⠈⠻⣿⣿⢿⣛⣩⠤⠒⠉⠁⠀⠀⠀⠀⠀⠉⠒⢤⡀⠉⠁⠀⠀⠀⠀⠀⢀⡿⠀⠀⠀
"""

SERVICE_CLASSES = {
    "http": HttpHoneypot,
    "telnet": TelnetHoneypot,
    "tcp": TcpHoneypot,
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="honeyhawk",
                                description="Interactive defensive honeypot + dashboard.")
    p.add_argument("--bind", help="Interface for decoys (skips the prompt).")
    p.add_argument("--service", action="append", metavar="NAME=PORT",
                   help="Service to run (skips the prompt). Repeatable.")
    p.add_argument("--dashboard-port", type=int, help="Dashboard port (skips the prompt).")
    p.add_argument("--db", default=config.DB_PATH, help="SQLite database path.")
    p.add_argument("--yes", action="store_true",
                   help="Accept all defaults without prompting (automation).")
    p.add_argument("--version", action="version", version=f"HoneyHawk {__version__}")
    return p


def parse_service_spec(items: list[str]) -> dict[str, int]:
    """Parse ['http=8080', 'tcp=9000'] -> {'http':8080,'tcp':9000}, validating."""
    out: dict[str, int] = {}
    for item in items:
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"expected NAME=PORT, got {item!r}")
        name, port = item.split("=", 1)
        name = name.strip().lower()
        if name not in SERVICE_CLASSES:
            raise ValueError(f"unknown service {name!r} "
                             f"(choices: {', '.join(SERVICE_CLASSES)})")
        out[name] = int(port)
    return out


# --- interactive prompts ----------------------------------------------
def ask_bind(default: str, auto: bool) -> str:
    if auto:
        return default
    ans = console.input(f"Bind interface [bold]{default}[/] "
                        "(127.0.0.1 = local only, 0.0.0.0 = exposed): ").strip()
    host = ans or default
    if host == "0.0.0.0":
        console.print("[yellow]  Warning: 0.0.0.0 exposes the decoys to the network. "
                      "Only do this on a host dedicated to running a honeypot.[/]")
        confirm = console.input("  Type 'yes' to confirm exposing them: ").strip().lower()
        if confirm != "yes":
            console.print("[dim]  Falling back to 127.0.0.1.[/]")
            return "127.0.0.1"
    return host


def ask_services(default: dict[str, int], auto: bool) -> dict[str, int]:
    shown = ",".join(f"{n}={p}" for n, p in default.items())
    if auto:
        return dict(default)
    ans = console.input(f"Services to run [bold]{shown}[/] "
                        "(comma list of name=port): ").strip()
    if not ans:
        return dict(default)
    try:
        chosen = parse_service_spec(ans.split(","))
    except ValueError as e:
        console.print(f"[red]  {e}. Using defaults.[/]")
        return dict(default)
    return chosen or dict(default)


def ask_dashboard_port(default: int, auto: bool) -> int:
    if auto:
        return default
    ans = console.input(f"Dashboard port [bold]{default}[/]: ").strip()
    if not ans:
        return default
    try:
        return int(ans)
    except ValueError:
        console.print("[red]  Not a number. Using default.[/]")
        return default


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console.print(f"[bold {ACCENT}]{BANNER}[/]")
    console.print(f"[{ACCENT}]  HoneyHawk · honeypot + live dashboard · by 0xKroveth[/]")
    console.print("[dim]  https://github.com/0xKroveth[/]\n")

    auto = args.yes
    try:
        bind = args.bind if args.bind else ask_bind(config.BIND_HOST, auto)
        if args.service:
            services = parse_service_spec(args.service)
        else:
            services = ask_services(config.SERVICES, auto)
        dash_port = args.dashboard_port if args.dashboard_port is not None \
            else ask_dashboard_port(config.DASHBOARD_PORT, auto)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        return 2
    except (EOFError, KeyboardInterrupt):
        console.print("\n[dim]Aborted.[/]")
        return 1

    store = EventStore(args.db)
    started = []
    for name, port in services.items():
        svc = SERVICE_CLASSES[name](bind, port, store)
        try:
            svc.start()
        except OSError as ex:
            console.print(f"[red]Could not bind {name} on {bind}:{port} ({ex}).[/]")
            continue
        started.append(svc)
        console.print(f"[{ACCENT}]  decoy up[/] {name:<7} {bind}:{svc.bound_port}")

    if not started:
        console.print("[red]No decoy services started. Aborting.[/]")
        store.close()
        return 1

    dash = Dashboard(store, config.DASHBOARD_HOST, dash_port)
    dash.start()
    url = f"http://{config.DASHBOARD_HOST}:{dash.port}"
    console.print(f"[{ACCENT}]  dashboard[/] {url}\n")

    labels = [f"{s.name}:{s.bound_port}" for s in started]
    monitor = LiveMonitor(store, url, labels, console)
    try:
        if sys.stdin.isatty() and sys.stdout.isatty() and not auto:
            console.input("[dim]Press Enter to open the live monitor "
                          "(q to quit it)...[/]")
        monitor.run()
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        console.print("\n[dim]Shutting down...[/]")
        for svc in started:
            svc.stop()
        dash.stop()
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
