"""Configuration for HoneyHawk. Edit here, or override on the command line.

SAFETY: BIND_HOST defaults to 127.0.0.1 so the decoys are only reachable from
this machine. Change it to 0.0.0.0 ONLY on a host you intend to expose as a
honeypot, and never on a production machine. Decoys only log; they never grant
access or run anything a client sends.
"""

from __future__ import annotations

# Interface the decoys listen on. 127.0.0.1 = local only (safe default).
BIND_HOST = "127.0.0.1"

# Which decoy services to run, and on which (high, unprivileged) ports.
# Real services live on 80/23/etc; forward those to these ports to catch traffic.
SERVICES = {
    "http": 8080,
    "telnet": 2323,
    "tcp": 9000,
}

# Dashboard web UI.
DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 8088

# SQLite database file for captured events.
DB_PATH = "honeyhawk.db"

# Banner advertised by the generic TCP decoy (empty = send nothing).
TCP_BANNER = ""
