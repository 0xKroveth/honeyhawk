"""Thread-safe SQLite event store shared by every service and the dashboard."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .events import Event


class EventStore:
    def __init__(self, path: str = "honeyhawk.db") -> None:
        self.path = path
        self._lock = threading.Lock()
        # check_same_thread=False: one connection shared across service threads,
        # serialised by our own lock.
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts        TEXT NOT NULL,
                    service   TEXT NOT NULL,
                    src_ip    TEXT NOT NULL,
                    src_port  INTEGER,
                    dst_port  INTEGER,
                    kind      TEXT,
                    username  TEXT,
                    password  TEXT,
                    data      TEXT,
                    tags      TEXT
                )""")
            self._conn.commit()

    def record(self, event: Event) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (ts, service, src_ip, src_port, dst_port, kind, "
                "username, password, data, tags) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (event.ts, event.service, event.src_ip, event.src_port, event.dst_port,
                 event.kind, event.username, event.password, event.data,
                 json.dumps(event.tags)),
            )
            self._conn.commit()

    def recent(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row(r) for r in rows]

    def stats(self) -> dict:
        with self._lock:
            c = self._conn
            total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            unique_ips = c.execute("SELECT COUNT(DISTINCT src_ip) FROM events").fetchone()[0]
            by_service = {r["service"]: r["n"] for r in c.execute(
                "SELECT service, COUNT(*) n FROM events GROUP BY service").fetchall()}
            top_ips = [dict(r) for r in c.execute(
                "SELECT src_ip, COUNT(*) n FROM events GROUP BY src_ip "
                "ORDER BY n DESC LIMIT 10").fetchall()]
            top_creds = [dict(r) for r in c.execute(
                "SELECT username, password, COUNT(*) n FROM events "
                "WHERE username != '' GROUP BY username, password "
                "ORDER BY n DESC LIMIT 10").fetchall()]
            tag_rows = c.execute(
                "SELECT tags FROM events WHERE tags != '[]'").fetchall()
        tag_counts: dict[str, int] = {}
        for r in tag_rows:
            for t in json.loads(r["tags"]):
                tag_counts[t] = tag_counts.get(t, 0) + 1
        return {
            "total": total,
            "unique_ips": unique_ips,
            "by_service": by_service,
            "top_ips": top_ips,
            "top_credentials": top_creds,
            "by_tag": dict(sorted(tag_counts.items(), key=lambda x: -x[1])),
        }

    @staticmethod
    def _row(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["tags"] = json.loads(d.get("tags") or "[]")
        return d

    def close(self) -> None:
        with self._lock:
            self._conn.close()
