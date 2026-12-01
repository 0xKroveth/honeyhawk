"""Base class for decoy services: a threaded TCP listener that logs and never
executes anything an attacker sends.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable

from ..store import EventStore
from ..events import Event, classify

# How much data we are ever willing to read from a client (defensive cap).
MAX_READ = 8192


class HoneypotService:
    name = "base"

    def __init__(self, host: str, port: int, store: EventStore,
                 on_event: Callable[[Event], None] | None = None) -> None:
        self.host = host
        self.port = port
        self.store = store
        self.on_event = on_event
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = threading.Event()

    # -- lifecycle -----------------------------------------------------
    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(50)
        self._sock.settimeout(1.0)
        self._running.set()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running.clear()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    @property
    def bound_port(self) -> int:
        return self._sock.getsockname()[1] if self._sock else self.port

    # -- internals -----------------------------------------------------
    def _accept_loop(self) -> None:
        while self._running.is_set():
            try:
                conn, addr = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._guarded_handle, args=(conn, addr),
                             daemon=True).start()

    def _guarded_handle(self, conn: socket.socket, addr) -> None:
        conn.settimeout(10.0)
        try:
            self.handle(conn, addr[0], addr[1])
        except (OSError, UnicodeDecodeError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def emit(self, event: Event) -> None:
        event.tags = classify(event.data, event.username, event.password)
        self.store.record(event)
        if self.on_event:
            self.on_event(event)

    # -- to override ---------------------------------------------------
    def handle(self, conn: socket.socket, ip: str, port: int) -> None:
        raise NotImplementedError

    # -- helpers -------------------------------------------------------
    @staticmethod
    def recv_text(conn: socket.socket, limit: int = MAX_READ) -> str:
        try:
            data = conn.recv(limit)
        except (OSError, socket.timeout):
            return ""
        return data.decode("latin-1", errors="replace").strip()
