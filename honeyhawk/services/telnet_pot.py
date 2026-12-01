"""Telnet decoy: presents a fake login prompt and captures the username and
password (Telnet is cleartext). Always denies access - it never grants a shell.
"""

from __future__ import annotations

import socket

from .base import HoneypotService
from ..events import Event


class TelnetHoneypot(HoneypotService):
    name = "telnet"

    def __init__(self, *args, hostname: str = "server", **kw) -> None:
        super().__init__(*args, **kw)
        self.hostname = hostname

    def handle(self, conn: socket.socket, ip: str, port: int) -> None:
        self.emit(Event(service=self.name, src_ip=ip, src_port=port,
                        dst_port=self.bound_port, kind="connect"))
        try:
            conn.sendall(b"\r\nUbuntu 22.04 LTS\r\n")
            conn.sendall(f"{self.hostname} login: ".encode())
            username = self._read_line(conn)
            conn.sendall(b"Password: ")
            password = self._read_line(conn)
        except OSError:
            return
        self.emit(Event(service=self.name, src_ip=ip, src_port=port,
                        dst_port=self.bound_port, kind="login",
                        username=username, password=password,
                        data=f"login {username}:{password}"))
        # Never authenticate - always reject.
        try:
            conn.sendall(b"\r\nLogin incorrect\r\n")
        except OSError:
            pass

    @staticmethod
    def _read_line(conn: socket.socket, limit: int = 256) -> str:
        buf = bytearray()
        while len(buf) < limit:
            try:
                ch = conn.recv(1)
            except (OSError, socket.timeout):
                break
            if not ch or ch in (b"\n", b"\r"):
                if ch == b"\r":
                    continue
                break
            buf += ch
        return buf.decode("latin-1", errors="replace").strip()
