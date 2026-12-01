"""Generic TCP decoy: sends an optional banner, logs the first bytes a client
sends (a banner grab / payload), and closes. Useful on any port.
"""

from __future__ import annotations

import socket

from .base import HoneypotService
from ..events import Event


class TcpHoneypot(HoneypotService):
    name = "tcp"

    def __init__(self, *args, banner: str = "", **kw) -> None:
        super().__init__(*args, **kw)
        self.banner = banner

    def handle(self, conn: socket.socket, ip: str, port: int) -> None:
        if self.banner:
            try:
                conn.sendall(self.banner.encode())
            except OSError:
                pass
        payload = self.recv_text(conn)
        self.emit(Event(service=self.name, src_ip=ip, src_port=port,
                        dst_port=self.bound_port,
                        kind="connect", data=payload[:2000]))
