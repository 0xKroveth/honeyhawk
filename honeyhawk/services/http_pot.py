"""HTTP decoy: logs every request (method, path, headers, body, User-Agent),
serves a fake admin login that captures submitted credentials, and returns
believable responses. It never runs anything the client sends.
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse, parse_qs

from .base import HoneypotService
from ..events import Event

_LOGIN_PAGE = (
    "<!doctype html><html><head><title>Admin</title></head><body>"
    "<h2>Admin Login</h2><form method='post' action='/login'>"
    "<input name='username' placeholder='Username'>"
    "<input name='password' type='password' placeholder='Password'>"
    "<button>Sign in</button></form></body></html>"
)


class HttpHoneypot(HoneypotService):
    name = "http"

    def __init__(self, *args, server_banner: str = "Apache/2.4.41 (Ubuntu)", **kw) -> None:
        super().__init__(*args, **kw)
        self.server_banner = server_banner

    def handle(self, conn: socket.socket, ip: str, port: int) -> None:
        raw = self.recv_text(conn)
        if not raw:
            return
        request_line = raw.splitlines()[0] if raw else ""
        parts = request_line.split()
        method = parts[0] if parts else ""
        path = parts[1] if len(parts) > 1 else "/"
        user_agent = self._header(raw, "user-agent")
        body = raw.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in raw else ""

        username = password = ""
        kind = "request"
        if method == "POST" and urlparse(path).path.endswith("/login"):
            form = parse_qs(body)
            username = (form.get("username") or [""])[0]
            password = (form.get("password") or [""])[0]
            kind = "login"

        # Classify over the whole request so URL/UA/body attacks are all caught.
        self.emit(Event(service=self.name, src_ip=ip, src_port=port,
                        dst_port=self.bound_port, kind=kind,
                        username=username, password=password,
                        data=f"{request_line} UA={user_agent} {body}"[:2000]))
        self._respond(conn, path)

    def _respond(self, conn: socket.socket, path: str) -> None:
        body = _LOGIN_PAGE if urlparse(path).path in ("/", "/login", "/admin") \
            else "<html><body>Not Found</body></html>"
        status = "200 OK" if "Not Found" not in body else "404 Not Found"
        resp = (
            f"HTTP/1.1 {status}\r\n"
            f"Server: {self.server_banner}\r\n"
            "Content-Type: text/html\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
            f"{body}"
        )
        try:
            conn.sendall(resp.encode())
        except OSError:
            pass

    @staticmethod
    def _header(raw: str, name: str) -> str:
        for line in raw.splitlines()[1:]:
            if ":" in line and line.split(":", 1)[0].strip().lower() == name:
                return line.split(":", 1)[1].strip()
        return ""
