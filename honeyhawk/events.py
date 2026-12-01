"""Event model and attack classification.

Classification runs over data an attacker sent to a decoy service. It is pure
pattern matching for reporting; HoneyHawk never executes or interprets the
captured payload.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote_plus


@dataclass
class Event:
    service: str                 # "http", "telnet", "tcp", ...
    src_ip: str
    src_port: int
    dst_port: int
    kind: str                    # "connect", "login", "request", ...
    data: str = ""               # captured payload / request line (truncated)
    username: str = ""
    password: str = ""
    tags: list[str] = field(default_factory=list)
    ts: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# (tag, compiled pattern) — matched against captured payloads.
_SIGNATURES = [
    ("sql-injection", re.compile(r"(?i)(union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|"
                                 r"\bor\s+1=1\b|sleep\(\d+\)|waitfor\s+delay|--\s|#$)")),
    ("xss", re.compile(r"(?i)(<script|onerror\s*=|onload\s*=|javascript:|<svg)")),
    ("path-traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|%2e%2e%2f|/proc/self)")),
    ("command-injection", re.compile(r"(?i)(;\s*(id|whoami|uname|cat\s)|\|\s*(id|sh|bash)|"
                                     r"\$\(.*\)|`.*`|&&\s*\w)")),
    ("log4shell", re.compile(r"(?i)\$\{jndi:(ldap|rmi|dns)")),
    ("shellshock", re.compile(r"\(\)\s*\{\s*:;\s*\}")),
    ("scanner", re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|dirb|gobuster|wpscan|"
                           r"acunetix|nessus|zgrab|curl/|python-requests)")),
    ("webshell-probe", re.compile(r"(?i)(/shell\.php|/cmd\.php|c99|r57|eval\(|base64_decode)")),
    ("default-creds", re.compile(r"(?i)\b(admin|root|password|123456|toor|user)\b")),
]


def classify(payload: str, username: str = "", password: str = "") -> list[str]:
    """Return a de-duplicated list of attack tags found in the payload/creds.

    Matches against both the raw text and a URL-decoded copy, since attack
    payloads are usually percent/plus-encoded on the wire.
    """
    raw = f"{payload}\n{username}\n{password}"
    haystack = raw + "\n" + unquote_plus(raw)
    tags: list[str] = []
    for tag, pattern in _SIGNATURES:
        if pattern.search(haystack):
            tags.append(tag)
    return tags
