"""Integration tests: connect to real decoy sockets on localhost and assert the
events, classification and dashboard API behave correctly.
"""

import json
import socket
import time
import urllib.request

import pytest

from honeyhawk.store import EventStore
from honeyhawk.events import classify, Event
from honeyhawk.services.http_pot import HttpHoneypot
from honeyhawk.services.telnet_pot import TelnetHoneypot
from honeyhawk.services.tcp_pot import TcpHoneypot
from honeyhawk.dashboard import Dashboard
from honeyhawk.cli import parse_service_spec
from honeyhawk.monitor import LiveMonitor


@pytest.fixture
def store(tmp_path):
    s = EventStore(str(tmp_path / "test.db"))
    yield s
    s.close()


def _wait(store, n=1, timeout=2.0):
    end = time.time() + timeout
    while time.time() < end:
        if store.stats()["total"] >= n:
            return
        time.sleep(0.02)


# --- classification ---------------------------------------------------
def test_classify_sqli():
    assert "sql-injection" in classify("id=1' OR '1'='1")


def test_classify_traversal_and_log4shell():
    assert "path-traversal" in classify("GET /../../etc/passwd")
    assert "log4shell" in classify("${jndi:ldap://x/a}")


def test_classify_scanner_useragent():
    assert "scanner" in classify("UA=sqlmap/1.7")


def test_classify_clean_is_empty():
    assert classify("GET /index.html") == []


# --- telnet decoy -----------------------------------------------------
def test_telnet_captures_credentials(store):
    svc = TelnetHoneypot("127.0.0.1", 0, store)
    svc.start()
    try:
        s = socket.create_connection(("127.0.0.1", svc.bound_port), timeout=2)
        s.recv(200)                      # banner + "login: "
        s.sendall(b"root\r\n")
        s.recv(200)                      # "Password: "
        s.sendall(b"toor\r\n")
        s.recv(200)
        s.close()
        _wait(store, 2)
    finally:
        svc.stop()
    logins = [e for e in store.recent() if e["kind"] == "login"]
    assert logins and logins[0]["username"] == "root"
    assert logins[0]["password"] == "toor"


# --- http decoy -------------------------------------------------------
def test_http_logs_request_and_classifies(store):
    svc = HttpHoneypot("127.0.0.1", 0, store)
    svc.start()
    try:
        s = socket.create_connection(("127.0.0.1", svc.bound_port), timeout=2)
        s.sendall(b"GET /?q=1'+OR+'1'='1 HTTP/1.1\r\n"
                  b"Host: x\r\nUser-Agent: sqlmap/1.7\r\n\r\n")
        s.recv(1024)
        s.close()
        _wait(store, 1)
    finally:
        svc.stop()
    ev = store.recent()[0]
    assert ev["service"] == "http"
    assert "sql-injection" in ev["tags"]
    assert "scanner" in ev["tags"]


def test_http_captures_login_post(store):
    svc = HttpHoneypot("127.0.0.1", 0, store)
    svc.start()
    try:
        body = "username=admin&password=admin123"
        s = socket.create_connection(("127.0.0.1", svc.bound_port), timeout=2)
        s.sendall((f"POST /login HTTP/1.1\r\nHost: x\r\n"
                   f"Content-Length: {len(body)}\r\n\r\n{body}").encode())
        s.recv(1024)
        s.close()
        _wait(store, 1)
    finally:
        svc.stop()
    logins = [e for e in store.recent() if e["kind"] == "login"]
    assert logins and logins[0]["username"] == "admin"
    assert logins[0]["password"] == "admin123"


# --- tcp decoy --------------------------------------------------------
def test_tcp_banner_and_capture(store):
    svc = TcpHoneypot("127.0.0.1", 0, store, banner="SSH-2.0-OpenSSH_8.9\r\n")
    svc.start()
    try:
        s = socket.create_connection(("127.0.0.1", svc.bound_port), timeout=2)
        assert b"SSH-2.0" in s.recv(100)
        s.sendall(b"hello")
        s.close()
        _wait(store, 1)
    finally:
        svc.stop()
    assert store.recent()[0]["service"] == "tcp"


# --- store stats ------------------------------------------------------
def test_stats_aggregates(store):
    store.record(Event("http", "1.2.3.4", 5, 80, "login",
                        username="admin", password="x", tags=["sql-injection"]))
    store.record(Event("http", "1.2.3.4", 6, 80, "request", tags=["scanner"]))
    store.record(Event("telnet", "9.9.9.9", 7, 23, "connect"))
    st = store.stats()
    assert st["total"] == 3
    assert st["unique_ips"] == 2
    assert st["by_service"]["http"] == 2
    assert st["by_tag"]["sql-injection"] == 1
    assert st["top_ips"][0]["src_ip"] == "1.2.3.4"


# --- interactive config parsing ---------------------------------------
def test_parse_service_spec_ok():
    assert parse_service_spec(["http=80", "tcp=9000"]) == {"http": 80, "tcp": 9000}


def test_parse_service_spec_rejects_unknown():
    with pytest.raises(ValueError):
        parse_service_spec(["ftp=21"])


def test_parse_service_spec_requires_port():
    with pytest.raises(ValueError):
        parse_service_spec(["http"])


# --- live monitor render ----------------------------------------------
def test_monitor_renders(store):
    store.record(Event("http", "1.2.3.4", 5, 80, "login",
                        username="admin", password="x", tags=["sql-injection"]))
    mon = LiveMonitor(store, "http://127.0.0.1:8088", ["http:8080"])
    group = mon._render()           # should build without error
    assert group is not None


# --- dashboard API ----------------------------------------------------
def test_dashboard_serves_page_and_api(store):
    store.record(Event("http", "5.5.5.5", 1, 80, "request", tags=["xss"]))
    dash = Dashboard(store, "127.0.0.1", 0)
    dash.start()
    try:
        base = f"http://127.0.0.1:{dash.port}"
        page = urllib.request.urlopen(base + "/", timeout=2).read().decode()
        assert "HoneyHawk" in page
        stats = json.loads(urllib.request.urlopen(base + "/api/stats", timeout=2).read())
        assert stats["total"] == 1
        events = json.loads(urllib.request.urlopen(base + "/api/events", timeout=2).read())
        assert events[0]["src_ip"] == "5.5.5.5"
    finally:
        dash.stop()
