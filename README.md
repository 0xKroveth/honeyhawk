# HoneyHawk — by 0xKroveth

A defensive **honeypot** with a live web **dashboard**, written in Python. It
stands up decoy services (HTTP, Telnet, generic TCP), logs every connection and
payload, classifies the attack, captures credentials attackers try, and shows it
all on a real-time purple dashboard.

Part of the Hawk toolkit alongside [VulnHawk](https://github.com/0xKroveth/vulnhawk).
Built as a blue-team portfolio project: socket servers, threading, an event
store, attack classification, and a live UI.

> **Safety & legal.** A honeypot is a *defensive* tool: it only records and
> never grants access or executes anything a client sends. Decoys bind to
> `127.0.0.1` by default. Expose them (`--bind 0.0.0.0`) only on a host you
> dedicate to this purpose — never on a production machine — and only where you
> are authorized to run one. Captured data may include third-party IPs and
> credentials; handle it responsibly.

## Features

- **Decoy services**
  - `http` — fake admin site; logs method, path, headers, User-Agent, body, and
    captures credentials from the fake `/login`.
  - `telnet` — fake login prompt; captures username/password in cleartext,
    always denies access.
  - `tcp` — generic listener for any port; optional banner + payload capture.
- **Attack classification** over captured data: SQL injection, XSS, path
  traversal, command injection, Log4Shell (`${jndi:}`), Shellshock, known
  scanners (sqlmap/nikto/nmap/…), webshell probes, default-credential use —
  matched against both raw and URL-decoded payloads.
- **SQLite event store** with aggregated stats.
- **Live dashboard** (stdlib HTTP + JSON API): totals, unique IPs, attacks by
  type and service, top source IPs, top credentials tried, and a recent-events
  feed. Auto-refreshes every 2s.

## Install

```bash
git clone https://github.com/0xKroveth/honeyhawk.git
cd honeyhawk
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

It's **interactive** — just run it and answer the prompts:

```bash
honeyhawk
```

```
Bind interface 127.0.0.1 (127.0.0.1 = local only, 0.0.0.0 = exposed):
Services to run http=8080,telnet=2323,tcp=9000 (comma list of name=port):
Dashboard port 8088:
Press Enter to open the live monitor (q to quit it)...
```

Press Enter to accept a default. Choosing `0.0.0.0` asks for an extra
confirmation (it exposes the decoys to the network).

You then get **two live views**:
- a full-screen **terminal monitor** (stats, attacks by type, top IPs, recent
  events), with `q` to quit, `p` to pause, `c` to redraw;
- the **web dashboard** at the URL shown (auto-refreshing).

Generate some traffic to see them light up:

```bash
curl "http://127.0.0.1:8080/?q=1' OR '1'='1" -A "sqlmap/1.7"
printf 'root\nadmin123\n' | nc 127.0.0.1 2323
```

### Skipping the prompts (automation)

Any flag pre-answers its prompt; `--yes` accepts all defaults:

| Flag | Purpose |
|------|---------|
| `--bind HOST` | Interface for decoys (`0.0.0.0` to expose on a honeypot host) |
| `--service NAME=PORT` | Run only these services, repeatable (e.g. `--service http=80`) |
| `--dashboard-port N` | Dashboard port |
| `--db PATH` | SQLite database path |
| `--yes` | Accept all defaults, no prompts, no monitor pause |

Default ports and host live in `honeyhawk/config.py`.

### Catching real traffic

On a dedicated host, forward the real low ports to HoneyHawk's high ports and
bind to all interfaces:

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-port 2323
sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080
honeyhawk --bind 0.0.0.0
```

## Architecture

```
honeyhawk/
├── events.py        Event model + attack classification
├── store.py         thread-safe SQLite event store + stats
├── services/        base threaded listener + http / telnet / tcp decoys
├── dashboard.py     stdlib HTTP server: JSON API + live page
├── config.py        ports, bind host, db path
└── cli.py           orchestration + console event stream
```

Adding a decoy is one class extending `services.base.HoneypotService`.

## Development

```bash
pip install -e ".[dev]"
pytest        # connects to real decoy sockets on localhost and checks capture,
              # classification and the dashboard API
```

## License

MIT — see [LICENSE](LICENSE).
