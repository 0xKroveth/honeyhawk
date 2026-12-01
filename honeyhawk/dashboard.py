"""Live web dashboard: a stdlib HTTP server exposing a JSON API and a single
purple-themed page that polls it. Read-only view over the event store.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__
from .store import EventStore

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HoneyHawk Dashboard</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#0f1115;color:#e6e6e6}
header{padding:1.2rem 2rem;background:#161a22;border-bottom:2px solid #a855f7;
display:flex;align-items:baseline;gap:1rem;flex-wrap:wrap}
h1{margin:0;font-size:1.4rem}h1 span{color:#a855f7}
.by{color:#a855f7;font-size:.8rem}.by a{color:#c084fc;text-decoration:none}
.live{margin-left:auto;font-size:.8rem;color:#9aa4b2}
.wrap{max-width:1100px;margin:0 auto;padding:1.5rem 2rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:1rem;margin-bottom:1.5rem}
.card{background:#161a22;border:1px solid #262c38;border-radius:12px;padding:1rem 1.2rem}
.card .n{font-size:2rem;font-weight:700;color:#a855f7}.card .l{color:#9aa4b2;font-size:.8rem}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:1.5rem}
@media(max-width:800px){.grid{grid-template-columns:1fr}}
.panel{background:#161a22;border:1px solid #262c38;border-radius:12px;padding:1rem 1.2rem;margin-bottom:1.5rem}
.panel h2{margin:0 0 .8rem;font-size:1rem;color:#c084fc}
table{width:100%;border-collapse:collapse;font-size:.85rem}
td,th{text-align:left;padding:.4rem .5rem;border-bottom:1px solid #262c38}
th{color:#9aa4b2;font-weight:600}
.bar{height:10px;background:#a855f7;border-radius:5px}
.tag{display:inline-block;background:#3b2a52;color:#e2cbff;border-radius:5px;
padding:.05rem .4rem;margin:.1rem;font-size:.72rem}
.ip{color:#c084fc;font-family:monospace}
.mut{color:#6b7280}
</style></head><body>
<header><h1>Honey<span>Hawk</span></h1>
<span class="by">by <a href="https://github.com/0xKroveth">0xKroveth</a></span>
<span class="live" id="live">connecting...</span></header>
<div class="wrap">
  <div class="cards">
    <div class="card"><div class="n" id="c-total">0</div><div class="l">Events</div></div>
    <div class="card"><div class="n" id="c-ips">0</div><div class="l">Unique IPs</div></div>
    <div class="card"><div class="n" id="c-attacks">0</div><div class="l">Attack hits</div></div>
    <div class="card"><div class="n" id="c-creds">0</div><div class="l">Creds captured</div></div>
  </div>
  <div class="grid">
    <div class="panel"><h2>Attacks by type</h2><div id="p-tags"></div></div>
    <div class="panel"><h2>Events by service</h2><div id="p-svc"></div></div>
    <div class="panel"><h2>Top source IPs</h2><table id="t-ips"><tbody></tbody></table></div>
    <div class="panel"><h2>Top credentials tried</h2><table id="t-creds"><tbody></tbody></table></div>
  </div>
  <div class="panel"><h2>Recent events</h2>
    <table id="t-events"><thead><tr><th>Time</th><th>Service</th><th>Source</th>
    <th>Kind</th><th>Detail</th><th>Tags</th></tr></thead><tbody></tbody></table></div>
</div>
<script>
function esc(s){return (s||'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
function bars(el,obj){
  const max=Math.max(1,...Object.values(obj));
  el.innerHTML=Object.entries(obj).map(([k,v])=>
    `<div style="margin:.35rem 0"><div style="display:flex;justify-content:space-between;font-size:.8rem">
     <span>${esc(k)}</span><span class="mut">${v}</span></div>
     <div class="bar" style="width:${Math.round(v/max*100)}%"></div></div>`).join('')||'<span class="mut">none</span>';
}
async function tick(){
  try{
    const s=await (await fetch('/api/stats')).json();
    const e=await (await fetch('/api/events?limit=40')).json();
    document.getElementById('c-total').textContent=s.total;
    document.getElementById('c-ips').textContent=s.unique_ips;
    document.getElementById('c-attacks').textContent=Object.values(s.by_tag).reduce((a,b)=>a+b,0);
    document.getElementById('c-creds').textContent=s.top_credentials.reduce((a,c)=>a+c.n,0);
    bars(document.getElementById('p-tags'),s.by_tag);
    bars(document.getElementById('p-svc'),s.by_service);
    document.querySelector('#t-ips tbody').innerHTML=s.top_ips.map(r=>
      `<tr><td class="ip">${esc(r.src_ip)}</td><td class="mut">${r.n}</td></tr>`).join('')||'<tr><td class="mut">none</td></tr>';
    document.querySelector('#t-creds tbody').innerHTML=s.top_credentials.map(r=>
      `<tr><td>${esc(r.username)}</td><td class="mut">${esc(r.password)}</td><td class="mut">${r.n}</td></tr>`).join('')||'<tr><td class="mut">none</td></tr>';
    document.querySelector('#t-events tbody').innerHTML=e.map(r=>
      `<tr><td class="mut">${esc(r.ts.slice(11,19))}</td><td>${esc(r.service)}</td>
       <td class="ip">${esc(r.src_ip)}</td><td>${esc(r.kind)}</td>
       <td class="mut">${esc((r.data||'').slice(0,70))}</td>
       <td>${r.tags.map(t=>`<span class="tag">${esc(t)}</span>`).join('')}</td></tr>`).join('');
    document.getElementById('live').textContent='live · updated '+new Date().toLocaleTimeString();
  }catch(err){document.getElementById('live').textContent='disconnected';}
}
tick();setInterval(tick,2000);
</script></body></html>"""


class Dashboard:
    def __init__(self, store: EventStore, host: str = "127.0.0.1",
                 port: int = 8088) -> None:
        self.store = store
        self.host = host
        self.port = port
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        store = self.store

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, obj):
                payload = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _html(self, text):
                payload = text.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                if self.path.startswith("/api/stats"):
                    self._json(store.stats())
                elif self.path.startswith("/api/events"):
                    limit = 100
                    if "limit=" in self.path:
                        try:
                            limit = min(500, int(self.path.split("limit=")[1].split("&")[0]))
                        except ValueError:
                            pass
                    self._json(store.recent(limit))
                elif self.path in ("/", "/index.html"):
                    self._html(PAGE)
                else:
                    self.send_error(404)

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
