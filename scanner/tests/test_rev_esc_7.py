"""Regresión de esc-7 (revisión de código del 2026-12-10)."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from vibescan.http_client import Transport, ScopedClient
from vibescan.target import Target
from vibescan.crawl import collect
from vibescan.checks.base import ScanContext
from vibescan.checks.headers import HeadersCheck

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Security-Policy", "script-src 'self' https:")
        self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")

def test_csp_con_https_es_debil():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        t = Target("127.0.0.1", "http", srv.server_address[1])
        client = ScopedClient(t, Transport(rps=50))
        snap = collect(client)
        ctx = ScanContext(target=t, client=client, snapshot=snap)
        rules = [f.rule_id for f in HeadersCheck().run(ctx)]
        assert "csp-weak" in rules, (rules, [p for p in ctx.passed if "CSP" in p])
    finally:
        srv.shutdown()
