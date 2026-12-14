"""Regresión de esc-6 (revisión de código del 2026-12-10)."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from vibescan.http_client import Transport, ScopedClient
from vibescan.target import Target
from vibescan.crawl import collect
from vibescan.checks.base import ScanContext
from vibescan.checks.headers import HeadersCheck

HTML = b"""<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'"></head></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", str(len(HTML))); self.end_headers(); self.wfile.write(HTML)

def test_csp_en_meta_no_es_csp_missing():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        t = Target("127.0.0.1", "http", srv.server_address[1])
        client = ScopedClient(t, Transport(rps=50))
        snap = collect(client)
        rules = [f.rule_id for f in HeadersCheck().run(ScanContext(target=t, client=client, snapshot=snap))]
        assert "csp-missing" not in rules, rules
    finally:
        srv.shutdown()
