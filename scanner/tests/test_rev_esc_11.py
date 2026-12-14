"""Regresión de esc-11 (revisión de código del 2026-12-10)."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from vibescan.http_client import Transport
from vibescan.target import Target
from vibescan.engine import run_scan

PAGES = {"/": b'<html><script src="/app.js"></script></html>',
         "/app.js": b'console.log(1);\n//# sourceMappingURL=app.js.map\n'}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = PAGES.get(self.path, b"")
        self.send_response(200 if body else 404); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

def test_source_map_declarado_se_reporta():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        t = Target("127.0.0.1", "http", srv.server_address[1])
        res = run_scan(t, Transport(rps=50))
        found = [f for f in res.findings if "source map" in (f.title + f.explanation).lower() or "sourcemap" in f.rule_id.lower()]
        assert found, [f.rule_id for f in res.findings]
    finally:
        srv.shutdown()
