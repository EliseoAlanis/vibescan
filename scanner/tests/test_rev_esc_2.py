"""Regresión de esc-2 (revisión de código del 2026-12-10)."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from vibescan.http_client import Transport, ScopedClient
from vibescan.target import Target
from vibescan.crawl import collect
from vibescan.checks.base import ScanContext
from vibescan.checks.secrets import SecretsCheck

HTML = b'<html><script src="/big.js"></script></html>'
BIG = b"/*" + b"x" * 5000 + b'*/const k="sk_live_51FAKEfakeKEYforTESTSonly0000NotReal";'

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = BIG if self.path == "/big.js" else HTML
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

def test_recurso_truncado_avisa_y_no_da_pase():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        t = Target("127.0.0.1", "http", srv.server_address[1])
        client = ScopedClient(t, Transport(rps=50, max_bytes=2000))
        snap = collect(client)
        assert any(r.result.truncated for r in snap.resources)
        ctx = ScanContext(target=t, client=client, snapshot=snap)
        findings = SecretsCheck().run(ctx)
        assert not findings
        assert not any("No se encontraron secretos" in p for p in ctx.passed), "pase falso con recurso truncado"
        assert snap.notes, "no hay aviso de recurso truncado"
    finally:
        srv.shutdown()
