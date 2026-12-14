"""Regresión de esc-1 (revisión de código del 2026-12-10)."""
import threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from vibescan.http_client import Transport, ScopedClient
from vibescan.target import Target
from vibescan.crawl import collect
from vibescan.checks.base import ScanContext
from vibescan.checks.secrets import SecretsCheck

HTML = b'<html><script src="/app.js"></script></html>'

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/app.js":
            time.sleep(2.0)
            body = b'const k="sk_live_51FAKEfakeKEYforTESTSonly0000NotReal";'
        else:
            body = HTML
        try:
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        except Exception: pass

def test_asset_que_falla_no_cuenta_como_analizado():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        t = Target("127.0.0.1", "http", srv.server_address[1])
        snap = collect(ScopedClient(t, Transport(rps=50, timeout=0.5)))
        failed = [r for r in snap.resources if r.result.error]
        assert not failed, f"recurso con error contado como analizado: {[(r.url, r.result.error[:40]) for r in failed]}; skipped={snap.skipped}; notes={snap.notes}"
        assert snap.partial and any("no se pudo descargar" in why for _, why in snap.skipped)
        ctx = ScanContext(target=t, client=None, snapshot=snap)
        assert SecretsCheck().run(ctx) == []
        assert not any("No se encontraron secretos" in p for p in ctx.passed)  # el JS con sk_live no se leyó
    finally:
        srv.shutdown()
