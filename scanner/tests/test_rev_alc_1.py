"""Regresión de alc-1 (revisión de código del 2026-12-10)."""
import http.server, threading
import pytest
from vibescan.http_client import ScopedClient, Transport, ScopeError
from vibescan.target import parse_target

seen = []

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        seen.append(dict(self.headers))
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass

@pytest.fixture
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    yield srv.server_address[1]
    srv.shutdown(); srv.server_close()

@pytest.mark.parametrize("hdr", [{"Host": "evil.test"}, {"X-Original-URL": "/admin"}, {"X_Original_URL": "/admin"}])
def test_scoped_client_rechaza_headers_que_cambian_host_o_ruta(server, hdr):
    seen.clear()
    tr = Transport(rps=100, max_requests=5)
    client = ScopedClient(parse_target(f"127.0.0.1:{server}"), tr)
    try:
        res = client.get("/", headers=hdr)
    except ScopeError:
        res = None
    assert res is None and tr.count == 0, f"salio el pedido (status {res.status}); el servidor vio {seen}"
