"""Fase 3: el token de prueba no sigue redirecciones (pa-3) y las rutas de IDOR son solo de PostgREST (pa-4)."""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vibescan.http_client import ScopedClient, Transport
from vibescan.pruebas import PruebasConfig, PruebasError, PruebasSession, Redactor, TestUser, _parse_idor
from vibescan.target import parse_target


def _b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def make_jwt(p):
    return f"{_b64({'alg': 'HS256'})}.{_b64(p)}.firmafirmafirmafirma"


class _Server:
    """Servidor local que redirige todo lo de /rest/v1/ y /auth/v1/ a una Edge Function."""

    def __init__(self):
        self.hits = []
        hits = self.hits

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hits.append(self.path)
                if self.path.startswith(("/rest/v1/", "/auth/v1/")):
                    self.send_response(302)
                    self.send_header("Location", "/functions/v1/borrar_cuenta")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def session(self, *, tokens=False):
        api = parse_target(f"http://127.0.0.1:{self.server.server_address[1]}")
        if tokens:
            users = (TestUser("A", token=make_jwt({"sub": "a", "role": "authenticated"})),
                     TestUser("B", token=make_jwt({"sub": "b", "role": "authenticated"})))
        else:
            users = (TestUser("A", email="a@x.test", password="x" * 16),
                     TestUser("B", email="b@x.test", password="y" * 16))
        cfg = PruebasConfig(Path("x.yaml"), "supabase", api, make_jwt({"role": "anon"}), users)
        return PruebasSession(cfg, Transport(rps=200), Redactor())

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def redirector():
    srv = _Server()
    yield srv
    srv.close()


def test_pruebas_get_does_not_follow_redirects_out_of_postgrest(redirector):
    s = redirector.session()
    res = s.get("/rest/v1/notas?select=*&limit=50", s.anon)
    assert res is not None and res.status == 302
    assert not any(h.startswith("/functions/") for h in redirector.hits), redirector.hits


def test_redirected_table_read_is_a_failed_read(redirector):
    s = redirector.session()
    read = s.read_table("notas", s.anon)
    assert read.status == 302 and not read.ok and read.rows is None
    assert not any(h.startswith("/functions/") for h in redirector.hits), redirector.hits


def test_redirected_openapi_is_not_used_and_explained(redirector):
    s = redirector.session()
    assert s.openapi() is None
    assert s.openapi_note and "redirección" in s.openapi_note and "HTTP 302" in s.openapi_note
    assert not any(h.startswith("/functions/") for h in redirector.hits), redirector.hits


def test_redirected_token_check_says_so(redirector):
    s = redirector.session(tokens=True)
    notes = s.ensure_login()
    assert not s.ready
    assert any("redirección" in n and "HTTP 302" in n for n in notes), notes
    assert not any(h.startswith("/functions/") for h in redirector.hits), redirector.hits


# --- pa-4: rutas de IDOR -----------------------------------------------------------------

RUTAS_MALAS = [
    "/rest/v1/%2e%2e/%2e%2e/functions/v1/borrar_cuenta?id={id}",
    "/rest/v1/.%2e/.%2e/functions/v1/borrar_cuenta?id={id}",
    "/rest/v1/%2E%2E/functions/v1/borrar_cuenta?id={id}",
    "/rest/v1/rpc/./ver_factura?id={id}",
    "/rest/v1/rpc/ver_factura;x?id={id}",
    "/rest/v1/facturas/sub?id=eq.{id}",
    "/rest/v1/rpc/?id={id}",
    "/rest/v1/?id={id}",
    "/rest/v1/rpc/9factura?id={id}",
    "/rest/v1/fact%75ras?id=eq.{id}",
    "/rest/v1/rpc/ver_factura/?id={id}",
    "/rest/v1/" + "a" * 64 + "?id={id}",
]


@pytest.mark.parametrize("ruta", RUTAS_MALAS)
def test_idor_route_outside_postgrest_shapes_is_rejected(ruta):
    with pytest.raises(PruebasError):
        _parse_idor([{"nombre": "x", "ruta": ruta, "ids_de": "facturas.id"}])


@pytest.mark.parametrize("ruta", [
    "/rest/v1/rpc/ver_factura?factura_id={id}",
    "/rest/v1/facturas?select=*&id=eq.{id}",
    "/rest/v1/Facturas_2?id=eq.{id}",
    "/rest/v1/rpc/ver_factura?etiquetas=cs.{pagada}&factura_id={id}",
])
def test_idor_route_with_postgrest_shape_is_accepted(ruta):
    (route,) = _parse_idor([{"nombre": "x", "ruta": ruta, "ids_de": "facturas.id"}])
    assert route.ruta == ruta


def test_wire_path_of_encoded_traversal():
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append(self.path)
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        try:
            (route,) = _parse_idor([{"nombre": "x", "ruta": RUTAS_MALAS[0], "ids_de": "facturas.id"}])
        except PruebasError:
            return  # rechazada: bien
        api = parse_target(f"http://127.0.0.1:{server.server_address[1]}")
        ScopedClient(api, Transport(rps=200)).get(route.path_for("abc"), headers={"X": "1"})
    finally:
        server.shutdown()
        server.server_close()
    assert seen and ".." not in seen[0], seen
