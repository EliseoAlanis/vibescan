"""Servidor local del sitio de prueba, con fallas plantadas en los headers.

Uso manual:  py -3.13 tests/fixture_server.py --port 8765
"""
from __future__ import annotations

import argparse
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent / "fixture_site"


class FixtureHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(SITE_DIR), **kwargs)

    def do_GET(self):
        if self.path == "/redirect-away":
            # Redirección a otro host: el escáner no debe seguirla.
            self.send_response(302)
            self.send_header("Location", "https://example.test/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/redirect-cookie":
            # La cookie la crea la redirección, como en apps que inician la sesión con un 302.
            self.send_response(302)
            self.send_header("Location", "/assets/styles.css")
            self.send_header("Set-Cookie", "redir_sid=FAKE-redir; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/redirect-reset":
            # El 302 borra la cookie y la página final la vuelve a crear bien: cuenta la última.
            self.send_response(302)
            self.send_header("Location", "/redirect-final")
            self.send_header("Set-Cookie", "sid=; Max-Age=0; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/redirect-final":
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=FAKE-final; Path=/; Secure; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        super().do_GET()

    def end_headers(self):
        if self.path in ("/", "/index.html"):
            # Fallas plantadas: cookie de sesión sin flags, CORS permisivo, tecnología anunciada.
            # Faltan a propósito CSP, X-Frame-Options, nosniff, Referrer-Policy y Permissions-Policy.
            self.send_header("Set-Cookie", "session_id=FAKE-session-123; Path=/")
            self.send_header("Set-Cookie", "prefs=dark; Path=/; Secure; HttpOnly; SameSite=Lax")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("X-Powered-By", "Express")
        super().end_headers()

    def log_message(self, format, *args):  # noqa: A002 - silencio en tests
        pass


def start_server(port: int = 0, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), FixtureHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), FixtureHandler)
    print(f"Fixture en http://127.0.0.1:{a.port}/ (Ctrl+C para cortar)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
