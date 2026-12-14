"""Proxy de salida de la Fase 2: solo deja pasar al objetivo, con los métodos del nivel y su tope."""
from __future__ import annotations

import http.client
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vibescan.http_client import RequestLog
from vibescan.proxy import ATAQUE, BASELINE, ProxyPolicy, ScopedProxy
from vibescan.target import parse_target


class _Upstream(BaseHTTPRequestHandler):
    """Objetivo falso: guarda lo que recibe y contesta según la ruta."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:
        pass

    def _reply(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.seen.append({"method": self.command, "path": self.path, "host": self.headers.get("Host"),
                                 "body": body, "headers": dict(self.headers)})
        if self.path.startswith("/redir"):
            self.send_response(302)
            self.send_header("Location", "http://evil.test/robado")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        out = b"hola desde el objetivo"
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = _reply


def _serve() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    server.seen = []  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


@pytest.fixture
def upstream():
    server = _serve()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def otro():
    """Otro servidor en 127.0.0.1, en otro puerto: no tiene que recibir nada nunca."""
    server = _serve()
    yield server
    server.shutdown()
    server.server_close()


def _proxy(upstream, methods=BASELINE, max_requests=50, log=None) -> ScopedProxy:
    target = parse_target(f"127.0.0.1:{upstream.server_address[1]}")
    policy = ProxyPolicy(methods=methods, rps=500, max_requests=max_requests, timeout=5)
    return ScopedProxy(target, policy, log or RequestLog(), tool="test")


def _send(proxy: ScopedProxy, method: str, url: str, body: bytes | None = None, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
    try:
        conn.request(method, url, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read(), dict(resp.getheaders())
    finally:
        conn.close()


def test_deja_pasar_un_get_al_objetivo_y_reescribe_el_host(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream) as proxy:
        status, body, _ = _send(proxy, "GET", f"http://127.0.0.1:{port}/a?x=1", headers={"Host": "evil.test"})
    assert status == 200 and body == b"hola desde el objetivo"
    assert upstream.seen[0]["path"] == "/a?x=1"
    assert upstream.seen[0]["host"] == f"127.0.0.1:{port}"
    assert proxy.count == 1 and proxy.blocked == 0


@pytest.mark.parametrize("url", [
    "http://evil.test/",
    "http://localhost.evil.test:{port}/",
    "http://user:pw@127.0.0.1:{port}/",
    "https://127.0.0.1:{port}/",
    "http://127.0.0.1:{otro}/",
    "/ruta-sin-host",
])
def test_rechaza_todo_lo_que_no_es_el_objetivo(upstream, otro, url):
    url = url.format(port=upstream.server_address[1], otro=otro.server_address[1])
    with _proxy(upstream) as proxy:
        status, _, _ = _send(proxy, "GET", url)
    assert status in (400, 403)
    assert upstream.seen == [] and otro.seen == []
    assert proxy.count == 0 and proxy.blocked == 1


def test_rechaza_connect(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream) as proxy:
        status, _, _ = _send(proxy, "CONNECT", f"127.0.0.1:{port}")
    assert status == 405
    assert upstream.seen == []


def test_no_sigue_redirecciones_y_el_salto_a_otro_host_se_bloquea(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream) as proxy:
        status, _, headers = _send(proxy, "GET", f"http://127.0.0.1:{port}/redir")
        assert status == 302 and headers["Location"] == "http://evil.test/robado"
        status2, _, _ = _send(proxy, "GET", headers["Location"])
    assert status2 == 403
    assert [s["path"] for s in upstream.seen] == ["/redir"]


def test_baseline_solo_get_y_head(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream, methods=BASELINE) as proxy:
        assert _send(proxy, "HEAD", f"http://127.0.0.1:{port}/")[0] == 200
        for method in ("POST", "PUT", "DELETE", "OPTIONS", "TRACE"):
            assert _send(proxy, method, f"http://127.0.0.1:{port}/", body=b"x")[0] == 405
    assert [s["method"] for s in upstream.seen] == ["HEAD"]


def test_ataque_deja_pasar_post_con_su_cuerpo(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream, methods=ATAQUE) as proxy:
        status, _, _ = _send(proxy, "POST", f"http://127.0.0.1:{port}/form", body=b"q=1")
        assert _send(proxy, "TRACE", f"http://127.0.0.1:{port}/")[0] == 405
    assert status == 200
    assert upstream.seen[0]["method"] == "POST" and upstream.seen[0]["body"] == b"q=1"


def test_rechaza_upgrades_y_cuerpos_chunked(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream, methods=ATAQUE) as proxy:
        ws = _send(proxy, "GET", f"http://127.0.0.1:{port}/ws", headers={"Upgrade": "websocket", "Connection": "Upgrade"})
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        conn.request("POST", f"http://127.0.0.1:{port}/", body=iter([b"a", b"b"]),
                     headers={"Transfer-Encoding": "chunked"}, encode_chunked=True)
        chunked = conn.getresponse().status
        conn.close()
    assert ws[0] == 403 and chunked == 411
    assert upstream.seen == []


def test_no_reenvia_headers_de_proxy(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream) as proxy:
        _send(proxy, "GET", f"http://127.0.0.1:{port}/", headers={"Proxy-Authorization": "Basic eDp5", "X-Prueba": "1"})
    sent = {k.lower() for k in upstream.seen[0]["headers"]}
    assert "proxy-authorization" not in sent and "x-prueba" in sent


def test_tope_de_pedidos(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream, max_requests=2) as proxy:
        codes = [_send(proxy, "GET", f"http://127.0.0.1:{port}/{i}")[0] for i in range(4)]
    assert codes == [200, 200, 429, 429]
    assert len(upstream.seen) == 2
    assert proxy.budget_exceeded.is_set()


def test_el_log_registra_todo_sin_query(upstream, tmp_path):
    port = upstream.server_address[1]
    log = RequestLog(tmp_path / "requests.jsonl")
    with _proxy(upstream, log=log) as proxy:
        _send(proxy, "GET", f"http://127.0.0.1:{port}/ok?token=SECRETO123")
        _send(proxy, "GET", "http://evil.test/x?token=SECRETO123")
        _send(proxy, "CONNECT", "evil.test:443")
    text = (tmp_path / "requests.jsonl").read_text(encoding="utf-8")
    assert "SECRETO123" not in text
    entries = [json.loads(line) for line in text.splitlines()]
    assert len(entries) == 3
    assert entries[0]["status"] == 200 and entries[0]["note"] == "proxy:test"
    assert entries[1]["error"].startswith("bloqueado") and entries[2]["error"].startswith("bloqueado")
    assert entries[2]["url"] == "connect://evil.test:443"  # a quién intentó llegar por su cuenta


# --- https: túnel con certificado propio -------------------------------------------------------

@pytest.fixture
def upstream_tls():
    """Objetivo https falso con certificado autofirmado (como OWASP Benchmark en el lab)."""
    from vibescan.proxy import _server_tls

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    server.seen = []  # type: ignore[attr-defined]
    server.socket = _server_tls("127.0.0.1").wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _proxy_tls(upstream, methods=BASELINE, log=None) -> ScopedProxy:
    target = parse_target(f"localhost:{upstream.server_address[1]}", scheme="https")
    policy = ProxyPolicy(methods=methods, rps=500, max_requests=50, timeout=5)
    return ScopedProxy(target, policy, log or RequestLog(), tool="test")


def _send_tls(proxy: ScopedProxy, host: str, port: int, method: str, path: str, body: bytes | None = None,
              headers: dict | None = None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # como las herramientas: no validan el certificado del proxy
    conn = http.client.HTTPSConnection("127.0.0.1", proxy.port, timeout=5, context=ctx)
    conn.set_tunnel(host, port)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def test_https_pasa_por_el_tunel_y_se_loguea_sin_query(upstream_tls, tmp_path):
    port = upstream_tls.server_address[1]
    log = RequestLog(tmp_path / "requests.jsonl")
    with _proxy_tls(upstream_tls, log=log) as proxy:
        status, body = _send_tls(proxy, "localhost", port, "GET", "/a?token=SECRETO123")
    assert status == 200 and body == b"hola desde el objetivo"
    assert upstream_tls.seen[0]["path"] == "/a?token=SECRETO123"
    assert upstream_tls.seen[0]["host"] == f"localhost:{port}"
    text = (tmp_path / "requests.jsonl").read_text(encoding="utf-8")
    assert "SECRETO123" not in text
    assert json.loads(text.splitlines()[0])["url"] == f"https://localhost:{port}/a?[query oculta]"


def test_https_connect_a_otro_host_o_puerto_se_rechaza(upstream_tls, otro):
    port = upstream_tls.server_address[1]
    with _proxy_tls(upstream_tls) as proxy:
        for host, p in (("evil.test", 443), ("localhost", otro.server_address[1]), ("127.0.0.1", port)):
            with pytest.raises(OSError):
                _send_tls(proxy, host, p, "GET", "/")
    assert upstream_tls.seen == [] and otro.seen == []
    assert proxy.blocked == 3 and proxy.count == 0


def test_https_dentro_del_tunel_rige_el_mismo_control(upstream_tls):
    port = upstream_tls.server_address[1]
    with _proxy_tls(upstream_tls) as proxy:
        assert _send_tls(proxy, "localhost", port, "GET", "https://evil.test/x")[0] == 403
        assert _send_tls(proxy, "localhost", port, "GET", f"http://localhost:{port}/x")[0] == 400
        assert _send_tls(proxy, "localhost", port, "POST", "/form", body=b"q=1")[0] == 405
        assert _send_tls(proxy, "localhost", port, "GET", "/ok")[0] == 200
    assert [s["path"] for s in upstream_tls.seen] == ["/ok"]


def test_https_ataque_deja_pasar_post(upstream_tls):
    port = upstream_tls.server_address[1]
    with _proxy_tls(upstream_tls, methods=ATAQUE) as proxy:
        assert _send_tls(proxy, "localhost", port, "POST", "/form", body=b"q=1")[0] == 200
    assert upstream_tls.seen[0]["body"] == b"q=1"


def test_objetivo_remoto_https_valida_el_certificado():
    from vibescan.proxy import _upstream_tls

    assert _upstream_tls(parse_target("ejemplo.com")).verify_mode == ssl.CERT_REQUIRED
    assert _upstream_tls(parse_target("localhost:8443", scheme="https")).verify_mode == ssl.CERT_NONE


# --- arreglos de la revisión independiente ------------------------------------------------

import socket  # noqa: E402
import time  # noqa: E402


def _raw(proxy: ScopedProxy, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
        sock.sendall(data)
        chunks = []
        try:
            while chunk := sock.recv(65536):
                chunks.append(chunk)
        except OSError:
            pass
    return b"".join(chunks)


@pytest.mark.parametrize("extra", [
    b"Content-Length: 41\r\nContent-Length: 0\r\n",
    b"Content-Length: 0_41\r\n",
    b"Content-Length: 5\r\n",  # GET con cuerpo
    b"Transfer-Encoding: gzip\r\n",
])
def test_cuerpos_ambiguos_o_en_get_se_rechazan(upstream, extra):
    port = upstream.server_address[1]
    body = b"DELETE /api/users/1 HTTP/1.1\r\nHost: x\r\n\r\n"
    with _proxy(upstream, methods=ATAQUE) as proxy:
        resp = _raw(proxy, f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\n".encode() + extra + b"\r\n" + body)
    assert resp.split(b" ", 2)[1] in (b"400", b"411")
    assert upstream.seen == []


def test_el_content_length_se_regenera(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream, methods=ATAQUE) as proxy:
        _send(proxy, "POST", f"http://127.0.0.1:{port}/f", body=b"abc", headers={"Content-Length": "3"})
    assert upstream.seen[0]["body"] == b"abc"
    assert [k for k in upstream.seen[0]["headers"] if k.lower() == "content-length"] == ["Content-Length"]


def test_headers_de_metodo_y_ruta_en_baseline_y_ataque(upstream):
    port = upstream.server_address[1]
    headers = {"X-HTTP-Method-Override": "DELETE", "X-Original-URL": "/admin/borrar"}
    with _proxy(upstream, methods=BASELINE) as proxy:
        _send(proxy, "GET", f"http://127.0.0.1:{port}/", headers=headers)
    with _proxy(upstream, methods=ATAQUE) as proxy:
        _send(proxy, "GET", f"http://127.0.0.1:{port}/", headers=headers)
    baseline, ataque = ({k.lower() for k in s["headers"]} for s in upstream.seen)
    assert "x-http-method-override" not in baseline and "x-original-url" not in baseline
    assert "x-http-method-override" in ataque and "x-original-url" not in ataque


@pytest.mark.parametrize("header,value", [("X_Original_URL", "/setup.php"), ("X_HTTP_Method_Override", "DELETE"),
                                          ("x_rewrite_url", "/setup.php")])
def test_headers_con_guion_bajo_no_pasan(upstream, header, value):
    port = upstream.server_address[1]
    with _proxy(upstream, methods=BASELINE) as proxy:
        _send(proxy, "GET", f"http://127.0.0.1:{port}/", headers={header: value})
    assert not any("_" in k for k in upstream.seen[0]["headers"])


def test_header_plegado_se_rechaza(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream, methods=ATAQUE) as proxy:
        resp = _raw(proxy, f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\nX-Foo: a\r\n "
                           "X-Original-URL: /setup.php\r\n\r\n".encode())
    assert resp.startswith(b"HTTP/1.") and b" 400 " in resp.split(b"\r\n", 1)[0]
    assert upstream.seen == []


def test_por_el_tunel_tampoco_pasan_los_headers_de_ruta(upstream_tls):
    port = upstream_tls.server_address[1]
    with _proxy_tls(upstream_tls, methods=ATAQUE) as proxy:
        _send_tls(proxy, "localhost", port, "GET", "/", headers={"X-Original-URL": "/setup.php",
                                                                 "X-HTTP-Method-Override": "TRACE"})
    seen = {k.lower() for k in upstream_tls.seen[0]["headers"]}
    assert "x-original-url" not in seen and "x-http-method-override" not in seen


@pytest.mark.parametrize("header", ["X-Original-URL", "X-Rewrite-URL", "x-override-url"])
def test_los_headers_que_cambian_la_ruta_no_pasan_ni_con_ataque(upstream, header):
    port = upstream.server_address[1]
    with _proxy(upstream, methods=ATAQUE) as proxy:
        _send(proxy, "GET", f"http://127.0.0.1:{port}/", headers={header: "/setup.php"})
    assert header.lower() not in {k.lower() for k in upstream.seen[0]["headers"]}


def test_override_de_metodo_solo_con_metodos_del_nivel(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream, methods=frozenset({"GET", "HEAD", "POST"})) as proxy:
        _send(proxy, "GET", f"http://127.0.0.1:{port}/", headers={"X-HTTP-Method-Override": "DELETE"})
        _send(proxy, "GET", f"http://127.0.0.1:{port}/", headers={"X-HTTP-Method-Override": " post "})
    fuera, dentro = ({k.lower() for k in s["headers"]} for s in upstream.seen)
    assert "x-http-method-override" not in fuera
    assert "x-http-method-override" in dentro


def test_destino_con_bytes_no_ascii_se_rechaza_sin_gastar_tope(upstream):
    port = upstream.server_address[1]
    log = RequestLog()
    with _proxy(upstream, log=log) as proxy:
        resp = _raw(proxy, f"GET http://127.0.0.1:{port}/a".encode() + b"\xe9?token=SECRETO HTTP/1.1\r\nHost: x\r\n\r\n")
    assert resp.split(b" ", 2)[1] == b"400"
    assert proxy.count == 0 and upstream.seen == []
    assert len(log.entries) == 1 and "SECRETO" not in json.dumps(log.entries)


def test_pedido_malformado_queda_en_el_log(upstream):
    log = RequestLog()
    with _proxy(upstream, log=log) as proxy:
        _raw(proxy, b"GET / HTTP/9.9\r\n\r\n")
    assert log.entries and log.entries[0]["url"] == "[pedido malformado]"


def test_el_ritmo_se_respeta(upstream):
    port = upstream.server_address[1]
    target = parse_target(f"127.0.0.1:{port}")
    proxy = ScopedProxy(target, ProxyPolicy(methods=BASELINE, rps=5, max_requests=50), RequestLog(), tool="test")
    with proxy:
        started = time.monotonic()
        for i in range(4):
            _send(proxy, "GET", f"http://127.0.0.1:{port}/{i}")
        elapsed = time.monotonic() - started
    assert elapsed >= 0.55  # 4 pedidos a 5/seg: al menos 3 intervalos de 0,2 s


def test_al_cortar_no_salen_los_pedidos_que_esperaban_turno(upstream):
    port = upstream.server_address[1]
    target = parse_target(f"127.0.0.1:{port}")
    proxy = ScopedProxy(target, ProxyPolicy(methods=BASELINE, rps=1, max_requests=50), RequestLog(), tool="test")
    proxy.start()
    socks = []
    for i in range(10):
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        sock.sendall(f"GET http://127.0.0.1:{port}/{i} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        socks.append(sock)
    time.sleep(0.3)
    started = time.monotonic()
    proxy.stop()
    assert time.monotonic() - started < 5
    for sock in socks:
        sock.close()
    time.sleep(0.3)
    assert len(upstream.seen) <= 2


def test_un_cliente_lento_no_cuelga_el_cierre(upstream):
    proxy = _proxy(upstream)
    proxy.start()
    sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
    sock.sendall(b"GET http://127.0.0.1:1/ HTTP/1.1\r\n")  # nunca termina los headers
    time.sleep(0.2)
    started = time.monotonic()
    proxy.stop()
    sock.close()
    assert time.monotonic() - started < 5


def test_demasiados_rechazos_cortan_la_herramienta(upstream, monkeypatch):
    import vibescan.proxy as proxy_mod

    monkeypatch.setattr(proxy_mod, "MAX_REJECTED", 3)
    log = RequestLog()
    with _proxy(upstream, max_requests=2, log=log) as proxy:
        for _ in range(6):
            _send(proxy, "GET", "http://evil.test/")
    assert proxy.budget_exceeded.is_set()
    assert len(log.entries) == 4  # 3 rechazos y un aviso; los siguientes no se loguean


def test_objetivo_127_no_acepta_localhost(upstream):
    port = upstream.server_address[1]
    with _proxy(upstream) as proxy:
        assert _send(proxy, "GET", f"http://localhost:{port}/")[0] == 403
        assert _send(proxy, "GET", f"http://[::1]:{port}/")[0] == 403
    assert upstream.seen == []


def test_connect_dentro_del_tunel_se_rechaza(upstream_tls):
    port = upstream_tls.server_address[1]
    with _proxy_tls(upstream_tls) as proxy:
        assert _send_tls(proxy, "localhost", port, "CONNECT", f"localhost:{port}")[0] == 405
    assert upstream_tls.seen == []


# --- límite de rutas (--herramientas-alcance) ------------------------------------------

def test_politica_de_rutas():
    from vibescan.proxy import BASELINE, ProxyPolicy

    p = ProxyPolicy(methods=BASELINE, rps=1, max_requests=1, paths=("/benchmark/sqli-00/",),
                    exact=("/benchmark/sqli-Index.html",))
    assert p.path_allowed("/benchmark/sqli-00/BenchmarkTest00001")
    assert p.path_allowed("/benchmark/sqli-00")
    assert p.path_allowed("/benchmark/sqli-Index.html")
    for path in ("/benchmark/sqli-01/BenchmarkTest00100", "/benchmark/sqli-000/x", "/benchmark/",
                 "/benchmark/sqli-00/../sqli-01/x", "/benchmark/sqli-00/%2e%2e/sqli-01/x",
                 "/benchmark/sqli-00/..%2fsqli-01", "/benchmark/sqli-Index.htmlx",
                 "/benchmark/sqli-00/..;/sqli-01/x", "/benchmark/sqli-00/%2e%2e;/sqli-01/x",
                 "/benchmark/sqli-Index.html/x"):
        assert not p.path_allowed(path), path
    assert ProxyPolicy(methods=BASELINE, rps=1, max_requests=1).path_allowed("/lo/que/sea")
