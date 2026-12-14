"""Después del tope, los 429 a pedidos en alcance no son rechazos de alcance (herr-1).

No marcan ``flooded`` (que corta el full scan aunque espere al tope de tiempo), se loguea solo el
primero más un total al cerrar, y ``account`` los informa aparte de los rechazos de alcance.
"""
from __future__ import annotations

import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import vibescan.proxy as proxy_mod
from vibescan.herramientas import HerramientasConfig, ToolRun
from vibescan.http_client import RequestLog
from vibescan.proxy import ATAQUE, BASELINE, ProxyPolicy, ScopedProxy
from vibescan.target import parse_target


class _Up(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


@pytest.fixture
def up():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Up)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _get(port, url):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("GET", url)
        r = c.getresponse()
        r.read()
        return r.status
    finally:
        c.close()


def test_los_429_del_tope_no_marcan_flooded(up, monkeypatch):
    monkeypatch.setattr(proxy_mod, "MAX_REJECTED", 3)
    log = RequestLog()
    policy = ProxyPolicy(methods=ATAQUE, rps=1000, max_requests=2, timeout=5)
    with ScopedProxy(parse_target(f"127.0.0.1:{up}"), policy, log, tool="t") as proxy:
        proxy.count = 2
        codes = [_get(proxy.port, f"http://127.0.0.1:{up}/") for _ in range(5)]
    assert codes == [429] * 5
    assert not proxy.flooded.is_set(), "los 429 del tope (pedidos en alcance) marcaron flooded"
    assert proxy.budget_exceeded.is_set()
    assert proxy.blocked == 0 and proxy.capped == 5
    # Una línea por el primer 429 y un total al cerrar; no una por pedido.
    por_pedido = [e for e in log.entries if e.get("method") == "GET" and "tope" in (e.get("error") or "")]
    totales = [e for e in log.entries if e.get("url") == "[varios]"]
    assert len(por_pedido) == 1 and len(totales) == 1
    assert "5 pedidos" in totales[0]["error"]
    assert len(log.entries) == 2


def test_un_solo_429_del_tope_no_agrega_total(up):
    log = RequestLog()
    with ScopedProxy(parse_target(f"127.0.0.1:{up}"), ProxyPolicy(methods=BASELINE, rps=1000, max_requests=1),
                     log, tool="t") as proxy:
        assert [_get(proxy.port, f"http://127.0.0.1:{up}/") for _ in range(2)] == [200, 429]
    assert proxy.capped == 1 and len(log.entries) == 2  # el 200 y el 429


def test_rechazos_de_alcance_despues_del_tope_siguen_cortando(up, monkeypatch):
    monkeypatch.setattr(proxy_mod, "MAX_REJECTED", 3)
    log = RequestLog()
    policy = ProxyPolicy(methods=BASELINE, rps=1000, max_requests=2, timeout=5)
    with ScopedProxy(parse_target(f"127.0.0.1:{up}"), policy, log, tool="t") as proxy:
        proxy.count = 2
        for _ in range(4):
            assert _get(proxy.port, "http://evil.test/") == 403
        assert proxy.flooded.is_set()
        # Ya cortado: lo que sigue (aunque sea en alcance) cuenta como rechazo, no como 429 del tope.
        assert _get(proxy.port, f"http://127.0.0.1:{up}/") == 429
    assert proxy.capped == 0 and proxy.blocked == 5


def test_account_informa_los_dos_numeros_por_separado(up):
    log = RequestLog()
    cfg = HerramientasConfig(runner=None, log=log, rps=1000, max_pedidos=1)  # type: ignore[arg-type]
    with cfg.proxy(parse_target(f"127.0.0.1:{up}"), "nuclei") as proxy:
        codes = [_get(proxy.port, u) for u in (f"http://127.0.0.1:{up}/", f"http://127.0.0.1:{up}/",
                                               f"http://127.0.0.1:{up}/", "http://evil.test/")]
    assert codes == [200, 429, 429, 403]
    cfg.account(proxy, "nuclei", ToolRun(exit_code=0))
    assert cfg.pedidos == 1 and cfg.bloqueados == 1 and cfg.rechazados_tope == 2
    assert any("rechazó 1 pedidos fuera de alcance" in n for n in cfg.notas), cfg.notas
    assert any("429 a 2 pedidos" in n for n in cfg.notas), cfg.notas
    assert any("llegó al tope de pedidos (1)" in n for n in cfg.notas), cfg.notas
    assert not any("insistió fuera de alcance" in n for n in cfg.notas), cfg.notas
