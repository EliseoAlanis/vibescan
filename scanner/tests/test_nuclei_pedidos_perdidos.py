"""Avisos de pedidos de Nuclei sin respuesta: los propios que no llegaron al proxy y lo que falló según su -elog."""
import json

import pytest

from vibescan.checks import nuclei as nc
from vibescan.checks.nuclei import (CUT, OTHER, REFUSED, TIMEOUT, _error_kind, failed_note, failed_requests,
                                    missing_own_requests, own_expected_paths)
from vibescan.engine import run_scan
from vibescan.herramientas import HerramientasConfig, ToolRun
from vibescan.http_client import RequestLog, Transport
from vibescan.proxy import ProxyPolicy
from vibescan.target import parse_target


def test_rutas_esperadas_de_las_plantillas_propias():
    paths = own_expected_paths()
    # Las 6 de configs dan 264 pedidos (medición de la Fase 2); la de listados de directorio, 6 más.
    assert len(paths) == 270
    assert {"/config.inc.php.bak", "/ftp/"} <= paths and all(p.startswith("/") for p in paths)


def test_faltantes_solo_cuenta_pedidos_de_nuclei():
    expected = {"/a.bak", "/b.bak", "/c.bak"}
    entries = [
        {"url": "http://127.0.0.1:4280/a.bak", "note": "proxy:nuclei"},
        {"url": "http://127.0.0.1:4280/b.bak", "note": "proxy:zap"},  # otra herramienta: no cuenta
        {"url": "http://127.0.0.1:4280/c.bak", "note": "proxy:nuclei", "error": "bloqueado: ..."},  # rechazado sí
    ]
    assert missing_own_requests(entries, expected) == {"/b.bak"}


def test_argumentos_de_nuclei():
    args = nc.nuclei_args("http://127.0.0.1:4280", 10)
    value = {a: args[i + 1] for i, a in enumerate(args[:-1]) if a.startswith("-")}
    assert value["-elog"] == f"/out/{nc.ERRORS}" and value["-o"] == f"/out/{nc.REPORT}"
    assert value["-c"] == "5" and value["-pc"] == "5" and value["-retries"] == "0"
    assert value["-timeout"] == str(nc.NUCLEI_TIMEOUT)
    assert nc.NUCLEI_TIMEOUT > ProxyPolicy.__dataclass_fields__["timeout"].default


# --- tipos de falla: conjunto cerrado, sin texto de Nuclei -----------------------------------------


@pytest.mark.parametrize("error, kind", [
    ('cause="EOF"', CUT),
    ('cause="net/http: request canceled (Client.Timeout exceeded while awaiting headers)"', TIMEOUT),
    ('cause="context deadline exceeded (Client.Timeout exceeded while awaiting headers)"', TIMEOUT),
    ('cause="context deadline exceeded"', TIMEOUT),
    ('cause="dial tcp 172.18.0.2:8080: connect: connection refused"', REFUSED),
    ('cause="Method Not Allowed"', OTHER),
    # La palabra tiene que estar en la causa, no en la URL que cita.
    ('cause="Get \\"http://127.0.0.1:4280/videofeed\\": unexpected status"', OTHER),
    ('cause="Get \\"http://127.0.0.1:4280/session-timeout\\": EOF"', CUT),
    # Palabra entera también dentro de la causa: "Geofence" no es un EOF ni "Timeouts" un timeout.
    ('cause="malformed header X-Geofence"', OTHER),
    ('cause="invalid header X-Timeouts"', OTHER),
    ("", OTHER),
])
def test_tipo_de_falla(error, kind):
    assert _error_kind(error) == kind


@pytest.mark.parametrize("error", [
    'cause="malformed MIME header line: X-Api-Key: sk_live_51FAKEfakeKEYforTESTSonly0000NotReal"',
    'cause="bad header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.FAKEsignatureFAKE"',
    'cause="invalid path /reset/0123456789abcdef0123456789abcdef?token=abc"',
])
def test_ningun_texto_de_nuclei_llega_al_aviso(error):
    failed = [("/plantillas/x.yaml", "/x", _error_kind(error))]
    note = failed_note(failed)
    assert _error_kind(error) == OTHER
    for leak in ("sk_live", "eyJ", "0123456789abcdef", "token=abc", "X-Api-Key"):
        assert leak not in note


def test_redaccion_del_aviso():
    assert failed_note([("t", "/a", TIMEOUT)]).startswith("1 pedido falló del lado de Nuclei (1 sin respuesta a tiempo)")
    many = [("t", f"/{i}", TIMEOUT) for i in range(3)] + [("t", "/c", CUT), ("t", "/o", OTHER)]
    note = failed_note(many)
    assert note.startswith("5 pedidos fallaron del lado de Nuclei (3 sin respuesta a tiempo, ")
    assert "1 con la conexión cortada" in note and "1 con otro error" in note  # todos los tipos, sin cortar


# --- alcance: lo que el proxy rechazó no se cuenta otra vez ----------------------------------------


def _elog(*items) -> bytes:
    return ("\n".join(json.dumps(i) for i in items) + "\nno es json\n[1, 2]\n").encode()


def _item(url, error='cause="EOF"', template="/plantillas/http/exposures/x.yaml"):
    return {"template": template, "type": "http", "input": url, "error": error, "kind": "unknown-error"}


@pytest.mark.parametrize("target, inside, outside", [
    ("localhost:3000", ["http://localhost:3000/a", "http://LOCALHOST:3000/b"],
     ["https://localhost/c", "http://localhost:9999/d", "http://user:pw@localhost:3000/e",
      "https://login.microsoftonline.com:443/common/userrealm/127.0.0.1"]),
    ("https://sitio.example.test", ["https://sitio.example.test/a"],
     ["https://sitio.example.test:8443/b", "http://sitio.example.test/c"]),
    ("[::1]:3000", ["http://[::1]:3000/a"], ["http://127.0.0.1:3000/b"]),
])
def test_fallidos_solo_en_el_alcance(target, inside, outside):
    t = parse_target(target)
    failed = failed_requests(_elog(*(_item(u) for u in inside + outside)), t)
    assert len(failed) == len(inside) and all(kind == CUT for _, _, kind in failed)
    assert failed_requests(b"", t) == []


# --- el chequeo de punta a punta, con un runner falso ----------------------------------------------


class _Runner:
    """Simula a Nuclei: deja en el log del proxy los pedidos de ``hechos`` y devuelve ``elog`` como -elog."""

    def __init__(self, elog: bytes, hechos=(), capped: int = 0):
        self.elog, self.hechos, self.capped = elog, list(hechos), capped

    def run(self, tool, image, args, proxy, *, out_dir, outputs, timeout, mounts=None, inputs=None, grace=120):
        assert nc.ERRORS in outputs and f"/out/{nc.ERRORS}" in args
        for url in self.hechos:
            proxy.log.record(method="GET", url=url, status=404, note=f"proxy:{tool}", error=None)
        proxy.capped += self.capped
        return ToolRun(exit_code=0, outputs={nc.REPORT: b"", nc.ERRORS: self.elog})


def _notas(site_netloc, runner):
    target = parse_target(site_netloc)
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, max_pedidos=50)
    result = run_scan(target, Transport(rps=50, log=log), herramientas=cfg, usar=("nuclei",))
    return target, [n for n in result.snapshot.notes if n.startswith("Nuclei")]


def _todas(target):
    return [f"{target.base_url}{p}" for p in sorted(own_expected_paths())]


def test_propias_suma_las_que_llegaron_al_proxy_pero_fallaron_en_nuclei(site_netloc):
    target = parse_target(site_netloc)
    propia = f"{nc.OWN_TEMPLATES_MOUNT}/vibescan-php-config-respaldo.yaml"
    elog = _elog(_item(f"{target.base_url}/config.php.bak", 'cause="context deadline exceeded"', propia),
                 _item(f"{target.base_url}/web.zip", 'cause="context deadline exceeded"'),
                 _item("https://otro.example.test/x"))
    _, notas = _notas(site_netloc, _Runner(elog, hechos=_todas(target)))
    propias = next(n for n in notas if "plantillas propias" in n)
    assert "1 de los 270 pedidos" in propias  # llegó al proxy, pero Nuclei no vio la respuesta
    fallas = next(n for n in notas if "del lado de Nuclei (" in n)
    assert fallas.startswith("Nuclei: exposiciones en rutas conocidas: 2 pedidos fallaron")
    assert "otro.example" not in fallas


def test_sin_fallas_no_hay_avisos(site_netloc):
    target = parse_target(site_netloc)
    _, notas = _notas(site_netloc, _Runner(b"", hechos=_todas(target)))
    assert not any("plantillas propias" in n or "del lado de Nuclei (" in n for n in notas)


def test_con_el_tope_alcanzado_no_sale_el_aviso_de_propias(site_netloc):
    _, notas = _notas(site_netloc, _Runner(b"", hechos=(), capped=1))  # ningún pedido propio llegó
    assert not any("plantillas propias" in n for n in notas)
