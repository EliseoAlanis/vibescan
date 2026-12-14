"""Juez: regresión de la fuga medida. Un error de red no deja en el log ni uids (enteros o cortados por el
tope de 200 caracteres) ni ids de filas, aunque requests haya codificado la query."""
from __future__ import annotations

import json

import pytest

from fake_supabase import FakeSupabase
from vibescan.http_client import RequestLog, Transport
from vibescan.pruebas import PruebasSession, Redactor, load_pruebas
import test_pruebas as tp


def _prefixes(value: str, minimum: int = 8) -> list[str]:
    return [value[:n] for n in range(len(value), minimum - 1, -1)]


def _session(tmp_path, fake, *, tablas="[grupos]", extra=""):
    redactor = Redactor()
    log = RequestLog(tmp_path / "requests.jsonl")
    log.redactor = redactor
    cfg = tp.write_config(tmp_path, fake, tablas=tablas, extra=extra)
    s = PruebasSession(load_pruebas(cfg), Transport(rps=500, log=log, timeout=3, max_requests=40), redactor)
    assert not s.ensure_login() and s.ready
    return s, log


def test_error_text_hides_a_query_that_requests_encodes():
    log = RequestLog()
    transport = Transport(rps=100, log=log, timeout=0.5)
    res = transport._fetch("http://127.0.0.1:9/rest/v1/notas?select=*&or=(miembros.cs.{valor-que-no-sale})&limit=50")
    assert res.error and "valor-que-no-sale" not in res.error
    assert "valor-que-no-sale" not in json.dumps(log.entries)


@pytest.mark.parametrize("filters", [[("participantes", "cs")], [("creado_por", "eq"), ("participantes", "cs")]],
                         ids=["cs", "eq+cs"])
def test_owner_filter_network_error_leaves_no_uid_in_the_log(tmp_path, filters):
    fake = FakeSupabase(extras=True, serve_openapi=False)
    s, log = _session(tmp_path, fake)
    a, b = s.users["A"], s.users["B"]
    fake.close()  # el backend se cae a mitad del escaneo
    before = len(log.entries)
    for ident, uids in ((a, [a.uid]), (b, [a.uid]), (s.anon, [a.uid, b.uid])):  # como supabase_rls._judge
        assert s.read_owned_by("grupos", ident, filters, uids).error == "no se pudo conectar"
    text = json.dumps(log.entries[before:]) + (tmp_path / "requests.jsonl").read_text(encoding="utf-8")
    for ident in (a, b):
        found = next((p for p in _prefixes(ident.uid) if p in text), None)
        assert found is None, f"{len(found)} de {len(ident.uid)} caracteres del uid de {ident.key} quedaron en el log"


@pytest.mark.parametrize("ruta", [
    "/rest/v1/rpc/ver_factura?etiquetas=cs.{pagada}&factura_id={id}",
    '/rest/v1/rpc/ver_factura?estado=in.("a,b")&factura_id={id}',
], ids=["llaves", "comillas"])
def test_idor_route_network_error_leaves_no_row_id_in_the_log(tmp_path, ruta):
    fake = FakeSupabase()
    extra = "idor:\n  - nombre: Detalle\n    ruta: '" + ruta + "'\n    ids_de: facturas.id\n"
    s, log = _session(tmp_path, fake, tablas="[facturas]", extra=extra)
    a, b = s.users["A"], s.users["B"]
    rows, _ = s.own_rows("facturas", a, b)
    row_id = str(rows[0]["id"])
    (route,) = s.config.idor
    fake.close()
    before = len(log.entries)
    res = s.get(route.path_for(row_id), b)
    assert res is not None and res.error
    assert row_id not in json.dumps(log.entries[before:])
