"""IDOR: solo una negación clara da "bien" (pa-1) y un eco del uid o el email de A no es IDOR (pa-2)."""
import json
from types import SimpleNamespace

import pytest

from vibescan.checks.idor import IdorCheck, _returns_row
from vibescan.http_client import FetchResult
from vibescan.pruebas import Identity, IdorRoute

UID_A = "11111111-1111-4111-8111-111111111111"
UID_B = "22222222-2222-4222-8222-222222222222"
FID = "33333333-3333-4333-8333-333333333333"
ROW = {"id": FID, "user_id": UID_A, "texto": "factura-a"}
ROUTE = IdorRoute("Detalle", "/rest/v1/rpc/ver_factura?factura_id={id}", "facturas", "id")


def _res(status, body=b"", error=None):
    return FetchResult(url="u", status=status, body=body, error=error)


OK_ROW = _res(200, json.dumps([ROW]).encode())
DENIALS = {
    "401": _res(401, b'{"message":"JWT expired"}'),
    "403": _res(403, b'{"code":"42501","message":"permission denied"}'),
    "404": _res(404, b'{"code":"PGRST116"}'),
    "200 sin la fila": _res(200, b"[]"),
    "400 P0001": _res(400, b'{"code":"P0001","message":"no es tuya"}'),
}
NOT_DENIALS = {
    "500": _res(500, b'{"message":"upstream error"}'),
    "502": _res(502, b"Bad Gateway"),
    "429": _res(429, b'{"message":"rate limit"}'),
    "sin conexion": FetchResult(url="u", error="ConnectionError: refused"),
    "400 otro codigo": _res(400, b'{"code":"22P02","message":"invalid input syntax"}'),
    "200 html": _res(200, b"<!doctype html><html></html>"),
    "302": _res(302),
}


def _probe(b_res, anon_res):
    a = Identity("A", "usuario A", uid=UID_A, email="usuario-a@prueba.test", token="t")
    b = Identity("B", "usuario B", uid=UID_B, email="b@prueba.test", token="t")
    anon = Identity("anon", "sin sesión")

    def get(path, ident):
        return OK_ROW if ident is a else (b_res if ident is b else anon_res)

    s = SimpleNamespace(users={"A": a, "B": b}, anon=anon, budget_exhausted=False,
                        api=SimpleNamespace(base_url="http://127.0.0.1:1"),
                        own_rows=lambda t, x, y: ([ROW], None), cached_read=lambda t, x: None, get=get)
    notes, passed = [], []
    ctx = SimpleNamespace(add_note=notes.append, add_pass=passed.append)
    assert IdorCheck()._probe(ctx, s, ROUTE) is None
    return notes, passed


def test_server_error_for_b_and_anon_is_not_a_pass():
    notes, passed = _probe(NOT_DENIALS["500"], NOT_DENIALS["500"])
    assert not passed, f"un 500 de B y sin sesion se reporto como bien: {passed}"
    assert any("no concluyente" in n and "HTTP 500" in n for n in notes), notes


@pytest.mark.parametrize("name", NOT_DENIALS)
def test_unclear_answer_from_b_is_inconclusive(name):
    notes, passed = _probe(NOT_DENIALS[name], DENIALS["401"])
    assert not passed, passed
    assert any("no concluyente" in n and "usuario B" in n for n in notes), notes


@pytest.mark.parametrize("name", NOT_DENIALS)
def test_unclear_answer_without_session_is_inconclusive(name):
    notes, passed = _probe(DENIALS["403"], NOT_DENIALS[name])
    assert not passed, passed
    assert any("no concluyente" in n and "sin sesión" in n for n in notes), notes


@pytest.mark.parametrize("name", DENIALS)
def test_clear_denials_are_a_pass(name):
    notes, passed = _probe(DENIALS[name], DENIALS[name])
    assert len(passed) == 1 and not notes, (passed, notes)


def test_budget_cut_is_still_reported_as_budget():
    notes, passed = _probe(DENIALS["403"], None)
    assert not passed
    assert any("tope de pedidos" in n for n in notes), notes


# --- pa-2: el eco del uid o el email de A ------------------------------------------------

A = Identity("A", "usuario A", uid=UID_A, email="usuario-a@prueba.test")
B = Identity("B", "usuario B", uid=UID_B, email="b@prueba.test")


class Stub:
    def __init__(self, rows):
        self.rows = rows

    def own_rows(self, table, a, b):
        return self.rows, None

    def cached_read(self, table, ident):
        return None


def _echo_is_idor(rows, route, body):
    refs, _ = IdorCheck._references(Stub(rows), route, A, B)
    value, marks = refs[0]
    res = FetchResult(url="http://127.0.0.1/x", status=200, body=json.dumps(body(value)).encode())
    return _returns_row(res, value, marks)


def test_echo_of_owner_uid_is_not_idor():
    route = IdorRoute("Perfil", "/rest/v1/rpc/perfil_de?uid={id}", "perfiles", "id")
    assert not _echo_is_idor([{"id": UID_A, "apodo": "apodo-de-a-largo"}], route,
                             lambda v: {"user_id": v, "notas": 0})


def test_echo_of_owner_email_is_not_idor():
    route = IdorRoute("Existe", "/rest/v1/rpc/existe?correo={id}", "cuentas", "correo")
    assert not _echo_is_idor([{"id": UID_A, "correo": A.email, "plan": "plan-a"}], route,
                             lambda v: {"correo": v, "existe": True})


def test_row_by_owner_uid_with_its_data_is_still_idor():
    """Si la respuesta trae el uid pedido y además un dato de la fila, sigue siendo IDOR."""
    route = IdorRoute("Perfil", "/rest/v1/rpc/perfil_de?uid={id}", "perfiles", "id")
    assert _echo_is_idor([{"id": UID_A, "apodo": "apodo-de-a-largo"}], route,
                         lambda v: {"id": v, "apodo": "apodo-de-a-largo"})
