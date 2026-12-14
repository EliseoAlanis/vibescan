"""Regresión de alc-3 (revisión de código del 2026-12-10)."""
from datetime import date
import pytest
from vibescan.allowlist import Entry, Authorization, Permission, check_permission, ScopeDenied, PASIVO
from vibescan.target import parse_target

def test_check_permission_rechaza_entrada_vencida():
    auth = Authorization(fuente="f", autorizado_por="x", fecha=date(2020, 1, 1), alcance="a",
                         vencimiento=date(2020, 12, 31), evidencia="ev")
    e = Entry("sitio.example.test", "sitio-de-prueba", "pasivo", auth)
    perm = Permission(e.host, e, frozenset({PASIVO}))
    with pytest.raises(ScopeDenied):
        check_permission(perm, parse_target("sitio.example.test"))
