"""Regresión de esc-4 (revisión de código del 2026-12-10)."""
import pytest

from vibescan.checks.secrets import find_secrets

TOK = "Zq8Xv2Lm9Pk4Rt7Wn3Bc6Hy1Js5Df0Ga8Ke2Uo4Vi"

def test_bearer_en_header_se_detecta():
    hits = find_secrets('fetch(u,{headers:{Authorization:"Bearer %s"}})' % TOK)
    assert hits, "Bearer en header no detectado"

@pytest.mark.xfail(strict=True, reason="reglas por prefijo de proveedor: pendientes hasta confirmar cuáles aparecen en el corpus")
def test_gsk_minificado_se_detecta():
    hits = find_secrets('const t="gsk_%s";' % TOK)
    assert hits, "gsk_ minificado no detectado"
