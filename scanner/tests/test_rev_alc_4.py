"""Regresión de alc-4 (revisión de código del 2026-12-10)."""
from vibescan import http_client, target

def test_local_hosts_una_sola_definicion():
    assert http_client.LOCAL_HOSTS is target.LOCAL_HOSTS
