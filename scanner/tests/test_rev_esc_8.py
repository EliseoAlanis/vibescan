"""Regresión de esc-8 (revisión de código del 2026-12-10)."""
from requests.structures import CaseInsensitiveDict
from vibescan.crawl import SiteSnapshot
from vibescan.engine import ScanResult
from vibescan.http_client import FetchResult
from vibescan.models import Finding, Severity
from vibescan.report import summary_sentence, depends_on_hosting
from vibescan.target import Target

def test_resumen_local_separa_artefactos():
    t = Target("127.0.0.1", "http", 4173)
    snap = SiteSnapshot(main=FetchResult(url="http://127.0.0.1:4173/", status=200, headers=CaseInsensitiveDict()))
    fs = [Finding("headers", r, r, Severity.MEDIA, "x", "y", "z") for r in ("csp-missing", "clickjacking")]
    res = ScanResult(t, "a", "b", snap, fs, [])
    assert all(depends_on_hosting(res, f) for f in fs)
    s = summary_sentence(res)
    assert "a corregir" not in s, s
