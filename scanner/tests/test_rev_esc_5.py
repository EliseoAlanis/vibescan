"""Regresión de esc-5 (revisión de código del 2026-12-10)."""
from requests.structures import CaseInsensitiveDict
from vibescan.crawl import SiteSnapshot
from vibescan.engine import ScanResult
from vibescan.http_client import FetchResult
from vibescan.models import Finding, Severity
from vibescan.report import render_markdown
from vibescan.target import Target

def test_limites_reflejan_herramientas():
    t = Target("127.0.0.1", "http", 8080)
    snap = SiteSnapshot(main=FetchResult(url="http://127.0.0.1:8080/", status=200, headers=CaseInsensitiveDict()))
    f = Finding("nuclei", "nuclei-generic-env", "Exposición: .env expuesto", Severity.CRITICA, "x", "y", "z",
                ["http://127.0.0.1:8080/.env"])
    md = render_markdown(ScanResult(t, "a", "b", snap, [f], []))
    assert "Exposición: .env expuesto" in md
    assert "No se probaron rutas ocultas (/.env, /.git)" not in md, "el alcance contradice el hallazgo de Nuclei"
