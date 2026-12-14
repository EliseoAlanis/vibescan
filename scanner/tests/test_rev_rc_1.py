"""Regresión de rc-1 (revisión de código del 2026-12-10)."""
from vibescan.crawl import SiteSnapshot
from vibescan.engine import ScanResult
from vibescan.http_client import FetchResult
from vibescan.models import Finding, Severity
from vibescan.report import render_markdown, to_json
from vibescan.target import Target

def test_scope_limits_reflejan_herramientas():
    t = Target("localhost", "http", 3000)
    zap = Finding("zap", "zap-40018", "Inyección SQL", Severity.ALTA, "e", "f", "p", ["POST http://localhost:3000/login"])
    nuc = Finding("nuclei", "nuclei-env", "Archivo .env expuesto", Severity.ALTA, "e", "f", "p", ["http://localhost:3000/.env"])
    r = ScanResult(t, "a", "b", SiteSnapshot(main=FetchResult(url=t.base_url + "/")), [zap, nuc], [])
    md = render_markdown(r)
    assert "No se probaron rutas ocultas" not in md, "el alcance niega lo que ZAP/Nuclei probaron"
    assert "alcance" in to_json(r)
