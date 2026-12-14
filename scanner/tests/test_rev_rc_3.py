"""Regresión de rc-3 (revisión de código del 2026-12-10)."""
from types import SimpleNamespace
from vibescan.crawl import collect
from vibescan.engine import ScanResult
from vibescan.http_client import FetchResult
from vibescan.report import summary_sentence
from vibescan.target import Target

def test_main_unreachable_is_incomplete():
    t = Target("localhost", "http", 3000)
    stub = FetchResult(url=t.base_url + "/", error="ConnectionError: refused")
    snap = collect(SimpleNamespace(get=lambda _p: stub, in_scope=t.in_scope))
    r = ScanResult(t, "a", "b", snap, [], [])
    assert summary_sentence(r).startswith("Escaneo incompleto"), summary_sentence(r)
