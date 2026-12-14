"""Regresión de chk-6 (revisión de código del 2026-12-10)."""
from requests.structures import CaseInsensitiveDict
from vibescan.crawl import collect
from vibescan.http_client import FetchResult

class Stub:
    def get(self, path):
        if path == "/":
            return FetchResult(url="http://127.0.0.1:8080/", status=200, headers=CaseInsensitiveDict(), body=b'<script src="/app.js"></script>')
        return FetchResult(url=path, status=200, headers=CaseInsensitiveDict(), body=b"x" * 100, truncated=True)
    def in_scope(self, url):
        return True

def test_truncated_resource_is_reported():
    snap = collect(Stub())
    assert [r.result.truncated for r in snap.resources] == [False, True]
    assert snap.partial
    assert any("/app.js" in n and "solo el principio" in n for n in snap.notes), snap.notes
