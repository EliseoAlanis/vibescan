"""Regresión de chk-2 (revisión de código del 2026-12-10)."""
from requests.structures import CaseInsensitiveDict
from vibescan.checks.base import ScanContext
from vibescan.checks.cookies import CookiesCheck
from vibescan.checks.cors import CorsCheck
from vibescan.checks.secrets import SecretsCheck
from vibescan.crawl import collect
from vibescan.http_client import FetchResult
from vibescan.target import Target

class Stub:
    def get(self, path):
        return FetchResult(url="https://example.test/", status=403, headers=CaseInsensitiveDict(), body=b"blocked")
    def in_scope(self, url):
        return True

def test_incomplete_scan_gives_no_passes():
    t = Target("example.test", "https")
    snap = collect(Stub())
    assert snap.incomplete is True
    ctx = ScanContext(target=t, client=Stub(), snapshot=snap)
    for c in (CookiesCheck(), CorsCheck(), SecretsCheck()):
        assert c.run(ctx) == []
    assert ctx.passed == [], ctx.passed
