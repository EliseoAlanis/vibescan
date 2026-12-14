"""Regresión de chk-7 (revisión de código del 2026-12-10)."""
from vibescan.checks.base import ScanContext
from vibescan.checks.cookies import CookiesCheck
from vibescan.crawl import Resource, SiteSnapshot
from vibescan.http_client import FetchResult
from vibescan.target import Target

def test_deleted_cookie_not_flagged():
    t = Target("example.test", "https")
    main = FetchResult(url=t.base_url + "/", status=200, set_cookies=["session=; Max-Age=0; Path=/"])
    snap = SiteSnapshot(main=main, resources=[Resource(main.url, "html", main)])
    got = [(f.rule_id, f.severity.name) for f in CookiesCheck().run(ScanContext(target=t, client=None, snapshot=snap))]
    assert got == [], got
