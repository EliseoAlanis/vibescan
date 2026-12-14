"""Regresión de chk-9 (revisión de código del 2026-12-10)."""
from requests.structures import CaseInsensitiveDict
from vibescan.checks.base import ScanContext
from vibescan.checks.headers import HeadersCheck
from vibescan.crawl import SiteSnapshot
from vibescan.http_client import FetchResult
from vibescan.target import Target

def test_https_source_and_frame_ancestors_star():
    t = Target("127.0.0.1", "http", 8080)
    h = CaseInsensitiveDict({"Content-Security-Policy": "script-src 'self' https:; frame-ancestors *"})
    main = FetchResult(url=t.base_url + "/", status=200, headers=h)
    rules = {f.rule_id for f in HeadersCheck().run(ScanContext(target=t, client=None, snapshot=SiteSnapshot(main=main)))}
    assert "csp-weak" in rules, rules
    assert "clickjacking" in rules, rules
