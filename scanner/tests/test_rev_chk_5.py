"""Regresión de chk-5 (revisión de código del 2026-12-10)."""
from requests.structures import CaseInsensitiveDict
from vibescan.checks.base import ScanContext
from vibescan.checks.headers import HeadersCheck
from vibescan.crawl import SiteSnapshot
from vibescan.http_client import FetchResult
from vibescan.target import Target

HTML = b'<html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'"></head></html>'

def test_meta_csp_is_not_missing():
    t = Target("127.0.0.1", "http", 8080)
    main = FetchResult(url=t.base_url + "/", status=200, headers=CaseInsensitiveDict({"Content-Type": "text/html"}), body=HTML)
    ctx = ScanContext(target=t, client=None, snapshot=SiteSnapshot(main=main))
    rules = {f.rule_id for f in HeadersCheck().run(ctx)}
    assert "clickjacking" in rules
    assert "csp-missing" not in rules, rules
