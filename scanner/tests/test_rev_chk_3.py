"""Regresión de chk-3 (revisión de código del 2026-12-10)."""
from types import SimpleNamespace
from vibescan.checks.base import ScanContext
from vibescan.checks.tls import TlsCheck
from vibescan.crawl import SiteSnapshot
from vibescan.http_client import FetchResult, TlsInfo
from vibescan.models import Severity
from vibescan.target import Target

def test_expired_cert_is_critical():
    t = Target("example.test", "https")
    client = SimpleNamespace(tls_handshake=lambda: TlsInfo(verify_error="certificate has expired"))
    ctx = ScanContext(target=t, client=client, snapshot=SiteSnapshot(main=FetchResult(url=t.base_url + "/")))
    got = [(f.rule_id, f.severity) for f in TlsCheck().run(ctx)]
    assert got == [("tls-cert-expired", Severity.CRITICA)], got
