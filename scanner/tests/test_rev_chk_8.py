"""Regresión de chk-8 (revisión de código del 2026-12-10): el crawl deja un pedido para el handshake TLS, también
cuando un JS redirige. Sin red: el handshake es falso y cuenta contra el mismo presupuesto."""
from requests.structures import CaseInsensitiveDict
from vibescan.checks.base import ScanContext
from vibescan.checks.tls import TlsCheck
from vibescan.crawl import collect
from vibescan.http_client import FetchResult, ScopedClient, TlsInfo, Transport
from vibescan.target import Target

HTML = b'<script src="/a.js"></script><script src="/b.js"></script><script src="/c.js"></script>'


class FakeTransport(Transport):
    redirect = False

    def _fetch(self, url, max_bytes=None, headers=None, shown=None):
        self._consume()
        if url.endswith("/"):
            return FetchResult(url=url, status=200, headers=CaseInsensitiveDict(), body=HTML)
        if self.redirect and not url.endswith(".v2.js"):
            return FetchResult(url=url, status=302, headers=CaseInsensitiveDict({"Location": url + ".v2.js"}), body=b"")
        return FetchResult(url=url, status=200, headers=CaseInsensitiveDict(), body=b"var a=1;")

    def _tls_handshake(self, host, port):
        self._consume()  # lanza BudgetExceeded si el crawl se comió la reserva
        return TlsInfo(version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256")


def _scan(max_requests, redirect=False):
    t = Target("example.test", "https")
    transport = FakeTransport(rps=1000, max_requests=max_requests)
    transport.redirect = redirect
    client = ScopedClient(t, transport)
    snap = collect(client)
    ctx = ScanContext(target=t, client=client, snapshot=snap)
    return snap, TlsCheck().run(ctx), ctx


def test_tls_has_budget_after_crawl():
    snap, findings, ctx = _scan(4)
    assert len(snap.resources) == 3 and snap.partial  # página + 2 JS; el tercero se saltea por la reserva
    assert findings == [] and any("TLS" in p for p in ctx.passed)


def test_tls_has_budget_when_an_asset_redirects():
    snap, findings, ctx = _scan(3, redirect=True)
    assert snap.partial
    assert findings == [] and any("TLS" in p for p in ctx.passed)
