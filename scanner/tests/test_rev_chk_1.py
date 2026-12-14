"""Regresión de chk-1 (revisión de código del 2026-12-10)."""
from requests.structures import CaseInsensitiveDict
from vibescan.checks.base import ScanContext
from vibescan.checks.headers import HeadersCheck
from vibescan.crawl import collect
from vibescan.http_client import FetchResult, ScopedClient, Transport
from vibescan.target import Target

class FakeTransport(Transport):
    def __init__(self, responder, **kw):
        super().__init__(rps=1000, **kw)
        self.responder = responder
    def _fetch(self, url, max_bytes=None, headers=None, shown=None):
        self._consume()
        return self.responder(url)

def test_redirect_loop_marks_incomplete():
    t = Target("127.0.0.1", "http", 8080)
    resp = lambda url: FetchResult(url=url, status=302, headers=CaseInsensitiveDict({"Location": "/"}))
    client = ScopedClient(t, FakeTransport(resp))
    snap = collect(client)
    assert snap.main.error == "Demasiadas redirecciones"
    rules = sorted(f.rule_id for f in HeadersCheck().run(ScanContext(target=t, client=client, snapshot=snap)))
    assert snap.incomplete is True, f"incomplete=False; HeadersCheck sobre el 302 da {rules}"

def test_host_down_marks_incomplete():
    t = Target("127.0.0.1", "http", 8080)
    client = ScopedClient(t, FakeTransport(lambda url: FetchResult(url=url, error="ConnectionError: refused")))
    snap = collect(client)
    assert snap.incomplete is True, f"incomplete=False; notes={snap.notes}"
