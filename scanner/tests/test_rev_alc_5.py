"""Regresión de alc-5 (revisión de código del 2026-12-10)."""
from requests.structures import CaseInsensitiveDict
from vibescan.http_client import ScopedClient, FetchResult
from vibescan.target import parse_target

class LoopTransport:
    def __init__(self): self.n = 0
    def _fetch(self, url, **kw):
        self.n += 1
        return FetchResult(url=url, status=302, headers=CaseInsensitiveDict({"Location": f"/p{self.n}"}))

def test_demasiadas_redirecciones_conserva_la_cadena():
    client = ScopedClient(parse_target("127.0.0.1:9"), LoopTransport())
    res = client.get("/p0")
    assert res.error == "Demasiadas redirecciones"
    assert len(res.redirect_chain) == 6, res.redirect_chain
