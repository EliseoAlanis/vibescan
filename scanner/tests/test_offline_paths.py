"""Caminos que en producción tocan la red, probados sin red (handshake y respuestas falsas)."""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from requests.structures import CaseInsensitiveDict

from vibescan.models import Severity
from vibescan.checks.cookies import CookiesCheck
from vibescan.checks.base import ScanContext
from vibescan.checks.cors import CorsCheck
from vibescan.checks.headers import HeadersCheck
from vibescan.checks.secrets import find_secrets
from vibescan.checks.tls import TlsCheck
from vibescan.crawl import SiteSnapshot, collect
from vibescan.http_client import FetchResult, TlsInfo
from vibescan.target import Target, display_url

REMOTE = "example.test"


# --- TLS sobre HTTPS con handshake falso -----------------------------------------

def _ctx(target, client=None, snapshot=None):
    snap = snapshot or SiteSnapshot(main=FetchResult(url=target.base_url + "/"))
    return ScanContext(target=target, client=client, snapshot=snap)


def test_tls_check_invalid_certificate():
    client = SimpleNamespace(tls_handshake=lambda: TlsInfo(verify_error="hostname mismatch", verify_code=62))
    (f,) = TlsCheck().run(_ctx(Target(REMOTE, "https"), client))
    assert f.rule_id == "tls-cert-invalid" and "mismatch" in f.evidence


def test_tls_check_expired_certificate_is_critical():
    # Python corta el handshake con un certificado vencido: el código 10 de OpenSSL lo distingue.
    client = SimpleNamespace(tls_handshake=lambda: TlsInfo(verify_error="certificate has expired", verify_code=10))
    (f,) = TlsCheck().run(_ctx(Target(REMOTE, "https"), client))
    assert (f.rule_id, f.severity) == ("tls-cert-expired", Severity.CRITICA) and "expired" in f.evidence


def test_tls_check_ok_certificate():
    client = SimpleNamespace(tls_handshake=lambda: TlsInfo(version="TLSv1.3", cert={"notAfter": "Jan  1 00:00:00 2099 GMT"}))
    ctx = _ctx(Target(REMOTE, "https"), client)
    assert TlsCheck().run(ctx) == []
    assert any("TLSv1.3" in p for p in ctx.passed)


def test_tls_check_remote_http_is_flagged():
    (f,) = TlsCheck().run(_ctx(Target(REMOTE, "http")))
    assert f.rule_id == "tls-no-https"


# --- Redirección de la página principal a otro host ------------------------------

def test_offhost_redirect_on_main_page_is_not_analyzed():
    target = Target(REMOTE, "https")
    stub = FetchResult(
        url="https://example.test/", status=301,
        headers=CaseInsensitiveDict({"Location": "https://www.example.test/?ref=secreto123",
                                     "Access-Control-Allow-Origin": "*"}),
        set_cookies=["sid=abc; Path=/"], redirect_blocked="https://www.example.test/?ref=secreto123",
    )
    client = SimpleNamespace(get=lambda _p: stub, in_scope=target.in_scope)
    snap = collect(client)
    assert snap.incomplete and snap.resources == []
    assert "ESCANEO INCOMPLETO" in snap.notes[0] and "secreto123" not in snap.notes[0]
    ctx = _ctx(target, client, snap)
    for check in (HeadersCheck(), CookiesCheck(), CorsCheck()):
        assert check.run(ctx) == [], check.id


# --- Varios ------------------------------------------------------------------------

@pytest.mark.parametrize("url,shown", [
    ("https://maps.example.test/js?key=AIzaXYZ&x=1", "https://maps.example.test/js?[query oculta]"),
    ("https://user:pass@example.test/a#frag", "https://example.test/a"),
    ("data:text/javascript;base64,c2VjcmV0", "data:[contenido oculto]"),
    ("http://127.0.0.1:8000/app.js", "http://127.0.0.1:8000/app.js"),
])
def test_display_url(url, shown):
    assert display_url(url) == shown


def test_csrf_cookie_without_httponly_is_ok():
    target = Target(REMOTE, "https")
    main = FetchResult(url="https://example.test/", status=200,
                       set_cookies=["XSRF-TOKEN=abc; Path=/; Secure; SameSite=Lax"])
    snap = SiteSnapshot(main=main)
    snap.resources.append(SimpleNamespace(result=main))
    assert CookiesCheck().run(_ctx(target, None, snap)) == []


def test_secret_regexes_scale_to_large_bundles():
    text = ("var a=1,b=function(c){return c+1};" * 60_000) + ("x" * 100_000) + 'const token="q8Zr4Lw2Xv9Tn1Kp7Ys3Hd6Fb0Mc5Je";'
    assert len(text) > 2_000_000
    start = time.monotonic()
    hits = find_secrets(text)
    elapsed = time.monotonic() - start
    assert [h.kind.rule_id for h in hits] == ["generic-high-entropy"]
    assert elapsed < 5, f"find_secrets tardó {elapsed:.1f}s en ~2 MB"


@pytest.mark.parametrize("status,blocked", [(403, True), (429, True), (500, False)])
def test_error_page_on_main_is_not_analyzed(status, blocked):
    """Una página de error (p. ej. el bloqueo de un WAF) no representa los headers del sitio real."""
    target = Target(REMOTE, "https")
    error_page = FetchResult(url="https://example.test/", status=status, body=b"<html>Request blocked</html>")
    client = SimpleNamespace(get=lambda _p: error_page, in_scope=target.in_scope)
    snap = collect(client)
    assert snap.incomplete and snap.resources == []
    assert f"HTTP {status}" in snap.notes[0]
    assert ("anti-bots" in snap.notes[0]) is blocked
    ctx = _ctx(target, client, snap)
    for check in (HeadersCheck(), CookiesCheck(), CorsCheck()):
        assert check.run(ctx) == [], check.id
