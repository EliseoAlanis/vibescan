"""El objetivo es un único host, el cliente no sale de él y se respetan ritmo y tope."""
from __future__ import annotations

import time

import pytest

from vibescan.cli import main
from vibescan.http_client import BudgetExceeded, RateLimiter, RequestLog, ScopedClient, ScopeError, Transport
from vibescan.target import TargetError, parse_target

REMOTE = "example.test"  # dominio reservado: nunca resuelve a un sitio real


# --- parseo del objetivo ---------------------------------------------------

@pytest.mark.parametrize("raw,host,local", [
    ("localhost:8000", "localhost", True),
    ("127.0.0.1:9", "127.0.0.1", True),
    ("[::1]:8080", "::1", True),
    ("MiApp.com", "miapp.com", False),
    ("https://miapp.com/", "miapp.com", False),
    ("localhost.evil.test", "localhost.evil.test", False),
    ("127.0.0.1.evil.test", "127.0.0.1.evil.test", False),
])
def test_parse_target(raw, host, local):
    t = parse_target(raw)
    assert t.host == host
    assert t.is_local is local
    assert t.scheme == ("http" if local else "https")


@pytest.mark.parametrize("raw", [
    "user@localhost", "localhost@evil.test", "miapp.com/admin", "miapp.com?x=1", "ftp://miapp.com", "", "bad_host!.com",
])
def test_parse_target_rejects(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


def test_in_scope_is_exact():
    t = parse_target("127.0.0.1:8000")
    assert t.in_scope("http://127.0.0.1:8000/app.js")
    assert not t.in_scope("http://127.0.0.1:8001/app.js")
    assert not t.in_scope("https://127.0.0.1:8000/app.js")
    assert not t.in_scope("http://localhost:8000/app.js")
    assert not t.in_scope("http://127.0.0.1.evil.test:8000/")
    assert not t.in_scope("http://user@127.0.0.1:8000/")


# --- CLI -----------------------------------------------------------------------

def test_cli_rejects_high_rps_on_remote(tmp_path):
    out = tmp_path / "out"
    assert main(["scan", REMOTE, "--rps", "50", "--out", str(out)]) == 2
    assert not out.exists()  # se rechaza antes de hacer cualquier pedido


def test_cli_rejects_invalid_target(tmp_path):
    assert main(["scan", "miapp.com/admin", "--out", str(tmp_path / "out")]) == 2


# --- cliente con alcance, ritmo y tope -----------------------------------------

def _local_client(site_netloc, tmp_path, **kw):
    transport = Transport(rps=100, log=RequestLog(tmp_path / "log.jsonl"), **kw)
    return ScopedClient(parse_target(site_netloc), transport), transport


def test_client_refuses_other_hosts(site_netloc, tmp_path):
    client, transport = _local_client(site_netloc, tmp_path)
    for url in ("https://example.test/", "//example.test/x", "http://localhost:1/"):
        with pytest.raises(ScopeError):
            client.get(url)
    assert transport.count == 0


def test_client_does_not_follow_offhost_redirect(site_netloc, tmp_path):
    client, transport = _local_client(site_netloc, tmp_path)
    res = client.get("/redirect-away")
    assert res.redirect_blocked == "https://example.test/"
    assert transport.count == 1
    assert all("example.test" not in e["url"] for e in transport.log.entries)


def test_request_budget(site_netloc, tmp_path):
    client, _ = _local_client(site_netloc, tmp_path, max_requests=2)
    client.get("/")
    client.get("/assets/styles.css")
    with pytest.raises(BudgetExceeded):
        client.get("/")


def test_rate_limiter_spaces_requests():
    limiter = RateLimiter(rps=5)
    start = time.monotonic()
    for _ in range(4):
        limiter.wait()
    assert time.monotonic() - start >= 0.55  # 3 intervalos de 0.2 s (con margen)


def test_last_cookie_wins_across_redirects(site_netloc, tmp_path):
    client, _ = _local_client(site_netloc, tmp_path)
    res = client.get("/redirect-reset")
    assert res.set_cookies == ["sid=FAKE-final; Path=/; Secure; HttpOnly; SameSite=Lax"]


def test_client_keeps_cookies_set_by_redirects(site_netloc, tmp_path):
    client, transport = _local_client(site_netloc, tmp_path)
    res = client.get("/redirect-cookie")
    assert res.status == 200 and transport.count == 2
    assert any(c.startswith("redir_sid=") for c in res.set_cookies)
