"""Pruebas unitarias sin red: TLS, secretos, cookies, CSP y escapado del reporte."""
from __future__ import annotations

import html as html_lib
from datetime import datetime, timezone

import pytest

from vibescan.checks.cookies import parse_set_cookie
from vibescan.checks.headers import parse_csp
from vibescan.checks.secrets import find_secrets, mask_secret, shannon_entropy
from vibescan.checks.tls import evaluate_tls
from vibescan.crawl import SiteSnapshot
from vibescan.engine import ScanResult
from vibescan.http_client import FetchResult
from vibescan.models import Finding, Severity
from vibescan.report import FINDING_LOCAL_NOTE, LOCAL_HEADERS_NOTICE, render_html, render_markdown, to_json
from vibescan.target import parse_target

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


@pytest.mark.parametrize("not_after,rule,sev", [
    ("Nov 30 00:00:00 2026 GMT", "tls-cert-expired", Severity.CRITICA),
    ("Dec 10 00:00:00 2026 GMT", "tls-cert-expiring", Severity.ALTA),
    ("Dec 25 00:00:00 2026 GMT", "tls-cert-expiring", Severity.MEDIA),
])
def test_tls_expiry(not_after, rule, sev):
    findings, _ = evaluate_tls("TLSv1.3", {"notAfter": not_after}, "x.test", now=NOW)
    assert [(f.rule_id, f.severity) for f in findings] == [(rule, sev)]


def test_tls_ok():
    # Sin rama de versión vieja: el contexto por defecto no negocia menos de TLS 1.2 (ver checks/tls.py).
    findings, passes = evaluate_tls("TLSv1.3", {"notAfter": "Jun  1 00:00:00 2027 GMT"}, "x.test", now=NOW)
    assert findings == [] and any("TLSv1.3" in p for p in passes)


def test_mask_never_reveals_whole_value():
    value = "sk_live_" + "A1b2C3d4" * 4
    masked = mask_secret(value)
    assert value not in masked and masked.startswith("sk_live_") and masked.endswith("(40 caracteres)")


def test_entropy_filter_and_placeholders():
    text = '\n'.join([
        'const token = "q8Zr4Lw2Xv9Tn1Kp7Ys3Hd6Fb0Mc5Je";',
        'const apiKey = "your-api-key-goes-here";',
        'const password = "bbbbbbbbbbbbbbbbbbbbbbbb";',
        'const secretUrl = "https://example.test/a/b/c/d";',
        '<script src="x.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC">',
    ])
    hits = find_secrets(text)
    assert [h.kind.rule_id for h in hits] == ["generic-high-entropy"]
    assert hits[0].line == 1 and hits[0].label == "token"
    assert shannon_entropy("aaaa") == 0


def test_readable_sdk_constants_are_not_secrets():
    # Lo que el SDK de Firebase Auth trae en el bundle de cualquier app: códigos de error y un hostname.
    sdk = "\n".join([
        'INVALID_ID_TOKEN:"invalid-id-token",TOKEN_EXPIRED:"user-token-expired",',
        'PASSWORD_DOES_NOT_MEET_REQUIREMENTS:"password-does-not-meet-requirements",',
        'MISSING_RECAPTCHA_TOKEN:"missing-recaptcha-token",INVALID_RECAPTCHA_TOKEN:"invalid-recaptcha-token",',
        'tokenApiHost:"securetoken.googleapis.com",',
        'const AUTH_TOKEN_KEY = "firebase_auth_token_storage";',
    ])
    assert find_secrets(sdk) == []


@pytest.mark.parametrize("line", [
    # Mismos nombres de variable que el SDK, con valores aleatorios (falsos, con formato de token).
    'INVALID_ID_TOKEN:"q8Zr4Lw2Xv9Tn1Kp7Ys3Hd6F"',  # gitleaks:allow
    'const API_TOKEN = "3f9a8c1e7b2d4f6a9c0e5b8d1a7c3e9f";',  # gitleaks:allow
    'tokenApiHost: "k2m9x4q7-z1p8w3n6-r5t0v2"',  # gitleaks:allow
    'const ACCESS_TOKEN = "Kq.zxRw-pLmT_vbNy/hgFc";',  # gitleaks:allow
])
def test_random_values_with_sdk_like_names_still_flagged(line):
    hits = find_secrets(line)
    assert [h.kind.rule_id for h in hits] == ["generic-high-entropy"]


@pytest.mark.parametrize("line", [
    # Contraseñas escritas como frase: legibles, pero son secretos. Sus palabras no están en el nombre.
    # (con entropía sobre el umbral: las frases muy repetitivas ya quedaban afuera antes por entropía)
    'const ADMIN_PASSWORD = "mi-clave-super-secreta";',
    'dbPassword: "vamos-juntos-bajo-el-quinto-pez"',
    'const CLIENT_SECRET = "mi-gato-flaco-juega-rugby";',
])
def test_readable_passwords_are_still_flagged(line):
    hits = find_secrets(line)
    assert [h.kind.rule_id for h in hits] == ["generic-high-entropy"]


def test_jwt_overlap_is_deduplicated():
    jwt = ("eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.FAKEsignatureFAKEsignature")
    hits = find_secrets(f'const SUPABASE_SECRET_KEY = "{jwt}";')
    assert [h.kind.rule_id for h in hits] == ["supabase-service-role"]


def test_parse_set_cookie():
    name, attrs = parse_set_cookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert name == "sid" and "secure" in attrs and attrs["samesite"] == "Lax"


def test_parse_csp():
    csp = parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
    assert csp["script-src"] == ["'self'", "'unsafe-inline'"] and "frame-ancestors" in csp


def test_report_escapes_site_content(tmp_path):
    evil = '<script>alert("x")</script>'
    finding = Finding("headers", "x", f"Título {evil}", Severity.MEDIA, "expl", "fix", "prompt",
                      [f"http://localhost:1/{evil}"], f"Header: {evil}")
    snap = SiteSnapshot(main=FetchResult(url="http://localhost:1/"), skipped=[(evil, "motivo")], notes=[evil])
    result = ScanResult(parse_target("localhost:1"), "t0", "t1", snap, [finding], [evil])
    html = render_html(result)
    assert evil not in html and "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in html
    md = render_markdown(result)
    assert "## Hallazgos" in md


def _result_with(target: str, findings: list[Finding]) -> ScanResult:
    snap = SiteSnapshot(main=FetchResult(url=f"http://{target}/"))
    return ScanResult(parse_target(target), "t0", "t1", snap, findings, [])


def _finding(check_id: str, rule_id: str, sev=Severity.MEDIA) -> Finding:
    return Finding(check_id, rule_id, f"Título {rule_id}", sev, "expl", "fix", "prompt", ["http://x/"])


def test_local_target_warns_that_headers_are_from_local_server():
    result = _result_with("localhost:4173", [
        _finding("headers", "csp-missing"), _finding("cors", "cors-wildcard", Severity.BAJA),
        _finding("secrets", "generic-high-entropy"),
    ])
    md = render_markdown(result)
    assert LOCAL_HEADERS_NOTICE in md and md.count(FINDING_LOCAL_NOTE) == 2  # headers y cors, no secretos
    assert "(F1)" in md and "(F3)" in md
    assert html_lib.escape(LOCAL_HEADERS_NOTICE) in render_html(result)

    data = to_json(result)
    assert data["entorno"]["objetivo_local"] is True
    marks = {f["rule_id"]: (f["id"], f["depende_del_hosting"]) for f in data["findings"]}
    assert marks == {"csp-missing": ("F1", True), "cors-wildcard": ("F2", True),
                     "generic-high-entropy": ("F3", False)}


def test_remote_target_has_no_local_server_notice():
    result = _result_with("miapp.example.com", [_finding("headers", "csp-missing")])
    assert LOCAL_HEADERS_NOTICE not in render_markdown(result)
    data = to_json(result)
    assert data["entorno"] == {"objetivo_local": False, "aviso_headers": None}
    assert data["findings"][0]["depende_del_hosting"] is False


def test_local_notice_only_when_a_hosting_finding_exists():
    result = _result_with("127.0.0.1:3000", [_finding("secrets", "generic-high-entropy")])
    assert LOCAL_HEADERS_NOTICE not in render_markdown(result)
