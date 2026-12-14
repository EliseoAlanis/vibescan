"""Escaneo completo contra el sitio local con fallas plantadas."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import FAKE_SECRETS
from vibescan.models import Severity

ROOT = Path(__file__).resolve().parents[1]


def by_rule(result, rule_id):
    return [f for f in result.findings if f.rule_id == rule_id]


def test_detects_missing_headers(scan):
    rules = {f.rule_id for f in scan.result.findings}
    for expected in ("csp-missing", "clickjacking", "nosniff-missing", "referrer-missing", "permissions-missing", "x-powered-by"):
        assert expected in rules, expected
    passed = " ".join(scan.result.passed)
    assert "TLS: no aplica" in passed and "HSTS: no aplica" in passed
    assert "hsts-missing" not in rules


def test_detects_cookie_without_flags(scan):
    cookies = by_rule(scan.result, "cookie-flags")
    assert len(cookies) == 1  # 'prefs' tiene todos los flags y no se reporta
    f = cookies[0]
    assert "session_id" in f.title
    assert f.severity == Severity.ALTA
    assert "<valor oculto>" in f.evidence
    assert any("prefs" in p for p in scan.result.passed)


def test_detects_cors(scan):
    (f,) = by_rule(scan.result, "cors-wildcard-credentials")
    assert "Access-Control-Allow-Credentials: true" in f.evidence


def test_detects_planted_secrets(scan):
    r = scan.result
    expected = {
        "stripe-secret-live": Severity.CRITICA,
        "openai-key": Severity.CRITICA,
        "aws-access-key-id": Severity.ALTA,
        "aws-secret-key": Severity.CRITICA,
        "supabase-service-role": Severity.CRITICA,
        "supabase-anon-key": Severity.INFO,
        "private-key": Severity.CRITICA,
        "generic-high-entropy": Severity.MEDIA,
    }
    for rule_id, sev in expected.items():
        found = by_rule(r, rule_id)
        assert len(found) == 1, f"{rule_id}: {len(found)}"
        assert found[0].severity == sev, rule_id

    # Dos claves de Google distintas: la de app.js y la del query del script de Maps (en el HTML).
    google = by_rule(r, "google-api-key")
    assert len(google) == 2 and all(f.severity == Severity.BAJA for f in google)

    anon = by_rule(r, "supabase-anon-key")[0]
    assert "index.html" in anon.locations[0] or anon.locations[0].split(" ")[0].endswith("/")
    assert "RLS" in anon.fix

    generic = by_rule(r, "generic-high-entropy")[0]
    assert generic.evidence.startswith("ADMIN_TOKEN = ")


def test_secret_locations_have_line_and_column(scan):
    (openai,) = by_rule(scan.result, "openai-key")
    loc = openai.locations[0]
    assert "vendor.min.js" in loc and "línea 1," in loc
    column = int(loc.rsplit("columna ", 1)[1].rstrip(")"))
    assert column > 200  # bundle minificado en una sola línea

    (stripe,) = by_rule(scan.result, "stripe-secret-live")
    assert "app.js (línea 4, columna 28)" in stripe.locations[0]


def test_detects_scripts_without_sri(scan):
    (pinned,) = by_rule(scan.result, "sri-missing")
    assert pinned.severity == Severity.BAJA
    assert pinned.locations == ["https://cdn.example.test/npm/chartlib@3.1.0/dist/chartlib.min.js"]
    (unpinned,) = by_rule(scan.result, "third-party-script")
    assert unpinned.locations == ["https://maps.example.test/maps/api/js?[query oculta]"]
    # El de cdn.example.test/lib.js tiene integrity, y el CSS de fonts no se evalúa.
    sri_text = " ".join(" ".join(f.locations) + f.evidence for f in scan.result.findings if f.check_id == "sri")
    assert "lib.js" not in sri_text and "fonts.example.test" not in sri_text
    assert any("lib.js tiene integrity" in p for p in scan.result.passed)
    # Los que agrega el código mientras corre: Stripe.js en app.js y el fragmento tipo GTM del HTML.
    # El de maps ya es un <script src> (no se repite) y la API de Stripe no es un script.
    (runtime,) = by_rule(scan.result, "third-party-script-runtime")
    shown = [loc.split(" en ")[0] for loc in runtime.locations]
    assert shown == ["https://www.googletagmanager.com/gtm.js", "https://js.stripe.com/v3"]
    assert "app.js (línea" in runtime.locations[1]
    assert "api.stripe.com" not in " ".join(runtime.locations) and "GTM-FAKE00" not in runtime.prompt


def test_negatives_not_flagged(scan):
    evidences = " ".join(f.evidence for f in scan.result.findings if f.check_id == "secrets")
    assert "apiKey" not in evidences and "password" not in evidences
    assert "sha384" not in evidences


def test_only_gets_to_target_host(scan):
    base = f"http://{scan.netloc}/"
    entries = [json.loads(line) for line in Path(scan.log.path).read_text(encoding="utf-8").splitlines()]
    assert entries and len(entries) == scan.result.request_count
    for e in entries:
        assert e["method"] == "GET"
        assert e["url"].startswith(base)
    urls = {e["url"] for e in entries}
    assert urls == {base, base + "assets/styles.css?[query oculta]", base + "assets/vendor.min.js", base + "assets/app.js"}
    skipped = [url for url, _ in scan.result.snapshot.skipped]
    assert any("cdn.example.test" in url for url in skipped)
    assert "https://maps.example.test/maps/api/js?[query oculta]" in skipped


def test_reports_never_contain_full_secrets(scan):
    files = [scan.paths["md"], scan.paths["html"], scan.paths["json"], Path(scan.log.path)]
    for path in files:
        content = path.read_text(encoding="utf-8")
        for secret in FAKE_SECRETS:
            assert secret not in content, f"{secret[:10]}... aparece completo en {path.name}"
    for f in scan.result.findings:
        for secret in FAKE_SECRETS:
            assert secret not in f.prompt


def test_report_is_in_spanish_with_prompts(scan):
    md = scan.paths["md"].read_text(encoding="utf-8")
    for section in ("## Resumen", "## Hallazgos", "Qué significa", "Cómo arreglarlo",
                    "Prompt para pegar en Lovable/Cursor", "## Alcance y límites"):
        assert section in md
    assert md.count("Prompt para pegar en Lovable/Cursor") == len(scan.result.findings)
    html = scan.paths["html"].read_text(encoding="utf-8")
    assert html.startswith("<!doctype html>") and "Copiar prompt" in html


def test_cli_end_to_end(site_netloc, tmp_path):
    out = tmp_path / "out"
    proc = subprocess.run(
        [sys.executable, "-m", "vibescan", "scan", site_netloc, "--rps", "50", "--out", str(out)],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Escaneando http://" in proc.stdout
    for name in ("reporte.md", "reporte.html", "findings.json", "requests.jsonl"):
        assert (out / name).exists(), name
