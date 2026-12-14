"""Chequeo de SRI: scripts de otros dominios sin integrity. Sin red."""
from __future__ import annotations

import pytest

from vibescan.checks.base import ScanContext
from vibescan.checks.sri import SriCheck, has_pinned_version
from vibescan.crawl import collect
from vibescan.http_client import FetchResult
from vibescan.models import Severity
from vibescan.target import parse_target

INTEGRITY = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"


class FakeClient:
    """Sirve un index.html fijo y responde vacío a los recursos del mismo host. Registra los GET."""

    def __init__(self, html: str, target: str = "localhost:4173", files: dict[str, str] | None = None):
        self.target = parse_target(target)
        self.html = html
        self.files = files or {}  # path -> contenido de los JS/CSS del mismo host
        self.requested: list[str] = []

    def in_scope(self, url: str) -> bool:
        return self.target.in_scope(url)

    def get(self, path_or_url: str) -> FetchResult:
        url = self.target.base_url.rstrip("/") + path_or_url if path_or_url.startswith("/") else path_or_url
        assert self.in_scope(url), url
        self.requested.append(url)
        path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
        body = self.html if path_or_url == "/" else self.files.get(path, "")
        return FetchResult(url=url, status=200, body=body.encode())


def run_sri(head: str, files: dict[str, str] | None = None):
    client = FakeClient(f"<!doctype html><html><head>{head}</head><body></body></html>", files=files)
    ctx = ScanContext(client.target, client, collect(client))
    return SriCheck().run(ctx), ctx, client


@pytest.mark.parametrize("url,pinned", [
    ("https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js", True),
    ("https://unpkg.com/react@18.3.1/umd/react.production.min.js", True),
    ("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js", True),
    ("https://code.jquery.com/jquery-3.7.1.min.js", True),
    ("https://cdn.example.test/lib/v2.0.3/lib.js", True),
    ("https://cdn.jsdelivr.net/npm/lib@1.0.0-beta.2/dist/lib.js", True),
    ("https://js.stripe.com/v3/", False),
    ("https://cdn.jsdelivr.net/npm/chart.js@latest/dist/chart.umd.min.js", False),
    ("https://cdn.jsdelivr.net/npm/chart.js@4/dist/chart.umd.min.js", False),
    ("https://cdn.jsdelivr.net/npm/chart.js@4.4/dist/chart.umd.min.js", False),
    ("https://maps.googleapis.com/maps/api/js?v=3.55.1&key=x", False),  # el query no cuenta
    ("https://cdn.example.test/gptengineer.js", False),
])
def test_pinned_version(url, pinned):
    assert has_pinned_version(url) is pinned


def test_pinned_cdn_script_without_integrity():
    findings, _, client = run_sri('<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>')
    (f,) = findings
    assert f.rule_id == "sri-missing" and f.severity == Severity.BAJA
    assert f.locations == ["https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"]
    assert "integrity" in f.fix and "crossorigin" in f.fix
    assert client.requested == ["http://localhost:4173/"]  # sin pedidos nuevos ni a otros hosts


def test_script_with_integrity_is_not_flagged():
    findings, ctx, _ = run_sri(
        f'<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js" integrity="{INTEGRITY}" '
        'crossorigin="anonymous"></script>'
    )
    assert findings == []
    assert any("tiene integrity" in p for p in ctx.passed)


def test_empty_integrity_counts_as_missing():
    findings, _, _ = run_sri('<script src="https://unpkg.com/react@18.3.1/umd/react.production.min.js" integrity=""></script>')
    assert [f.rule_id for f in findings] == ["sri-missing"]


def test_unversioned_provider_script_gets_other_advice():
    findings, _, _ = run_sri(
        '<script src="https://js.stripe.com/v3/"></script>'
        '<script src="https://maps.example.test/maps/api/js?key=AIzaSyFAKEsriTESTkeyNOTreal000000000000"></script>'
    )
    (f,) = findings
    assert f.rule_id == "third-party-script" and f.severity == Severity.BAJA
    assert "si no lo necesitás en producción, sacalo" in f.fix
    assert "No le agregues integrity" in f.prompt
    # La clave del query nunca se muestra.
    text = " ".join([f.title, f.evidence, f.prompt, *f.locations])
    assert "AIzaSy" not in text and "https://maps.example.test/maps/api/js?[query oculta]" in f.locations


def test_stylesheets_are_ignored():
    findings, ctx, _ = run_sri('<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">')
    assert findings == [] and ctx.snapshot.external_scripts == []
    assert any("no carga scripts de otros dominios" in p for p in ctx.passed)


def test_same_host_scripts_are_ignored():
    findings, ctx, client = run_sri(
        '<script type="module" src="/assets/index-3.1.0.js"></script>'
        '<script src="http://localhost:4173/assets/vendor-1.2.3.js"></script>'
    )
    assert findings == [] and ctx.snapshot.external_scripts == []
    assert len(client.requested) == 3


def test_modulepreload_alone_is_not_a_script_tag():
    findings, _, _ = run_sri('<link rel="modulepreload" href="https://cdn.example.test/npm/lib@1.0.0/lib.js">')
    assert findings == []


def test_preload_spelled_differently_does_not_hide_the_script():
    findings, _, _ = run_sri(
        '<link rel="modulepreload" href="//unpkg.com/react@18.3.1/umd/react.production.min.js">'
        '<script src="https://unpkg.com/react@18.3.1/umd/react.production.min.js"></script>'
    )
    assert [f.rule_id for f in findings] == ["sri-missing"]


def test_several_scripts_are_grouped_per_rule():
    findings, _, _ = run_sri(
        '<script src="https://unpkg.com/react@18.3.1/umd/react.production.min.js"></script>'
        '<script src="https://unpkg.com/react-dom@18.3.1/umd/react-dom.production.min.js"></script>'
        '<script src="https://cdn.gpteng.example.test/gptengineer.js" type="module"></script>'
    )
    assert sorted(f.rule_id for f in findings) == ["sri-missing", "third-party-script"]
    pinned = next(f for f in findings if f.rule_id == "sri-missing")
    assert pinned.title.startswith("2 scripts") and len(pinned.locations) == 2


# --- Scripts que el código agrega mientras corre ---

BUNDLE = (
    'const a="https://api.stripe.com/v1/charges";'
    'function l(){var s=document.createElement("script");s.src="https://js.stripe.com/v3";return s}'
    'const g="https://maps.googleapis.com/maps/api/geocode/json";'
    'const o="https://accounts.google.com/o/oauth2/v2/auth";'
    'const d="https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/build/pdf.worker.min.js";'
    'const m=`https://maps.googleapis.com/maps/api/js?key=${k}&libraries=places`;'
)


def test_runtime_loader_in_bundle_is_flagged_with_file_line_and_column():
    findings, ctx, client = run_sri('<script type="module" src="/assets/index.js"></script>',
                                    files={"/assets/index.js": "// bundle\n" + BUNDLE})
    (f,) = findings
    assert f.rule_id == "third-party-script-runtime" and f.severity == Severity.BAJA
    assert [loc.split(" en ")[0] for loc in f.locations] == [
        "https://js.stripe.com/v3", "https://maps.googleapis.com/maps/api/js"]
    assert "http://localhost:4173/assets/index.js (línea 2, columna" in f.locations[0]
    assert "Stripe.js" in f.evidence and "Google Maps" in f.evidence
    assert "si no lo necesitás en producción, sacalo" in f.fix
    # Ni APIs ni geocoding ni OAuth ni workers de CDN, ni el query con la clave.
    text = " ".join([f.title, f.explanation, f.evidence, f.prompt, *f.locations])
    for absent in ("api.stripe.com", "geocode", "oauth2", "pdf.worker", "key=", "libraries"):
        assert absent not in text, absent
    assert client.requested == ["http://localhost:4173/", "http://localhost:4173/assets/index.js"]
    assert not any("no carga scripts" in p for p in ctx.passed)


def test_inline_tag_manager_snippet_in_html_is_flagged():
    findings, _, _ = run_sri(
        "<script>(function(w,d,s,l,i){var j=d.createElement(s);"
        "j.src='https://www.googletagmanager.com/gtm.js?id='+i;d.head.appendChild(j)})"
        "(window,document,'script','dataLayer','GTM-FAKE00');</script>"
    )
    (f,) = findings
    assert f.rule_id == "third-party-script-runtime"
    assert f.locations[0].startswith("https://www.googletagmanager.com/gtm.js en http://localhost:4173/ (línea 1")
    assert "GTM-FAKE00" not in " ".join([f.evidence, f.prompt, *f.locations])


def test_loader_already_in_a_script_tag_is_reported_once():
    findings, _, _ = run_sri('<script src="https://js.stripe.com/v3/"></script>'
                             '<script type="module" src="/assets/index.js"></script>',
                             files={"/assets/index.js": 'const u="https://js.stripe.com/v3";'})
    assert [f.rule_id for f in findings] == ["third-party-script"]


def test_bundle_without_loaders_keeps_the_pass():
    findings, ctx, _ = run_sri('<script type="module" src="/assets/index.js"></script>',
                               files={"/assets/index.js": 'fetch("https://api.stripe.com/v1/x");'
                                                         'const s="https://www.google.com/search?q=1";'})
    assert findings == []
    assert any("no carga scripts de otros dominios" in p for p in ctx.passed)


def test_css_files_are_not_searched():
    findings, _, _ = run_sri('<link rel="stylesheet" href="/assets/app.css">',
                             files={"/assets/app.css": '@import url("https://js.stripe.com/v3");'})
    assert findings == []
