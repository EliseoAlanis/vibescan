"""Casos de la revisión del 2026-12-10 sin test propio: CORS agrupado (jz-2), presupuestos de pedidos (alc-2) y
la Fase 3 negada en el engine a un sitio-de-prueba con permiso_activo."""
from __future__ import annotations

import dataclasses
from types import SimpleNamespace

import pytest

from vibescan import engine
from vibescan.allowlist import ACTIVO, BUILTIN_LAB, PASIVO, Permission, ScopeDenied
from vibescan.checks.cors import _group_by_rule
from vibescan.cli import _presupuestos
from vibescan.models import Finding, Severity
from vibescan.target import parse_target


def _finding(rule, *locs):
    return Finding("cors", rule, "t", Severity.BAJA, "e", "f", "p", locations=list(locs))


def test_cors_un_hallazgo_por_regla_con_todas_las_urls():
    out = _group_by_rule([_finding("cors-wildcard", "/a.js"), _finding("cors-wildcard", "/b.js", "/a.js"),
                          _finding("cors-credentials", "/")])
    assert [f.rule_id for f in out] == ["cors-wildcard", "cors-credentials"]
    assert out[0].locations == ["/a.js", "/b.js"]  # sin repetir /a.js


def _entry(host, max_pedidos=None):
    return SimpleNamespace(host=host, limits=lambda: {} if max_pedidos is None else {"max_pedidos": max_pedidos})


def test_presupuestos_sin_topes_de_la_entrada():
    assert _presupuestos(_entry("x"), None, 60, 60, 5000) == (None, 5000)
    assert _presupuestos(_entry("x"), _entry("api"), 60, 60, 5000) == (60, 5000)


def test_presupuestos_el_tope_del_host_es_del_escaneo_entero():
    site = _entry("x", max_pedidos=100)
    # Backend en el mismo host: Fase 1 (30) + Fase 3 (hasta 50) + herramientas (lo que quede).
    assert _presupuestos(site, site, 30, 50, 5000) == (50, 20)
    # Backend en otro host: la Fase 3 no gasta del tope de este, y tiene el suyo.
    assert _presupuestos(site, _entry("api", max_pedidos=10), 30, 50, 5000) == (10, 70)


def test_presupuestos_sin_lugar_para_la_fase_3():
    site = _entry("x", max_pedidos=60)
    with pytest.raises(ValueError, match="No quedan pedidos"):
        _presupuestos(site, site, 60, 60, 5000)


def test_engine_niega_la_fase_3_a_un_sitio_de_prueba_con_permiso_activo(monkeypatch):
    # check_permission se neutraliza para probar solo la compuerta de la Fase 3 (el lab real pasaría igual).
    monkeypatch.setattr(engine, "check_permission", lambda *a, **k: None)
    sitio = dataclasses.replace(BUILTIN_LAB, host="sitio.example.test", categoria="sitio-de-prueba")
    target = parse_target("sitio.example.test")
    perm = Permission(target.host, sitio, frozenset({PASIVO, ACTIVO}))
    lab = Permission("127.0.0.1", BUILTIN_LAB, frozenset({PASIVO, ACTIVO}))
    pruebas = SimpleNamespace(api=parse_target("127.0.0.1:54321"))
    with pytest.raises(ScopeDenied, match="no admite usuarios de prueba"):
        engine.run_scan(target, transport=None, permission=perm, pruebas=pruebas, pruebas_permission=lab)
    with pytest.raises(ScopeDenied, match="no admite usuarios de prueba"):  # y al revés: el backend
        engine.run_scan(parse_target("localhost:3000"), transport=None,
                        permission=Permission("localhost", BUILTIN_LAB, frozenset({PASIVO, ACTIVO})),
                        pruebas=pruebas, pruebas_permission=Permission("127.0.0.1", sitio, frozenset({PASIVO, ACTIVO})))


# --- Hallazgos de la revisión independiente del diff ---------------------------------------------


def test_rps_por_defecto_se_decide_por_host():
    from vibescan.cli import LOCAL_RPS, _default_rps
    assert _default_rps(None, parse_target("localhost:3000")) == LOCAL_RPS
    assert _default_rps(None, parse_target("api.example.test")) == 1.0  # backend remoto con objetivo local
    assert _default_rps(3.0, parse_target("localhost:3000")) == 3.0


def test_carpeta_reusada_no_borra_los_logs_anteriores(tmp_path):
    from vibescan.cli import _prepare_out
    (tmp_path / "requests.jsonl").write_text('{"url": "viejo"}\n', encoding="utf-8")
    (tmp_path / "reporte-simple.md").write_text("viejo", encoding="utf-8")
    notes = _prepare_out(tmp_path)
    assert not (tmp_path / "requests.jsonl").exists()
    kept = list(tmp_path.glob("requests.*.jsonl"))
    assert len(kept) == 1 and kept[0].read_text(encoding="utf-8") == '{"url": "viejo"}\n'
    assert (tmp_path / "reporte-simple.anterior.md").exists() and len(notes) == 2
    (tmp_path / "requests.jsonl").write_text("otro\n", encoding="utf-8")  # misma hora: no pisa el anterior
    import os
    os.utime(tmp_path / "requests.jsonl", (kept[0].stat().st_mtime,) * 2)
    _prepare_out(tmp_path)
    assert len(list(tmp_path.glob("requests.*.jsonl"))) == 2


def _csp_findings(csp):
    from requests.structures import CaseInsensitiveDict
    from vibescan.checks.base import ScanContext
    from vibescan.checks.headers import HeadersCheck
    from vibescan.crawl import Resource, SiteSnapshot
    from vibescan.http_client import FetchResult
    target = parse_target("localhost:3000")
    res = FetchResult(url=target.base_url + "/", status=200,
                      headers=CaseInsensitiveDict({"Content-Security-Policy": csp}), body=b"<html></html>")
    snap = SiteSnapshot(main=res, resources=[Resource(res.url, "html", res)])
    ctx = ScanContext(target=target, client=None, snapshot=snap)
    return {f.rule_id for f in HeadersCheck().run(ctx)}


def test_csp_estricta_con_strict_dynamic_no_es_debil():
    estricta = "script-src 'nonce-r4nd0m' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'"
    assert "csp-weak" not in _csp_findings(estricta)
    assert "csp-weak" in _csp_findings("script-src 'nonce-r4nd0m' https:")  # sin strict-dynamic, https: cuenta
    assert "csp-weak" in _csp_findings("script-src 'strict-dynamic' https:")  # sin nonce ni hash, no aplica


def test_max_age_le_gana_a_expires():
    from vibescan.checks.cookies import _is_deletion
    assert not _is_deletion("", {"max-age": "3600", "expires": "Thu, 01 Jan 1970 00:00:00 GMT"})
    assert _is_deletion("", {"max-age": "0", "expires": "Thu, 01 Jan 2099 00:00:00 GMT"})
    assert _is_deletion("", {"expires": "Thu, 01 Jan 1970 00:00:00 GMT"})


def test_clave_de_google_gana_el_contexto_sin_importar_el_orden():
    from vibescan.checks.base import ScanContext
    from vibescan.checks.secrets import SecretsCheck
    from vibescan.crawl import Resource, SiteSnapshot
    from vibescan.http_client import FetchResult
    from requests.structures import CaseInsensitiveDict
    key = "AIzaSyFAKEfakeFAKEfakeTESTonly000000000"
    sin = f'const k = "{key}";'.encode()
    firebase = f'const firebaseConfig = {{ apiKey: "{key}", authDomain: "x.firebaseapp.com" }};'.encode()
    target = parse_target("localhost:3000")

    def run(*bodies):
        res = [FetchResult(url=f"{target.base_url}/{i}.js", status=200, headers=CaseInsensitiveDict(), body=b)
               for i, b in enumerate(bodies)]
        snap = SiteSnapshot(main=res[0], resources=[Resource(r.url, "js", r) for r in res])
        return [(f.rule_id, f.severity) for f in SecretsCheck().run(ScanContext(target=target, client=None,
                                                                                snapshot=snap))]
    assert run(sin, firebase) == run(firebase, sin) == [("google-api-key", Severity.BAJA)]


def test_allows_pruebas_por_categoria_y_modo():
    autorizado = dataclasses.replace(BUILTIN_LAB, host="x.example.test", categoria="autorizado")
    assert Permission("x.example.test", autorizado, frozenset({PASIVO, ACTIVO})).allows_pruebas
    assert not Permission("x.example.test", autorizado, frozenset({PASIVO})).allows_pruebas
    assert not Permission("localhost", BUILTIN_LAB, frozenset({PASIVO})).allows_pruebas


def test_instrucciones_al_llm_dicen_que_corrio_nuclei():
    from vibescan.llm_report import instruction_limits
    from vibescan.report import HIDDEN_PATHS_LIMIT
    assert HIDDEN_PATHS_LIMIT in instruction_limits({})
    con = instruction_limits({"herramientas": {"usadas": ["nuclei"], "ataque": False}})
    assert HIDDEN_PATHS_LIMIT not in con and any("Nuclei" in line for line in con)
    # Nombres desconocidos o tipos raros no entran en las instrucciones.
    assert instruction_limits({"herramientas": {"usadas": ["<inyección>"], "ataque": "sí"}}) == instruction_limits({})
