"""Fase 3: RLS e IDOR con usuarios de prueba, contra un Supabase falso en 127.0.0.1."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

import pytest

from fake_supabase import FakeSupabase, make_jwt
from vibescan.allowlist import BUILTIN_LAB, PASIVO, Permission, ScopeDenied
from vibescan.checks import default_checks
from vibescan.cli import main
from vibescan.engine import run_scan
from vibescan.http_client import RequestLog, ScopeError, Transport
from vibescan.pruebas import (
    PruebasError,
    PruebasSession,
    Redactor,
    load_pruebas,
    rpcs_in_code,
    tables_in_code,
)
from vibescan.report import write_reports
from vibescan.target import parse_target

PHASE1_IDS = ["tls", "headers", "cookies", "cors", "secrets", "sri", "sourcemaps"]

IDOR_ROUTES = """
idor:
  - nombre: Detalle de factura
    ruta: /rest/v1/rpc/ver_factura?factura_id={id}
    ids_de: facturas.id
  - nombre: Buscar factura
    ruta: /rest/v1/rpc/buscar_factura?factura_id={id}
    ids_de: facturas.id
  - nombre: Pantalla de factura
    ruta: /rest/v1/rpc/spa?factura_id={id}
    ids_de: facturas.id
"""


def write_config(tmp_path: Path, fake: FakeSupabase, *, tablas="[notas, diario, facturas, tareas, planes]",
                 extra: str = IDOR_ROUTES, env_text: str | None = None) -> Path:
    (tmp_path / ".env.local").write_text(env_text if env_text is not None else fake.env_file_text(), encoding="utf-8")
    cfg = tmp_path / "vibescan-pruebas.yaml"
    cfg.write_text(
        "backend: supabase\n"
        f"api: {fake.base_url}\n"
        "env_file: .env.local\n"
        "clave_publica: env:VITE_SUPABASE_ANON_KEY\n"
        "usuarios:\n"
        "  a: {email: env:PRUEBA_A_EMAIL, password: env:PRUEBA_A_PASSWORD}\n"
        "  b: {email: env:PRUEBA_B_EMAIL, password: env:PRUEBA_B_PASSWORD}\n"
        f"tablas: {tablas}\n" + extra,
        encoding="utf-8",
    )
    return cfg


def run_pruebas(site_netloc: str, cfg: Path, out: Path, max_requests: int = 60):
    config = load_pruebas(cfg)
    redactor = Redactor()
    log = RequestLog(out / "requests.jsonl")
    log.redactor = redactor
    transport = Transport(rps=200, log=log)
    session = PruebasSession(config, Transport(rps=200, log=log, max_requests=max_requests), redactor)
    result = run_scan(parse_target(site_netloc), transport, pruebas=session)
    paths = write_reports(result, out)
    return result, paths, log


@pytest.fixture()
def fake():
    server = FakeSupabase()
    yield server
    server.close()


@pytest.fixture()
def scanned(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake)
    out = tmp_path / "out"
    result, paths, log = run_pruebas(site_netloc, cfg, out)
    return fake, result, paths, log


def by_rule(result, rule_id: str):
    return [f for f in result.findings if f.rule_id == rule_id]


# --- detección -----------------------------------------------------------------------------------


def test_detects_planted_rls_and_idor(scanned):
    _, result, _, _ = scanned
    anon = by_rule(result, "rls-anon-read")
    cross = by_rule(result, "rls-cross-user-read")
    public = by_rule(result, "rls-public-table")
    idor = by_rule(result, "idor-cross-user")
    assert [f.title.split(":")[0] for f in anon] == ["Tabla notas"]
    assert [f.title.split(":")[0] for f in cross] == ["Tabla diario"]
    assert len(public) == 1 and "planes" in public[0].explanation
    assert [f.title.split(":")[0] for f in idor] == ["Detalle de factura"]
    assert not by_rule(result, "idor-anon")
    # Los controles negativos van a "lo que está bien", no a hallazgos.
    assert any(p.startswith("Tabla tareas: cada usuario") for p in result.passed)
    assert any(p.startswith("Tabla facturas: cada usuario") for p in result.passed)
    assert not any(t in f.title for f in result.findings for t in ("tareas", "facturas"))


def test_severities_and_owner_column(scanned):
    _, result, _, _ = scanned
    (anon,) = by_rule(result, "rls-anon-read")
    (cross,) = by_rule(result, "rls-cross-user-read")
    (idor,) = by_rule(result, "idor-cross-user")
    assert anon.severity.name == "CRITICA" and cross.severity.name == "ALTA" and idor.severity.name == "ALTA"
    assert "user_id" in anon.evidence and "user_id" in anon.fix
    assert anon.check_id == "supabase-rls" and idor.check_id == "idor"


def test_volatile_rpc_and_spa_fallback_are_not_findings(scanned):
    _, result, _, _ = scanned
    notes = " ".join(result.snapshot.notes)
    assert "Buscar factura" in notes and "405" in notes
    assert "Pantalla de factura" in notes and "no concluyente" in notes
    assert not any("Buscar factura" in f.title or "Pantalla de factura" in f.title for f in result.findings)


def test_rpcs_not_declared_are_listed_but_not_called(scanned):
    fake, result, _, _ = scanned
    assert any("otra_funcion" in n for n in result.snapshot.notes)
    assert not any(path.endswith("/otra_funcion") for _, path in fake.requests)


# --- solo lectura y secretos ---------------------------------------------------------------------


def test_only_logins_are_post(scanned):
    fake, result, _, _ = scanned
    methods = [m for m, _ in fake.requests]
    posts = [p for m, p in fake.requests if m == "POST"]
    assert posts == ["/auth/v1/token", "/auth/v1/token"]
    assert set(methods) <= {"GET", "POST"}
    assert result.pruebas and result.pruebas["pedidos"] == len(fake.requests)


def test_request_count_and_log_include_backend(scanned):
    fake, result, _, log = scanned
    assert result.request_count == len(log.entries)
    posts = [e for e in log.entries if e["method"] == "POST"]
    assert len(posts) == 2 and all(e["url"].endswith("/auth/v1/token?[query oculta]") for e in posts)


def test_no_secret_reaches_any_artifact(scanned):
    fake, result, paths, log = scanned
    texts = {name: Path(p).read_text(encoding="utf-8") for name, p in paths.items()}
    texts["requests.jsonl"] = Path(log.path).read_text(encoding="utf-8")
    secrets_ = fake.secret_values()
    assert len(fake.tokens) == 2 and len(fake.refresh_tokens) == 2
    for name, text in texts.items():
        for value in secrets_:
            assert value not in text, f"un secreto aparece en {name}"
    # Tampoco los ids de los usuarios ni los de las filas: solo conteos y nombres de columna.
    for row in fake.tables["facturas"] + fake.tables["notas"]:
        assert row["id"] not in texts["json"] and row["user_id"] not in texts["json"]


def test_findings_json_has_scope_for_the_llm(scanned):
    _, _, paths, _ = scanned
    data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert data["pruebas"]["usuarios"] == ["A", "B"]
    assert any("Fase 3" in s for s in data["alcance"])
    assert not any(s.startswith("No se inició sesión") for s in data["alcance"])


def test_transport_refuses_any_other_post(tmp_path):
    transport = Transport(rps=100)
    for url in ("http://127.0.0.1:9/rest/v1/notas", "http://127.0.0.1:9/auth/v1/token",
                "http://127.0.0.1:9/auth/v1/token?grant_type=refresh_token", "http://127.0.0.1:9/auth/v1/signup"):
        with pytest.raises(ScopeError):
            transport._post_login(url, {})
    assert transport.count == 0


def test_redactor_masks_known_values():
    r = Redactor(["secreto-largo-123", "abc"])
    assert r("x secreto-largo-123 y abc") == "x [oculto] y abc"  # menos de 4 caracteres no se registra


# --- casos no concluyentes y presupuesto ------------------------------------------------------------


def test_user_without_rows_is_inconclusive_not_safe(site_netloc, tmp_path):
    fake = FakeSupabase(rows_for_b=False)
    try:
        result, _, _ = run_pruebas(site_netloc, write_config(tmp_path, fake, extra=""), tmp_path / "out")
    finally:
        fake.close()
    assert any("Tabla tareas: no concluyente" in n for n in result.snapshot.notes)
    assert not any(p.startswith("Tabla tareas") for p in result.passed)
    # La tabla sin RLS se detecta igual: sin sesión se ven filas de A.
    assert by_rule(result, "rls-anon-read")


def test_budget_exhaustion_keeps_partial_results(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake, extra="")
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out", max_requests=6)
    assert by_rule(result, "rls-anon-read")  # notas va primero y entra en el tope
    assert any("tope de pedidos" in n for n in result.snapshot.notes)
    assert not result.errors


def test_missing_config_table_is_noted(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake, tablas="[no_existe, notas]", extra="")
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert any("no_existe" in n and "404" in n for n in result.snapshot.notes)


def test_tables_from_openapi_when_config_lists_none(site_netloc, tmp_path):
    fake = FakeSupabase(serve_openapi=True)
    try:
        result, _, _ = run_pruebas(site_netloc, write_config(tmp_path, fake, tablas="[]", extra=""), tmp_path / "out")
    finally:
        fake.close()
    assert set(result.pruebas["tablas"]) == {"notas", "diario", "facturas", "tareas", "planes"}


def test_wrong_password_skips_phase3_with_a_note(fake, site_netloc, tmp_path):
    env = fake.env_file_text().replace("PRUEBA_B_PASSWORD=", "PRUEBA_B_PASSWORD=x")
    result, _, _ = run_pruebas(site_netloc, write_config(tmp_path, fake, env_text=env), tmp_path / "out")
    assert not [f for f in result.findings if f.check_id in ("supabase-rls", "idor")]
    assert any("usuario B" in n and "HTTP 400" in n for n in result.snapshot.notes)


# --- descubrimiento en el código -------------------------------------------------------------------


def test_tables_in_code_only_takes_supabase_queries():
    code = """
    const {data} = await supabase.from("notas").select("*");
    e.from('diario').insert({texto});  t.from(`tareas`) .update(x);
    Array.from("abc"); Buffer.from("hola", "base64");
    supabase.storage.from("avatars").upload(path, file);
    await supabase.rpc("ver_factura", {factura_id: id});
    """
    assert tables_in_code([code]) == ["notas", "diario", "tareas"]
    assert rpcs_in_code([code]) == ["ver_factura"]


# --- alcance y configuración --------------------------------------------------------------------------


def test_phase3_checks_only_with_pruebas():
    assert [c.id for c in default_checks()] == PHASE1_IDS
    assert [c.id for c in default_checks(con_pruebas=True)] == PHASE1_IDS + ["supabase-rls", "idor"]
    assert all(c.mode == "activo" for c in default_checks(con_pruebas=True)[-2:])


def test_engine_requires_active_permission_on_backend(fake, site_netloc, tmp_path):
    config = load_pruebas(write_config(tmp_path, fake))
    session = PruebasSession(config, Transport(rps=100), Redactor())
    passive = Permission(config.api.host, BUILTIN_LAB, frozenset({PASIVO}))
    with pytest.raises(ScopeDenied):
        run_scan(parse_target(site_netloc), Transport(rps=100), pruebas=session, pruebas_permission=passive)
    assert fake.requests == []


def test_cli_denies_backend_outside_allowlist(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake)
    text = cfg.read_text(encoding="utf-8").replace(fake.base_url, "https://abcdefghijklmnopqrst.supabase.co")
    cfg.write_text(text, encoding="utf-8")
    code = main(["scan", site_netloc, "--pruebas", str(cfg), "--out", str(tmp_path / "out")])
    assert code == 2
    assert fake.requests == [] and not (tmp_path / "out").exists()


def test_cli_runs_phase3_against_lab(fake, site_netloc, tmp_path, capsys):
    cfg = write_config(tmp_path, fake)
    out = tmp_path / "out"
    code = main(["scan", site_netloc, "--pruebas", str(cfg), "--out", str(out), "--rps", "50"])
    assert code == 0
    printed = capsys.readouterr().out
    assert "Pruebas con usuarios (Fase 3)" in printed
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {"rls-anon-read", "rls-cross-user-read", "idor-cross-user"} <= {f["rule_id"] for f in data["findings"]}
    for value in fake.secret_values():
        assert value not in printed
        assert value not in (out / "requests.jsonl").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda t, f: t.replace("env:VITE_SUPABASE_ANON_KEY", "env:SERVICE"), "service_role"),
        (lambda t, f: t.replace("env:VITE_SUPABASE_ANON_KEY", "sb_secret_" + "x" * 30), "clave secreta"),
        (lambda t, f: t.replace("password: env:PRUEBA_A_PASSWORD", "password: literal123"), "variable"),
        (lambda t, f: t.replace("env:PRUEBA_B_EMAIL", "env:PRUEBA_A_EMAIL"), "distintos"),
        (lambda t, f: t.replace("env:PRUEBA_A_PASSWORD", "env:NO_EXISTE_EN_NINGUN_LADO"), "NO_EXISTE_EN_NINGUN_LADO"),
        (lambda t, f: t.replace("tablas: [notas", "tablas: [\"notas; drop\""), "nombre de tabla"),
        (lambda t, f: t.replace("factura_id={id}\n    ids_de: facturas.id\n  - nombre: Buscar",
                                "factura_id=1\n    ids_de: facturas.id\n  - nombre: Buscar"), "{id}"),
        (lambda t, f: t.replace("backend: supabase", "backend: firebase"), "firebase"),
        (lambda t, f: t.replace(f"api: {f.base_url}", f"api: {f.base_url}/rest/v1"), "origen"),
    ],
)
def test_config_validation(fake, tmp_path, monkeypatch, mutate, message):
    monkeypatch.setenv("SERVICE", fake.service_key)
    cfg = write_config(tmp_path, fake)
    cfg.write_text(mutate(cfg.read_text(encoding="utf-8"), fake), encoding="utf-8")
    with pytest.raises(PruebasError) as exc:
        load_pruebas(cfg)
    assert message in str(exc.value)
    for value in fake.secret_values():
        assert value not in str(exc.value)


def test_user_token_instead_of_password(fake, site_netloc, tmp_path, monkeypatch):
    # Modo sin login: el operador pasa los access tokens que obtuvo en la app. Cero POST.
    tokens = {}
    for label in ("a", "b"):
        _, user = fake.user(label)
        token = make_jwt({"sub": user["id"], "role": "authenticated"})
        fake.tokens[token] = user["id"]
        tokens[label] = token
        monkeypatch.setenv(f"TOKEN_{label.upper()}", token)
    cfg = write_config(tmp_path, fake)
    text = cfg.read_text(encoding="utf-8")
    text = text.replace("{email: env:PRUEBA_A_EMAIL, password: env:PRUEBA_A_PASSWORD}", "{token: env:TOKEN_A}")
    text = text.replace("{email: env:PRUEBA_B_EMAIL, password: env:PRUEBA_B_PASSWORD}", "{token: env:TOKEN_B}")
    cfg.write_text(text, encoding="utf-8")
    result, paths, log = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert not [m for m, _ in fake.requests if m != "GET"]
    assert by_rule(result, "rls-cross-user-read")
    for token in tokens.values():
        assert token not in Path(log.path).read_text(encoding="utf-8")
    assert result.pruebas["modo"] == "token" and result.pruebas["logins"] == 0


# --- casos de la revisión del 2026-12-07 ------------------------------------------------------------

EXTRA_IDOR = """
idor:
  - nombre: Mis pedidos
    ruta: /rest/v1/rpc/mis_pedidos?pedido_id={id}
    ids_de: pedidos.id
  - nombre: Eco
    ruta: /rest/v1/rpc/eco?pedido_id={id}
    ids_de: pedidos.id
"""


def run_extras(site_netloc, tmp_path, *, tablas, extra="", publicas=None, **fake_kwargs):
    fake = FakeSupabase(extras=True, serve_openapi=False, **fake_kwargs)  # solo las tablas de la config
    try:
        extra_cfg = (f"publicas: {publicas}\n" if publicas else "") + extra
        cfg = write_config(tmp_path, fake, tablas=tablas, extra=extra_cfg)
        result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out", max_requests=120)
    finally:
        fake.close()
    return fake, result


def tables_in(findings):
    return {f.title.split(":")[0].removeprefix("Tabla ") for f in findings}


def test_tables_with_more_than_50_rows_use_the_owner_filter(site_netloc, tmp_path):
    fake, result = run_extras(site_netloc, tmp_path, tablas="[notas, diario, tareas]", third_party_rows=60)
    assert tables_in(by_rule(result, "rls-anon-read")) == {"notas"}
    assert tables_in(by_rule(result, "rls-cross-user-read")) == {"diario"}
    assert any(p.startswith("Tabla tareas: cada usuario") for p in result.passed)
    assert all("filtrando por la columna del dueño" in f.evidence
               for f in by_rule(result, "rls-anon-read") + by_rule(result, "rls-cross-user-read"))
    assert {m for m, _ in fake.requests} <= {"GET", "POST"}


def test_rows_shared_by_both_users_are_not_proof_of_isolation(site_netloc, tmp_path):
    _, result = run_extras(site_netloc, tmp_path, tablas="[mensajes]")
    assert not any(p.startswith("Tabla mensajes") for p in result.passed)
    assert not [f for f in result.findings if "mensajes" in f.title]
    assert any(n.startswith("Tabla mensajes: no concluyente") for n in result.snapshot.notes)


def test_owner_inside_an_array_is_detected(site_netloc, tmp_path):
    _, result = run_extras(site_netloc, tmp_path, tablas="[grupos]")
    (finding,) = by_rule(result, "rls-anon-read")
    assert "grupos" in finding.title and "participantes" in finding.evidence


def test_owner_in_array_with_more_than_50_rows_uses_contains(site_netloc, tmp_path):
    # PostgREST 16.6 responde 400 a "eq" sobre un array o jsonb y el error tumba todo el or=(...):
    # el filtro usa "cs" para el array y deja afuera el jsonb (medido el 2026-12-09).
    fake, result = run_extras(site_netloc, tmp_path, tablas="[grupos]", third_party_rows=60)
    (finding,) = by_rule(result, "rls-anon-read")
    assert "grupos" in finding.title and "filtrando por la columna del dueño" in finding.evidence
    filtered = [unquote(p) for p in fake.full_paths if p.startswith("/rest/v1/grupos?") and "or=" in p]
    assert filtered and all("participantes.cs." in p and "meta." not in p for p in filtered)


def test_failed_owner_filter_is_not_conclusive(site_netloc, tmp_path):
    _, result = run_extras(site_netloc, tmp_path, tablas="[notas, diario]", third_party_rows=60, fail_filters=True)
    assert not [f for f in result.findings if f.check_id == "supabase-rls" and "Tabla" in f.title]
    assert not [p for p in result.passed if p.startswith("Tabla")]
    notes = result.snapshot.notes
    assert any(n.startswith("Tabla notas: no concluyente") and "filtrado por dueño falló" in n for n in notes)


def test_declared_public_table_is_informative(site_netloc, tmp_path):
    _, result = run_extras(site_netloc, tmp_path, tablas="[notas]", publicas="[perfiles]")
    assert tables_in(by_rule(result, "rls-anon-read")) == {"notas"}
    (public,) = by_rule(result, "rls-public-table")
    assert "perfiles" in public.explanation and "marcadas como públicas" in public.explanation


def test_integer_ids_and_echo_are_not_idor(site_netloc, tmp_path):
    _, result = run_extras(site_netloc, tmp_path, tablas="[pedidos]", extra=EXTRA_IDOR)
    assert not [f for f in result.findings if f.check_id == "idor"]
    assert any(p.startswith("Mis pedidos") for p in result.passed)
    assert any(n.startswith("Eco") and "no concluyente" in n for n in result.snapshot.notes)


def test_cookies_are_not_shared_between_users(scanned):
    fake, result, _, _ = scanned
    assert by_rule(result, "idor-cross-user")  # la ruta que setea la cookie se llamó como A, B y sin sesión
    assert fake.cookies_seen == []


def test_failed_login_does_not_claim_a_session_in_scope(fake, site_netloc, tmp_path):
    env = fake.env_file_text().replace("PRUEBA_B_PASSWORD=", "PRUEBA_B_PASSWORD=x")
    _, paths, _ = run_pruebas(site_netloc, write_config(tmp_path, fake, env_text=env), tmp_path / "out")
    data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert data["pruebas"]["usuarios"] == ["A"] and data["pruebas"]["logins"] == 2
    assert any("no se pudo iniciar sesión con los dos usuarios" in s for s in data["alcance"])
    assert not any(s.startswith("Fase 3 (activa): se inició sesión") for s in data["alcance"])


def test_error_text_never_repeats_the_query():
    log = RequestLog()
    transport = Transport(rps=100, log=log, timeout=0.5)
    res = transport._fetch("http://127.0.0.1:9/rest/v1/notas?select=*&id=eq.valor-que-no-sale")
    assert res.error and "valor-que-no-sale" not in res.error
    assert "valor-que-no-sale" not in json.dumps(log.entries)


def test_redactor_ignores_short_values_and_catches_url_encoded_ones():
    r = Redactor(["prueba", "usuario.a@prueba.test"])
    assert r("login de usuario de prueba") == "login de usuario de prueba"
    assert r("/x?email=usuario.a%40prueba.test") == "/x?email=[oculto]"


def test_llm_instructions_never_carry_scan_content(scanned):
    from vibescan.llm_report import build_payload, build_request, instruction_limits

    _, _, paths, _ = scanned
    scan = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    payload = build_payload(scan)
    assert payload["alcance_fase3"] == scan["alcance"]
    system, messages = build_request(payload, nonce="n0nce", limits=instruction_limits(scan))
    outside = system + messages[0]["content"].split("</datos_n0nce>", 1)[1]
    assert "Fase 3" in outside
    assert "notas" not in outside and "127.0.0.1" not in outside


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda t, f: t.replace("/rest/v1/rpc/ver_factura?factura_id={id}", "/functions/v1/borrar?id={id}"), "PostgREST"),
        (lambda t, f: t.replace("/rest/v1/rpc/ver_factura?factura_id={id}", "/rest/v1/facturas/{id}"), "PostgREST"),
        (lambda t, f: t.replace("/rest/v1/rpc/ver_factura?factura_id={id}", "//evil.invalid/{id}"), "PostgREST"),
        (lambda t, f: t.replace("/rest/v1/rpc/ver_factura?factura_id={id}", "/rest/v1/../auth/v1/verify?t={id}"),
         "PostgREST"),
        (lambda t, f: t.replace(f"api: {f.base_url}", "api: http://abcdefghijklmnopqrst.supabase.co"), "https"),
        (lambda t, f: t.replace(f"api: {f.base_url}", "api: env:VITE_SUPABASE_ANON_KEY"), "origen"),
        (lambda t, f: t.replace("tablas: [", "1: x\ntablas: ["), "nombres de texto"),
    ],
)
def test_config_validation_from_review(fake, tmp_path, mutate, message):
    cfg = write_config(tmp_path, fake)
    cfg.write_text(mutate(cfg.read_text(encoding="utf-8"), fake), encoding="utf-8")
    with pytest.raises(PruebasError) as exc:
        load_pruebas(cfg)
    assert message in str(exc.value)
    for value in fake.secret_values():
        assert value not in str(exc.value)


def test_short_password_is_rejected(fake, tmp_path):
    _, user = fake.user("a")
    env = fake.env_file_text().replace(user["password"], "prueba")
    with pytest.raises(PruebasError, match="corta"):
        load_pruebas(write_config(tmp_path, fake, env_text=env))


def test_env_file_with_bom_and_inline_comment(fake, tmp_path):
    env = "﻿" + fake.env_file_text().replace("\nPRUEBA_A_EMAIL=", "  # comentario\nPRUEBA_A_EMAIL=", 1)
    config = load_pruebas(write_config(tmp_path, fake, env_text=env))
    assert config.public_key == fake.anon_key


@pytest.mark.parametrize("payload", [
    {"sub": "x", "role": "postgres"},
    {"sub": "x", "role": "authenticated", "exp": 1},
])
def test_bad_user_tokens_are_rejected(fake, tmp_path, monkeypatch, payload):
    monkeypatch.setenv("TOKEN_A", make_jwt(payload))
    monkeypatch.setenv("TOKEN_B", make_jwt({"sub": "y", "role": "authenticated"}))
    cfg = write_config(tmp_path, fake)
    text = cfg.read_text(encoding="utf-8")
    text = text.replace("{email: env:PRUEBA_A_EMAIL, password: env:PRUEBA_A_PASSWORD}", "{token: env:TOKEN_A}")
    text = text.replace("{email: env:PRUEBA_B_EMAIL, password: env:PRUEBA_B_PASSWORD}", "{token: env:TOKEN_B}")
    cfg.write_text(text, encoding="utf-8")
    with pytest.raises(PruebasError):
        load_pruebas(cfg)


def test_declared_idor_routes_keep_their_budget(site_netloc, tmp_path):
    # Muchas tablas descubiertas por OpenAPI no dejan sin pedidos a las rutas de IDOR declaradas.
    fake = FakeSupabase(extras=True)
    try:
        result, _, _ = run_pruebas(site_netloc, write_config(tmp_path, fake, tablas="[facturas]"), tmp_path / "out",
                                   max_requests=20)
    finally:
        fake.close()
    assert by_rule(result, "idor-cross-user")
    assert any("dejó tablas sin revisar" in n for n in result.snapshot.notes)


def test_public_table_with_uuid_ids_has_no_load_data_note(site_netloc, tmp_path):
    # Medición de vibenotas (2026-12-09): planes tiene ids uuid y ningún dueño; no pide cargar datos.
    import uuid as _uuid

    fake = FakeSupabase(serve_openapi=False)
    fake.tables["planes"] = [{"id": str(_uuid.uuid4()), "nombre": "Gratis"}, {"id": str(_uuid.uuid4()), "nombre": "Pro"}]
    try:
        result, _, _ = run_pruebas(site_netloc, write_config(tmp_path, fake, tablas="[planes]", extra=""),
                                   tmp_path / "out")
    finally:
        fake.close()
    assert by_rule(result, "rls-public-table")
    assert not any("planes" in n for n in result.snapshot.notes)


# --- revisión del 2026-12-09: lecturas truncadas y columna del dueño ----------------------------

def _judge_stub(ra, rb, rn, *, remaining):
    """Corre _judge con lecturas armadas a mano, sin red: devuelve (hallazgo, notas, pasados, públicas)."""
    from types import SimpleNamespace

    from vibescan.checks.supabase_rls import SupabaseRlsCheck
    from vibescan.pruebas import Identity

    notes, passed, public = [], [], []
    ctx = SimpleNamespace(add_note=notes.append, add_pass=passed.append)
    a = Identity("A", "usuario A", uid="11111111-1111-4111-8111-111111111111")
    b = Identity("B", "usuario B", uid="22222222-2222-4222-8222-222222222222")
    s = SimpleNamespace(users={"A": a, "B": b}, anon=Identity("anon", "sin sesión"), remaining=remaining,
                        api=SimpleNamespace(base_url="http://127.0.0.1:1"),
                        config=SimpleNamespace(public_tables=[]),
                        read_owned_by=lambda *_: (_ for _ in ()).throw(AssertionError("no hay presupuesto")))
    finding = SupabaseRlsCheck()._judge(ctx, s, "docs", ra, rb, rn, public)
    return finding, notes, passed, public, a, b


def test_truncated_table_without_filter_budget_is_not_a_pass():
    # A ve 50 filas (suyas y ajenas, política asimétrica); B ve solo lo suyo. Sin pedidos para filtrar,
    # las filas de B que A pudiera ver quedan después de las primeras 50: no se puede decir "bien".
    import uuid as _uuid

    from vibescan.pruebas import TableRead

    ua, ub = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
    a_rows = [{"id": str(_uuid.uuid4()), "user_id": ua}] * 2 + \
             [{"id": str(_uuid.uuid4()), "user_id": str(_uuid.uuid4())} for _ in range(48)]
    b_rows = [{"id": str(_uuid.uuid4()), "user_id": ub}] * 2
    finding, notes, passed, _, _, _ = _judge_stub(TableRead(200, a_rows), TableRead(200, b_rows),
                                                  TableRead(200, []), remaining=0)
    assert finding is None and not passed
    assert any(n.startswith("Tabla docs: no concluyente") and "tope de pedidos" in n for n in notes)


def test_anon_seeing_third_party_rows_is_not_reported_as_nothing():
    from vibescan.pruebas import TableRead

    ua, ub = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
    other = [{"id": "x1", "user_id": "33333333-3333-4333-8333-333333333333"}]
    finding, _, passed, public, _, _ = _judge_stub(
        TableRead(200, [{"id": "a1", "user_id": ua}]), TableRead(200, [{"id": "b1", "user_id": ub}]),
        TableRead(200, other), remaining=0)
    assert finding is None and public == [("docs", False)]
    assert passed and "no se ve ninguna" not in passed[0]


def test_owner_column_after_four_uuid_columns_is_still_filtered(site_netloc, tmp_path):
    # id, org_id, team_id, project_id y user_id son uuid: el dueño no puede quedar afuera del filtro.
    import uuid as _uuid

    fake = FakeSupabase(serve_openapi=False)
    ua, ub = ({u["label"]: u["id"] for u in fake.users.values()}[k] for k in ("a", "b"))

    def row(uid):
        return {"id": str(_uuid.uuid4()), "org_id": str(_uuid.uuid4()), "team_id": str(_uuid.uuid4()),
                "project_id": str(_uuid.uuid4()), "user_id": uid}
    fake.tables["tareas_equipo"] = [row(str(_uuid.uuid4())) for _ in range(60)] + [row(ua), row(ub)]
    try:
        result, _, _ = run_pruebas(site_netloc, write_config(tmp_path, fake, tablas="[tareas_equipo]", extra=""),
                                   tmp_path / "out")
    finally:
        fake.close()
    (finding,) = by_rule(result, "rls-anon-read")
    assert "tareas_equipo" in finding.title and "user_id" in finding.evidence


# --- medición contra apps reales del corpus (2026-12-09): filas compartidas a propósito ----------

UA, UB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"


def _rows(owner: str, n: int, prefix: str) -> list[dict]:
    return [{"id": f"{prefix}{i}", "user_id": owner} for i in range(n)]


def test_partial_cross_user_read_is_medium_not_high():
    # B ve 1 de las 2 filas privadas de A (un grupo compartido): media, con su propia regla.
    from vibescan.models import Severity
    from vibescan.pruebas import TableRead

    a_rows = _rows(UA, 2, "a")
    b_rows = _rows(UB, 1, "b") + [a_rows[1]]
    finding, _, passed, _, _, _ = _judge_stub(TableRead(200, a_rows), TableRead(200, b_rows), TableRead(200, []),
                                              remaining=0)
    assert finding.rule_id == "rls-cross-user-partial" and finding.severity == Severity.MEDIA
    assert "1 de las 2" in finding.evidence and not passed


def test_seeing_all_rows_of_the_other_user_stays_high():
    # Política abierta a cualquier logueado: B ve todas las filas de A. Sigue alta.
    from vibescan.pruebas import TableRead

    a_rows, b_rows = _rows(UA, 2, "a"), _rows(UB, 2, "b")
    both = a_rows + b_rows
    finding, *_ = _judge_stub(TableRead(200, both), TableRead(200, both), TableRead(200, []), remaining=0)
    assert finding.rule_id == "rls-cross-user-read"


def test_full_in_one_direction_stays_high():
    # B ve todo lo de A; A ve solo parte de lo de B. Con una dirección completa no es "parcial".
    from vibescan.pruebas import TableRead

    a_rows, b_rows = _rows(UA, 2, "a"), _rows(UB, 2, "b")
    finding, *_ = _judge_stub(TableRead(200, a_rows + [b_rows[0]]), TableRead(200, b_rows + a_rows),
                              TableRead(200, []), remaining=0)
    assert finding.rule_id == "rls-cross-user-read"


def test_single_private_row_seen_stays_high():
    from vibescan.pruebas import TableRead

    a_rows, b_rows = _rows(UA, 1, "a"), _rows(UB, 1, "b")
    finding, *_ = _judge_stub(TableRead(200, a_rows), TableRead(200, b_rows + a_rows), TableRead(200, []),
                              remaining=0)
    assert finding.rule_id == "rls-cross-user-read"


def test_truncated_read_is_never_partial():
    # 50 filas: no se sabe cuántas tiene cada uno, así que no se puede llamar "parcial".
    from vibescan.pruebas import TableRead

    a_rows = _rows(UA, 2, "a") + _rows("33333333-3333-4333-8333-333333333333", 48, "x")
    b_rows = _rows(UB, 1, "b") + [a_rows[0]]
    finding, *_ = _judge_stub(TableRead(200, a_rows), TableRead(200, b_rows), TableRead(200, []), remaining=0)
    assert finding.rule_id == "rls-cross-user-read"


EQUIPOS_IDOR = """
idor:
  - nombre: Equipo por id
    ruta: /rest/v1/equipos?select=*&id=eq.{id}
    ids_de: equipos.id
"""


def test_shared_rows_by_membership_are_partial_and_not_idor(site_netloc, tmp_path):
    fake, result = run_extras(site_netloc, tmp_path, tablas="[equipos]", extra=EQUIPOS_IDOR)
    (finding,) = [f for f in result.findings if f.check_id == "supabase-rls" and "equipos" in f.title]
    assert finding.rule_id == "rls-cross-user-partial"
    assert not [f for f in result.findings if f.check_id == "idor"]
    (ok,) = [p for p in result.passed if p.startswith("Equipo por id")]
    assert "Se saltearon 1 fila(s)" in ok
    shared = next(r["id"] for r in fake.tables["equipos"] if r["nombre"] == "equipo-compartido")
    assert not [p for p in fake.full_paths if p.startswith("/rest/v1/equipos?") and shared in p]


def test_rpc_note_does_not_claim_the_app_calls_them(scanned):
    _, result, _, _ = scanned
    (note,) = [n for n in result.snapshot.notes if "otra_funcion" in n]
    assert "usa la app" not in note and "expone la API" in note


def test_rows_without_user_ids_seen_apart_are_isolated():
    # Una tabla de salas sin columna de usuario (la membresía está en otra tabla): A y B ven salas distintas.
    from vibescan.pruebas import TableRead

    finding, notes, passed, public, _, _ = _judge_stub(
        TableRead(200, [{"id": "s1", "titulo": "sala-a"}]), TableRead(200, [{"id": "s2", "titulo": "sala-b"}]),
        TableRead(200, []), remaining=0)
    assert finding is None and not public and not notes
    assert passed and "filas distintas" in passed[0]


def test_rows_without_user_ids_seen_by_both_are_not_a_pass():
    from vibescan.pruebas import TableRead

    rows = [{"id": "s1", "titulo": "sala"}]
    finding, notes, passed, _, _, _ = _judge_stub(TableRead(200, rows), TableRead(200, rows), TableRead(200, []),
                                                  remaining=0)
    assert finding is None and not passed
    assert any("ven las mismas" in n for n in notes)


def test_rows_without_user_ids_truncated_are_not_a_pass():
    from vibescan.pruebas import TableRead

    a_rows = [{"id": f"a{i}", "titulo": "x"} for i in range(50)]
    finding, notes, passed, _, _, _ = _judge_stub(TableRead(200, a_rows), TableRead(200, [{"id": "b", "titulo": "y"}]),
                                                  TableRead(200, []), remaining=0)
    assert finding is None and not passed
    assert any("no concluyente" in n for n in notes)


ACCESO_IDOR = "idor:\n" + "".join(
    f"  - nombre: {n}\n    ruta: /rest/v1/rpc/{f}?correo={{id}}\n    ids_de: cuentas.correo\n"
    for n, f in (("Por correo", "acceso_por_correo"), ("Propio", "acceso_propio"), ("Fijo", "acceso_fijo"),
                 ("Cupo", "acceso_cupo"), ("Plan", "acceso_plan"), ("Con sesion", "acceso_con_sesion"),
                 ("Solo A", "acceso_solo_a"), ("Azar", "acceso_azar")))


def test_function_that_hides_the_id_is_compared_by_content(site_netloc, tmp_path):
    # Funciones que devuelven datos del dueño de un email sin repetir el email ni la fila.
    from vibescan.models import Severity

    _, result = run_extras(site_netloc, tmp_path, tablas="[cuentas]", extra=ACCESO_IDOR)
    idor = {f.title.split(":")[0]: f for f in result.findings if f.check_id == "idor"}
    assert set(idor) == {"Por correo", "Plan", "Con sesion"}
    # El plan está en la fila de A: confirmado, con la severidad de siempre.
    assert (idor["Plan"].rule_id, idor["Plan"].severity) == ("idor-anon", Severity.CRITICA)
    assert (idor["Con sesion"].rule_id, idor["Con sesion"].severity) == ("idor-cross-user", Severity.ALTA)
    # El lugar no está en ninguna fila de A: no se puede confirmar que sea privado, queda como posible.
    assert (idor["Por correo"].rule_id, idor["Por correo"].severity) == ("idor-posible", Severity.MEDIA)
    assert all("se comparó por contenido" in f.evidence for f in idor.values())
    inconclusive = ("Propio", "Fijo", "Cupo", "Solo A", "Azar")
    notes = result.snapshot.notes
    for name in inconclusive:
        assert any(n.startswith(name) and "no concluyente" in n for n in notes), name
    # Solo A: el control de B falla (404), así que el texto fijo "Consulta realizada" no se toma como marca.
    assert any(n.startswith("Solo A") and "control" in n for n in notes)
    assert not [p for p in result.passed if p.startswith(tuple(idor) + inconclusive)]


def test_partial_needs_rows_the_owner_also_sees():
    # B ve 1 fila de A que A no ve como suya (por ejemplo, una borrada lógicamente): es una fuga, no algo
    # compartido, aunque sea menos de lo que A tiene.
    from vibescan.pruebas import TableRead

    a_rows = _rows(UA, 2, "a")
    b_rows = _rows(UB, 1, "b") + [{"id": "a9", "user_id": UA}]
    finding, *_ = _judge_stub(TableRead(200, a_rows), TableRead(200, b_rows), TableRead(200, []), remaining=0)
    assert finding.rule_id == "rls-cross-user-read"


def test_rows_without_user_ids_compared_by_id_not_by_content():
    # Una vista con una columna que depende de quién pide: la misma sala se ve distinta para A y para B.
    from vibescan.pruebas import TableRead

    finding, notes, passed, _, _, _ = _judge_stub(
        TableRead(200, [{"id": "s1", "es_mio": True}]), TableRead(200, [{"id": "s1", "es_mio": False}]),
        TableRead(200, []), remaining=0)
    assert finding is None and not passed
    assert any("ven las mismas" in n for n in notes)


def test_rows_without_user_ids_or_id_column_are_not_a_pass():
    from vibescan.pruebas import TableRead

    finding, notes, passed, _, _, _ = _judge_stub(
        TableRead(200, [{"titulo": "sala-a"}]), TableRead(200, [{"titulo": "sala-b"}]), TableRead(200, []),
        remaining=0)
    assert finding is None and not passed
    assert any("columna id" in n for n in notes)
