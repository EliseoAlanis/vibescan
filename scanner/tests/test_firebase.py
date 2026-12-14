"""Fase 3 con Firebase: reglas de Firestore con usuarios de prueba, contra un Firebase falso en 127.0.0.1."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from fake_firebase import LOGIN, FakeFirebase
from vibescan.checks import default_checks
from vibescan.cli import main
from vibescan.engine import run_scan
from vibescan.firebase import FirebaseSession, collections_in_code, decode_doc, other_services_in_code
from vibescan.http_client import RequestLog, ScopeError, Transport
from vibescan.pruebas import PruebasError, Redactor, load_pruebas
from vibescan.report import write_reports
from vibescan.target import parse_target

COLECCIONES = ("[abierta, logueados, por_dueno, \"usuarios/{uid}/notas\", \"usuarios_mal/{uid}/notas\", "
               "\"usuarios_get/{uid}/notas\", planes, cuentas, vacia]")


def write_config(tmp_path: Path, fake: FakeFirebase, *, colecciones: str = COLECCIONES, extra: str = "",
                 env_text: str | None = None) -> Path:
    (tmp_path / ".env.local").write_text(env_text if env_text is not None else fake.env_file_text(), encoding="utf-8")
    cfg = tmp_path / "vibescan-pruebas.yaml"
    cfg.write_text(
        "backend: firebase\n"
        "env_file: .env.local\n"
        "proyecto: env:VITE_FIREBASE_PROJECT_ID\n"
        "clave_publica: env:VITE_FIREBASE_API_KEY\n"
        "auth: env:FIREBASE_EMULADOR\n"
        "api: env:FIREBASE_EMULADOR\n"
        "usuarios:\n"
        "  a: {email: env:PRUEBA_A_EMAIL, password: env:PRUEBA_A_PASSWORD}\n"
        "  b: {email: env:PRUEBA_B_EMAIL, password: env:PRUEBA_B_PASSWORD}\n"
        f"colecciones: {colecciones}\n" + extra,
        encoding="utf-8",
    )
    return cfg


def run_pruebas(site_netloc: str, cfg: Path, out: Path, max_requests: int = 80):
    config = load_pruebas(cfg)
    redactor = Redactor()
    log = RequestLog(out / "requests.jsonl")
    log.redactor = redactor
    session = FirebaseSession(config, Transport(rps=500, log=log, max_requests=max_requests), redactor)
    result = run_scan(parse_target(site_netloc), Transport(rps=500, log=log), pruebas=session)
    paths = write_reports(result, out)
    return result, paths, log


@pytest.fixture()
def fake():
    server = FakeFirebase()
    yield server
    server.close()


@pytest.fixture()
def scanned(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake)
    result, paths, log = run_pruebas(site_netloc, cfg, tmp_path / "out")
    return fake, result, paths, log


def by_rule(result, rule_id: str):
    return [f for f in result.findings if f.rule_id == rule_id]


def titles(findings) -> list[str]:
    return sorted(f.title.split(":")[0] for f in findings)


# --- detección -----------------------------------------------------------------------------------------


def test_detects_planted_rules(scanned):
    _, result, _, _ = scanned
    assert titles(by_rule(result, "firestore-anon-read")) == ["Colección abierta"]
    assert titles(by_rule(result, "firestore-cross-user-read")) == [
        "Colección logueados", "Colección usuarios_get/{uid}/notas", "Colección usuarios_mal/{uid}/notas"]
    assert titles(by_rule(result, "firestore-anon-secret-fields")) == ["Colección cuentas"]
    (public,) = by_rule(result, "firestore-public-collection")
    assert "planes" in public.explanation and "cuentas" not in public.explanation
    assert all(f.check_id == "firebase-rules" for f in result.findings if f.rule_id.startswith("firestore"))


def test_severities_and_owner_field(scanned):
    _, result, _, _ = scanned
    (anon,) = by_rule(result, "firestore-anon-read")
    (secret,) = by_rule(result, "firestore-anon-secret-fields")
    cross = by_rule(result, "firestore-cross-user-read")
    assert anon.severity.name == "CRITICA" and secret.severity.name == "CRITICA"
    assert all(f.severity.name == "ALTA" for f in cross)
    assert "userId" in anon.evidence and "resource.data.userId == request.auth.uid" in anon.fix
    assert "passwordHash" in secret.evidence
    get_only = next(f for f in cross if "usuarios_get" in f.title)
    assert "por id" in get_only.evidence
    path_owned = next(f for f in cross if "usuarios_mal" in f.title)
    assert "la ruta del documento" in path_owned.evidence


def test_negative_controls_and_inconclusive(scanned):
    _, result, _, _ = scanned
    assert any(p.startswith("Ruta usuarios/{uid}/notas: cada usuario") for p in result.passed)
    notes = " ".join(result.snapshot.notes)
    # Reglas por dueño: nadie lista la colección. No es "bien": es no concluyente.
    assert "Colección por_dueno: no concluyente" in notes and "no son filtros" in notes
    assert not any("por_dueno" in p for p in result.passed)
    assert "Colección vacia: no concluyente" in notes
    assert not any(t in f.title for f in result.findings for t in ("por_dueno", "usuarios/{uid}", "vacia"))


def test_declared_document_makes_owner_rules_conclusive(fake, site_netloc, tmp_path):
    doc = fake.doc_of("por_dueno", "a")
    cfg = write_config(tmp_path, fake, extra=f"documentos: [{doc}]\n")
    result, paths, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert any(p.startswith("Documento de por_dueno/{id}: el usuario B") for p in result.passed)
    assert "Colección por_dueno: no concluyente" not in " ".join(result.snapshot.notes)
    texts = "".join(Path(p).read_text(encoding="utf-8") for p in paths.values())
    assert doc.rsplit("/", 1)[-1] not in texts


def test_declared_document_of_open_collection_is_reported_by_id(fake, site_netloc, tmp_path):
    doc = fake.doc_of("abierta", "a")
    cfg = write_config(tmp_path, fake, colecciones="[planes]", extra=f"documentos: [{doc}]\n")
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    (anon,) = by_rule(result, "firestore-anon-read")
    assert "Por id" in anon.evidence and anon.locations[0].endswith("/documents/abierta/{id}")


def test_declared_document_does_not_duplicate_a_collection_finding(fake, site_netloc, tmp_path):
    doc = fake.doc_of("logueados", "a")
    cfg = write_config(tmp_path, fake, colecciones="[logueados]", extra=f"documentos: [{doc}]\n")
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    (cross,) = by_rule(result, "firestore-cross-user-read")
    assert "Por id: el usuario B leyó" in cross.evidence


def test_paging_finds_users_after_50_documents(site_netloc, tmp_path):
    server = FakeFirebase(third_party_docs=60)
    try:
        cfg = write_config(tmp_path, server, colecciones="[logueados]")
        result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    finally:
        server.close()
    assert titles(by_rule(result, "firestore-cross-user-read")) == ["Colección logueados"]


# --- solo lectura, alcance y secretos -------------------------------------------------------------------


def test_only_logins_are_post_and_reads_stay_under_documents(scanned):
    fake, result, _, _ = scanned
    posts = [p for m, p in fake.requests if m == "POST"]
    assert posts == [LOGIN, LOGIN]
    prefix = f"/v1/projects/{fake.project}/databases/(default)/documents/"
    assert all(p.startswith(prefix) and ":" not in p for m, p in fake.requests if m == "GET")
    assert fake.owner_bearer_seen == 0
    assert result.pruebas and result.pruebas["pedidos"] == len(fake.requests)
    assert result.pruebas["backend"] == "firebase" and result.pruebas["logins"] == 2


def test_no_secret_uid_or_document_id_reaches_any_artifact(scanned):
    fake, result, paths, log = scanned
    texts = {name: Path(p).read_text(encoding="utf-8") for name, p in paths.items()}
    texts["requests.jsonl"] = Path(log.path).read_text(encoding="utf-8")
    assert len(fake.tokens) == 2
    for name, text in texts.items():
        for value in fake.secret_values():
            assert value not in text, f"un secreto, uid o id de documento aparece en {name}"
    # El log muestra las plantillas, no los ids.
    urls = [json.loads(line)["url"] for line in texts["requests.jsonl"].splitlines()]
    assert any(u.endswith("/documents/usuarios/{uid}/notas") for u in urls)
    assert any(u.endswith("/documents/usuarios_get/{uid}/notas/{id}") for u in urls)


def test_scope_text_is_about_firestore(scanned):
    _, _, paths, _ = scanned
    data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    alcance = " ".join(data["alcance"])
    assert "Firestore" in alcance and "Colecciones leídas" in alcance and "RPC" not in alcance


def test_transport_refuses_other_firebase_posts():
    transport = Transport(rps=100)
    base = "http://127.0.0.1:9/identitytoolkit.googleapis.com/v1/"
    for url in (base + "accounts:signUp", base + "accounts:update", base + "accounts:delete",
                base + "accounts:sendOobCode", base + "accounts:signInWithPassword?key=x",
                base + "accounts:signInWithPassword?x=1", "http://127.0.0.1:9/v1/accounts:signInWithPassword"):
        with pytest.raises(ScopeError):
            transport._post_login(url, {})
    assert transport.count == 0


def test_owner_token_is_never_sent(fake, tmp_path):
    session = FirebaseSession(load_pruebas(write_config(tmp_path, fake)), Transport(rps=100), Redactor())
    session.ensure_login()
    session.users["B"].token = "owner"
    assert session.read("abierta", session.users["B"]).status is None
    assert fake.owner_bearer_seen == 0


def test_paths_with_colon_or_dots_are_not_requested(fake, tmp_path):
    session = FirebaseSession(load_pruebas(write_config(tmp_path, fake)), Transport(rps=100), Redactor())
    for bad in ("abierta:runQuery", "../otro", "abierta/x:batchGet"):
        assert session.read(bad, session.anon).status is None
    assert fake.requests == []


def test_wrong_password_skips_with_a_note(fake, site_netloc, tmp_path):
    env = fake.env_file_text().replace(fake.user("a")[1]["password"], "otra-clave-larga-123")
    cfg = write_config(tmp_path, fake, env_text=env)
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert not [f for f in result.findings if f.check_id == "firebase-rules"]
    assert any("No se pudo iniciar sesión como usuario A (HTTP 400)" in n for n in result.snapshot.notes)
    assert [m for m, _ in fake.requests] == ["POST", "POST"]


def test_budget_exhaustion_is_noted(fake, site_netloc, tmp_path):
    result, _, _ = run_pruebas(site_netloc, write_config(tmp_path, fake), tmp_path / "out", max_requests=12)
    assert any("el tope de pedidos dejó colecciones sin revisar" in n for n in result.snapshot.notes)
    assert len(fake.requests) <= 12


def test_firebase_registers_only_its_check():
    ids = [c.id for c in default_checks(con_pruebas=True, backend="firebase")]
    assert ids[-1] == "firebase-rules" and "supabase-rls" not in ids and "idor" not in ids


def test_cli_runs_firebase_against_lab(fake, site_netloc, tmp_path, capsys):
    out = tmp_path / "out"
    code = main(["scan", site_netloc, "--pruebas", str(write_config(tmp_path, fake)), "--out", str(out),
                 "--rps", "50", "--max-requests-pruebas", "80"])
    assert code == 0
    printed = capsys.readouterr().out
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {"firestore-anon-read", "firestore-cross-user-read"} <= {f["rule_id"] for f in data["findings"]}
    for value in fake.secret_values():
        assert value not in printed


# --- config ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda t: t.replace("api: env:FIREBASE_EMULADOR", "api: https://firestore.googleapis.com"), "emuladores locales"),
        (lambda t: t.replace("auth: env:FIREBASE_EMULADOR", "auth: https://identitytoolkit.googleapis.com"),
         "emuladores locales"),
        (lambda t: t.replace("clave_publica: env:VITE_FIREBASE_API_KEY", "clave_publica: '{\"private_key\": \"x\"}'"),
         "service account"),
        (lambda t: t.replace("clave_publica: env:VITE_FIREBASE_API_KEY", "clave_publica: ./cuenta-de-servicio.json"),
         "service account"),
        (lambda t: t + "credenciales: env:GOOGLE_APPLICATION_CREDENTIALS\n", "service account"),
        (lambda t: t.replace("a: {email: env:PRUEBA_A_EMAIL, password: env:PRUEBA_A_PASSWORD}", "a: {token: env:X}"),
         "modo token"),
        (lambda t: t + "idor: []\n", "documentos"),
        (lambda t: t.replace("proyecto: env:VITE_FIREBASE_PROJECT_ID", "proyecto: Mi_Proyecto"), "proyecto"),
        (lambda t: t.replace("\"usuarios/{uid}/notas\"", "\"{uid}/notas\""), "{uid}"),
        (lambda t: t.replace("planes,", "\"planes:runQuery\","), "ruta de Firestore"),
        (lambda t: t + "documentos: [abierta]\n", "coleccion/id"),
        (lambda t: t.replace("password: env:PRUEBA_A_PASSWORD", "password: literal-de-mas-de-12"), "variable"),
    ],
)
def test_config_validation(fake, tmp_path, mutate, message):
    cfg = write_config(tmp_path, fake)
    cfg.write_text(mutate(cfg.read_text(encoding="utf-8")), encoding="utf-8")
    with pytest.raises(PruebasError) as exc:
        load_pruebas(cfg)
    assert message in str(exc.value)
    assert fake.api_key not in str(exc.value)


def test_non_demo_project_gets_a_note(fake, site_netloc, tmp_path):
    env = fake.env_file_text().replace(f"VITE_FIREBASE_PROJECT_ID={fake.project}", "VITE_FIREBASE_PROJECT_ID=mi-app-123")
    cfg = write_config(tmp_path, fake, colecciones="[planes]", env_text=env)
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert any("no empieza con demo-" in n for n in result.snapshot.notes)


def test_cli_rejects_cloud_firestore_before_any_request(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake)
    cfg.write_text(cfg.read_text(encoding="utf-8").replace("api: env:FIREBASE_EMULADOR",
                                                           "api: https://firestore.googleapis.com"), encoding="utf-8")
    code = main(["scan", site_netloc, "--pruebas", str(cfg), "--out", str(tmp_path / "out")])
    assert code == 2 and fake.requests == [] and not (tmp_path / "out").exists()


# --- utilidades ------------------------------------------------------------------------------------------


def test_decode_doc_reads_typed_values_and_path():
    row = decode_doc({"name": "projects/p/databases/(default)/documents/usuarios/U1/notas/N1", "fields": {
        "userId": {"stringValue": "U1"}, "n": {"integerValue": "3"},
        "tags": {"arrayValue": {"values": [{"stringValue": "x"}]}},
        "meta": {"mapValue": {"fields": {"creador": {"stringValue": "U2"}}}},
        "ref": {"referenceValue": "projects/p/databases/(default)/documents/usuarios/U3"}}})
    assert row["userId"] == "U1" and row["n"] == "3" and row["tags"] == ["x"]
    assert row["meta"] == {"creador": "U2"} and row["ref"] == ["usuarios", "U3"]
    assert row["__ruta__"] == ["usuarios", "U1", "notas", "N1"]


def test_collections_in_code_and_other_services():
    code = ['const q = collection(db, "notas"); doc(db, \'perfiles\', id); firestore.collection("viejas");',
            'Ve(t,"click"); x.from("tabla").select()']
    assert collections_in_code(code) == ["notas", "perfiles", "viejas"]
    assert other_services_in_code(['databaseURL:"https://demo-x-default-rtdb.firebaseio.com"']) == ["Realtime Database"]


# --- casos de la revisión independiente ----------------------------------------------------------------


def test_user_path_with_server_error_for_b_is_not_a_pass(fake, site_netloc, tmp_path):
    fake.faults.append(("usuarios/", fake.user("b")[1]["uid"], 500))  # B recibe 500 en todo usuarios/
    cfg = write_config(tmp_path, fake, colecciones='["usuarios/{uid}/notas"]')
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert not any(p.startswith("Ruta usuarios") for p in result.passed)
    assert any("Ruta usuarios/{uid}/notas: no concluyente" in n and "HTTP 500" in n for n in result.snapshot.notes)


def test_skipped_get_by_id_is_not_a_pass(fake, site_netloc, tmp_path):
    # 7 pedidos: 2 logins + 5 listados. No queda ninguno para leer por id.
    cfg = write_config(tmp_path, fake, colecciones='["usuarios/{uid}/notas"]')
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out", max_requests=7)
    assert not any(p.startswith("Ruta usuarios") for p in result.passed)
    assert any("lectura por id quedó sin probar" in n for n in result.snapshot.notes)


def test_declared_document_with_server_error_is_not_a_pass(fake, site_netloc, tmp_path):
    doc = fake.doc_of("por_dueno", "a")
    fake.faults.append((doc, fake.user("b")[1]["uid"], 500))  # B recibe 500, no un 403
    cfg = write_config(tmp_path, fake, colecciones="[planes]", extra=f"documentos: [{doc}]\n")
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert not any(p.startswith("Documento de por_dueno") for p in result.passed)
    assert any("Documento de por_dueno/{id}: no concluyente" in n for n in result.snapshot.notes)


def test_open_collection_with_only_third_party_docs_is_noted(site_netloc, tmp_path):
    server = FakeFirebase(third_party_open=160)  # más de 3 páginas de 50
    try:
        cfg = write_config(tmp_path, server, colecciones="[terceros]")
        result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out", max_requests=200)
    finally:
        server.close()
    assert any("Colección terceros: no concluyente" in n and "crítica" in n for n in result.snapshot.notes)
    assert not any("terceros" in p for p in result.passed)


def test_open_collection_with_owner_like_fields_is_noted(site_netloc, tmp_path):
    server = FakeFirebase(third_party_open=3)
    try:
        cfg = write_config(tmp_path, server, colecciones="[terceros]")
        result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    finally:
        server.close()
    assert any("Colección terceros: sin sesión se leen documentos con campos que parecen guardar un dueño (userId)"
               in n for n in result.snapshot.notes)


def test_declared_public_collection_never_gets_an_isolation_pass(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake, colecciones='[abierta, logueados, "usuarios_mal/{uid}/notas"]',
                       extra='publicas: [abierta, logueados, "usuarios_mal/{uid}/notas"]\n')
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert not [f for f in result.findings if f.rule_id in ("firestore-anon-read", "firestore-cross-user-read")]
    (public,) = by_rule(result, "firestore-public-collection")
    assert "abierta" in public.explanation
    # logueados y la ruta {uid}: sin sesión dan 403, así que no van en "se pueden leer sin cuenta".
    assert "logueados" not in public.explanation and "usuarios_mal" not in public.explanation
    notes = result.snapshot.notes
    assert any("Colección logueados (marcada como pública): sin sesión no se lee" in n for n in notes)
    assert any("Colección usuarios_mal/{uid}/notas (marcada como pública)" in n for n in notes)
    assert not any(x in p for p in result.passed for x in ("abierta", "logueados", "usuarios_mal"))


def test_intermediate_ids_never_reach_artifacts(fake, site_netloc, tmp_path):
    doc = next(p for p in fake.docs if p.startswith("proyectos/"))
    cfg = write_config(tmp_path, fake, colecciones=f"[planes, proyectos/{fake.project_id}/tareas]",
                       extra=f"documentos: [{doc}]\n")
    out = tmp_path / "out"
    code = main(["scan", site_netloc, "--pruebas", str(cfg), "--out", str(out), "--rps", "50"])
    assert code == 0
    texts = {p.name: p.read_text(encoding="utf-8") for p in out.iterdir() if p.is_file()}
    for name, text in texts.items():
        assert fake.project_id not in text, f"un id intermedio aparece en {name}"
    data = json.loads(texts["findings.json"])
    assert any(p.startswith("Documento de proyectos/{id}/tareas/{id}: el usuario B") for p in data["passed"])
    assert "proyectos/{id}/tareas" in texts["requests.jsonl"]


def test_fix_matches_how_the_owner_is_stored(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake, colecciones="[miembros, por_correo]")
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    cross = {f.title.split(":")[0]: f for f in by_rule(result, "firestore-cross-user-read")}
    assert "request.auth.uid in resource.data.miembros" in cross["Colección miembros"].fix
    assert "resource.data.autorEmail == request.auth.token.email" in cross["Colección por_correo"].fix


def test_firebase_login_is_refused_for_non_local_hosts():
    transport = Transport(rps=100)
    with pytest.raises(ScopeError):
        transport._post_login("https://identitytoolkit.googleapis.com/identitytoolkit.googleapis.com/v1/"
                              "accounts:signInWithPassword", {})
    assert transport.count == 0


def test_error_text_uses_the_template_even_when_long():
    from vibescan.http_client import _safe_error
    real = "/v1/projects/demo-x/databases/(default)/documents/" + "c" * 150 + "/IDSECRETO1234567890/notas"
    err = _safe_error(OSError(f"Max retries exceeded with url: {real}"), "http://127.0.0.1:9" + real,
                      "/v1/projects/demo-x/databases/(default)/documents/col/{id}/notas")
    assert "IDSECRETO" not in err and "{id}" in err


def test_malformed_server_data_does_not_break_decoding():
    assert decode_doc({"name": "projects/p/databases/(default)/documents/x/y",
                       "fields": {"m": {"mapValue": {"fields": ["no", "dict"]}}, "a": {"arrayValue": {"values": 3}}}}
                      ) == {"m": {}, "a": [], "__ruta__": ["x", "y"]}


def test_get_by_id_skipped_for_odd_ids_is_not_a_pass(fake, site_netloc, tmp_path):
    cfg = write_config(tmp_path, fake, colecciones='["usuarios_punto/{uid}/notas"]')
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert not any(p.startswith("Ruta usuarios_punto") for p in result.passed)
    assert any("lectura por id quedó sin probar (el id del documento tiene caracteres" in n
               for n in result.snapshot.notes)
    assert not any("nota.de." in path for _, path in fake.requests)


def test_user_path_with_server_error_for_a_on_b_is_not_a_pass(fake, site_netloc, tmp_path):
    uid_a, uid_b = fake.user("a")[1]["uid"], fake.user("b")[1]["uid"]
    fake.faults.append((f"usuarios/{uid_b}/", uid_a, 500))  # solo A en la ruta de B
    cfg = write_config(tmp_path, fake, colecciones='["usuarios/{uid}/notas"]')
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out")
    assert not any(p.startswith("Ruta usuarios/") for p in result.passed)
    assert any("A en la ruta de B respondió HTTP 500" in n for n in result.snapshot.notes)


def test_documents_skipped_by_budget_are_noted(fake, site_netloc, tmp_path):
    doc = fake.doc_of("por_dueno", "a")
    cfg = write_config(tmp_path, fake, colecciones="[planes]", extra=f"documentos: [{doc}]\n")
    result, _, _ = run_pruebas(site_netloc, cfg, tmp_path / "out", max_requests=4)  # 2 logins y 2 lecturas
    assert not any(p.startswith("Documento de") for p in result.passed)
    assert any("1 documento(s) de 'documentos' sin probar" in n for n in result.snapshot.notes)


def test_failed_login_scope_text_is_about_firestore():
    from vibescan.report import pruebas_limits
    (text,) = pruebas_limits({"backend": "firebase", "api": "http://127.0.0.1:8085", "usuarios": [], "logins": 1})
    assert "reglas de Firestore" in text and "RLS" not in text
