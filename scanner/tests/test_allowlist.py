"""Allowlist (targets.yaml): el alcance lo aplica el código. Ningún test hace pedidos de red reales."""
from __future__ import annotations

import re
from datetime import date
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
import yaml
from requests.structures import CaseInsensitiveDict

from vibescan.allowlist import (
    ACTIVO,
    BUILTIN_LAB,
    DEFAULT_TARGETS,
    PASIVO,
    AllowlistError,
    Permission,
    ScopeDenied,
    Verification,
    authorize,
    load_allowlist,
)
from vibescan.checks import default_checks
from vibescan.checks.base import Check
from vibescan.checks.tls import TlsCheck
from vibescan.cli import _apply_limits, main
from vibescan.engine import run_scan, select_checks
from vibescan.http_client import FetchResult, TlsInfo, Transport
from vibescan.target import parse_target
from vibescan.verify import generate_token, make_verifier

TODAY = date(2026, 12, 5)
SITE = "sitio.example.test"  # .test es reservado: nunca resuelve a un sitio real


def entry(host=SITE, categoria="sitio-de-prueba", chequeos="pasivo", limites=None, **auth):
    data = {
        "fuente": f"https://{host}/condiciones (leído 2026-12-05)",
        "autorizado_por": "Dueño de prueba",
        "fecha": "2026-01-01",
        "alcance": "Solo chequeos pasivos",
        "vencimiento": "2027-06-01",
        "evidencia": "lab/README.md",
    }
    data.update(auth)
    out = {"host": host, "categoria": categoria, "chequeos": chequeos, "autorizacion": data}
    if limites is not None:
        out["limites"] = limites
    return out


def write_targets(tmp_path, entries, name="targets.yaml"):
    path = tmp_path / name
    path.write_text(yaml.safe_dump({"version": 1, "objetivos": entries}, allow_unicode=True, sort_keys=False),
                    encoding="utf-8")
    return path


class FakeTransport(Transport):
    """Transport sin red: responde páginas en memoria y cuenta los pedidos."""

    def __init__(self, pages=None, **kw):
        super().__init__(rps=1000, **kw)
        self.pages = pages or {}
        self.urls: list[str] = []

    def _fetch(self, url, max_bytes=None):
        self._consume()
        self.urls.append(url)
        status, body = self.pages.get(urlsplit(url).path or "/", (200, b"<html><body>hola</body></html>"))
        self.log.record(method="GET", url=url, status=status)
        return FetchResult(url=url, status=status, headers=CaseInsensitiveDict({"Content-Type": "text/html"}), body=body)

    def _tls_handshake(self, host, port):  # pragma: no cover - ningún test lo usa
        raise AssertionError("no se esperaba un handshake TLS")


class Recorder(Check):
    def __init__(self, check_id, mode):
        self.id = check_id
        self.mode = mode
        self.ran = False

    def run(self, ctx):
        self.ran = True
        return []


class NoModeCheck(Check):
    id = "sin-modo"

    def run(self, ctx):  # pragma: no cover - nunca debería correr
        raise AssertionError("un chequeo sin modo no debería correr")


# --- 1. host no listado --------------------------------------------------------------

@pytest.mark.parametrize("host", ["otro.example.test", f"www.{SITE}", f"{SITE}.evil.test", "example.test"])
def test_unlisted_host_is_rejected(tmp_path, host):
    path = write_targets(tmp_path, [entry()])
    with pytest.raises(ScopeDenied, match="no está en targets.yaml"):
        authorize(parse_target(host), path=path, today=TODAY)


def test_cli_refuses_unlisted_host_before_any_request(tmp_path, capsys):
    path = write_targets(tmp_path, [entry()])
    out = tmp_path / "out"
    assert main(["scan", "otro.example.test", "--targets", str(path), "--out", str(out)]) == 2
    assert not out.exists()
    assert "No autorizado" in capsys.readouterr().err


def test_cli_refuses_remote_host_without_allowlist(tmp_path):
    out = tmp_path / "out"
    assert main(["scan", SITE, "--targets", str(tmp_path / "no-existe.yaml"), "--out", str(out)]) == 2
    assert not out.exists()


def test_cli_rejects_high_rps_on_listed_remote_host(tmp_path):
    # test_scope cubre un host no listado; este cubre el tope de --rps en un host que sí está.
    path = write_targets(tmp_path, [entry()])
    out = tmp_path / "out"
    assert main(["scan", SITE, "--targets", str(path), "--rps", "50", "--out", str(out)]) == 2
    assert not out.exists()


def test_engine_without_permission_goes_through_allowlist():
    transport = FakeTransport()
    with pytest.raises(ScopeDenied):
        run_scan(parse_target("otro.example.test"), transport)
    assert transport.count == 0


def test_engine_rejects_permission_for_another_host():
    lab = authorize(parse_target("localhost:1"))
    forged = Permission("otro.example.test", BUILTIN_LAB, BUILTIN_LAB.modes)
    for perm in (lab, forged):
        transport = FakeTransport()
        with pytest.raises(ScopeDenied):
            run_scan(parse_target("otro.example.test"), transport, permission=perm)
        assert transport.count == 0


# --- 2. autorización vencida ----------------------------------------------------------

def test_expired_authorization_is_rejected(tmp_path):
    path = write_targets(tmp_path, [entry(vencimiento="2026-12-04")])
    with pytest.raises(ScopeDenied, match="venció el 2026-12-04"):
        authorize(parse_target(SITE), path=path, today=TODAY)


def test_authorization_is_valid_through_expiry_day_and_not_before_start(tmp_path):
    ok = write_targets(tmp_path, [entry(vencimiento="2026-12-05")], "ok.yaml")
    assert authorize(parse_target(SITE), path=ok, today=TODAY).modes == {PASIVO}
    future = write_targets(tmp_path, [entry(fecha="2026-12-06")], "future.yaml")
    with pytest.raises(ScopeDenied, match="rige recién"):
        authorize(parse_target(SITE), path=future, today=TODAY)


def test_cli_refuses_expired_authorization(tmp_path):
    path = write_targets(tmp_path, [entry(vencimiento="2020-01-01")])
    out = tmp_path / "out"
    assert main(["scan", SITE, "--targets", str(path), "--out", str(out)]) == 2
    assert not out.exists()


# --- 3. chequeo activo bloqueado en sitio-de-prueba ----------------------------------

def test_active_check_is_blocked_on_test_site(tmp_path):
    target = parse_target(SITE)
    perm = authorize(target, path=write_targets(tmp_path, [entry()]), today=TODAY)
    assert perm.modes == {PASIVO}
    passive, active = Recorder("dummy-pasivo", PASIVO), Recorder("dummy-activo", ACTIVO)
    result = run_scan(target, FakeTransport(), checks=[passive, active, NoModeCheck()], permission=perm)
    assert passive.ran and not active.ran
    assert any("dummy-activo" in s and "solo permite chequeos pasivo" in s for s in result.skipped_checks)
    assert any("sin-modo" in s for s in result.skipped_checks)


def test_test_site_cannot_declare_active_without_owner_permission(tmp_path):
    path = write_targets(tmp_path, [entry(chequeos="activo")])
    with pytest.raises(AllowlistError, match="solo admite chequeos pasivos"):
        load_allowlist(path)


POLICY = {"permiso_activo": "https://sitio.example.test/scan-policy", "permiso_activo_revisado": "2026-12-01"}


def test_test_site_with_documented_owner_permission_allows_active(tmp_path):
    path = write_targets(tmp_path, [entry(chequeos="activo", **POLICY)])
    perm = authorize(parse_target(SITE), path=path, today=TODAY)
    assert perm.modes == {PASIVO, ACTIVO}
    # Con los topes de sitio-de-prueba y sin usuarios de prueba (Fase 3).
    assert perm.entry.limits() == {"max_rps": 1.0, "max_pedidos": 30}
    assert not perm.allows_pruebas


@pytest.mark.parametrize("permiso", [
    "El dueño lo permite en su página de condiciones",  # texto libre
    "http://sitio.example.test/scan-policy",  # sin https
    "https://",  # sin host
])
def test_permiso_activo_tiene_que_ser_url_https(tmp_path, permiso):
    path = write_targets(tmp_path, [entry(chequeos="activo", permiso_activo=permiso,
                                          permiso_activo_revisado="2026-12-01")])
    with pytest.raises(AllowlistError, match="URL https"):
        load_allowlist(path)


def test_permiso_activo_necesita_fecha_de_revision(tmp_path):
    path = write_targets(tmp_path, [entry(chequeos="activo", permiso_activo=POLICY["permiso_activo"])])
    with pytest.raises(AllowlistError, match="permiso_activo_revisado"):
        load_allowlist(path)


def test_permiso_activo_revisado_sin_permiso_se_rechaza(tmp_path):
    path = write_targets(tmp_path, [entry(permiso_activo_revisado="2026-12-01")])
    with pytest.raises(AllowlistError, match="va junto con permiso_activo"):
        load_allowlist(path)


def test_permiso_activo_revisado_futuro_se_rechaza(tmp_path):
    path = write_targets(tmp_path, [entry(chequeos="activo", permiso_activo=POLICY["permiso_activo"],
                                          permiso_activo_revisado="2099-01-01")])
    with pytest.raises(ScopeDenied, match="fecha futura"):
        authorize(parse_target(SITE), path=path, today=TODAY)


def test_permiso_activo_no_aplica_fuera_de_sitio_de_prueba(tmp_path):
    path = write_targets(tmp_path, [entry(categoria="autorizado", **POLICY)])
    with pytest.raises(AllowlistError, match="solo aplica a sitio-de-prueba"):
        load_allowlist(path)


def test_pruebas_solo_en_lab_o_autorizado():
    assert authorize(parse_target("localhost:3000")).allows_pruebas


def test_undeclared_mode_counts_as_active(tmp_path):
    assert NoModeCheck().mode == ACTIVO
    perm = authorize(parse_target(SITE), path=write_targets(tmp_path, [entry()]), today=TODAY)
    selected, skipped = select_checks([NoModeCheck()], perm)
    assert selected == [] and len(skipped) == 1


def test_phase1_checks_declare_passive():
    assert all(check.mode == PASIVO for check in default_checks())


class SinRed(FakeTransport):
    """FakeTransport que además registra, sin red, el login y el handshake."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.posts: list[str] = []
        self.handshakes: list[str] = []

    def _post_login(self, url, payload, headers=None):
        self.posts.append(url)
        return FetchResult(url=url, status=400)

    def _tls_handshake(self, host, port):
        self.handshakes.append(f"{host}:{port}")
        return TlsInfo(version="TLSv1.3", cert={"notAfter": "Jan  1 00:00:00 2099 GMT"})


class Curioso(Check):
    """Hace lo que un visitante normal no hace (pedir /.env, loguearse): eso es de un ACTIVO."""

    def __init__(self, mode, accion=lambda client: client.get("/.env")):
        self.id, self.mode, self.accion = f"curioso-{mode}", mode, accion

    def run(self, ctx):
        ctx.add_pass(f"{self.id} corrió")
        ctx.add_note(f"aviso de {self.id}")
        self.accion(ctx.client)
        return []


def _sitio_pasivo(tmp_path):
    target = parse_target(SITE)  # https
    return target, authorize(target, path=write_targets(tmp_path, [entry()]), today=TODAY)


def test_passive_check_cannot_request_paths_or_login(tmp_path):
    target, perm = _sitio_pasivo(tmp_path)
    tr = SinRed()
    login = lambda client: client.login("/auth/v1/token?grant_type=password", {})  # noqa: E731
    r = run_scan(target, tr, checks=[Curioso(PASIVO), Curioso(PASIVO, login)], permission=perm)
    assert tr.urls == [f"https://{SITE}/"] and tr.posts == []  # solo la página principal del snapshot
    assert len(r.errors) == 2 and all("AttributeError" in e for e in r.errors)
    # el contexto de los pasivos comparte "lo que está bien" y los avisos con el del engine
    assert "curioso-pasivo corrió" in r.passed and "aviso de curioso-pasivo" in r.snapshot.notes


def test_active_check_keeps_full_client():
    target = parse_target("localhost:1")
    tr = SinRed()
    r = run_scan(target, tr, checks=[Curioso(ACTIVO)], permission=authorize(target))
    assert tr.urls == ["http://localhost:1/", "http://localhost:1/.env"] and r.errors == []


def test_passive_tls_handshake_goes_through_engine(tmp_path):
    target, perm = _sitio_pasivo(tmp_path)
    tr = SinRed()
    r = run_scan(target, tr, checks=[TlsCheck()], permission=perm)
    assert r.errors == [] and tr.handshakes == [f"{SITE}:443"]
    assert any("TLSv1.3" in p for p in r.passed)


# --- 4. localhost permitido -----------------------------------------------------------

@pytest.mark.parametrize("raw", ["localhost:3000", "127.0.0.1:8080", "[::1]:5000", "localhost"])
def test_localhost_is_always_allowed_as_lab(tmp_path, raw):
    perm = authorize(parse_target(raw), path=tmp_path / "no-existe.yaml", today=TODAY)
    assert perm.entry.categoria == "lab"
    assert perm.modes == {PASIVO, ACTIVO}


@pytest.mark.parametrize("host", ["localhost.evil.test", "127.0.0.1.evil.test"])
def test_lookalike_local_hosts_are_not_lab(tmp_path, host):
    with pytest.raises(ScopeDenied):
        authorize(parse_target(host), path=write_targets(tmp_path, []), today=TODAY)


# --- validación de targets.yaml -----------------------------------------------------

@pytest.mark.parametrize("bad,match", [
    (entry(host="miapp.example.test", categoria="lab", vencimiento=None, evidencia=None), "solo para localhost"),
    (entry(categoria="otra"), "categoria inválida"),
    (entry(chequeos="agresivo"), "chequeos inválido"),
    (entry(vencimiento=None), "falta autorizacion.vencimiento"),
    (entry(evidencia=None), "falta autorizacion.evidencia"),
    (entry(host="sitio.example.test:8080"), "sin esquema ni puerto"),
    (entry(host="https://sitio.example.test"), "sin esquema ni puerto"),
    (entry(host="127.0.0.1"), "van como 'lab'"),
    ({**entry(), "extra": 1}, "campos desconocidos"),
    (entry(vencimeinto="2027-01-01"), "campos desconocidos"),
    (entry(fecha="mañana"), "fecha inválida"),
    (entry(limites={"max_rps": 0}), "mayor a 0"),
])
def test_invalid_entries_are_rejected(tmp_path, bad, match):
    with pytest.raises(AllowlistError, match=match):
        load_allowlist(write_targets(tmp_path, [bad]))


def test_duplicate_and_malformed_files_are_rejected(tmp_path):
    with pytest.raises(AllowlistError, match="más de una vez"):
        load_allowlist(write_targets(tmp_path, [entry(), entry()]))
    broken = tmp_path / "broken.yaml"
    broken.write_text("objetivos: [\n", encoding="utf-8")
    with pytest.raises(AllowlistError, match="YAML"):
        load_allowlist(broken)
    with pytest.raises(AllowlistError, match="lista 'objetivos'"):
        load_allowlist(write_targets(tmp_path, None))


def test_unquoted_yaml_dates_are_accepted(tmp_path):
    path = tmp_path / "targets.yaml"
    path.write_text(
        "objetivos:\n"
        f"  - host: {SITE}\n    categoria: sitio-de-prueba\n    chequeos: pasivo\n"
        "    autorizacion:\n      fuente: x\n      autorizado_por: y\n      fecha: 2026-01-01\n"
        "      alcance: z\n      vencimiento: 2027-01-01\n      evidencia: lab/README.md\n",
        encoding="utf-8",
    )
    (e,) = load_allowlist(path)
    assert e.autorizacion.vencimiento == date(2027, 1, 1)


def test_repo_targets_yaml_is_valid():
    entries = load_allowlist(DEFAULT_TARGETS)
    assert any(e.host == "localhost" and e.categoria == "lab" for e in entries)


# --- límites de pedidos ---------------------------------------------------------------

def test_test_site_limits_cap_rate_and_requests(tmp_path):
    (default,) = load_allowlist(write_targets(tmp_path, [entry()], "a.yaml"))
    rps, max_req, notes = _apply_limits(SimpleNamespace(rps=5.0, max_requests=60), default)
    assert (rps, max_req) == (1.0, 30) and len(notes) == 2
    (custom,) = load_allowlist(write_targets(tmp_path, [entry(limites={"max_rps": 0.5, "max_pedidos": 10})], "b.yaml"))
    assert _apply_limits(SimpleNamespace(rps=1.0, max_requests=60), custom)[:2] == (0.5, 10)
    assert _apply_limits(SimpleNamespace(rps=0.2, max_requests=5), custom)[:2] == (0.2, 5)


# --- autorizado: evidencia y token ----------------------------------------------------

def authorized(tmp_path, chequeos="activo", evidence="autorizaciones/miapp.txt", create=True, token=None):
    if create:
        (tmp_path / "autorizaciones").mkdir(exist_ok=True)
        (tmp_path / evidence).write_text("autorización firmada (falsa, de test)", encoding="utf-8")
    extra = {"token_verificacion": token or generate_token()} if chequeos == "activo" else {}
    return write_targets(tmp_path, [entry(host="miapp.example.test", categoria="autorizado", chequeos=chequeos,
                                          evidencia=evidence, **extra)])


def test_authorized_requires_evidence_file_inside_evidence_dir(tmp_path):
    with pytest.raises(ScopeDenied, match="No encuentro la evidencia"):
        authorize(parse_target("miapp.example.test"), path=authorized(tmp_path, "pasivo", create=False), today=TODAY)
    with pytest.raises(AllowlistError, match="dentro de autorizaciones"):
        load_allowlist(authorized(tmp_path, "pasivo", evidence="lab/README.md", create=False))


def test_authorized_passive_needs_no_token(tmp_path):
    perm = authorize(parse_target("miapp.example.test"), path=authorized(tmp_path, "pasivo"), today=TODAY)
    assert perm.modes == {PASIVO} and perm.verified_via is None


def test_authorized_active_requires_token_in_allowlist(tmp_path):
    (tmp_path / "autorizaciones").mkdir()
    (tmp_path / "autorizaciones" / "e.txt").write_text("x", encoding="utf-8")
    path = write_targets(tmp_path, [entry(host="miapp.example.test", categoria="autorizado", chequeos="activo",
                                          evidencia="autorizaciones/e.txt")])
    with pytest.raises(AllowlistError, match="vibescan init miapp.example.test"):
        load_allowlist(path)


def test_authorized_active_requires_verified_token(tmp_path):
    token = generate_token()
    path = authorized(tmp_path, token=token)
    target = parse_target("miapp.example.test")
    with pytest.raises(ScopeDenied, match="verificar el token"):
        authorize(target, path=path, today=TODAY)  # sin verificador
    with pytest.raises(ScopeDenied, match="_scanner-verify.miapp.example.test"):
        authorize(target, path=path, today=TODAY, verifier=lambda h, t: Verification(False, None, "sin el token"))
    seen = []
    perm = authorize(target, path=path, today=TODAY,
                     verifier=lambda h, t: seen.append((h, t)) or Verification(True, "dns"))
    assert seen == [("miapp.example.test", token)]
    assert perm.modes == {PASIVO, ACTIVO} and perm.verified_via == "dns"
    # El engine también exige que el permiso venga verificado.
    unverified = Permission(perm.host, perm.entry, perm.modes)
    with pytest.raises(ScopeDenied):
        run_scan(target, FakeTransport(), checks=[], permission=unverified)


# --- verificador del token (sin red: DNS y HTTP falsos) ------------------------------

def test_verifier_accepts_token_in_dns_txt():
    token = generate_token()
    transport = FakeTransport()
    lookup = lambda name, timeout: [f'"{token}"'] if name == "_scanner-verify.miapp.example.test" else []
    result = make_verifier(transport, dns_lookup=lookup)("miapp.example.test", token)
    assert result.ok and result.via == "dns"
    assert transport.count == 0


def test_verifier_falls_back_to_well_known_over_https():
    token = generate_token()
    transport = FakeTransport(pages={"/.well-known/scanner-verify.txt": (200, f"{token}\n".encode())})
    result = make_verifier(transport, dns_lookup=lambda n, t: [])("miapp.example.test", token)
    assert result.ok and result.via == "https"
    assert transport.urls == ["https://miapp.example.test/.well-known/scanner-verify.txt"]


def test_verifier_rejects_wrong_or_missing_token():
    token = generate_token()
    transport = FakeTransport(pages={"/.well-known/scanner-verify.txt": (404, b"no")})

    def failing_dns(name, timeout):
        raise RuntimeError("Timeout")

    result = make_verifier(transport, dns_lookup=lambda n, t: [generate_token()])("miapp.example.test", token)
    assert not result.ok and "sin el token" in result.detail
    result = make_verifier(transport, dns_lookup=failing_dns)("miapp.example.test", token)
    assert not result.ok and "Timeout" in result.detail and "HTTP 404" in result.detail


# --- init ---------------------------------------------------------------------------

def test_init_prints_token_and_does_not_touch_allowlist(tmp_path, capsys):
    path = write_targets(tmp_path, [entry()])
    before = path.read_bytes()
    assert main(["init", "miapp.example.test", "--targets", str(path)]) == 0
    out = capsys.readouterr().out
    assert re.search(r"vibescan-verify=[0-9a-f]{32}", out)
    assert "_scanner-verify.miapp.example.test" in out
    assert "https://miapp.example.test/.well-known/scanner-verify.txt" in out
    assert "todavía no está en targets.yaml como 'autorizado'" in out
    assert path.read_bytes() == before


def test_init_tokens_are_unique():
    assert generate_token() != generate_token()


@pytest.mark.parametrize("raw", ["localhost", "127.0.0.1", "miapp.example.test:8443", "miapp.example.test/x"])
def test_init_rejects_local_hosts_ports_and_paths(raw, tmp_path):
    assert main(["init", raw, "--targets", str(write_targets(tmp_path, []))]) == 2
