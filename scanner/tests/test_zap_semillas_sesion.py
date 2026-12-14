"""Full scan de ZAP con semillas (--herramientas-semillas) y con sesión (--herramientas-sesion), sin Docker."""
from __future__ import annotations

import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from vibescan.checks.zap import _zap_options, zap_hooks
from vibescan.cli import main
from vibescan.engine import run_scan
from vibescan.herramientas import (
    HerramientasConfig,
    PoliticaConExclusiones,
    SemillasError,
    SesionError,
    ToolRun,
    load_sesion,
    parse_semillas,
    ruta_excluida,
)
from vibescan.http_client import RequestLog, Transport
from vibescan.proxy import ATAQUE, ScopedProxy
from vibescan.target import parse_target

LAB = Path(__file__).resolve().parent.parent / "lab"
SESION_ID = "sesion-de-prueba-muy-legible"
PASSWORD = "clave-de-prueba-DVWA"
TOKEN = "f00dfeedf00dfeedf00dfeedf00dfeed"


# --- un DVWA de juguete -------------------------------------------------------------------------

class FakeDvwa(BaseHTTPRequestHandler):
    """login.php con token anti-CSRF, index.php solo con sesión y una página vulnerable."""

    password = PASSWORD
    vistos: list[tuple[str, str, str]] = []  # (método, ruta, cookie)

    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            out[k] = v
        return out

    def do_GET(self):
        path = urlsplit(self.path).path
        FakeDvwa.vistos.append(("GET", path, self.headers.get("Cookie") or ""))
        if path == "/login.php":
            html = (f"<form method=post><input type='text' name='username'><input name='password'>"
                    f"<input type='hidden' name='user_token' value='{TOKEN}' /></form>").encode()
            return self._send(200, html, [("Set-Cookie", "PHPSESSID=inicial12345678; path=/"),
                                          ("Set-Cookie", "security=impossible; path=/")])
        if self._cookies().get("PHPSESSID") != SESION_ID:
            return self._send(302, headers=[("Location", "login.php")])
        nivel = self._cookies().get("security")
        return self._send(200, f"<a href='logout.php'>Logout</a> nivel={nivel}".encode())

    def do_POST(self):
        path = urlsplit(self.path).path
        FakeDvwa.vistos.append(("POST", path, self.headers.get("Cookie") or ""))
        body = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        ok = (body.get("username") == ["admin"] and body.get("password") == [self.password]
              and body.get("user_token") == [TOKEN] and body.get("Login") == ["Login"])
        if path == "/login.php" and ok:
            return self._send(302, headers=[("Location", "index.php"),
                                            ("Set-Cookie", f"PHPSESSID={SESION_ID}; path=/; HttpOnly")])
        return self._send(302, headers=[("Location", "login.php")])


@pytest.fixture()
def dvwa():
    FakeDvwa.vistos = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeDvwa)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _sesion_yaml(tmp_path, **cambios) -> Path:
    data = {
        "login": "/login.php",
        "formulario": {"usuario": "username", "password": "password", "token": "user_token",
                       "extra": {"Login": "Login"}},
        "usuario": "admin", "password": "env:VIBESCAN_TEST_DVWA_PASSWORD", "cookie_sesion": "PHPSESSID",
        "cookies": {"security": "low"}, "verificar": "/index.php", "texto_logueado": "Logout",
        "excluir": ["/logout.php", "/setup.php", "/vulnerabilities/csrf/"],
    }
    data.update(cambios)
    path = tmp_path / "sesion.yaml"
    path.write_text(json.dumps(data), encoding="utf-8")  # JSON es YAML válido
    return path


@pytest.fixture()
def con_password(monkeypatch):
    monkeypatch.setenv("VIBESCAN_TEST_DVWA_PASSWORD", PASSWORD)


class SpyRunner:
    """Runner falso: guarda el hook y, opcionalmente, pide URLs por el proxy como lo haría ZAP."""

    def __init__(self, report: bytes = b"{}", pedir=(), replacer: bytes = b"true"):
        self.report, self.pedir, self.replacer = report, list(pedir), replacer
        self.calls: list[dict] = []
        self.codes: list[int] = []

    def run(self, tool, image, args, proxy, *, out_dir, outputs, timeout, mounts=None, inputs=None, grace=120):
        self.calls.append({"args": args, "inputs": inputs, "policy": proxy.policy})
        for method, path in self.pedir:
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
            conn.request(method, proxy.target.base_url + path)
            self.codes.append(conn.getresponse().status)
            conn.close()
        return ToolRun(exit_code=0, outputs={"zap.json": self.report, "vibescan-sesion.json": self.replacer})


# --- semillas -----------------------------------------------------------------------------------

def test_semillas_validas_absolutas_y_relativas():
    target = parse_target("127.0.0.1:9191")
    texto = ("# comentario\n\nhttp://127.0.0.1:9191/VulnerableApp/A/LEVEL_1?id=1\n"
             "/VulnerableApp/B/LEVEL_2?src=/VulnerableApp/images/ZAP.png&x=%27\n"
             "/VulnerableApp/A/LEVEL_1?id=1\n")  # repetida: una sola vez
    assert parse_semillas(texto, target) == ("/VulnerableApp/A/LEVEL_1?id=1",
                                             "/VulnerableApp/B/LEVEL_2?src=/VulnerableApp/images/ZAP.png&x=%27")


@pytest.mark.parametrize("linea", [
    "http://evil.test/VulnerableApp/A?id=1",       # otro host
    "http://127.0.0.1:9192/A?id=1",                # otro puerto
    "https://127.0.0.1:9191/A?id=1",               # otro esquema
    "//evil.test/A?id=1",                          # sin esquema, otro host
    "/a/../b?id=1",                                # ..
    "/a//b?id=1",
    "sin-barra?id=1",
    "/a?id=\"",                                    # comillas
    "/a?id=1\\",                                   # barra invertida
    "/a?id=<script>",
    "/a?id=1#frag",
    "/a?id=1 2",
    "/a?id=1')\nimport os",                         # la segunda línea tampoco es una ruta
    "/a?x=100%",                                   # % suelto
    "/a?x=%zz",
    "http://127.0.0.1:9191/a?id=1#x",
    "/a b?id=1",
])
def test_semillas_invalidas_se_rechazan(linea):
    with pytest.raises(SemillasError):
        parse_semillas(linea, parse_target("127.0.0.1:9191"))


def test_semilla_relativa_con_una_url_en_el_query():
    target = parse_target("127.0.0.1:9191")
    assert parse_semillas("/redir?next=http://127.0.0.1:9191/x%2F", target) == ("/redir?next=http://127.0.0.1:9191/x%2F",)


def test_semillas_fuera_del_alcance_o_excluidas():
    target = parse_target("127.0.0.1:4280")
    assert parse_semillas("/app/x?a=1", target, alcance="/app/") == ("/app/x?a=1",)
    with pytest.raises(SemillasError, match="alcance"):
        parse_semillas("/otra/x?a=1", target, alcance="/app/")
    with pytest.raises(SemillasError, match="excluidas"):
        parse_semillas("/Logout.php?a=1", target, excluir=("/logout.php",))
    with pytest.raises(SemillasError, match="ninguna"):
        parse_semillas("# nada\n", target)


def test_tope_de_semillas(monkeypatch):
    import vibescan.herramientas as hmod

    monkeypatch.setattr(hmod, "MAX_SEMILLAS", 2)
    with pytest.raises(SemillasError, match="más de 2"):
        parse_semillas("/a?x=1\n/b?x=1\n/c?x=1\n", parse_target("localhost:3000"))


def test_el_archivo_del_lab_es_valido():
    texto = (LAB / "semillas-vulnerableapp.txt").read_text(encoding="utf-8")
    seeds = parse_semillas(texto, parse_target("127.0.0.1:9191"), alcance=None, inicio="/VulnerableApp/")
    assert len(seeds) > 100 and all("?" in s for s in seeds)
    assert not any("SSRF" in s for s in seeds)  # la app pediría URLs externas


@pytest.mark.parametrize("hostil", [
    '/a?x=");import os;os.system("calc")#',
    "/a?x='''+__import__('os').system('x')+'''",
    "/a?x=\\\"\n__import__('os')",
    "/a?x=  ",
])
def test_el_hook_no_ejecuta_lo_que_viene_en_las_semillas_ni_la_cookie(hostil, tmp_path):
    """Aunque una semilla o la cookie pasaran la validación con algo hostil, el hook las trata como datos."""
    cookie = 'PHPSESSID=x"); __import__("os").system("calc"); ("; security=low'
    src = zap_hooks("/app/", 10, (), (f"http://127.0.0.1:1{hostil}",), cookie, "^https?://127[.]0[.]0[.]1/.*$")
    compile(src.decode(), "hook", "exec")
    llamadas: list = []

    class Core:
        def access_url(self, url, followredirects=None):
            llamadas.append(("access", url, followredirects))

    class Replacer:
        def add_rule(self, **kw):
            llamadas.append(("replacer", kw))

        @property
        def rules(self):  # como en zapv2: una propiedad
            return [{"description": "vibescan-sesion", "enabled": "true"}]

    class Ascan:
        def __getattr__(self, name):
            return lambda *a, **kw: llamadas.append((name,))

    class Zap:
        core, replacer, ascan = Core(), Replacer(), Ascan()

    def prohibido(*a, **kw):
        raise AssertionError("el hook importó algo que no debía")

    real_open = open

    def fake_open(path, mode="r", *a, **kw):  # el hook escribe en /zap/wrk: acá va al tmp_path
        assert str(path) == "/zap/wrk/vibescan-sesion.json"
        return real_open(tmp_path / "sesion.json", mode, *a, **kw)

    builtins = dict(__builtins__) if isinstance(__builtins__, dict) else dict(vars(__builtins__))
    ns = {"__builtins__": {**builtins, "__import__": prohibido, "open": fake_open}}
    exec(src.decode(), ns)
    ns["zap_started"](Zap(), "http://127.0.0.1:1/")
    accesos = [c for c in llamadas if c[0] == "access"]
    assert accesos == [("access", f"http://127.0.0.1:1{hostil}", "false")]
    regla = next(c[1] for c in llamadas if c[0] == "replacer")
    assert regla["replacement"] == cookie and regla["matchstring"] == "Cookie"
    assert regla["matchtype"] == "REQ_HEADER" and regla["url"] == "^https?://127[.]0[.]0[.]1/.*$"
    # El replacer va antes que las semillas: las semillas ya salen con sesión.
    assert llamadas.index(("replacer", regla)) < llamadas.index(accesos[0])
    assert (tmp_path / "sesion.json").read_text() == "true"


def test_full_scan_con_semillas_las_pasa_al_hook(site_netloc):
    runner = SpyRunner()
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, ataque=True, semillas=("/a?id=1", "/b?x=2"))
    result = run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    hook = runner.calls[0]["inputs"]["vibescan_hooks.py"].decode()
    assert json.dumps([f"http://{site_netloc}/a?id=1", f"http://{site_netloc}/b?x=2"]) in hook
    assert "replacer" not in hook  # sin sesión, sin regla de cookie
    assert any("2 URLs semilla" in n for n in result.snapshot.notes)


def test_baseline_ignora_las_semillas(site_netloc):
    runner = SpyRunner()
    cfg = HerramientasConfig(runner=runner, log=RequestLog(), rps=200, semillas=("/a?id=1",))
    run_scan(parse_target(site_netloc), Transport(rps=50), herramientas=cfg, usar=("zap",))
    assert runner.calls[0]["inputs"] is None


# --- exclusiones --------------------------------------------------------------------------------

@pytest.mark.parametrize("path, excluida", [
    ("/logout.php", True), ("/LOGOUT.php", True), ("/./logout.php", True), ("//logout.php", True),
    ("/%6cogout.php", True), ("/x/../logout.php", True), ("/logout.php/extra", True), ("/logout.php;x", True),
    ("/vulnerabilities/csrf/", True), ("/vulnerabilities/csrf", True), ("/vulnerabilities/csrf/index.php", True),
    ("/vulnerabilities/./csrf/", True), ("/vulnerabilities\\csrf\\", True),
    # Apache no resuelve igual ;params ni \\: ante la duda, excluida.
    ("/logout.php/..;/x", True), ("/logout.php/;a/..", True), ("/logout.php/..%5Cx", True),
    ("/vulnerabilities/csrf/index.php/..;/..;/..;/x", True), ("/index.php;jsessionid=1", True),
    ("/a/%2e%2e/logout.php", True), ("/a/%2e%2e/b", False), ("/vulnerabilities/fi/.", False),
    ("/logout.php//..", True), ("/logout.php/../index.php", True), ("/vulnerabilities/csrf//../sqli/", True),
    ("/vulnerabilities/sqli/../fi/", False),
    ("/vulnerabilities/sqli/", False), ("/index.php", False), ("/logout.phpx", False), ("/", False),
])
def test_rutas_excluidas(path, excluida):
    assert ruta_excluida(path, ("/logout.php", "/vulnerabilities/csrf/")) is excluida


def test_el_proxy_rechaza_las_rutas_excluidas(dvwa, tmp_path, con_password):
    runner = SpyRunner(pedir=[("GET", "/logout.php"), ("GET", "/vulnerabilities/csrf/?password_new=x"),
                              ("POST", "/vulnerabilities/./csrf/"), ("GET", "/index.php")])
    cfg = HerramientasConfig(runner=runner, log=RequestLog(), rps=200, ataque=True)
    with cfg.proxy(parse_target(dvwa), "zap-ataque", ataque=True) as proxy:
        assert isinstance(proxy.policy, PoliticaConExclusiones) and proxy.policy.excluir == ()
    cfg.sesion = load_sesion(_sesion_yaml(tmp_path))
    with cfg.proxy(parse_target(dvwa), "zap-ataque", ataque=True) as proxy:
        runner.run("zap-ataque", "img", [], proxy, out_dir="/x", outputs=[], timeout=5)
    assert runner.codes == [403, 403, 403, 302]
    assert not any(p in ("/logout.php", "/vulnerabilities/csrf/") for _, p, _ in FakeDvwa.vistos)


def test_zap_tambien_excluye_las_rutas():
    opts = _zap_options((), (), ("/logout.php", "/vulnerabilities/csrf/"))
    assert "url(0).regex=(?i)^https?://[^/]++/++logout[.]php(?:[/?;]|$).*$" in opts
    assert "url(1).regex=(?i)^https?://[^/]++/++vulnerabilities/csrf(?:[/?;]|$).*$" in opts
    assert "\\" not in opts and " .*" not in opts
    con_alcance = _zap_options(("/app/",), ("/",), ("/app/salir",))
    assert "url(0).description=vibescan-alcance" in con_alcance and "url(1).description=vibescan-excluida" in con_alcance


# --- sesión -------------------------------------------------------------------------------------

def test_config_de_sesion_del_lab_es_valida(monkeypatch):
    monkeypatch.setenv("VIBESCAN_DVWA_PASSWORD", "password")
    s = load_sesion(LAB / "dvwa-sesion.yaml")
    assert s.login == "/login.php" and s.campo_token == "user_token" and dict(s.cookies) == {"security": "low"}
    assert {"/logout.php", "/setup.php", "/vulnerabilities/csrf/"} <= set(s.excluir)
    assert "password" not in repr(s).replace("campo_password='password'", "")  # la contraseña no sale en repr


@pytest.mark.parametrize("cambios, msg", [
    ({"password": "password-literal"}, "variable"),
    ({"password": "env:NO_EXISTE_VIBESCAN"}, "no está definida"),
    ({"login": "http://evil.test/login"}, "'login'"),
    ({"login": "/a/../login.php"}, "'login'"),
    ({"verificar": "/logout.php"}, "excluidas"),
    ({"excluir": ["/"]}, "raíz"),
    ({"excluir": ["//evil"]}, "'excluir'"),
    ({"cookies": {"security": "low; admin=1"}}, "cookies"),
    ({"cookies": {"a b": "x"}}, "cookies"),
    ({"formulario": {"usuario": "username"}}, "formulario"),
    ({"formulario": {"usuario": "u\"", "password": "p"}}, "formulario.usuario"),
    ({"cookie_sesion": "PHP SESSID"}, "cookie_sesion"),
    ({"otro": 1}, "desconocidos"),
    ({"texto_logueado": None}, "texto_logueado"),
    ({"excluir": ["/cuenta/contrase%C3%B1a"]}, "sin %"),
    ({"excluir": ["/x;y"]}, "'excluir'"),
    ({"excluir": ["/vulnerabilities/./csrf/"]}, "'excluir'"),
])
def test_config_de_sesion_invalida(tmp_path, con_password, cambios, msg):
    with pytest.raises(SesionError, match=msg):
        load_sesion(_sesion_yaml(tmp_path, **cambios))


def test_login_por_el_proxy_y_scan_con_la_cookie(dvwa, tmp_path, con_password):
    report = json.dumps({"site": [{"alerts": [
        {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89",
         "desc": f"cookie PHPSESSID={SESION_ID}", "solution": "parametrizá",
         "instances": [{"uri": f"http://{dvwa}/vulnerabilities/sqli/?id=1", "method": "GET", "param": "id",
                        "evidence": f"Cookie: PHPSESSID={SESION_ID}; security=low"}]}]}]}).encode()
    runner = SpyRunner(report, pedir=[("GET", "/vulnerabilities/sqli/?id=1")])
    log = RequestLog(tmp_path / "requests.jsonl")
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, ataque=True, timeout=20 * 60,
                             sesion=load_sesion(_sesion_yaml(tmp_path)))
    result = run_scan(parse_target(dvwa), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    hook = runner.calls[0]["inputs"]["vibescan_hooks.py"].decode()
    assert json.dumps(f"PHPSESSID={SESION_ID}; security=low") in hook
    assert PASSWORD not in hook and "admin" not in hook  # las credenciales no entran al contenedor
    assert runner.calls[0]["policy"].excluir == ("/logout.php", "/setup.php", "/vulnerabilities/csrf/")
    # El login fue un POST por el proxy, con el token del formulario.
    vistos = [(m, p) for m, p, _ in FakeDvwa.vistos]  # antes van los GET de la Fase 1
    i = vistos.index(("POST", "/login.php"))
    assert vistos[i - 1:i + 2] == [("GET", "/login.php"), ("POST", "/login.php"), ("GET", "/index.php")]
    assert f"PHPSESSID={SESION_ID}" in FakeDvwa.vistos[i + 1][2] and "security=low" in FakeDvwa.vistos[i + 1][2]
    notas = " ".join(result.snapshot.notes)
    assert "seguía activa al terminar" in notas
    # La cookie de sesión y la contraseña no quedan en el log, el reporte ni las instancias.
    raw_log = (tmp_path / "requests.jsonl").read_text(encoding="utf-8")
    textos = [raw_log, notas, json.dumps(cfg.instancias),
              json.dumps([f.__dict__ for f in result.findings], default=str)]
    for texto in textos:
        assert SESION_ID not in texto and PASSWORD not in texto
    assert any(e.get("method") == "POST" and e.get("url", "").endswith("/login.php") for e in result.log_entries)
    assert cfg.pedidos >= 5  # login (3), lo de "ZAP" (1) y la verificación del final (1)


def test_sin_confirmacion_del_replacer_se_avisa(dvwa, tmp_path, con_password):
    log = RequestLog()
    cfg = HerramientasConfig(runner=SpyRunner(replacer=b"false"), log=log, rps=200, ataque=True,
                             sesion=load_sesion(_sesion_yaml(tmp_path)))
    result = run_scan(parse_target(dvwa), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    assert "no se pudo confirmar que ZAP haya fijado la cookie" in " ".join(result.snapshot.notes)


def test_login_con_ruta_terminada_en_barra_y_cookies_con_porcentaje(tmp_path, monkeypatch):
    class App(FakeDvwa):
        def do_GET(self):
            if urlsplit(self.path).path == "/auth/":
                html = f"<input type=hidden name=user_token value={TOKEN}>".encode()
                return self._send(200, html, [("Set-Cookie", "XSRF-TOKEN=eyJ2IjoxfQ%3D%3D; path=/")])
            return super().do_GET()

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            return self._send(302, headers=[("Location", "/panel?next=/auth/"),
                                            ("Set-Cookie", f"PHPSESSID={SESION_ID}; path=/"),
                                            ("Set-Cookie", "connect.sid=s%3Aabc.def; path=/")])

    monkeypatch.setenv("VIBESCAN_TEST_DVWA_PASSWORD", PASSWORD)
    server = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        from vibescan.herramientas import iniciar_sesion

        cfg = HerramientasConfig(runner=SpyRunner(), log=RequestLog(), rps=200, ataque=True,
                                 sesion=load_sesion(_sesion_yaml(tmp_path, login="/auth/")))
        cookie = iniciar_sesion(cfg, parse_target(f"127.0.0.1:{server.server_address[1]}"))
        assert "XSRF-TOKEN=eyJ2IjoxfQ%3D%3D" in cookie and "connect.sid=s%3Aabc.def" in cookie
        assert f"PHPSESSID={SESION_ID}" in cookie and "security=low" in cookie
    finally:
        server.shutdown()
        server.server_close()


def test_login_rechazado_no_corre_zap(dvwa, tmp_path, monkeypatch):
    monkeypatch.setenv("VIBESCAN_TEST_DVWA_PASSWORD", "otra-clave-que-no-es")
    runner = SpyRunner()
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, ataque=True, sesion=load_sesion(_sesion_yaml(tmp_path)))
    result = run_scan(parse_target(dvwa), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    assert runner.calls == []
    notas = " ".join(result.snapshot.notes)
    assert "no se pudo iniciar la sesión" in notas and "otra-clave" not in notas


def test_sesion_perdida_se_avisa(dvwa, tmp_path, con_password, monkeypatch):
    import vibescan.herramientas as hmod

    runner = SpyRunner()
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, ataque=True, sesion=load_sesion(_sesion_yaml(tmp_path)))
    real = hmod.sesion_activa
    vistas = []

    def segunda_falla(*a, **kw):
        vistas.append(1)
        return real(*a, **kw) if len(vistas) == 1 else False

    monkeypatch.setattr(hmod, "sesion_activa", segunda_falla)
    result = run_scan(parse_target(dvwa), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    assert "se perdió" in " ".join(result.snapshot.notes)


def test_el_redactor_se_suma_al_de_la_fase_3(dvwa, tmp_path, con_password):
    from vibescan.pruebas import Redactor

    log = RequestLog()
    previo = Redactor(["otro-secreto-largo"])
    log.redactor = previo
    cfg = HerramientasConfig(runner=SpyRunner(), log=log, rps=200, ataque=True,
                             sesion=load_sesion(_sesion_yaml(tmp_path)))
    run_scan(parse_target(dvwa), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    assert log.redactor is previo and previo(f"a {SESION_ID} b") == "a [oculto] b"


# --- CLI ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("extra, msg", [
    (["--herramientas-semillas", "x.txt"], "van con --ataque"),
    (["--herramientas-sesion", "x.yaml"], "va con --ataque"),
    (["--ataque", "--herramientas-semillas", "no-existe.txt"], "No se pudo leer"),
    (["--ataque", "--herramientas-sesion", "no-existe.yaml"], "Config de sesión inválida"),
])
def test_cli_rechaza_semillas_y_sesion_mal_usadas(extra, msg, capsys):
    assert main(["scan", "localhost:3000", "--herramientas", "zap", *extra]) == 2
    assert msg in capsys.readouterr().err


def test_cli_rechaza_semillas_invalidas_antes_de_pedir_nada(tmp_path, capsys):
    semillas = tmp_path / "s.txt"
    semillas.write_text("/ok?a=1\nhttp://evil.test/x?a=1\n", encoding="utf-8")
    out = tmp_path / "out"
    assert main(["scan", "localhost:3000", "--herramientas", "zap", "--ataque", "--herramientas-semillas",
                 str(semillas), "--out", str(out)]) == 2
    err = capsys.readouterr().err
    assert "línea 2" in err and "evil.test" not in err.split("objetivo")[0]
    assert not (out / "requests.jsonl").exists()


def test_cli_rechaza_semillas_en_rutas_excluidas(tmp_path, con_password, capsys):
    semillas = tmp_path / "s.txt"
    semillas.write_text("/vulnerabilities/csrf/?password_new=x\n", encoding="utf-8")
    assert main(["scan", "127.0.0.1:4280", "--herramientas", "zap", "--ataque", "--herramientas-semillas",
                 str(semillas), "--herramientas-sesion", str(_sesion_yaml(tmp_path))]) == 2
    assert "excluidas" in capsys.readouterr().err


def test_cli_rechaza_inicio_excluido(tmp_path, con_password, capsys):
    assert main(["scan", "127.0.0.1:4280", "--herramientas", "zap", "--ataque", "--herramientas-inicio",
                 "/vulnerabilities/csrf/", "--herramientas-sesion", str(_sesion_yaml(tmp_path))]) == 2
    assert "excluidas" in capsys.readouterr().err


def test_cli_pasa_semillas_y_sesion_a_la_config(tmp_path, con_password, monkeypatch, capsys):
    semillas = tmp_path / "s.txt"
    semillas.write_text("﻿/vulnerabilities/sqli/?id=1&Submit=Submit\n", encoding="utf-8")  # con BOM
    vistas = {}

    def fake_run_scan(*a, herramientas=None, **kw):
        vistas["cfg"] = herramientas
        raise SystemExit(0)

    monkeypatch.setattr("vibescan.cli.run_scan", fake_run_scan)
    with pytest.raises(SystemExit):
        main(["scan", "127.0.0.1:4280", "--herramientas", "zap", "--ataque", "--herramientas-semillas",
              str(semillas), "--herramientas-sesion", str(_sesion_yaml(tmp_path))])
    cfg = vistas["cfg"]
    assert cfg.semillas == ("/vulnerabilities/sqli/?id=1&Submit=Submit",)
    assert cfg.sesion.cookie_sesion == "PHPSESSID"
    salida = capsys.readouterr().out
    assert PASSWORD not in salida and "admin" not in salida


def test_proxy_de_login_no_se_limita_al_alcance(dvwa, tmp_path, con_password):
    cfg = HerramientasConfig(runner=SpyRunner(), log=RequestLog(), rps=200, ataque=True, alcance="/vulnerabilities/",
                             sesion=load_sesion(_sesion_yaml(tmp_path)))
    with cfg.proxy(parse_target(dvwa), "zap-sesion", ataque=True, max_requests=4, excluir=False) as proxy:
        assert proxy.policy.path_allowed("/login.php") and proxy.policy.max_requests == 4
        assert proxy.policy.methods == ATAQUE and isinstance(proxy, ScopedProxy)
    with cfg.proxy(parse_target(dvwa), "zap-ataque", ataque=True) as proxy:
        assert not proxy.policy.path_allowed("/login.php")
        assert not proxy.policy.path_allowed("/vulnerabilities/csrf/")
