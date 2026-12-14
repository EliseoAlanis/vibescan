"""Fase 2 sin Docker: chequeos de ZAP y Nuclei con un runner falso que pide por el proxy real."""
from __future__ import annotations

import http.client
import json
from pathlib import Path

import pytest

from vibescan.allowlist import ScopeDenied
from vibescan.checks import default_checks
from vibescan.checks.nuclei import NucleiCheck, nuclei_args
from vibescan.checks.nuclei import parse_report as parse_nuclei
from vibescan.checks.zap import ZAP_CUBIERTOS, ZapAtaqueCheck, ZapBaselineCheck, rules_note, zap_hooks
from vibescan.checks.zap import parse_report as parse_zap
from vibescan.cli import main
from vibescan.engine import run_scan
from vibescan.herramientas import HerramientasConfig, ToolError, ToolRun, scrub, valid_start_path
from vibescan.http_client import RequestLog, Transport
from vibescan.proxy import ATAQUE, BASELINE
from vibescan.target import parse_target

SECRETO = "sk_live_51FAKEfakeKEYforTESTSonly0000NotReal"
TOKEN_URL = "FAKEqueryTOKENnotREAL0001"


def _zap_report(base: str) -> bytes:
    return json.dumps({"site": [{"@name": base, "alerts": [
        {"pluginid": "40012", "alert": "Cross Site Scripting (Reflected)", "riskcode": "3", "confidence": "2",
         "desc": "<p>XSS en la respuesta</p>", "solution": f"<p>Escapá la salida. Clave vista: {SECRETO}</p>",
         "cweid": "79", "instances": [
             {"uri": f"{base}/buscar?q={TOKEN_URL}", "method": "GET", "param": "q",
              "evidence": f"<script>alert(1)</script> {TOKEN_URL}"}]},
        {"pluginid": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2",
         "confidence": "3", "instances": [{"uri": base + "/", "method": "GET"}]},
        {"pluginid": "10024", "alert": "Falso positivo marcado", "riskcode": "1", "confidence": "0",
         "instances": [{"uri": base + "/", "method": "GET"}]},
    ]}]}).encode()


def _nuclei_report(base: str) -> bytes:
    lines = [
        {"template-id": "dotenv-file", "info": {"name": ".env expuesto", "severity": "high",
                                                "description": "Archivo de entorno público"},
         "matched-at": f"{base}/.env", "extracted-results": [f"STRIPE_KEY={SECRETO}"]},
        {"template-id": "dotenv-file", "info": {"name": ".env expuesto", "severity": "high"},
         "matched-at": f"{base}/app/.env?x={TOKEN_URL}"},
        {"template-id": "prometheus-metrics", "info": {"name": "Métricas de Prometheus", "severity": "low"},
         "matched-at": f"{base}/metrics"},
    ]
    return ("\n".join(json.dumps(x) for x in lines) + "\nno-es-json\n").encode()


# --- texto de las herramientas ----------------------------------------------------------

def test_scrub_enmascara_secretos_y_saca_queries_y_html():
    out = scrub(f"<p>ver http://localhost:3000/a?token={TOKEN_URL} y {SECRETO} y suelto {TOKEN_URL}</p>")
    assert SECRETO not in out and TOKEN_URL not in out
    assert "?[query oculta]" in out and "<p>" not in out
    assert scrub("usa /assets/vendor.min.js") == "usa /assets/vendor.min.js"


@pytest.mark.parametrize("valor", [
    "$2a$12$1.YR1H/KCO2vyBXbItNVXe0IAwveIJdD5It9PmOtSz7Pxd7mYiwHW",  # bcrypt (lo encontró ZAP en VulnerableApp)
    "1.YR1H/KCO2vyBXbItNVXe0IAwveIJdD5It9PmOtSz7Pxd7mYiwHW",
    "FAKEfakeFAKEfake/NOTreal+TESTonly0000000",
    "/KCO2vyBXbItNVXe0IAwveIJdD5It9PmOtSz7Pxd7mYiwHWxx",
])
def test_scrub_no_deja_pasar_hashes_ni_base64_con_barras(valor):
    assert valor not in scrub(f"evidencia: {valor}")


def test_reporte_de_zap_sin_secretos_ni_duplicados_de_fase_1():
    findings = parse_zap(_zap_report("http://localhost:3000"), "zap")
    assert [f.rule_id for f in findings] == ["zap-40012"]  # CSP lo cubre headers; confidence 0 se descarta
    assert "10038" in ZAP_CUBIERTOS
    text = json.dumps([f.to_dict() for f in findings], ensure_ascii=False)
    assert SECRETO not in text and TOKEN_URL not in text
    assert findings[0].severity.name == "ALTA"
    assert findings[0].locations == ["GET http://localhost:3000/buscar?[query oculta] (parámetro q)"]


def test_reporte_de_nuclei_agrupa_por_plantilla_y_enmascara():
    findings = parse_nuclei(_nuclei_report("http://localhost:3000"))
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"nuclei-dotenv-file", "nuclei-prometheus-metrics"}
    env = by_rule["nuclei-dotenv-file"]
    assert env.locations == ["http://localhost:3000/.env", "http://localhost:3000/app/.env?[query oculta]"]
    text = json.dumps([f.to_dict() for f in findings], ensure_ascii=False)
    assert SECRETO not in text and TOKEN_URL not in text
    assert env.evidence  # el valor extraído aparece, enmascarado


def test_nuclei_sin_interactsh_ni_actualizaciones_y_solo_por_el_proxy():
    args = nuclei_args("http://localhost:3000", 10)
    for flag in ("-ni", "-duc", "-omit-raw"):
        assert flag in args
    assert args[args.index("-p") + 1] == "http://salida:8080"
    assert args[args.index("-pt") + 1] == "http"
    assert args[args.index("-t") + 1] == "/plantillas/http/exposures/"


# --- runner falso: pide por el proxy real, como haría la herramienta ---------------------------

class FakeRunner:
    def __init__(self, report: bytes, filename: str, pedir: list[tuple[str, str]] | None = None):
        self.report, self.filename, self.pedir = report, filename, pedir or []
        self.calls: list[dict] = []
        self.codes: list[int] = []

    def run(self, tool, image, args, proxy, *, out_dir, outputs, timeout, mounts=None, inputs=None, grace=120):
        self.calls.append({"tool": tool, "image": image, "args": args, "methods": proxy.policy.methods,
                           "mounts": mounts, "inputs": inputs, "grace": grace})
        for method, url in self.pedir:
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
            conn.request(method, url.replace("BASE", proxy.target.base_url))
            self.codes.append(conn.getresponse().status)
            conn.close()
        return ToolRun(exit_code=0, outputs={self.filename: self.report})


def _scan(site_netloc, runner, usar, ataque=False, log=None):
    log = log or RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, max_pedidos=50, ataque=ataque)
    transport = Transport(rps=50, log=log)
    return run_scan(parse_target(site_netloc), transport, herramientas=cfg, usar=usar), cfg


def test_escaneo_con_nuclei_pasa_por_el_proxy_y_suma_al_log(site_netloc):
    runner = FakeRunner(_nuclei_report("BASE"), "nuclei.jsonl",
                        pedir=[("GET", "BASE/.env"), ("GET", "http://evil.test/"), ("POST", "BASE/x")])
    result, cfg = _scan(site_netloc, runner, ("nuclei",))
    assert runner.calls[0]["methods"] == BASELINE
    assert runner.calls[0]["mounts"][0].endswith(":/plantillas:ro")
    assert runner.codes[1:] == [403, 405]  # otro host y un POST en nivel baseline
    assert any(f.check_id == "nuclei" for f in result.findings)
    proxied = [e for e in result.log_entries if e.get("note") == "proxy:nuclei"]
    assert len(proxied) == 3
    assert result.request_count >= cfg.pedidos == 1
    assert any("rechazó 2 pedidos" in n for n in result.snapshot.notes)


def test_zap_baseline_y_ataque_usan_su_nivel(site_netloc):
    base = FakeRunner(_zap_report("BASE"), "zap.json")
    _scan(site_netloc, base, ("zap",))
    assert base.calls[0]["args"][0] == "zap-baseline.py" and base.calls[0]["methods"] == BASELINE
    ataque = FakeRunner(_zap_report("BASE"), "zap.json", pedir=[("POST", "BASE/form")])
    result, _ = _scan(site_netloc, ataque, ("zap",), ataque=True)
    assert ataque.calls[0]["args"][0] == "zap-full-scan.py" and ataque.calls[0]["methods"] == ATAQUE
    assert ataque.codes[0] == 501  # lo contesta el fixture (no tiene POST): el pedido llegó, el proxy no lo frenó
    assert any(f.check_id == "zap-ataque" for f in result.findings)


def test_default_checks_solo_suma_herramientas_si_se_piden():
    ids = [c.id for c in default_checks()]
    assert "zap" not in ids and "nuclei" not in ids
    ids = [c.id for c in default_checks(herramientas=("nuclei", "zap"), ataque=True)]
    assert "nuclei" in ids and "zap-ataque" in ids and "zap" not in ids
    assert NucleiCheck.mode == ZapBaselineCheck.mode == ZapAtaqueCheck.mode == "activo"


def test_ataque_fuera_del_lab_se_rechaza_en_dos_capas(monkeypatch):
    from types import SimpleNamespace

    import vibescan.engine as engine
    from vibescan.allowlist import Permission

    cfg = HerramientasConfig(runner=FakeRunner(b"", "x"), log=RequestLog(), ataque=True)
    with pytest.raises(ToolError):
        cfg.proxy(parse_target("ejemplo.com"), "zap", ataque=True)
    # Un autorizado remoto con chequeos activos: la allowlist lo deja pasar, la barrera del full scan no.
    monkeypatch.setattr(engine, "check_permission", lambda permission, target: None)
    perm = Permission(host="ejemplo.com", entry=SimpleNamespace(categoria="autorizado"),
                      modes=frozenset({"pasivo", "activo"}), verified_via="dns")
    with pytest.raises(ScopeDenied, match="--ataque"):
        run_scan(parse_target("ejemplo.com"), Transport(rps=1), permission=perm, herramientas=cfg, usar=("zap",))
    cfg.ataque = False  # sin --ataque, la misma combinación no choca con esa barrera
    with pytest.raises(Exception) as exc:
        run_scan(parse_target("ejemplo.com"), Transport(rps=1, max_requests=0), permission=perm,
                 herramientas=cfg, usar=("zap",))
    assert "--ataque" not in str(exc.value)


@pytest.mark.parametrize("argv, mensaje", [
    (["scan", "localhost:3000", "--herramientas", "zap,burp"], "--herramientas acepta"),
    (["scan", "localhost:3000", "--ataque"], "--ataque es el full scan"),
    (["scan", "localhost:3000", "--herramientas", "nuclei", "--ataque"], "--ataque es el full scan"),
])
def test_cli_rechaza_combinaciones_invalidas(argv, mensaje, capsys):
    assert main(argv) == 2
    assert mensaje in capsys.readouterr().err


def test_cli_no_corre_herramientas_contra_un_sitio_solo_pasivo(tmp_path, capsys):
    targets = tmp_path / "targets.yaml"
    (tmp_path / "evidencia.md").write_text("condiciones del sitio", encoding="utf-8")
    targets.write_text(
        "version: 1\nobjetivos:\n  - host: prueba.example\n    categoria: sitio-de-prueba\n    chequeos: pasivo\n"
        "    autorizacion:\n      fuente: https://prueba.example/permiso\n      autorizado_por: dueño\n"
        "      fecha: 2026-12-01\n      alcance: pasivo\n      vencimiento: 2027-12-01\n      evidencia: evidencia.md\n",
        encoding="utf-8")
    code = main(["scan", "prueba.example", "--targets", str(targets), "--herramientas", "nuclei",
                 "--out", str(tmp_path / "out")])
    assert code == 2
    assert "solo permite chequeos pasivos" in capsys.readouterr().err
    assert not (tmp_path / "out" / "requests.jsonl").exists()  # no salió ningún pedido


@pytest.mark.parametrize("path, ok", [
    ("/", True), ("/VulnerableApp/", True), ("/benchmark/", True), ("/a/b.html", True),
    ("//evil.test/", False), ("http://evil.test/", False), ("/a/../b", False), ("/a?x=1", False),
    ("/a#f", False), ("sin-barra", False), ("/a b", False), ("/@evil.test", True),
])
def test_ruta_de_inicio(path, ok):
    assert valid_start_path(path) is ok


def test_ruta_de_inicio_con_arroba_no_cambia_el_host():
    # "/@evil.test" es una ruta rara pero del mismo host: base_url + ruta no puede apuntar a otro lado.
    target = parse_target("localhost:9191")
    assert target.in_scope(target.base_url + "/@evil.test")


def test_cli_rechaza_una_ruta_de_inicio_de_otro_host(capsys):
    assert main(["scan", "localhost:3000", "--herramientas", "zap", "--herramientas-inicio", "//evil.test/"]) == 2
    assert "--herramientas-inicio" in capsys.readouterr().err


# --- arreglos de la revisión independiente ------------------------------------------------

@pytest.mark.parametrize("texto, prohibido", [
    ("DATABASE_URL=postgres://app:Qw9xZ2pL@db:5432/app", "Qw9xZ2pL"),
    ("MONGO_URI=mongodb://root:example@mongo:27017", "example@"),
    ("mongodb+srv://admin:Passw0rd123@c.x.net", "Passw0rd123"),
    ("redis://:S3cr3tPass@r:6379", "S3cr3tPass"),
    ("SMTP_PASS=s3cr3t!", "s3cr3t"),
    ("password: hunter2hunter2", "hunter2"),
    ("DB_PASSWORD=Tr0ub4dor&3", "4dor"),
    ("Authorization: Bearer abc.def.ghi123456", "ghi123456"),
    ("http://l:3000/start.mvc;jsessionid=A1B2C3D4E5F6A1B2", "A1B2C3D4"),
    ("/reset/9f86d081884c7d659a2feaa0c55ad015", "9f86d081884c7d659a2feaa0c55ad015"),
])
def test_scrub_tapa_credenciales_y_tokens_en_rutas(texto, prohibido):
    assert prohibido not in scrub(texto)


def test_scrub_no_rompe_texto_normal():
    assert scrub("The cookie was set without the HttpOnly flag") == "The cookie was set without the HttpOnly flag"
    assert "BenchmarkTest00012" in scrub("https://localhost:8443/benchmark/ldapi-00/BenchmarkTest00012.html")


def test_nuclei_no_copia_lo_extraido():
    findings = parse_nuclei(_nuclei_report("http://localhost:3000"))
    env = next(f for f in findings if f.rule_id == "nuclei-dotenv-file")
    assert "STRIPE" not in env.evidence and "caracteres" in env.evidence


def test_zap_tapa_jsessionid_en_las_ubicaciones():
    raw = json.dumps({"site": [{"alerts": [{"pluginid": "10027", "alert": "X", "riskcode": "0", "confidence": "2",
                                            "instances": [{"uri": "http://l:8080/a.mvc;jsessionid=ABCDEF123456",
                                                           "method": "GET"}]}]}]}).encode()
    f = parse_zap(raw, "zap")[0]
    assert "ABCDEF123456" not in json.dumps(f.to_dict()) and ";[oculto]" in f.locations[0]


@pytest.mark.parametrize("flag", ["--herramientas-rps", "--rps", "--herramientas-timeout", "--timeout"])
@pytest.mark.parametrize("valor", ["nan", "inf", "0", "-1"])
def test_cli_rechaza_numeros_que_desactivan_limites(flag, valor, capsys):
    with pytest.raises(SystemExit):
        main(["scan", "localhost:3000", "--herramientas", "zap", flag, valor])


def test_rate_limiter_rechaza_nan():
    from vibescan.http_client import RateLimiter

    for value in (float("nan"), float("inf"), 0, -1):
        with pytest.raises(ValueError):
            RateLimiter(value)


def test_el_tope_se_comparte_entre_herramientas(site_netloc):
    runner = FakeRunner(_nuclei_report("BASE"), "nuclei.jsonl", pedir=[("GET", "BASE/")] * 3)
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, max_pedidos=4)
    run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("nuclei", "zap"))
    assert cfg.pedidos == 4  # 3 de nuclei y 1 de zap: el tope es del escaneo, no de cada herramienta
    assert runner.codes == [200, 200, 200, 200, 429, 429]


def test_account_se_llama_aunque_la_corrida_falle(site_netloc):
    class Boom(FakeRunner):
        def run(self, *a, **kw):
            super().run(*a, **kw)
            raise ToolError("docker se cayó")

    log = RequestLog()
    cfg = HerramientasConfig(runner=Boom(b"", "nuclei.jsonl", pedir=[("GET", "BASE/a")]), log=log, rps=200)
    result = run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("nuclei",))
    assert cfg.pedidos == 1
    assert any("docker se cayó" in e for e in result.errors)


# --- DockerRunner con un docker falso --------------------------------------------------

class _FakeDocker:
    """Reemplaza ``DockerRunner._docker`` y ``subprocess.Popen(docker wait)``; registra cada llamada."""

    def __init__(self, fail_on=None, wait_code="0"):
        self.calls: list[tuple] = []
        self.fail_on, self.wait_code = fail_on, wait_code

    def __call__(self, *args, check=True, timeout=120):
        import subprocess as sp

        from vibescan.herramientas import ToolError as TE

        self.calls.append(args)
        if self.fail_on and args[:len(self.fail_on)] == self.fail_on:
            raise TE("falla simulada")
        return sp.CompletedProcess(args, 0, stdout="", stderr="")


def _runner_with(fake, monkeypatch, tmp_path, wait_code="0", write=None):
    import subprocess as sp

    import vibescan.herramientas as hmod

    runner = hmod.DockerRunner()
    monkeypatch.setattr(runner, "_docker", fake)
    workdirs = []
    real_mkdtemp = hmod.tempfile.mkdtemp

    def mkdtemp(prefix=""):
        d = real_mkdtemp(prefix=prefix, dir=tmp_path)
        workdirs.append(Path(d))
        if write:
            (Path(d) / write).write_bytes(b"{}")
        return d

    monkeypatch.setattr(hmod.tempfile, "mkdtemp", mkdtemp)

    class FakePopen:
        def __init__(self, *a, **kw):
            import io
            self.stdout = io.StringIO(wait_code)

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(hmod.subprocess, "Popen", FakePopen)
    return runner, workdirs


def _a_proxy(site_netloc):
    from vibescan.proxy import ProxyPolicy, ScopedProxy

    return ScopedProxy(parse_target(site_netloc), ProxyPolicy(methods=BASELINE, rps=10, max_requests=5),
                       RequestLog(), "test")


def test_runner_aisla_la_red_y_limpia_todo(site_netloc, monkeypatch, tmp_path):
    fake = _FakeDocker()
    runner, workdirs = _runner_with(fake, monkeypatch, tmp_path, write="zap.json")
    with _a_proxy(site_netloc) as proxy:
        run = runner.run("zap", "img", ["arg"], proxy, out_dir="/zap/wrk", outputs=["zap.json"], timeout=5)
    assert run.exit_code == 0 and run.outputs == {"zap.json": b"{}"}
    creates = [c for c in fake.calls if c[:2] == ("network", "create")]
    assert any("--internal" in c for c in creates)
    tool_run = next(c for c in fake.calls if c[0] == "run" and "img" in c)
    net = tool_run[tool_run.index("--network") + 1]
    assert any(c[:2] == ("network", "create") and "--internal" in c and c[-1] == net for c in fake.calls)
    relay_run = next(c for c in fake.calls if c[0] == "run" and "vibescan-relay:2" in c)
    assert relay_run[relay_run.index("--network") + 1] != "bridge"
    assert any(c[0] == "rm" for c in fake.calls) and any(c[:2] == ("network", "rm") for c in fake.calls)
    assert not workdirs[0].exists()  # la salida cruda se borró


def test_runner_borra_la_salida_aunque_falle_la_limpieza(site_netloc, monkeypatch, tmp_path):
    fake = _FakeDocker(fail_on=("rm",))
    runner, workdirs = _runner_with(fake, monkeypatch, tmp_path, write="zap.json")
    with _a_proxy(site_netloc) as proxy:
        run = runner.run("zap", "img", [], proxy, out_dir="/zap/wrk", outputs=["zap.json"], timeout=5)
    assert run.outputs  # el resultado no se pierde
    assert not workdirs[0].exists()
    assert any(c[:2] == ("network", "rm") for c in fake.calls)  # la red se intentó borrar igual
    assert runner.leftovers


def test_short_error_con_stderr_vacio():
    import subprocess as sp

    from vibescan.herramientas import _short_error

    assert _short_error(sp.CompletedProcess([], 1, stdout="", stderr="\n")) == ""


def test_import_directo_de_herramientas_no_es_circular():
    import subprocess as sp
    import sys

    proc = sp.run([sys.executable, "-c", "import vibescan.herramientas"], capture_output=True, text=True,
                  cwd=Path(__file__).resolve().parent.parent)
    assert proc.returncode == 0, proc.stderr


def test_alcance_limita_las_rutas_que_pasan(site_netloc):
    runner = FakeRunner(b"{}", "zap.json", pedir=[("GET", "BASE/assets/app.js"), ("GET", "BASE/"),
                                                   ("GET", "BASE/assets/../index.html")])
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, inicio="/index.html", alcance="/assets/")
    run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    assert runner.codes[0] != 403 and runner.codes[1:] == [403, 403]
    zopts = runner.calls[0]["args"][runner.calls[0]["args"].index("-z") + 1]
    assert "globalexcludeurl.url_list.url(0).regex=" in zopts


def test_regex_de_exclusion_de_zap():
    import re

    from vibescan.checks.zap import _exclude_regex

    r = _exclude_regex(("/benchmark/sqli-00/",), ("/benchmark/sqli-Index.html",))
    assert not re.match(r, "https://localhost:8443/benchmark/sqli-00/BenchmarkTest00001")
    assert not re.match(r, "https://localhost:8443/benchmark/sqli-Index.html")
    assert re.match(r, "https://localhost:8443/benchmark/sqli-01/BenchmarkTest00100")
    assert re.match(r, "https://localhost:8443/benchmark/sqli-000/x")
    assert re.match(r, "https://localhost:8443/")


@pytest.mark.parametrize("extra", [["--herramientas", "nuclei,zap", "--herramientas-alcance", "/a/"],
                                   ["--herramientas", "zap", "--herramientas-alcance", "/"],
                                   ["--herramientas", "zap", "--herramientas-alcance", "http://otro/a/"]])
def test_cli_rechaza_alcances_invalidos(extra, capsys):
    assert main(["scan", "localhost:3000", *extra]) == 2


def test_instancias_sin_evidencia_ni_query():
    from vibescan.checks.zap import parse_instances

    raw = json.dumps({"site": [{"alerts": [{"pluginid": "40018", "cweid": "89", "riskcode": "3", "confidence": "2",
                                            "instances": [{"uri": f"http://l/a/{i}?q=secreto", "method": "POST",
                                                           "param": "id", "evidence": "sk_live_FAKE"}
                                                          for i in range(15)]}]}]}).encode()
    rows = parse_instances(raw, "zap-ataque")
    assert len(rows) == 15  # todas, no las 10 del reporte
    assert rows[0] == {"herramienta": "zap-ataque", "regla": "zap-40018", "cwe": "89", "riesgo": "3",
                       "confianza": "2", "metodo": "POST", "url": "http://l/a/0?[query oculta]", "parametro": "id"}
    assert "sk_live" not in json.dumps(rows)


@pytest.mark.parametrize("ruta", ["/VulnerableApp/ErrorBasedSQLInjectionVulnerability/LEVEL_1",
                                  "/VulnerableApp/PersistentXSSInHTMLTagVulnerability/LEVEL_1",
                                  "/u/user-settings-and-preferences-2024"])
def test_rutas_con_palabras_largas_no_se_tapan(ruta):
    from vibescan.target import mask_path_tokens

    assert mask_path_tokens(ruta) == ruta


def test_las_tiras_aleatorias_en_rutas_se_tapan_casi_siempre():
    import random
    import string

    from vibescan.target import mask_path_tokens

    rnd = random.Random(1234)
    alpha = string.ascii_letters + string.digits + "-_"
    tapadas = sum("token oculto" in mask_path_tokens("/t/" + "".join(rnd.choice(alpha) for _ in range(32)))
                  for _ in range(500))
    assert tapadas >= 490


def test_full_scan_siembra_el_spider_y_espera_a_zap(site_netloc):
    runner = FakeRunner(b"{}", "zap.json")
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, ataque=True, inicio="/app/", timeout=20 * 60)
    run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    call = runner.calls[0]
    assert "--hook=/zap/wrk/vibescan_hooks.py" in call["args"]
    hook = call["inputs"]["vibescan_hooks.py"].decode()
    ns: dict = {}
    exec(hook, ns)  # el hook generado es Python válido y devuelve la ruta de inicio
    assert ns["zap_spider"]("zap", "http://x/") == ("zap", f"http://{site_netloc}/app/")
    assert call["grace"] is None  # el full scan termina por su propio tope de tiempo, con reporte
    zopts = call["args"][call["args"].index("-z") + 1]
    assert "set_option_max_scan_duration_in_mins(10)" in hook  # 20 - 2 de spider - 5 de pasivo - 3


def test_baseline_en_la_raiz_no_lleva_hook(site_netloc):
    runner = FakeRunner(b"{}", "zap.json")
    _scan(site_netloc, runner, ("zap",))
    call = runner.calls[0]
    assert call["inputs"] is None and call["grace"] == 120
    assert "-T" not in call["args"]


def test_runner_escribe_las_entradas_y_rechaza_nombres_raros(site_netloc, monkeypatch, tmp_path):
    fake = _FakeDocker()
    runner, workdirs = _runner_with(fake, monkeypatch, tmp_path)
    seen = {}
    real_run = runner._docker

    def spy(*args, **kw):
        if args and args[0] == "run" and "img" in args:
            seen["hook"] = (workdirs[0] / "h.py").read_bytes()
        return real_run(*args, **kw)

    monkeypatch.setattr(runner, "_docker", spy)
    with _a_proxy(site_netloc) as proxy:
        runner.run("zap", "img", [], proxy, out_dir="/zap/wrk", outputs=[], timeout=5, inputs={"h.py": b"x = 1"})
        assert seen["hook"] == b"x = 1"
        for bad in ("../h.py", "a/b.py", ".bashrc"):
            with pytest.raises(ToolError):
                runner.run("zap", "img", [], proxy, out_dir="/zap/wrk", outputs=[], timeout=5, inputs={bad: b""})


@pytest.mark.parametrize("alfabeto", ["0123456789", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                                      "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"])
def test_tokens_de_un_solo_tipo_de_caracter_se_tapan(alfabeto):
    import random

    from vibescan.target import mask_path_tokens

    rnd = random.Random(99)
    tapadas = sum("token oculto" in mask_path_tokens("/t/" + "".join(rnd.choice(alfabeto) for _ in range(32)))
                  for _ in range(300))
    assert tapadas >= 280


def test_mask_path_tokens_no_se_cuelga_con_tramos_largos():
    import time

    from vibescan.target import mask_path_tokens

    t = time.monotonic()
    for seg in ("0" * 5000 + "%20", "a" * 5000 + "!", "Ab" * 3000 + "!", "0" * 40 + "a"):
        assert "token oculto" in mask_path_tokens("/r/" + seg)
    assert time.monotonic() - t < 1


@pytest.mark.parametrize("inicio, ruta", [("/", "/admin"), ("/", "/benchmark/sqli-01/x"),
                                          ("/benchmark/", "/benchmark/sqli-01/x")])
def test_alcance_no_se_abre_por_la_ruta_de_inicio(inicio, ruta, site_netloc):
    runner = FakeRunner(b"{}", "zap.json", pedir=[("GET", "BASE" + ruta)])
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, inicio=inicio, alcance="/benchmark/sqli-00/")
    run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    assert runner.codes == [403]


def test_cli_rechaza_ataque_con_timeout_que_no_alcanza(capsys):
    assert main(["scan", "localhost:3000", "--herramientas", "zap", "--ataque", "--herramientas-timeout", "5"]) == 2
    assert "al menos" in capsys.readouterr().err


def test_rechazos_sin_fin_cortan_aunque_el_full_scan_espere(site_netloc, monkeypatch, tmp_path):
    import vibescan.herramientas as hmod
    import vibescan.proxy as pmod

    monkeypatch.setattr(pmod, "MAX_REJECTED", 2)
    monkeypatch.setattr(hmod, "GRACIA_TOPE", 0)
    fake = _FakeDocker()
    runner, _ = _runner_with(fake, monkeypatch, tmp_path)

    class SlowPopen:  # el contenedor no termina solo: solo lo corta el runner
        def __init__(self, *a, **kw):
            import io
            self.stdout = io.StringIO("137")
            self.killed = False

        def poll(self):
            return 0 if any(c[0] == "kill" for c in fake.calls) else None

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(hmod.subprocess, "Popen", SlowPopen)
    proxy = pmod.ScopedProxy(parse_target(site_netloc), pmod.ProxyPolicy(methods=BASELINE, rps=10, max_requests=2),
                             RequestLog(), "zap-ataque")
    with proxy:
        for _ in range(4):
            proxy._record_blocked("GET", "x", "fuera")
        assert proxy.flooded.is_set() and not proxy._take_slot()
        run = runner.run("zap-ataque", "img", [], proxy, out_dir="/zap/wrk", outputs=[], timeout=60, grace=None)
    assert any(c[0] == "kill" for c in fake.calls) and not run.timed_out


def _con_reglas(estado: bytes):
    class ConReglas(FakeRunner):
        def run(self, *a, **kw):
            res = super().run(*a, **kw)
            res.outputs["vibescan-reglas.json"] = estado
            return res

    return ConReglas(b"{}", "zap.json")


def _estado(total, activas):
    return json.dumps({"total": total, "activas": activas}).encode()


def test_reglas_elegidas_van_al_hook_y_al_reporte(site_netloc):
    runner = _con_reglas(_estado(50, [{"id": "40018", "nombre": "SQL Injection"}]))
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, ataque=True, reglas=(40018, 99999))
    result = run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    hook = runner.calls[0]["inputs"]["vibescan_hooks.py"].decode()
    assert "disable_all_scanners()" in hook and "[40018, 99999]" in hook
    notas = " ".join(result.snapshot.notes + result.errors)
    assert "40018 SQL Injection" in notas
    assert "No están entre las reglas activas de esta versión de ZAP: 99999" in notas


def test_baseline_no_usa_reglas(site_netloc):
    runner = FakeRunner(b"{}", "zap.json")
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, reglas=(40018,))
    result = run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    hook = (runner.calls[0]["inputs"] or {}).get("vibescan_hooks.py", b"").decode()
    assert "disable_all_scanners" not in hook
    assert "reglas activas" not in " ".join(result.snapshot.notes)


@pytest.mark.parametrize("start", [None, "/benchmark/sqli-Index.html"])
def test_hook_compila_y_restringe_la_politica(start, tmp_path, monkeypatch):
    src = zap_hooks(start, 10, (40018, 99999)).decode()
    compile(src, "hook", "exec")
    llamadas = []

    class Ascan:
        prendidas: set = set()

        def set_option_max_scan_duration_in_mins(self, n): llamadas.append("dur")
        def set_option_thread_per_host(self, n): llamadas.append("hilos")
        def disable_all_scanners(self): llamadas.append("disable"); self.prendidas.clear()

        def enable_scanners(self, rid):
            llamadas.append(f"enable {rid}")
            if rid == "99999":
                raise RuntimeError("no existe")
            self.prendidas.add(rid)

        def scanners(self):
            return [{"id": i, "name": "r", "enabled": str(i in self.prendidas).lower()} for i in ("40018", "6")]

    class Zap:
        ascan = Ascan()

    escritos = {}
    real_open = open

    def fake_open(path, mode="r", *a, **kw):
        if str(path).startswith("/zap/wrk/"):
            dest = tmp_path / Path(path).name
            escritos[path] = dest
            return real_open(dest, mode, *a, **kw)
        return real_open(path, mode, *a, **kw)

    ns = {"open": fake_open}
    exec(src, ns)
    ns["zap_started"](Zap(), "https://x")
    assert llamadas.index("disable") < llamadas.index("enable 40018")
    estado = json.loads(escritos["/zap/wrk/vibescan-reglas.json"].read_text())
    assert estado == {"total": 2, "activas": [{"id": "40018", "nombre": "r"}]}
    assert "40018 r" in rules_note(json.dumps(estado).encode(), (40018, 99999))


@pytest.mark.parametrize("raw", [None, b"", b"{roto", b"null", b"[1, 2]", b'{"total": "x", "activas": []}',
                                 b'{"total": 3, "activas": "no"}'])
def test_estado_de_reglas_ilegible_no_confirma(raw):
    assert rules_note(raw, (40018,)) == "no se pudo confirmar qué reglas quedaron activas."


def test_estado_de_reglas_filtra_lo_que_viene_del_contenedor():
    raw = _estado(50, [1, "x", {"id": "<script>", "nombre": "a"}, {"id": "40018", "nombre": "SQL\nInjection"},
                       {"id": "6", "nombre": "Path"}])
    note = rules_note(raw, (40018,))
    assert "<script>" not in note
    assert "40018 SQL" in note
    assert "1 reglas que no se pidieron" in note and ": 6." in note


def test_reglas_inexistentes_avisan_que_no_hubo_ataque(site_netloc):
    log = RequestLog()
    cfg = HerramientasConfig(runner=_con_reglas(_estado(50, [])), log=log, rps=200, ataque=True, reglas=(40015,))
    result = run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    assert "no corrió ningún ataque activo" in " ".join(result.snapshot.notes + result.errors)


def test_sin_lista_de_scanners_no_afirma_que_no_hubo_ataque():
    assert "no corrió" not in rules_note(_estado(0, []), (40015,))


@pytest.mark.parametrize("extra,msg", [
    (["--herramientas-reglas", "40018"], "va con --ataque"),
    (["--ataque", "--herramientas-reglas", "40018;rm"], "separados por comas"),
    (["--ataque", "--herramientas-reglas", ""], "separados por comas"),
    (["--ataque", "--herramientas-reglas", "\u00b2"], "separados por comas"),
])
def test_cli_rechaza_reglas_invalidas(extra, msg, capsys):
    assert main(["scan", "localhost:3000", "--herramientas", "zap", *extra]) == 2
    assert msg in capsys.readouterr().err


def test_cli_pasa_las_reglas_a_la_config(monkeypatch):
    vistas = {}

    def fake_run_scan(*a, herramientas=None, **kw):
        vistas["reglas"] = herramientas.reglas
        raise SystemExit(0)

    monkeypatch.setattr("vibescan.cli.run_scan", fake_run_scan)
    with pytest.raises(SystemExit):
        main(["scan", "localhost:3000", "--herramientas", "zap", "--ataque", "--herramientas-timeout", "30",
              "--herramientas-reglas", "40018, 40019"])
    assert vistas["reglas"] == (40018, 40019)


def _zap_alertas(*alertas) -> bytes:
    return json.dumps({"site": [{"alerts": list(alertas)}]}).encode()


def _alerta(plugin, risk="1", instances=None, name="Alerta"):
    return {"pluginid": plugin, "riskcode": risk, "confidence": "2", "alert": name, "cweid": "0",
            "instances": instances or [{"method": "GET", "uri": "http://localhost:3000/"}]}


def test_cookie_que_la_fase_1_no_vio_no_se_descarta():
    raw = _zap_alertas(_alerta("10054", instances=[
        {"method": "GET", "uri": "http://localhost:3000/", "param": "security"},
        {"method": "GET", "uri": "http://localhost:3000/", "param": "sesion"},
    ]))
    assert parse_zap(raw, "zap", frozenset({"security", "sesion"})) == []
    [f] = parse_zap(raw, "zap", frozenset({"sesion"}))
    assert f.locations == ["GET http://localhost:3000/ (parámetro security)"]
    assert "no recibió esta cookie" in f.explanation
    [f] = parse_zap(raw, "zap")  # la Fase 1 no recibió cookies
    assert len(f.locations) == 2


def test_alerta_deducida_de_la_version_va_como_informativa():
    [f] = parse_zap(_zap_alertas(_alerta("20020", risk="3", name="Apache HTTP Server Version")), "zap")
    assert f.severity.name == "INFO"
    assert "solo del número de versión" in f.explanation


def test_zap_usa_las_cookies_que_vio_la_fase_1(site_netloc):
    raw = _zap_alertas(_alerta("10054", instances=[
        {"method": "GET", "uri": f"http://{site_netloc}/", "param": "otra"},
        {"method": "GET", "uri": f"http://{site_netloc}/", "param": "session_id"}]))  # la manda el fixture en /
    log = RequestLog()
    cfg = HerramientasConfig(runner=FakeRunner(raw, "zap.json"), log=log, rps=200)
    result = run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("zap",))
    [f] = [f for f in result.findings if f.rule_id == "zap-10054"]
    assert f.locations == [f"GET http://{site_netloc}/ (parámetro otra)"]


def test_zap_no_pide_httponly_a_cookies_anti_csrf():
    raw = _zap_alertas(_alerta("10010", instances=[
        {"method": "GET", "uri": "http://localhost:3000/", "param": "XSRF-TOKEN"}]))
    assert parse_zap(raw, "zap") == []
