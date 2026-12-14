"""Plantillas propias de Nuclei (``herramientas/plantillas/vibescan-*.yaml``): configs de ejemplo o de
respaldo servidas como texto.

Las respuestas de abajo son inventadas (ninguna contraseña es real). Los matchers se evalúan con un
intérprete chico en Python (status, word y regex, con ``negative``, ``condition`` y
``case-insensitive``): alcanza para probar que el contenido del archivo dispara y que el fallback de
una SPA no. La validación con Nuclei de verdad corre en Docker, si está.
"""
from __future__ import annotations

import itertools
import json
import re
import shutil
import subprocess

import pytest
import yaml

from vibescan.checks import nuclei as nc
from vibescan.engine import run_scan
from vibescan.herramientas import NUCLEI_IMAGE, HerramientasConfig, ToolRun
from vibescan.http_client import RequestLog, Transport
from vibescan.target import parse_target

SECRETO = "sk_live_51FAKEfakeKEYforTESTSonly0000NotReal"  # el de FAKE_SECRETS de conftest.py
TOKEN_URL = "FAKEqueryTOKENnotREAL0001"

PLANTILLAS = sorted(nc.OWN_TEMPLATES_DIR.glob("*.yaml"))
POR_ID_TODAS = {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) for p in PLANTILLAS}
LISTADO = "vibescan-listado-directorio"
# Las de configs de ejemplo o de respaldo (familias php, django, rails); la de listados va aparte.
POR_ID = {tid: t for tid, t in POR_ID_TODAS.items() if tid != LISTADO}

# --- respuestas inventadas -------------------------------------------------------------------

PHP_DVWA = """<?php
# Database variables
$_DVWA = array();
$_DVWA[ 'db_server' ]   = getenv('DB_SERVER') ?: '127.0.0.1';
$_DVWA[ 'db_user' ]     = getenv('DB_USER') ?: 'dvwa';
$_DVWA[ 'db_password' ] = getenv('DB_PASSWORD') ?: 'FAKEcambiame';
"""
PHP_WORDPRESS = """<?php
define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'wp' );
define( 'DB_PASSWORD', 'FAKEcambiame' );
"""
PHP_JOOMLA = """<?php
class JConfig {
\tpublic $user = 'joomla';
\tpublic $password = 'FAKEcambiame';
}
"""
DJANGO = """from pathlib import Path

SECRET_KEY = 'FAKE-no-es-una-clave-de-verdad'
DEBUG = False
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'PASSWORD': 'FAKEcambiame',
    }
}
"""
RAILS = """default: &default
  adapter: postgresql
  username: app
  password: FAKEcambiame

production:
  <<: *default
  database: app_production
"""
PHP_BOM_MAYUSCULAS = "\ufeff<?PHP\n$db_password = 'FAKEcambiame';\n"
# Una config real con HTML adentro de un valor: no por eso deja de ser una config expuesta.
PHP_CON_HTML = """<?php
$config["footer"] = "<html><body>pie</body></html>";
$db_password = 'FAKEcambiame';
"""
# El fallback de una SPA (Juice Shop): 200 con index.html para cualquier ruta.
SPA = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>OWASP Juice Shop</title>
<base href="/"><link rel="stylesheet" href="styles.css"></head>
<body><app-root></app-root><script src="main.js" type="module"></script></body></html>
"""
# Una página de documentación que cita configs: tiene lo que buscan las tres familias, pero es HTML.
DOCS_HTML = """<!doctype html><html><body><h1>Cómo configurar</h1><pre>
<?php $_DVWA[ 'db_password' ] = '...';
DEBUG = False
SECRET_KEY = 'x'
  adapter: mysql
  password: x</pre></body></html>
"""
# Un PHP ejecutado que falla: el servidor devuelve el error, no el código.
PHP_EJECUTADO = """<br />
<b>Warning</b>:  Undefined variable $db_password in <b>/var/www/html/config.php</b> on line <b>3</b><br />
"""
JSON_ERROR = '{"error":"<?php not allowed","db_password":null}'
XML_COMENTARIO = '<?xml version="1.0"?><!-- <?php $password=1; ?> --><a/>'
# Las rutas de las propias que también pide la oficial generic-php-files (no excluida): sus hallazgos
# se juntan en parse_report. Si cambia, que sea a propósito.
RUTAS_DE_GENERIC_PHP_FILES = {f"/{f}.php{e}" for f in ("config", "settings")
                              for e in (".bak", ".dist", ".old", ".save", ".txt")}

# --- intérprete chico de matchers de Nuclei --------------------------------------------------


def _matcher(m: dict, status: int, body: str) -> bool:
    assert m.get("part", "body") == "body"
    kind = m["type"]
    if kind == "status":
        hit = status in m["status"]
    elif kind == "word":
        text = body.lower() if m.get("case-insensitive") else body
        words = [w.lower() if m.get("case-insensitive") else w for w in m["words"]]
        hits = [w in text for w in words]
        hit = all(hits) if m.get("condition") == "and" else any(hits)
    elif kind == "regex":
        hits = [re.search(r, body) is not None for r in m["regex"]]
        hit = all(hits) if m.get("condition") == "and" else any(hits)
    else:
        raise AssertionError(f"tipo de matcher no previsto: {kind}")
    return not hit if m.get("negative") else hit


def dispara(plantilla: dict, status: int, body: str) -> bool:
    (req,) = plantilla["http"]
    results = [_matcher(m, status, body) for m in req["matchers"]]
    return all(results) if req.get("matchers-condition") == "and" else any(results)


def rutas(plantilla: dict) -> list[str]:
    (req,) = plantilla["http"]
    (path,) = req["path"]
    payloads = req["payloads"]
    names = list(payloads)
    out = []
    for combo in itertools.product(*(payloads[n] for n in names)):
        p = path
        for name, value in zip(names, combo):
            p = p.replace("{{" + name + "}}", value)
        out.append(p.replace("{{BaseURL}}", ""))
    return out


# --- las plantillas -----------------------------------------------------------------------------


def test_hay_plantillas_propias_y_parsean():
    assert set(POR_ID_TODAS) == set(POR_ID) | {LISTADO}
    assert set(POR_ID) == {
        "vibescan-php-config-ejemplo", "vibescan-php-config-respaldo",
        "vibescan-django-settings-ejemplo", "vibescan-django-settings-respaldo",
        "vibescan-rails-database-ejemplo", "vibescan-rails-database-respaldo",
    }


@pytest.mark.parametrize("tid", sorted(POR_ID))
def test_plantilla_solo_get_sin_extractores_y_con_validacion_de_contenido(tid):
    t = POR_ID[tid]
    assert t["id"] == tid and tid.startswith(nc.OWN_PREFIX)
    info = t["info"]
    assert info["severity"] == ("high" if tid.endswith("-respaldo") else "medium")
    assert info["name"] and info["description"] and info["remediation"]
    tags = set(info["tags"].split(","))
    assert "vibescan" in tags and not tags & set(nc.EXCLUDED_TAGS.split(","))
    assert list(t) == ["id", "info", "http"]  # nada de code, dns, headless, workflows...
    (req,) = t["http"]
    assert req["method"] == "GET"
    assert "extractors" not in req and "body" not in req and "raw" not in req and "headers" not in req
    assert req["matchers-condition"] == "and"
    assert info["metadata"]["max-request"] == len(rutas(t))
    matchers = req["matchers"]
    assert {"type": "status", "status": [200]} in matchers
    contenido = [m for m in matchers if m["type"] != "status" and not m.get("negative")]
    assert len(contenido) >= 2  # un marcador del lenguaje y una clave de config
    negativos = [m for m in matchers if m.get("negative")]
    if "-php-" in tid:
        # PHP: <?php anclado al principio del cuerpo, en vez de un negativo de HTML (una config puede traer HTML).
        assert not negativos
        assert any(m["type"] == "regex" and all(r.startswith("^") for r in m["regex"]) for m in contenido)
    else:
        assert len(negativos) == 1 and negativos[0].get("case-insensitive")
        assert {"<html", "<!doctype"} <= set(negativos[0]["words"])


def test_rutas_en_la_raiz_y_en_config_incluido_el_hueco_de_dvwa():
    todas = {r for t in POR_ID.values() for r in rutas(t)}
    for ruta in ("/config/config.inc.php.dist", "/config.php.dist", "/config.php.bak", "/config.php.sample",
                 "/config.php.old", "/wp-config.php.bak", "/wp-config.php.save", "/wp-config.php.sample",
                 "/settings.py.bak", "/config/database.yml.sample", "/database.yml.sample"):
        assert ruta in todas
    assert all(r.startswith("/") and "//" not in r for r in todas)
    assert len(todas) == sum(len(rutas(t)) for t in POR_ID.values())  # ninguna ruta repetida entre plantillas
    assert {r for r in todas if r.count("/") == 1 and ".php" in r} & RUTAS_DE_GENERIC_PHP_FILES == \
        RUTAS_DE_GENERIC_PHP_FILES


@pytest.mark.parametrize("tid,body", [
    ("vibescan-php-config-ejemplo", PHP_DVWA),
    ("vibescan-php-config-ejemplo", PHP_WORDPRESS),
    ("vibescan-php-config-respaldo", PHP_WORDPRESS),
    ("vibescan-php-config-respaldo", PHP_JOOMLA),
    ("vibescan-php-config-respaldo", PHP_BOM_MAYUSCULAS),
    ("vibescan-php-config-respaldo", PHP_CON_HTML),
    ("vibescan-django-settings-ejemplo", DJANGO),
    ("vibescan-django-settings-respaldo", DJANGO),
    ("vibescan-rails-database-ejemplo", RAILS),
    ("vibescan-rails-database-respaldo", RAILS),
])
def test_el_archivo_servido_como_texto_dispara(tid, body):
    assert dispara(POR_ID[tid], 200, body)
    assert not dispara(POR_ID[tid], 404, body)


@pytest.mark.parametrize("tid", sorted(POR_ID))
@pytest.mark.parametrize("body", [SPA, DOCS_HTML, PHP_EJECUTADO, JSON_ERROR, XML_COMENTARIO, "", "Not Found"],
                         ids=["spa", "docs-html", "php-ejecutado", "json", "xml", "vacio", "texto"])
def test_ni_el_fallback_de_una_spa_ni_html_ni_php_ejecutado_disparan(tid, body):
    assert not dispara(POR_ID[tid], 200, body)


def test_docs_html_solo_no_dispara_por_ser_html():
    """Sin el negativo de HTML, la página de documentación dispararía Django y Rails: el test de arriba
    prueba el negativo y no pasa por casualidad."""
    for tid in ("vibescan-django-settings-respaldo", "vibescan-rails-database-respaldo"):
        (req,) = POR_ID[tid]["http"]
        sin_negativo = {**POR_ID[tid], "http": [{**req, "matchers": [m for m in req["matchers"]
                                                                       if not m.get("negative")]}]}
        assert dispara(sin_negativo, 200, DOCS_HTML)


def test_listado_de_directorio_solo_get_y_valida_el_contenido():
    t = POR_ID_TODAS[LISTADO]
    assert list(t) == ["id", "info", "http"] and t["info"]["severity"] == "medium"
    (req,) = t["http"]
    assert req["method"] == "GET" and "extractors" not in req and "headers" not in req
    assert t["info"]["metadata"]["max-request"] == len(rutas(t)) == 6
    assert all(r.endswith("/") and r.count("/") == 2 for r in rutas(t))  # una carpeta de la raíz, nada más
    serve_index = "<!DOCTYPE html><html><head><title>listing directory /ftp/</title></head><body>acquisitions.md"
    apache = "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1>"
    python = "<html><head><title>Directory listing for /files/</title></head>"
    spa = "<!doctype html><html><head><title>OWASP Juice Shop</title></head><body><app-root></app-root>"
    for body in (serve_index, apache, python):
        assert dispara(t, 200, body)
    assert not dispara(t, 200, spa) and not dispara(t, 404, apache)
    for body in (PHP_DVWA, DJANGO, RAILS):
        assert not dispara(t, 200, body)


def test_cada_familia_dispara_solo_con_lo_suyo():
    otros = {"php": [DJANGO, RAILS], "django": [PHP_DVWA, PHP_WORDPRESS, RAILS], "rails": [PHP_DVWA, DJANGO]}
    for tid, t in POR_ID.items():
        familia = tid.split("-")[1]
        for body in otros[familia]:
            assert not dispara(t, 200, body), (tid, body[:20])


# --- integración con el chequeo ------------------------------------------------------------------


def test_argumentos_suman_el_directorio_propio_sin_sacar_las_oficiales():
    args = nc.nuclei_args("http://127.0.0.1:4280", 10)
    ts = [args[i + 1] for i, a in enumerate(args) if a == "-t"]
    assert ts == ["/plantillas/http/exposures/", f"{nc.OWN_TEMPLATES_MOUNT}/"]
    assert "-t" in nc.nuclei_args("x", 1, propias=False)
    assert f"{nc.OWN_TEMPLATES_MOUNT}/" not in nc.nuclei_args("x", 1, propias=False)


def test_montaje_propio_en_solo_lectura():
    assert nc.OWN_TEMPLATES_DIR.is_dir()
    assert nc.own_templates_mount().endswith(":/plantillas-vibescan:ro")


class _Runner:
    def __init__(self, report: bytes):
        self.report = report
        self.calls: list[dict] = []

    def run(self, tool, image, args, proxy, *, out_dir, outputs, timeout, mounts=None, inputs=None, grace=120):
        self.calls.append({"args": args, "mounts": mounts, "inputs": inputs})
        return ToolRun(exit_code=0, outputs={nc.REPORT: self.report})


def _reporte(base: str) -> bytes:
    """Un reporte de Nuclei como el que dejan las plantillas propias, con su ``info`` tal cual."""
    lines = []
    for tid, path in (("vibescan-php-config-ejemplo", "/config/config.inc.php.dist"),
                      ("vibescan-php-config-respaldo", f"/wp-config.php.bak?v={TOKEN_URL}"),
                      ("vibescan-php-config-respaldo", "/config.php.old")):
        info = dict(POR_ID[tid]["info"])
        lines.append({"template-id": tid, "template-path": f"{nc.OWN_TEMPLATES_MOUNT}/{tid}.yaml", "info": info,
                      "type": "http", "host": base, "matched-at": f"{base}{path}",
                      # Las plantillas no tienen extractores; si alguna vez algo llega acá, no se copia.
                      **({"extracted-results": [f"DB_PASSWORD={SECRETO}"]} if "wp-config" in path else {})})
    return ("\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n").encode()


def test_reporte_de_las_plantillas_propias_en_espanol_y_enmascarado():
    findings = {f.rule_id: f for f in nc.parse_report(_reporte("http://127.0.0.1:4280"))}
    assert set(findings) == {"nuclei-vibescan-php-config-ejemplo", "nuclei-vibescan-php-config-respaldo"}
    ej = findings["nuclei-vibescan-php-config-ejemplo"]
    assert ej.severity.name == "MEDIA"
    assert ej.title == "Exposición: Config de ejemplo de PHP servida como texto"
    assert ej.locations == ["http://127.0.0.1:4280/config/config.inc.php.dist"]
    assert ej.fix == " ".join(POR_ID["vibescan-php-config-ejemplo"]["info"]["remediation"].split())
    assert " ".join(POR_ID["vibescan-php-config-ejemplo"]["info"]["description"].split()) in ej.explanation
    assert ej.evidence == ""
    re_ = findings["nuclei-vibescan-php-config-respaldo"]
    assert re_.severity.name == "ALTA"
    assert re_.locations == ["http://127.0.0.1:4280/wp-config.php.bak?[query oculta]",
                             "http://127.0.0.1:4280/config.php.old"]
    text = json.dumps([f.to_dict() for f in findings.values()], ensure_ascii=False)
    assert "(en inglés)" not in text
    assert SECRETO not in text and TOKEN_URL not in text
    assert re_.evidence and "caracteres" in re_.evidence


def test_reporte_junta_la_oficial_que_pide_las_mismas_rutas():
    base = "http://127.0.0.1:4280"
    lines = [
        {"template-id": "generic-php-files", "info": {"name": "Generic PHP files", "severity": "medium"},
         "matched-at": f"{base}/config.php.bak"},
        {"template-id": "generic-php-files", "info": {"name": "Generic PHP files", "severity": "medium"},
         "matched-at": f"{base}/index.php.bak"},
        {"template-id": "vibescan-php-config-respaldo", "info": POR_ID["vibescan-php-config-respaldo"]["info"],
         "matched-at": f"{base}/config.php.bak"},
    ]
    raw = "\n".join(json.dumps(x) for x in lines).encode()
    by_rule = {f.rule_id: f for f in nc.parse_report(raw)}
    assert by_rule["nuclei-vibescan-php-config-respaldo"].locations == [f"{base}/config.php.bak"]
    assert by_rule["nuclei-generic-php-files"].locations == [f"{base}/index.php.bak"]  # lo que no repite, queda
    solo_repetida = nc.parse_report("\n".join(json.dumps(x) for x in (lines[0], lines[2])).encode())
    assert [f.rule_id for f in solo_repetida] == ["nuclei-vibescan-php-config-respaldo"]


def test_escaneo_monta_las_propias_junto_a_las_oficiales(site_netloc):
    runner = _Runner(_reporte("BASE"))
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, max_pedidos=50)
    result = run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("nuclei",))
    (call,) = runner.calls
    assert call["mounts"][0].endswith(":/plantillas:ro")
    assert call["mounts"][1] == f"{nc.OWN_TEMPLATES_DIR}:{nc.OWN_TEMPLATES_MOUNT}:ro"
    assert call["inputs"] is None  # nada en /out, que es de lectura y escritura
    assert f"{nc.OWN_TEMPLATES_MOUNT}/" in call["args"]
    assert any(f.rule_id == "nuclei-vibescan-php-config-ejemplo" for f in result.findings)


def test_escaneo_sin_plantillas_propias_corre_con_las_oficiales_y_avisa(site_netloc, tmp_path, monkeypatch):
    monkeypatch.setattr(nc, "OWN_TEMPLATES_DIR", tmp_path)
    runner = _Runner(b"")
    log = RequestLog()
    cfg = HerramientasConfig(runner=runner, log=log, rps=200, max_pedidos=50)
    result = run_scan(parse_target(site_netloc), Transport(rps=50, log=log), herramientas=cfg, usar=("nuclei",))
    (call,) = runner.calls
    assert len(call["mounts"]) == 1 and call["mounts"][0].endswith(":/plantillas:ro")
    assert [a for a in call["args"] if a.startswith("/plantillas")] == ["/plantillas/http/exposures/"]
    nota = next(n for n in result.snapshot.notes if "plantillas propias" in n)
    assert str(tmp_path) not in nota  # sin rutas locales en el reporte


# --- Nuclei de verdad (solo si hay Docker y la imagen) -------------------------------------------


def _hay_imagen() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", NUCLEI_IMAGE], capture_output=True,
                              timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _nuclei(*args: str) -> str:
    proc = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", nc.own_templates_mount(),
                           NUCLEI_IMAGE, *args, "-t", f"{nc.OWN_TEMPLATES_MOUNT}/", "-duc", "-nc"],
                          capture_output=True, text=True, timeout=180)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out[-800:]
    return out


@pytest.mark.skipif(not _hay_imagen(), reason="sin Docker o sin la imagen de Nuclei")
def test_nuclei_carga_y_valida_las_plantillas():
    # Con un directorio vacío, -validate también dice "validated successfully": por eso se listan antes.
    listadas = {line.rsplit("/", 1)[-1].removesuffix(".yaml") for line in _nuclei("-tl").splitlines()
                if line.startswith(f"{nc.OWN_TEMPLATES_MOUNT}/")}
    assert listadas == set(POR_ID_TODAS)
    out = _nuclei("-validate")
    assert "no templates found" not in out and "All templates validated successfully" in out
