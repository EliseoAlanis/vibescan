"""Genera lab/semillas-vulnerableapp.txt a partir de la app corriendo en el lab.

VulnerableApp no pone los parámetros en el HTML ni en el sitemap: los arma el JS de cada nivel
(``url + "?id=" + document.getElementById("carId").value``). Este script lee, solo con GET y solo
contra http://127.0.0.1:9191:

1. ``/VulnerableApp/allEndPointJson``: los niveles de cada módulo, su método y su plantilla.
2. La plantilla JS de cada nivel (y los módulos que importa de ``../Common/``): los nombres de los
   parámetros que agrega a la URL del nivel.
3. La plantilla HTML: el valor por defecto de cada campo (la primera ``<option>`` o el ``value`` del
   ``<input>``). Si el JS pone un literal (``?returnTo=/``), se usa ese.

Los valores son siempre los benignos de la propia app, nunca los payloads de ``AttackVectors`` ni de
``ChallengeCard``: los ataques los arma ZAP. Quedan afuera los niveles POST (el escaneo activo no sabe
qué cuerpo mandar) y los módulos que hacen que la app pida URLs externas (SSRF): sembrar su valor
por defecto haría que el contenedor salga a un tercero, por fuera del proxy.

Uso, desde scanner/ y con la app levantada: ``py lab/semillas_vulnerableapp.py``.
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path
from urllib.parse import quote

BASE = "http://127.0.0.1:9191"  # solo el lab: VulnerableApp publicada en 127.0.0.1
APP = "/VulnerableApp"
SALIDA = Path(__file__).resolve().parent / "semillas-vulnerableapp.txt"
# Módulos que no se siembran, con el motivo (va al encabezado del archivo).
SIN_SEMILLAS = {
    "SSRFVulnerability": "sus parámetros son URLs que la app pide: sembrarlos haría salir al contenedor a un tercero",
}
DEFAULT = "1"

# "?id=" + document.getElementById("carId").value, "?src=/imagenes/" + ..., "?returnTo=/" o
# "&password=" + encodeURIComponent(password): el literal y lo que se le suma (un campo o una variable).
_PARAM_JS = re.compile(
    r"""[?&]([A-Za-z_][A-Za-z0-9_]{0,40})=([^"'`&+]*)["'`](?:\s*\+\s*(?:encodeURIComponent\(\s*)?"""
    r"""(?:document\.getElementById\(\s*["']([\w-]+)["']\s*\)\.value|([A-Za-z_]\w*)))?""")
_PUSH_JS = re.compile(r"""\.push\(\s*["']([A-Za-z_][A-Za-z0-9_]{0,40})=["']""")
_SET_JS = re.compile(r"""\.set\(\s*["']([A-Za-z_][A-Za-z0-9_]{0,40})["']\s*,\s*([A-Za-z_]\w*)?""")
# Parámetros que el JS arma para otra URL (no la del nivel).
IGNORAR = {("CachePoisoning", "level"): "es del POST a /clearCache"}
# Valores benignos para campos que no traen uno en la plantilla.
VALORES = {"ipaddress": "127.0.0.1"}
_VAR_ID_JS = r"""\b{var}\s*=\s*document\.getElementById\(\s*["']([\w-]+)["']\s*\)\.value"""
_IMPORT_JS = re.compile(r"""from\s+["']\.\./Common/([\w-]+\.js)["']""")
_SELECT = r"""<select[^>]*\bid=["']{id}["'][^>]*>.*?<option[^>]*\bvalue=["']([^"']*)["']"""
_INPUT = r"""<input[^>]*\bid=["']{id}["'][^>]*>"""
_VALUE = re.compile(r"""\bvalue=["']([^"']*)["']""")


def get(path: str) -> str:
    req = urllib.request.Request(BASE + path, headers={"User-Agent": "vibescan-lab-semillas"})
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - URL fija del lab
        return resp.read().decode("utf-8", errors="replace")


def valor_de(html: str, js: str, elem: str | None, var: str | None) -> str:
    if var and not elem:
        m = re.search(_VAR_ID_JS.format(var=re.escape(var)), js)
        elem = m.group(1) if m else None
    if not elem:
        return DEFAULT
    m = re.search(_SELECT.format(id=re.escape(elem)), html, re.S | re.I)
    if m and m.group(1):
        return m.group(1)
    m = re.search(_INPUT.format(id=re.escape(elem)), html, re.I)
    if m:
        v = _VALUE.search(m.group(0))
        if v and v.group(1):
            return v.group(1)
    return DEFAULT


def valor(name: str, html: str, js: str, elem: str | None, var: str | None) -> str:
    v = valor_de(html, js, elem, var)
    return VALORES.get(name, v) if v == DEFAULT else v


def parametros(modulo: str, js: str, html: str) -> dict[str, str]:
    params: dict[str, str] = {}
    for name, literal, elem, var in _PARAM_JS.findall(js):
        if name in params or (modulo, name) in IGNORAR:
            continue
        if "://" in literal:
            continue  # un literal que es una URL (externa) no se siembra
        suma = valor(name, html, js, elem or None, var or None) if (elem or var) else ""
        params[name] = (literal + suma) or valor(name, html, js, None, None)
    for name in _PUSH_JS.findall(js):
        if name not in params and (modulo, name) not in IGNORAR:
            m = re.search(rf"""["']{name}=["']\s*\+\s*(?:encodeURIComponent\(\s*)?(\w+)""", js)
            params[name] = valor(name, html, js, None, m.group(1) if m else None)
    for name, var in _SET_JS.findall(js):
        if name not in params and (modulo, name) not in IGNORAR:
            params[name] = valor(name, html, js, None, var or None)
    return params


def main() -> None:
    niveles = json.loads(get(f"{APP}/allEndPointJson"))
    semillas: list[str] = []
    sin_parametros: list[str] = []
    post: list[str] = []
    cache: dict[str, tuple[str, str]] = {}
    for vuln in niveles:
        modulo = vuln["Name"]
        for nivel in vuln["Detailed Information"]:
            ruta = f"{APP}/{modulo}/{nivel['Level']}"
            if modulo in SIN_SEMILLAS:
                continue
            if nivel.get("HttpMethod") != "GET":
                post.append(ruta)
                continue
            plantilla = nivel.get("HtmlTemplate")
            if not plantilla:
                sin_parametros.append(ruta)
                continue
            if (modulo, plantilla) not in cache:
                base = f"{APP}/templates/{modulo}/{plantilla}"
                js = get(base + ".js")
                for comun in _IMPORT_JS.findall(js):
                    js += "\n" + get(f"{APP}/templates/{modulo}/Common/{comun}")
                cache[(modulo, plantilla)] = (js, get(base + ".html"))
            js, html = cache[(modulo, plantilla)]
            params = parametros(modulo, js, html)
            if not params:
                sin_parametros.append(ruta)
                continue
            query = "&".join(f"{k}={quote(v, safe='/')}" for k, v in params.items())
            semillas.append(f"{BASE}{ruta}?{query}")
    lines = [
        "# Semillas de VulnerableApp para el full scan de ZAP (--herramientas-semillas).",
        "# Generado por lab/semillas_vulnerableapp.py contra http://127.0.0.1:9191 (solo GET, solo el lab).",
        "# Valores: los benignos por defecto de cada plantilla, nunca payloads.",
        *(f"# Sin semillas: {m} ({motivo})." for m, motivo in SIN_SEMILLAS.items()),
        *(f"# Parámetro ignorado: {m} {p} ({motivo})." for (m, p), motivo in IGNORAR.items()),
        f"# Niveles POST sin semilla ({len(post)}): el escaneo activo no sabe qué cuerpo mandar.",
        f"# Niveles GET sin parámetros en su plantilla ({len(sin_parametros)}): "
        + ", ".join(r.removeprefix(APP + "/") for r in sin_parametros),
        *semillas,
    ]
    SALIDA.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{len(semillas)} semillas en {SALIDA.name}; {len(post)} niveles POST y {len(sin_parametros)} GET sin "
          "parámetros quedan afuera.")


if __name__ == "__main__":
    sys.exit(main())
