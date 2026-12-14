"""Fase 2: plantillas de exposición de Nuclei, en Docker, con su única salida por el proxy.

De las oficiales, solo ``http/exposures`` de un release fijo de nuclei-templates (``-pt http``):
archivos, configs, logs, backups y tokens en rutas conocidas (``/.env``, ``/.git/config``,
``/metrics``...). Pedir esas rutas es activo. Sin interactsh (``-ni``) ni búsqueda de
actualizaciones (``-duc``), y sin las etiquetas que mandan payloads o hablan con servicios de terceros.

Lo que Nuclei extrae (``extracted-results``) suele ser el secreto mismo: pasa por ``scrub`` antes de
llegar al Finding. Los pares pedido/respuesta no se piden (``-omit-raw``).

Además de las oficiales corren las plantillas propias de ``herramientas/plantillas/`` (ids
``vibescan-*``, en español): configs de ejemplo o de respaldo servidas como texto
(``config/config.inc.php.dist``, ``wp-config.php.bak``, ``settings.py.bak``...). Solo GET, sin
extractores, y validan el contenido además del código de estado, para que el fallback de una SPA
(200 con ``index.html`` para cualquier ruta) no dispare nada. Se montan en solo lectura aparte del
volumen de las oficiales, que no cambia. Donde una oficial pide la misma ruta (``generic-php-files``:
``/config.php.bak``, ``/settings.php.dist``...), queda solo el hallazgo de la propia, que es más estricta.
"""
from __future__ import annotations

import itertools
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from ..allowlist import ACTIVO
from .. import herramientas as h  # el módulo, no sus nombres: herramientas importa checks.secrets
from ..models import Finding, Severity
from .base import Check, ScanContext

SEVERITY = {"info": Severity.INFO, "low": Severity.BAJA, "medium": Severity.MEDIA, "high": Severity.ALTA,
            "critical": Severity.CRITICA}
EXCLUDED_TAGS = "oast,intrusive,dos,fuzz,token-spray,osint"
REPORT = "nuclei.jsonl"
ERRORS = "nuclei-errores.jsonl"  # -elog: los pedidos que fallaron del lado de Nuclei, hayan llegado o no al proxy
MAX_LOCATIONS = 10
OWN_TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "herramientas" / "plantillas"
OWN_TEMPLATES_MOUNT = "/plantillas-vibescan"
OWN_PREFIX = "vibescan-"
# Oficiales que piden algunas rutas de las propias: si las dos disparan en la misma URL, queda la propia.
OVERLAPPING_OFFICIAL = {"generic-php-files"}
GENERIC_FIX = ("Sacá ese archivo o panel del sitio público, o bloqueá la ruta en el servidor o en la config "
               "del hosting. Si quedaron expuestas claves o contraseñas, rotalas: ya hay que darlas por filtradas.")


def own_templates_mount() -> str | None:
    """El ``-v`` de las plantillas propias, en solo lectura; None si no están (se corre solo con las oficiales)."""
    if not any(OWN_TEMPLATES_DIR.glob(f"{OWN_PREFIX}*.yaml")):
        return None
    return f"{OWN_TEMPLATES_DIR}:{OWN_TEMPLATES_MOUNT}:ro"


def own_expected_paths(folder: Path = OWN_TEMPLATES_DIR) -> set[str]:
    """Las rutas que piden las plantillas propias (``{{BaseURL}}`` más el producto de sus payloads). Sirve para
    avisar si alguna no llegó al proxy: antes de agrandar las colas de conexiones del proxy y del relay se perdían
    varias por corrida, sin rastro en el log (lab/medicion-fase2.md, Pedidos perdidos de Nuclei)."""
    paths: set[str] = set()
    for f in sorted(folder.glob(f"{OWN_PREFIX}*.yaml")):
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        for req in data.get("http") or []:
            payloads = req.get("payloads") or {}
            keys = list(payloads)
            for path in req.get("path") or []:
                for combo in itertools.product(*(payloads[k] for k in keys)):
                    out = str(path).replace("{{BaseURL}}", "")
                    for k, v in zip(keys, combo):
                        out = out.replace("{{" + k + "}}", str(v))
                    paths.add(out)
    return paths


def missing_own_requests(entries: list[dict], expected: set[str], tool: str = "nuclei") -> set[str]:
    """Rutas de las plantillas propias que no pasaron por el proxy (ni como pedido ni como rechazo)."""
    seen = {urlsplit(e.get("url") or "").path for e in entries if e.get("note") == f"proxy:{tool}"}
    return expected - seen


# Tipos de falla del -elog, en un conjunto cerrado: al reporte no llega texto de Nuclei (un error puede traer un
# header o una ruta con un token). Se clasifica solo la causa, sin las URLs que cite, y por palabra entera.
CUT, TIMEOUT, REFUSED, OTHER = "con la conexión cortada", "sin respuesta a tiempo", "con la conexión rechazada", \
    "con otro error"
_CAUSE_RE = re.compile(r'cause="((?:[^"\\]|\\.)*)"')
_KINDS = ((re.compile(r"\b(eof|connection reset|broken pipe)\b", re.I), CUT),
          (re.compile(r"\b(timeout|deadline exceeded)\b", re.I), TIMEOUT),
          (re.compile(r"\bconnection refused\b", re.I), REFUSED))


def _error_kind(error: str) -> str:
    """Uno de los tipos de arriba para el campo ``error`` del -elog (en Nuclei 3.11: ``cause="..."``)."""
    found = _CAUSE_RE.search(error)
    cause = h._URL_RE.sub(" ", found.group(1) if found else error)
    return next((kind for pattern, kind in _KINDS if pattern.search(cause)), OTHER)


def failed_requests(raw: bytes, target) -> list[tuple[str, str, str]]:
    """Los pedidos en el alcance de ``target`` que fallaron del lado de Nuclei, según su ``-elog``:
    (plantilla, ruta, tipo de falla).

    Un pedido así puede haber llegado al proxy y al objetivo (Nuclei venció esperando la respuesta), pero Nuclei
    no vio la respuesta. Lo que está fuera de alcance (otro host, puerto o esquema, o con usuario en la URL) se
    deja afuera: el proxy ya lo rechazó y lo cuenta en su propio aviso."""
    out = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        url = str(item.get("input") or "")
        if not target.in_scope(url):
            continue
        out.append((str(item.get("template") or ""), urlsplit(url).path, _error_kind(str(item.get("error") or ""))))
    return out


def failed_note(failed: list[tuple[str, str, str]]) -> str:
    """"1 pedido falló ... (1 sin respuesta a tiempo)" / "35 pedidos fallaron ... (30 sin ..., 5 con ...)"."""
    counts = Counter(kind for _, _, kind in failed).most_common()
    detail = ", ".join(f"{n} {kind}" for kind, n in counts)
    verb = "pedido falló" if len(failed) == 1 else "pedidos fallaron"
    return (f"{len(failed)} {verb} del lado de Nuclei ({detail}): Nuclei no vio la respuesta, así que una "
            "exposición en esas rutas puede no haber salido.")


# Segundos por pedido. Más que los 15 s que el proxy espera al objetivo (ProxyPolicy.timeout), más su cola por el
# ritmo. Sin efecto medido sobre los timeouts que quedan (lab/medicion-fase2.md, Pedidos perdidos de Nuclei).
NUCLEI_TIMEOUT = 30


def nuclei_args(base_url: str, rps: float, propias: bool = True) -> list[str]:
    return [
        "-u", base_url,
        "-t", "/plantillas/http/exposures/",
        *(["-t", f"{OWN_TEMPLATES_MOUNT}/"] if propias else []),
        "-pt", "http",
        "-etags", EXCLUDED_TAGS,
        "-p", "http://salida:8080",
        "-ni", "-duc", "-nc", "-silent",
        "-jsonl", "-o", f"/out/{REPORT}", "-omit-raw", "-ot", "-elog", f"/out/{ERRORS}",
        "-H", f"User-Agent: {h.TOOL_USER_AGENT}",
        # -c y -pc acotan los pedidos en vuelo (5 plantillas x 5 payloads; el -pc por defecto es 25), y -timeout es
        # NUCLEI_TIMEOUT: ninguno de los dos con efecto medido. Sin reintentos: Nuclei no reintenta un timeout
        # (medido con -retries 1), y lo que falla queda en el -elog y en el aviso.
        "-rl", str(max(1, int(rps))), "-c", "5", "-pc", "5", "-timeout", str(NUCLEI_TIMEOUT), "-retries", "0",
    ]


def parse_report(raw: bytes) -> list[Finding]:
    grouped: dict[str, dict] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        tid = str(item.get("template-id") or "")
        if not tid:
            continue
        entry = grouped.setdefault(tid, {"info": item.get("info") or {}, "locations": [], "extracted": []})
        loc = h.shown_url(item.get("matched-at") or item.get("url") or "")
        if loc and loc not in entry["locations"]:
            entry["locations"].append(loc)
        for value in item.get("extracted-results") or []:
            # Lo extraído suele ser el secreto mismo: solo se dice qué es y cuánto mide, nunca el contenido.
            text = str(value)
            kinds = sorted({hit.kind.title for hit in h.find_secrets(text)})
            what = f"{', '.join(kinds)}, " if kinds else ""
            desc = f"valor extraído ({what}{len(text)} caracteres)"
            if desc not in entry["extracted"]:
                entry["extracted"].append(desc)
    own_locations = {loc for tid, e in grouped.items() if tid.startswith(OWN_PREFIX) for loc in e["locations"]}
    for tid in OVERLAPPING_OFFICIAL & set(grouped):
        grouped[tid]["locations"] = [loc for loc in grouped[tid]["locations"] if loc not in own_locations]
        if not grouped[tid]["locations"]:
            del grouped[tid]
    findings: list[Finding] = []
    for tid, entry in grouped.items():
        info = entry["info"]
        name = h.scrub(info.get("name") or tid, 120)
        severity = SEVERITY.get(str(info.get("severity") or "").lower(), Severity.INFO)
        locations = entry["locations"]
        extra = len(locations) - MAX_LOCATIONS
        locations = locations[:MAX_LOCATIONS] + ([f"... y {extra} más"] if extra > 0 else [])
        desc = h.scrub(info.get("description"), 300)
        remediation = h.scrub(info.get("remediation"), 300)
        # Las propias (vibescan-*) están en español y su remediación ya es el arreglo completo.
        own = tid.startswith(OWN_PREFIX)
        if own:
            fix = remediation or GENERIC_FIX
        else:
            fix = GENERIC_FIX + (f" Lo que recomienda la plantilla (en inglés): {remediation}" if remediation else "")
        about = (f" {desc}" if own else f" Descripción de la plantilla (en inglés): {desc}") if desc else ""
        findings.append(Finding(
            check_id="nuclei",
            rule_id=f"nuclei-{tid}",
            title=f"Exposición: {name}",
            severity=severity,
            explanation=("Cualquiera puede pedir esta ruta sin iniciar sesión, y devuelve algo que no debería ser "
                         "público." + about),
            fix=fix,
            prompt=(f"Un escáner encontró \"{name}\" expuesto en {', '.join(locations[:3])}. Decime de dónde sale "
                    "ese archivo o ruta en mi proyecto o en la config del hosting, y cómo dejar de publicarlo."),
            locations=locations,
            evidence="; ".join(entry["extracted"][:5]),
        ))
    return findings


class NucleiCheck(Check):
    id = "nuclei"
    name = "Nuclei: exposiciones en rutas conocidas"
    phase = 2
    mode = ACTIVO

    def run(self, ctx: ScanContext) -> list[Finding]:
        cfg = ctx.herramientas
        if cfg is None:
            return []
        run = None
        own = own_templates_mount()
        if own is None:
            ctx.add_note(f"{self.name}: no se encontraron las plantillas propias (herramientas/plantillas/); "
                         "corre solo con las oficiales.")
        mounts = [f"{h.NUCLEI_TEMPLATES_VOLUME}:/plantillas:ro", *([own] if own else [])]
        with cfg.proxy(ctx.target, self.id) as proxy:
            try:
                run = cfg.runner.run(self.id, h.NUCLEI_IMAGE,
                                     nuclei_args(ctx.target.base_url, cfg.rps, propias=own is not None), proxy,
                                     out_dir="/out", outputs=[REPORT, ERRORS], timeout=cfg.timeout, mounts=mounts)
            finally:
                cfg.account(proxy, self.id, run)  # aunque la corrida falle
        if REPORT not in run.outputs and run.exit_code not in (0, None):
            ctx.add_note(f"{self.name}: Nuclei terminó con error (código {run.exit_code}). "
                         "¿Están las plantillas? `py -m vibescan herramientas estado`.")
            return []
        failed = failed_requests(run.outputs.get(ERRORS, b""), ctx.target)
        if own is not None and not cfg.rechazados_tope:  # con el tope alcanzado ya hay un aviso propio
            expected = own_expected_paths()
            lost = missing_own_requests(list(cfg.log.entries), expected, self.id)
            lost |= {path for tpl, path, _ in failed if tpl.startswith(OWN_TEMPLATES_MOUNT + "/")} & expected
            if lost:
                ctx.add_note(f"{self.name}: {len(lost)} de los {len(expected)} pedidos de las plantillas propias "
                             "no tuvieron respuesta para Nuclei (no llegaron al proxy o fallaron del lado de Nuclei). "
                             "Una exposición en esas rutas puede no haber salido; volvé a correr el escaneo para "
                             "confirmar.")
        if failed:
            ctx.add_note(f"{self.name}: {failed_note(failed)}")
        raw = run.outputs.get(REPORT, b"")
        for line in raw.decode("utf-8", errors="replace").splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if item.get("template-id"):
                cfg.instancias.append({"herramienta": self.id, "regla": f"nuclei-{item['template-id']}",
                                       "url": h.shown_url(item.get("matched-at") or item.get("url") or "")})
        return parse_report(raw)
