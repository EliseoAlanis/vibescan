"""Reportes en español: Markdown, HTML simple y JSON (para la fase del LLM)."""
from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .engine import ScanResult
from .models import Finding, Severity

NO_LOGIN_LIMIT = "No se inició sesión: lo que está detrás del login no se revisó."
GET_ONLY_LIMIT = "Solo se hicieron pedidos GET a la página principal y a los JS/CSS que ella referencia, en el mismo host."
HIDDEN_PATHS_LIMIT = "No se probaron rutas ocultas (/.env, /.git), formularios, inyecciones ni fuzzing."
TLS_LIMIT = ("TLS: el escáner negocia solo TLS 1.2 o más, con un solo handshake; no probó si el servidor acepta "
             "también versiones viejas (TLS 1.0/1.1).")
SCOPE_LIMITS = [
    GET_ONLY_LIMIT,
    HIDDEN_PATHS_LIMIT,
    NO_LOGIN_LIMIT,
    "CORS se evaluó solo con los headers recibidos (sin enviar Origin).",
    "Los JS que se cargan dinámicamente (chunks de import()) no se descargaron.",
    "Ninguna clave encontrada se usó ni se validó contra su proveedor.",
]

# Chequeos cuyo resultado depende de quién sirve la app: en producción los pone el hosting
# (Vercel, Netlify...) o el servidor propio de la app. En un objetivo local se ve el servidor local.
HOSTING_DEPENDENT_CHECKS = frozenset({"headers", "cors"})

LOCAL_HEADERS_NOTICE = (
    "El objetivo es local: los headers de seguridad y el CORS son los que manda el servidor que corre "
    "en esta máquina. Si en producción la app es un sitio estático servido por un hosting (Vercel, "
    "Netlify, etc.) y en local la sirve un servidor de desarrollo (por ejemplo vite preview), esos "
    "hallazgos hablan del servidor local y no del sitio publicado: confirmalos en el sitio real o en la "
    "config de deploy (vercel.json, netlify.toml, _headers). Si la app tiene su propio servidor (Express, "
    "etc.), sí son los de la app."
)
FINDING_LOCAL_NOTE = (
    "Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, "
    "confirmalo en el sitio publicado antes de tratarlo como real."
)


# Versión fija (sin nombres de tablas ni URLs) para las instrucciones del LLM de la Fase 4: lo que
# sale del escaneo va dentro del bloque de datos, nunca en las instrucciones.
PRUEBAS_GENERIC_LIMITS = [
    "Fase 3 (activa): se revisó el control de acceso del backend (RLS e IDOR en Supabase, reglas de Firestore en "
    "Firebase) con dos usuarios de prueba, en solo lectura (GET más el login de cada usuario). El detalle de qué se "
    "probó está en 'alcance_fase3', dentro de los datos.",
    "No se probaron escrituras (crear, modificar, borrar): lo que se puede leer sin permiso muchas veces también "
    "se puede modificar.",
    "En Supabase, las funciones RPC que escriben datos no se pueden probar: PostgREST corre los GET en solo lectura.",
]


def pruebas_limits(pruebas: dict) -> list[str]:
    """Lo que hizo y no hizo la Fase 3 (usuarios de prueba), para la sección de alcance."""
    api = pruebas.get("api")
    logins = int(pruebas.get("logins") or 0)
    posts = f" Los únicos pedidos que no fueron GET son {logins} login(s)." if logins else " Todos los pedidos fueron GET."
    if pruebas.get("usuarios") != ["A", "B"]:
        what = "las reglas de Firestore" if pruebas.get("backend") == "firebase" else "RLS ni IDOR"
        return [f"Fase 3 (activa): no se pudo iniciar sesión con los dos usuarios de prueba en {api}, así que no se "
                f"probó {what} (detalle en los avisos).{posts}"]
    if pruebas.get("backend") == "firebase":
        colecciones = ", ".join(pruebas.get("tablas") or []) or "ninguna"
        return [
            f"Fase 3 (activa): se inició sesión con dos usuarios de prueba (A y B) en el emulador de Firebase Auth y "
            f"se leyó Firestore en {api}.{posts}",
            f"Colecciones leídas sin sesión, como A y como B: {colecciones}. Hasta 50 documentos por pedido; de los "
            "documentos solo se guardó cuántos eran, de qué usuario y los nombres de sus campos, nunca los valores.",
            "Solo Firestore: las reglas de Realtime Database y de Storage no se probaron.",
            "No se probaron escrituras (create, update, delete): una regla abierta para leer suele estarlo también "
            "para escribir.",
        ]
    if pruebas.get("modo") == "token":
        first = f"Fase 3 (activa): se usaron tokens de dos usuarios de prueba (A y B) obtenidos en la app, contra {api}."
    else:
        first = f"Fase 3 (activa): se inició sesión con dos usuarios de prueba (A y B) en {api}."
    tablas = ", ".join(pruebas.get("tablas") or []) or "ninguna"
    rutas = ", ".join(pruebas.get("rutas_idor") or []) or "ninguna"
    return [
        first + posts,
        f"Tablas leídas sin sesión, como A y como B: {tablas}. Como máximo 50 filas por pedido; de las filas solo "
        "se guardó cuántas eran y de qué usuario, nunca los valores.",
        f"Rutas de IDOR (solo las declaradas en la config de pruebas): {rutas}. Las que no se pudieron probar "
        "figuran en los avisos.",
        "No se probaron escrituras (insert, update, delete): una tabla sin RLS también se puede modificar.",
        "Las funciones RPC que escriben datos no se pueden probar: PostgREST corre los GET en solo lectura.",
    ]


def _with_pruebas(replacement: list[str]) -> list[str]:
    limits: list[str] = []
    for item in SCOPE_LIMITS:
        limits += replacement if item == NO_LOGIN_LIMIT else [item]
    return limits


TOOL_CHECKS = ("nuclei", "zap")


def tools_used(result: ScanResult) -> dict:
    """Qué herramientas de la Fase 2 corrieron. Sale del resumen del engine; si no está (un ScanResult armado a
    mano), de los hallazgos: un hallazgo de Nuclei o ZAP dice que la herramienta corrió."""
    if result.herramientas:
        return result.herramientas
    usadas = sorted({"zap" if f.check_id.startswith("zap") else f.check_id for f in result.findings
                     if f.check_id in TOOL_CHECKS or f.check_id.startswith("zap")})
    return {"usadas": usadas, "ataque": False, "sesion": False} if usadas else {}


def tools_limits(tools: dict) -> dict[str, list[str]]:
    """Reemplazos de las líneas fijas de alcance según lo que corrió en la Fase 2."""
    usadas = tools.get("usadas") or []
    if not usadas:
        return {}
    ataque = bool(tools.get("ataque"))
    hechas = []
    if "nuclei" in usadas:
        hechas.append("Nuclei (en Docker, por un proxy con alcance) pidió rutas conocidas de archivos y paneles "
                      "expuestos, como /.env o configs de respaldo, solo con GET.")
    if "zap" in usadas and ataque:
        hechas.append("ZAP hizo un full scan (--ataque, solo lab): recorrió el sitio y mandó payloads de inyección y "
                      "otros ataques, incluidos POST, por un proxy con alcance.")
    elif "zap" in usadas:
        hechas.append("ZAP (baseline) recorrió el sitio con su spider por un proxy con alcance, sin mandar ataques.")
    resto = ("Las pruebas de inyección se limitaron a las reglas activas de ZAP; no hubo fuzzing propio de vibescan."
             if ataque else "No se probaron formularios, inyecciones ni fuzzing (el full scan de ZAP corre solo con --ataque).")
    out = {
        GET_ONLY_LIMIT: ["La descarga pasiva pidió solo la página principal y los JS/CSS que ella referencia, en el "
                         "mismo host; además corrieron las herramientas de la Fase 2:"] + hechas,
        HIDDEN_PATHS_LIMIT: [resto],
    }
    if tools.get("sesion"):
        out[NO_LOGIN_LIMIT] = ["ZAP inició sesión con un usuario de prueba (--herramientas-sesion); la descarga "
                               "pasiva y Nuclei no."]
    return out


def scope_limits(result: ScanResult) -> list[str]:
    base = _with_pruebas(pruebas_limits(result.pruebas)) if result.pruebas else list(SCOPE_LIMITS)
    repl = tools_limits(tools_used(result))
    if result.pruebas:
        repl.pop(NO_LOGIN_LIMIT, None)  # la Fase 3 ya reemplazó esa línea
    limits: list[str] = []
    for item in base:
        limits += repl.get(item, [item])
    if result.target.scheme == "https":
        limits.append(TLS_LIMIT)
    return limits


def generic_scope_limits(with_pruebas: bool) -> list[str]:
    """Límites con texto fijo, para las instrucciones del LLM."""
    return _with_pruebas(PRUEBAS_GENERIC_LIMITS) if with_pruebas else list(SCOPE_LIMITS)


def finding_ids(findings: list[Finding]) -> list[str]:
    """IDs estables dentro de un escaneo (F1, F2...), en el orden del reporte."""
    return [f"F{i}" for i in range(1, len(findings) + 1)]


def depends_on_hosting(result: ScanResult, finding: Finding) -> bool:
    return result.target.is_local and finding.check_id in HOSTING_DEPENDENT_CHECKS


def _notices(result: ScanResult) -> list[str]:
    local = [LOCAL_HEADERS_NOTICE] if any(depends_on_hosting(result, f) for f in result.findings) else []
    return local + result.snapshot.notes + result.errors + result.skipped_checks


def _counts(findings: list[Finding]) -> dict[Severity, int]:
    c = Counter(f.severity for f in findings)
    return {sev: c.get(sev, 0) for sev in sorted(Severity, reverse=True)}


INCOMPLETE_SENTENCE = (
    "Escaneo incompleto: no se pudo analizar la página principal (mirá los avisos), así que no se revisaron sus "
    "headers, cookies ni código. Que no haya hallazgos no significa que el sitio esté bien.")


def summary_sentence(result: ScanResult) -> str:
    problems = [f for f in result.findings if f.severity > Severity.INFO]
    if result.snapshot.incomplete:
        return INCOMPLETE_SENTENCE
    # En un objetivo local, lo que depende del hosting (headers del servidor de desarrollo) se confirma en el sitio
    # publicado: no se cuenta como problema del código.
    hosting = [f for f in problems if depends_on_hosting(result, f)]
    problems = [f for f in problems if not depends_on_hosting(result, f)]
    confirm = (f"{len(hosting)} hallazgo(s) dependen del hosting: confirmalos en el sitio publicado (mirá el aviso)."
               if hosting else "")
    if not problems:
        if hosting:
            return "En el código de la app no encontramos problemas. " + confirm
        return "No encontramos problemas en lo que revisamos. Mirá igual la sección de alcance y límites."
    urgent = [f for f in problems if f.severity >= Severity.ALTA]
    text = f"Encontramos {len(problems)} problema(s) a corregir"
    if urgent:
        text += f", {len(urgent)} de prioridad alta o crítica. Lo más urgente: " + "; ".join(f.title for f in urgent[:3]) + "."
    else:
        text += ", ninguno de prioridad alta o crítica."
    return text + (" Además, " + confirm[0].lower() + confirm[1:] if confirm else "")


def _md_safe(s: str) -> str:
    return s.replace("`", "'")


def _fence(s: str) -> str:
    return s.replace("```", "'''")


def render_markdown(result: ScanResult) -> str:
    t = result.target
    snap = result.snapshot
    lines = [
        f"# Reporte de seguridad: {t.netloc}",
        "",
        f"- **Objetivo:** `{_md_safe(t.base_url)}`",
        f"- **Fecha:** {result.started_at} (UTC)",
        f"- **Pedidos realizados:** {result.request_count} (detalle en `requests.jsonl`)",
        f"- **Archivos analizados:** {len(snap.resources)}",
    ]
    if result.pruebas:
        lines.append(f"- **Usuarios de prueba:** A y B en `{_md_safe(result.pruebas['api'])}` (Fase 3, solo lectura)")
    lines += [
        "",
        "## Resumen",
        "",
        summary_sentence(result),
        "",
        "| Severidad | Cantidad |",
        "|---|---|",
    ]
    lines += [f"| {sev.label} | {n} |" for sev, n in _counts(result.findings).items()]
    notices = _notices(result)
    if notices:
        lines += ["", "**Avisos:**", ""] + [f"- {_md_safe(n)}" for n in notices]

    ids = dict(zip(map(id, result.findings), finding_ids(result.findings)))
    lines += ["", "## Hallazgos", ""]
    if not result.findings:
        lines.append("Sin hallazgos.")
    for sev in sorted(Severity, reverse=True):
        group = [f for f in result.findings if f.severity == sev]
        if not group:
            continue
        lines += [f"### Severidad {sev.label}", ""]
        for i, f in enumerate(group, 1):
            lines += [f"#### {sev.label} {i}. {f.title} ({ids[id(f)]})", ""]
            if depends_on_hosting(result, f):
                lines += [f"> **Ojo:** {FINDING_LOCAL_NOTE}", ""]
            if f.locations:
                lines.append("**Dónde:**")
                lines += [f"- `{_md_safe(loc)}`" for loc in f.locations]
                lines.append("")
            if f.evidence:
                lines += ["**Evidencia** (los secretos se muestran enmascarados):", "", "```text", _fence(f.evidence), "```", ""]
            lines += [
                f"**Qué significa:** {f.explanation}", "",
                f"**Cómo arreglarlo:** {f.fix}", "",
                "**Prompt para pegar en Lovable/Cursor:**", "",
                "```text", _fence(f.prompt), "```", "",
            ]

    lines += ["## Lo que está bien", ""]
    lines += [f"- {_md_safe(p)}" for p in result.passed] or ["- (nada para destacar)"]
    lines += ["", "## Recursos no analizados", ""]
    if snap.skipped:
        lines += [f"- `{_md_safe(url)}`: {reason}" for url, reason in snap.skipped]
    else:
        lines.append("- Ninguno.")
    lines += ["", "## Alcance y límites de este escaneo", ""]
    lines += [f"- {_md_safe(s)}" for s in scope_limits(result)]
    lines += ["", f"_Generado por vibescan. Archivos analizados: " + ", ".join(f"`{_md_safe(r.url)}`" for r in snap.resources) + "_", ""]
    return "\n".join(lines)


_CSS = """
:root{--bg:#f7f7f5;--card:#fff;--text:#1c1c1c;--muted:#5f5f5f;--border:#e2e2de;--code:#f1f1ee;
--crit:#b3261e;--alta:#d9480f;--media:#b7791f;--baja:#2b6cb0;--info:#5f6b7a;--ok:#2f855a}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#141414;--card:#1d1d1d;--text:#ececec;
--muted:#a5a5a5;--border:#333;--code:#262626;--crit:#f2726a;--alta:#ff8a4c;--media:#e3b341;--baja:#7aa7e0;--info:#9aa5b1;--ok:#68c48f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 16px 64px}h1{font-size:1.6rem;margin:0 0 8px}
h2{margin-top:40px;border-bottom:1px solid var(--border);padding-bottom:6px}
.meta{color:var(--muted);font-size:.95rem}.meta div{margin:2px 0}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}
.pill{border:1px solid var(--border);background:var(--card);border-radius:999px;padding:4px 12px;font-size:.9rem}
.card{background:var(--card);border:1px solid var(--border);border-left:5px solid var(--info);border-radius:8px;padding:16px 18px;margin:16px 0}
.card h3{margin:0 0 8px;font-size:1.1rem}.sev{font-size:.8rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.s4{border-left-color:var(--crit)}.s4 .sev{color:var(--crit)}.s3{border-left-color:var(--alta)}.s3 .sev{color:var(--alta)}
.s2{border-left-color:var(--media)}.s2 .sev{color:var(--media)}.s1{border-left-color:var(--baja)}.s1 .sev{color:var(--baja)}
.s0 .sev{color:var(--info)}code,pre{font-family:ui-monospace,Consolas,monospace;font-size:.88rem}
pre{background:var(--code);border-radius:6px;padding:10px 12px;white-space:pre-wrap;word-break:break-word;margin:6px 0}
.loc{word-break:break-all}.label{font-weight:600;margin-top:10px}
button{font:inherit;font-size:.85rem;border:1px solid var(--border);background:var(--card);color:var(--text);border-radius:6px;padding:3px 10px;cursor:pointer}
ul.ok li::marker{color:var(--ok)}
.note{background:var(--code);border-radius:6px;padding:8px 12px;font-size:.92rem}
"""

_JS = """
document.querySelectorAll('button[data-copy]').forEach(function(b){b.addEventListener('click',function(){
var t=document.getElementById(b.getAttribute('data-copy')).innerText;
if(navigator.clipboard){navigator.clipboard.writeText(t).then(function(){b.textContent='Copiado';
setTimeout(function(){b.textContent='Copiar prompt'},1500)})}})});
"""


def render_html(result: ScanResult) -> str:
    e = html.escape
    t = result.target
    snap = result.snapshot
    parts = [
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        f"<title>Reporte de seguridad: {e(t.netloc)}</title><style>{_CSS}</style></head><body><main>",
        f"<h1>Reporte de seguridad: {e(t.netloc)}</h1><div class=\"meta\">",
        f"<div>Objetivo: <code>{e(t.base_url)}</code></div>",
        f"<div>Fecha: {e(result.started_at)} (UTC)</div>",
        f"<div>Pedidos realizados: {result.request_count} (detalle en requests.jsonl) | Archivos analizados: {len(snap.resources)}</div>",
        (f"<div>Usuarios de prueba: A y B en <code>{e(result.pruebas['api'])}</code> (Fase 3, solo lectura)</div>"
         if result.pruebas else ""),
        "</div><h2>Resumen</h2>",
        f"<p>{e(summary_sentence(result))}</p><div class=\"counts\">",
    ]
    parts += [f"<span class=\"pill\">{e(sev.label)}: <b>{n}</b></span>" for sev, n in _counts(result.findings).items()]
    parts.append("</div>")
    notices = _notices(result)
    if notices:
        parts.append("<p><b>Avisos:</b></p><ul>" + "".join(f"<li>{e(n)}</li>" for n in notices) + "</ul>")

    parts.append("<h2>Hallazgos</h2>")
    if not result.findings:
        parts.append("<p>Sin hallazgos.</p>")
    for idx, (fid, f) in enumerate(zip(finding_ids(result.findings), result.findings)):
        parts.append(f"<section class=\"card s{int(f.severity)}\" id=\"{fid}\"><div class=\"sev\">{e(f.severity.label)} · {fid}</div>"
                     f"<h3>{e(f.title)}</h3>")
        if depends_on_hosting(result, f):
            parts.append(f"<p class=\"note\"><b>Ojo:</b> {e(FINDING_LOCAL_NOTE)}</p>")
        if f.locations:
            parts.append("<div class=\"label\">Dónde</div><ul>" + "".join(f"<li class=\"loc\"><code>{e(l)}</code></li>" for l in f.locations) + "</ul>")
        if f.evidence:
            parts.append(f"<div class=\"label\">Evidencia (secretos enmascarados)</div><pre>{e(f.evidence)}</pre>")
        parts += [
            f"<div class=\"label\">Qué significa</div><p>{e(f.explanation)}</p>",
            f"<div class=\"label\">Cómo arreglarlo</div><p>{e(f.fix)}</p>",
            f"<div class=\"label\">Prompt para pegar en Lovable/Cursor <button type=\"button\" data-copy=\"p{idx}\">Copiar prompt</button></div>",
            f"<pre id=\"p{idx}\">{e(f.prompt)}</pre></section>",
        ]

    parts.append("<h2>Lo que está bien</h2><ul class=\"ok\">" + ("".join(f"<li>{e(p)}</li>" for p in result.passed) or "<li>(nada para destacar)</li>") + "</ul>")
    parts.append("<h2>Recursos no analizados</h2><ul>")
    parts += [f"<li class=\"loc\"><code>{e(u)}</code>: {e(r)}</li>" for u, r in snap.skipped] or ["<li>Ninguno.</li>"]
    parts.append("</ul><h2>Alcance y límites de este escaneo</h2><ul>" + "".join(f"<li>{e(s)}</li>" for s in scope_limits(result)) + "</ul>")
    parts.append(f"<p class=\"meta\">Generado por vibescan.</p></main><script>{_JS}</script></body></html>")
    return "".join(parts)


def to_json(result: ScanResult) -> dict:
    t = result.target
    return {
        "target": {"host": t.host, "scheme": t.scheme, "port": t.port, "base_url": t.base_url},
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "request_count": result.request_count,
        "resources": [{"url": r.url, "kind": r.kind, "status": r.result.status} for r in result.snapshot.resources],
        "skipped": [{"url": u, "reason": r} for u, r in result.snapshot.skipped],
        "incompleto": result.snapshot.incomplete,
        "resumen": summary_sentence(result),
        "notes": result.snapshot.notes,
        "errors": result.errors,
        "passed": result.passed,
        "skipped_checks": result.skipped_checks,
        "authorization": _authorization_json(result),
        **({"pruebas": result.pruebas} if result.pruebas else {}),
        **({"herramientas": result.herramientas} if result.herramientas else {}),
        "alcance": scope_limits(result),
        # Marca para la Fase 4: en un objetivo local, los hallazgos con depende_del_hosting=true
        # pueden ser del servidor local y no del sitio publicado.
        "entorno": {
            "objetivo_local": t.is_local,
            "aviso_headers": LOCAL_HEADERS_NOTICE if t.is_local else None,
        },
        "findings": [
            {"id": fid, **f.to_dict(), "depende_del_hosting": depends_on_hosting(result, f)}
            for fid, f in zip(finding_ids(result.findings), result.findings)
        ],
    }


def _authorization_json(result: ScanResult) -> dict | None:
    """Bajo qué autorización se corrió el escaneo. Sin 'autorizado_por': puede ser un dato personal."""
    perm = result.permission
    if perm is None:
        return None
    auth = perm.entry.autorizacion
    return {
        "host": perm.host,
        "category": perm.entry.categoria,
        "modes": sorted(perm.modes),
        "source": auth.fuente,
        "expires": auth.vencimiento.isoformat() if auth.vencimiento else None,
        "token_verified_via": perm.verified_via,
    }


def write_reports(result: ScanResult, out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"md": out / "reporte.md", "html": out / "reporte.html", "json": out / "findings.json"}
    paths["md"].write_text(render_markdown(result), encoding="utf-8")
    paths["html"].write_text(render_html(result), encoding="utf-8")
    paths["json"].write_text(json.dumps(to_json(result), indent=2, ensure_ascii=False), encoding="utf-8")
    return paths
