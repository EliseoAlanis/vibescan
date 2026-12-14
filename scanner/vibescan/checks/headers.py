"""Headers de seguridad de la respuesta de la página principal."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..crawl import meta_csp
from ..models import Finding, Severity
from ..target import LOCAL_HOSTS
from .base import PASIVO, Check, ScanContext

CHECK_ID = "headers"
HSTS_MIN_AGE = 15_552_000  # 180 días


def hosting_hint(base_url: str) -> str:
    if (urlsplit(base_url).hostname or "").lower() in LOCAL_HOSTS:
        # Un objetivo local es el servidor de desarrollo, no el deploy: el cambio va en la config del hosting.
        return (
            f"La estoy probando en local ({base_url}), así que aplicalo en la config del hosting donde se publica: "
            "vercel.json (clave \"headers\") en Vercel, netlify.toml o public/_headers en Netlify, o el servidor "
            "propio si lo tiene; si no sabés cuál es, preguntame. No cambies solo el servidor de desarrollo. "
            "Aplicalo a todas las rutas y no rompas nada de lo que ya funciona."
        )
    return (
        f"Mi app está desplegada en {base_url}. Si el hosting es Vercel, usá vercel.json (clave \"headers\"); "
        "si es Netlify, netlify.toml o public/_headers; si es otro, decime exactamente dónde se configura. "
        "Aplicalo a todas las rutas y no rompas nada de lo que ya funciona."
    )


def parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


class HeadersCheck(Check):
    id = CHECK_ID
    mode = PASIVO
    name = "Headers de seguridad"

    def run(self, ctx: ScanContext) -> list[Finding]:
        main = ctx.snapshot.main
        if main.status is None or ctx.snapshot.incomplete:
            return []
        h = main.headers
        loc = [main.shown_url]
        base = ctx.target.base_url
        out: list[Finding] = []

        def add(rule_id, title, severity, explanation, fix, prompt, evidence=""):
            out.append(Finding(CHECK_ID, rule_id, title, severity, explanation, fix, prompt, loc, evidence))

        # --- Content-Security-Policy -------------------------------------
        header_csp = h.get("Content-Security-Policy")
        metas = [] if header_csp else meta_csp(main.text)
        csp_raw = header_csp or (metas[0] if metas else None)
        in_meta = " (declarada en <meta>)" if csp_raw and not header_csp else ""
        csp = parse_csp(csp_raw) if csp_raw else {}
        # frame-ancestors no vale en una CSP de <meta>: para clickjacking cuenta solo la del header.
        header_directives = parse_csp(header_csp) if header_csp else {}
        if not csp_raw:
            note = " (hay una versión Report-Only, que no bloquea nada)" if h.get("Content-Security-Policy-Report-Only") else ""
            add(
                "csp-missing", "Falta la política de seguridad de contenido (CSP)", Severity.MEDIA,
                "La CSP le dice al navegador de dónde puede cargar scripts. Sin ella, si alguien logra "
                "inyectar código en tu página (XSS), el navegador lo ejecuta sin restricciones" + note + ".",
                "Agregá el header Content-Security-Policy. Empezá con algo como "
                "\"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\" "
                "y sumá los dominios que tu app realmente usa (Supabase, Stripe, analytics). Probalo primero "
                "con Content-Security-Policy-Report-Only.",
                "Agregá un header Content-Security-Policy a mi app. Revisá el código para listar todos los "
                "dominios externos que usa (APIs, Supabase, fuentes, analytics, pagos) y armá una política "
                "estricta: default-src 'self', script-src sin 'unsafe-inline' ni 'unsafe-eval', object-src 'none', "
                "base-uri 'self', frame-ancestors 'none'. " + hosting_hint(base),
            )
        else:
            scripts = csp.get("script-src", csp.get("default-src"))
            issues = []
            if scripts is None:
                issues.append("no restringe scripts (no tiene script-src ni default-src)")
            else:
                has_nonce = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in scripts)
                if "'unsafe-inline'" in scripts and not has_nonce:
                    issues.append("permite scripts inline ('unsafe-inline')")
                if "'unsafe-eval'" in scripts:
                    issues.append("permite eval ('unsafe-eval')")
                # Con 'strict-dynamic' y un nonce o hash (la CSP estricta recomendada), los navegadores ignoran
                # las fuentes por host y por esquema: '*' o https: quedan solo de respaldo para navegadores viejos.
                strict = has_nonce and "'strict-dynamic'" in scripts
                if "*" in scripts and not strict:
                    issues.append("permite scripts de cualquier dominio (*)")
                schemes = [t for t in ("https:", "http:", "data:") if t in scripts]
                if schemes and not strict:
                    issues.append("permite scripts de cualquier dominio con " + ", ".join(schemes))
            if issues:
                add(
                    "csp-weak", "La CSP existe pero es débil", Severity.BAJA,
                    "Tu CSP " + "; ".join(issues) + ". Eso le quita buena parte de la protección contra XSS.",
                    "Quitá 'unsafe-inline'/'unsafe-eval'/*/https:/data: de script-src; si necesitás scripts inline, "
                    "usá nonces o hashes, y listá los dominios externos uno por uno.",
                    "Mi Content-Security-Policy actual " + "; ".join(issues) + ". Ajustala para que script-src no use "
                    "'unsafe-inline', 'unsafe-eval', '*' ni esquemas sueltos como https: o data:, usando nonces o "
                    "hashes si hace falta y listando los dominios externos que de verdad uso. " + hosting_hint(base),
                    evidence=f"Content-Security-Policy{in_meta}: {csp_raw[:300]}",
                )
            else:
                ctx.add_pass(f"CSP presente{in_meta} y sin directivas inseguras evidentes en script-src.")

        # --- Clickjacking: X-Frame-Options / frame-ancestors ---------------
        xfo = (h.get("X-Frame-Options") or "").strip().upper()
        ancestors = header_directives.get("frame-ancestors")
        open_ancestors = ancestors is not None and any(t in ("*", "https:", "http:") for t in ancestors)
        if (ancestors is not None and not open_ancestors) or xfo in ("DENY", "SAMEORIGIN"):
            ctx.add_pass("Protección contra clickjacking (X-Frame-Options o frame-ancestors).")
        else:
            add(
                "clickjacking", "La página puede mostrarse dentro de otro sitio (clickjacking)", Severity.MEDIA,
                "Otro sitio podría cargar tu app en un marco invisible y engañar a tus usuarios para que hagan "
                "clic en botones (borrar, pagar, aceptar) sin darse cuenta.",
                "Agregá X-Frame-Options: DENY (o SAMEORIGIN) y/o frame-ancestors 'none' en la CSP.",
                "Agregá a todas las respuestas de mi app los headers X-Frame-Options: DENY y "
                "Content-Security-Policy con frame-ancestors 'none' (si ya hay CSP, sumá esa directiva). "
                + hosting_hint(base),
                evidence=f"X-Frame-Options: {xfo}" if xfo else "",
            )

        # --- HSTS -----------------------------------------------------------
        if ctx.target.scheme == "https":
            hsts = h.get("Strict-Transport-Security")
            hsts_prompt = (
                "Agregá el header Strict-Transport-Security: max-age=31536000; includeSubDomains a todas las "
                "respuestas HTTPS de mi app. " + hosting_hint(base)
            )
            if not hsts:
                add(
                    "hsts-missing", "Falta HSTS (Strict-Transport-Security)", Severity.MEDIA,
                    "Sin HSTS, la primera visita de alguien puede hacerse por HTTP y un atacante en la misma red "
                    "puede interceptarla antes de que se pase a HTTPS.",
                    "Agregá Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                    hsts_prompt,
                )
            else:
                m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
                age = int(m.group(1)) if m else 0
                if age < HSTS_MIN_AGE:
                    add(
                        "hsts-short", "HSTS con duración muy corta", Severity.BAJA,
                        f"HSTS está, pero dura solo {age} segundos, así que protege poco.",
                        "Usá max-age de al menos 15552000 (180 días); lo habitual es 31536000 (1 año).",
                        hsts_prompt, evidence=f"Strict-Transport-Security: {hsts[:200]}",
                    )
                else:
                    ctx.add_pass("HSTS presente con duración adecuada.")
        elif ctx.target.is_local:
            ctx.add_pass("HSTS: no aplica (objetivo local servido por HTTP).")

        # --- X-Content-Type-Options ------------------------------------------
        if (h.get("X-Content-Type-Options") or "").strip().lower() == "nosniff":
            ctx.add_pass("X-Content-Type-Options: nosniff.")
        else:
            add(
                "nosniff-missing", "Falta X-Content-Type-Options: nosniff", Severity.BAJA,
                "Sin este header, el navegador puede 'adivinar' el tipo de un archivo y terminar ejecutando "
                "como script algo que no debía.",
                "Agregá X-Content-Type-Options: nosniff.",
                "Agregá el header X-Content-Type-Options: nosniff a todas las respuestas de mi app. " + hosting_hint(base),
            )

        # --- Referrer-Policy -------------------------------------------------
        ref = (h.get("Referrer-Policy") or "").strip().lower()
        ref_prompt = (
            "Agregá el header Referrer-Policy: strict-origin-when-cross-origin a todas las respuestas de mi app. "
            + hosting_hint(base)
        )
        if not ref:
            add(
                "referrer-missing", "Falta Referrer-Policy", Severity.BAJA,
                "Cuando un usuario sale de tu sitio, el navegador puede contarle al otro sitio la URL completa "
                "desde la que venía (que a veces incluye IDs o tokens).",
                "Agregá Referrer-Policy: strict-origin-when-cross-origin (o no-referrer).",
                ref_prompt,
            )
        elif ref in ("unsafe-url", "no-referrer-when-downgrade"):
            add(
                "referrer-weak", f"Referrer-Policy permisiva ({ref})", Severity.BAJA,
                "Con esta política se envía la URL completa a otros sitios.",
                "Cambiala a strict-origin-when-cross-origin o no-referrer.",
                ref_prompt, evidence=f"Referrer-Policy: {ref}",
            )
        else:
            ctx.add_pass(f"Referrer-Policy: {ref}.")

        # --- Permissions-Policy ----------------------------------------------
        if h.get("Permissions-Policy") or h.get("Feature-Policy"):
            ctx.add_pass("Permissions-Policy presente.")
        else:
            add(
                "permissions-missing", "Falta Permissions-Policy", Severity.BAJA,
                "Este header limita qué funciones del navegador (cámara, micrófono, ubicación) puede usar la "
                "página. Sin él, un script inyectado o de terceros podría pedirlas.",
                "Agregá Permissions-Policy: camera=(), microphone=(), geolocation=() (habilitá solo lo que uses).",
                "Agregá el header Permissions-Policy a mi app desactivando todo lo que no use, por ejemplo "
                "camera=(), microphone=(), geolocation=(), payment=(). Revisá el código por si alguna función "
                "realmente las necesita. " + hosting_hint(base),
            )

        # --- Divulgación de tecnología ----------------------------------------
        powered = h.get("X-Powered-By")
        if powered:
            add(
                "x-powered-by", "El servidor anuncia su tecnología (X-Powered-By)", Severity.INFO,
                "No es una vulnerabilidad en sí, pero le ahorra trabajo a un atacante que busca fallas "
                "conocidas de esa tecnología.",
                "Desactivá el header X-Powered-By en el servidor.",
                "Desactivá el header X-Powered-By en el servidor de mi app (por ejemplo app.disable('x-powered-by') "
                "en Express).",
                evidence=f"X-Powered-By: {powered[:100]}",
            )
        return out
