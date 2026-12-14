"""Flags de cookies (Secure, HttpOnly, SameSite) en los Set-Cookie recibidos.

El valor de las cookies nunca se copia al reporte (puede ser una sesión real).
"""
from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from ..models import Finding, Severity
from .base import PASIVO, Check, ScanContext

CHECK_ID = "cookies"
SESSION_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "remember", "sb-")
# Cookies anti-CSRF (patrón double-submit): el JS las lee a propósito, así que no se exige HttpOnly.
CSRF_HINTS = ("csrf", "xsrf")


def parse_set_cookie(raw: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        if not p:
            continue
        key, _, value = p.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return name, attrs


def _is_deletion(raw: str, attrs: dict[str, str]) -> bool:
    """Un Set-Cookie que borra la cookie (res.clearCookie de Express: valor vacío y Expires en 1970, o
    Max-Age=0): después de esa respuesta la cookie no existe, así que no hay nada que proteger."""
    max_age = attrs.get("max-age", "")
    if max_age.lstrip("-").isdigit():  # Max-Age le gana a Expires (RFC 6265, 5.3)
        return int(max_age) <= 0
    expires = attrs.get("expires", "")
    if expires:
        try:
            when = parsedate_to_datetime(expires)
        except (TypeError, ValueError):
            return False
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return when < datetime.now(timezone.utc)
    return False


def _redacted(name: str, attrs: dict[str, str]) -> str:
    rest = "; ".join(f"{k}={v}" if v else k for k, v in attrs.items())
    return f"Set-Cookie: {name}=<valor oculto>" + (f"; {rest}" if rest else "")


class CookiesCheck(Check):
    id = CHECK_ID
    mode = PASIVO
    name = "Flags de cookies"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.snapshot.incomplete or not ctx.snapshot.resources:
            return []  # no se analizó ninguna respuesta del sitio: ni hallazgos ni pase
        out: list[Finding] = []
        seen: set[str] = set()
        deleted = False
        local_http = ctx.target.scheme == "http"
        for res in ctx.snapshot.responses:
            for raw in res.set_cookies:
                name, attrs = parse_set_cookie(raw)
                if not name or name in seen:
                    continue
                if _is_deletion(raw, attrs):
                    deleted = True
                    continue
                seen.add(name)
                secure = "secure" in attrs
                httponly = "httponly" in attrs
                samesite = attrs.get("samesite", "").lower()
                is_csrf = any(hint in name.lower() for hint in CSRF_HINTS)
                session_like = not is_csrf and any(hint in name.lower() for hint in SESSION_HINTS)

                problems: list[str] = []
                severity = Severity.INFO
                if not secure:
                    problems.append("le falta Secure (puede viajar por HTTP sin cifrar)")
                    severity = max(severity, Severity.ALTA if session_like else Severity.MEDIA)
                if not httponly and not is_csrf:
                    problems.append("le falta HttpOnly (cualquier script de la página puede leerla)")
                    severity = max(severity, Severity.ALTA if session_like else Severity.BAJA)
                if not samesite:
                    problems.append("le falta SameSite (se envía en pedidos que vienen de otros sitios)")
                    severity = max(severity, Severity.BAJA)
                elif samesite == "none" and not secure:
                    problems.append("tiene SameSite=None sin Secure (los navegadores la rechazan)")
                    severity = max(severity, Severity.MEDIA)

                if not problems:
                    ctx.add_pass(f"Cookie '{name}' con Secure, HttpOnly y SameSite.")
                    continue

                kind = "de sesión" if session_like else ""
                explanation = (
                    f"La cookie '{name}'{' (parece ' + kind + ')' if kind else ''}: " + "; ".join(problems) + ". "
                    + ("Si es la sesión del usuario, alguien que la robe puede entrar a su cuenta. " if session_like else "")
                    + ("Nota: el objetivo es local por HTTP; en producción con HTTPS Secure es obligatorio." if local_http and not secure else "")
                ).strip()
                missing = [f for f, ok in (("Secure", secure), ("HttpOnly", httponly or is_csrf)) if not ok]
                if not samesite:
                    missing.append("SameSite=Lax")
                out.append(Finding(
                    CHECK_ID, "cookie-flags", f"Cookie '{name}' sin flags de seguridad", severity,
                    explanation,
                    f"Al crear la cookie '{name}', agregale: " + ", ".join(missing or ["Secure"]) + ". "
                    "HttpOnly solo puede omitirse si tu JavaScript realmente necesita leerla.",
                    f"En mi app se crea la cookie '{name}' sin los flags de seguridad necesarios ("
                    + ", ".join(missing or ["Secure"]) + "). Buscá en el código (backend, middleware, Edge "
                    "Functions o librería de auth) dónde se setea y configurala con Secure, HttpOnly y "
                    "SameSite=Lax (o Strict si no rompe el login). Si el JavaScript del frontend la lee, "
                    "explicame por qué y si se puede evitar.",
                    [res.shown_url], _redacted(name, attrs),
                ))
        if not seen and not deleted:
            ctx.add_pass("No se recibieron cookies en las respuestas analizadas.")
        return out
