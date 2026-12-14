"""TLS: versión negociada y vencimiento del certificado (un solo handshake, sin sondeos).

El handshake usa el contexto por defecto de Python, que exige TLS 1.2 o más: un servidor que solo acepta
versiones viejas sale como handshake fallido. Probar si además acepta TLS 1.0/1.1 sería un sondeo, así que no
se hace (está en "Alcance y límites" del reporte).
"""
from __future__ import annotations

import ssl
from datetime import datetime, timezone

from ..models import Finding, Severity
from .base import PASIVO, Check, ScanContext

CHECK_ID = "tls"
CERT_HAS_EXPIRED = 10  # X509_V_ERR_CERT_HAS_EXPIRED


def _finding(rule_id, title, severity, explanation, fix, prompt, evidence="", locations=None) -> Finding:
    return Finding(CHECK_ID, rule_id, title, severity, explanation, fix, prompt, list(locations or []), evidence)


def evaluate_tls(version: str | None, cert: dict | None, host: str, now: datetime | None = None):
    """Evalúa versión y certificado. Pura (sin red) para poder testearla."""
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    passes: list[str] = []

    if version:
        passes.append(f"TLS: se negoció {version}.")

    if cert and cert.get("notAfter"):
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
        days = (expires - now).days
        evidence = f"Vence: {expires:%Y-%m-%d} ({days} días)"
        prompt = (
            f"El certificado HTTPS de {host} vence el {expires:%Y-%m-%d}. Ayudame a revisar por qué no se "
            "renueva solo (dominio propio en Vercel/Netlify/Cloudflare/Lovable) y a dejar la renovación automática."
        )
        if days < 0:
            findings.append(_finding(
                "tls-cert-expired", "El certificado HTTPS está vencido", Severity.CRITICA,
                "Los navegadores muestran una pantalla de advertencia y los visitantes no pueden entrar "
                "de forma segura.",
                "Renová el certificado ya y activá la renovación automática en tu hosting.",
                prompt, evidence, [host],
            ))
        elif days < 14:
            findings.append(_finding(
                "tls-cert-expiring", f"El certificado HTTPS vence en {days} días", Severity.ALTA,
                "Si no se renueva a tiempo, el sitio va a mostrar un error de seguridad a todos los visitantes.",
                "Confirmá que la renovación automática esté activa o renovalo manualmente.",
                prompt, evidence, [host],
            ))
        elif days < 30:
            findings.append(_finding(
                "tls-cert-expiring", f"El certificado HTTPS vence en {days} días", Severity.MEDIA,
                "El certificado vence pronto. Normalmente se renueva solo, pero conviene confirmarlo.",
                "Confirmá que la renovación automática esté activa.",
                prompt, evidence, [host],
            ))
        else:
            passes.append(f"Certificado HTTPS válido por {days} días más.")
    return findings, passes


class TlsCheck(Check):
    id = CHECK_ID
    mode = PASIVO
    name = "TLS y certificado"

    def run(self, ctx: ScanContext) -> list[Finding]:
        target = ctx.target
        if target.scheme == "http":
            if target.is_local:
                ctx.add_pass("TLS: no aplica (objetivo local servido por HTTP, sin HTTPS).")
                return []
            return [_finding(
                "tls-no-https", "El sitio se escanea por HTTP, sin HTTPS", Severity.ALTA,
                "Sin HTTPS, todo lo que viaja (contraseñas, cookies de sesión) puede leerse o modificarse "
                "en el camino, por ejemplo en un Wi-Fi público.",
                "Activá HTTPS en tu hosting (todos los hostings modernos lo dan gratis) y redirigí HTTP a HTTPS.",
                f"Mi sitio {target.host} no usa HTTPS. Explicame cómo activar HTTPS con certificado automático "
                "en mi hosting y redirigir todo el tráfico HTTP a HTTPS.",
                locations=[target.base_url],
            )]

        info = ctx.client.tls_handshake()
        expired = info.verify_code == CERT_HAS_EXPIRED or (
            info.verify_code is None and "has expired" in (info.verify_error or "")
        )
        if expired:
            # Python corta el handshake con un certificado vencido: no hay fecha para evaluate_tls.
            return [_finding(
                "tls-cert-expired", "El certificado HTTPS está vencido", Severity.CRITICA,
                "Los navegadores muestran una pantalla de advertencia y los visitantes no pueden entrar "
                "de forma segura.",
                "Renová el certificado ya y activá la renovación automática en tu hosting.",
                f"El certificado HTTPS de {target.host} está vencido. Ayudame a revisar por qué no se renueva "
                "solo (dominio propio en Vercel/Netlify/Cloudflare/Lovable) y a dejar la renovación automática.",
                evidence=info.verify_error or "", locations=[target.netloc],
            )]
        if info.verify_error:
            return [_finding(
                "tls-cert-invalid", "El certificado HTTPS no es válido", Severity.ALTA,
                "El navegador no puede confirmar que el sitio es quien dice ser: los visitantes ven una "
                "advertencia y un atacante podría hacerse pasar por tu sitio.",
                "Revisá que el certificado cubra exactamente este dominio, que no esté vencido y que incluya "
                "la cadena intermedia completa.",
                f"El certificado HTTPS de {target.host} da este error: '{info.verify_error}'. Ayudame a "
                "corregirlo en la configuración de mi dominio/hosting.",
                evidence=info.verify_error, locations=[target.netloc],
            )]
        if info.error:
            return [_finding(
                "tls-handshake-failed", "No se pudo establecer una conexión TLS moderna", Severity.MEDIA,
                "El escáner no logró negociar TLS 1.2 o superior. Puede ser un servidor con configuración "
                "vieja o un problema temporal de red.",
                "Verificá que el servidor acepte TLS 1.2/1.3 y volvé a escanear.",
                f"Al conectarse por HTTPS a {target.host} aparece este error: '{info.error}'. Ayudame a revisar "
                "la configuración TLS de mi hosting.",
                evidence=info.error, locations=[target.netloc],
            )]
        findings, passes = evaluate_tls(info.version, info.cert, target.host)
        for p in passes:
            ctx.add_pass(p)
        return findings
