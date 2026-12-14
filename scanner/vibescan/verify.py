"""Token de verificación de dominio para sitios ``autorizado`` con chequeos activos.

``vibescan init <dominio>`` genera el token (sin hacer ningún pedido). El dueño lo publica en:

- un registro DNS TXT ``_scanner-verify.<dominio>``, o
- ``https://<dominio>/.well-known/scanner-verify.txt`` (el token en una línea).

``scan`` lo verifica antes de cada escaneo activo. El token no da acceso a nada: solo prueba
que quien autorizó controla el dominio.
"""
from __future__ import annotations

import hmac
import secrets
from typing import Callable

from .allowlist import TOKEN_PREFIX, VERIFY_DNS_LABEL, VERIFY_WELL_KNOWN, Verification, Verifier
from .http_client import ScopedClient, ScopeError, Transport
from .target import Target

DnsLookup = Callable[[str, float], list[str]]


def generate_token() -> str:
    return TOKEN_PREFIX + secrets.token_hex(16)


def _matches(candidate: str, token: str) -> bool:
    value = candidate.strip().strip('"').strip()
    return hmac.compare_digest(value.encode(), token.encode())


def token_in_text(text: str, token: str) -> bool:
    return any(_matches(line, token) for line in text.splitlines())


def dns_txt_lookup(name: str, timeout: float) -> list[str]:
    """Registros TXT de ``name`` (resolver del sistema, vía dnspython)."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:  # pragma: no cover - depende del entorno
        raise RuntimeError("dnspython no está instalado") from exc
    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=timeout)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        raise RuntimeError(f"{type(exc).__name__}") from exc
    return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]


def make_verifier(transport: Transport, dns_lookup: DnsLookup = dns_txt_lookup) -> Verifier:
    """Verificador que prueba DNS TXT y después el archivo .well-known (GET por el Transport)."""

    def verify(host: str, token: str) -> Verification:
        problems: list[str] = []
        name = f"{VERIFY_DNS_LABEL}.{host}"
        try:
            records = dns_lookup(name, transport.timeout)
            transport.log.record(method="DNS-TXT", url=name, status=None, note=f"{len(records)} registro(s)")
            if any(_matches(r, token) for r in records):
                return Verification(True, "dns", f"token encontrado en {name}")
            problems.append(f"DNS TXT {name}: sin el token")
        except RuntimeError as exc:
            transport.log.record(method="DNS-TXT", url=name, status=None, error=str(exc))
            problems.append(f"DNS TXT {name}: {exc}")

        client = ScopedClient(Target(host, "https"), transport)
        try:
            res = client.get(VERIFY_WELL_KNOWN)
        except ScopeError as exc:  # pragma: no cover - el path es fijo y relativo
            problems.append(str(exc))
        else:
            if res.ok and token_in_text(res.text, token):
                return Verification(True, "https", f"token encontrado en https://{host}{VERIFY_WELL_KNOWN}")
            if res.redirect_blocked:
                problems.append(f"{VERIFY_WELL_KNOWN} redirige a otro host (no se sigue)")
            else:
                problems.append(f"{VERIFY_WELL_KNOWN}: {res.error or f'HTTP {res.status}, sin el token'}")
        return Verification(False, None, "; ".join(problems))

    return verify
