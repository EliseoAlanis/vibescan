"""API key del LLM (Fase 4): dónde se busca y cómo se guarda. Nunca se muestra ni se loguea.

Orden de búsqueda:

1. ``VIBESCAN_ANTHROPIC_API_KEY`` en el entorno (CI o para pisarla en una corrida).
2. El almacén de credenciales del sistema, vía ``keyring`` (en Windows, el Administrador de
   credenciales, cifrado con el login del usuario). Se guarda con ``vibescan key guardar``.
3. ``ANTHROPIC_API_KEY`` en el entorno: lo estándar para quien clone el repo.

El servicio de keyring es propio de vibescan, así que no se cruza con la key ni el login que use
Claude Code u otra herramienta.
"""
from __future__ import annotations

import os

ENV_VAR = "VIBESCAN_ANTHROPIC_API_KEY"
STANDARD_ENV_VAR = "ANTHROPIC_API_KEY"
KEYRING_SERVICE = "vibescan"
KEYRING_USER = "anthropic-api-key"

SOURCE_LABELS = {
    "env": f"variable de entorno {ENV_VAR}",
    "keyring": "almacén de credenciales del sistema (vibescan key guardar)",
    "env-standard": f"variable de entorno {STANDARD_ENV_VAR}",
}


class ApiKeyError(Exception):
    """Error de la key que la CLI muestra tal cual."""


def _backend():
    """El módulo keyring, o None si no está instalado. Los tests lo reemplazan."""
    try:
        import keyring
    except ImportError:
        return None
    return keyring


def _read_keyring() -> str | None:
    kr = _backend()
    if kr is None:
        return None
    try:
        return kr.get_password(KEYRING_SERVICE, KEYRING_USER) or None
    except Exception:  # noqa: BLE001 - sin backend (Linux sin escritorio, CI): se sigue con el entorno
        return None


def resolve() -> tuple[str | None, str | None]:
    """Devuelve (key, fuente). La fuente es una clave de SOURCE_LABELS; nunca se imprime la key."""
    if value := os.environ.get(ENV_VAR, "").strip():
        return value, "env"
    if value := (_read_keyring() or "").strip():
        return value, "keyring"
    if value := os.environ.get(STANDARD_ENV_VAR, "").strip():
        return value, "env-standard"
    return None, None


def save(value: str) -> None:
    value = value.strip()
    if not value or any(c.isspace() for c in value):
        raise ApiKeyError("La key está vacía o tiene espacios: no se guardó.")
    kr = _backend()
    if kr is None:
        raise ApiKeyError("Falta el paquete keyring: py -m pip install -r requirements.txt")
    try:
        kr.set_password(KEYRING_SERVICE, KEYRING_USER, value)
    except Exception as exc:  # noqa: BLE001
        raise ApiKeyError(f"No pude guardarla en el almacén de credenciales ({type(exc).__name__}). "
                        f"Usá la variable de entorno {ENV_VAR}.") from exc


def delete() -> bool:
    """Borra la key guardada. Devuelve False si no había ninguna."""
    kr = _backend()
    if kr is None or _read_keyring() is None:
        return False
    try:
        kr.delete_password(KEYRING_SERVICE, KEYRING_USER)
    except Exception as exc:  # noqa: BLE001
        raise ApiKeyError(f"No pude borrarla del almacén de credenciales ({type(exc).__name__}).") from exc
    return True
