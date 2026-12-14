"""Interfaz de los módulos de chequeo.

Para agregar un chequeo (Fase 2, 3...):
1. Crear un módulo en ``vibescan/checks/`` con una subclase de ``Check``.
2. Implementar ``run(ctx) -> list[Finding]``. Todo acceso a la red va por ``ctx.client``,
   nunca por ``requests`` directo. Un chequeo ``PASIVO`` recibe un ``PassiveClient`` que solo
   hace el handshake TLS (lo demás ya está en ``ctx.snapshot``). Uno ``ACTIVO`` recibe el
   ``ScopedClient``: GET (y el login de la Fase 3) solo al host objetivo, con límite de ritmo y log.
3. Declarar ``mode``: ``PASIVO`` (solo lee lo que el sitio sirve a cualquier navegador) o
   ``ACTIVO`` (manda pedidos que un visitante normal no manda: payloads, logins, fuzzing...).
   Si no lo declara se trata como activo. El engine solo corre los modos que permite la
   entrada de ``targets.yaml`` (ver ``vibescan/allowlist.py``).
4. Registrarlo en ``vibescan/checks/__init__.py`` (``default_checks``).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..allowlist import ACTIVO, PASIVO
from ..crawl import SiteSnapshot
from ..http_client import ScopedClient
from ..models import Finding
from ..target import Target

if TYPE_CHECKING:
    from ..herramientas import HerramientasConfig
    from ..pruebas import PruebasSession


class PassiveClient:
    """Lo único de la red que ve un chequeo PASIVO: el handshake TLS. El resto ya está en el snapshot."""

    def __init__(self, client: ScopedClient):
        self.tls_handshake = client.tls_handshake


@dataclass
class ScanContext:
    target: Target
    client: ScopedClient | PassiveClient
    snapshot: SiteSnapshot
    passed: list[str] = field(default_factory=list)  # "lo que está bien", para el reporte
    pruebas: PruebasSession | None = None  # Fase 3: usuarios de prueba (solo con --pruebas)
    herramientas: HerramientasConfig | None = None  # Fase 2: ZAP y Nuclei (solo con --herramientas)

    def add_pass(self, message: str) -> None:
        self.passed.append(message)

    def add_note(self, message: str) -> None:
        """Aviso del escaneo (por ejemplo, una prueba no concluyente). Va a "Avisos" del reporte."""
        if message not in self.snapshot.notes:
            self.snapshot.notes.append(message)


class Check(ABC):
    id: str = ""
    name: str = ""
    phase: int = 1
    mode: str = ACTIVO  # restrictivo por defecto: cada chequeo declara PASIVO o ACTIVO

    @abstractmethod
    def run(self, ctx: ScanContext) -> list[Finding]:
        ...


__all__ = ["ACTIVO", "PASIVO", "Check", "ScanContext"]
