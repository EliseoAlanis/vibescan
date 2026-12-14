"""Registro de módulos de chequeo.

Fase 1: chequeos pasivos + secretos. Fase 2: ZAP y Nuclei en Docker, solo con ``--herramientas``
(y el full scan de ZAP solo con ``--ataque``, contra el lab). Fase 3: control de acceso con usuarios de prueba, que se registra
solo cuando el escaneo tiene una config de pruebas (``--pruebas``): sin ella, nada cambia. Supabase usa
RLS e IDOR; Firebase, las reglas de Firestore.
"""
from __future__ import annotations

from .base import Check, ScanContext
from .cookies import CookiesCheck
from .cors import CorsCheck
from .firebase_rules import FirestoreRulesCheck
from .headers import HeadersCheck
from .idor import IdorCheck
from .nuclei import NucleiCheck
from .secrets import SecretsCheck
from .sourcemaps import SourceMapsCheck
from .sri import SriCheck
from .supabase_rls import SupabaseRlsCheck
from .tls import TlsCheck
from .zap import ZapAtaqueCheck, ZapBaselineCheck

HERRAMIENTAS = ("nuclei", "zap")


def default_checks(con_pruebas: bool = False, backend: str | None = None,
                   herramientas: tuple[str, ...] = (), ataque: bool = False) -> list[Check]:
    checks: list[Check] = [TlsCheck(), HeadersCheck(), CookiesCheck(), CorsCheck(), SecretsCheck(), SriCheck(),
                           SourceMapsCheck()]
    if "nuclei" in herramientas:
        checks.append(NucleiCheck())
    if "zap" in herramientas:
        checks.append(ZapAtaqueCheck() if ataque else ZapBaselineCheck())
    if con_pruebas and backend == "firebase":
        checks += [FirestoreRulesCheck()]
    elif con_pruebas:
        checks += [SupabaseRlsCheck(), IdorCheck()]  # en este orden: IDOR reusa las lecturas de RLS
    return checks


__all__ = ["Check", "ScanContext", "default_checks"]
