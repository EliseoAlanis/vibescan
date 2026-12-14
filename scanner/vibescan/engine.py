"""Orquesta un escaneo: autorización + descarga pasiva + módulos de chequeo."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Iterable

from .allowlist import ACTIVO, LAB, MODES, Permission, ScopeDenied, authorize, check_permission
from .checks import default_checks
from .checks.base import Check, PassiveClient, ScanContext
from .crawl import SiteSnapshot, collect
from .http_client import ScopedClient, Transport
from .models import Finding
from .target import Target

if TYPE_CHECKING:
    from .herramientas import HerramientasConfig
    from .pruebas import PruebasSession


@dataclass
class ScanResult:
    target: Target
    started_at: str
    finished_at: str
    snapshot: SiteSnapshot
    findings: list[Finding]
    passed: list[str]
    errors: list[str] = field(default_factory=list)
    request_count: int = 0
    log_entries: list[dict] = field(default_factory=list)
    permission: Permission | None = None
    skipped_checks: list[str] = field(default_factory=list)
    pruebas: dict | None = None  # resumen de la Fase 3 (sin secretos), si se corrió con --pruebas
    herramientas: dict | None = None  # resumen de la Fase 2 (usadas, ataque, sesión, pedidos), con --herramientas


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def select_checks(checks: Iterable[Check], permission: Permission) -> tuple[list[Check], list[str]]:
    """Separa los chequeos que la autorización permite de los que no (con el motivo)."""
    selected: list[Check] = []
    skipped: list[str] = []
    for check in checks:
        mode = getattr(check, "mode", None)
        if mode not in MODES:
            skipped.append(f"El chequeo '{check.id}' no se corrió: no declara si es pasivo o activo.")
        elif not permission.allows(mode):
            allowed = " y ".join(sorted(permission.modes))
            skipped.append(
                f"El chequeo '{check.id}' ({mode}) no se corrió: {permission.host} "
                f"({permission.entry.categoria}) solo permite chequeos {allowed}."
            )
        else:
            selected.append(check)
    return selected, skipped


def run_scan(
    target: Target,
    transport: Transport,
    checks: Iterable[Check] | None = None,
    max_assets: int = 25,
    permission: Permission | None = None,
    pruebas: PruebasSession | None = None,
    pruebas_permission: Permission | None = None,
    herramientas: HerramientasConfig | None = None,
    usar: tuple[str, ...] = (),
) -> ScanResult:
    # Sin permiso explícito se pasa por la misma allowlist que usa la CLI (sin verificador de
    # token: un 'autorizado' con chequeos activos queda rechazado). Lanza ScopeDenied.
    if permission is None:
        permission = authorize(target)
    check_permission(permission, target)
    if pruebas is not None:
        # El backend de pruebas es otro origen: necesita su propio permiso, con chequeos activos.
        if pruebas_permission is None:
            pruebas_permission = authorize(pruebas.api)
        check_permission(pruebas_permission, pruebas.api)
        # Fase 3: solo lab o autorizado con chequeos activos. Un sitio-de-prueba con permiso_activo no alcanza.
        for perm in (permission, pruebas_permission):
            if not perm.allows_pruebas:
                raise ScopeDenied(f"{perm.host} ({perm.entry.categoria}) no admite usuarios de prueba: solo el lab o "
                                  "un sitio autorizado con chequeos activos.")
        # Firebase: Auth es otro origen más (el login). Pasa por la misma allowlist, con chequeos activos.
        for origin in getattr(pruebas, "extra_origins", []):
            origin_permission = authorize(origin)
            check_permission(origin_permission, origin)
            if not origin_permission.allows_pruebas:
                raise ScopeDenied(f"{origin.host} no permite chequeos activos: no se pueden usar usuarios de prueba.")
    if herramientas is not None and herramientas.ataque and (not target.is_local or permission.entry.categoria != LAB):
        raise ScopeDenied("El full scan de ZAP (--ataque) solo se permite contra el lab (localhost).")
    if checks is None:
        checks = default_checks(con_pruebas=pruebas is not None,
                                backend=pruebas.config.backend if pruebas is not None else None,
                                herramientas=usar if herramientas is not None else (),
                                ataque=herramientas.ataque if herramientas is not None else False)
    selected, skipped = select_checks(checks, permission)

    started = _now()
    client = ScopedClient(target, transport)
    snapshot = collect(client, max_assets=max_assets)
    ctx = ScanContext(target=target, client=client, snapshot=snapshot, pruebas=pruebas, herramientas=herramientas)
    # Un PASIVO solo lee el snapshot y hace el handshake TLS: sin get() ni login() no puede pedir rutas nuevas.
    passive_ctx = replace(ctx, client=PassiveClient(client))  # comparte passed y snapshot con ctx

    findings: list[Finding] = []
    errors: list[str] = []
    for check in selected:
        try:
            findings.extend(check.run(ctx if check.mode == ACTIVO else passive_ctx))
        except Exception as exc:  # noqa: BLE001 - un chequeo roto no tumba el escaneo
            errors.append(f"El chequeo '{check.id}' falló: {type(exc).__name__}: {exc}")

    if herramientas is not None:
        for note in herramientas.notas:
            ctx.add_note(note)
    findings.sort(key=lambda f: (-int(f.severity), f.check_id, f.title))
    summary = None
    if pruebas is not None:
        scrub = pruebas.redactor  # segunda barrera: ningún chequeo debería escribir un secreto
        for f in findings:
            f.title, f.explanation, f.fix, f.prompt = scrub(f.title), scrub(f.explanation), scrub(f.fix), scrub(f.prompt)
            f.evidence = scrub(f.evidence)
            f.locations = [scrub(loc) for loc in f.locations]
        ctx.passed[:] = [scrub(p) for p in ctx.passed]
        snapshot.notes[:] = [scrub(n) for n in snapshot.notes]
        errors = [scrub(e) for e in errors]
        summary = {
            "backend": pruebas.config.backend,
            "api": pruebas.api.base_url,
            "modo": "token" if pruebas.config.uses_tokens else "login",
            "usuarios": sorted(k for k, u in pruebas.users.items() if u.uid and u.token),  # los que funcionaron
            "logins": pruebas.logins,
            "tablas": list(pruebas.tables_read),
            "rutas_idor": [r.nombre for r in pruebas.config.idor],
            "pedidos": pruebas.request_count,
        }
    return ScanResult(
        target=target,
        started_at=started,
        finished_at=_now(),
        snapshot=snapshot,
        findings=findings,
        passed=ctx.passed,
        errors=errors,
        request_count=transport.count + (pruebas.request_count if pruebas is not None else 0)
        + (herramientas.pedidos if herramientas is not None else 0),
        log_entries=list(transport.log.entries) + (
            list(pruebas.transport.log.entries)
            if pruebas is not None and pruebas.transport.log is not transport.log else []
        ),
        permission=permission,
        skipped_checks=skipped,
        pruebas=summary,
        herramientas=_tools_summary(herramientas, selected),
    )


def _tools_summary(herramientas: HerramientasConfig | None, selected: list[Check]) -> dict | None:
    """Qué corrió de la Fase 2, para la sección de alcance del reporte. Sin URLs ni la cookie de sesión."""
    if herramientas is None:
        return None
    usadas = sorted({"zap" if c.id.startswith("zap") else c.id for c in selected if c.id in ("nuclei", "zap", "zap-ataque")})
    if not usadas:
        return None
    return {"usadas": usadas, "ataque": herramientas.ataque, "sesion": herramientas.sesion is not None,
            "pedidos": herramientas.pedidos}
