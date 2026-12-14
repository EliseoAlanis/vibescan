"""Allowlist de objetivos (``targets.yaml``): el escáner solo corre contra hosts autorizados.

Reglas (aplicadas acá, no solo documentadas):

- ``localhost``, ``127.0.0.1`` y ``::1`` siempre están permitidos como lab (pasivo y activo),
  aunque ``targets.yaml`` no exista.
- Cualquier otro host tiene que estar en ``targets.yaml`` (coincidencia exacta de host).
- ``lab`` solo vale para esos hosts locales.
- ``sitio-de-prueba`` solo admite chequeos pasivos, salvo que la entrada documente en
  ``autorizacion.permiso_activo`` la URL https de la política publicada por el dueño que permite
  pruebas activas, con la fecha en que se revisó (``permiso_activo_revisado``; el detalle de la
  revisión va en ``lab/README.md``). Aun así sigue con los topes de sitio-de-prueba, sin
  ``--ataque`` (solo lab) y sin Fase 3 (usuarios de prueba: solo lab o autorizado).
- ``autorizado`` exige evidencia escrita (archivo dentro de ``autorizaciones/``) y, con
  ``chequeos: activo``, además un token publicado por el dueño (ver ``vibescan init``).
- Las autorizaciones vencidas, o con fecha futura, se rechazan.

Ante cualquier duda (archivo ausente o mal formado, campo desconocido) se niega.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import yaml

from .target import LOCAL_HOSTS, Target, TargetError, parse_target

PASIVO = "pasivo"
ACTIVO = "activo"
MODES = (PASIVO, ACTIVO)

LAB = "lab"
TEST_SITE = "sitio-de-prueba"
AUTHORIZED = "autorizado"
CATEGORIES = (LAB, TEST_SITE, AUTHORIZED)

SCANNER_DIR = Path(__file__).resolve().parents[1]
DEFAULT_TARGETS = SCANNER_DIR / "targets.yaml"
EVIDENCE_DIR = "autorizaciones"  # relativa a targets.yaml; está en .gitignore (datos personales)

TOKEN_PREFIX = "vibescan-verify="
VERIFY_DNS_LABEL = "_scanner-verify"
VERIFY_WELL_KNOWN = "/.well-known/scanner-verify.txt"

# Límites por defecto para sitios públicos de prueba: "pocos pedidos".
TEST_SITE_DEFAULT_LIMITS = {"max_rps": 1.0, "max_pedidos": 30}

_ENTRY_KEYS = {"host", "categoria", "chequeos", "autorizacion", "limites"}
_AUTH_REQUIRED = ("fuente", "autorizado_por", "fecha", "alcance", "vencimiento", "evidencia")
_AUTH_OPTIONAL = ("permiso_activo", "permiso_activo_revisado", "token_verificacion")
_LIMIT_KEYS = {"max_rps", "max_pedidos"}


class AllowlistError(ValueError):
    """``targets.yaml`` no existe, no se puede leer o tiene una entrada inválida."""


class ScopeDenied(Exception):
    """El objetivo no está autorizado (o no para lo que se pidió)."""


@dataclass(frozen=True)
class Authorization:
    fuente: str
    autorizado_por: str
    fecha: date
    alcance: str
    vencimiento: date | None
    evidencia: str | None
    permiso_activo: str | None = None  # URL https de la política publicada por el dueño (solo sitio-de-prueba)
    permiso_activo_revisado: date | None = None  # cuándo se leyó esa política (detalle en lab/README.md)
    token_verificacion: str | None = None


@dataclass(frozen=True)
class Entry:
    host: str
    categoria: str
    chequeos: str
    autorizacion: Authorization
    max_rps: float | None = None
    max_pedidos: int | None = None
    evidence_path: Path | None = None  # evidencia resuelta (solo para 'autorizado')

    @property
    def modes(self) -> frozenset[str]:
        return frozenset(MODES) if self.chequeos == ACTIVO else frozenset({PASIVO})

    @property
    def needs_token(self) -> bool:
        return self.categoria == AUTHORIZED and self.chequeos == ACTIVO

    def limits(self) -> dict:
        """Topes de ritmo y pedidos que impone la entrada (los de la categoría si no declara)."""
        out = dict(TEST_SITE_DEFAULT_LIMITS) if self.categoria == TEST_SITE else {}
        if self.max_rps is not None:
            out["max_rps"] = self.max_rps
        if self.max_pedidos is not None:
            out["max_pedidos"] = self.max_pedidos
        return out


@dataclass(frozen=True)
class Verification:
    ok: bool
    via: str | None = None  # "dns" | "https"
    detail: str = ""


Verifier = Callable[[str, str], Verification]


@dataclass(frozen=True)
class Permission:
    """Resultado de ``authorize``: qué modos de chequeo se pueden correr contra ``host``."""

    host: str
    entry: Entry
    modes: frozenset[str]
    verified_via: str | None = None

    def allows(self, mode: str) -> bool:
        return mode in self.modes

    @property
    def allows_pruebas(self) -> bool:
        """Fase 3 (login de usuarios de prueba): solo lab o autorizado con chequeos activos. Un sitio-de-prueba
        con permiso_activo admite herramientas con sus topes, pero no usuarios de prueba."""
        return self.allows(ACTIVO) and self.entry.categoria in (LAB, AUTHORIZED)


BUILTIN_LAB = Entry(
    host="localhost",
    categoria=LAB,
    chequeos=ACTIVO,
    autorizacion=Authorization(
        fuente="Regla del código: los hosts locales siempre son lab",
        autorizado_por="dueño de esta máquina",
        fecha=date(2026, 12, 5),
        alcance="Apps de lab y fixtures servidos en localhost / 127.0.0.1 / ::1",
        vencimiento=None,
        evidencia=None,
    ),
)


# --- carga y validación -----------------------------------------------------------

def _text(value, where: str, required: bool = True) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise AllowlistError(f"{where}: falta el valor.")
        return None
    if not isinstance(value, str):
        raise AllowlistError(f"{where}: tiene que ser texto.")
    return value.strip()


def _date(value, where: str, required: bool) -> date | None:
    if value is None or value == "":
        if required:
            raise AllowlistError(f"{where}: falta la fecha (formato AAAA-MM-DD).")
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise AllowlistError(f"{where}: fecha inválida {value!r} (formato AAAA-MM-DD).")


def _positive(value, where: str, kind: type) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise AllowlistError(f"{where}: tiene que ser un número mayor a 0.")
    if kind is int and int(value) != value:
        raise AllowlistError(f"{where}: tiene que ser un entero.")
    return kind(value)


def _normalize_host(raw, where: str) -> str:
    host = _text(raw, f"{where}.host")
    try:
        target = parse_target(host)
    except TargetError as exc:
        raise AllowlistError(f"{where}.host: {exc}") from exc
    if target.port is not None or "://" in host:
        raise AllowlistError(f"{where}.host: poné solo el host, sin esquema ni puerto ({host!r}).")
    return target.host


def _non_public_ip(host: str) -> bool:
    """True si ``host`` es una IP literal que no es pública. Un nombre no se resuelve acá."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not ip.is_global or ip.is_multicast


def validate_policy(entry: Entry) -> None:
    """Reglas de alcance que no dependen de la fecha ni de la red. Lanza AllowlistError."""
    where = f"Entrada '{entry.host}'"
    auth = entry.autorizacion
    if entry.categoria not in CATEGORIES:
        raise AllowlistError(f"{where}: categoria inválida {entry.categoria!r} (lab | sitio-de-prueba | autorizado).")
    if entry.chequeos not in MODES:
        raise AllowlistError(f"{where}: chequeos inválido {entry.chequeos!r} (pasivo | activo).")
    if entry.categoria == LAB and entry.host not in LOCAL_HOSTS:
        raise AllowlistError(f"{where}: 'lab' es solo para localhost, 127.0.0.1 o ::1.")
    if entry.categoria != LAB and entry.host in LOCAL_HOSTS:
        raise AllowlistError(f"{where}: los hosts locales van como 'lab'.")
    if entry.categoria != LAB and _non_public_ip(entry.host):
        raise AllowlistError(
            f"{where}: no es una dirección pública (loopback, red privada, link-local o reservada). "
            "Esas direcciones nombran máquinas distintas según la red: no se autorizan por IP."
        )
    if entry.categoria != LAB:
        if auth.vencimiento is None:
            raise AllowlistError(f"{where}: falta autorizacion.vencimiento.")
        if not auth.evidencia:
            raise AllowlistError(f"{where}: falta autorizacion.evidencia.")
    if entry.categoria == TEST_SITE and entry.chequeos == ACTIVO and not auth.permiso_activo:
        raise AllowlistError(
            f"{where}: un sitio-de-prueba solo admite chequeos pasivos, salvo que "
            "autorizacion.permiso_activo tenga la URL de la política del dueño que permite pruebas activas."
        )
    if (auth.permiso_activo or auth.permiso_activo_revisado) and entry.categoria != TEST_SITE:
        raise AllowlistError(f"{where}: permiso_activo solo aplica a sitio-de-prueba.")
    if auth.permiso_activo:
        url = urlsplit(auth.permiso_activo)
        if url.scheme != "https" or not url.hostname or " " in auth.permiso_activo:
            raise AllowlistError(
                f"{where}: permiso_activo tiene que ser la URL https de la política publicada por el dueño "
                "(no texto libre): es lo que cualquiera puede volver a leer para verificar el permiso."
            )
        if auth.permiso_activo_revisado is None:
            raise AllowlistError(
                f"{where}: falta autorizacion.permiso_activo_revisado (AAAA-MM-DD): la fecha en que se leyó la "
                "política, con el detalle en lab/README.md."
            )
    elif auth.permiso_activo_revisado is not None:
        raise AllowlistError(f"{where}: permiso_activo_revisado va junto con permiso_activo.")
    if entry.needs_token:
        if not auth.token_verificacion:
            raise AllowlistError(
                f"{where}: 'autorizado' con chequeos activos necesita autorizacion.token_verificacion "
                f"(generalo con: py -m vibescan init {entry.host})."
            )
        if not auth.token_verificacion.startswith(TOKEN_PREFIX):
            raise AllowlistError(f"{where}: token_verificacion tiene que empezar con {TOKEN_PREFIX!r}.")
    elif auth.token_verificacion:
        raise AllowlistError(f"{where}: token_verificacion solo aplica a 'autorizado' con chequeos activos.")
    if entry.categoria == AUTHORIZED and entry.evidence_path is None:
        raise AllowlistError(f"{where}: la evidencia tiene que ser un archivo dentro de {EVIDENCE_DIR}/.")


def _parse_entry(raw, index: int, base_dir: Path) -> Entry:
    where = f"targets.yaml, objetivo #{index}"
    if not isinstance(raw, dict):
        raise AllowlistError(f"{where}: tiene que ser un mapa con host, categoria, chequeos y autorizacion.")
    unknown = set(raw) - _ENTRY_KEYS
    if unknown:
        raise AllowlistError(f"{where}: campos desconocidos {sorted(unknown)}.")
    host = _normalize_host(raw.get("host"), where)
    where = f"targets.yaml, '{host}'"
    categoria = _text(raw.get("categoria"), f"{where}.categoria")
    chequeos = _text(raw.get("chequeos"), f"{where}.chequeos")

    auth_raw = raw.get("autorizacion")
    if not isinstance(auth_raw, dict):
        raise AllowlistError(f"{where}: falta el bloque autorizacion.")
    unknown = set(auth_raw) - set(_AUTH_REQUIRED) - set(_AUTH_OPTIONAL)
    missing = [k for k in _AUTH_REQUIRED if k not in auth_raw]
    if unknown:
        raise AllowlistError(f"{where}.autorizacion: campos desconocidos {sorted(unknown)}.")
    if missing:
        raise AllowlistError(f"{where}.autorizacion: faltan {missing} (pueden ir en null si no aplican).")
    a = f"{where}.autorizacion"
    auth = Authorization(
        fuente=_text(auth_raw["fuente"], f"{a}.fuente"),
        autorizado_por=_text(auth_raw["autorizado_por"], f"{a}.autorizado_por"),
        fecha=_date(auth_raw["fecha"], f"{a}.fecha", required=True),
        alcance=_text(auth_raw["alcance"], f"{a}.alcance"),
        vencimiento=_date(auth_raw["vencimiento"], f"{a}.vencimiento", required=False),
        evidencia=_text(auth_raw["evidencia"], f"{a}.evidencia", required=False),
        permiso_activo=_text(auth_raw.get("permiso_activo"), f"{a}.permiso_activo", required=False),
        permiso_activo_revisado=_date(auth_raw.get("permiso_activo_revisado"), f"{a}.permiso_activo_revisado",
                                      required=False),
        token_verificacion=_text(auth_raw.get("token_verificacion"), f"{a}.token_verificacion", required=False),
    )

    limits = raw.get("limites") or {}
    if not isinstance(limits, dict) or set(limits) - _LIMIT_KEYS:
        raise AllowlistError(f"{where}.limites: solo admite max_rps y max_pedidos.")
    max_rps = _positive(limits["max_rps"], f"{where}.limites.max_rps", float) if "max_rps" in limits else None
    max_pedidos = _positive(limits["max_pedidos"], f"{where}.limites.max_pedidos", int) if "max_pedidos" in limits else None

    evidence_path = None
    if categoria == AUTHORIZED and auth.evidencia:
        evidence_root = (base_dir / EVIDENCE_DIR).resolve()
        candidate = (base_dir / auth.evidencia).resolve()
        if candidate.is_relative_to(evidence_root) and candidate != evidence_root:
            evidence_path = candidate

    entry = Entry(host, categoria, chequeos, auth, max_rps, max_pedidos, evidence_path)
    validate_policy(entry)
    return entry


def load_allowlist(path: str | Path = DEFAULT_TARGETS) -> list[Entry]:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise AllowlistError(f"No existe {path}: sin allowlist solo se puede escanear localhost.") from exc
    except OSError as exc:
        raise AllowlistError(f"No se pudo leer {path}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise AllowlistError(f"{path.name} no es YAML válido: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("objetivos"), list):
        raise AllowlistError(f"{path.name} tiene que tener una lista 'objetivos'.")
    entries: list[Entry] = []
    seen: set[str] = set()
    for i, raw in enumerate(data["objetivos"], 1):
        entry = _parse_entry(raw, i, path.parent)
        if entry.host in seen:
            raise AllowlistError(f"{path.name}: '{entry.host}' aparece más de una vez.")
        seen.add(entry.host)
        entries.append(entry)
    return entries


# --- autorización --------------------------------------------------------------------

def find_entry(target: Target, entries: list[Entry]) -> Entry:
    """Entrada que cubre al host (coincidencia exacta). Los hosts locales siempre son lab."""
    if target.host in LOCAL_HOSTS:
        return BUILTIN_LAB
    for entry in entries:
        if entry.host == target.host:
            return entry
    raise ScopeDenied(
        f"{target.host} no está en targets.yaml. Solo se escanean labs locales, sitios de prueba "
        "verificados y sitios con autorización escrita del dueño."
    )


def authorize(
    target: Target,
    entries: list[Entry] | None = None,
    *,
    path: str | Path = DEFAULT_TARGETS,
    today: date | None = None,
    verifier: Verifier | None = None,
) -> Permission:
    """Decide si se puede escanear ``target`` y con qué modos. Lanza ScopeDenied o AllowlistError."""
    if target.host in LOCAL_HOSTS:
        return Permission(target.host, BUILTIN_LAB, BUILTIN_LAB.modes)
    if entries is None:
        entries = load_allowlist(path)
    entry = find_entry(target, entries)
    try:
        validate_policy(entry)  # también para entradas que no vienen del loader
    except AllowlistError as exc:
        raise ScopeDenied(str(exc)) from exc

    _check_vigencia(entry, today or date.today())
    auth = entry.autorizacion

    verified_via = None
    if entry.needs_token:
        if verifier is None:
            raise ScopeDenied(f"{entry.host} permite chequeos activos solo después de verificar el token del dueño.")
        result = verifier(entry.host, auth.token_verificacion)
        if not result.ok:
            raise ScopeDenied(
                f"No se pudo verificar el token de {entry.host}: {result.detail}. El dueño tiene que publicarlo en "
                f"el registro DNS TXT {VERIFY_DNS_LABEL}.{entry.host} o en "
                f"https://{entry.host}{VERIFY_WELL_KNOWN}. (Si solo querés chequeos pasivos, poné chequeos: pasivo.)"
            )
        verified_via = result.via
    return Permission(entry.host, entry, entry.modes, verified_via)


def _check_vigencia(entry: Entry, today: date) -> None:
    """Fecha, vencimiento y evidencia de una entrada no-lab. La usan ``authorize`` y ``check_permission``."""
    if entry.categoria == LAB:
        return
    auth = entry.autorizacion
    if auth.vencimiento is not None and auth.vencimiento < today:
        raise ScopeDenied(
            f"La autorización de {entry.host} venció el {auth.vencimiento.isoformat()}. "
            "Renovala (o volvé a verificar las condiciones del sitio) y actualizá targets.yaml."
        )
    if auth.fecha > today:
        raise ScopeDenied(f"La autorización de {entry.host} rige recién desde el {auth.fecha.isoformat()}.")
    if auth.permiso_activo_revisado is not None and auth.permiso_activo_revisado > today:
        raise ScopeDenied(f"La revisión del permiso activo de {entry.host} tiene fecha futura.")
    if entry.categoria == AUTHORIZED and (entry.evidence_path is None or not entry.evidence_path.is_file()):
        raise ScopeDenied(
            f"No encuentro la evidencia de la autorización de {entry.host} ({auth.evidencia}). "
            f"Guardala dentro de {EVIDENCE_DIR}/."
        )


def check_permission(permission: Permission, target: Target, today: date | None = None) -> None:
    """Revalida un Permission antes de usarlo (por si no salió de ``authorize``). Lanza ScopeDenied."""
    entry = permission.entry
    if permission.host != target.host:
        raise ScopeDenied(f"El permiso es para {permission.host}, no para {target.host}.")
    covers = target.host in LOCAL_HOSTS if entry.categoria == LAB else entry.host == target.host
    if not covers:
        raise ScopeDenied(f"La entrada '{entry.host}' ({entry.categoria}) no cubre a {target.host}.")
    try:
        validate_policy(entry)
    except AllowlistError as exc:
        raise ScopeDenied(str(exc)) from exc
    if not permission.modes <= entry.modes:
        raise ScopeDenied(f"El permiso pide modos que la entrada de {entry.host} no admite.")
    _check_vigencia(entry, today or date.today())
    if entry.needs_token and not permission.verified_via:
        raise ScopeDenied(f"{entry.host} permite chequeos activos solo después de verificar el token del dueño.")
