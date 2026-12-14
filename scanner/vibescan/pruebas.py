"""Fase 3: usuarios de prueba para revisar RLS e IDOR en solo lectura.

La config (``scan ... --pruebas archivo.yaml``) dice qué backend probar y con qué dos usuarios.
No lleva secretos: las contraseñas y tokens se leen de variables (``env:NOMBRE``), primero del
``env_file`` que declara (la config de la app, fuera de git) y después del entorno.

Reglas que aplica este módulo:

- El backend es otro origen. La CLI lo pasa por la allowlist por su cuenta (tiene que permitir
  chequeos activos) y su URL sale de la config, nunca de lo que se encontró en el sitio. Si no es
  local, tiene que ser https (la contraseña viaja en el login).
- La clave pública también sale de la config: una clave encontrada en el bundle no se usa.
- Se rechazan las claves de servidor (``service_role``, ``sb_secret_``): con ellas RLS no aplica,
  la prueba no vale y se podría escribir cualquier cosa.
- Solo se piden rutas de PostgREST (``/rest/v1/``), que corre cada GET en una transacción READ
  ONLY. Las rutas de IDOR también: nada de Edge Functions ni endpoints propios, que pueden tener
  efectos con un GET. Las de IDOR tienen que ser ``/rest/v1/<tabla>`` o ``/rest/v1/rpc/<función>``, y
  ningún pedido sigue redirecciones: el transporte no puede terminar en otra ruta.
- Los únicos pedidos que no son GET son los logins (``Transport._post_login``, ruta fija).
- Contraseñas, tokens, emails y la clave nunca se muestran. Ningún chequeo los escribe y, como
  segunda barrera, el ``Redactor`` los tapa en el log y en el reporte. Las contraseñas tienen que
  ser largas: así el Redactor nunca confunde una con una palabra del texto del reporte.
- De las filas leídas se guarda solo cuántas son y de quién: los valores no salen de memoria. Los
  ids que se mandan van en el query string, que el log nunca muestra.
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import quote

import yaml

from .http_client import BudgetExceeded, FetchResult, ScopedClient, ScopeError, Transport
from .target import Target, TargetError, parse_target

SUPABASE = "supabase"
FIREBASE = "firebase"  # config y sesión en firebase.py
BACKENDS = (SUPABASE, FIREBASE)

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
ENV_RE = re.compile(r"^env:([A-Za-z_][A-Za-z0-9_]*)$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
USER_KEYS = ("a", "b")
CONFIG_KEYS = {"backend", "api", "env_file", "clave_publica", "usuarios", "tablas", "publicas", "idor"}
REST_PREFIX = "/rest/v1/"
# Las únicas formas de path que expone PostgREST: una tabla o vista, o una función (rpc/). Validación positiva:
# cierra '%2e%2e', '.', ';' y cualquier subruta, que el servidor podría resolver fuera de /rest/v1/.
IDOR_PATH_RE = re.compile(r"^/rest/v1/(rpc/)?[A-Za-z_][A-Za-z0-9_]{0,62}$")
MAX_TABLES = 25  # tablas que se revisan como máximo (primero las de la config)
MAX_ROWS = 50  # filas por pedido: alcanza para ver de quién son, sin bajar la tabla entera
MAX_OWNER_COLS = 6
MIN_PASSWORD = 12
SUPABASE_LOGIN_PATH = "/auth/v1/token?grant_type=password"
SUPABASE_USER_PATH = "/auth/v1/user"
MASK = "[oculto]"


class PruebasError(ValueError):
    """La config de pruebas no es válida. El mensaje nunca incluye valores secretos."""


# --- utilidades -------------------------------------------------------------------------


def jwt_payload(token: str) -> dict | None:
    """Payload de un JWT sin verificar la firma (solo para leer ``role``, ``sub`` y ``exp``)."""
    try:
        part = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:  # noqa: BLE001
        return None
    return data if isinstance(data, dict) else None


def looks_like_jwt(value: str) -> bool:
    return value.count(".") == 2 and jwt_payload(value) is not None


def _redirect_text(status: int | None) -> str | None:
    """Aviso para un 3xx: la Fase 3 no sigue redirecciones (ver ``PruebasSession.get``)."""
    if status is None or not 300 <= status < 400:
        return None
    return (f"la API respondió con una redirección (HTTP {status}), que no se sigue: revisá que 'api' sea el "
            "origen de Supabase")


class Redactor:
    """Tapa valores secretos conocidos en cualquier texto (segunda barrera: nadie debería escribirlos).

    Solo registra valores de 8 caracteres o más: uno corto podría coincidir con una palabra del
    texto fijo del reporte y el tapado mostraría el secreto en vez de esconderlo.
    """

    MIN_LEN = 8

    def __init__(self, values: Iterable[str] = ()):
        self._values: list[str] = []
        for v in values:
            self.add(v)

    def add(self, value: str | None) -> None:
        if value and len(value) >= self.MIN_LEN and value not in self._values:
            self._values.append(value)
            self._values.sort(key=len, reverse=True)  # primero los largos: un token puede contener a otro
            encoded = quote(value, safe="")
            if encoded != value and encoded not in self._values:
                self._values.append(encoded)  # también como va en una URL (usuario%40mail)
                self._values.sort(key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for value in self._values:
            if value in text:
                text = text.replace(value, MASK)
        return text


def _read_text(path: Path, what: str) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")  # tolera el BOM que agregan algunos editores
    except UnicodeDecodeError as exc:
        raise PruebasError(f"{what} no está en UTF-8.") from exc
    except OSError as exc:
        raise PruebasError(f"No se pudo leer {what}.") from exc


def _read_env_file(path: Path) -> dict[str, str]:
    """Lee un .env simple (CLAVE=valor). No ejecuta nada ni expande variables."""
    values: dict[str, str] = {}
    for raw in _read_text(path, path.name).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        key, sep, value = line.partition("=")
        if not sep or not IDENT_RE.match(key.strip()):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()  # comentario al final de la línea
        values[key.strip()] = value
    return values


# --- config -----------------------------------------------------------------------------


@dataclass(frozen=True)
class TestUser:
    label: str  # "A" o "B"
    email: str | None = None
    password: str | None = None
    token: str | None = None  # alternativa al login: un access token obtenido en la app

    __test__ = False  # pytest: no es una clase de tests


@dataclass(frozen=True)
class IdorRoute:
    nombre: str
    ruta: str  # path de PostgREST (/rest/v1/...) con {id} en el query string
    tabla: str  # de qué tabla salen los ids del usuario A
    columna: str

    @property
    def shown_path(self) -> str:
        return self.ruta.split("?", 1)[0]

    def path_for(self, value: object) -> str:
        return self.ruta.replace("{id}", quote(str(value), safe=""))


@dataclass(frozen=True)
class PruebasConfig:
    path: Path
    backend: str
    api: Target
    public_key: str
    users: tuple[TestUser, TestUser]
    tables: tuple[str, ...] = ()
    public_tables: tuple[str, ...] = ()  # públicas a propósito: datos de usuarios a la vista, adrede
    idor: tuple[IdorRoute, ...] = ()

    def secret_values(self) -> list[str]:
        values = [self.public_key]
        for u in self.users:
            values += [u.email or "", u.password or "", u.token or ""]
        return [v for v in values if v]

    @property
    def uses_tokens(self) -> bool:
        return all(u.token for u in self.users)


def _resolve(value: object, field_name: str, env: dict[str, str], env_label: str, *, secret: bool) -> tuple[str, bool]:
    """(valor, vino de una variable). Los secretos tienen que venir de una variable."""
    if value is None or (isinstance(value, str) and not value.strip()):
        raise PruebasError(f"Falta '{field_name}'.")
    if not isinstance(value, str):
        raise PruebasError(f"'{field_name}' tiene que ser texto.")
    m = ENV_RE.match(value.strip())
    if m:
        name = m.group(1)
        resolved = env.get(name) or os.environ.get(name)
        if not resolved:
            raise PruebasError(f"'{field_name}': la variable {name} no está definida ({env_label}).")
        return resolved.strip(), True
    if secret:
        raise PruebasError(
            f"'{field_name}' tiene que venir de una variable (env:NOMBRE), no escrito en el archivo de config."
        )
    return value.strip(), False


def _check_public_key(key: str) -> None:
    if key.startswith("sb_secret_"):
        raise PruebasError("'clave_publica' es una clave secreta (sb_secret_): usá la publishable/anon. "
                           "Con una clave de servidor RLS no aplica y la prueba no vale.")
    if key.startswith("sb_publishable_"):
        return
    payload = jwt_payload(key) if looks_like_jwt(key) else None
    if payload is None:
        raise PruebasError("'clave_publica' no parece una clave de Supabase (ni sb_publishable_ ni un JWT).")
    role = str(payload.get("role", ""))
    if role == "service_role":
        raise PruebasError("'clave_publica' es la service_role: usá la anon/publishable. "
                           "Con una clave de servidor RLS no aplica y la prueba no vale.")
    if role != "anon":
        raise PruebasError("'clave_publica' no tiene el rol anon: tiene que ser la clave anon/publishable.")


def _check_user_token(key: str, token: str) -> None:
    payload = jwt_payload(token) if looks_like_jwt(token) else None
    if payload is None or not payload.get("sub"):
        raise PruebasError(f"'usuarios.{key}.token' no es un access token de usuario (JWT con 'sub').")
    if str(payload.get("role", "")) != "authenticated":
        raise PruebasError(f"'usuarios.{key}.token' no es el token de un usuario logueado (rol authenticated).")
    exp = payload.get("exp")
    if isinstance(exp, (int, float)) and exp <= time.time():
        raise PruebasError(f"'usuarios.{key}.token' venció: iniciá sesión de nuevo en la app y actualizalo.")


def _parse_user(key: str, raw: object, env: dict[str, str], env_label: str) -> TestUser:
    label = key.upper()
    if not isinstance(raw, dict):
        raise PruebasError(f"'usuarios.{key}' tiene que tener email y password, o token.")
    unknown = {str(k) for k in raw} - {"email", "password", "token"}
    if unknown:
        raise PruebasError(f"'usuarios.{key}': campos desconocidos: {', '.join(sorted(unknown))}.")
    if raw.get("token") is not None:
        token, _ = _resolve(raw["token"], f"usuarios.{key}.token", env, env_label, secret=True)
        _check_user_token(key, token)
        return TestUser(label, token=token)
    email, _ = _resolve(raw.get("email"), f"usuarios.{key}.email", env, env_label, secret=False)
    password, _ = _resolve(raw.get("password"), f"usuarios.{key}.password", env, env_label, secret=True)
    if len(password) < MIN_PASSWORD:
        raise PruebasError(f"'usuarios.{key}.password' es corta: los usuarios de prueba usan contraseñas al azar "
                           f"de {MIN_PASSWORD} caracteres o más.")
    return TestUser(label, email=email, password=password)


def _parse_idor(raw: object) -> tuple[IdorRoute, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PruebasError("'idor' tiene que ser una lista.")
    routes = []
    for i, item in enumerate(raw, 1):
        if not isinstance(item, dict):
            raise PruebasError(f"'idor' #{i}: tiene que tener nombre, ruta e ids_de.")
        nombre = str(item.get("nombre") or "").strip()
        ruta = str(item.get("ruta") or "").strip()
        ids_de = str(item.get("ids_de") or "").strip()
        if not nombre or len(nombre) > 80:
            raise PruebasError(f"'idor' #{i}: falta 'nombre' (hasta 80 caracteres).")
        path, _, query = ruta.partition("?")
        if not IDOR_PATH_RE.fullmatch(path) or any(c in ruta for c in "\\# \t") or query.count("{id}") != 1:
            raise PruebasError(
                f"'idor' #{i} ({nombre}): 'ruta' tiene que ser una ruta de PostgREST (/rest/v1/<tabla> o "
                "/rest/v1/rpc/<función>, sin subrutas ni caracteres codificados) con {id} una vez en el query "
                "string, por ejemplo /rest/v1/rpc/ver_factura?factura_id={id}. Otras rutas (Edge "
                "Functions, endpoints propios) pueden tener efectos con un GET y no se prueban."
            )
        tabla, _, columna = ids_de.partition(".")
        if not IDENT_RE.match(tabla) or not IDENT_RE.match(columna):
            raise PruebasError(f"'idor' #{i} ({nombre}): 'ids_de' tiene que ser tabla.columna.")
        routes.append(IdorRoute(nombre, ruta, tabla, columna))
    return tuple(routes)


def _parse_tables(raw: object, field_name: str) -> tuple[str, ...]:
    raw = raw or []
    if not isinstance(raw, list) or len(raw) > 50:
        raise PruebasError(f"'{field_name}' tiene que ser una lista (hasta 50).")
    tables: list[str] = []
    for t in raw:
        if not isinstance(t, str) or not IDENT_RE.match(t):
            raise PruebasError(f"'{field_name}': hay un nombre de tabla inválido.")
        if t not in tables:
            tables.append(t)
    return tuple(tables)


def load_pruebas(path: str | Path) -> PruebasConfig:
    """Lee y valida la config de pruebas. Lanza PruebasError (sin valores secretos en el mensaje)."""
    path = Path(path)
    if not path.is_file():
        raise PruebasError(f"No existe {path}.")
    try:
        data = yaml.safe_load(_read_text(path, path.name))
    except yaml.YAMLError as exc:
        raise PruebasError(f"{path} no es YAML válido.") from exc
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        raise PruebasError(f"{path} tiene que ser un mapa de campos con nombres de texto.")
    backend = str(data.get("backend") or "").strip().lower()
    if backend == FIREBASE:
        from .firebase import load_firebase  # import local: firebase.py importa de este módulo
        return load_firebase(path, data)  # type: ignore[return-value]
    unknown = set(data) - CONFIG_KEYS
    if unknown:
        raise PruebasError(f"Campos desconocidos: {', '.join(sorted(unknown))}.")

    if backend not in BACKENDS:
        raise PruebasError(f"'backend' tiene que ser uno de: {', '.join(BACKENDS)}.")

    env: dict[str, str] = {}
    env_label = "ni en el entorno"
    if data.get("env_file"):
        env_path = (path.parent / str(data["env_file"])).resolve()
        if not env_path.is_file():
            raise PruebasError(f"No existe el env_file {data['env_file']} (relativo a {path.name}).")
        env = _read_env_file(env_path)
        env_label = f"ni en {data['env_file']} ni en el entorno"

    api_raw, api_from_env = _resolve(data.get("api"), "api", env, env_label, secret=False)
    try:
        if not api_raw.lower().startswith(("http://", "https://")):
            raise TargetError("falta http:// o https://.")
        api = parse_target(api_raw)
    except TargetError as exc:
        detail = "" if api_from_env else f" {exc}"  # el valor de una variable no se repite: podría ser una clave
        raise PruebasError(f"'api' no es un origen válido.{detail} Tiene que ser solo el origen, por ejemplo "
                           "http://127.0.0.1:54321.") from exc
    if not api.is_local and api.scheme != "https":
        raise PruebasError("'api' tiene que ser https si no es local: el login manda la contraseña.")

    public_key, _ = _resolve(data.get("clave_publica"), "clave_publica", env, env_label, secret=False)
    _check_public_key(public_key)

    users_raw = data.get("usuarios")
    if not isinstance(users_raw, dict) or {str(k) for k in users_raw} != set(USER_KEYS):
        raise PruebasError("'usuarios' tiene que tener exactamente dos usuarios: a y b.")
    users = tuple(_parse_user(k, users_raw[k], env, env_label) for k in USER_KEYS)
    emails = [u.email.lower() for u in users if u.email]
    if len(emails) == 2 and emails[0] == emails[1]:
        raise PruebasError("Los usuarios a y b tienen que ser distintos.")
    if bool(users[0].token) != bool(users[1].token):
        raise PruebasError("Los dos usuarios tienen que usar lo mismo: email y password, o token.")

    return PruebasConfig(
        path, backend, api, public_key, users,  # type: ignore[arg-type]
        _parse_tables(data.get("tablas"), "tablas"),
        _parse_tables(data.get("publicas"), "publicas"),
        _parse_idor(data.get("idor")),
    )


# --- sesión de pruebas ---------------------------------------------------------------------


def scalars(value: object, depth: int = 0):
    """Valores escalares de un valor JSON (hasta 3 niveles: arrays y jsonb con el dueño adentro)."""
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        yield str(value)
    elif depth < 3 and isinstance(value, list):
        for item in value:
            yield from scalars(item, depth + 1)
    elif depth < 3 and isinstance(value, dict):
        for item in value.values():
            yield from scalars(item, depth + 1)


@dataclass
class Identity:
    key: str  # "anon", "A" o "B"
    label: str  # para el reporte: "sin sesión", "usuario A", "usuario B"
    uid: str | None = None
    email: str | None = None
    token: str | None = None
    login_error: str | None = None

    def _matches(self, text: str) -> bool:
        return bool((self.uid and text == self.uid) or (self.email and text.lower() == self.email.lower()))

    def owns(self, row: dict) -> bool:
        """La fila tiene el id (o el email) de este usuario en alguna columna, también dentro de arrays o jsonb."""
        return bool(self.owner_columns(row))

    def owner_columns(self, row: dict) -> list[str]:
        return [col for col, value in row.items() if any(self._matches(t) for t in scalars(value))]


@dataclass
class TableRead:
    status: int | None
    rows: list[dict] | None = None  # None si no se pudo leer una lista JSON
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == 200 and self.rows is not None

    @property
    def missing(self) -> bool:
        return self.status == 404

    @property
    def truncated(self) -> bool:
        return self.rows is not None and len(self.rows) >= MAX_ROWS

    @property
    def denied(self) -> bool:
        return self.status in (401, 403)


@dataclass
class PruebasSession:
    """Estado compartido por los chequeos de la Fase 3: logins, lecturas cacheadas y presupuesto."""

    config: PruebasConfig
    transport: Transport
    redactor: Redactor
    anon: Identity = field(init=False)
    users: dict[str, Identity] = field(init=False, default_factory=dict)
    budget_exhausted: bool = False
    logins: int = 0  # POST de login hechos
    tables_read: list[str] = field(default_factory=list)  # leídas como A, B y sin sesión
    _logged_in: bool = False
    _cache: dict[tuple, TableRead] = field(default_factory=dict)
    _openapi: dict | None = None
    _openapi_done: bool = False
    openapi_note: str | None = None  # por qué no se usó el listado OpenAPI, si hay algo que decir

    def __post_init__(self) -> None:
        self.transport.disable_cookies()  # el pedido de un usuario no le puede pasar su sesión al de otro
        self.client = ScopedClient(self.config.api, self.transport)
        self.anon = Identity("anon", "sin sesión")
        for value in self.config.secret_values():
            self.redactor.add(value)

    @property
    def api(self) -> Target:
        return self.config.api

    @property
    def request_count(self) -> int:
        return self.transport.count

    @property
    def remaining(self) -> int:
        return 0 if self.budget_exhausted else max(0, self.transport.max_requests - self.transport.count)

    @property
    def ready(self) -> bool:
        return self._logged_in and len(self.users) == 2 and all(u.uid and u.token for u in self.users.values())

    # --- pedidos -----------------------------------------------------------------------------
    def headers(self, ident: Identity) -> dict[str, str]:
        key = self.config.public_key
        headers = {"apikey": key, "Accept": "application/json"}
        if ident.token:
            headers["Authorization"] = f"Bearer {ident.token}"
        elif looks_like_jwt(key):  # clave anon legacy: supabase-js la manda también como Bearer
            headers["Authorization"] = f"Bearer {key}"
        return headers

    def get(self, path: str, ident: Identity) -> FetchResult | None:
        """GET a la API como ``ident``. None si se acabó el presupuesto o la ruta queda fuera de alcance.

        No sigue redirecciones: el pedido lleva la clave y el token del usuario de prueba, y una redirección del
        mismo origen (un gateway propio delante de PostgREST) lo llevaría a otra ruta, como una Edge Function,
        donde un GET puede escribir. Un 3xx vuelve tal cual y cuenta como lectura fallida (no concluyente).
        """
        if self.budget_exhausted:
            return None
        try:
            return self.client.get(path, headers=self.headers(ident), follow_redirects=False)
        except BudgetExceeded:
            self.budget_exhausted = True
            return None
        except ScopeError:  # no pasa con rutas validadas; si pasara, sin repetir la URL (lleva ids)
            return None

    def ensure_login(self) -> list[str]:
        """Inicia sesión con A y B una sola vez (o valida sus tokens). Devuelve avisos sin secretos."""
        if self._logged_in:
            return []
        self._logged_in = True
        notes: list[str] = []
        for user in self.config.users:
            ident = Identity(user.label, f"usuario {user.label}", email=user.email)
            self.users[user.label] = ident
            if user.token:
                ident.login_error = self._check_token(ident, user.token)
            else:
                ident.login_error = self._login_supabase(ident, user)
            self.redactor.add(ident.uid)  # segunda barrera, como en firebase.py (también en modo token)
            if ident.login_error:
                ident.token = None
                notes.append(f"No se pudo iniciar sesión como usuario {user.label} ({ident.login_error}). "
                             "Revisá los usuarios de la config de pruebas: sin los dos no se prueba RLS ni IDOR.")
        a, b = self.users.get("A"), self.users.get("B")
        if a and b and a.uid and a.uid == b.uid:
            notes.append("Los usuarios A y B son la misma cuenta: hacen falta dos usuarios distintos.")
            b.token = None
        return notes

    def _check_token(self, ident: Identity, token: str) -> str | None:
        """Modo token: confirma que el token sirve con ``GET /auth/v1/user`` y toma de ahí el id."""
        self.redactor.add(token)
        ident.token = token
        res = self.get(SUPABASE_USER_PATH, ident)
        if res is None:
            return "se alcanzó el tope de pedidos"
        if res.error or res.status != 200:
            if res.error:
                return "no se pudo conectar con la API"
            return _redirect_text(res.status) or f"el token no sirve: HTTP {res.status}"
        try:
            data = json.loads(res.text)
        except ValueError:
            data = None
        uid = data.get("id") if isinstance(data, dict) else None
        if not isinstance(uid, str) or not uid:
            return "la API no devolvió el id del usuario"
        ident.uid = uid
        return None

    def _login_supabase(self, ident: Identity, user: TestUser) -> str | None:
        headers = {"apikey": self.config.public_key, "Content-Type": "application/json"}
        try:
            res = self.client.login(SUPABASE_LOGIN_PATH, {"email": user.email, "password": user.password}, headers)
        except BudgetExceeded:
            self.budget_exhausted = True
            return "se alcanzó el tope de pedidos"
        self.logins += 1
        if res.error:
            return "no se pudo conectar con la API"
        if res.status != 200:
            return _redirect_text(res.status) or f"HTTP {res.status}"
        try:
            data = json.loads(res.text)
        except ValueError:
            return "respuesta que no es JSON"
        token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            return "la respuesta no trajo un token"
        # Los tokens solo quedan en memoria; igual se registran para taparlos si aparecieran.
        self.redactor.add(token)
        refresh = data.get("refresh_token")
        self.redactor.add(refresh if isinstance(refresh, str) else None)
        user_data = data.get("user") if isinstance(data.get("user"), dict) else {}
        ident.token = token
        ident.uid = str(user_data.get("id") or (jwt_payload(token) or {}).get("sub") or "") or None
        if not ident.uid:
            return "no se pudo leer el id del usuario"
        return None

    def _read(self, cache_key: tuple, path: str, ident: Identity) -> TableRead:
        if cache_key in self._cache:
            return self._cache[cache_key]
        res = self.get(path, ident)
        if res is None:
            read = TableRead(None, error="tope de pedidos" if self.budget_exhausted else "sin respuesta")
        elif res.error:
            read = TableRead(None, error="no se pudo conectar")
        else:
            rows = None
            if res.status == 200:
                try:
                    data = json.loads(res.text)
                except ValueError:
                    data = None
                if isinstance(data, list):
                    rows = [r for r in data if isinstance(r, dict)]
            read = TableRead(res.status, rows)
        self._cache[cache_key] = read
        return read

    def read_table(self, table: str, ident: Identity) -> TableRead:
        """``GET /rest/v1/<tabla>?select=*&limit=50`` como ``ident``, una sola vez por par."""
        return self._read((table, ident.key), f"{REST_PREFIX}{table}?select=*&limit={MAX_ROWS}", ident)

    def cached_read(self, table: str, ident: Identity) -> TableRead | None:
        """La lectura de ``table`` como ``ident`` si ya se hizo; no gasta pedidos."""
        return self._cache.get((table, ident.key))

    def read_owned_by(self, table: str, ident: Identity, filters: list[tuple[str, str]],
                      uids: list[str]) -> TableRead:
        """Filas de ``table`` cuyo dueño es uno de ``uids``, leídas como ``ident``.

        ``filters`` sale de ``owner_filters``: ``eq`` en columnas simples, ``cs`` (contiene) en arrays.
        Para tablas con más de 50 filas: sin filtrar, las del usuario pueden no estar entre las primeras.
        """
        filters = [(c, op) for c, op in filters if IDENT_RE.match(c) and op in ("eq", "cs")][:MAX_OWNER_COLS]
        uids = [u for u in uids if UUID_RE.match(u or "")]
        if not filters or not uids:
            return TableRead(None, error="sin columna de dueño")
        cond = ",".join(f"{c}.eq.{u}" if op == "eq" else f"{c}.cs.{{{u}}}" for c, op in filters for u in uids)
        return self._read((table, ident.key, tuple(filters), tuple(uids)),
                          f"{REST_PREFIX}{table}?select=*&or=({cond})&limit={MAX_ROWS}", ident)

    def own_rows(self, table: str, ident: Identity, other: Identity) -> tuple[list[dict], TableRead]:
        """Filas que son solo de ``ident`` (no compartidas con ``other``), con el filtro si hace falta."""
        read = self.read_table(table, ident)
        rows = [r for r in read.rows or [] if ident.owns(r) and not other.owns(r)]
        if not rows and read.truncated:
            filters = owner_filters([read.rows or []], [ident, other])
            filtered = self.read_owned_by(table, ident, filters, [ident.uid or ""])
            rows = [r for r in filtered.rows or [] if ident.owns(r) and not other.owns(r)]
        return rows, read

    def openapi(self) -> dict | None:
        """Listado OpenAPI de PostgREST (``GET /rest/v1/``) con la clave pública, si lo sirve."""
        if self._openapi_done:
            return self._openapi
        self._openapi_done = True
        res = self.get(REST_PREFIX, self.anon)
        redirect = _redirect_text(res.status) if res is not None else None
        if redirect:
            self.openapi_note = (f"Fase 3: no se usó el listado de la API (GET {REST_PREFIX}): {redirect}. Las tablas "
                                 "salen solo de la config y del código del sitio.")
        if res is not None and res.ok:
            try:
                data = json.loads(res.text)
            except ValueError:
                data = None
            if isinstance(data, dict) and isinstance(data.get("paths"), dict):
                self._openapi = data
        return self._openapi


_OWNER_NAME_RE = re.compile(
    r"user|owner|autor|author|creat|uid|member|miembro|particip|cliente|customer|profile|perfil|account|cuenta|dueno",
    re.I)


def owner_candidates(row_sets: list[list[dict]], idents: list[Identity]) -> list[str]:
    """Columnas que pueden guardar el dueño: las que ya tienen el id de un usuario y las que guardan uuids
    (sueltos o en un array)."""
    cols: list[str] = []
    for rows in row_sets:
        for row in rows:
            for ident in idents:
                for col in ident.owner_columns(row):
                    if col not in cols:
                        cols.append(col)
    uuid_cols: list[str] = []
    for rows in row_sets:
        for row in rows:
            for col, value in row.items():
                values = value if isinstance(value, list) else [value]
                if any(isinstance(v, str) and UUID_RE.match(v) for v in values) and col not in cols + uuid_cols:
                    uuid_cols.append(col)
    # Primero las que por el nombre suelen guardar el dueño (user_id, owner, created_by...), después el resto.
    uuid_cols.sort(key=lambda c: not _OWNER_NAME_RE.search(c))
    return [c for c in cols + uuid_cols if IDENT_RE.match(c)]


def owner_filters(row_sets: list[list[dict]], idents: list[Identity]) -> list[tuple[str, str]]:
    """(columna, operador) para pedir las filas de un dueño: ``eq`` si la columna guarda un valor simple y
    ``cs`` (contiene) si guarda un array de valores simples.

    Las columnas jsonb u objetos quedan afuera: PostgREST responde 400 a un ``eq`` con un uuid sobre ellas
    (código 22P02, medido en PostgREST 16.6), y un solo error tumba todo el ``or=(...)``.
    """
    kinds: dict[str, str | None] = {}
    for rows in row_sets:
        for row in rows:
            for col, value in row.items():
                if value is None:
                    continue
                if isinstance(value, str):
                    kind = "eq"
                elif isinstance(value, list) and all(isinstance(v, str) for v in value):
                    kind = "cs"
                else:
                    kind = None
                kinds[col] = kind if kinds.get(col, kind) == kind else None
    return [(c, kinds[c]) for c in owner_candidates(row_sets, idents) if kinds.get(c)][:MAX_OWNER_COLS]


# --- descubrimiento de tablas ------------------------------------------------------------------

# supabase.from("tabla").select(...): el encadenado con select/insert/update/upsert/delete descarta
# Array.from("abc") y storage.from("bucket").upload(...).
_FROM_RE = re.compile(
    r"""\.from\(\s*(["'`])([A-Za-z_][A-Za-z0-9_]{0,62})\1\s*\)\s*\.\s*(?:select|insert|update|upsert|delete)\s*\("""
)
_RPC_RE = re.compile(r"""\.rpc\(\s*(["'`])([A-Za-z_][A-Za-z0-9_]{0,62})\1""")


def tables_in_code(texts: Iterable[str]) -> list[str]:
    found: list[str] = []
    for text in texts:
        for m in _FROM_RE.finditer(text):
            if m.group(2) not in found:
                found.append(m.group(2))
    return found


def rpcs_in_code(texts: Iterable[str]) -> list[str]:
    found: list[str] = []
    for text in texts:
        for m in _RPC_RE.finditer(text):
            if m.group(2) not in found:
                found.append(m.group(2))
    return found


def openapi_names(spec: dict | None) -> tuple[list[str], list[str]]:
    """(tablas y vistas, funciones RPC) del listado OpenAPI de PostgREST."""
    if not spec:
        return [], []
    tables, rpcs = [], []
    for p in spec.get("paths", {}):
        if not isinstance(p, str) or p == "/":
            continue
        name = p.strip("/")
        if name.startswith("rpc/"):
            fn = name[4:]
            if IDENT_RE.fullmatch(fn):  # fullmatch: los nombres vienen del servidor ('$' deja pasar un '\n' final)
                rpcs.append(fn)
        elif IDENT_RE.fullmatch(name):
            tables.append(name)
    return tables, rpcs
