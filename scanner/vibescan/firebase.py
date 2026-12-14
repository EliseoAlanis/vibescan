"""Fase 3 con Firebase: usuarios de prueba contra los emuladores de Auth y Firestore, en solo lectura.

Config (``scan ... --pruebas archivo.yaml``) con ``backend: firebase``::

    backend: firebase
    env_file: .env.local
    proyecto: env:VITE_FIREBASE_PROJECT_ID     # demo-... en el lab
    clave_publica: env:VITE_FIREBASE_API_KEY   # la API key web, pública por diseño
    auth: http://127.0.0.1:9099                # emulador de Auth
    api: http://127.0.0.1:8085                 # emulador de Firestore
    usuarios: {a: {email: env:..., password: env:...}, b: {...}}
    colecciones: [notas, "usuarios/{uid}", "usuarios/{uid}/tareas"]
    publicas: [planes]
    documentos: ["notas/<id de un documento de A>"]

Reglas que aplica este módulo, además de las de ``pruebas.py``:

- Solo emuladores locales. En la nube, Firestore y Auth son hosts de Google compartidos por todos los
  proyectos (``firestore.googleapis.com``): la allowlist autoriza por host y no puede acotar a un proyecto.
- ``auth`` y ``api`` son dos orígenes: la CLI y el engine autorizan los dos, con chequeos activos.
- El único POST es el login con email y contraseña (``LOGIN_ENDPOINTS``). La API key va en el header
  ``X-Goog-Api-Key``: la ruta del login queda exacta y sin query. Crear cuentas (``accounts:signUp``) no
  está permitido.
- Las lecturas son GET bajo ``/v1/projects/<proyecto>/databases/(default)/documents/``, con segmentos
  validados y sin ``:`` (deja afuera ``runQuery``, ``listCollectionIds`` y ``batchGet``).
- El Bearer es solo el idToken que devolvió el login. El emulador de Firestore toma ``Bearer owner`` como
  admin (se saltea las reglas): nunca se manda nada que no sea un JWT.
- Las credenciales de service account no se aceptan en ningún campo: con ellas las reglas no aplican.
- Los uids y los ids de documentos van en el path. El log y el reporte muestran la plantilla
  (``usuarios/{uid}/notas``, ``notas/{id}``) y, como segunda barrera, el Redactor tapa los valores.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import quote

from .http_client import BudgetExceeded, FetchResult, ScopedClient, ScopeError, Transport
from .pruebas import (
    MIN_PASSWORD,
    USER_KEYS,
    Identity,
    PruebasError,
    Redactor,
    TestUser,
    _read_env_file,
    _resolve,
    jwt_payload,
    looks_like_jwt,
)
from .target import Target, TargetError, parse_target

FIREBASE = "firebase"
CONFIG_KEYS = {"backend", "env_file", "proyecto", "clave_publica", "auth", "api", "usuarios", "colecciones",
               "publicas", "documentos"}
LOGIN_PATH = "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword"
UID = "{uid}"
PAGE_SIZE = 50
MAX_COLLECTIONS = 25
MAX_DOCUMENTS = 10
MIN_REDACT_ID = 16  # los ids automáticos de Firestore tienen 20 caracteres y los uids de Auth, 28
SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{3,39}$")
WEB_API_KEY_RE = re.compile(r"^AIza[0-9A-Za-z_-]{35}$")
EMULATOR_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,100}$")
# Rastros de una credencial de servidor (service account): nunca se aceptan.
SERVICE_ACCOUNT_RE = re.compile(r"[{}]|private_key|BEGIN [A-Z ]*PRIVATE KEY|service_account|client_email|\.json$",
                                re.I)
SERVICE_ACCOUNT_FIELD_RE = re.compile(r"cred|service|servicio|private|privad|admin|cuenta", re.I)


# --- config -----------------------------------------------------------------------------------------


def _parse_path(raw: object, what: str, *, allow_uid: bool) -> str:
    """Ruta de Firestore relativa a ``documents/``: segmentos simples y, si se permite, ``{uid}`` como id."""
    if not isinstance(raw, str) or not raw.strip():
        raise PruebasError(f"'{what}': hay una ruta vacía o que no es texto.")
    parts = raw.strip().strip("/").split("/")
    for i, part in enumerate(parts):
        if part == UID and allow_uid and i % 2 == 1:
            continue
        if not SEGMENT_RE.match(part):
            hint = " {uid} solo puede ir en lugar del id de un documento (usuarios/{uid}/notas)." if allow_uid else ""
            raise PruebasError(f"'{what}': '{raw}' no es una ruta de Firestore válida (segmentos con letras, números, "
                               f"_ o -, separados por /).{hint}")
    return "/".join(parts)


def _parse_paths(raw: object, what: str, limit: int, *, allow_uid: bool) -> tuple[str, ...]:
    raw = raw or []
    if not isinstance(raw, list) or len(raw) > limit:
        raise PruebasError(f"'{what}' tiene que ser una lista (hasta {limit}).")
    out: list[str] = []
    for item in raw:
        path = _parse_path(item, what, allow_uid=allow_uid)
        if path not in out:
            out.append(path)
    return tuple(out)


def _check_api_key(key: str, local: bool) -> None:
    if SERVICE_ACCOUNT_RE.search(key):
        raise PruebasError("'clave_publica' parece una credencial de service account. Nunca se aceptan: con ellas "
                           "las reglas de seguridad no aplican y la prueba no vale. Usá la API key web de la app.")
    if WEB_API_KEY_RE.match(key) or (local and EMULATOR_KEY_RE.match(key)):
        return
    raise PruebasError("'clave_publica' no parece una API key web de Firebase (AIza...). Con el emulador local "
                       "sirve cualquier valor de 8 a 100 letras, números, _ o -.")


def _origin(data: dict, name: str, env: dict[str, str], env_label: str, example: str) -> Target:
    raw, from_env = _resolve(data.get(name), name, env, env_label, secret=False)
    try:
        if not raw.lower().startswith(("http://", "https://")):
            raise TargetError("falta http:// o https://.")
        target = parse_target(raw)
    except TargetError as exc:
        detail = "" if from_env else f" {exc}"
        raise PruebasError(f"'{name}' no es un origen válido.{detail} Tiene que ser solo el origen, por ejemplo "
                           f"{example}.") from exc
    if not target.is_local:
        raise PruebasError(
            f"'{name}': con Firebase, por ahora solo se prueba contra los emuladores locales (127.0.0.1). En la nube, "
            "Auth y Firestore son hosts de Google compartidos por todos los proyectos, y la allowlist autoriza por "
            "host: no puede acotar la prueba a un proyecto."
        )
    return target


@dataclass(frozen=True)
class FirebaseConfig:
    path: Path
    backend: str
    api: Target  # Firestore
    auth: Target  # Auth
    project: str
    public_key: str
    users: tuple[TestUser, TestUser]
    collections: tuple[str, ...] = ()
    public_tables: tuple[str, ...] = ()
    documents: tuple[str, ...] = ()
    idor: tuple = ()  # IDOR de PostgREST: no aplica (el get por id va en 'documentos')
    tables: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def secret_values(self) -> list[str]:
        values = [self.public_key]
        for u in self.users:
            values += [u.email or "", u.password or ""]
        for path in self.documents + self.collections + self.public_tables:
            values += id_segments(path)
        return [v for v in values if v]

    @property
    def uses_tokens(self) -> bool:
        return False

    @property
    def docs_prefix(self) -> str:
        return f"/v1/projects/{self.project}/databases/(default)/documents/"


def load_firebase(path: Path, data: dict) -> FirebaseConfig:
    if "idor" in data:
        raise PruebasError("Con backend firebase, 'idor' no aplica (es de Supabase): la lectura por id se prueba con 'documentos'.")
    unknown = {str(k) for k in data} - CONFIG_KEYS
    if unknown:
        if any(SERVICE_ACCOUNT_FIELD_RE.search(k) for k in unknown):
            raise PruebasError("Las credenciales de service account (o de admin) nunca se aceptan en la config de "
                               "pruebas: con ellas las reglas de seguridad no aplican.")
        raise PruebasError(f"Campos desconocidos para backend firebase: {', '.join(sorted(unknown))}.")

    env: dict[str, str] = {}
    env_label = "ni en el entorno"
    if data.get("env_file"):
        env_path = (path.parent / str(data["env_file"])).resolve()
        if not env_path.is_file():
            raise PruebasError(f"No existe el env_file {data['env_file']} (relativo a {path.name}).")
        env = _read_env_file(env_path)
        env_label = f"ni en {data['env_file']} ni en el entorno"

    api = _origin(data, "api", env, env_label, "http://127.0.0.1:8085 (emulador de Firestore)")
    auth = _origin(data, "auth", env, env_label, "http://127.0.0.1:9099 (emulador de Auth)")

    project, _ = _resolve(data.get("proyecto"), "proyecto", env, env_label, secret=False)
    if not PROJECT_RE.match(project):
        raise PruebasError("'proyecto' no es un id de proyecto de Firebase (minúsculas, números y guiones).")
    notes = []
    if not project.startswith("demo-"):
        notes.append(f"El proyecto {project} no empieza con demo-: con ese prefijo los emuladores no pueden tocar "
                     "recursos reales. Conviene usar uno demo-.")

    public_key, _ = _resolve(data.get("clave_publica"), "clave_publica", env, env_label, secret=False)
    _check_api_key(public_key, local=True)

    users_raw = data.get("usuarios")
    if not isinstance(users_raw, dict) or {str(k) for k in users_raw} != set(USER_KEYS):
        raise PruebasError("'usuarios' tiene que tener exactamente dos usuarios: a y b.")
    users = []
    for key in USER_KEYS:
        raw = users_raw[key]
        if not isinstance(raw, dict) or {str(k) for k in raw} - {"email", "password"}:
            extra = " (con Firebase no hay modo token: solo email y password)" if isinstance(raw, dict) and "token" in raw else ""
            raise PruebasError(f"'usuarios.{key}' tiene que tener solo email y password{extra}.")
        email, _ = _resolve(raw.get("email"), f"usuarios.{key}.email", env, env_label, secret=False)
        password, _ = _resolve(raw.get("password"), f"usuarios.{key}.password", env, env_label, secret=True)
        if len(password) < MIN_PASSWORD:
            raise PruebasError(f"'usuarios.{key}.password' es corta: los usuarios de prueba usan contraseñas al azar "
                               f"de {MIN_PASSWORD} caracteres o más.")
        users.append(TestUser(key.upper(), email=email, password=password))
    if users[0].email.lower() == users[1].email.lower():
        raise PruebasError("Los usuarios a y b tienen que ser distintos.")

    collections = _parse_paths(data.get("colecciones"), "colecciones", 50, allow_uid=True)
    public = _parse_paths(data.get("publicas"), "publicas", 50, allow_uid=True)
    documents = _parse_paths(data.get("documentos"), "documentos", MAX_DOCUMENTS, allow_uid=False)
    for d in documents:
        if d.count("/") % 2 == 0:
            raise PruebasError(f"'documentos': '{d}' es una colección; tiene que ser coleccion/id_del_documento.")

    return FirebaseConfig(path, FIREBASE, api, auth, project, public_key, (users[0], users[1]),
                          collections, public, documents, notes=tuple(notes))


# --- valores de Firestore -----------------------------------------------------------------------------


def display_path(path: str) -> str:
    """Ruta para mostrar (log, reporte, CLI): los ids de documentos (posiciones impares) van como {id}."""
    parts = path.split("/")
    return "/".join(p if i % 2 == 0 or p in (UID, "{id}") else "{id}" for i, p in enumerate(parts))


def id_segments(path: str) -> list[str]:
    """Ids de documentos de una ruta que vale la pena tapar: los largos (al azar). Uno corto puede ser una palabra."""
    return [p for i, p in enumerate(path.split("/")) if i % 2 == 1 and p != UID and len(p) >= MIN_REDACT_ID]


def decode_value(value: object, depth: int = 0) -> object:
    """Valor tipado de la API REST de Firestore a uno simple (solo para ver de quién es la fila)."""
    if not isinstance(value, dict) or depth > 4:
        return None
    if "stringValue" in value:
        return value["stringValue"]
    if "integerValue" in value:
        return str(value["integerValue"])
    if "timestampValue" in value:
        return value["timestampValue"]
    if "referenceValue" in value:  # projects/p/databases/(default)/documents/usuarios/<uid>
        ref = str(value["referenceValue"])
        return ref.split("/documents/", 1)[-1].split("/")
    if "arrayValue" in value:
        items = value["arrayValue"].get("values", []) if isinstance(value["arrayValue"], dict) else []
        items = items if isinstance(items, list) else []
        return [decode_value(v, depth + 1) for v in items]
    if "mapValue" in value:
        fields = value["mapValue"].get("fields", {}) if isinstance(value["mapValue"], dict) else {}
        fields = fields if isinstance(fields, dict) else {}
        return {str(k): decode_value(v, depth + 1) for k, v in fields.items()}
    return None  # booleanos, números con decimales, null, geopoints, bytes: no identifican a nadie


PATH_FIELD = "__ruta__"  # segmentos de la ruta del documento: el uid puede estar ahí (usuarios/<uid>/notas)


def decode_doc(doc: object) -> dict | None:
    if not isinstance(doc, dict):
        return None
    fields = doc.get("fields") if isinstance(doc.get("fields"), dict) else {}
    row = {str(k): decode_value(v) for k, v in fields.items()}
    name = str(doc.get("name") or "")
    row[PATH_FIELD] = name.split("/documents/", 1)[-1].split("/") if "/documents/" in name else []
    return row


def field_names(row: dict) -> list[str]:
    """Nombres de campos (primer nivel y dentro de maps), sin la ruta."""
    names: list[str] = []
    for k, v in row.items():
        if k == PATH_FIELD:
            continue
        names.append(k)
        if isinstance(v, dict):
            names += [f"{k}.{sub}" for sub in v]
    return names


# --- sesión ---------------------------------------------------------------------------------------------


@dataclass
class DocsRead:
    status: int | None
    rows: list[dict] | None = None
    error: str | None = None
    next_token: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == 200 and self.rows is not None

    @property
    def denied(self) -> bool:
        return self.status in (401, 403)

    @property
    def missing(self) -> bool:
        return self.status == 404

    @property
    def truncated(self) -> bool:
        return bool(self.next_token)


@dataclass
class FirebaseSession:
    """Estado de la Fase 3 con Firebase: logins, lecturas cacheadas y presupuesto (compartido entre orígenes)."""

    config: FirebaseConfig
    transport: Transport
    redactor: Redactor
    anon: Identity = field(init=False)
    users: dict[str, Identity] = field(init=False, default_factory=dict)
    budget_exhausted: bool = False
    logins: int = 0
    tables_read: list[str] = field(default_factory=list)
    _logged_in: bool = False
    _cache: dict[tuple, DocsRead] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.transport.disable_cookies()
        self.client = ScopedClient(self.config.api, self.transport)
        self.auth_client = ScopedClient(self.config.auth, self.transport)
        self.anon = Identity("anon", "sin sesión")
        for value in self.config.secret_values():
            self.redactor.add(value)

    @property
    def api(self) -> Target:
        return self.config.api

    @property
    def extra_origins(self) -> list[Target]:
        """Orígenes además de ``api`` que también necesitan permiso (chequeos activos)."""
        return [self.config.auth]

    @property
    def request_count(self) -> int:
        return self.transport.count

    @property
    def remaining(self) -> int:
        return 0 if self.budget_exhausted else max(0, self.transport.max_requests - self.transport.count)

    @property
    def ready(self) -> bool:
        return self._logged_in and len(self.users) == 2 and all(u.uid and u.token for u in self.users.values())

    # --- login ------------------------------------------------------------------------------------------
    def ensure_login(self) -> list[str]:
        if self._logged_in:
            return []
        self._logged_in = True
        notes = list(self.config.notes)
        for user in self.config.users:
            ident = Identity(user.label, f"usuario {user.label}", email=user.email)
            self.users[user.label] = ident
            ident.login_error = self._login(ident, user)
            if ident.login_error:
                ident.token = None
                notes.append(f"No se pudo iniciar sesión como usuario {user.label} ({ident.login_error}). "
                             "Revisá los usuarios de la config de pruebas y que existan en el emulador de Auth: sin "
                             "los dos no se prueban las reglas.")
        a, b = self.users.get("A"), self.users.get("B")
        if a and b and a.uid and a.uid == b.uid:
            notes.append("Los usuarios A y B son la misma cuenta: hacen falta dos usuarios distintos.")
            b.token = None
        return notes

    def _login(self, ident: Identity, user: TestUser) -> str | None:
        headers = {"X-Goog-Api-Key": self.config.public_key, "Content-Type": "application/json"}
        payload = {"email": user.email, "password": user.password, "returnSecureToken": True}
        try:
            res = self.auth_client.login(LOGIN_PATH, payload, headers)
        except BudgetExceeded:
            self.budget_exhausted = True
            return "se alcanzó el tope de pedidos"
        self.logins += 1
        if res.error:
            return "no se pudo conectar con el emulador de Auth"
        if res.status != 200:
            return f"HTTP {res.status}"
        try:
            data = json.loads(res.text)
        except ValueError:
            return "respuesta que no es JSON"
        token = data.get("idToken") if isinstance(data, dict) else None
        if not isinstance(token, str) or not looks_like_jwt(token):
            return "la respuesta no trajo un token de usuario"
        self.redactor.add(token)
        refresh = data.get("refreshToken")
        self.redactor.add(refresh if isinstance(refresh, str) else None)
        payload_tok = jwt_payload(token) or {}
        uid = data.get("localId") or payload_tok.get("user_id") or payload_tok.get("sub")
        if not isinstance(uid, str) or not SEGMENT_RE.match(uid):
            return "no se pudo leer el id del usuario"
        ident.token, ident.uid = token, uid
        self.redactor.add(uid)
        return None

    # --- lecturas ---------------------------------------------------------------------------------------
    def headers(self, ident: Identity) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if ident.token:
            if not looks_like_jwt(ident.token):  # nunca "owner" ni nada que el emulador tome como admin
                raise ScopeError("El token de un usuario de prueba no es un JWT.")
            headers["Authorization"] = f"Bearer {ident.token}"
        return headers

    def concrete(self, template: str, ident: Identity) -> str | None:
        """La plantilla con el uid de ``ident`` en lugar de ``{uid}``."""
        if UID not in template:
            return template
        return template.replace(UID, ident.uid) if ident.uid else None

    def _get(self, path: str, shown: str, ident: Identity, query: str = "") -> FetchResult | None:
        if self.budget_exhausted:
            return None
        parts = path.split("/")
        if not all(SEGMENT_RE.match(p) for p in parts):  # también deja afuera ':' (runQuery, batchGet...)
            return None
        url_path = self.config.docs_prefix + "/".join(quote(p, safe="") for p in parts)
        try:
            return self.client.get(url_path + (f"?{query}" if query else ""), headers=self.headers(ident),
                                   shown=self.config.docs_prefix + shown)
        except BudgetExceeded:
            self.budget_exhausted = True
            return None
        except ScopeError:
            return None

    def read(self, template: str, ident: Identity, *, path_owner: Identity | None = None,
             page_token: str | None = None, shown: str | None = None) -> DocsRead:
        """Lista una colección (o lee un documento) de ``template`` como ``ident``.

        ``path_owner``: de quién es el uid que reemplaza a ``{uid}`` (por defecto, ``ident``).
        """
        owner = path_owner or ident
        path = self.concrete(template, owner)
        if path is None:
            return DocsRead(None, error="sin uid")
        key = (path, ident.key, page_token)
        if key in self._cache:
            return self._cache[key]
        is_doc = path.count("/") % 2 == 1
        query = "" if is_doc else f"pageSize={PAGE_SIZE}" + (f"&pageToken={quote(page_token, safe='')}"
                                                              if page_token else "")
        res = self._get(path, display_path(shown or template), ident, query)
        if res is None:
            read = DocsRead(None, error="tope de pedidos" if self.budget_exhausted else "sin respuesta")
        elif res.error:
            read = DocsRead(None, error="no se pudo conectar")
        else:
            rows, token = None, None
            if res.status == 200:
                try:
                    data = json.loads(res.text)
                except ValueError:
                    data = None
                if isinstance(data, dict) and is_doc:
                    row = decode_doc(data)
                    rows = [row] if row is not None else None
                elif isinstance(data, dict):
                    docs = data.get("documents")
                    docs = docs if isinstance(docs, list) else []
                    rows = [r for r in (decode_doc(d) for d in docs) if r is not None]
                    nxt = data.get("nextPageToken")
                    token = nxt if isinstance(nxt, str) and nxt else None
            read = DocsRead(res.status, rows, next_token=token)
            # Segunda barrera: el log ya muestra la plantilla. Se registran los ids de las rutas de los documentos
            # de A y B (los únicos que se vuelven a pedir), no los de terceros: serían miles de valores.
            for row in read.rows or []:
                if any(u.owns(row) for u in self.users.values()):
                    for seg in id_segments("/".join(row.get(PATH_FIELD) or [])):
                        self.redactor.add(seg)
        self._cache[key] = read
        return read

    def read_all(self, template: str, ident: Identity, *, path_owner: Identity | None = None,
                 max_pages: int = 3, reserve: int = 0) -> DocsRead:
        """Como ``read``, pero sigue ``nextPageToken`` hasta ``max_pages`` páginas si quedan pedidos."""
        first = self.read(template, ident, path_owner=path_owner)
        if not first.ok or not first.truncated:
            return first
        rows = list(first.rows or [])
        token = first.next_token
        pages = 1
        while token and pages < max_pages and self.remaining > reserve:
            nxt = self.read(template, ident, path_owner=path_owner, page_token=token)
            if not nxt.ok:
                break
            rows += nxt.rows or []
            token = nxt.next_token
            pages += 1
        return DocsRead(first.status, rows, next_token=token)


# --- descubrimiento ------------------------------------------------------------------------------------

# collection(db, "x") y doc(db, "x", ...) sin minificar, y el .collection("x") de la API compat.
_COLLECTION_RE = re.compile(
    r"""(?:\bcollection|\bdoc)\(\s*[A-Za-z_$][\w$]*\s*,\s*(["'`])([A-Za-z0-9_-]{1,64})\1"""
    r"""|\.collection\(\s*(["'`])([A-Za-z0-9_-]{1,64})\3\s*\)"""
)
_RTDB_RE = re.compile(r"firebaseio\.com|-default-rtdb")
_STORAGE_RE = re.compile(r"firebasestorage\.app|firebasestorage\.googleapis\.com|\.appspot\.com")


def collections_in_code(texts: Iterable[str]) -> list[str]:
    found: list[str] = []
    for text in texts:
        for m in _COLLECTION_RE.finditer(text):
            name = m.group(2) or m.group(4)
            if name and name not in found:
                found.append(name)
    return found


def other_services_in_code(texts: Iterable[str]) -> list[str]:
    joined = [t for t in texts]
    services = []
    if any(_RTDB_RE.search(t) for t in joined):
        services.append("Realtime Database")
    if any(_STORAGE_RE.search(t) for t in joined):
        services.append("Storage")
    return services
