"""Acceso a la red del escáner: limitador de ritmo, log de pedidos y cliente con alcance.

Toda conexión que hace el escáner (handshake TLS y GETs) pasa por ``Transport``:
respeta el límite de pedidos por segundo, el tope de pedidos totales y queda registrada
en el log JSONL.

Los módulos de chequeo NUNCA reciben el Transport: reciben un ``ScopedClient``, que solo
permite GET al host objetivo (mismo esquema y puerto).

La única excepción a "solo GET" es el login de los usuarios de prueba de la Fase 3
(``Transport._post_login``): un POST a una ruta de login fija (``LOGIN_ENDPOINTS``). No existe
ningún otro método para mandar POST, PATCH, PUT o DELETE.
"""
from __future__ import annotations

import http.cookiejar
import json
import math
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlsplit

import requests
from requests.structures import CaseInsensitiveDict

from . import __version__
from .target import LOCAL_HOSTS, Target, display_url, forbidden_header

USER_AGENT = f"vibescan/{__version__} (escaner pasivo de seguridad)"
REDIRECT_CODES = {301, 302, 303, 307, 308}

# Únicos POST permitidos: el login con email y contraseña de los usuarios de prueba (Fase 3).
# (ruta, query) exactos:
# - Supabase Auth (GoTrue): POST /auth/v1/token?grant_type=password.
# - Emulador de Firebase Auth: POST /identitytoolkit.googleapis.com/v1/accounts:signInWithPassword, sin query
#   (la API key va en el header X-Goog-Api-Key). accounts:signUp, :update o :delete no entran.
LOGIN_ENDPOINTS = frozenset({
    ("/auth/v1/token", "grant_type=password"),
    ("/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", ""),
})
# El de Firebase, solo contra el emulador (en la nube el host es de Google y compartido por todos los proyectos).
LOCAL_ONLY_LOGINS = frozenset({"/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword"})
LOGIN_MAX_BYTES = 200_000


class ScopeError(Exception):
    """Se intentó pedir algo fuera del host objetivo."""


class BudgetExceeded(Exception):
    """Se alcanzó el tope de pedidos del escaneo."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


_QUERY_RE = re.compile(r"\?\S*")


def _safe_error(exc: Exception, url: str, shown: str | None = None) -> str:
    """Texto de un error de red sin el query string (urllib3 repite path y query en el mensaje).

    ``shown``: path que reemplaza al real (Firebase: la plantilla). Se reemplaza antes de recortar el texto.
    """
    text = str(exc)
    parts = urlsplit(url)
    if parts.query:
        # urllib3 repite la URL como la mandó requests, que codifica { } " y lo que no es ASCII: no se busca la
        # query tal cual se armó, se corta desde el "?" hasta el primer espacio.
        text = _QUERY_RE.sub("?[query oculta]", text)
    if shown:
        text = text.replace(parts.path, shown)
    return f"{type(exc).__name__}: {text[:200]}"


class RateLimiter:
    def __init__(self, rps: float):
        if not math.isfinite(rps) or rps <= 0:  # nan pasaría "rps <= 0" y desactivaría el ritmo
            raise ValueError("rps debe ser un número mayor a 0")
        self.interval = 1.0 / rps
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self, cancel: threading.Event | None = None) -> bool:
        """Espera su turno. Reserva el turno con el lock y duerme afuera, para que otro hilo pueda
        cancelar la espera (``cancel``). Devuelve False si se canceló."""
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.interval
        delay = slot - time.monotonic()
        if delay <= 0:
            return not (cancel is not None and cancel.is_set())
        if cancel is None:
            time.sleep(delay)
            return True
        return not cancel.wait(delay)


class RequestLog:
    """Log JSONL de cada pedido hecho. El archivo se crea recién con el primer pedido.

    ``redactor`` (opcional) tapa valores secretos conocidos (contraseñas y tokens de los usuarios
    de prueba) en todo texto que se escribe: es una segunda barrera, porque ningún pedido los loguea.
    """

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        self.redactor: Callable[[str], str] | None = None
        self._lock = threading.Lock()

    def record(self, **fields) -> None:
        if self.redactor is not None:
            fields = {k: self.redactor(v) if isinstance(v, str) else v for k, v in fields.items()}
        entry = {"ts": _now_iso(), **fields}
        with self._lock:
            self.entries.append(entry)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


@dataclass
class FetchResult:
    url: str
    status: int | None = None
    headers: CaseInsensitiveDict = field(default_factory=CaseInsensitiveDict)
    set_cookies: list[str] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    error: str | None = None
    redirect_blocked: str | None = None  # destino fuera de alcance que NO se siguió
    redirect_chain: list[str] = field(default_factory=list)

    @property
    def shown_url(self) -> str:
        """URL para reportes/logs: sin query string (puede llevar claves)."""
        return display_url(self.url)

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass
class TlsInfo:
    version: str | None = None
    cipher: str | None = None
    cert: dict | None = None
    verify_error: str | None = None
    verify_code: int | None = None  # código de OpenSSL (10 = X509_V_ERR_CERT_HAS_EXPIRED)
    error: str | None = None


class Transport:
    def __init__(
        self,
        rps: float = 1.0,
        log: RequestLog | None = None,
        timeout: float = 10.0,
        max_requests: int = 60,
        max_bytes: int = 3_000_000,
    ):
        self.limiter = RateLimiter(rps)
        self.log = log or RequestLog()
        self.timeout = timeout
        self.max_requests = max_requests
        self.max_bytes = max_bytes
        self.count = 0
        self._session = requests.Session()
        self._session.trust_env = False  # sin proxies/.netrc del entorno: comportamiento predecible
        self._session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
        # Sin header Origin a propósito: el chequeo CORS de Fase 1 es solo pasivo.

    def disable_cookies(self) -> None:
        """No guarda ni reenvía cookies (Fase 3: la sesión de un usuario no se le pasa a otro)."""
        self._session.cookies.clear()
        self._session.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))

    def _consume(self) -> None:
        if self.count >= self.max_requests:
            raise BudgetExceeded(f"Se alcanzó el tope de {self.max_requests} pedidos.")
        self.count += 1
        self.limiter.wait()

    # --- usado solo a través de ScopedClient -------------------------------
    def _fetch(self, url: str, max_bytes: int | None = None, headers: dict[str, str] | None = None,
               shown: str | None = None) -> FetchResult:
        # ``headers`` va por pedido, nunca en la sesión compartida (que también habla con el frontend).
        # No se loguean: pueden llevar el token de un usuario de prueba.
        # ``shown``: path que va al log en lugar del real (Firebase: la plantilla, sin uids ni ids en el path).
        self._consume()
        limit = max_bytes or self.max_bytes
        started = time.monotonic()
        parts = urlsplit(url)
        logged_url = f"{parts.scheme}://{parts.netloc}{shown}" if shown else display_url(url)
        try:
            resp = self._session.get(url, allow_redirects=False, stream=True, timeout=self.timeout, headers=headers)
        except requests.RequestException as exc:
            err = _safe_error(exc, url, shown)
            self.log.record(method="GET", url=logged_url, status=None, error=err)
            return FetchResult(url=url, error=err)
        try:
            chunks: list[bytes] = []
            total = 0
            truncated = False
            for chunk in resp.iter_content(65536):
                if total + len(chunk) > limit:
                    chunks.append(chunk[: limit - total])
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw_headers = getattr(resp.raw, "headers", None)
            cookies = list(raw_headers.getlist("Set-Cookie")) if hasattr(raw_headers, "getlist") else []
            result = FetchResult(
                url=url,
                status=resp.status_code,
                headers=CaseInsensitiveDict(resp.headers),
                set_cookies=cookies,
                body=b"".join(chunks),
                truncated=truncated,
            )
        except requests.RequestException as exc:
            result = FetchResult(url=url, status=resp.status_code, error=_safe_error(exc, url, shown))
        finally:
            resp.close()
        self.log.record(
            method="GET",
            url=logged_url,
            status=result.status,
            bytes=len(result.body),
            ms=int((time.monotonic() - started) * 1000),
            truncated=result.truncated or None,
            error=result.error,
        )
        return result

    def _post_login(self, url: str, payload: dict, headers: dict[str, str] | None = None) -> FetchResult:
        """El único POST del escáner: login de un usuario de prueba en una ruta fija.

        Rechaza cualquier otra ruta antes de consumir presupuesto o abrir una conexión. El cuerpo
        (email y contraseña) y la respuesta (tokens) nunca van al log.
        """
        parts = urlsplit(url)
        if (parts.path, parts.query) not in LOGIN_ENDPOINTS:
            raise ScopeError("Solo se permite el POST de login de los usuarios de prueba (ruta fija).")
        if parts.path in LOCAL_ONLY_LOGINS and (parts.hostname or "") not in LOCAL_HOSTS:
            raise ScopeError("El login de Firebase solo se permite contra el emulador local.")
        self._consume()
        started = time.monotonic()
        try:
            resp = self._session.post(url, json=payload, headers=headers, allow_redirects=False,
                                      stream=True, timeout=self.timeout)
        except requests.RequestException as exc:
            err = _safe_error(exc, url)
            self.log.record(method="POST", url=display_url(url), status=None, note="login de usuario de prueba", error=err)
            return FetchResult(url=url, error=err)
        try:
            body = resp.raw.read(LOGIN_MAX_BYTES + 1, decode_content=True) or b""
            result = FetchResult(url=url, status=resp.status_code, headers=CaseInsensitiveDict(resp.headers),
                                 body=body[:LOGIN_MAX_BYTES], truncated=len(body) > LOGIN_MAX_BYTES)
        except Exception as exc:  # noqa: BLE001 - un login roto se informa, no tumba el escaneo
            result = FetchResult(url=url, status=resp.status_code, error=f"{type(exc).__name__}")
        finally:
            resp.close()
        self.log.record(
            method="POST",
            url=display_url(url),
            status=result.status,
            ms=int((time.monotonic() - started) * 1000),
            note="login de usuario de prueba",
            error=result.error,
        )
        return result

    def _tls_handshake(self, host: str, port: int) -> TlsInfo:
        self._consume()
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    cipher = tls.cipher()
                    info = TlsInfo(version=tls.version(), cipher=cipher[0] if cipher else None, cert=tls.getpeercert())
        except ssl.SSLCertVerificationError as exc:
            info = TlsInfo(verify_error=exc.verify_message or str(exc), verify_code=exc.verify_code)
        except (ssl.SSLError, OSError) as exc:
            info = TlsInfo(error=f"{type(exc).__name__}: {exc}")
        self.log.record(
            method="TLS-HANDSHAKE",
            url=f"{host}:{port}",
            status=None,
            note=info.version or info.verify_error or info.error,
        )
        return info


def _check_headers(headers: dict[str, str] | None) -> None:
    """La misma regla que el proxy de las herramientas: Host, X-Original-URL y compañía cambian el vhost o la
    ruta que atiende el backend. Se rechaza antes de gastar presupuesto."""
    bad = [name for name in (headers or {}) if forbidden_header(name)]
    if bad:
        raise ScopeError(f"Header no permitido (cambia el host o la ruta del pedido): {', '.join(bad)}.")


def _merge_cookies(before: list[str], final: list[str]) -> list[str]:
    """Una cookie por nombre, la última que llegó: como el navegador. Si un 302 borra ``sid`` y la página
    final lo vuelve a crear con sus flags, cuenta la de la página final."""
    merged: dict[str, str] = {}
    for raw in [*before, *final]:
        name = raw.split(";", 1)[0].split("=", 1)[0].strip()
        merged.pop(name, None)
        merged[name] = raw
    return list(merged.values())


class ScopedClient:
    """Cliente HTTP de solo lectura (GET) limitado al host objetivo."""

    MAX_REDIRECTS = 5

    def __init__(self, target: Target, transport: Transport):
        self.target = target
        self._transport = transport

    def url_for(self, path_or_url: str) -> str:
        return urljoin(self.target.base_url + "/", path_or_url)

    def in_scope(self, url: str) -> bool:
        return self.target.in_scope(url)

    def get(self, path_or_url: str, headers: dict[str, str] | None = None, shown: str | None = None,
            follow_redirects: bool = True) -> FetchResult:
        """``follow_redirects=False``: devuelve el 3xx tal cual. Lo usa la Fase 3, que manda el token del
        usuario de prueba y solo puede pedir rutas de PostgREST: una redirección del mismo origen lo
        llevaría a otra ruta (una Edge Function, donde un GET puede escribir)."""
        url = self.url_for(path_or_url)
        if not self.in_scope(url):
            raise ScopeError(f"{display_url(url)} está fuera del alcance ({self.target.netloc}).")
        _check_headers(headers)
        if shown is not None or not follow_redirects:
            # Con un path para el log no se siguen redirecciones: el destino iría al log tal cual.
            return self._transport._fetch(url, headers=headers, shown=shown)
        chain: list[str] = []
        # Las cookies que crean las redirecciones del camino (un 302 que inicia la sesión, por ejemplo):
        # la sesión HTTP ya las manda en el pedido siguiente y la respuesta final no las repite.
        cookies: list[str] = []
        for _ in range(self.MAX_REDIRECTS + 1):
            res = self._transport._fetch(url, headers=headers) if headers else self._transport._fetch(url)
            location = res.headers.get("Location")
            if res.status in REDIRECT_CODES and location:
                nxt = urljoin(url, location)
                if not self.in_scope(nxt):
                    res.redirect_blocked = nxt
                    res.redirect_chain = chain
                    res.set_cookies = _merge_cookies(cookies, res.set_cookies)
                    return res
                chain.append(url)
                cookies += res.set_cookies
                url = nxt
                continue
            res.redirect_chain = chain
            res.set_cookies = _merge_cookies(cookies, res.set_cookies)
            return res
        res.set_cookies = _merge_cookies(cookies, res.set_cookies)
        res.redirect_chain = chain
        res.error = "Demasiadas redirecciones"
        return res

    def login(self, path: str, payload: dict, headers: dict[str, str] | None = None) -> FetchResult:
        """Login de un usuario de prueba (Fase 3). El Transport solo acepta las rutas de ``LOGIN_ENDPOINTS``."""
        url = self.url_for(path)
        if not self.in_scope(url):
            raise ScopeError(f"{display_url(url)} está fuera del alcance ({self.target.netloc}).")
        _check_headers(headers)
        return self._transport._post_login(url, payload, headers)

    def tls_handshake(self) -> TlsInfo:
        return self._transport._tls_handshake(self.target.host, self.target.effective_port)

    def remaining(self) -> int:
        """Pedidos que quedan en el presupuesto (el crawl reserva uno para el handshake TLS)."""
        return self._transport.max_requests - self._transport.count
