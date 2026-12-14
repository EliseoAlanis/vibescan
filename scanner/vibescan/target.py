"""Parseo y validación del objetivo: un único host (con puerto opcional)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# Coincidencia EXACTA sobre el hostname parseado. "localhost.evil.test" no es local.
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_PORTS = {"http": 80, "https": 443}
# Headers que cambian la ruta que atiende el backend (IIS, Symfony, algunos proxies). No salen nunca: ni por el
# proxy de las herramientas ni por el ScopedClient. "Host" y los nombres con "_" (que algunos servidores leen
# como "-") tampoco: ver ``forbidden_header``.
PATH_OVERRIDE_HEADERS = frozenset({"x-original-url", "x-rewrite-url", "x-override-url"})


def forbidden_header(name: str) -> bool:
    """True si un header puede cambiar el vhost o la ruta del pedido: sacaría el pedido del alcance."""
    low = name.strip().lower()
    return low == "host" or low in PATH_OVERRIDE_HEADERS or "_" in low

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOSTNAME_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
# Un nombre cuyo último tramo es un número ("127.1", "2130706433", "0x7f.1") no es un dominio: ningún TLD
# es numérico y hay resolvers (glibc) que lo leen como una IPv4 abreviada.
_NUMERIC_LABEL_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")


class TargetError(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    host: str
    scheme: str
    port: int | None = None

    @property
    def is_local(self) -> bool:
        return self.host in LOCAL_HOSTS

    @property
    def effective_port(self) -> int:
        return self.port if self.port is not None else DEFAULT_PORTS[self.scheme]

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.port is None or self.port == DEFAULT_PORTS[self.scheme]:
            return host
        return f"{host}:{self.port}"

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.netloc}"

    def in_scope(self, url: str) -> bool:
        """True solo si la URL apunta exactamente a este host, esquema y puerto."""
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return False
        if parts.scheme not in DEFAULT_PORTS or parts.username or parts.password:
            return False
        host = (parts.hostname or "").rstrip(".")
        if host != self.host or parts.scheme != self.scheme:
            return False
        eff = port if port is not None else DEFAULT_PORTS[parts.scheme]
        return eff == self.effective_port


def display_url(url: str) -> str:
    """URL segura para mostrar o loguear.

    Oculta el query string (suele llevar claves: ``?key=AIza...``), el usuario/contraseña,
    el fragmento y el contenido de URIs ``data:``. Se usa en todo log y reporte.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[url inválida]"
    if parts.scheme and parts.scheme not in DEFAULT_PORTS:
        return f"{parts.scheme}:[contenido oculto]"
    netloc = parts.netloc.rsplit("@", 1)[-1]
    path = _PATH_PARAMS_RE.sub(";[oculto]", parts.path)  # ;jsessionid=... (Java reescribe URLs con la sesión)
    shown = f"{parts.scheme}://{netloc}{path}" if parts.scheme else f"{netloc}{path}"
    return shown + ("?[query oculta]" if parts.query else "")


_PATH_PARAMS_RE = re.compile(r";[^/]*")
_FILE_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,5}$")
# Partes de un nombre: sigla seguida de palabra (SQL|Injection), palabra, sigla, número, separador.
# Sin cuantificadores anidados: findall es lineal en la práctica.
_PART_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+|[-_.]")


def _looks_like_name(seg: str) -> bool:
    """ErrorBasedSQLInjectionVulnerability o user-settings-2024: un nombre, no un token.

    Se parte en palabras y cada una tiene que ser razonable: letras de 2 a 20, números de hasta 4
    cifras, y a lo sumo un número pegado a letras (Http3xx). Una tira aleatoria (base64, base32, solo
    dígitos, solo minúsculas) casi nunca cumple todo eso.
    """
    if len(seg) > 200:
        return False
    parts = _PART_RE.findall(seg)
    if "".join(parts) != seg:
        return False
    glued = 0
    for i, part in enumerate(parts):
        if part in "-_.":
            continue
        if part.isdigit():
            if len(part) > 4:
                return False
            before = parts[i - 1] if i else "-"
            after = parts[i + 1] if i + 1 < len(parts) else "-"
            if before not in "-_." and after not in "-_.":
                glued += 1
        elif not 2 <= len(part) <= 20:
            return False
    return glued <= 1



def mask_path_tokens(shown: str) -> str:
    """Tapa los tramos de ruta que parecen tokens (reset de contraseña, links mágicos, ids firmados).

    Para la salida de las herramientas y el log de su proxy, que piden rutas que nadie enlaza. Se tapa
    todo tramo de 24 caracteres o más, salvo un archivo (termina en extensión) o un nombre hecho de
    palabras (_looks_like_name). Los tramos cortos (BenchmarkTest00012) quedan como están.
    """
    def one(seg: str) -> str:
        if _FILE_EXT_RE.search(seg) or len(seg) < 24 or _looks_like_name(seg):
            return seg
        return f"[token oculto, {len(seg)} caracteres]"

    head, sep, rest = shown.partition("://")
    if not sep:
        return "/".join(one(seg) for seg in shown.split("/"))
    netloc, slash, path = rest.partition("/")
    query = ""
    if "?" in path:
        path, query = path.split("?", 1)
        query = "?" + query
    return f"{head}://{netloc}{slash}" + "/".join(one(seg) for seg in path.split("/")) + query


def _is_valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if _NUMERIC_LABEL_RE.fullmatch(host.rsplit(".", 1)[-1]):
        return False
    return len(host) <= 253 and bool(_HOSTNAME_RE.match(host))


def parse_target(raw: str, scheme: str | None = None) -> Target:
    """Convierte lo que escribe el usuario ("miapp.com", "localhost:8000") en un Target.

    Rechaza rutas, usuarios, parámetros y fragmentos: el alcance es un host, no una URL.
    """
    text = (raw or "").strip()
    given = None
    if "://" in text:
        given, text = text.split("://", 1)
        given = given.lower()
        if given not in DEFAULT_PORTS:
            raise TargetError(f"Esquema no soportado: {given!r} (solo http/https).")
    text = text.rstrip("/")
    if not text or any(c in text for c in "/?#@\\ \t"):
        raise TargetError(
            "Indicá solo el dominio (por ejemplo: miapp.com o localhost:8000), "
            "sin rutas, usuarios ni parámetros."
        )
    if text.count(":") > 1 and not text.startswith("["):
        text = f"[{text}]"  # IPv6 sin corchetes, ej. ::1
    try:
        parts = urlsplit("//" + text)
        port = parts.port
    except ValueError as exc:
        raise TargetError(f"Puerto o dirección inválida en {raw!r}.") from exc
    host = (parts.hostname or "").rstrip(".")
    if not host or not _is_valid_host(host):
        raise TargetError(f"Dominio inválido: {raw!r}.")
    final_scheme = (scheme or given or ("http" if host in LOCAL_HOSTS else "https")).lower()
    if final_scheme not in DEFAULT_PORTS:
        raise TargetError(f"Esquema no soportado: {final_scheme!r}.")
    if port == DEFAULT_PORTS[final_scheme]:
        port = None
    return Target(host=host, scheme=final_scheme, port=port)
