"""Proxy de salida para las herramientas externas de la Fase 2 (ZAP, Nuclei).

Las herramientas corren en Docker, en una red interna sin salida: no tiene ruta por defecto, así
que no llega ni a internet ni al host. Su única salida es un reenviador TCP sin lógica que apunta a
este proxy. El proxy corre dentro del proceso de vibescan, en 127.0.0.1, y decide todo:

- **Alcance:** solo pedidos al host, esquema y puerto del objetivo (``Target.in_scope``). Se
  conecta a una dirección que sale del ``Target``, nunca del header Host ni de lo que mande el
  cliente, y reescribe el Host.
- **https:** con un objetivo https, el único CONNECT aceptado es al host y puerto del objetivo. El
  proxy termina ese TLS con un certificado propio, efímero y autofirmado (las herramientas no lo
  validan), y cada pedido de adentro del túnel pasa por el mismo control. Hacia el objetivo, el
  certificado se valida, salvo en el lab (``localhost``), donde suele ser autofirmado.
- **Métodos:** los que permita el nivel. ``BASELINE`` admite GET y HEAD; ``ATAQUE`` admite además
  los que escriben, y solo se usa en el lab.
- **Rechazos fijos:** cualquier otro CONNECT, upgrades (websockets) y cuerpos chunked. Ante la
  duda, se rechaza.
- **Ritmo y tope propios:** espera con un ``RateLimiter``. Al llegar al tope rechaza con 429 y
  marca ``budget_exceeded``, para que el que corre el contenedor lo corte. Esos 429 son pedidos en
  alcance: se cuentan aparte (``capped``), no como rechazos, y no cortan la herramienta.
- **Log:** cada pedido, permitido o rechazado, va al ``RequestLog`` del escaneo, sin query string.
  De los 429 del tope va solo el primero, más un total al cerrar.
"""
from __future__ import annotations

import http.client
import ipaddress
import os
import re
import socket
import socketserver
import ssl
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from .http_client import RateLimiter, RequestLog, ScopeError
from .target import Target, display_url, forbidden_header, mask_path_tokens

BASELINE = frozenset({"GET", "HEAD"})
ATAQUE = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})

# Headers de un solo salto: no se reenvían en ninguna dirección.
HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
    "te", "trailer", "transfer-encoding", "upgrade",
    "content-length",  # el proxy lo regenera con el largo real del cuerpo
})
# Headers con los que un backend atiende otro método que el del pedido. Pasan solo si piden un método
# que el nivel ya permite: en baseline, un GET con "X-HTTP-Method-Override: DELETE" escribiría.
METHOD_OVERRIDE_HEADERS = frozenset({
    "x-http-method-override", "x-http-method", "x-method-override", "x-original-method",
})
# PATH_OVERRIDE_HEADERS (de target.py, compartido con ScopedClient): headers con los que un backend (IIS,
# algunos frameworks y proxies inversos) atiende otra ruta que la del pedido. El proxy no puede revisar el
# alcance de esa ruta, así que no pasan nunca, en ningún nivel: "GET /index.php" con
# "X-Original-URL: /setup.php" saltearía las rutas excluidas.
_REQUEST_TARGET_RE = re.compile(r"[\x21-\x7e]{1,8000}")  # ASCII imprimible, sin espacios
_CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,10}")
# Más rechazos que esto (o que el tope, si es mayor) y la herramienta se corta: no está respetando el alcance.
MAX_REJECTED = 1000
STOP_WAIT = 3.0  # segundos que stop() espera a los pedidos en curso


@dataclass(frozen=True)
class ProxyPolicy:
    methods: frozenset[str]
    rps: float
    max_requests: int
    timeout: float = 15.0
    max_request_body: int = 1_000_000
    # Límite de rutas dentro del host (los dos vacíos: todas). ``paths`` son carpetas: "/a/b/" deja
    # pasar /a/b y lo que cuelga de /a/b/. ``exact`` son rutas sueltas (la de inicio del spider). Solo
    # achica el alcance: sirve para medir una muestra (una carpeta de casos).
    paths: tuple[str, ...] = ()
    exact: tuple[str, ...] = ()

    def path_allowed(self, path: str) -> bool:
        if not self.paths and not self.exact:
            return True
        decoded = unquote(path or "/")
        # Tomcat y Spring sacan los ";params" de cada tramo antes de resolver "..": "/a/..;/b" es "/b".
        segs = [seg.split(";", 1)[0] for seg in decoded.split("/")]
        if any(seg in ("..", ".") for seg in segs) or "\\" in decoded or ";" in decoded:
            return False  # que una ruta con .. (o con ;params, que nadie del alcance necesita) no salga
        if decoded in self.exact:
            return True
        return any(decoded == p.rstrip("/") or decoded.startswith(p.rstrip("/") + "/")
                   for p in self.paths if p.rstrip("/"))


class ScopedProxy:
    """Proxy HTTP de reenvío limitado a un objetivo. Se usa como context manager."""

    def __init__(self, target: Target, policy: ProxyPolicy, log: RequestLog, tool: str):
        if target.scheme not in ("http", "https"):
            raise ScopeError(f"Esquema no soportado: {target.scheme!r}.")
        if not policy.methods or not policy.methods <= ATAQUE:
            raise ValueError("Métodos de la política inválidos.")
        self.target = target
        self.policy = policy
        self.log = log
        self.tool = tool
        self.limiter = RateLimiter(policy.rps)
        self.count = 0  # pedidos reenviados al objetivo
        self.blocked = 0  # pedidos rechazados por el proxy (alcance, ruta, método, malformados)
        # Pedidos en alcance que llegaron después del tope (429). No son rechazos: no cuentan para
        # ``flooded``, porque el full scan espera al tope de tiempo para dejar su reporte.
        self.capped = 0
        self.budget_exceeded = threading.Event()
        # Más de MAX_REJECTED rechazos: la herramienta insiste fuera de alcance. Desde ahí no pasa nada
        # más y el runner la corta aunque espere al tope de tiempo de la herramienta.
        self.flooded = threading.Event()
        self.stopping = threading.Event()  # después de stop(), nada más sale al objetivo
        self._conns: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.tls_server: ssl.SSLContext | None = _server_tls(target.host) if target.scheme == "https" else None

    # --- ciclo de vida ------------------------------------------------------
    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("El proxy no está corriendo.")
        return self._server.server_address[1]

    def start(self) -> int:
        server = _Server(("127.0.0.1", 0), _Handler)
        # Hilos daemon: stop() espera a los pedidos en curso con un plazo, así que un cliente lento no
        # puede dejarlo colgado. Después de stop() nada sale al objetivo (``stopping``).
        server.daemon_threads = True
        server.block_on_close = False
        server.proxy = self  # type: ignore[attr-defined]
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                                        name=f"proxy-{self.tool}", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        """Corta todo: lo que esperaba turno no sale y las conexiones abiertas se cierran.

        Espera hasta ``STOP_WAIT`` segundos a que terminen los pedidos en curso, para que el log
        quede completo, y después vuelve igual.
        """
        if self._server is None:
            return
        self.stopping.set()
        self._server.shutdown()
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        deadline = time.monotonic() + STOP_WAIT
        while time.monotonic() < deadline:
            with self._lock:
                if not self._conns:
                    break
            time.sleep(0.05)
        self._server.server_close()
        self._server = None
        if self.capped > 1:
            self.log.record(method="-", url="[varios]", status=None, note=f"proxy:{self.tool}",
                            error=f"tope: {self.capped} pedidos en alcance rechazados con 429 después del tope de "
                                  f"{self.policy.max_requests}; se logueó solo el primero")

    def _track(self, conn: socket.socket, add: bool) -> None:
        with self._lock:
            (self._conns.add if add else self._conns.discard)(conn)
        if add and self.stopping.is_set():
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def __enter__(self) -> "ScopedProxy":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    # --- decisiones -----------------------------------------------------------
    def _take_slot(self) -> bool:
        """Reserva un lugar en el tope. False (y avisa) si ya se alcanzó."""
        with self._lock:
            if self.flooded.is_set():
                return False
            if self.count >= self.policy.max_requests:
                self.budget_exceeded.set()
                return False
            self.count += 1
            return True

    def _release_slot(self) -> None:
        with self._lock:
            self.count -= 1

    def _record_capped(self, method: str, shown: str) -> None:
        """Un 429 del tope: se loguea solo el primero (el total va al log en stop())."""
        with self._lock:
            self.capped += 1
            n = self.capped
        if n == 1:
            self.log.record(method=method, url=shown, status=None, note=f"proxy:{self.tool}",
                            error=f"tope: se alcanzó el tope de {self.policy.max_requests} pedidos; los siguientes "
                                  "429 no se loguean uno por uno")

    def _record_blocked(self, method: str, shown: str, reason: str) -> None:
        limit = max(MAX_REJECTED, self.policy.max_requests)
        with self._lock:
            self.blocked += 1
            n = self.blocked
        if n > limit:
            # Una herramienta que insiste fuera de alcance se corta, y el log no se llena sin límite.
            self.flooded.set()
            self.budget_exceeded.set()
            if n == limit + 1:
                self.log.record(method="-", url="[varios]", status=None, note=f"proxy:{self.tool}",
                                error=f"bloqueado: más de {limit} rechazos; se corta la herramienta y no se "
                                      "loguean los siguientes")
            return
        self.log.record(method=method, url=shown, status=None, note=f"proxy:{self.tool}", error=f"bloqueado: {reason}")


class _Server(ThreadingHTTPServer):
    # La cola de conexiones por defecto de socketserver es 5. Nuclei abre muchas a la vez (plantillas y payloads
    # en paralelo, una conexión por pedido) y, con la cola llena, la conexión se rechaza: el relay (socat) ya
    # había aceptado la de la herramienta y la cierra, la herramienta ve un EOF y el pedido se pierde sin pasar
    # por el log. Medido en una corrida de DVWA: 189 de unos 2600 pedidos de Nuclei.
    request_queue_size = 256

    def handle_error(self, request, client_address) -> None:
        # Un error de una conexión (cliente que corta, timeout, socket cerrado por stop()) va al log del
        # escaneo con su tipo, no a stderr con un traceback.
        import sys

        exc = sys.exc_info()[1]
        proxy = getattr(self, "proxy", None)
        if proxy is not None and not isinstance(exc, (ConnectionError, TimeoutError)):
            proxy.log.record(method="-", url="[conexión]", status=None, note=f"proxy:{proxy.tool}",
                             error=f"error del proxy: {type(exc).__name__}")


def _server_tls(host: str) -> ssl.SSLContext:
    """Contexto TLS de servidor con un certificado autofirmado para ``host``, generado en memoria.

    La clave vive solo en este proceso: se escribe a un archivo temporal para cargarla (``ssl`` no
    acepta otra cosa) y se borra enseguida.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vibescan proxy")])
    try:
        alt: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        alt = x509.DNSName(host)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([alt]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        ctx.load_cert_chain(path)
    finally:
        os.unlink(path)
    return ctx


def _upstream_tls(target: Target) -> ssl.SSLContext:
    """TLS hacia el objetivo: se valida, salvo en el lab (localhost), donde suele ser autofirmado."""
    if target.is_local:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def _shown(raw: str, method: str) -> str:
    """Lo que va al log de un pedido rechazado, siempre sin query.

    El destino de un CONNECT (``host:puerto``) sí se loguea: muestra a quién intentó llegar la
    herramienta por su cuenta (por ejemplo, ZAP buscando actualizaciones).
    """
    if "://" in raw:
        return mask_path_tokens(display_url(raw))
    if method == "CONNECT":
        return "connect://" + raw.split("?", 1)[0].split("/", 1)[0][:255]
    return "[sin URL absoluta]"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "vibescan-proxy"
    sys_version = ""
    timeout = 15  # segundos sin actividad antes de cortar una conexión del cliente

    def log_message(self, format, *args) -> None:  # noqa: A002 - firma de la clase base
        pass  # todo va al RequestLog del escaneo, nada a stderr

    def __getattr__(self, name: str):
        # Cualquier método HTTP pasa por el mismo control (incluidos los raros, para loguearlos).
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    _tunnel = False  # True después de un CONNECT aceptado: los pedidos vienen por TLS

    @property
    def proxy(self) -> ScopedProxy:
        return self.server.proxy  # type: ignore[attr-defined]

    def setup(self) -> None:
        super().setup()
        self.proxy._track(self.connection, True)

    def send_error(self, code, message=None, explain=None) -> None:
        # Pedidos malformados que la clase base rechaza antes del handler (versión, línea o headers inválidos).
        self.proxy._record_blocked(self.command or "?", "[pedido malformado]", f"HTTP {code}")
        super().send_error(code, message, explain)

    def finish(self) -> None:
        self.proxy._track(self.connection, False)
        super().finish()
        if self._tunnel:
            try:
                self.connection.close()  # el socket TLS: el original quedó separado al envolverlo
            except OSError:
                pass

    def _connect(self) -> None:
        """CONNECT: solo al host y puerto de un objetivo https. Después, un pedido por túnel."""
        proxy = self.proxy
        target = proxy.target
        if self._tunnel:
            return self._refuse(405, "CONNECT dentro de un túnel")
        if proxy.tls_server is None:
            return self._refuse(405, "CONNECT no está permitido con un objetivo http")
        host, _, port = self.path.rpartition(":")
        host = host.strip("[]").lower().rstrip(".")
        if host != target.host or not port.isdigit() or int(port) != target.effective_port:
            return self._refuse(403, "CONNECT fuera del alcance")
        self.send_response_only(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        try:
            tls = proxy.tls_server.wrap_socket(self.connection, server_side=True)
        except (ssl.SSLError, OSError):
            self.close_connection = True
            return
        self._tunnel = True
        self.proxy._track(self.connection, False)
        self.proxy._track(tls, True)
        self.connection = tls
        self.rfile = tls.makefile("rb", self.rbufsize)
        self.wfile = socketserver._SocketWriter(tls)
        self.close_connection = False
        self.handle_one_request()  # un pedido por túnel; la herramienta abre otro para el siguiente
        self.close_connection = True

    def _url(self) -> str:
        """URL del pedido. Dentro de un túnel la ruta llega sola: se completa con el objetivo."""
        if self._tunnel and self.path.startswith("/"):
            return f"https://{self.proxy.target.netloc}{self.path}"
        return self.path

    def _refuse(self, code: int, reason: str, tope: bool = False) -> None:
        shown = _shown(self._url(), self.command.upper())
        if tope:
            self.proxy._record_capped(self.command, shown)
        else:
            self.proxy._record_blocked(self.command, shown, reason)
        body = f"vibescan: {reason}\n".encode("utf-8")
        self.close_connection = True
        self.send_response_only(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._drain()

    def _drain(self) -> None:
        """Descarta el cuerpo que el cliente siga mandando, para que cerrar no corte la respuesta.

        Si se cierra con datos sin leer, el sistema manda un RST y el cliente puede perder el rechazo.
        """
        if not (self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding")):
            return
        try:
            self.wfile.flush()
            self.connection.settimeout(0.2)
            remaining = 2_000_000
            deadline = time.monotonic() + 2.0
            while remaining > 0 and time.monotonic() < deadline:
                data = self.connection.recv(65536)
                if not data:
                    break
                remaining -= len(data)
        except OSError:
            pass

    def _handle(self) -> None:
        proxy = self.proxy
        method = self.command.upper()
        if method == "CONNECT":
            return self._connect()
        if not _REQUEST_TARGET_RE.fullmatch(self.path):
            return self._refuse(400, "destino del pedido con caracteres no permitidos")
        url = self._url()
        parts = urlsplit(url)
        if parts.scheme.lower() != ("https" if self._tunnel else "http") or not parts.netloc:
            return self._refuse(400, "solo pedidos de proxy con URL absoluta (o rutas dentro del túnel)")
        if not proxy.target.in_scope(url):
            return self._refuse(403, "fuera del alcance")
        if not proxy.policy.path_allowed(parts.path):
            return self._refuse(403, "fuera de las rutas permitidas (alcance o rutas excluidas)")
        if method not in proxy.policy.methods:
            return self._refuse(405, f"el método {method} no está permitido en este nivel")
        if any("\r" in v or "\n" in v for v in self.headers.values()):
            # Línea plegada (obs-fold): un backend laxo podría leer la continuación como otro header.
            return self._refuse(400, "headers en más de una línea no permitidos")
        if self.headers.get("Upgrade"):
            return self._refuse(403, "upgrades (websockets) no permitidos")
        if self.headers.get_all("Transfer-Encoding"):
            return self._refuse(411, "Transfer-Encoding no permitido (cuerpos chunked)")
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) > 1 or (lengths and not _CONTENT_LENGTH_RE.fullmatch(lengths[0].strip())):
            return self._refuse(400, "Content-Length inválido o repetido")
        length = int(lengths[0]) if lengths else 0
        if length and method in ("GET", "HEAD"):
            return self._refuse(400, f"{method} con cuerpo no permitido")
        if length > proxy.policy.max_request_body:
            return self._refuse(413, "cuerpo demasiado grande")
        body = self.rfile.read(length) if length else None
        if proxy.stopping.is_set():
            return self._refuse(503, "el escaneo ya terminó")
        if not proxy._take_slot():
            if proxy.flooded.is_set():  # ya cortada por rechazos sin fin: sigue contando como rechazo
                return self._refuse(429, "la herramienta insistió fuera de alcance y se cortó")
            return self._refuse(429, f"se alcanzó el tope de {proxy.policy.max_requests} pedidos", tope=True)
        if not proxy.limiter.wait(cancel=proxy.stopping) or proxy.stopping.is_set():
            # Se cortó mientras esperaba turno: no sale.
            proxy._release_slot()
            return self._refuse(503, "el escaneo ya terminó")
        self._forward(method, url, parts, body)

    def _forward(self, method: str, url: str, parts, body: bytes | None) -> None:
        proxy = self.proxy
        target = proxy.target
        started = time.monotonic()
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        sent = 0
        status = None
        error = None
        self.close_connection = True
        # La dirección sale del Target. "localhost" va directo a 127.0.0.1: las apps del lab se publican ahí,
        # y probar ::1 primero cuesta ~2 s por pedido en Windows. El Host sigue siendo el del objetivo.
        upstream = "127.0.0.1" if target.host == "localhost" else target.host
        if target.scheme == "https":
            conn = http.client.HTTPSConnection(upstream, target.effective_port, timeout=proxy.policy.timeout,
                                               context=_upstream_tls(target))
        else:
            conn = http.client.HTTPConnection(upstream, target.effective_port, timeout=proxy.policy.timeout)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", target.netloc)
            for name, value in self.headers.items():
                low = name.lower()
                # Con "_" no pasa ninguno, como en nginx por defecto: CGI, PHP y WSGI leen
                # "X_Original_URL" igual que "X-Original-URL".
                if low in HOP_BY_HOP or forbidden_header(low):
                    continue
                if low in METHOD_OVERRIDE_HEADERS and value.strip().upper() not in proxy.policy.methods:
                    continue
                conn.putheader(name, value)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.putheader("Connection", "close")
            conn.endheaders(body)
            resp = conn.getresponse()
        except (OSError, ValueError, http.client.HTTPException) as exc:
            error = f"{type(exc).__name__}"
            proxy.log.record(method=method, url=mask_path_tokens(display_url(url)), status=None, note=f"proxy:{proxy.tool}",
                             ms=int((time.monotonic() - started) * 1000), error=error)
            conn.close()
            try:
                self.send_response_only(502)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
            except OSError:
                pass
            return
        status = resp.status
        try:
            # Sin seguir redirecciones: el 3xx vuelve a la herramienta y su próximo pedido pasa por el mismo control.
            self.send_response_only(resp.status, resp.reason)
            for name, value in resp.getheaders():
                if name.lower() in HOP_BY_HOP:
                    continue
                self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                while chunk := resp.read(65536):
                    self.wfile.write(chunk)
                    sent += len(chunk)
        except (OSError, http.client.HTTPException) as exc:
            error = f"{type(exc).__name__}"
        finally:
            conn.close()
        proxy.log.record(method=method, url=mask_path_tokens(display_url(url)), status=status, bytes=sent,
                         ms=int((time.monotonic() - started) * 1000), note=f"proxy:{proxy.tool}", error=error)
