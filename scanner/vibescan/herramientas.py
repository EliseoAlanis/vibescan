"""Fase 2: correr ZAP y Nuclei en Docker sin otra salida que el proxy de vibescan.

Cada corrida arma su propia red interna de Docker (``--internal``: sin ruta por defecto, no llega a
internet ni al host). En ella corren la herramienta y un relay (``herramientas/relay.Dockerfile``)
que reenvía todo al ``ScopedProxy`` en 127.0.0.1. El proxy decide el alcance, los métodos, el ritmo,
el tope y el log. Ver ``herramientas/README.md``.

Las imágenes van fijadas por digest y no se bajan durante un escaneo: se preparan antes con
``py -m vibescan herramientas preparar``. La salida cruda de las herramientas (que trae secretos
completos) vive en un directorio temporal que se borra al terminar. Lo que llega a un ``Finding``
pasa antes por ``scrub``.
"""
from __future__ import annotations

import http.client
import re
import secrets as _secrets
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Protocol
from urllib.parse import unquote, urlencode, urljoin, urlsplit

from . import __version__
from .checks.secrets import find_secrets, looks_readable, mask_secret, shannon_entropy
from .http_client import RequestLog
from .proxy import ATAQUE, BASELINE, ProxyPolicy, ScopedProxy
from .target import Target, display_url, mask_path_tokens

if TYPE_CHECKING:
    from .pruebas import Redactor


def _new_redactor() -> "Redactor":
    from .pruebas import Redactor  # import local: pruebas no hace falta para la Fase 2 sin sesión

    return Redactor()

# Imágenes oficiales, fijadas por digest (2026-12-09).
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"  # 2.17.1
NUCLEI_IMAGE = "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"  # v3.11.1
RELAY_IMAGE = "vibescan-relay:2"  # 2: socat con backlog=256
# Plantillas de Nuclei: un release fijo, guardado en un volumen de Docker (no en el disco de
# Windows: el antivirus marca las plantillas porque describen exploits). Solo ``http/exposures``.
NUCLEI_TEMPLATES_TAG = "v10.5.4"
NUCLEI_TEMPLATES_VOLUME = f"vibescan-nuclei-plantillas-{NUCLEI_TEMPLATES_TAG}"
NUCLEI_TEMPLATES_URL = (f"https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/"
                        f"{NUCLEI_TEMPLATES_TAG}.tar.gz")
NUCLEI_TEMPLATES_SHA256 = "403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2"  # medido 2026-12-09
# Lo escribe el script de preparación como último paso: un volumen sin él (preparación cortada, o
# de antes del marcador) cuenta como faltante, y ``preparar`` lo rehace.
NUCLEI_TEMPLATES_MARKER = "/plantillas/.vibescan-ok"
ALPINE_IMAGE = "alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
RELAY_DOCKERFILE = Path(__file__).resolve().parent.parent / "herramientas" / "relay.Dockerfile"

# Sin espacios: ZAP parte sus opciones (-z) por espacios.
TOOL_USER_AGENT = f"vibescan/{__version__}-escaner-autorizado"

# Todo lo que crea vibescan en Docker lleva esta etiqueta, para poder barrerlo.
LABEL = "vibescan.herramienta"
# Carpetas de trabajo en el temporal (tienen la salida cruda, con secretos completos).
WORK_PREFIX = "vibescan-herramienta-"

# Después de llegar al tope, la herramienta recibe 429 en todo y tiene este margen para terminar
# y escribir su reporte. Si no termina, se corta.
GRACIA_TOPE = 120.0


class ToolError(Exception):
    """Docker o la herramienta no están disponibles o fallaron."""


@dataclass
class ToolRun:
    exit_code: int | None
    timed_out: bool = False
    budget_exceeded: bool = False
    outputs: dict[str, bytes] = field(default_factory=dict)


class ToolRunner(Protocol):
    def run(self, tool: str, image: str, args: list[str], proxy: ScopedProxy, *, out_dir: str,
            outputs: list[str], timeout: float, mounts: list[str] | None = None,
            inputs: dict[str, bytes] | None = None, grace: float | None = GRACIA_TOPE) -> ToolRun: ...


def _short_error(proc: subprocess.CompletedProcess) -> str:
    lines = (proc.stderr or proc.stdout or "").strip().splitlines()
    return lines[-1][:300] if lines else ""


class DockerRunner:
    """Corre una herramienta en una red interna efímera cuya única salida es el proxy."""

    def __init__(self, docker: str = "docker"):
        self.docker = docker
        self.leftovers: list[str] = []  # avisos de limpieza que falló

    def _docker(self, *args: str, check: bool = True, timeout: float = 120) -> subprocess.CompletedProcess:
        try:
            proc = subprocess.run([self.docker, *args], capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError as exc:
            raise ToolError("No se encontró Docker.") from exc
        except subprocess.TimeoutExpired as exc:
            raise ToolError(f"Docker no respondió a tiempo ({args[0]}).") from exc
        if check and proc.returncode != 0:
            raise ToolError(f"docker {args[0]} falló: {_short_error(proc)}")
        return proc

    def image_present(self, image: str) -> bool:
        return self._docker("image", "inspect", image, check=False).returncode == 0

    def run(self, tool: str, image: str, args: list[str], proxy: ScopedProxy, *, out_dir: str,
            outputs: list[str], timeout: float, mounts: list[str] | None = None,
            inputs: dict[str, bytes] | None = None, grace: float | None = GRACIA_TOPE) -> ToolRun:
        """``inputs``: archivos que se dejan en ``out_dir`` antes de arrancar (por ejemplo, un hook de ZAP).

        ``grace``: segundos que se espera después de llegar al tope antes de cortar la herramienta. None
        espera hasta ``timeout``: para una herramienta que se limita sola por tiempo y deja reporte (ZAP
        full scan). Después del tope el proxy no deja pasar nada, así que esperar no manda pedidos. Si
        el corte fue por rechazos sin fin (``proxy.flooded``), se espera ``GRACIA_TOPE`` igual.
        """
        for needed in (image, RELAY_IMAGE):
            if not self.image_present(needed):
                raise ToolError(f"Falta la imagen {needed}: corré `py -m vibescan herramientas preparar`.")
        if any(m.split(":", 1)[0] == NUCLEI_TEMPLATES_VOLUME for m in mounts or []) and not self.volume_ready():
            raise ToolError(f"Faltan las plantillas de Nuclei {NUCLEI_TEMPLATES_TAG} o quedaron a medio preparar: "
                            "corré `py -m vibescan herramientas preparar`.")
        uid = _secrets.token_hex(4)
        net, out_net = f"vibescan-{uid}", f"vibescan-{uid}-salida"
        relay, name = f"vibescan-relay-{uid}", f"vibescan-{tool}-{uid}"
        label = ["--label", f"{LABEL}={uid}"]
        work = Path(tempfile.mkdtemp(prefix=WORK_PREFIX))
        hardening = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
        outputs_read: dict[str, bytes] = {}
        try:
            for name_in, data in (inputs or {}).items():
                if "/" in name_in or "\\" in name_in or name_in.startswith("."):
                    raise ToolError(f"Nombre de archivo de entrada inválido: {name_in!r}")
                (work / name_in).write_bytes(data)
            self._docker("network", "create", "--internal", *label, net)
            # El relay no va al bridge por defecto (ahí lo verían otros contenedores): tiene su propia red,
            # solo para llegar al host.
            self._docker("network", "create", *label, out_net)
            self._docker("run", "-d", "--name", relay, "--network", out_net, "--memory", "64m", *hardening, *label,
                         "-e", f"PROXY_PORT={proxy.port}", RELAY_IMAGE)
            self._docker("network", "connect", "--alias", "salida", net, relay)
            volumes: list[str] = ["-v", f"{work}:{out_dir}:rw"]
            for m in mounts or []:
                volumes += ["-v", m]
            self._docker("run", "-d", "--name", name, "--network", net, "--memory", "3g", "--cpus", "2",
                         *hardening, *label, *volumes, image, *args)
            result = self._wait(name, proxy, timeout, grace)
            outputs_read = {n: (work / n).read_bytes() for n in outputs if (work / n).is_file()}
            result.outputs = outputs_read
            return result
        finally:
            # Primero lo que tiene secretos, y cada paso por su lado: si uno falla, los demás igual corren.
            shutil.rmtree(work, ignore_errors=True)
            if work.exists():
                self.leftovers.append(f"No se pudo borrar {work} (tiene la salida cruda de {tool}): borralo a mano.")
            for step in (("rm", "-f", "-v", name, relay), ("network", "rm", net, out_net)):
                try:
                    self._docker(*step, check=False)
                except ToolError:
                    self.leftovers.append(f"No se pudo limpiar ({' '.join(step[:2])}): "
                                          f"`py -m vibescan herramientas limpiar`.")

    def volume_exists(self, volume: str = NUCLEI_TEMPLATES_VOLUME) -> bool:
        return self._docker("volume", "inspect", volume, check=False).returncode == 0

    def volume_ready(self, volume: str = NUCLEI_TEMPLATES_VOLUME) -> bool:
        """El volumen de plantillas existe y tiene el marcador del final de la preparación.

        Primero ``volume inspect``: ``docker run -v`` con un volumen que no existe lo crearía vacío.
        El chequeo corre en alpine (ya está, lo usó la preparación), sin bajar nada, sin red y con el
        volumen en solo lectura. Sin alpine da False: ``preparar`` lo baja antes de mirar.
        """
        if not self.volume_exists(volume) or not self.image_present(ALPINE_IMAGE):
            return False
        proc = self._docker("run", "--rm", "--pull=never", "--network", "none", "--cap-drop", "ALL",
                            "--security-opt", "no-new-privileges", "-v", f"{volume}:/plantillas:ro",
                            ALPINE_IMAGE, "test", "-f", NUCLEI_TEMPLATES_MARKER, check=False, timeout=120)
        return proc.returncode == 0

    def _wait(self, name: str, proxy: ScopedProxy, timeout: float, grace: float | None = GRACIA_TOPE) -> ToolRun:
        waiter = subprocess.Popen([self.docker, "wait", name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True)
        started = time.monotonic()
        budget_at: float | None = None
        timed_out = False
        while waiter.poll() is None:
            now = time.monotonic()
            if proxy.budget_exceeded.is_set() and budget_at is None:
                budget_at = now
            # Los rechazos sin fin cortan siempre a los GRACIA_TOPE; el tope de pedidos, según ``grace``.
            limit = GRACIA_TOPE if proxy.flooded.is_set() else grace
            if (budget_at is not None and limit is not None and now - budget_at > limit) or now - started > timeout:
                timed_out = budget_at is None
                self._docker("kill", name, check=False)
                waiter.wait(timeout=60)
                break
            time.sleep(1)
        out = (waiter.stdout.read() if waiter.stdout else "").strip()
        code = int(out) if out.lstrip("-").isdigit() else None
        return ToolRun(exit_code=code, timed_out=timed_out, budget_exceeded=proxy.budget_exceeded.is_set())


# --- preparación (con red, fuera de un escaneo) ----------------------------------------

def estado(runner: DockerRunner | None = None) -> list[tuple[str, bool]]:
    runner = runner or DockerRunner()
    try:
        docker_ok = runner._docker("version", "--format", "{{.Server.Version}}", check=False).returncode == 0
    except ToolError:
        docker_ok = False
    items = [("Docker", docker_ok)]
    if not docker_ok:
        return items
    for label, image in (("Imagen de ZAP 2.17.1", ZAP_IMAGE), ("Imagen de Nuclei 3.11.1", NUCLEI_IMAGE),
                         ("Imagen del relay", RELAY_IMAGE)):
        items.append((f"{label} ({image})", runner.image_present(image)))
    try:
        volume = runner.volume_ready()
    except ToolError:
        volume = False
    items.append((f"Plantillas de Nuclei {NUCLEI_TEMPLATES_TAG} (volumen {NUCLEI_TEMPLATES_VOLUME} con el marcador "
                  f"{NUCLEI_TEMPLATES_MARKER.rsplit('/', 1)[1]})", volume))
    return items


def limpiar(runner: DockerRunner | None = None) -> list[str]:
    """Borra contenedores y redes de corridas anteriores que quedaron (por ejemplo, si se mató el proceso)."""
    runner = runner or DockerRunner()
    done: list[str] = []
    ids = runner._docker("ps", "-aq", "--filter", f"label={LABEL}").stdout.split()
    if ids:
        runner._docker("rm", "-f", "-v", *ids)
        done.append(f"Contenedores borrados: {len(ids)}")
    nets = runner._docker("network", "ls", "-q", "--filter", f"label={LABEL}").stdout.split()
    if nets:
        runner._docker("network", "rm", *nets, check=False)
        done.append(f"Redes borradas: {len(nets)}")
    works = [d for d in Path(tempfile.gettempdir()).glob(f"{WORK_PREFIX}*") if d.is_dir()]
    for d in works:
        shutil.rmtree(d, ignore_errors=True)
    left = [d for d in works if d.exists()]
    if len(works) > len(left):
        done.append(f"Carpetas de trabajo borradas (salida cruda): {len(works) - len(left)}")
    for d in left:
        done.append(f"No se pudo borrar {d} (tiene salida cruda con secretos): borrala a mano.")
    return done


def preparar(runner: DockerRunner | None = None) -> list[str]:
    """Baja las imágenes fijadas por digest y construye el relay. No toca ningún objetivo."""
    runner = runner or DockerRunner()
    done: list[str] = []
    # alpine antes de mirar el volumen: sin él no se puede leer el marcador y se rehará uno completo.
    for image in (ZAP_IMAGE, NUCLEI_IMAGE, ALPINE_IMAGE):
        if not runner.image_present(image):
            runner._docker("pull", image, timeout=1800)
            done.append(f"Bajada: {image}")
    if not runner.volume_ready():
        if runner.volume_exists():
            done.append(f"Plantillas de Nuclei {NUCLEI_TEMPLATES_TAG}: el volumen {NUCLEI_TEMPLATES_VOLUME} está "
                        "incompleto (sin el marcador de fin de preparación); se rehace.")
        done.append(_preparar_plantillas(runner))
    if not runner.image_present(RELAY_IMAGE):
        runner._docker("build", "-q", "-t", RELAY_IMAGE, "-f", str(RELAY_DOCKERFILE), str(RELAY_DOCKERFILE.parent),
                       timeout=600)
        done.append(f"Construida: {RELAY_IMAGE}")
    return done


def _preparar_plantillas(runner: DockerRunner) -> str:
    """Baja el release fijo, verifica su sha256 y deja solo ``http/exposures`` en un volumen.

    Todo pasa adentro de un contenedor: las plantillas no tocan el disco de Windows. El último paso
    escribe el marcador (con la cantidad de plantillas): sin él, el volumen no cuenta como preparado.
    Si algo falla, el volumen se borra. Uno que ya exista (incompleto) se borra antes de empezar.
    """
    top = f"nuclei-templates-{NUCLEI_TEMPLATES_TAG.lstrip('v')}"
    script = (
        "set -e; "
        f"wget -qO /tmp/t.tgz {NUCLEI_TEMPLATES_URL}; "
        f"echo '{NUCLEI_TEMPLATES_SHA256}  /tmp/t.tgz' | sha256sum -c -s -; "
        f"mkdir /tmp/x; tar -xzf /tmp/t.tgz -C /tmp/x {top}/http/exposures; "
        f"cp -r /tmp/x/{top}/http /plantillas/; "
        "find /plantillas -type f ! -name '*.yaml' -delete; "
        "n=$(( $(find /plantillas -name '*.yaml' | wc -l) )); test $n -gt 0; "
        f"echo $n > {NUCLEI_TEMPLATES_MARKER}; echo $n"
    )
    if runner.volume_exists():
        # Sin marcador: cortado a mitad, o de antes del marcador. Se borra para no mezclar con lo nuevo.
        proc = runner._docker("volume", "rm", NUCLEI_TEMPLATES_VOLUME, check=False)
        if proc.returncode != 0:
            raise ToolError(f"No se pudo borrar el volumen incompleto {NUCLEI_TEMPLATES_VOLUME} (¿lo usa un "
                            f"contenedor? `py -m vibescan herramientas limpiar`): {_short_error(proc)}")
    runner._docker("volume", "create", NUCLEI_TEMPLATES_VOLUME)
    try:
        proc = runner._docker("run", "--rm", "-v", f"{NUCLEI_TEMPLATES_VOLUME}:/plantillas", ALPINE_IMAGE, "sh",
                              "-c", script, check=False, timeout=900)
    except ToolError:
        runner._docker("volume", "rm", NUCLEI_TEMPLATES_VOLUME, check=False)
        raise
    if proc.returncode != 0:
        runner._docker("volume", "rm", NUCLEI_TEMPLATES_VOLUME, check=False)
        raise ToolError("No se pudieron preparar las plantillas de Nuclei (¿cambió el sha256 del release o no hay "
                        f"red?): {_short_error(proc)}")
    return f"Plantillas de Nuclei {NUCLEI_TEMPLATES_TAG}: {proc.stdout.strip()} archivos en {NUCLEI_TEMPLATES_VOLUME}"


# --- configuración de una corrida ------------------------------------------------------

@dataclass
class HerramientasConfig:
    """Lo que el escaneo le pasa a los chequeos de la Fase 2 (``--herramientas``)."""

    runner: ToolRunner
    log: RequestLog  # el mismo log del escaneo
    rps: float = 10.0
    max_pedidos: int = 5000  # entre todas las herramientas del escaneo
    ataque: bool = False  # ZAP full scan: solo lab, con --ataque
    minutos: int = 2  # spider de ZAP
    inicio: str = "/"  # ruta donde arranca el spider de ZAP
    alcance: str | None = None  # si está, solo esa carpeta (más la ruta de inicio): para medir una muestra
    reglas: tuple[int, ...] = ()  # full scan: solo estas reglas activas de ZAP (vacío: todas)
    semillas: tuple[str, ...] = ()  # full scan: rutas con query que ZAP pide antes del spider (parse_semillas)
    sesion: SesionConfig | None = None  # full scan: login de un usuario de prueba (solo lab)
    timeout: float = 30 * 60
    pedidos: int = 0  # pedidos que dejaron pasar los proxies (para el total del escaneo)
    bloqueados: int = 0  # rechazos de alcance, ruta, método o pedido malformado
    rechazados_tope: int = 0  # pedidos en alcance que recibieron 429 después del tope (no salieron)
    notas: list[str] = field(default_factory=list)
    # Una fila por instancia (el reporte muestra hasta 10 por hallazgo): regla, CWE, método, URL filtrada
    # y parámetro. Sin evidencia. Va a herramientas-instancias.jsonl, para medir contra el lab.
    instancias: list[dict] = field(default_factory=list)
    # Valores que no pueden salir al log ni al reporte (la cookie de sesión). Se aplica a lo que sale de ZAP.
    redactor: "Redactor" = field(default_factory=lambda: _new_redactor())

    def proxy(self, target: Target, tool: str, ataque: bool = False, max_requests: int | None = None,
              excluir: bool = True) -> ScopedProxy:
        """Proxy de una corrida. ``excluir=False`` solo para el login de la sesión: no se limita a
        ``--herramientas-alcance`` (el formulario suele estar afuera), pero sigue siendo solo el objetivo."""
        if ataque and not target.is_local:
            # Segunda barrera (la CLI ya lo rechaza): los pedidos que escriben solo van al lab.
            raise ToolError("El nivel de ataque solo se permite contra el lab (localhost).")
        restantes = self.max_pedidos - self.pedidos  # el tope es compartido: la segunda usa lo que dejó la primera
        if restantes <= 0:
            raise ToolError(f"No quedan pedidos para {tool}: se usó el tope de {self.max_pedidos}.")
        if max_requests is not None:
            restantes = min(restantes, max_requests)
        rutas = excluir and self.alcance
        policy = PoliticaConExclusiones(methods=ATAQUE if ataque else BASELINE, rps=self.rps,
                                        max_requests=restantes,
                                        paths=(self.alcance,) if rutas else (),
                                        exact=(self.inicio,) if rutas else (),
                                        excluir=self.sesion.excluir if excluir and self.sesion else ())
        return ScopedProxy(target, policy, self.log, tool)

    def account(self, proxy: ScopedProxy, tool: str, run: ToolRun | None) -> None:
        """Suma lo que pasó por el proxy. Se llama siempre (en un finally), aunque la corrida falle."""
        self.pedidos += proxy.count
        self.bloqueados += proxy.blocked
        self.rechazados_tope += proxy.capped
        leftovers = getattr(self.runner, "leftovers", None)
        if leftovers:
            self.notas.extend(leftovers)
            leftovers.clear()
        if proxy.flooded.is_set():
            self.notas.append(f"{tool}: insistió fuera de alcance (más rechazos que el límite); se cortó y el "
                              "resultado puede estar incompleto.")
        elif proxy.budget_exceeded.is_set():
            self.notas.append(f"{tool}: llegó al tope de pedidos ({proxy.policy.max_requests}); el resultado puede "
                              "estar incompleto.")
        if run is None:
            return
        if run.timed_out:
            self.notas.append(f"{tool}: se cortó a los {int(self.timeout // 60)} minutos; el resultado puede estar incompleto.")
        if proxy.blocked:
            self.notas.append(f"{tool}: el proxy rechazó {proxy.blocked} pedidos fuera de alcance o de nivel (ver el log).")
        if proxy.capped:
            self.notas.append(f"{tool}: después del tope, el proxy respondió 429 a {proxy.capped} pedidos en alcance "
                              "(no salieron al objetivo).")


_INICIO_RE = re.compile(r"/[A-Za-z0-9._~%!$&'()*+,;=:@/-]*")  # sin cuantificadores anidados


def valid_start_path(path: str) -> bool:
    """Ruta de inicio para el spider: solo una ruta del mismo host (sin esquema, query, ``//`` ni ``..``)."""
    return (len(path) <= 200 and _INICIO_RE.fullmatch(path) is not None and "//" not in path
            and ".." not in path.split("/"))


# --- semillas del full scan (--herramientas-semillas) ------------------------------------

MAX_SEMILLAS = 2000
MAX_SEMILLAS_BYTES = 1_000_000
# Sin comillas, \, <>, #, espacios; % solo como escape completo (%2F).
_QUERY_RE = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2}){0,1500}")


class SemillasError(ValueError):
    """El archivo de semillas tiene una línea inválida. El mensaje dice cuál, sin repetir el valor."""


def ruta_excluida(path: str, excluir: tuple[str, ...]) -> bool:
    """La ruta pasa por una de las rutas excluidas, normalizada como lo haría el servidor.

    Se decodifica una vez, se compara sin mayúsculas, se juntan las barras repetidas y se resuelven
    ``.`` y ``..``: ``/./LOGOUT.php``, ``//logout.php`` y ``/x/../logout.php/extra`` (PATH_INFO) caen en
    ``/logout.php``. DVWA enlaza ``/vulnerabilities/fi/.?page=``, así que ``.`` y ``..`` no se rechazan
    sin más. Ante la duda, excluye:

    - una ruta con ``;`` o ``\\`` (después de decodificar) cuenta como excluida, porque el servidor
      puede resolverlos distinto (Apache no saca ``;params``: ``/logout.php/..;/x`` corre logout.php);
    - también cuenta si *pasa* por una ruta excluida antes de que un ``..`` la saque: con
      ``MergeSlashes Off``, Apache resuelve ``/logout.php//..`` a ``/logout.php/`` y lo ejecuta.
    """
    if not excluir:
        return False
    decoded = unquote(path or "/").lower()
    if ";" in decoded or "\\" in decoded:
        return True
    bases = [b for b in (ex.lower().rstrip("/") for ex in excluir) if b]

    def cae(norm: str) -> bool:
        return any(norm == b or norm.startswith(b + "/") for b in bases)

    parts: list[str] = []
    for seg in decoded.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
        if cae("/" + "/".join(parts)):
            return True
    return cae("/" + "/".join(parts))


@dataclass(frozen=True)
class PoliticaConExclusiones(ProxyPolicy):
    """La política del proxy, más rutas que nunca pasan (las de ``excluir`` de la sesión: logout,
    reseteo de la base, cambio de contraseña). Es la barrera que ZAP no puede saltear: su propia
    exclusión es la primera, pero la decide ZAP."""

    excluir: tuple[str, ...] = ()

    def path_allowed(self, path: str) -> bool:
        return not ruta_excluida(path, self.excluir) and super().path_allowed(path)


def parse_semillas(text: str, target: Target, alcance: str | None = None, inicio: str = "/",
                   excluir: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Rutas con query (``/a/b?x=1``) del archivo de semillas, validadas como ``--herramientas-inicio``.

    Una URL por línea, absoluta del mismo origen o una ruta que empieza con ``/``; ``#`` comenta. Cada
    una tiene que ser del objetivo, con una ruta válida, dentro de ``--herramientas-alcance`` si se
    dio y fuera de las rutas excluidas de la sesión. El resultado va al hook con ``json.dumps``.
    """
    if len(text.encode("utf-8")) > MAX_SEMILLAS_BYTES:
        raise SemillasError(f"el archivo pasa de {MAX_SEMILLAS_BYTES // 1000} KB.")
    policy = ProxyPolicy(methods=BASELINE, rps=1, max_requests=1,
                         paths=(alcance,) if alcance else (), exact=(inicio,) if alcance else ())
    out: list[str] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if len(out) >= MAX_SEMILLAS:
            raise SemillasError(f"hay más de {MAX_SEMILLAS} semillas.")
        if not line.startswith("/"):
            if not target.in_scope(line):
                raise SemillasError(f"línea {n}: no es del objetivo ({target.netloc}).")
            parts = urlsplit(line)
            if parts.fragment or "#" in line:
                raise SemillasError(f"línea {n}: sin fragmentos (#).")
            path, query = parts.path or "/", parts.query
        else:
            path, _, query = line.partition("?")
        if not valid_start_path(path):
            raise SemillasError(f"línea {n}: la ruta tiene que ser del mismo host, sin '//', '..' ni caracteres raros.")
        if _QUERY_RE.fullmatch(query) is None:
            raise SemillasError(f"línea {n}: el query tiene caracteres no permitidos (comillas, \\, <>, #, espacios) "
                                "o es demasiado largo.")
        if not policy.path_allowed(path):
            raise SemillasError(f"línea {n}: queda fuera de --herramientas-alcance.")
        if ruta_excluida(path, excluir):
            raise SemillasError(f"línea {n}: es una de las rutas excluidas de la sesión.")
        seed = path + (f"?{query}" if query else "")
        if not target.in_scope(target.base_url + seed):
            raise SemillasError(f"línea {n}: queda fuera del objetivo.")
        if seed not in out:
            out.append(seed)
    if not out:
        raise SemillasError("no tiene ninguna semilla.")
    return tuple(out)


# --- sesión del full scan (--herramientas-sesion) ----------------------------------------
#
# El login lo hace vibescan, no ZAP: por un proxy propio (mismo control de alcance, ritmo, tope y
# log, sin cuerpos en el log), así la contraseña nunca entra al contenedor. A ZAP le llega solo la
# cookie de sesión, que el hook fija en cada pedido con una regla del Replacer.

SESION_KEYS = {"login", "formulario", "usuario", "password", "env_file", "cookie_sesion", "cookies",
               "verificar", "texto_logueado", "excluir"}
FORM_KEYS = {"usuario", "password", "token", "extra"}
_FIELD_RE = re.compile(r"[A-Za-z0-9_.\[\]-]{1,64}")
_COOKIE_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
# El cookie-octet de RFC 6265: sin comillas, coma, punto y coma, barra invertida ni espacios.
_COOKIE_VALUE_RE = re.compile(r"[A-Za-z0-9!#$%&'()*+./:<=>?@\[\]^_`{|}~-]{0,512}")
_EXCLUIR_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,199}")  # sin %, ; ni tramos "." o "..": se comparan tal cual
_TOKEN_VALUE_RE = re.compile(r"[A-Za-z0-9_.~+/=-]{1,512}")
_INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)
_ATTR_RE = re.compile(r"""([A-Za-z_:-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)""")
SESION_MAX_BYTES = 500_000  # de cada respuesta del login


class SesionError(ValueError):
    """La config de sesión es inválida o el login falló. El mensaje nunca incluye credenciales."""


@dataclass(frozen=True)
class SesionConfig:
    path: Path
    login: str  # ruta del formulario de login (GET para leerlo, POST para enviarlo)
    campo_usuario: str
    campo_password: str
    usuario: str = field(repr=False)
    password: str = field(repr=False)
    cookie_sesion: str  # la cookie que identifica la sesión: se tapa en el log y en el reporte
    verificar: str  # una ruta que solo responde 200 con sesión
    campo_token: str | None = None  # token anti-CSRF oculto del formulario (DVWA: user_token)
    extra: tuple[tuple[str, str], ...] = ()  # otros campos fijos del formulario (DVWA: Login=Login)
    cookies: tuple[tuple[str, str], ...] = ()  # cookies que se fijan en todos los pedidos (DVWA: security=low)
    texto_logueado: str | None = None  # texto que solo aparece con sesión (DVWA: Logout)
    excluir: tuple[str, ...] = ()  # rutas que ni ZAP ni el proxy piden (logout, reseteo, contraseña)


def _sesion_path(value: object, name: str) -> str:
    if not isinstance(value, str) or not valid_start_path(value.strip()):
        raise SesionError(f"'{name}' tiene que ser una ruta del mismo host, como /login.php.")
    return value.strip()


def _sesion_pairs(raw: object, name: str, value_re: re.Pattern) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict) or len(raw) > 10:
        raise SesionError(f"'{name}' tiene que ser un mapa de nombre: valor (hasta 10).")
    pairs = []
    name_re = _COOKIE_NAME_RE if name == "cookies" else _FIELD_RE
    for k, v in raw.items():
        v = "" if v is None else str(v)
        if not isinstance(k, str) or not name_re.fullmatch(k) or not value_re.fullmatch(v):
            raise SesionError(f"'{name}': nombre o valor con caracteres no permitidos.")
        pairs.append((k, v))
    return tuple(pairs)


def load_sesion(path: str | Path) -> SesionConfig:
    """Lee la config de sesión (YAML). Las credenciales siguen la convención de la Fase 3: la
    contraseña viene de una variable (``env:NOMBRE``), del ``env_file`` o del entorno, nunca escrita."""
    import yaml

    from .pruebas import PruebasError, _read_env_file, _read_text, _resolve

    path = Path(path)
    if not path.is_file():
        raise SesionError(f"No existe {path}.")
    try:
        data = yaml.safe_load(_read_text(path, path.name))
    except yaml.YAMLError as exc:
        raise SesionError(f"{path.name} no es YAML válido.") from exc
    except PruebasError as exc:
        raise SesionError(str(exc)) from exc
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        raise SesionError(f"{path.name} tiene que ser un mapa de campos.")
    unknown = set(data) - SESION_KEYS
    if unknown:
        raise SesionError(f"Campos desconocidos: {', '.join(sorted(unknown))}.")
    env: dict[str, str] = {}
    env_label = "ni en el entorno"
    try:
        if data.get("env_file"):
            env_path = (path.parent / str(data["env_file"])).resolve()
            if not env_path.is_file():
                raise SesionError(f"No existe el env_file {data['env_file']} (relativo a {path.name}).")
            env = _read_env_file(env_path)
            env_label = f"ni en {data['env_file']} ni en el entorno"
        usuario, _ = _resolve(data.get("usuario"), "usuario", env, env_label, secret=False)
        password, _ = _resolve(data.get("password"), "password", env, env_label, secret=True)
    except PruebasError as exc:
        raise SesionError(str(exc)) from exc
    form = data.get("formulario")
    if not isinstance(form, dict) or not set(form) <= FORM_KEYS or "usuario" not in form or "password" not in form:
        raise SesionError("'formulario' tiene que decir los nombres de los campos 'usuario' y 'password' "
                          "(y opcionalmente 'token' y 'extra').")
    campos = []
    for key in ("usuario", "password", "token"):
        value = form.get(key)
        if value is None and key == "token":
            campos.append(None)
            continue
        if not isinstance(value, str) or not _FIELD_RE.fullmatch(value):
            raise SesionError(f"'formulario.{key}' tiene que ser el nombre de un campo del formulario.")
        campos.append(value)
    cookie_sesion = data.get("cookie_sesion")
    if not isinstance(cookie_sesion, str) or not _COOKIE_NAME_RE.fullmatch(cookie_sesion):
        raise SesionError("'cookie_sesion' tiene que ser el nombre de la cookie de sesión, como PHPSESSID.")
    texto = data.get("texto_logueado")
    if not isinstance(texto, str) or not 0 < len(texto.strip()) <= 100:
        raise SesionError("'texto_logueado' tiene que ser un texto corto (hasta 100 caracteres) que solo aparezca "
                          "con sesión: sin él, una página que responde 200 sin sesión pasaría por sesión iniciada.")
    excluir_raw = data.get("excluir") or []
    if not isinstance(excluir_raw, list) or len(excluir_raw) > 50:
        raise SesionError("'excluir' tiene que ser una lista de rutas (hasta 50).")
    excluir = tuple(_sesion_path(e, "excluir") for e in excluir_raw)
    if any(not _EXCLUIR_RE.fullmatch(e) or any(seg in (".", "..") for seg in e.split("/")) for e in excluir):
        raise SesionError("'excluir': cada ruta va sin %, ; ni tramos '.' (se compara con la ruta ya decodificada).")
    if "/" in excluir:
        raise SesionError("'excluir' no puede tener la raíz: excluiría todo.")
    login = _sesion_path(data.get("login"), "login")
    verificar = _sesion_path(data.get("verificar"), "verificar")
    for name, ruta in (("login", login), ("verificar", verificar)):
        if ruta_excluida(ruta, excluir):
            raise SesionError(f"'{name}' no puede estar entre las rutas excluidas.")
    return SesionConfig(
        path=path, login=login, campo_usuario=campos[0], campo_password=campos[1], campo_token=campos[2],
        usuario=usuario, password=password, cookie_sesion=cookie_sesion, verificar=verificar,
        extra=_sesion_pairs(form.get("extra"), "formulario.extra", re.compile(r"[A-Za-z0-9 _.-]{0,64}")),
        cookies=_sesion_pairs(data.get("cookies"), "cookies", _COOKIE_VALUE_RE),
        texto_logueado=texto, excluir=excluir,
    )


def _set_cookies(headers: list[tuple[str, str]]) -> dict[str, str]:
    jar: dict[str, str] = {}
    for name, value in headers:
        if name.lower() != "set-cookie":
            continue
        k, sep, v = value.split(";", 1)[0].partition("=")
        k, v = k.strip(), v.strip()
        if sep and _COOKIE_NAME_RE.fullmatch(k):
            jar[k] = v
    return jar


def _por_proxy(proxy: ScopedProxy, method: str, path: str, headers: dict[str, str],
               body: bytes | None = None) -> tuple[int, list[tuple[str, str]], bytes]:
    """Un pedido al objetivo a través de ``proxy`` (como lo haría la herramienta): mismo control y log."""
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=proxy.policy.timeout + 5)
    try:
        conn.request(method, proxy.target.base_url + path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.getheaders(), resp.read(SESION_MAX_BYTES)
    except (OSError, http.client.HTTPException) as exc:
        raise SesionError(f"no se pudo conectar ({type(exc).__name__}).") from exc
    finally:
        conn.close()


def _hidden_value(html: str, name: str) -> str | None:
    for tag in _INPUT_RE.findall(html):
        attrs = {k.lower(): v.strip("\"'") for k, v in _ATTR_RE.findall(tag)}
        if attrs.get("name") == name:
            return attrs.get("value")
    return None


def _cookie_header(jar: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def iniciar_sesion(cfg: "HerramientasConfig", target: Target) -> str:
    """Inicia sesión con el usuario de prueba y devuelve el header ``Cookie`` para ZAP.

    Tres pedidos por un proxy propio (nivel de ataque, solo el objetivo): GET del formulario (cookie
    inicial y token anti-CSRF), POST del login y GET de ``verificar``, que tiene que dar 200 sin
    redirigir (y tener ``texto_logueado``). La cookie de sesión se registra para taparla en el log y
    en el reporte. Lanza SesionError si algo falla: sin sesión, el escaneo no mediría lo que se pidió.
    """
    s = cfg.sesion
    if s is None:
        raise SesionError("no hay config de sesión.")
    if target.scheme != "http" or not target.is_local:
        raise SesionError("la sesión del full scan es solo para el lab por http.")
    with cfg.proxy(target, "zap-sesion", ataque=True, max_requests=4, excluir=False) as proxy:
        try:
            status, headers, body = _por_proxy(proxy, "GET", s.login, {"Accept": "text/html"})
            if status != 200:
                raise SesionError(f"el formulario de login respondió HTTP {status}.")
            jar = _set_cookies(headers)
            fields = [(s.campo_usuario, s.usuario), (s.campo_password, s.password), *s.extra]
            if s.campo_token:
                token = _hidden_value(body.decode("utf-8", errors="replace"), s.campo_token)
                if token is None or not _TOKEN_VALUE_RE.fullmatch(token):
                    raise SesionError(f"el formulario no trae el campo '{s.campo_token}'.")
                fields.append((s.campo_token, token))
            form = urlencode(fields).encode("ascii")
            status, headers, _ = _por_proxy(proxy, "POST", s.login, {
                "Content-Type": "application/x-www-form-urlencoded", "Cookie": _cookie_header(jar)}, form)
            jar.update(_set_cookies(headers))
            location = dict((k.lower(), v) for k, v in headers).get("location", "")
            destino = urlsplit(urljoin(proxy.target.base_url + s.login, location)).path if location else s.login
            if status not in (301, 302, 303, 307, 308) or destino.rstrip("/") == s.login.rstrip("/"):
                raise SesionError(f"el login no se aceptó (HTTP {status}): revisá el usuario y la contraseña.")
            session = jar.get(s.cookie_sesion)
            if not session or not _COOKIE_VALUE_RE.fullmatch(session) or len(session) < 8:
                raise SesionError(f"el login no devolvió la cookie {s.cookie_sesion}.")
            if any(not _COOKIE_VALUE_RE.fullmatch(v) for v in jar.values()):
                raise SesionError("el servidor devolvió una cookie con caracteres no permitidos.")
            jar.update(dict(s.cookies))
            _registrar_secreto(cfg, session)
            cookie = _cookie_header(jar)
            if not sesion_activa(proxy, s, cookie):
                raise SesionError(f"después del login, {s.verificar} no respondió como sesión iniciada.")
        finally:
            cfg.account(proxy, "zap-sesion", None)
    return cookie


def sesion_activa(proxy: ScopedProxy, s: SesionConfig, cookie: str) -> bool:
    status, _, body = _por_proxy(proxy, "GET", s.verificar, {"Cookie": cookie, "Accept": "text/html"})
    return status == 200 and (s.texto_logueado is None or s.texto_logueado in body.decode("utf-8", errors="replace"))


def verificar_sesion(cfg: "HerramientasConfig", target: Target, cookie: str) -> bool | None:
    """Después del escaneo: ¿la sesión sigue viva? None si no se pudo preguntar (sin pedidos, por ejemplo)."""
    if cfg.sesion is None:
        return None
    try:
        with cfg.proxy(target, "zap-sesion", ataque=True, max_requests=1, excluir=False) as proxy:
            try:
                return sesion_activa(proxy, cfg.sesion, cookie)
            finally:
                cfg.account(proxy, "zap-sesion", None)
    except (SesionError, ToolError):
        return None


def _registrar_secreto(cfg: "HerramientasConfig", value: str) -> None:
    """La cookie de sesión se tapa en el log y en lo que sale de ZAP (segunda barrera)."""
    from .pruebas import Redactor

    cfg.redactor.add(value)
    previo = cfg.log.redactor
    if previo is None:
        cfg.log.redactor = cfg.redactor
    elif isinstance(previo, Redactor):
        previo.add(value)
    elif previo is not cfg.redactor and not getattr(previo, "_vibescan_sesion", False):
        def ambos(text: str) -> str:
            return cfg.redactor(previo(text))

        ambos._vibescan_sesion = True  # type: ignore[attr-defined]
        cfg.log.redactor = ambos


# --- texto que sale de una herramienta ----------------------------------------------

_TAG_RE = re.compile(r"<[^>]+>")
# Credenciales en cualquier URL (postgres://, mongodb+srv://, redis://:clave@...).
_CRED_URL_RE = re.compile(r"\b([a-z][a-z0-9+.-]{1,20})://[^\s/@\"'<>]*:[^\s/@\"'<>]+@", re.I)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
# clave=valor o clave: valor con un nombre de secreto: el valor se tapa entero, sin mirar largo ni
# entropía (una contraseña puede ser corta y legible). Incluye "Bearer <token>".
_KV_SECRET_RE = re.compile(
    r"(?i)\b([\w.-]*(?:pass|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|auth|credential|"
    r"session|cookie)[\w.-]*)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|(?:bearer|basic|token)\s+\S+|[^\s,;\"'<>]+)"
)
# Cualquier tira larga y aleatoria: las herramientas citan valores sin nombre ("evidence"), y el
# filtro de secretos por patrones no los reconocería todos. Con $: hashes bcrypt ($2a$12$...).
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/.~$]{16,}={0,2}")  # "=" solo como relleno de base64
# Rutas (/assets/vendor.min.js): con barra inicial y tramos cortos.
_PATH_RE = re.compile(r"(?:/[\w.-]{1,40})+/?")


def _mask_random(match: re.Match) -> str:
    value = match.group(0)
    if "://" in value:
        return value
    if _PATH_RE.fullmatch(value):
        return mask_path_tokens(value)  # la ruta queda, sus tramos con forma de token no
    if looks_readable(value) or shannon_entropy(value) < 3.5:
        return value
    return mask_secret(value)


def shown_url(url: str) -> str:
    """URL de una herramienta para el log o un Finding: sin query, sin ;params y sin tokens en la ruta."""
    return mask_path_tokens(display_url(url))


def scrub(text: str | None, limit: int = 300) -> str:
    """Texto de una herramienta listo para un Finding: sin HTML, sin credenciales ni queries en las URLs,
    sin valores de claves con nombre de secreto y con los secretos y tiras aleatorias enmascarados."""
    if not text:
        return ""
    out = _TAG_RE.sub(" ", str(text))
    out = _CRED_URL_RE.sub(lambda m: f"{m.group(1)}://[credenciales ocultas]@", out)
    out = _URL_RE.sub(lambda m: shown_url(m.group(0)), out)
    out = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[oculto]", out)
    for hit in sorted(find_secrets(out), key=lambda h: -len(h.value)):
        out = out.replace(hit.value, mask_secret(hit.value))
    # Tiras aleatorias, fuera de las URLs (las URLs ya pasaron por shown_url, que tapa sus tramos con tokens).
    pieces: list[str] = []
    last = 0
    for m in _URL_RE.finditer(out):
        pieces += [_TOKEN_RE.sub(_mask_random, out[last:m.start()]), m.group(0)]
        last = m.end()
    out = "".join(pieces) + _TOKEN_RE.sub(_mask_random, out[last:])
    out = " ".join(out.split())
    if len(out) > limit:
        out = out[: limit - 1] + "…"
        # Si el corte deja la punta de un secreto, se vuelve a pasar el filtro.
        for hit in find_secrets(out):
            out = out.replace(hit.value, mask_secret(hit.value))
    return out
