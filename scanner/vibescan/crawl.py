"""Descarga pasiva: la página principal y los JS/CSS que ella referencia (mismo host).

No se sondean rutas ocultas ni se siguen links: solo lo que un navegador cargaría.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

from .http_client import BudgetExceeded, FetchResult, ScopedClient
from .target import display_url


@dataclass
class Resource:
    url: str  # URL para mostrar (sin query string)
    kind: str  # "html" | "js" | "css"
    result: FetchResult

    @property
    def text(self) -> str:
        return self.result.text


@dataclass
class ExternalScript:
    """Un ``<script src>`` de otro host: no se descarga, pero lo usa el chequeo de SRI."""

    url: str  # URL completa (puede llevar claves en el query): no mostrar, usar ``shown``
    shown: str  # URL para mostrar (sin query string)
    integrity: str  # valor del atributo ``integrity`` ("" si no tiene)


@dataclass
class SiteSnapshot:
    main: FetchResult
    resources: list[Resource] = field(default_factory=list)  # incluye la página principal
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (url, motivo)
    external_scripts: list[ExternalScript] = field(default_factory=list)  # <script src> de otro host
    notes: list[str] = field(default_factory=list)
    incomplete: bool = False  # la página principal no se pudo analizar (p. ej. redirige a otro host)
    partial: bool = False  # algún JS/CSS no se pudo bajar o se cortó: no hay pase de "no hay secretos"

    @property
    def responses(self) -> list[FetchResult]:
        return [r.result for r in self.resources]


class _RefParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: list[tuple[str, str]] = []
        self.scripts: list[tuple[str, str]] = []  # (src, integrity) de cada <script src>
        self.meta_csp: list[str] = []  # content de cada <meta http-equiv="Content-Security-Policy">

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "meta" and a.get("http-equiv", "").strip().lower() == "content-security-policy":
            if a.get("content", "").strip():
                self.meta_csp.append(a["content"].strip())
        elif tag == "script" and a.get("src"):
            self.refs.append((a["src"], "js"))
            self.scripts.append((a["src"], a.get("integrity", "").strip()))
        elif tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower().split()
            as_ = a.get("as", "").lower()
            if "stylesheet" in rel or ("preload" in rel and as_ == "style"):
                self.refs.append((a["href"], "css"))
            elif "modulepreload" in rel or ("preload" in rel and as_ == "script"):
                self.refs.append((a["href"], "js"))

    handle_startendtag = handle_starttag


def meta_csp(html: str) -> list[str]:
    """Las CSP declaradas con <meta http-equiv="Content-Security-Policy"> (hostings estáticos sin headers)."""
    parser = _RefParser()
    try:
        parser.feed(html)
    except Exception:  # noqa: BLE001 - HTML roto: lo que se haya leído hasta ahí
        pass
    return parser.meta_csp


def _short(url: str, limit: int = 120) -> str:
    return url if len(url) <= limit else url[: limit - 3] + "..."


def _size(res: FetchResult) -> str:
    """Lo que se bajó de una respuesta cortada, para el aviso."""
    n = len(res.body)
    return f"{n / 1_000_000:.0f} MB" if n >= 1_000_000 else f"{max(1, n // 1000)} KB"


# import() con ruta literal (Vite, Rollup, esbuild, Angular): la misma comilla a los dos lados, comillas o
# backticks (el minificador de Vite 8 los escribe en otros strings del bundle; para import() falta verlo en
# un build real) y sin interpolación. Con "${" la ruta no es una
# URL que el navegador vaya a pedir, así que no se lista.
LAZY_IMPORT_RE = re.compile(r"""\bimport\(\s*(["'`])((?:\.{1,2})?/(?:(?!\1)[^\s\\$]){1,300}?\.m?js)\1\s*\)""")
LAZY_REASON = "chunk de carga dinámica (import()): no se descargó"
MAX_LAZY_LISTED = 30


def lazy_refs(js_url: str, text: str) -> list[str]:
    """URLs de los import() con ruta literal de un JS, resueltas contra ese JS. No pide nada."""
    return list(dict.fromkeys(urldefrag(urljoin(js_url, m.group(2)))[0] for m in LAZY_IMPORT_RE.finditer(text)))


def collect(client: ScopedClient, max_assets: int = 25) -> SiteSnapshot:
    main = client.get("/")
    snap = SiteSnapshot(main=main)
    if main.redirect_blocked:
        # La respuesta es solo una redirección: analizar sus headers/cookies daría falsos hallazgos.
        snap.incomplete = True
        snap.notes.append(
            f"ESCANEO INCOMPLETO: la página principal redirige a {_short(display_url(main.redirect_blocked))}, "
            "que es otro host (o esquema/puerto). No se siguió. Si ese es tu sitio real, verificá y escaneá ese host."
        )
        return snap
    if main.error:
        # Host caído, timeout o un bucle de redirecciones: no hay nada que analizar, y los headers de un 3xx
        # no son los del sitio. Sin esto el reporte diría "no encontramos problemas".
        snap.incomplete = True
        snap.notes.append(f"ESCANEO INCOMPLETO: no se pudo descargar la página principal ({main.error}).")
        return snap
    if main.status is not None and main.status >= 400:
        # Página de error (a menudo de un WAF/CDN): sus headers no son los del sitio real.
        snap.incomplete = True
        reason = (
            " Probablemente un firewall o protección anti-bots bloqueó el pedido; no se intentó evadirlo."
            if main.status in (401, 403, 429) else ""
        )
        snap.notes.append(
            f"ESCANEO INCOMPLETO: la página principal respondió HTTP {main.status}, así que no se analizaron "
            f"sus headers, cookies ni código.{reason}"
        )
        return snap
    if not main.ok:
        snap.notes.append(f"La página principal respondió HTTP {main.status}.")
    snap.resources.append(Resource(main.shown_url, "html", main))

    parser = _RefParser()
    try:
        parser.feed(main.text)
    except Exception as exc:  # noqa: BLE001 - HTML roto no debe frenar el escaneo
        snap.notes.append(f"El HTML no se pudo parsear completo ({type(exc).__name__}).")
    if main.truncated:
        snap.partial = True
        snap.notes.append(f"La página principal pesa más de {_size(main)}: se analizó solo el principio.")

    target_host = (urlsplit(main.url).hostname or "").lower()
    # integrity de cada <script src>, por URL resuelta (un preload puede escribir la misma URL distinto)
    script_integrity: dict[str, str] = {}
    for src, integrity in parser.scripts:
        script_integrity.setdefault(urldefrag(urljoin(main.url, src.strip()))[0], integrity)
    seen: set[str] = set()
    # El handshake TLS corre después del crawl y también gasta un pedido: con https se le guarda uno.
    reserve = 1 if urlsplit(main.url).scheme == "https" else 0
    remaining = getattr(client, "remaining", None)
    for ref, kind in parser.refs:
        url = urldefrag(urljoin(main.url, ref.strip()))[0]
        if url in seen:
            continue
        seen.add(url)
        shown = _short(display_url(url))
        if not client.in_scope(url):
            snap.skipped.append((shown, "otro host o esquema: fuera de alcance"))
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            if url in script_integrity and parts.scheme in ("http", "https") and host and host != target_host:
                snap.external_scripts.append(ExternalScript(url, shown, script_integrity[url]))
            continue
        # Desde acá, un recurso del propio sitio que se saltea queda sin revisar: el snapshot es parcial.
        if len(snap.resources) - 1 >= max_assets:
            snap.partial = True
            snap.skipped.append((shown, f"límite de {max_assets} recursos alcanzado"))
            continue
        left = remaining() if remaining is not None else None
        if reserve and left is not None and left <= reserve:
            snap.partial = True
            snap.skipped.append((shown, "tope de pedidos alcanzado (queda uno para el handshake TLS)"))
            continue
        # Cada salto de una redirección es un pedido: si no alcanzan para todos sin tocar la reserva del
        # handshake, no se siguen (un 3xx queda como no descargado).
        follow = not reserve or left is None or left - reserve > getattr(client, "MAX_REDIRECTS", 5)
        try:
            res = client.get(url) if follow else client.get(url, follow_redirects=False)
        except BudgetExceeded:
            snap.partial = True
            snap.skipped.append((shown, "tope de pedidos alcanzado"))
            continue
        if res.redirect_blocked:
            snap.partial = True
            snap.skipped.append((shown, f"redirige fuera de alcance ({_short(display_url(res.redirect_blocked), 60)})"))
            continue
        if res.error or not res.ok:
            # Un archivo que no bajó no se analizó: no cuenta como revisado ni da pases.
            snap.partial = True
            reason = res.error.split(":", 1)[0] if res.error else f"HTTP {res.status}"
            snap.skipped.append((shown, f"no se pudo descargar ({_short(reason, 60)})"))
            continue
        if res.truncated:
            snap.partial = True
            snap.notes.append(f"{shown} pesa más de {_size(res)}: se analizó solo el principio.")
        snap.resources.append(Resource(res.shown_url, kind, res))

    # Chunks que el JS carga con import(): se listan como no analizados, sin pedirlos.
    lazy = 0
    for res in [r for r in snap.resources if r.kind == "js"]:
        for url in lazy_refs(res.result.url, res.text):
            if url in seen:
                continue
            seen.add(url)
            if not client.in_scope(url):
                snap.skipped.append((_short(display_url(url)), "otro host o esquema: fuera de alcance"))
                continue
            lazy += 1
            if lazy <= MAX_LAZY_LISTED:
                snap.skipped.append((_short(display_url(url)), LAZY_REASON))
    if lazy:
        snap.notes.append(
            f"El código carga {lazy} archivo(s) JS con import() que no se descargaron: lo que haya ahí no se revisó. "
            "Están en 'Recursos no analizados' (hasta 30); la lista puede no ser completa."
        )
    return snap
