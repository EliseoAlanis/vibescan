"""Scripts de otros dominios sin Subresource Integrity (atributo ``integrity``).

Pasivo y sin pedidos nuevos: usa los ``<script src>`` de otro host que el crawler encontró en la
página principal (no los descarga). Solo scripts: las hojas de estilo de otros dominios (por
ejemplo Google Fonts) suelen cambiar según el navegador y no admiten SRI.

Dos casos con consejos distintos:
- Script con versión fija (``lib@3.1.0``, ``/3.1.0/``, ``lib-3.1.0.min.js``): su contenido no
  cambia, así que se le puede agregar ``integrity``.
- Script sin versión, que el proveedor actualiza (Stripe.js, Google Maps, scripts de plataformas):
  un hash fijo lo rompería en la próxima actualización. SRI no aplica; lo que se puede hacer es
  decidir si hace falta en producción.

Además, scripts que el código agrega mientras corre (``loadStripe()`` de ``@stripe/stripe-js``, el
fragmento de Google Tag Manager): no están como ``<script src>`` en el HTML, así que se buscan las
URLs de cargadores conocidos en el HTML y los JS que ya se descargaron. Solo una lista de
proveedores (host y comienzo del path): una URL ``.js`` cualquiera en un bundle suele ser un link a
la documentación, un worker o un ``import()``, y no se marca.

Las URLs se muestran siempre sin query string (puede llevar claves), y de los JS solo se muestra el
archivo, la línea y la columna: nunca el texto de alrededor (en un bundle minificado es el archivo
entero, con lo que tenga adentro).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..crawl import ExternalScript
from ..models import Finding, Severity
from .base import PASIVO, Check, ScanContext

CHECK_ID = "sri"

# Versión exacta (mayor.menor.parche) como segmento del path: "@3.1.0", "/3.1.0/", "-3.1.0.min.js",
# "/v3.1.0/". "@3", "@3.1", "@latest" o "/v3/" son rangos o alias que el proveedor mueve.
_PINNED_VERSION = re.compile(r"(?:^|[@/_-])v?\d+\.\d+\.\d+(?=$|[/._+-])")


def has_pinned_version(url: str) -> bool:
    """True si el path de la URL fija una versión exacta (el query no cuenta)."""
    try:
        path = urlsplit(url).path
    except ValueError:
        return False
    return bool(_PINNED_VERSION.search(path))


# Cargadores conocidos de scripts de terceros: (host, comienzo del path, proveedor). Un path "/" es
# para hosts que solo sirven ese script. Host y path juntos: api.stripe.com o /maps/api/geocode no
# son scripts.
KNOWN_LOADERS: tuple[tuple[str, str, str], ...] = (
    ("js.stripe.com", "/", "Stripe.js"),
    ("maps.googleapis.com", "/maps/api/js", "Google Maps"),
    ("www.googletagmanager.com", "/gtm.js", "Google Tag Manager"),
    ("www.googletagmanager.com", "/gtag/js", "Google Analytics (gtag.js)"),
    ("www.google-analytics.com", "/analytics.js", "Google Analytics"),
    ("connect.facebook.net", "/", "Meta (Facebook)"),
    ("www.google.com", "/recaptcha/", "Google reCAPTCHA"),
    ("www.recaptcha.net", "/recaptcha/", "Google reCAPTCHA"),
    ("challenges.cloudflare.com", "/turnstile/", "Cloudflare Turnstile"),
    ("accounts.google.com", "/gsi/client", "Acceso con Google"),
    ("apis.google.com", "/js/", "Google API (gapi)"),
    ("sdk.mercadopago.com", "/js/", "Mercado Pago"),
    ("www.paypal.com", "/sdk/js", "PayPal"),
    ("static.hotjar.com", "/", "Hotjar"),
    ("js.hs-scripts.com", "/", "HubSpot"),
    ("widget.intercom.io", "/widget/", "Intercom"),
    ("plausible.io", "/js/", "Plausible"),
    ("js.sentry-cdn.com", "/", "Sentry"),
    ("browser.sentry-cdn.com", "/", "Sentry"),
    ("cdn.gpteng.co", "/", "Lovable"),
)

# "//host/path" en el texto, con o sin esquema y con el host anclado justo después de "//". El path
# corta en comillas, espacios, "?", "#", "$" (templates) y "\": el query nunca se captura.
_LOADER_URL = re.compile(
    r"(?:https?:)?//(?P<host>"
    + "|".join(re.escape(h) for h in sorted({h for h, _, _ in KNOWN_LOADERS}, key=len, reverse=True))
    + r")(?![\w.-])(?P<path>/[^\s\"'`<>?#$\\)(,;{}]*)?",
    re.IGNORECASE,
)


@dataclass
class RuntimeScript:
    """URL de un cargador conocido encontrada en el HTML o en un JS ya descargado."""

    shown: str  # https://host/path, sin query
    provider: str
    where: str  # archivo, línea y columna donde aparece


def _line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    return line, offset - (text.rfind("\n", 0, offset) + 1) + 1


def _loader_for(host: str, path: str) -> str | None:
    for h, prefix, provider in KNOWN_LOADERS:
        if host == h and (prefix == "/" or path.startswith(prefix)):
            return provider
    return None


def _key(host: str, path: str) -> str:
    return host.lower() + path.rstrip("/")


def find_runtime_scripts(resources, skip_keys: set[str]) -> list[RuntimeScript]:
    """URLs de cargadores conocidos en el texto de ``resources`` (``Resource`` del crawler): una por
    URL (la primera aparición), salvo las de ``skip_keys``, que ya están como ``<script src>``."""
    seen = set(skip_keys)
    out: list[RuntimeScript] = []
    for res in resources:
        if res.kind not in ("html", "js"):
            continue
        text = res.text
        for m in _LOADER_URL.finditer(text):
            host, path = m.group("host").lower(), m.group("path") or "/"
            provider = _loader_for(host, path)
            key = _key(host, path)
            if provider is None or key in seen:
                continue
            seen.add(key)
            line, col = _line_col(text, m.start())
            out.append(RuntimeScript(f"https://{host}{path}", provider, f"{res.url} (línea {line}, columna {col})"))
    return out


def classify(script: ExternalScript) -> str | None:
    """``None`` si tiene integrity; si no, la regla que le corresponde."""
    if script.integrity:
        return None
    return "sri-missing" if has_pinned_version(script.url) else "third-party-script"


def _evidence(scripts: list[ExternalScript]) -> str:
    return "\n".join(f'<script src="{s.shown}"> (sin integrity)' for s in scripts)


class SriCheck(Check):
    id = CHECK_ID
    mode = PASIVO
    name = "Integridad de scripts de otros dominios (SRI)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        snap = ctx.snapshot
        if snap.incomplete or not snap.resources:
            return []
        tag_keys: set[str] = set()
        for script in snap.external_scripts:
            parts = urlsplit(script.url)
            tag_keys.add(_key(parts.hostname or "", parts.path))
        runtime = find_runtime_scripts(snap.resources, tag_keys)
        if not snap.external_scripts and not runtime:
            ctx.add_pass("La página principal no carga scripts de otros dominios.")
            return []

        groups: dict[str, list[ExternalScript]] = {"sri-missing": [], "third-party-script": []}
        for script in snap.external_scripts:
            rule = classify(script)
            if rule is None:
                ctx.add_pass(f"El script {script.shown} tiene integrity (SRI).")
            else:
                groups[rule].append(script)

        out: list[Finding] = []
        pinned = groups["sri-missing"]
        if pinned:
            urls = [s.shown for s in pinned]
            out.append(Finding(
                CHECK_ID, "sri-missing",
                "Script de un CDN con versión fija y sin integrity (SRI)" if len(pinned) == 1
                else f"{len(pinned)} scripts de un CDN con versión fija y sin integrity (SRI)",
                Severity.BAJA,
                "Tu página carga código de otro dominio (un CDN) sin verificar que sea el que esperás. Si "
                "ese CDN es atacado o la URL cambia de dueño, el código que recibas puede ser otro, y se "
                "ejecuta en tu página con acceso a todo lo que ve el usuario (sesión, formularios, datos). "
                "Como el script tiene una versión fija, su contenido no debería cambiar nunca, y el "
                "navegador puede comprobarlo con un hash.",
                "Agregale a cada una de esas etiquetas script el atributo integrity con el hash del archivo y "
                "crossorigin=\"anonymous\". cdnjs, jsDelivr y unpkg muestran el valor listo para copiar "
                "(o se calcula con: openssl dgst -sha384 -binary archivo.js | openssl base64 -A). Si "
                "actualizás la versión, actualizá también el hash. Otra opción: instalar la librería con "
                "npm y que entre en tu bundle.",
                "En mi app se cargan estos scripts de un CDN con versión fija pero sin el atributo "
                "integrity: " + ", ".join(urls) + ". Buscá dónde se agregan (index.html, layout, "
                "componente de <head>) y agregales integrity con el hash SHA-384 correcto de esa versión "
                "exacta y crossorigin=\"anonymous\". Si la librería se puede instalar con npm e importar "
                "desde el código, proponeme esa alternativa.",
                urls, _evidence(pinned),
            ))
        unpinned = groups["third-party-script"]
        if unpinned:
            urls = [s.shown for s in unpinned]
            out.append(Finding(
                CHECK_ID, "third-party-script",
                "Script de un tercero que se actualiza solo" if len(unpinned) == 1
                else f"{len(unpinned)} scripts de terceros que se actualizan solos",
                Severity.BAJA,
                "Tu página carga código de otro proveedor sin versión fija: el proveedor lo cambia cuando "
                "quiere y el navegador ejecuta lo que reciba, con acceso a todo lo que ve el usuario. Acá "
                "SRI (el atributo integrity) no aplica: un hash fijo rompería el script en la próxima "
                "actualización. Es normal en servicios como Stripe o Google Maps, pero es confianza total "
                "en ese proveedor.",
                "Este proveedor ejecuta código en tu página; si no lo necesitás en producción, sacalo. "
                "Si lo necesitás, cargalo solo en las páginas que lo usan y limitá los dominios de "
                "scripts con una Content-Security-Policy (script-src).",
                "En mi app se cargan estos scripts de terceros sin versión fija: " + ", ".join(urls)
                + ". Para cada uno, decime para qué se usa y si hace falta en producción. Si es una "
                "herramienta de desarrollo, de la plataforma con la que hice la app o algo que ya no se "
                "usa, sacalo del build de producción. Si hace falta, cargalo solo en las páginas que lo "
                "usan. No le agregues integrity: el proveedor lo actualiza y se rompería.",
                urls, _evidence(unpinned),
            ))
        if runtime:
            providers = ", ".join(dict.fromkeys(r.provider for r in runtime))
            out.append(Finding(
                CHECK_ID, "third-party-script-runtime",
                "Tu código referencia el script de un tercero" if len(runtime) == 1
                else f"Tu código referencia {len(runtime)} scripts de terceros",
                Severity.BAJA,
                f"El código de tu app tiene la dirección del script de {providers}. Estos scripts no están "
                "en el HTML: los agrega el propio código mientras la página corre (por ejemplo loadStripe() "
                "o el fragmento de Google Tag Manager). Es código del proveedor que se ejecuta en tu página "
                "con acceso a todo lo que ve el usuario, y el proveedor lo cambia cuando quiere, así que "
                "SRI (el atributo integrity) no aplica. Que la dirección esté en el código no garantiza que "
                "se cargue siempre: puede depender de la página o de una acción del usuario.",
                "Este proveedor ejecuta código en tu página; si no lo necesitás en producción, sacalo. "
                "Si lo necesitás, cargalo solo en las páginas que lo usan y limitá los dominios de "
                "scripts con una Content-Security-Policy (script-src).",
                "El código de mi app referencia estos scripts de terceros, que se cargan mientras la página "
                "corre: " + ", ".join(f"{r.shown} ({r.provider})" for r in runtime) + ". Para cada uno, "
                "mostrame dónde se carga (librería, componente o fragmento del HTML), para qué se usa y si "
                "hace falta en producción. Si es una herramienta de desarrollo, de la plataforma con la que "
                "hice la app o algo que ya no se usa, sacalo del build de producción. Si hace falta, "
                "cargalo solo en las páginas que lo usan.",
                [f"{r.shown} en {r.where}" for r in runtime],
                "\n".join(f"{r.provider}: {r.shown}" for r in runtime),
            ))
        return out
