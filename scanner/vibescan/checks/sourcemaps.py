"""Source maps publicados: el comentario ``sourceMappingURL`` o el header ``SourceMap`` de los JS/CSS ya bajados.

Pasivo y sin pedidos nuevos: no se pide el ``.map`` (sería una ruta que un visitante normal no pide), así que el
hallazgo dice que el build lo declara, no que el archivo exista. Las URLs se muestran sin query string.
"""
from __future__ import annotations

import re

from ..models import Finding, Severity
from ..target import display_url
from .base import PASIVO, Check, ScanContext

CHECK_ID = "sourcemaps"
# El comentario va al final del archivo; se mira solo la cola para no tomar un string del medio del bundle.
_TAIL = 2000
_COMMENT_RE = re.compile(r"(?://|/\*)\s*[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)")


def _declared_map(text: str, headers) -> str | None:
    header = (headers.get("SourceMap") or headers.get("X-SourceMap") or "").strip()
    if header:
        return header
    m = None
    for m in _COMMENT_RE.finditer(text[-_TAIL:]):
        pass
    return m.group(1) if m else None


def _shown(ref: str) -> str:
    if ref.startswith("data:"):
        return "source map en línea (data:)"
    return display_url(ref) if "://" in ref else ref.split("?", 1)[0][:120]


class SourceMapsCheck(Check):
    id = CHECK_ID
    mode = PASIVO
    name = "Source maps publicados"

    def run(self, ctx: ScanContext) -> list[Finding]:
        found: list[tuple[str, str]] = []
        for res in ctx.snapshot.resources:
            if res.kind not in ("js", "css"):
                continue
            ref = _declared_map(res.text, res.result.headers)
            if ref:
                found.append((res.url, _shown(ref)))
        if not found:
            return []
        files = ", ".join(url for url, _ in found[:5])
        return [Finding(
            CHECK_ID, "sourcemap-declared", "El build publica source maps", Severity.BAJA,
            "Tus archivos JS/CSS declaran un source map. Si el .map está publicado, cualquiera puede ver tu código "
            "fuente original: comentarios, nombres de variables de entorno y endpoints internos. No es una clave "
            "expuesta en sí, pero facilita encontrar otros problemas. (No se pidió el .map: confirmá si existe.)",
            "Desactivá los source maps en el build de producción (Vite: build.sourcemap false o 'hidden'; CRA: "
            "GENERATE_SOURCEMAP=false) o subilos solo a tu servicio de errores (Sentry) sin publicarlos.",
            f"El build de producción de mi app publica source maps (los declaran: {files}). Configurá el build "
            "para que no se publiquen los .map en producción (o que se generen como 'hidden' y se suban solo a "
            "Sentry si lo uso), sin romper el desarrollo local.",
            [f"{url} → {shown}" for url, shown in found[:10]],
            f"sourceMappingURL en {len(found)} archivo(s)",
        )]
