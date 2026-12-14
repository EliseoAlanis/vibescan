"""CORS según los headers recibidos (pasivo: no se envía Origin).

Probar si el servidor refleja orígenes arbitrarios requiere mandar Origin: eso
queda para una fase posterior.
"""
from __future__ import annotations

from ..models import Finding, Severity
from .base import PASIVO, Check, ScanContext

CHECK_ID = "cors"

_PROMPT_TAIL = (
    " Buscá en el backend, Edge Functions, middleware o configuración del hosting dónde se setean los headers "
    "CORS. Reemplazá el comodín por una lista explícita de los orígenes de mi frontend, y usá "
    "Access-Control-Allow-Credentials: true solo si realmente hace falta mandar cookies entre dominios."
)


class CorsCheck(Check):
    id = CHECK_ID
    mode = PASIVO
    name = "CORS"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.snapshot.incomplete or not ctx.snapshot.resources:
            return []  # no se analizó ninguna respuesta del sitio: ni hallazgos ni pase
        out: list[Finding] = []
        flagged = False
        for res in ctx.snapshot.responses:
            acao = (res.headers.get("Access-Control-Allow-Origin") or "").strip()
            acac = (res.headers.get("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
            if not acao:
                continue
            evidence = f"Access-Control-Allow-Origin: {acao[:100]}" + ("\nAccess-Control-Allow-Credentials: true" if acac else "")
            is_main = res is ctx.snapshot.main
            if acao == "*" and acac:
                flagged = True
                out.append(Finding(
                    CHECK_ID, "cors-wildcard-credentials", "CORS abierto a cualquier sitio y con credenciales",
                    Severity.MEDIA,
                    "Tu servidor dice que cualquier sitio web puede leer sus respuestas y además habilita "
                    "credenciales (cookies). Los navegadores bloquean esta combinación exacta, pero suele ser "
                    "señal de una configuración CORS copiada sin revisar, que en otros endpoints (por ejemplo "
                    "tu API) puede terminar permitiendo que un sitio malicioso lea datos de tus usuarios.",
                    "Definí una lista explícita de orígenes permitidos y activá credenciales solo para ellos.",
                    "Mi servidor responde con Access-Control-Allow-Origin: * junto con "
                    "Access-Control-Allow-Credentials: true." + _PROMPT_TAIL,
                    [res.shown_url], evidence,
                ))
            elif acao.lower() == "null":
                flagged = True
                out.append(Finding(
                    CHECK_ID, "cors-null-origin", "CORS permite el origen 'null'", Severity.MEDIA,
                    "El origen 'null' lo puede usar cualquier página (por ejemplo desde un iframe aislado), así "
                    "que permitirlo equivale a abrir CORS a cualquiera.",
                    "Quitá 'null' de los orígenes permitidos.",
                    "Mi servidor responde con Access-Control-Allow-Origin: null." + _PROMPT_TAIL,
                    [res.shown_url], evidence,
                ))
            elif acao == "*" and is_main:
                flagged = True
                out.append(Finding(
                    CHECK_ID, "cors-wildcard", "La página principal permite CORS desde cualquier sitio",
                    Severity.BAJA,
                    "Cualquier sitio web puede leer el contenido de tu página principal. Si es contenido "
                    "público no pasa nada, pero conviene que no sea la configuración por defecto de todo el sitio.",
                    "Limitá Access-Control-Allow-Origin a los orígenes que lo necesiten (o quitalo de las páginas HTML).",
                    "Mi página principal responde con Access-Control-Allow-Origin: *." + _PROMPT_TAIL,
                    [res.shown_url], evidence,
                ))
            elif acac and is_main:
                out.append(Finding(
                    CHECK_ID, "cors-credentials", "CORS con credenciales para un origen específico", Severity.INFO,
                    f"Se permite que {acao} lea respuestas con las cookies del usuario. Está bien si ese origen "
                    "es tuyo; confirmalo.",
                    "Verificá que el origen permitido sea tuyo y que no se calcule copiando el Origin del pedido.",
                    f"Mi servidor permite CORS con credenciales para {acao}. Revisá en el código si ese valor está "
                    "fijo o si se copia del header Origin del pedido; si se copia, reemplazalo por una lista "
                    "explícita de orígenes permitidos.",
                    [res.shown_url], evidence,
                ))
        if not flagged:
            ctx.add_pass("CORS: no se recibieron headers permisivos (prueba pasiva, sin enviar Origin).")
        return _group_by_rule(out)


def _group_by_rule(findings: list[Finding]) -> list[Finding]:
    """Un hallazgo por regla, con todas las URLs afectadas: el mismo header en 26 JS no son 26 problemas."""
    grouped: dict[str, Finding] = {}
    for f in findings:
        first = grouped.setdefault(f.rule_id, f)
        if first is not f:
            first.locations.extend(loc for loc in f.locations if loc not in first.locations)
    return list(grouped.values())
