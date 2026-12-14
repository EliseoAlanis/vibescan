"""Detección de secretos expuestos en el HTML/JS/CSS que el sitio sirve a cualquiera.

Reglas:
- Los secretos se enmascaran en el momento de detectarlos: ningún Finding, log ni
  reporte contiene el valor completo.
- Nunca se usan, validan ni envían las claves a ningún lado (ni siquiera al proveedor).
"""
from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Callable

from ..models import Finding, Severity
from .base import PASIVO, Check, ScanContext

CHECK_ID = "secrets"
ENTROPY_THRESHOLD = 3.5
MAX_LOCATIONS = 10

SERVER_SECRET_FIX = (
    "1) Asumí que la clave ya está comprometida: revocala y generá una nueva en el panel del proveedor. "
    "2) Mové el código que la usa al servidor (Supabase Edge Function, API route o backend) y leela de una "
    "variable de entorno secreta del servidor. 3) Nunca la pongas en variables con prefijo VITE_, NEXT_PUBLIC_ "
    "o similares: esas terminan en el código que descarga el navegador."
)

SERVER_SECRET_PROMPT = (
    "En mi app hay una clave secreta de {provider} expuesta en el código que se envía al navegador (aparece en: "
    "{files}). No la copies ni la repitas en tu respuesta. Necesito que: 1) encuentres todos los lugares donde se "
    "usa, incluidas variables de entorno con prefijo VITE_, NEXT_PUBLIC_ o similares que terminan en el bundle del "
    "frontend; 2) muevas toda llamada que la use a código de servidor (una Supabase Edge Function, una API route o "
    "el backend) que la lea de una variable de entorno secreta; 3) cambies el frontend para que llame a ese "
    "endpoint, verificando que el usuario esté autenticado y limitando lo que puede hacer; 4) confirmes que la "
    "clave ya no aparece en ningún archivo del build. Yo voy a revocar la clave vieja y crear una nueva en el "
    "panel de {provider}."
)


@dataclass(frozen=True)
class SecretKind:
    rule_id: str
    title: str
    severity: Severity
    provider: str
    explanation: str
    fix: str = SERVER_SECRET_FIX
    prompt: str = SERVER_SECRET_PROMPT


def _server_secret(rule_id, title, severity, provider, impact) -> SecretKind:
    return SecretKind(rule_id, title, severity, provider, impact + " Cualquiera que abra tu sitio puede verla en el código.")


STRIPE_LIVE = _server_secret("stripe-secret-live", "Clave secreta de Stripe (modo live) expuesta", Severity.CRITICA, "Stripe",
                             "Con esta clave alguien puede operar tu cuenta de Stripe: ver clientes, crear cobros y hacer reembolsos.")
STRIPE_TEST = _server_secret("stripe-secret-test", "Clave secreta de Stripe (modo test) expuesta", Severity.MEDIA, "Stripe",
                             "Es de modo prueba (no mueve dinero real), pero da acceso a tus datos de prueba y suele indicar que la clave live se maneja igual.")
STRIPE_RESTRICTED = _server_secret("stripe-restricted-live", "Clave restringida de Stripe (live) expuesta", Severity.ALTA, "Stripe",
                                   "Da acceso a tu cuenta de Stripe con los permisos que le hayas asignado.")
OPENAI = _server_secret("openai-key", "Clave de API de OpenAI expuesta", Severity.CRITICA, "OpenAI",
                        "Con esta clave cualquiera puede usar tu cuenta de OpenAI y gastar tu crédito.")
ANTHROPIC = _server_secret("anthropic-key", "Clave de API de Anthropic expuesta", Severity.CRITICA, "Anthropic",
                           "Con esta clave cualquiera puede usar tu cuenta de Anthropic y gastar tu crédito.")
AWS_ID = _server_secret("aws-access-key-id", "ID de clave de acceso de AWS expuesto", Severity.ALTA, "AWS",
                        "Por sí solo no alcanza para entrar, pero casi siempre viaja junto a la clave secreta; con las dos, alguien puede usar tu cuenta de AWS.")
AWS_SECRET = _server_secret("aws-secret-key", "Clave secreta de AWS expuesta", Severity.CRITICA, "AWS",
                            "Junto con el ID de acceso, permite usar tu cuenta de AWS con los permisos de esa clave (leer buckets, crear servidores a tu costo).")
GITHUB = _server_secret("github-token", "Token de GitHub expuesto", Severity.CRITICA, "GitHub",
                        "Permite acceder a tus repositorios (incluido código privado) con los permisos del token.")
SLACK = _server_secret("slack-token", "Token de Slack expuesto", Severity.ALTA, "Slack",
                       "Permite leer o enviar mensajes en tu Slack según los permisos del token.")
SENDGRID = _server_secret("sendgrid-key", "Clave de API de SendGrid expuesta", Severity.CRITICA, "SendGrid",
                          "Permite mandar emails en nombre de tu dominio (ideal para phishing) y ver tus contactos.")
SUPABASE_SECRET = _server_secret("supabase-secret-key", "Clave secreta de Supabase (sb_secret_) expuesta", Severity.CRITICA, "Supabase",
                                 "Esta clave se saltea todas las políticas RLS: con ella cualquiera puede leer, modificar o borrar toda tu base de datos.")

PRIVATE_KEY = SecretKind(
    "private-key", "Clave privada (PEM) expuesta", Severity.CRITICA, "el servicio que use esa clave",
    "Hay una clave privada criptográfica dentro de un archivo que descarga cualquier visitante. Con ella alguien "
    "puede firmar o descifrar en tu nombre (tokens, certificados, accesos SSH, etc.).",
    "Revocá ese par de claves y generá uno nuevo. La clave privada solo debe vivir en el servidor o en un gestor "
    "de secretos, nunca en el frontend.",
    "En el código que mi app envía al navegador hay una clave privada PEM (aparece en: {files}). No la copies ni "
    "la repitas. Necesito que: 1) me digas para qué se usa (firmar tokens, un certificado, SSH, una cuenta de "
    "servicio de Google, etc.); 2) muevas toda operación que la use a código de servidor que la lea de una "
    "variable de entorno o gestor de secretos; 3) la elimines de todos los archivos del frontend y del build. "
    "Yo voy a revocar ese par de claves y generar uno nuevo.",
)

SUPABASE_SERVICE_ROLE = SecretKind(
    "supabase-service-role", "Clave service_role de Supabase expuesta", Severity.CRITICA, "Supabase",
    "La clave service_role se saltea TODAS las políticas RLS. Con ella cualquiera que abra tu sitio puede leer, "
    "modificar o borrar toda tu base de datos, incluidos los datos de todos tus usuarios.",
    "1) Rotá la clave ya (Supabase > Project Settings > API; si tu proyecto usa claves JWT, rotá el JWT secret). "
    "2) En el frontend usá solo la anon/publishable key. 3) Lo que de verdad necesite privilegios, movelo a una "
    "Edge Function que lea SUPABASE_SERVICE_ROLE_KEY de los secretos del servidor. 4) Verificá que todas las "
    "tablas tengan RLS activado.",
    "Mi frontend expone la clave service_role de Supabase (aparece en: {files}). No la copies ni la repitas. "
    "Necesito que: 1) elimines todo uso de la service_role en el código del cliente y uses solo la anon key; "
    "2) muevas a Supabase Edge Functions las operaciones que realmente necesitan privilegios de administrador, "
    "leyendo la clave desde los secretos de la función y verificando el usuario que llama; 3) revises que todas "
    "las tablas tengan RLS activado con políticas que limiten cada fila a su dueño; 4) confirmes que la clave ya "
    "no aparece en el build. Yo voy a rotar la clave en el panel de Supabase.",
)

SUPABASE_ANON = SecretKind(
    "supabase-anon-key", "Clave anon/publishable de Supabase (pública por diseño)", Severity.INFO, "Supabase",
    "Esta clave está pensada para estar en el frontend, así que no es un problema en sí. Lo que protege tus datos "
    "son las políticas RLS (Row Level Security): si alguna tabla no tiene RLS, cualquiera con esta clave puede "
    "leerla o modificarla.",
    "No hace falta ocultar esta clave. Verificá que TODAS las tablas del esquema public tengan RLS activado y "
    "políticas correctas. Probalo con `vibescan scan <host> --pruebas <config>` y dos usuarios de prueba que "
    "crees vos (README, sección Pruebas con usuarios): revisa RLS e IDOR en solo lectura.",
    "Revisá mi proyecto de Supabase: listá todas las tablas del esquema public e indicá cuáles tienen RLS "
    "desactivado o políticas demasiado abiertas (por ejemplo USING (true)). Para cada tabla proponé políticas RLS "
    "que limiten cada fila a su dueño (auth.uid()) y explicame qué datos quedarían expuestos hoy con la anon key. "
    "No cambies la anon key: es pública por diseño.",
)

GOOGLE_API = SecretKind(
    "google-api-key", "Clave de API de Google/Firebase visible", Severity.BAJA, "Google Cloud",
    "En apps con Firebase esta clave es pública por diseño (identifica tu proyecto). El riesgo es que no esté "
    "restringida y alguien la use para APIs pagas (como Maps) a tu costo, o que las reglas de Firestore/Storage "
    "estén abiertas.",
    "En Google Cloud Console restringila por dominio (HTTP referrers) y por API. Revisá que las reglas de "
    "seguridad de Firestore y Storage no permitan lectura/escritura pública.",
    "Mi app tiene una clave de API de Google/Firebase en el frontend (aparece en: {files}). No la copies. "
    "Explicame paso a paso cómo restringirla en Google Cloud Console por dominio y por API, y revisá las reglas "
    "de seguridad de Firestore y Storage del proyecto para que nadie pueda leer o escribir sin estar autenticado "
    "y autorizado.",
)

GEMINI_API = _server_secret(
    "gemini-api-key", "Clave de API de Gemini (Google AI) expuesta", Severity.ALTA, "Google AI Studio",
    "Tu código usa esta clave de Google para llamar a Gemini: con ella cualquiera puede usar tu cuota de Gemini "
    "a tu costo. Google pide no exponerla nunca del lado del cliente.")

GOOGLE_API_UNKNOWN = SecretKind(
    "google-api-key", "Clave de API de Google visible (sin contexto)", Severity.MEDIA, "Google Cloud",
    "No se pudo saber para qué API es. Si es de Firebase o Maps es pública por diseño y alcanza con restringirla; "
    "si habilita APIs pagas como Gemini, cualquiera puede usarla a tu costo.",
    "Confirmá en Google Cloud Console (APIs y servicios > Credenciales) qué APIs habilita esta clave. Si es para "
    "Gemini u otra API paga, movela al servidor y rotala. Si es de Firebase o Maps, restringila por dominio "
    "(HTTP referrers) y por API.",
    "Mi frontend tiene una clave de API de Google (aparece en: {files}). No la copies. Ayudame a confirmar para "
    "qué API se usa en el código. Si es para Gemini u otra API paga, mové esas llamadas a una función del "
    "servidor que lea la clave de una variable de entorno, y decime cómo rotarla. Si es de Firebase o Maps, "
    "explicame cómo restringirla por dominio y por API.",
)

# Contexto de una clave AIza. Gemini: SDK @google/genai (GoogleGenAI), el SDK anterior (GoogleGenerativeAI), el
# endpoint generativelanguage.googleapis.com y los nombres de modelo gemini-*. Cerca de la clave basta con la
# palabra "gemini" (GEMINI_API_KEY de Vite). Firebase y Maps: su config o su script, cerca de la clave.
GOOGLE_CONTEXT = 300
GEMINI_NEAR_RE = re.compile(r"(?i)gemini|generativelanguage\.googleapis|GoogleGen(?:AI|erativeAI)")
GEMINI_SDK_RE = re.compile(r"generativelanguage\.googleapis\.com|\bGoogleGen(?:AI|erativeAI)\b|@google/genai")
GOOGLE_PUBLIC_NEAR_RE = re.compile(
    r"(?i)authDomain|firebaseapp\.com|firebaseConfig|messagingSenderId|storageBucket|appspot\.com|"
    r"maps\.googleapis|maps/api/js|google\.maps|maps\.")


def _google_kind(text: str, start: int, end: int) -> SecretKind:
    """Una clave AIza tiene el mismo formato para Firebase, Maps y Gemini: decide el contexto, y el contexto
    solo puede subir la severidad (una clave de Firebase sin restringir también sirve para Gemini)."""
    near = text[max(0, start - GOOGLE_CONTEXT):end + GOOGLE_CONTEXT]
    if GEMINI_NEAR_RE.search(near):
        return GEMINI_API
    if GOOGLE_PUBLIC_NEAR_RE.search(near):
        return GOOGLE_API
    if GEMINI_SDK_RE.search(text):
        return GEMINI_API
    return GOOGLE_API_UNKNOWN


JWT_GENERIC = SecretKind(
    "jwt-embedded", "Token JWT embebido en el código", Severity.BAJA, "el servicio que emitió el token",
    "Hay un token JWT dentro del código del frontend. Puede ser un token de acceso (por ejemplo de pruebas) que "
    "sigue siendo válido y permite actuar como ese usuario o servicio.",
    "Revisá qué es. Si es un token de acceso, invalidalo y no lo guardes en el código: los tokens se obtienen al "
    "iniciar sesión.",
    "En el código del frontend de mi app hay un token JWT fijo (aparece en: {files}). No lo copies. Decime de dónde "
    "sale, si es un token de acceso, y reemplazalo por el flujo correcto (obtener el token al iniciar sesión, nunca "
    "hardcodeado).",
)

GENERIC = SecretKind(
    "generic-high-entropy", "Posible secreto en el código (valor aleatorio con nombre de clave)", Severity.MEDIA,
    "el servicio correspondiente",
    "Encontramos un valor que parece aleatorio asignado a una variable con nombre de secreto (token, password, "
    "api key...). Puede ser una clave real que cualquiera ve en el código de tu sitio.",
    "Confirmá qué es. Si es un secreto, rotalo y movelo al servidor; si es un valor público, podés ignorar este hallazgo.",
    "En el código del frontend de mi app hay un valor que parece un secreto (aparece en: {files}). No lo copies. "
    "Decime qué es y, si es una credencial, movela a una función de servidor que la lea de una variable de entorno "
    "secreta, y asegurate de que no quede en el build.",
)


AUTH_HEADER = SecretKind(
    "auth-header-secret", "Credencial fija en un header de autorización", Severity.MEDIA,
    "el servicio que recibe el header",
    "El código del frontend manda una credencial escrita en el código (Authorization: Bearer o x-api-key). "
    "Si es la clave de una API paga (un LLM, por ejemplo), cualquiera que abra tu sitio puede copiarla y usarla "
    "a tu costo.",
    "Confirmá de qué servicio es. Si es una clave de servidor, rotala y mové la llamada a una función del "
    "servidor que la lea de una variable de entorno; el navegador llama a tu función, no a la API.",
    "En el frontend de mi app hay una credencial fija en un header de autorización (aparece en: {files}). No la "
    "copies. Decime a qué servicio corresponde y, si es una clave de servidor, mové esa llamada a una función "
    "del servidor que la lea de una variable de entorno secreta, y asegurate de que no quede en el build.",
)


def _decode_jwt_payload(token: str) -> dict | None:
    try:
        part = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:  # noqa: BLE001
        return None
    return data if isinstance(data, dict) else None


def _jwt_kind(token: str) -> SecretKind | None:
    payload = _decode_jwt_payload(token)
    if payload is None:
        return None
    role = str(payload.get("role", "")).lower()
    if role == "service_role":
        return SUPABASE_SERVICE_ROLE
    if role == "anon":
        return SUPABASE_ANON
    return JWT_GENERIC


def _stripe_kind(value: str) -> SecretKind:
    if value.startswith("rk_live_"):
        return STRIPE_RESTRICTED
    if "_live_" in value:
        return STRIPE_LIVE
    return STRIPE_TEST


@dataclass(frozen=True)
class SecretRule:
    pattern: re.Pattern
    resolve: Callable[[str], SecretKind | None]
    group: int = 0
    show_raw: bool = False  # solo para encabezados PEM, que no son secretos en sí


def _static(kind: SecretKind) -> Callable[[str], SecretKind]:
    return lambda _value: kind


# Orden: de lo más específico a lo más general (los solapamientos se descartan).
RULES: list[SecretRule] = [
    SecretRule(re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
               _static(PRIVATE_KEY), show_raw=True),
    SecretRule(re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}"), _static(ANTHROPIC)),
    SecretRule(re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"),
               _static(OPENAI)),
    SecretRule(re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,247}\b"), _stripe_kind),
    SecretRule(re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{20,}"), _static(SUPABASE_SECRET)),
    SecretRule(re.compile(r"\bsb_publishable_[A-Za-z0-9_\-]{20,}"), _static(SUPABASE_ANON)),
    SecretRule(re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"), _static(GITHUB)),
    SecretRule(re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), _static(SLACK)),
    SecretRule(re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), _static(SENDGRID)),
    SecretRule(re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), _static(AWS_ID)),
    SecretRule(re.compile(r"(?i)aws[a-z0-9_\-.]{0,30}?(?:secret|sk)[a-z0-9_\-.]{0,30}?[\"']?\s*[:=]\s*[\"'`]([A-Za-z0-9/+=]{40})[\"'`]"),
               _static(AWS_SECRET), group=1),
    SecretRule(re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), _static(GOOGLE_API)),
    SecretRule(re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{10,}"), _jwt_kind),
]

GENERIC_RE = re.compile(
    r"""(?ix)
    (?<![a-z0-9_$])  # el nombre arranca al inicio de un identificador (evita costo cuadrático)
    (?P<name>[a-z0-9_$]*(?:secret|token|api[_-]?key|apikey|passw(?:or)?d|pwd|private[_-]?key|access[_-]?key)[a-z0-9_]*)
    ["']?\s*(?:=|:|=>)\s*
    (?P<q>["'`])(?P<value>[^"'`\s]{16,200})(?P=q)
    """
)
# Credencial literal en un header (fetch a una API de LLM desde el navegador): el valor que sigue a "Bearer "
# dentro de un string, o el de un header x-api-key. GENERIC_RE no los ve: "Bearer <clave>" tiene un espacio y el
# minificador pierde el nombre de la variable. MEDIA hasta medir sus falsos positivos en el lab.
AUTH_HEADER_RE = re.compile(
    r"""(?ix)
    ["'`]Bearer\s+(?P<bearer>[A-Za-z0-9._~+/\-]{20,300}=*)["'`]
    | (?P<hname>x-api-key|x-goog-api-key|api-key)["'`]?\s*:\s*["'`](?P<apikey>[^"'`\s]{16,200})["'`]
    """
)
PLACEHOLDER_HINTS = (
    "your", "example", "xxxx", "placeholder", "changeme", "change_me", "dummy", "sample", "insert",
    "replace", "todo", "<", ">", "${", "{{", "process.env", "import.meta",
)


# Palabras en minúscula unidas por guiones, guiones bajos, puntos o barras, sin dígitos: códigos de error de un SDK
# ("invalid-id-token", "user-token-expired") o hostnames ("securetoken.googleapis.com"). Tienen entropía alta por
# la variedad de letras, pero no son aleatorios. Se mira la forma del valor, no el nombre de la variable: un token
# real en una variable *_TOKEN casi siempre trae dígitos o mayúsculas y sigue saliendo.
READABLE_RE = re.compile(r"[a-z]+(?:[-_./][a-z]+)+")


# Una contraseña sí puede ser una frase legible ("mi-clave-super-secreta"). Con un nombre de contraseña o secreto,
# el valor legible se descarta solo si sus palabras ya están en el nombre, como en las constantes de error de un
# SDK: PASSWORD_DOES_NOT_MEET_REQUIREMENTS = "password-does-not-meet-requirements".
PASSWORD_NAME_RE = re.compile(r"passw|pwd|secret|private", re.I)


def _words(text: str) -> set[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)  # camelCase -> camel Case
    return {w.lower() for w in re.split(r"[^A-Za-z0-9]+", spaced) if w}


def looks_readable(value: str, name: str = "") -> bool:
    if READABLE_RE.fullmatch(value) is None:
        return False
    if PASSWORD_NAME_RE.search(name):
        return _words(value) <= _words(name)
    return True


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in Counter(value).values())


def looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    return any(h in low for h in PLACEHOLDER_HINTS) or low.startswith(("http://", "https://", "/", "./"))


def mask_secret(value: str) -> str:
    n = len(value)
    head = min(8, max(2, n // 4))
    tail = 4 if n >= 20 else 2
    return f"{value[:head]}...{value[-tail:]} ({n} caracteres)"


@dataclass
class SecretHit:
    kind: SecretKind
    value: str  # solo vive en memoria durante el chequeo; nunca sale de este módulo
    masked: str
    line: int
    column: int
    label: str = ""


def _line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    column = offset - (text.rfind("\n", 0, offset) + 1) + 1
    return line, column


def find_secrets(text: str) -> list[SecretHit]:
    taken: list[tuple[int, int]] = []
    hits: list[SecretHit] = []

    def overlaps(start: int, end: int) -> bool:
        return any(start < e and s < end for s, e in taken)

    for rule in RULES:
        for m in rule.pattern.finditer(text):
            start, end = m.span(rule.group)
            value = m.group(rule.group)
            if overlaps(start, end):
                continue
            kind = rule.resolve(value)
            if kind is None:
                continue
            if kind is GOOGLE_API:
                kind = _google_kind(text, start, end)
            taken.append((start, end))
            line, col = _line_col(text, start)
            masked = value if rule.show_raw else mask_secret(value)
            hits.append(SecretHit(kind, value, masked, line, col))

    for m in AUTH_HEADER_RE.finditer(text):
        group = "bearer" if m.group("bearer") else "apikey"
        start, end = m.span(group)
        value = m.group(group)
        if overlaps(start, end) or looks_like_placeholder(value) or shannon_entropy(value) < ENTROPY_THRESHOLD:
            continue
        taken.append((start, end))
        line, col = _line_col(text, start)
        label = "Authorization: Bearer" if group == "bearer" else m.group("hname")
        hits.append(SecretHit(AUTH_HEADER, value, mask_secret(value), line, col, label=label))

    for m in GENERIC_RE.finditer(text):
        start, end = m.span("value")
        value = m.group("value")
        if (overlaps(start, end) or looks_like_placeholder(value) or looks_readable(value, m.group("name"))
                or shannon_entropy(value) < ENTROPY_THRESHOLD):
            continue
        taken.append((start, end))
        line, col = _line_col(text, start)
        hits.append(SecretHit(GENERIC, value, mask_secret(value), line, col, label=m.group("name")[:60]))
    return hits


class SecretsCheck(Check):
    id = CHECK_ID
    mode = PASIVO
    name = "Secretos expuestos"

    def run(self, ctx: ScanContext) -> list[Finding]:
        grouped: dict[tuple[str, str], dict] = {}
        for res in ctx.snapshot.resources:
            if not res.result.body:
                continue
            for hit in find_secrets(res.text):
                key = (hit.kind.rule_id, hit.value)
                entry = grouped.setdefault(key, {"hit": hit, "locations": [], "files": []})
                if entry["hit"].kind is GOOGLE_API_UNKNOWN and hit.kind is not GOOGLE_API_UNKNOWN:
                    entry["hit"] = hit  # la misma clave con contexto en otro archivo: gana la más específica
                if len(entry["locations"]) < MAX_LOCATIONS:
                    entry["locations"].append(f"{res.url} (línea {hit.line}, columna {hit.column})")
                if res.url not in entry["files"]:
                    entry["files"].append(res.url)

        # Una clave de Google que en otro archivo se ve usada con Gemini es la de Gemini: no va dos veces.
        for (rule_id, value), entry in list(grouped.items()):
            gemini = grouped.get((GEMINI_API.rule_id, value))
            if gemini is not None and entry["hit"].kind is GOOGLE_API_UNKNOWN:
                gemini["locations"] = (gemini["locations"] + entry["locations"])[:MAX_LOCATIONS]
                gemini["files"] += [f for f in entry["files"] if f not in gemini["files"]]
                del grouped[(rule_id, value)]

        findings: list[Finding] = []
        for entry in grouped.values():
            hit: SecretHit = entry["hit"]
            kind = hit.kind
            evidence = f"{hit.label} = {hit.masked}" if hit.label else hit.masked
            findings.append(Finding(
                CHECK_ID, kind.rule_id, kind.title, kind.severity, kind.explanation, kind.fix,
                kind.prompt.format(provider=kind.provider, files=", ".join(entry["files"])),
                entry["locations"], evidence,
            ))
        snap = ctx.snapshot
        if not findings and snap.resources and not snap.incomplete and not snap.partial:
            # Sin pase si algún archivo no bajó o se cortó: el secreto puede estar justo en lo que faltó.
            ctx.add_pass("No se encontraron secretos conocidos en el HTML/JS/CSS analizado.")
        return findings
