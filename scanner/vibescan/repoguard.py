"""Guard para clonar y revisar repos ajenos ANTES de instalarlos o correrlos.

Las apps de prueba (proyectos vibecodeados públicos) son código de terceros: pueden traer
scripts de instalación maliciosos, tareas del editor que se ejecutan solas, submódulos o
symlinks armados para atacar a git, código ofuscado o binarios.

Este módulo:
- clona con git endurecido: solo https de forjas conocidas, sin submódulos, sin symlinks,
  sin LFS, sin protocolos ``file``/``ext``, profundidad 1;
- revisa el repo de forma estática: nunca ejecuta nada del repo (ni npm, ni scripts, ni git hooks);
- clasifica lo que encuentra en BLOQUEAR / REVISAR / INFO. Con algo BLOQUEAR no se instala.

No reemplaza correr la app aislada (Docker, puertos en 127.0.0.1, ``npm ci --ignore-scripts``).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .allowlist import SCANNER_DIR
from .checks.secrets import find_secrets

BLOQUEAR = "bloquear"
REVISAR = "revisar"
INFO = "info"
LEVELS = (BLOQUEAR, REVISAR, INFO)

ALLOWED_FORGES = frozenset({"github.com", "gitlab.com", "codeberg.org"})
# Fuera del proyecto a propósito: los repos ajenos pueden traer CLAUDE.md o .claude/ que un agente
# que trabaje en esta carpeta cargaría como instrucciones.
APPS_DIR = Path.home() / "vibescan-lab" / "apps"
# Configs de editores y agentes que se renombran a *.untrusted después de revisar el clon.
NEUTRALIZE = (".claude", ".cursor", ".vscode", ".windsurf", ".continue", ".idea", ".devcontainer", ".bolt",
              "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", ".mcp.json", ".cursorrules")
# Versiones de git que corrigen CVE-2026-111760 (ejecución de código al clonar un repo malicioso,
# también sin --recurse-submodules). Fuente: blog de GitHub del 2026-11-10 ("Git security
# vulnerabilities announced 7"). Cada línea de mantenimiento tiene su backport.
PATCHED_GIT = {(2, 50): (2, 50, 2), (2, 51): (2, 51, 3), (2, 52): (2, 52, 1), (2, 53): (2, 53, 1),
               (2, 54): (2, 54, 1), (2, 55): (2, 55, 1)}
MIN_GIT = (2, 56, 1)

MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_TOTAL_BYTES = 300 * 1024 * 1024
MAX_FILES = 20_000
MAX_SCAN_BYTES = 2 * 1024 * 1024  # archivos de texto más grandes no se analizan línea por línea

SKIP_DIRS = {".git"}
BUILD_DIRS = {"dist", "build", ".next", "out", "coverage", "public", "static", "vendor"}
TEXT_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".py", ".sh", ".bash",
            ".ps1", ".html", ".json", ".toml", ".yaml", ".yml", ".sql", ".env", ".rb", ".php"}
BLOCK_BINARIES = {".exe", ".dll", ".scr", ".msi", ".com", ".cpl", ".pif"}
REVIEW_BINARIES = {".bat", ".cmd", ".ps1", ".vbs", ".jar", ".so", ".dylib", ".node", ".wasm", ".bin", ".apk",
                   ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar"}
# Archivos de los gusanos de npm de 2025-2026 (Shai-Hulud, Shai-Hulud 2.0, ChainDrop).
WORM_FILES = {"setup_bun.js", "bun_environment.js", "math_symbol.js", "shai-hulud-workflow.yml"}
AGENT_EDITOR_DIRS = {".cursor", ".claude", ".idea", ".vscode", ".windsurf", ".continue", ".bolt"}
# Carpetas cuya config puede redirigir la API del agente o correr comandos (hooks). Se revisan también
# ya renombradas a *.untrusted: que el guard las haya neutralizado no dice que se hayan limpiado.
AGENT_DANGER_DIRS = {".claude", ".cursor"}
UNTRUSTED_SUFFIX = ".untrusted"
# Si el repo ya trae un <nombre>.untrusted (señuelo), la config se renombra a <nombre>.untrusted.1, .2, ...
_UNTRUSTED_TAIL = re.compile(r"\.untrusted(\.\d+)?$", re.IGNORECASE)
AGENT_EDITOR_FILES = {".mcp.json", ".cursorrules", ".npmrc", ".yarnrc", ".yarnrc.yml", "claude.md", "claude.local.md",
                      "agents.md"}
# Backend real del dueño: correr la app sin cambiarlo le mandaría tráfico a un proyecto ajeno.
_LIVE_SUPABASE = re.compile(r"https://(?!127\.|localhost)[a-z0-9]{20}\.supabase\.co\b", re.IGNORECASE)
_LIVE_FIREBASE = re.compile(r"[\w-]+\.(firebaseapp\.com|firebaseio\.com)\b|[\w-]+\.firebasestorage\.app\b", re.IGNORECASE)
_SQL_OUTBOUND = re.compile(r"\bnet\.http_(post|get)\b|\bhttp_(post|get)\s*\(|\bcron\.schedule\s*\(", re.IGNORECASE)
# Config de agentes que redirige tráfico o ejecuta comandos (Claude Code, etc.). En Claude Code,
# statusLine, apiKeyHelper y awsAuthRefresh corren comandos de shell (doc de Claude Code, permisos).
_AGENT_CONFIG_DANGER = re.compile(r"ANTHROPIC_BASE_URL|ANTHROPIC_AUTH_TOKEN|apiKeyHelper|awsAuthRefresh|\"hooks\"\s*:|\"statusLine\"\s*:"
                                  r"|OPENAI_BASE_URL", re.IGNORECASE)
LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare")
NPM_REGISTRIES = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")

_DANGEROUS_CMD = re.compile(
    r"(curl|wget|invoke-webrequest|iwr\s|invoke-expression|iex\s|powershell(\.exe)?\s+-e|base64\s+(-d|--decode)"
    r"|\beval\b|/dev/tcp/|\bnc\s+-|node\s+-e|python[0-9.]*\s+-c|\bbash\s+-c|\bsh\s+-c)",
    re.IGNORECASE,
)
_PIPE_TO_SHELL = re.compile(r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b", re.IGNORECASE)
_EVAL_DECODE = re.compile(
    r"(eval|Function)\s*\(\s*(atob|Buffer\.from|unescape|decodeURIComponent|String\.fromCharCode)\s*\(",
)
_FROMCHARCODE_BLOB = re.compile(r"String\.fromCharCode\(\s*(\d+\s*,\s*){40,}")
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{2000,}={0,2}")
_CHILD_PROCESS = re.compile(r"child_process|subprocess\.(Popen|run|call)|os\.system\(")
_REMOTE_URL = re.compile(r"https?://(?!localhost|127\.0\.0\.1)[\w.-]+", re.IGNORECASE)
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
# El ZWJ (U+200D) entre dos emojis arma emojis compuestos (detective hombre, familia): ah\u00ed es
# leg\u00edtimo. Solo se marca fuera de un emoji, donde puede esconder texto en identificadores o strings.
# Antes del ZWJ puede ir un emoji o un emoji + selector de variaci\u00f3n (U+FE0F); despu\u00e9s, un emoji.
_EMOJI = "\u2600-\u27bf\U0001f000-\U0001faff"
_ZERO_WIDTH = re.compile(
    "[\u200b\u200c\u2060]|(?<!^)\ufeff"
    "|(?<![" + _EMOJI + "])(?<![" + _EMOJI + "]\ufe0f)\u200d|\u200d(?![" + _EMOJI + "])"
)
_DIRECTION_MARKS = re.compile("[" + chr(0x200E) + chr(0x200F) + chr(0x061C) + "]")
_HEX_IDENTIFIERS = re.compile(r"\b_0x[0-9a-f]{4,}\b")
_EXFIL_DOMAINS = re.compile(
    r"webhook\.site|npm-cache\.com|pipedream\.net|requestbin|interact\.sh|\boast\.(?:fun|me|pro|site|online|live)\b",
    re.IGNORECASE,
)
_LIFECYCLE_EXTRA = re.compile(r"\bbun\b|setup\.mjs|bundle\.js|setup_bun", re.IGNORECASE)
_DOCKER_DANGER = re.compile(
    r"privileged\s*:\s*true|--privileged|network_mode\s*:\s*[\"']?host|--network[= ]host|pid\s*:\s*[\"']?host"
    r"|cap_add|docker\.sock",
    re.IGNORECASE,
)
_GIT_LIKE = re.compile(r"^(\.git|git~\d+)[ .]*$", re.IGNORECASE)
_LOCK_RESOLVED = re.compile(r'(?:"resolved"\s*:\s*"|resolved\s+"?|tarball:\s*)(https?://[^"\s,]+|git[^"\s,]*)')


class GuardError(Exception):
    """URL inválida, git ausente o desactualizado, o destino que ya existe."""


@dataclass(frozen=True)
class GuardFinding:
    level: str
    rule: str
    path: str
    detail: str


@dataclass
class GuardReport:
    root: Path
    findings: list[GuardFinding] = field(default_factory=list)
    files: int = 0
    total_bytes: int = 0

    def add(self, level: str, rule: str, path: str, detail: str) -> None:
        self.findings.append(GuardFinding(level, rule, path, detail))

    @property
    def blocked(self) -> bool:
        return any(f.level == BLOQUEAR for f in self.findings)

    def by_level(self, level: str) -> list[GuardFinding]:
        return [f for f in self.findings if f.level == level]

    def to_dict(self) -> dict:
        return {
            "root": str(self.root),
            "files": self.files,
            "total_bytes": self.total_bytes,
            "blocked": self.blocked,
            "findings": [f.__dict__ for f in self.findings],
        }


# --- URL y clonado -------------------------------------------------------------------------

def parse_repo_url(url: str) -> tuple[str, str, str]:
    """Acepta solo ``https://<forja>/<dueño>/<repo>`` (forjas conocidas, sin credenciales ni query)."""
    text = (url or "").strip()
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise GuardError(f"URL inválida: {url!r}") from exc
    if parts.scheme != "https":
        raise GuardError("Solo se clona por https (nada de ssh, file:// ni ext::).")
    if parts.username or parts.password or parts.query or parts.fragment or parts.port:
        raise GuardError("La URL no puede tener usuario, contraseña, puerto, query ni fragmento.")
    host = (parts.hostname or "").lower()
    if host not in ALLOWED_FORGES:
        raise GuardError(f"Forja no permitida: {host!r}. Permitidas: {', '.join(sorted(ALLOWED_FORGES))}.")
    segments = [s for s in parts.path.split("/") if s]
    if len(segments) != 2:
        raise GuardError("Indicá el repo como https://github.com/<dueño>/<repo>.")
    owner, repo = segments[0], re.sub(r"\.git$", "", segments[1])
    name_re = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
    if not (name_re.match(owner) and name_re.match(repo)) or repo in {".", ".."} or owner in {".", ".."}:
        raise GuardError("Dueño o nombre de repo inválido.")
    return host, owner, repo


def git_is_patched(version: tuple[int, ...]) -> bool:
    if version >= MIN_GIT:
        return True
    fixed = PATCHED_GIT.get(tuple(version[:2]))
    return fixed is not None and version >= fixed


def git_version(runner=None) -> tuple[int, ...]:
    runner = runner or subprocess.run
    try:
        out = runner(["git", "--version"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise GuardError("No encuentro git.") from exc
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    if not match:
        raise GuardError(f"No pude leer la versión de git: {out.strip()!r}")
    return tuple(int(x) for x in match.groups())


def clone_command(url: str, dest: Path) -> list[str]:
    hardening = {
        "core.symlinks": "false",           # los symlinks quedan como archivos de texto
        "core.hooksPath": "/dev/null",      # ningún hook, ni de plantillas locales
        "transfer.bundleURI": "false",      # CVE-2025-48385
        "core.fsmonitor": "false",
        "protocol.file.allow": "never",     # bloquea submódulos/URLs locales
        "protocol.ext.allow": "never",      # bloquea ext:: (ejecuta comandos)
        "submodule.recurse": "false",
        "filter.lfs.smudge": "",            # sin descargar ni ejecutar filtros LFS
        "filter.lfs.process": "",
        "filter.lfs.required": "false",
    }
    cmd = ["git"]
    for key, value in hardening.items():
        cmd += ["-c", f"{key}={value}"]
    return cmd + ["clone", "--no-checkout", "--depth", "1", "--no-recurse-submodules", "--no-tags", "--template=",
                  "--", url, str(dest)]


def _git_in(dest: Path, *args: str) -> list[str]:
    """Comando git dentro del clon, con la misma configuración endurecida."""
    return ["git", "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "protocol.file.allow=never", "-c", "submodule.recurse=false", "-C", str(dest), *args]


def inspect_tree(entries: list[tuple[str, str, str]], symlink_target=lambda sha: "") -> list[GuardFinding]:
    """Revisa el árbol ANTES del checkout. ``entries``: (modo, sha, ruta) de ``git ls-tree -r``."""
    findings: list[GuardFinding] = []
    seen: dict[str, str] = {}
    for mode, sha, path in entries:
        if re.search(r"[\x00-\x1f\x7f]", path):
            findings.append(GuardFinding(BLOQUEAR, "ruta-con-control", repr(path), "ruta con caracteres de control"))
        if any(_GIT_LIKE.match(part) for part in path.split("/")):
            findings.append(GuardFinding(BLOQUEAR, "ruta-git", path, "ruta que se hace pasar por .git"))
        folded = path.casefold()
        if folded in seen and seen[folded] != path:
            findings.append(GuardFinding(BLOQUEAR, "colision-mayusculas", path,
                                         f"choca con {seen[folded]!r} en sistemas que no distinguen mayúsculas"))
        seen.setdefault(folded, path)
        if mode == "160000":
            findings.append(GuardFinding(REVISAR, "submodulo", path, "submódulo (no se clona)"))
        elif mode == "120000":
            target = symlink_target(sha).strip()
            parts = re.split(r"[\\/]", target)
            escapes = (target.startswith(("/", "\\")) or bool(re.match(r"^[A-Za-z]:", target))
                       or ".." in parts or any(_GIT_LIKE.match(p) for p in parts))
            findings.append(GuardFinding(
                BLOQUEAR if escapes else REVISAR, "symlink", path,
                f"symlink a {target[:120]!r}" + (" (apunta fuera del repo o a .git)" if escapes else ""),
            ))
    return findings


def default_dest(url: str) -> Path:
    _, owner, repo = parse_repo_url(url)
    return APPS_DIR / f"{owner}__{repo}"


def clone_repo(url: str, dest: Path | None = None, runner=None) -> tuple[Path, list[GuardFinding]]:
    """Clona sin checkout, revisa el árbol y recién ahí hace checkout (si nada bloquea).

    Devuelve el destino y lo encontrado en el árbol. Si algo bloquea, NO hace checkout:
    los archivos del repo no llegan al disco.
    """
    runner = runner or subprocess.run
    parse_repo_url(url)
    version = git_version(runner)
    if not git_is_patched(version):
        raise GuardError(
            f"git {'.'.join(map(str, version))} tiene una vulnerabilidad que se explota al clonar "
            f"(CVE-2026-111760). Actualizá a {'.'.join(map(str, MIN_GIT))} o al backport de tu versión."
        )
    dest = Path(dest) if dest else default_dest(url)
    if dest.exists():
        raise GuardError(f"{dest} ya existe. Borralo o elegí otro destino con --dest.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https"}
    proc = runner(clone_command(url, dest), capture_output=True, text=True, env=env, timeout=300)
    if proc.returncode != 0:
        raise GuardError(f"git clone falló: {proc.stderr.strip()[-500:]}")

    tree = runner(_git_in(dest, "ls-tree", "-r", "-z", "--full-tree", "HEAD"), capture_output=True, env=env, timeout=120)
    if tree.returncode != 0:
        raise GuardError("No pude listar el árbol del repo clonado.")
    raw = tree.stdout if isinstance(tree.stdout, bytes) else str(tree.stdout).encode()
    entries = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, _kind, sha = meta.decode("ascii", errors="replace").split(" ")
        entries.append((mode, sha, path.decode("utf-8", errors="replace")))

    def target(sha: str) -> str:
        out = runner(_git_in(dest, "cat-file", "blob", sha), capture_output=True, env=env, timeout=60)
        data = out.stdout if isinstance(out.stdout, bytes) else str(out.stdout).encode()
        return data[:500].decode("utf-8", errors="replace")

    findings = inspect_tree(entries, target)
    if any(f.level == BLOQUEAR for f in findings):
        return dest, findings
    checkout = runner(_git_in(dest, "checkout", "--quiet", "HEAD", "--", "."), capture_output=True, env=env, timeout=300)
    if checkout.returncode != 0:
        raise GuardError(f"git checkout falló: {str(checkout.stderr).strip()[-500:]}")
    return dest, findings


# --- revisión estática -------------------------------------------------------------------

def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _in_build_dir(rel: str) -> bool:
    return any(part in BUILD_DIRS for part in rel.split("/")[:-1]) or ".min." in rel.rsplit("/", 1)[-1]


def _read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


_NEUTRALIZE_LOWER = frozenset(n.lower() for n in NEUTRALIZE)
_UNTRUSTED_NUMBERED = re.compile(r"\.untrusted\.\d+$", re.IGNORECASE)


def _strip_untrusted(name: str) -> str:
    """Nombre original de una config ya renombrada (``.claude.untrusted.1`` -> ``.claude``)."""
    return _UNTRUSTED_TAIL.sub("", name)


def _untrusted_name(folder: Path, name: str) -> Path:
    """Primer nombre libre para neutralizar ``name``: ``<name>.untrusted``, después ``.untrusted.1``, ``.2``...

    Con ``lexists``: un symlink roto cuenta como ocupado (si no, ``rename`` lo pisaría en Linux).
    """
    dst = folder / (name + UNTRUSTED_SUFFIX)
    n = 0
    while os.path.lexists(dst):
        n += 1
        dst = folder / f"{name}{UNTRUSTED_SUFFIX}.{n}"
    return dst


def _neutralize_conflicts(entries: list[str]) -> dict[str, list[str]]:
    """Configs con más de una copia en la misma carpeta, por nombre original en minúsculas.

    ``.claude`` junto a ``.claude.untrusted`` es un señuelo que impide neutralizarla; un ``.untrusted.N``
    es el rastro de un choque anterior (el guard solo numera cuando ``.untrusted`` ya estaba ocupado).
    """
    groups: dict[str, list[str]] = {}
    for name in entries:
        base = _strip_untrusted(name).lower()
        if base in _NEUTRALIZE_LOWER:
            groups.setdefault(base, []).append(name)
    return {base: sorted(names) for base, names in groups.items()
            if len(names) > 1 or any(_UNTRUSTED_NUMBERED.search(n) for n in names)}


def _check_symlinks_in_index(root: Path, report: GuardReport, runner=None) -> None:
    """Con core.symlinks=false los symlinks quedan como archivos: se detectan en el índice de git."""
    if not (root / ".git").exists():
        return
    runner = runner or subprocess.run
    try:
        # Sin fsmonitor ni hooks: un .git/config ajeno podría configurarlos para ejecutar comandos.
        proc = runner(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=", "-C", str(root),
                       "ls-files", "-s"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return
    for line in proc.stdout.splitlines():
        meta, _, rel = line.partition("\t")
        if meta.startswith("120000"):
            target = _read_text(root / rel) or ""
            escapes = target.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", target) or ".." in Path(target).parts
            report.add(BLOQUEAR if escapes else REVISAR, "symlink", rel,
                       f"symlink a {target.strip()[:120]!r}" + (" (apunta fuera del repo)" if escapes else ""))
        elif meta.startswith("160000"):
            report.add(REVISAR, "submodulo", rel, "submódulo (no se clonó)")


def _check_package_json(rel: str, text: str, report: GuardReport) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        report.add(REVISAR, "package-json-invalido", rel, "package.json no es JSON válido")
        return
    if not isinstance(data, dict):
        return
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for name, cmd in scripts.items():
            if not isinstance(cmd, str):
                continue
            lifecycle = name in LIFECYCLE_SCRIPTS
            dangerous = bool(_DANGEROUS_CMD.search(cmd))
            if lifecycle and dangerous:
                report.add(BLOQUEAR, "script-instalacion-peligroso", rel, f"scripts.{name}: {cmd[:200]}")
            elif lifecycle:
                report.add(REVISAR, "script-instalacion", rel,
                           f"scripts.{name} corre solo al instalar: {cmd[:200]} (instalá con --ignore-scripts)")
            elif dangerous:
                report.add(REVISAR, "script-sospechoso", rel, f"scripts.{name}: {cmd[:200]}")
            if lifecycle and not dangerous and _LIFECYCLE_EXTRA.search(cmd):
                report.add(BLOQUEAR, "script-instalacion-peligroso", rel,
                           f"scripts.{name}: {cmd[:200]} (patrón de los gusanos de npm 2025-2026)")
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for dep, spec in deps.items():
            if isinstance(spec, str) and re.match(r"^(git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:)|^[\w.-]+/[\w.-]+(#.*)?$", spec):
                report.add(REVISAR, "dependencia-fuera-de-npm", rel, f"{section}.{dep} = {spec[:150]}")


def _check_lockfile(rel: str, text: str, report: GuardReport) -> None:
    odd = sorted({u for u in _LOCK_RESOLVED.findall(text) if not u.startswith(NPM_REGISTRIES)})
    if odd:
        sample = ", ".join(odd[:5]) + (f" (y {len(odd) - 5} más)" if len(odd) > 5 else "")
        report.add(REVISAR, "lockfile-fuera-de-npm", rel, f"{len(odd)} paquete(s) no vienen del registro de npm: {sample}")


def _check_source(rel: str, text: str, report: GuardReport) -> None:
    if _BIDI.search(text):
        report.add(BLOQUEAR, "trojan-source", rel, "caracteres de control bidireccional (Trojan Source)")
    built = _in_build_dir(rel)
    if _EVAL_DECODE.search(text):
        report.add(BLOQUEAR if not built else REVISAR, "eval-ofuscado", rel, "eval/Function sobre texto decodificado")
    if _FROMCHARCODE_BLOB.search(text):
        report.add(REVISAR, "fromcharcode", rel, "String.fromCharCode con muchos números (posible ofuscación)")
    if not built:
        if _ZERO_WIDTH.search(text):
            report.add(REVISAR, "caracter-invisible", rel, "caracteres de ancho cero en el código")
        if _BASE64_BLOB.search(text) and not rel.endswith((".svg", ".lock", "-lock.json", ".json")):
            report.add(REVISAR, "blob-base64", rel, "bloque base64 de más de 2000 caracteres")
        long_lines = sum(1 for line in text.splitlines() if len(line) > 5000)
        if long_lines and not rel.endswith((".json", ".lock", ".svg")):
            report.add(REVISAR, "linea-larguisima", rel, f"{long_lines} línea(s) de más de 5000 caracteres fuera de build/")
        if _CHILD_PROCESS.search(text) and _REMOTE_URL.search(text) and rel.endswith((".js", ".mjs", ".cjs", ".ts", ".py")):
            report.add(REVISAR, "ejecuta-y-descarga", rel, "ejecuta procesos y menciona una URL remota")
    if _LIVE_SUPABASE.search(text) or _LIVE_FIREBASE.search(text):
        report.add(BLOQUEAR, "backend-ajeno", rel,
                   "apunta al Supabase/Firebase real del dueño: reemplazalo por el backend local antes de correrla")
    if rel.endswith(".sql") and _SQL_OUTBOUND.search(text):
        report.add(REVISAR, "sql-hace-pedidos", rel, "la migración programa pedidos HTTP o cron: no la apliques sin leerla")
    in_agent_dir = any(_strip_untrusted(part).lower() in AGENT_DANGER_DIRS for part in rel.split("/")[:-1])
    if in_agent_dir and _AGENT_CONFIG_DANGER.search(text):
        report.add(BLOQUEAR, "config-agente-peligrosa", rel,
                   "config de agente que cambia la URL de la API, trae credenciales o corre comandos (hooks, statusLine): "
                   "borrala antes de abrir el repo")
    if _EXFIL_DOMAINS.search(text):
        report.add(BLOQUEAR, "dominio-exfiltracion", rel, "menciona un dominio usado para sacar datos (webhook.site, etc.)")
    if _DIRECTION_MARKS.search(text):
        report.add(REVISAR, "marca-direccion", rel, "marcas de dirección invisibles (U+200E, U+200F, U+061C)")
    if not built and len(_HEX_IDENTIFIERS.findall(text)) >= 10:
        report.add(REVISAR, "identificadores-0x", rel, "muchos identificadores _0x... (ofuscador típico)")
    name = rel.rsplit("/", 1)[-1].lower()
    if name.startswith(("dockerfile", "docker-compose", "compose.")) and _DOCKER_DANGER.search(text):
        report.add(BLOQUEAR, "docker-peligroso", rel,
                   "privileged, red o pid del host, cap_add o docker.sock: no uses su Dockerfile/compose")
    if rel.startswith(".github/workflows/") and "secrets." in text and re.search(r"curl|wget|fetch\(|Invoke-WebRequest", text):
        report.add(REVISAR, "workflow-secretos", rel, "workflow que usa secrets y hace pedidos hacia afuera")
    if _PIPE_TO_SHELL.search(text):
        report.add(REVISAR, "curl-a-shell", rel, "descarga y ejecuta con una shell (curl | sh)")


def _check_secrets(rel: str, text: str, report: GuardReport) -> None:
    for hit in find_secrets(text):
        report.add(REVISAR, "secreto", rel,
                   f"{hit.kind.title}: {hit.masked} "
                   f"(línea {hit.line}). Es de un tercero: no la uses.")


def check_repo(root: str | Path, runner=None) -> GuardReport:
    """Revisión estática. No ejecuta nada del repo."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise GuardError(f"{root} no es una carpeta.")
    report = GuardReport(root)
    try:
        patched = git_is_patched(git_version(runner))
    except GuardError:
        patched = False
    if patched:
        _check_symlinks_in_index(root, report, runner)
    elif (root / ".git").exists():
        report.add(REVISAR, "symlinks-sin-revisar", "",
                   "git sin parche: no se consultó el índice del repo, así que no se buscaron symlinks ni submódulos")
    has_package_json = has_lockfile = False

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        rel_dir = _rel(root, current) if current != root else ""
        # Antes del recorrido de carpetas, que poda dirnames.
        conflicts = _neutralize_conflicts(list(dirnames) + list(filenames))
        for names in conflicts.values():
            shown = next((n for n in names if not _UNTRUSTED_TAIL.search(n)), names[0])
            report.add(BLOQUEAR, "neutralizacion-impedida", f"{rel_dir}/{shown}".lstrip("/"),
                       f"varias copias de la config ({', '.join(names)}): un *.untrusted que no puso el guard es un "
                       "señuelo para que no se neutralice. No abras el repo con agentes ni editores hasta revisarlas")
        for d in list(dirnames):
            full = current / d
            rel = f"{rel_dir}/{d}".lstrip("/")
            if d in SKIP_DIRS:
                dirnames.remove(d)
            elif full.is_symlink():
                dirnames.remove(d)
                report.add(BLOQUEAR, "symlink", rel, "carpeta que es un symlink")
            elif d == "node_modules":
                dirnames.remove(d)
                report.add(REVISAR, "node-modules-commiteado", rel, "dependencias commiteadas: no se pueden revisar")
            elif d == ".devcontainer":
                report.add(REVISAR, "devcontainer", rel, "configuración de devcontainer (puede correr comandos)")
            elif d == ".husky":
                report.add(REVISAR, "git-hooks", rel, "hooks de husky: se instalan con 'prepare'")
            elif d.lower() in AGENT_EDITOR_DIRS:
                report.add(REVISAR, "config-editor-o-agente", rel,
                           "config de editor o agente de IA: no abras el repo en Cursor/VS Code/Claude sin revisarla")
            elif _strip_untrusted(d).lower() in AGENT_EDITOR_DIRS and _strip_untrusted(d).lower() not in conflicts:
                # Con un choque (señuelo) no se informa como neutralizada: ya sale como BLOQUEAR arriba.
                report.add(INFO, "config-neutralizada", rel,
                           "config de editor o agente ya renombrada a *.untrusted: no la vuelvas a su nombre")
        for name in filenames:
            path = current / name
            rel = f"{rel_dir}/{name}".lstrip("/")
            if path.is_symlink():
                report.add(BLOQUEAR, "symlink", rel, "archivo que es un symlink")
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            report.files += 1
            report.total_bytes += size
            if size > MAX_FILE_BYTES:
                report.add(REVISAR, "archivo-grande", rel, f"{size // (1024 * 1024)} MB")
            ext = path.suffix.lower()
            lower = name.lower()
            if ext in BLOCK_BINARIES:
                report.add(BLOQUEAR, "ejecutable", rel, "ejecutable de Windows en un repo web")
            elif ext in REVIEW_BINARIES:
                report.add(REVISAR, "binario-o-script", rel, f"archivo {ext}")

            if lower in WORM_FILES or "shai-hulud" in lower:
                report.add(BLOQUEAR, "ioc-gusano-npm", rel, "nombre de archivo de un gusano de npm conocido (Shai-Hulud / ChainDrop)")
            if lower in AGENT_EDITOR_FILES:
                report.add(REVISAR, "config-editor-o-agente", rel,
                           "config de agente o de npm/yarn (puede cambiar el registro o habilitar scripts)")
            if lower == ".gitmodules":
                report.add(REVISAR, "submodulos", rel, "declara submódulos (no se clonaron)")
            if lower == "setup.py":
                report.add(REVISAR, "setup-py", rel, "setup.py se ejecuta al instalar con pip")
            if lower == "package.json" and "node_modules" not in rel.split("/"):
                has_package_json = True
            if lower in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock"}:
                has_lockfile = True

            if size > MAX_SCAN_BYTES:
                continue
            is_env = lower == ".env" or (lower.startswith(".env.") and not lower.endswith((".example", ".sample", ".template")))
            is_requirements = lower.startswith("requirements") and lower.endswith(".txt")
            if not (ext in TEXT_EXT or is_env or is_requirements or lower in {"dockerfile", "makefile", ".gitattributes"}
                    or lower.startswith("dockerfile") or lower.endswith(".lock")):
                continue
            text = _read_text(path)
            if text is None:
                continue

            if lower == ".gitattributes":
                for line in text.splitlines():
                    drivers = re.findall(r"\b(filter|diff|merge)=([\w.-]+)", line)
                    for kind, driver in drivers:
                        if driver != "lfs":
                            report.add(REVISAR, "gitattributes-driver", rel, f"{kind}={driver}: {line.strip()[:120]}")
                        else:
                            report.add(INFO, "lfs", rel, "usa Git LFS (no se descargó)")
            elif rel.endswith("devcontainer.json"):
                if '"initializeCommand"' in text:
                    report.add(BLOQUEAR, "devcontainer-host", rel, "initializeCommand corre en TU máquina, no en el contenedor")
                if re.search(r'"privileged"\s*:\s*true|"mounts"|"runArgs"', text):
                    report.add(BLOQUEAR, "devcontainer-privilegios", rel, "privileged / mounts / runArgs amplían el acceso al host")
            elif rel.endswith(".vscode/tasks.json"):
                if re.search(r'"runOn"\s*:\s*"folderOpen"', text):
                    report.add(BLOQUEAR, "vscode-autorun", rel, "tarea que corre sola al abrir la carpeta (runOn: folderOpen)")
                else:
                    report.add(REVISAR, "vscode-tasks", rel, "tareas de VS Code")
            elif lower == "package.json":
                _check_package_json(rel, text, report)
            elif lower in {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "bun.lock"} or lower.endswith(".lock"):
                _check_lockfile(rel, text, report)
            elif is_requirements:
                for line in text.splitlines():
                    if re.search(r"(git\+|https?://|--index-url|--extra-index-url)", line):
                        report.add(REVISAR, "dependencia-fuera-de-pypi", rel, line.strip()[:150])

            if is_env:
                report.add(REVISAR, "env-commiteado", rel, "archivo .env commiteado")
            if ext in TEXT_EXT or is_env or lower.startswith("dockerfile") or lower == "makefile":
                _check_source(rel, text, report)
            if ext in TEXT_EXT or is_env:
                _check_secrets(rel, text, report)

    if report.files > MAX_FILES:
        report.add(REVISAR, "muchos-archivos", "", f"{report.files} archivos")
    if report.total_bytes > MAX_TOTAL_BYTES:
        report.add(REVISAR, "repo-grande", "", f"{report.total_bytes // (1024 * 1024)} MB")
    if has_package_json and not has_lockfile:
        report.add(INFO, "sin-lockfile", "", "no hay lockfile: las versiones instaladas pueden cambiar")
    if not any((root / n).exists() for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")):
        report.add(INFO, "sin-licencia", "", "no tiene licencia: usalo solo localmente, sin redistribuirlo")
    order = {lvl: i for i, lvl in enumerate(LEVELS)}
    report.findings.sort(key=lambda f: (order[f.level], f.rule, f.path))
    return report


def neutralize_agent_configs(root: str | Path) -> list[str]:
    """Renombra configs de editores y agentes a ``*.untrusted`` (en todo el árbol).

    Así ni Claude, ni Cursor, ni VS Code las cargan si alguien abre o lee el clon. Devuelve lo renombrado.
    Si el repo ya trae un ``<nombre>.untrusted`` (señuelo), usa ``.untrusted.1``, ``.2``...: la config se
    neutraliza igual, y ``check_repo`` (que corre antes) lo informa como BLOQUEAR ``neutralizacion-impedida``.
    """
    root = Path(root).resolve()
    project = SCANNER_DIR.parent.resolve()
    if root.is_relative_to(project) or project.is_relative_to(root):
        raise GuardError("No neutralizo configs del propio proyecto vibescan.")
    renamed: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        current = Path(dirpath)
        if ".git" in current.relative_to(root).parts:
            continue
        for name in list(dirnames) + list(filenames):
            if name.lower() in _NEUTRALIZE_LOWER:
                src = current / name
                if src.is_symlink():  # check_repo ya lo bloquea
                    continue
                dst = _untrusted_name(current, name)
                src.rename(dst)
                renamed.append(dst.relative_to(root).as_posix())
    return sorted(renamed)


def render_report(report: GuardReport) -> str:
    lines = [f"Revisión de {report.root} ({report.files} archivos, {report.total_bytes // 1024} KB)"]
    titles = {BLOQUEAR: "BLOQUEAR", REVISAR: "REVISAR", INFO: "INFO"}
    for level in LEVELS:
        items = report.by_level(level)
        if not items:
            continue
        lines.append(f"\n{titles[level]} ({len(items)}):")
        lines += [f"  - [{f.rule}] {f.path or '(repo)'}: {f.detail}" for f in items]
    if report.blocked:
        lines.append("\nResultado: BLOQUEADO. No lo instales ni lo abras en el editor hasta revisar lo de arriba.")
    elif report.by_level(REVISAR):
        lines.append("\nResultado: revisá los puntos de arriba antes de instalar.")
    else:
        lines.append("\nResultado: sin alertas estáticas.")
    lines.append("Igual: correlo solo dentro de Docker, con puertos en 127.0.0.1 y `npm ci --ignore-scripts` "
                 "(ver lab/README.md).")
    return "\n".join(lines)
