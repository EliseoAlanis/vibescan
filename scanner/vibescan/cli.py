"""CLI: scan, init, guard, report, key y herramientas."""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from datetime import datetime
from pathlib import Path

from .allowlist import (
    ACTIVO,
    AUTHORIZED,
    DEFAULT_TARGETS,
    VERIFY_DNS_LABEL,
    VERIFY_WELL_KNOWN,
    AllowlistError,
    ScopeDenied,
    authorize,
    find_entry,
    load_allowlist,
)
from .checks import HERRAMIENTAS
from .engine import run_scan
from .herramientas import (
    DockerRunner,
    HerramientasConfig,
    SemillasError,
    SesionError,
    load_sesion,
    parse_semillas,
    ruta_excluida,
    valid_start_path,
)
from .http_client import RequestLog, Transport
from .models import Severity
from .firebase import FirebaseConfig, FirebaseSession
from .pruebas import PruebasError, PruebasSession, Redactor, load_pruebas
from .report import summary_sentence, write_reports
from .target import TargetError, parse_target
from .verify import generate_token, make_verifier

MAX_REMOTE_RPS = 5.0
LOCAL_RPS = 10.0  # default contra el lab: el ciclo de medir es reescanear; los remotos siguen en 1
INCOMPLETE_EXIT = 3  # el escaneo quedó incompleto o falló un chequeo: no es un "limpio"


def _positive_float(text: str) -> float:
    """Número finito y mayor a 0: "nan" o "inf" desactivarían el ritmo o los timeouts."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} no es un número") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"tiene que ser un número mayor a 0 (no {text!r})")
    return value


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} no es un entero") from None
    if value <= 0:
        raise argparse.ArgumentTypeError("tiene que ser mayor a 0")
    return value


def _default_rps(rps: float | None, target) -> float:
    """--rps si se pasó; si no, 10 contra el lab y 1 contra un sitio remoto. Se decide por host: el backend de la
    Fase 3 puede ser remoto con un objetivo local, o al revés."""
    return rps if rps is not None else (LOCAL_RPS if target.is_local else 1.0)


def _apply_limits(args, entry, max_requests: int | None = None, rps: float | None = None) -> tuple[float, int, list[str]]:
    """Recorta --rps y --max-requests (o el tope que se pase) a los topes de la entrada de targets.yaml."""
    rps, notes = (args.rps if rps is None else rps), []
    max_requests = args.max_requests if max_requests is None else max_requests
    limits = entry.limits()
    if "max_rps" in limits and rps > limits["max_rps"]:
        notes.append(f"--rps recortado a {limits['max_rps']:g} (tope de {entry.host} en targets.yaml).")
        rps = limits["max_rps"]
    if "max_pedidos" in limits and max_requests > limits["max_pedidos"]:
        notes.append(f"--max-requests recortado a {limits['max_pedidos']} (tope de {entry.host} en targets.yaml).")
        max_requests = limits["max_pedidos"]
    return rps, max_requests, notes


def _presupuestos(entry, api_entry, max_requests: int, pruebas_pedidos: int, herramientas_pedidos: int,
                  ) -> tuple[int | None, int]:
    """Topes de pedidos de la Fase 3 y de las herramientas. Pura, para testearla sin red.

    El ``max_pedidos`` de una entrada de targets.yaml es del escaneo entero: la Fase 1 usa ``max_requests``, la
    Fase 3 lo que le quede si su backend es el mismo host, y las herramientas el resto. Lanza ValueError con el
    mensaje para el usuario si a alguna no le queda nada."""
    tope = entry.limits().get("max_pedidos")
    p_max = None
    if api_entry is not None:
        p_max = pruebas_pedidos
        api_tope = api_entry.limits().get("max_pedidos")
        if api_tope is not None:
            p_max = min(p_max, api_tope)
        if tope is not None and api_entry.host == entry.host:
            p_max = min(p_max, tope - max_requests)
            if p_max <= 0:
                raise ValueError(f"No quedan pedidos para las pruebas con usuarios: el tope de {entry.host} en "
                                 "targets.yaml lo usa entero la Fase 1 (bajá --max-requests).")
    h_max = herramientas_pedidos
    if tope is not None:
        same = api_entry is not None and api_entry.host == entry.host
        h_max = min(h_max, tope - max_requests - (p_max if same else 0))
    return p_max, h_max


def _prepare_out(out_dir: Path) -> list[str]:
    """Una carpeta de salida reusada no mezcla corridas: el log de pedidos es de esta corrida, y los reportes
    simples viejos (citan ids de otro findings.json) se guardan como *.anterior.* en vez de quedar al lado.

    Los logs anteriores no se borran (son el registro de lo que se le mandó al objetivo, y esto corre antes de
    saber si la autorización sigue vigente): se renombran con la hora de su última escritura."""
    notes = []
    for name in ("requests.jsonl", "herramientas-instancias.jsonl"):
        old = out_dir / name
        if old.is_file():
            stamp = datetime.fromtimestamp(old.stat().st_mtime).strftime("%Y%m%d-%H%M%S")
            kept = old.with_name(f"{old.stem}.{stamp}{old.suffix}")
            n = 1
            while kept.exists():
                kept, n = old.with_name(f"{old.stem}.{stamp}-{n}{old.suffix}"), n + 1
            old.replace(kept)
            notes.append(f"{name} era de una corrida anterior: quedó como {kept.name}.")
    for name in ("reporte-simple.md", "reporte-simple.json"):
        old = out_dir / name
        if old.is_file():
            old.replace(old.with_name(name.replace("reporte-simple.", "reporte-simple.anterior.")))
            notes.append(f"{name} era de una corrida anterior: quedó como "
                         f"{name.replace('reporte-simple.', 'reporte-simple.anterior.')}.")
    return notes


def cmd_scan(args) -> int:
    target = parse_target(args.dominio, scheme=args.scheme)
    rps_arg = args.rps  # None si no se pasó --rps
    args.rps = _default_rps(rps_arg, target)
    # 1) Alcance: antes de crear carpetas, logs o conexiones.
    try:
        entries = [] if target.is_local else load_allowlist(args.targets)
        entry = find_entry(target, entries)
    except (AllowlistError, ScopeDenied) as exc:
        print(f"No autorizado: {exc}", file=sys.stderr)
        return 2
    if not target.is_local and args.rps > MAX_REMOTE_RPS:
        print(f"--rps no puede superar {MAX_REMOTE_RPS} en sitios remotos.", file=sys.stderr)
        return 2
    rps, max_requests, limit_notes = _apply_limits(args, entry)

    # 1a) Fase 2: ZAP y Nuclei. Se valida todo antes de tocar la red.
    usar = tuple(h.strip() for h in (args.herramientas or "").split(",") if h.strip())
    if any(h not in HERRAMIENTAS for h in usar):
        print(f"--herramientas acepta: {', '.join(HERRAMIENTAS)}.", file=sys.stderr)
        return 2
    if usar and ACTIVO not in entry.modes:
        print(f"No autorizado: {entry.host} solo permite chequeos pasivos; ZAP y Nuclei son activos.", file=sys.stderr)
        return 2
    if not valid_start_path(args.herramientas_inicio):
        print("--herramientas-inicio tiene que ser una ruta del mismo host, como /VulnerableApp/ (sin dominio, "
              "query ni '..').", file=sys.stderr)
        return 2
    reglas: tuple[int, ...] = ()
    if args.herramientas_reglas is not None:
        if not args.ataque:
            print("--herramientas-reglas elige reglas del escaneo activo: va con --ataque.", file=sys.stderr)
            return 2
        partes = [p.strip() for p in args.herramientas_reglas.split(",")]
        if not partes or any(not (p.isascii() and p.isdigit()) or len(p) > 6 for p in partes):
            print("--herramientas-reglas son ids de reglas de ZAP separados por comas, como 40018,40019.",
                  file=sys.stderr)
            return 2
        reglas = tuple(int(p) for p in partes)
    if args.herramientas_alcance is not None:
        if not valid_start_path(args.herramientas_alcance) or args.herramientas_alcance == "/":
            print("--herramientas-alcance tiene que ser una carpeta del mismo host, como /benchmark/sqli-00/.",
                  file=sys.stderr)
            return 2
        if usar != ("zap",):
            print("--herramientas-alcance es para ZAP solo (Nuclei pide rutas fijas de la raíz).", file=sys.stderr)
            return 2
    if args.ataque and args.herramientas_timeout < args.herramientas_minutos + 10:
        print(f"--ataque necesita --herramientas-timeout de al menos {args.herramientas_minutos + 10} minutos "
              "(spider, escaneo activo, espera del pasivo y el reporte); si no, ZAP se corta sin reporte.",
              file=sys.stderr)
        return 2
    if args.ataque and "zap" not in usar:
        print("--ataque es el full scan de ZAP: va con --herramientas zap.", file=sys.stderr)
        return 2
    if args.ataque and (not target.is_local or entry.categoria != "lab"):
        print("No autorizado: --ataque (manda payloads y puede escribir datos) solo corre contra el lab "
              "(localhost).", file=sys.stderr)
        return 2
    sesion = None
    if args.herramientas_sesion is not None:
        if not args.ataque:
            print("--herramientas-sesion es para el full scan: va con --ataque (el baseline no deja pasar el POST "
                  "del login).", file=sys.stderr)
            return 2
        if target.scheme != "http":
            print("--herramientas-sesion por ahora solo funciona con objetivos http del lab.", file=sys.stderr)
            return 2
        try:
            sesion = load_sesion(args.herramientas_sesion)
        except SesionError as exc:
            print(f"Config de sesión inválida: {exc}", file=sys.stderr)
            return 2
        if ruta_excluida(args.herramientas_inicio, sesion.excluir):
            print("--herramientas-inicio está entre las rutas excluidas de la sesión.", file=sys.stderr)
            return 2
    semillas: tuple[str, ...] = ()
    if args.herramientas_semillas is not None:
        if not args.ataque:
            print("--herramientas-semillas son para el full scan: van con --ataque.", file=sys.stderr)
            return 2
        try:
            texto = Path(args.herramientas_semillas).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            print(f"No se pudo leer {args.herramientas_semillas} (tiene que ser texto UTF-8).", file=sys.stderr)
            return 2
        try:
            semillas = parse_semillas(texto, target, args.herramientas_alcance, args.herramientas_inicio,
                                      sesion.excluir if sesion else ())
        except SemillasError as exc:
            print(f"Semillas inválidas ({args.herramientas_semillas}): {exc}", file=sys.stderr)
            return 2
    limits = entry.limits()
    h_rps = min(args.herramientas_rps, limits.get("max_rps", args.herramientas_rps))
    if usar and not target.is_local and h_rps > MAX_REMOTE_RPS:
        h_rps = MAX_REMOTE_RPS

    # 1b) Fase 3: la config de usuarios de prueba y el permiso del backend (otro origen).
    pruebas_cfg = api_entry = None
    if args.pruebas:
        try:
            pruebas_cfg = load_pruebas(args.pruebas)
        except PruebasError as exc:
            print(f"Config de pruebas inválida: {exc}", file=sys.stderr)
            return 2
        api = pruebas_cfg.api
        extra_origins = [pruebas_cfg.auth] if isinstance(pruebas_cfg, FirebaseConfig) else []
        try:
            if not api.is_local and not entries:
                entries = load_allowlist(args.targets)
            api_entry = find_entry(api, entries)
            for origin in extra_origins:  # Firebase: el emulador de Auth es otro origen (solo locales)
                find_entry(origin, entries)
        except (AllowlistError, ScopeDenied) as exc:
            print(f"No autorizado (backend de pruebas): {exc}", file=sys.stderr)
            return 2
        api_rps = _default_rps(rps_arg, api)
        if not api.is_local and api_rps > MAX_REMOTE_RPS:
            print(f"--rps no puede superar {MAX_REMOTE_RPS} en sitios remotos.", file=sys.stderr)
            return 2

    # 1c) Un solo presupuesto: el tope de la entrada es del escaneo entero (Fase 1, Fase 3 y herramientas).
    try:
        p_max, h_max = _presupuestos(entry, api_entry, max_requests, args.max_requests_pruebas,
                                     args.herramientas_max_pedidos)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if usar and h_max <= 0:
        print(f"No quedan pedidos para las herramientas: el tope de {entry.host} en targets.yaml lo usan entero la "
              "Fase 1 y la Fase 3 (bajá --max-requests o --max-requests-pruebas).", file=sys.stderr)
        return 2

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = Path(args.out) if args.out else Path("scan-output") / f"{re.sub(r'[^a-z0-9.-]', '_', target.netloc)}-{stamp}"
    out_notes = _prepare_out(out_dir) if out_dir.is_dir() else []
    log = RequestLog(out_dir / "requests.jsonl")  # el archivo se crea recién con el primer pedido
    redactor = None
    if pruebas_cfg is not None:
        redactor = Redactor(pruebas_cfg.secret_values())
        log.redactor = redactor  # antes del primer pedido
    transport = Transport(rps=rps, log=log, timeout=args.timeout, max_requests=max_requests)

    # 2) Autorización completa: vencimiento, evidencia y, si hace falta, token del dueño.
    try:
        permission = authorize(target, entries, verifier=make_verifier(transport))
    except (AllowlistError, ScopeDenied) as exc:
        print(f"No autorizado: {exc}", file=sys.stderr)
        return 2

    auth = permission.entry.autorizacion
    expiry = f", vence {auth.vencimiento.isoformat()}" if auth.vencimiento else ""
    print(f"Autorizado: {permission.host} ({permission.entry.categoria}; chequeos: "
          f"{' y '.join(sorted(permission.modes))}{expiry}).")
    if permission.verified_via:
        print(f"Token del dueño verificado por {permission.verified_via}.")
    for note in limit_notes + out_notes:
        print(f"Aviso: {note}")

    session = api_permission = None
    if pruebas_cfg is not None:
        if not permission.allows_pruebas:
            print(f"No autorizado: las pruebas con usuarios (Fase 3) solo corren contra el lab o un sitio "
                  f"autorizado con chequeos activos, y {permission.host} es {permission.entry.categoria} "
                  f"(chequeos: {' y '.join(sorted(permission.modes))}).", file=sys.stderr)
            return 2
        p_rps, _, p_notes = _apply_limits(args, api_entry, args.max_requests_pruebas, rps=api_rps)
        backend_transport = Transport(rps=p_rps, log=log, timeout=args.timeout, max_requests=p_max)
        try:
            api_permission = authorize(pruebas_cfg.api, entries, verifier=make_verifier(backend_transport))
        except (AllowlistError, ScopeDenied) as exc:
            print(f"No autorizado (backend de pruebas): {exc}", file=sys.stderr)
            return 2
        if not api_permission.allows_pruebas:
            print(f"No autorizado: {api_permission.host} ({api_permission.entry.categoria}) no admite pruebas con "
                  "usuarios: solo el lab o un sitio autorizado con chequeos activos.", file=sys.stderr)
            return 2
        for origin in extra_origins:
            try:
                origin_permission = authorize(origin, entries, verifier=make_verifier(backend_transport))
            except (AllowlistError, ScopeDenied) as exc:
                print(f"No autorizado (backend de pruebas): {exc}", file=sys.stderr)
                return 2
            if not origin_permission.allows(ACTIVO):
                print(f"No autorizado: {origin_permission.host} no permite chequeos activos; las pruebas con "
                      "usuarios lo necesitan.", file=sys.stderr)
                return 2
        if isinstance(pruebas_cfg, FirebaseConfig):
            session = FirebaseSession(pruebas_cfg, backend_transport, redactor)
        else:
            session = PruebasSession(pruebas_cfg, backend_transport, redactor)
        print(f"Pruebas con usuarios (Fase 3): backend {pruebas_cfg.api.base_url} "
              f"({api_permission.entry.categoria}), hasta {p_max} pedidos.")
        for note in p_notes:
            print(f"Aviso: {note}")

    herramientas = None
    if usar:
        if not permission.allows(ACTIVO):
            print(f"No autorizado: {permission.host} solo permite chequeos pasivos; ZAP y Nuclei son activos.",
                  file=sys.stderr)
            return 2
        herramientas = HerramientasConfig(runner=DockerRunner(), log=log, rps=h_rps, max_pedidos=h_max,
                                          ataque=args.ataque, minutos=args.herramientas_minutos,
                                          inicio=args.herramientas_inicio, alcance=args.herramientas_alcance,
                                          reglas=reglas, semillas=semillas, sesion=sesion,
                                          timeout=args.herramientas_timeout * 60)
        nivel = "full scan (ataque)" if args.ataque else "sin ataques"
        print(f"Herramientas (Fase 2): {', '.join(usar)}, {nivel}; hasta {h_max} pedidos entre todas, a {h_rps:g}/seg, "
              "solo por el proxy de vibescan.")
        if semillas:
            print(f"Semillas para ZAP: {len(semillas)} URLs de {args.herramientas_semillas}.")
        if sesion is not None:
            print(f"Sesión de ZAP: login de un usuario de prueba según {sesion.path.name}; rutas excluidas: "
                  f"{', '.join(sesion.excluir) or 'ninguna'}.")

    print(f"Escaneando {target.base_url} a {rps:g} pedidos/seg...")
    try:
        result = run_scan(target, transport, max_assets=args.max_assets, permission=permission,
                          pruebas=session, pruebas_permission=api_permission, herramientas=herramientas, usar=usar)
    except ScopeDenied as exc:
        print(f"No autorizado: {exc}", file=sys.stderr)
        return 2
    paths = write_reports(result, out_dir)
    if herramientas is not None:
        # Todas las instancias (el reporte muestra hasta 10 por hallazgo), para medir contra el lab. Se
        # escribe siempre, aunque esté vacío, para no dejar el de una corrida anterior con el mismo --out.
        with open(out_dir / "herramientas-instancias.jsonl", "w", encoding="utf-8") as fh:
            for row in herramientas.instancias:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(summary_sentence(result))
    counts = {sev: sum(1 for f in result.findings if f.severity == sev) for sev in sorted(Severity, reverse=True)}
    print("Hallazgos: " + ", ".join(f"{sev.label}: {n}" for sev, n in counts.items()))
    for note in result.snapshot.notes + result.errors + result.skipped_checks:
        print(f"Aviso: {note}")
    print(f"Pedidos realizados: {result.request_count}")
    print(f"Reporte: {paths['md']}\n         {paths['html']}\nLog de pedidos: {log.path}")
    if result.snapshot.incomplete or result.errors:
        print(f"Código de salida {INCOMPLETE_EXIT}: el escaneo quedó incompleto o falló un chequeo; "
              "no lo tomes como un resultado limpio.")
        return INCOMPLETE_EXIT
    return 0


def cmd_herramientas(args) -> int:
    from .herramientas import ToolError, estado, limpiar, preparar

    try:
        if args.accion in ("preparar", "limpiar"):
            for line in (preparar() if args.accion == "preparar" else limpiar()) or ["Nada que hacer."]:
                print(line)
        faltan = False
        for item, ok in estado():
            print(f"{'OK   ' if ok else 'FALTA'} {item}")
            faltan |= not ok
    except ToolError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 1 if faltan else 0


def cmd_init(args) -> int:
    """Genera el token de verificación. No hace pedidos ni toca targets.yaml."""
    target = parse_target(args.dominio)
    if target.is_local:
        print("Los hosts locales son lab: no necesitan verificación.", file=sys.stderr)
        return 2
    if target.port is not None:
        print("Indicá solo el dominio, sin puerto.", file=sys.stderr)
        return 2
    host = target.host
    token = generate_token()
    print(f"Token de verificación para {host}:\n\n    {token}\n")
    print("1) Agregalo en targets.yaml, en la entrada de este host (categoria: autorizado, chequeos: activo):\n")
    print(f"       autorizacion:\n         token_verificacion: \"{token}\"\n")
    print("2) El dueño del sitio lo publica en UNA de estas ubicaciones:")
    print(f"   - Registro DNS TXT  {VERIFY_DNS_LABEL}.{host}  con el valor del token.")
    print(f"   - Archivo  https://{host}{VERIFY_WELL_KNOWN}  con el token en una línea.\n")
    print("`scan` verifica el token antes de cada escaneo con chequeos activos. El token no da acceso a")
    print("nada: solo prueba que quien autorizó controla el dominio. No reemplaza la autorización escrita.")

    try:
        entry = next((e for e in load_allowlist(args.targets) if e.host == host), None)
    except AllowlistError as exc:
        print(f"\nAviso: no pude leer targets.yaml ({exc}).")
        return 0
    if entry is None or entry.categoria != AUTHORIZED:
        print(f"\nAviso: {host} todavía no está en targets.yaml como 'autorizado'. Hace falta la autorización")
        print("escrita del dueño (evidencia dentro de autorizaciones/) además del token.")
    return 0


def cmd_guard(args) -> int:
    """Clona (endurecido) y revisa un repo ajeno, o revisa una carpeta ya clonada. No ejecuta nada del repo."""
    import json

    from .repoguard import (
        APPS_DIR,
        BLOQUEAR,
        GuardError,
        GuardReport,
        check_repo,
        clone_repo,
        neutralize_agent_configs,
        render_report,
    )

    try:
        cloned = not Path(args.repo).is_dir()
        if not cloned:
            root, tree_findings = Path(args.repo), []
        else:
            print(f"Clonando {args.repo} sin checkout (sin submódulos, symlinks ni LFS)...")
            root, tree_findings = clone_repo(args.repo, Path(args.dest) if args.dest else None)
        if any(f.level == BLOQUEAR for f in tree_findings):
            report = GuardReport(root.resolve(), list(tree_findings))
            print("El árbol del repo tiene rutas peligrosas: NO se hizo checkout.")
        else:
            report = check_repo(root)
            report.findings[:0] = tree_findings
        # Clones y carpetas del lab: las configs de agentes/editores quedan como *.untrusted.
        renamed = []
        if cloned or root.resolve().is_relative_to(APPS_DIR.resolve()):
            renamed = neutralize_agent_configs(root)
    except GuardError as exc:
        print(f"Guard: {exc}", file=sys.stderr)
        return 2
    print(render_report(report))
    if renamed:
        print("Renombradas a *.untrusted (para que ningún agente ni editor las cargue): " + ", ".join(renamed))
    out = root.parent / f"{root.name}.guard.json"
    out.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Detalle: {out}")
    return 3 if report.blocked else 0


def cmd_report(args) -> int:
    """Fase 4: el LLM prioriza findings.json y redacta un reporte simple. No hace pedidos al sitio."""
    from . import apikey
    from .llm_report import AnthropicClient, ReportError, generate

    key, source = apikey.resolve()
    try:
        client = AnthropicClient(api_key=key, model=args.modelo, effort=args.esfuerzo)
        print(f"API key: {apikey.SOURCE_LABELS[source]}.")
        print(f"Redactando el reporte simple con {args.modelo} (solo se envía findings.json, sin pedidos al sitio)...")
        out = generate(args.carpeta, client, servidor_propio=args.servidor_propio)
    except ReportError as exc:
        print(f"Report: {exc}", file=sys.stderr)
        return 2
    usage = out["usage"]
    if usage:
        cost = f", costo estimado USD {out['cost']:.4f}" if out["cost"] is not None else ""
        print(f"Modelo: {out['model']}. Tokens: {usage.get('input_tokens', 0)} de entrada, "
              f"{usage.get('output_tokens', 0)} de salida{cost}.")
    print(f"Reporte simple: {out['paths']['md']}")
    print(f"Respuesta validada y uso: {out['paths']['json']}")
    return 0


def cmd_key(args) -> int:
    """Guarda, borra o ubica la API key del LLM. Nunca la muestra."""
    import getpass

    from . import apikey

    try:
        if args.accion == "guardar":
            value = getpass.getpass("Pegá tu API key de Anthropic (no se muestra): ")
            apikey.save(value)
            print("Guardada en el almacén de credenciales del sistema (servicio 'vibescan').")
            if not value.strip().startswith("sk-ant-"):
                print("Aviso: no empieza con 'sk-ant-'. Si no es una key de Anthropic, borrala con `vibescan key borrar`.")
        elif args.accion == "borrar":
            print("Borrada del almacén de credenciales." if apikey.delete()
                  else "No había ninguna key guardada en el almacén de credenciales.")
        else:
            _, source = apikey.resolve()
            if source is None:
                print("No hay API key configurada. Guardala con `py -m vibescan key guardar`.")
                return 1
            print(f"Se usa la key de: {apikey.SOURCE_LABELS[source]}.")
    except apikey.ApiKeyError as exc:
        print(f"Key: {exc}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vibescan",
        description="Escáner defensivo de seguridad web. Solo corre contra objetivos de targets.yaml (y localhost).",
    )
    sub = p.add_subparsers(dest="command", required=True)
    sp = sub.add_parser("scan", help="Escanea un host autorizado en targets.yaml (o localhost).")
    sp.add_argument("dominio", help="Host a escanear, ej. localhost:3000 o un host de targets.yaml (sin rutas).")
    sp.add_argument("--scheme", choices=["http", "https"], default=None, help="Default: https (http para localhost).")
    sp.add_argument("--rps", type=_positive_float, default=None,
                    help="Pedidos por segundo (default: 10 contra el lab local, 1 contra un sitio remoto).")
    sp.add_argument("--timeout", type=_positive_float, default=10.0)
    sp.add_argument("--max-requests", type=_positive_int, default=60, help="Tope de pedidos totales (default 60).")
    sp.add_argument("--max-assets", type=_positive_int, default=25, help="Máximo de JS/CSS a descargar (default 25).")
    sp.add_argument("--out", default=None, help="Carpeta de salida (default scan-output/<host>-<fecha>).")
    sp.add_argument("--targets", default=str(DEFAULT_TARGETS), help="Allowlist a usar (default scanner/targets.yaml).")
    sp.add_argument("--pruebas", default=None, metavar="ARCHIVO",
                    help="Fase 3: config con dos usuarios de prueba para revisar RLS e IDOR en solo lectura "
                         "(chequeos activos: solo lab o autorizados con chequeos: activo).")
    sp.add_argument("--max-requests-pruebas", type=_positive_int, default=60,
                    help="Tope de pedidos al backend de pruebas (default 60).")
    sp.add_argument("--herramientas", default=None, metavar="LISTA",
                    help="Fase 2: nuclei, zap o ambas (separadas por coma). Corren en Docker y salen solo por el "
                         "proxy de vibescan. Son activas: solo lab o autorizados con chequeos: activo.")
    sp.add_argument("--ataque", action="store_true",
                    help="Con --herramientas zap: full scan (manda payloads y puede escribir datos). Solo lab.")
    sp.add_argument("--herramientas-rps", type=_positive_float, default=10.0,
                    help="Pedidos por segundo de cada herramienta (default 10; tope de targets.yaml si es menor).")
    sp.add_argument("--herramientas-max-pedidos", type=_positive_int, default=5000,
                    help="Tope de pedidos entre todas las herramientas (default 5000).")
    sp.add_argument("--herramientas-minutos", type=_positive_int, default=2, help="Minutos de spider de ZAP (default 2).")
    sp.add_argument("--herramientas-inicio", default="/", metavar="RUTA",
                    help="Ruta donde arranca el spider de ZAP, para apps que no viven en / (ej. /VulnerableApp/). "
                         "No limita el alcance: para eso, --herramientas-alcance.")
    sp.add_argument("--herramientas-alcance", default=None, metavar="CARPETA",
                    help="Solo ZAP: limita los pedidos a esa carpeta del host, más la ruta de inicio "
                         "(ej. /benchmark/sqli-00/). El proxy rechaza el resto. Para medir una muestra.")
    sp.add_argument("--herramientas-reglas", default=None, metavar="IDS",
                    help="Con --ataque: solo esas reglas activas de ZAP, por id (ej. 40018,40019). El reporte "
                         "dice cuáles quedaron activas. Para medir una categoría sin correr todas.")
    sp.add_argument("--herramientas-semillas", default=None, metavar="ARCHIVO",
                    help="Con --ataque: URLs (una por línea, del mismo host) que ZAP pide antes del spider, con sus "
                         "parámetros. Para apps que arman los parámetros con JS (ej. lab/semillas-vulnerableapp.txt).")
    sp.add_argument("--herramientas-sesion", default=None, metavar="ARCHIVO",
                    help="Con --ataque: config de un usuario de prueba (ej. lab/dvwa-sesion.yaml). vibescan inicia "
                         "sesión por su proxy y ZAP escanea con esa cookie, sin pedir las rutas excluidas.")
    sp.add_argument("--herramientas-timeout", type=_positive_float, default=30,
                    help="Minutos máximos por herramienta antes de cortarla (default 30).")
    sp.set_defaults(func=cmd_scan)

    hp = sub.add_parser("herramientas", help="Fase 2: estado de Docker, las imágenes de ZAP y Nuclei y sus plantillas.")
    hp.add_argument("accion", choices=["estado", "preparar", "limpiar"],
                    help="estado: qué falta; preparar: baja las imágenes fijadas por digest, arma el relay y las "
                         "plantillas; limpiar: borra contenedores y redes que hayan quedado de otra corrida.")
    hp.set_defaults(func=cmd_herramientas)

    ip = sub.add_parser("init", help="Genera el token para que el dueño de un sitio autorizado verifique su dominio.")
    ip.add_argument("dominio", help="Dominio autorizado, ej. miapp.com.")
    ip.add_argument("--targets", default=str(DEFAULT_TARGETS), help="Allowlist a consultar (default scanner/targets.yaml).")
    ip.set_defaults(func=cmd_init)

    gp = sub.add_parser("guard", help="Clona y revisa un repo ajeno antes de instalarlo (no ejecuta nada del repo).")
    gp.add_argument("repo", help="https://github.com/<dueño>/<repo> o una carpeta ya clonada.")
    gp.add_argument("--dest", default=None,
                    help="Destino del clon (default ~/vibescan-lab/apps/<dueño>__<repo>, fuera del proyecto).")
    gp.set_defaults(func=cmd_guard)

    from .llm_report import DEFAULT_EFFORT, DEFAULT_MODEL

    rp = sub.add_parser("report", help="Un LLM prioriza findings.json y redacta un reporte para alguien no técnico.")
    rp.add_argument("carpeta", help="Carpeta de un escaneo (la que tiene findings.json).")
    rp.add_argument("--modelo", default=DEFAULT_MODEL, help=f"Modelo de Anthropic (default {DEFAULT_MODEL}).")
    rp.add_argument("--esfuerzo", default=DEFAULT_EFFORT, choices=["low", "medium", "high", "xhigh", "max"],
                    help=f"Esfuerzo del modelo (default {DEFAULT_EFFORT}).")
    rp.add_argument("--servidor-propio", action="store_true",
                    help="En un objetivo local, los headers y el CORS los pone la propia app (ej. Express), "
                         "no un servidor de desarrollo: se tratan como reales.")
    rp.set_defaults(func=cmd_report)

    kp = sub.add_parser("key", help="API key del LLM: guardarla cifrada en el sistema, borrarla o ver de dónde sale.")
    kp.add_argument("accion", choices=["guardar", "borrar", "estado"],
                    help="guardar: la pide sin mostrarla y la guarda en el almacén de credenciales; "
                         "borrar: la saca de ahí; estado: dice de dónde la tomaría report (sin mostrarla).")
    kp.set_defaults(func=cmd_key)
    return p


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(errors="replace")
        sys.stderr.reconfigure(errors="replace")
    except AttributeError:
        pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except TargetError as exc:
        print(f"Objetivo inválido: {exc}", file=sys.stderr)
        return 2
