"""Fase 2: OWASP ZAP en Docker, con su única salida por el proxy de vibescan.

Dos niveles:
- ``ZapBaselineCheck`` (``zap-baseline.py``): spider más reglas pasivas. No manda ataques, pero
  pide rutas que un visitante no pide (``robots.txt``, ``sitemap.xml``, todo lo que encuentra el
  spider), así que cuenta como activo. El proxy solo deja pasar GET y HEAD.
- ``ZapAtaqueCheck`` (``zap-full-scan.py``): suma el escaneo activo, que manda payloads (SQLi, XSS,
  path traversal...) y puede escribir datos. Solo contra el lab (``--ataque``), con el proxy en nivel
  ``ATAQUE``.

Las alertas que ya reporta la Fase 1 (headers, cookies, CORS, SRI) se descartan para no
duplicarlas. Las de cookies, solo si la Fase 1 vio esa misma cookie: si la crea una página que la
Fase 1 no pidió, la alerta de ZAP queda. Los textos de ZAP están en inglés: el título y la solución se citan, y todo lo que
sale de ZAP pasa por ``scrub`` antes de llegar al Finding.
"""
from __future__ import annotations

import json

from ..allowlist import ACTIVO
from .. import herramientas as h  # el módulo, no sus nombres: herramientas importa checks.secrets
from ..models import Finding, Severity
from .base import Check, ScanContext
from .cookies import CSRF_HINTS, parse_set_cookie

RISK = {"3": Severity.ALTA, "2": Severity.MEDIA, "1": Severity.BAJA, "0": Severity.INFO}

# Alertas de ZAP que ya cubre la Fase 1 con su propio texto en español.
ZAP_CUBIERTOS = frozenset({
    "10038", "10055",  # CSP ausente o débil -> headers
    "10020",  # anti-clickjacking -> headers
    "10021",  # X-Content-Type-Options -> headers
    "10035",  # HSTS -> headers
    "10063",  # Permissions-Policy -> headers
    "10037",  # X-Powered-By -> headers
    "10010", "10011", "10054",  # flags de cookies -> cookies
    "10098",  # CORS -> cors
    "90003",  # SRI -> sri
})

# Flags de cookies: ZAP pone el nombre de la cookie en el parámetro de cada instancia.
COOKIE_RULES = frozenset({"10010", "10011", "10054"})

# Alertas que deducen una falla solo del número de versión que anuncia el servidor, sin probar
# nada. Las distribuciones aplican parches sin cambiar ese número: van como informativas y a confirmar.
VERSION_ONLY = frozenset({"20020"})
VERSION_ONLY_NOTE = ("ZAP lo deduce solo del número de versión que anuncia el servidor, sin probar nada, "
                     "y muchas distribuciones aplican parches sin cambiar ese número: confirmá la versión "
                     "real y sus parches antes de darlo por cierto. ")

MAX_LOCATIONS = 10
REPORT = "zap.json"


def _exclude_regex(paths: tuple[str, ...], exact: tuple[str, ...] = ()) -> str:
    """Regex de "Global Exclude URL" de ZAP: todo lo que no esté en esas carpetas (``paths``) o rutas
    (``exact``). Así ZAP no pide lo que el proxy igual rechazaría. Sin espacios: va dentro de -z."""
    # Sin barras invertidas: la config de ZAP (-config clave=valor) se las come y la regex queda
    # inválida. Los caracteres especiales van dentro de una clase ([.]) y el host con un posesivo
    # (++), para que no retroceda y la exclusión no se aplique a todo.
    allowed = "|".join([_literal(p.rstrip("/")) + "(?:/|$|[?])" for p in paths if p.rstrip("/")]
                       + [_literal(p) + "(?:$|[?])" for p in exact])
    return f"^https?://[^/]++(?!(?:{allowed})).*$"


def _literal(path: str) -> str:
    return "".join(c if c.isalnum() or c in "/_-" else f"[{c}]" for c in path)


def scan_minutes(timeout_s: float, spider_min: int) -> int:
    """Minutos para el escaneo activo de ZAP: lo que queda del timeout, menos el spider y un margen
    para el reporte. Así ZAP corta solo y escribe el reporte antes de que vibescan lo mate."""
    return max(1, int(timeout_s // 60) - spider_min - PASSIVE_WAIT_MIN - 3)


ACTIVE_THREADS = 8
PASSIVE_WAIT_MIN = 5  # -T: minutos máximos esperando al escaneo pasivo, ya con el activo terminado


def _excluded_regex(path: str) -> str:
    """Regex de "Global Exclude URL" para una ruta excluida de la sesión: esa ruta y todo lo que
    empiece igual (``/logout.php?x``, ``/vulnerabilities/csrf/...``). Es la primera barrera; la que no
    se saltea es la del proxy (``PoliticaConExclusiones``)."""
    return f"(?i)^https?://[^/]++/++{_literal(path.strip('/'))}(?:[/?;]|$).*$"


def _zap_options(paths: tuple[str, ...] = (), exact: tuple[str, ...] = (), excluir: tuple[str, ...] = ()) -> str:
    # Sin espacios dentro de cada valor: zap-baseline.py parte -z por espacios.
    regexes = ([(_exclude_regex(paths, exact), "vibescan-alcance")] if paths else []) + [
        (_excluded_regex(p), "vibescan-excluida") for p in excluir]
    exclude = []
    for i, (regex, desc) in enumerate(regexes):
        exclude += [
            "-config", f"globalexcludeurl.url_list.url({i}).regex={regex}",
            "-config", f"globalexcludeurl.url_list.url({i}).description={desc}",
            "-config", f"globalexcludeurl.url_list.url({i}).enabled=true",
        ]
    return " ".join([
        *exclude,
        "-silent", "-notel",  # sin pedidos propios de ZAP (actualizaciones, noticias, telemetría)
        "-config", "network.connection.httpProxy.enabled=true",
        "-config", "network.connection.httpProxy.host=salida",
        "-config", "network.connection.httpProxy.port=8080",
        "-config", f"network.connection.defaultUserAgent={h.TOOL_USER_AGENT}",
    ])


def parse_report(raw: bytes, check_id: str, cookies_vistas: frozenset[str] = frozenset()) -> list[Finding]:
    """Findings de las alertas de ZAP. ``cookies_vistas``: las cookies que vio la Fase 1; una alerta de
    flags de cookies se descarta solo en esas."""
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    findings: list[Finding] = []
    for site in data.get("site") or []:
        for alert in site.get("alerts") or []:
            plugin = str(alert.get("pluginid") or "")
            if str(alert.get("confidence")) == "0":  # 0 = marcada como falso positivo
                continue
            instances = [i for i in alert.get("instances") or [] if isinstance(i, dict)]
            if plugin in COOKIE_RULES:
                instances = [i for i in instances if str(i.get("param") or "") not in cookies_vistas]
                if plugin == "10010":  # sin HttpOnly: a las anti-CSRF no se les pide, el JS las lee a propósito
                    instances = [i for i in instances
                                 if not any(x in str(i.get("param") or "").lower() for x in CSRF_HINTS)]
                if not instances:
                    continue
            elif plugin in ZAP_CUBIERTOS:
                continue
            severity = RISK.get(str(alert.get("riskcode")), Severity.INFO)
            prefix = ""
            if plugin in VERSION_ONLY:
                severity, prefix = Severity.INFO, VERSION_ONLY_NOTE
            elif plugin in COOKIE_RULES:
                prefix = "La revisión de cookies propia no recibió esta cookie en las páginas que analizó. "
            name = h.scrub(alert.get("alert") or alert.get("name") or f"Alerta {plugin}", 120)
            locations: list[str] = []
            for inst in instances:
                loc = f"{h.scrub(inst.get('method') or 'GET', 10)} {h.shown_url(inst.get('uri') or '')}"
                if inst.get("param"):
                    loc += f" (parámetro {h.scrub(inst['param'], 60)})"
                if loc not in locations:
                    locations.append(loc)
            extra = len(locations) - MAX_LOCATIONS
            locations = locations[:MAX_LOCATIONS] + ([f"... y {extra} más"] if extra > 0 else [])
            evidence = next((h.scrub(i.get("evidence"), 200) for i in instances if i.get("evidence")), "")
            cwe = str(alert.get("cweid") or "")
            cwe_txt = f" (CWE-{cwe})" if cwe not in ("", "0", "-1") else ""
            desc = h.scrub(alert.get("desc"), 350)
            solution = h.scrub(alert.get("solution"), 450)
            findings.append(Finding(
                check_id=check_id,
                rule_id=f"zap-{plugin}",
                title=f"ZAP: {name}{cwe_txt}",
                severity=severity,
                explanation=(f"{prefix}OWASP ZAP marcó esto en {len(instances) or 'alguna'} respuesta(s) de tu sitio. "
                             f"Su descripción (en inglés): {desc}"),
                fix=f"Lo que recomienda ZAP (en inglés): {solution}" if solution else
                    "Revisá las URLs marcadas y corregí el código que genera esas respuestas.",
                prompt=(f"El escáner OWASP ZAP marcó \"{name}\"{cwe_txt} en estas rutas de mi app: "
                        f"{', '.join(locations[:3])}. Buscá en el código qué genera esas respuestas, explicame "
                        "la causa y corregila sin romper lo que ya funciona."),
                locations=locations,
                evidence=evidence,
            ))
    return findings


def parse_instances(raw: bytes, check_id: str) -> list[dict]:
    """Cada instancia de cada alerta, sin evidencia ni query: lo justo para puntuar contra un benchmark."""
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    rows: list[dict] = []
    for site in data.get("site") or []:
        for alert in site.get("alerts") or []:
            plugin = str(alert.get("pluginid") or "")
            for inst in alert.get("instances") or []:
                rows.append({
                    "herramienta": check_id,
                    "regla": f"zap-{plugin}",
                    "cwe": str(alert.get("cweid") or ""),
                    "riesgo": str(alert.get("riskcode") or ""),
                    "confianza": str(alert.get("confidence") or ""),
                    "metodo": h.scrub(inst.get("method") or "GET", 10),
                    "url": h.shown_url(inst.get("uri") or ""),
                    "parametro": h.scrub(inst.get("param"), 60),
                })
    return rows


HOOK = "vibescan_hooks.py"


RULES_OUT = "vibescan-reglas.json"
SESION_OUT = "vibescan-sesion.json"  # el hook anota si la regla de la cookie quedó puesta


MAX_RULES_SHOWN = 20


def _rule_id(value) -> str | None:
    rid = str(value)
    return rid if rid.isascii() and rid.isdigit() and len(rid) <= 6 else None


def rules_note(raw: bytes | None, pedidas: tuple[int, ...]) -> str:
    """Qué reglas activas quedaron prendidas, según el archivo que escribe el hook.

    El archivo viene del contenedor: se toma solo lo que tiene forma esperada (ids de dígitos,
    nombres pasados por ``scrub``), y nunca tira una excepción que haga perder el reporte de ZAP.
    """
    try:
        data = json.loads((raw or b"null").decode("utf-8", errors="replace"))
    except ValueError:
        data = None
    if (not isinstance(data, dict) or not isinstance(data.get("total"), int)
            or not isinstance(data.get("activas"), list)):
        return "no se pudo confirmar qué reglas quedaron activas."
    pedidas_s = [str(r) for r in pedidas]
    activas: list[tuple[str, str]] = []
    for a in data["activas"]:
        rid = _rule_id(a.get("id")) if isinstance(a, dict) else None
        if rid is not None:
            activas.append((rid, h.scrub(str(a.get("nombre") or ""), 60)))
    if data["total"] > 0 and not data["activas"]:
        return (f"ninguna de las reglas pedidas ({', '.join(pedidas_s)}) está entre las reglas activas de "
                "esta versión de ZAP: no corrió ningún ataque activo.")
    ids = {rid for rid, _ in activas}
    pedidas_ok = [f"{rid} {nombre}" for rid, nombre in activas if rid in pedidas_s]
    extra = [rid for rid, _ in activas if rid not in pedidas_s]
    faltan = [r for r in pedidas_s if r not in ids]
    msg = "reglas activas: " + (", ".join(pedidas_ok[:MAX_RULES_SHOWN]) or "ninguna de las pedidas") + "."
    if faltan:
        msg += f" No están entre las reglas activas de esta versión de ZAP: {', '.join(faltan)}."
    if extra:
        msg += (f" Quedaron prendidas {len(extra)} reglas que no se pidieron (no se pudo restringir la "
                f"política): {', '.join(extra[:MAX_RULES_SHOWN])}.")
    return msg


def zap_hooks(start: str | None, scan_min: int | None, rules: tuple[int, ...] = (),
              seeds: tuple[str, ...] = (), cookie: str | None = None, cookie_url: str | None = None) -> bytes:
    """Hooks de los scripts de ZAP (``--hook``), generados por vibescan.

    - ``start``: el spider arranca ahí y no en la raíz del host. zap-full-scan.py corta la URL a la
      raíz antes del spider ("always reset to spider the host"), y si la app no vive en / (VulnerableApp,
      Benchmark) o hay --herramientas-alcance, desde la raíz no encuentra nada. ``start`` ya pasó por
      valid_start_path e in_scope; json.dumps lo deja como un literal de Python válido.
    - ``scan_min``: tope del escaneo activo, puesto por la API al arrancar ZAP. Pasado por
      ``-config scanner.maxScanDurationInMins`` no se respetó (medido: siguió hasta que se lo mató).
    - ``rules``: si hay, solo esas reglas activas (por id) quedan prendidas en la política. El script
      solo toca la política si recibe ``-c``, y vibescan no lo pasa. Cada id se prende por separado,
      porque uno que no existe en esta versión hace fallar la llamada, y la lista de reglas activas
      queda en ``RULES_OUT`` para el reporte.
    - ``cookie``: header ``Cookie`` de la sesión que inició vibescan, fijado en todos los pedidos con
      una regla del Replacer (``cookie_url``: regex del objetivo). Va antes que las semillas.
    - ``seeds``: URLs completas que ZAP pide al arrancar (``core.access_url``), para que el árbol del
      sitio tenga los parámetros que arma el JS y el escaneo activo los ataque. Ya pasaron por
      ``parse_semillas``. Todo valor externo entra con ``json.dumps``, nunca crudo.
    """
    lines = ["# Generado por vibescan."]
    if scan_min is not None or seeds or cookie is not None:
        lines += ["def zap_started(zap, target):"]
    if cookie is not None:
        lines += [
            "    zap.replacer.add_rule(description='vibescan-sesion', enabled='true', matchtype='REQ_HEADER',",
            f"                          matchregex='false', matchstring='Cookie', replacement={json.dumps(cookie)},",
            f"                          url={json.dumps(cookie_url or '.*')})",
            "    try:",
            "        reglas = zap.replacer.rules",  # en zapv2 es una propiedad, no un método
            "        reglas = reglas() if callable(reglas) else reglas",
            "        puesta = any(isinstance(r, dict) and r.get('description') == 'vibescan-sesion'",
            "                     and str(r.get('enabled')).lower() == 'true' for r in reglas)",
            "    except Exception:",
            "        puesta = False",
            f"    with open('/zap/wrk/{SESION_OUT}', 'w') as fh:",
            "        fh.write('true' if puesta else 'false')",
        ]
    if scan_min is not None:
        lines += [
            f"    zap.ascan.set_option_max_scan_duration_in_mins({int(scan_min)})",
            # Con 2 hilos por host (el default) ZAP no pasa de ~12 pedidos/seg: el ritmo lo pone el proxy.
            f"    zap.ascan.set_option_thread_per_host({ACTIVE_THREADS})",
        ]
        if rules:
            lines += [
                "    import json",
                "    zap.ascan.disable_all_scanners()",
                f"    for rid in {[int(r) for r in rules]!r}:",
                "        try:",
                "            zap.ascan.enable_scanners(str(rid))",
                "        except Exception:",
                "            pass",
                "    try:",
                "        todas = [s for s in zap.ascan.scanners() if isinstance(s, dict)]",
                "        estado = {'total': len(todas), 'activas': [",
                "            {'id': s.get('id'), 'nombre': s.get('name')} for s in todas",
                "            if str(s.get('enabled')).lower() == 'true']}",
                "    except Exception:",
                "        estado = None",
                f"    with open('/zap/wrk/{RULES_OUT}', 'w') as fh:",
                "        json.dump(estado, fh)",
            ]
    if seeds:
        lines += [
            f"    for url in {json.dumps(list(seeds))}:",
            "        try:",
            "            zap.core.access_url(url, followredirects='false')",
            "        except Exception:",
            "            pass",
        ]
    if scan_min is not None or seeds or cookie is not None:
        lines += [""]
    if start is not None:
        lit = json.dumps(start)
        lines += [
            "def zap_spider(zap, target):",
            f"    return zap, {lit}",
            "",
            "def zap_client_spider(zap, target, max_time):",
            f"    return zap, {lit}, max_time",
            "",
            "def zap_ajax_spider(zap, target, max_time):",
            f"    return zap, {lit}, max_time",
            "",
        ]
    return "\n".join(lines).encode("utf-8")


class _ZapCheck(Check):
    phase = 2
    mode = ACTIVO
    ataque = False
    script = "zap-baseline.py"

    def run(self, ctx: ScanContext) -> list[Finding]:
        cfg = ctx.herramientas
        if cfg is None:
            return []
        start = ctx.target.base_url + cfg.inicio
        if not ctx.target.in_scope(start):
            raise ValueError("La ruta de inicio quedó fuera del alcance.")
        # Semillas y sesión: solo en el full scan (la CLI ya lo exige).
        seeds = tuple(ctx.target.base_url + s for s in cfg.semillas) if self.ataque else ()
        if any(not ctx.target.in_scope(s) for s in seeds):
            raise ValueError("Una semilla quedó fuera del alcance.")
        sesion = cfg.sesion if self.ataque else None
        cookie = None
        if sesion is not None:
            try:
                cookie = h.iniciar_sesion(cfg, ctx.target)
            except (h.SesionError, h.ToolError) as exc:
                ctx.add_note(f"{self.name}: no se pudo iniciar la sesión ({exc}). No se corrió ZAP: sin sesión "
                             "mediría otra cosa que la pedida.")
                return []
        args = [self.script, "-t", start, "-m", str(cfg.minutos), "-I",
                "-J", REPORT, "-z",
                _zap_options((cfg.alcance,) if cfg.alcance else (), (cfg.inicio,) if cfg.alcance else (),
                             sesion.excluir if sesion else ())]
        inputs = None
        scan_min = scan_minutes(cfg.timeout, cfg.minutos) if self.ataque else None
        if cfg.inicio != "/" or scan_min is not None:
            args += [f"--hook=/zap/wrk/{HOOK}"]
            # Va por la API (no por -config): acá sí se puede escapar con barras (IPv6: [::1]).
            cookie_url = "^https?://" + "".join(c if c.isalnum() else "\\" + c for c in ctx.target.netloc) + "/.*$"
            inputs = {HOOK: zap_hooks(start if cfg.inicio != "/" else None, scan_min,
                                      tuple(cfg.reglas) if self.ataque else (), seeds, cookie, cookie_url)}
        if scan_min is not None:
            args += ["-T", str(PASSIVE_WAIT_MIN)]  # espera máxima del escaneo pasivo antes del reporte
        run = None
        with cfg.proxy(ctx.target, self.id, ataque=self.ataque) as proxy:
            try:
                run = cfg.runner.run(self.id, h.ZAP_IMAGE, args, proxy, out_dir="/zap/wrk",
                                     outputs=[REPORT, RULES_OUT, SESION_OUT],
                                     timeout=cfg.timeout, inputs=inputs,
                                     # El full scan se corta solo por tiempo (maxScanDurationInMins) y deja
                                     # reporte: si llega al tope, se espera a eso en vez de matarlo.
                                     grace=None if self.ataque else h.GRACIA_TOPE)
            finally:
                cfg.account(proxy, self.id, run)  # aunque la corrida falle
        if self.ataque and cfg.reglas:
            ctx.add_note(f"{self.name}: {rules_note(run.outputs.get(RULES_OUT), cfg.reglas)}")
        if seeds:
            ctx.add_note(f"{self.name}: ZAP recibió {len(seeds)} URLs semilla para pedir antes del spider (las que pidió están en el log).")
        if sesion is not None and cookie is not None:
            if run.outputs.get(SESION_OUT, b"").strip() != b"true":
                ctx.add_note(f"{self.name}: no se pudo confirmar que ZAP haya fijado la cookie de sesión (regla del "
                             "Replacer): lo que está detrás del login puede haberse escaneado sin sesión.")
            viva = h.verificar_sesion(cfg, ctx.target, cookie)
            estado = {True: "seguía activa al terminar",
                      False: "se perdió en algún momento: lo que está detrás del login puede haber quedado sin "
                             "escanear",
                      None: "no se pudo verificar al terminar (sin pedidos disponibles)"}[viva]
            ctx.add_note(f"{self.name}: escaneó con la sesión del usuario de prueba ({sesion.path.name}), que "
                         f"{estado}. Rutas excluidas: {', '.join(sesion.excluir) or 'ninguna'}.")
        if REPORT not in run.outputs:
            why = ""
            if run.budget_exceeded:
                why = (" Se cortó en el tope de pedidos o por insistir fuera de alcance, antes de escribir el "
                       "reporte. Para un full scan, subí --herramientas-max-pedidos y limitá con "
                       "--herramientas-timeout, que ZAP respeta y deja reporte.")
            ctx.add_note(f"{self.name}: ZAP no dejó reporte (código de salida {run.exit_code}).{why}")
            return []
        red = cfg.redactor  # la cookie de sesión, si la hay: se tapa en el JSON crudo, antes de scrub
        raw = red(run.outputs[REPORT].decode("utf-8", errors="replace")).encode("utf-8")
        for row in parse_instances(raw, self.id):
            cfg.instancias.append({k: red(v) if isinstance(v, str) else v for k, v in row.items()})
        vistas = frozenset(parse_set_cookie(raw)[0] for res in ctx.snapshot.responses for raw in res.set_cookies)
        findings = parse_report(raw, self.id, vistas)
        for f in findings:
            f.title, f.explanation, f.fix, f.prompt = red(f.title), red(f.explanation), red(f.fix), red(f.prompt)
            f.evidence = red(f.evidence)
            f.locations = [red(loc) for loc in f.locations]
        return findings


class ZapBaselineCheck(_ZapCheck):
    id = "zap"
    name = "OWASP ZAP baseline (spider y reglas pasivas)"


class ZapAtaqueCheck(_ZapCheck):
    id = "zap-ataque"
    name = "OWASP ZAP full scan (escaneo activo, solo lab)"
    ataque = True
    script = "zap-full-scan.py"
