"""Firebase falso para los tests de la Fase 3 (emuladores de Auth y Firestore mínimos, en 127.0.0.1).

Imita lo medido contra el emulador real (firebase-tools 15.37.0): login con la key en ``X-Goog-Api-Key``
(sin key: 403), tokens JWT ``alg: none``, listas ``{"documents": [...], "nextPageToken": ...}``, ``{}`` si
está vacía, 403 PERMISSION_DENIED si ninguna regla deja (también para una colección sin regla), 404 para un
documento que no existe y 400 para un Bearer que no es JWT. Como el real, ``Bearer owner`` se saltea las
reglas: el test comprueba que vibescan nunca lo manda.

Colecciones (reglas escritas en Python):

- ``abierta``: ``allow read: if true``, con documentos de A y B (``userId``);
- ``logueados``: ``request.auth != null``;
- ``por_dueno``: ``resource.data.userId == request.auth.uid`` (listar sin filtro: 403 para todos);
- ``usuarios/{uid}/notas``: solo el dueño de la ruta;
- ``usuarios_mal/{uid}/notas``: cualquier logueado;
- ``usuarios_get/{uid}/notas``: listar solo el dueño, pero leer por id cualquier logueado;
- ``planes``: pública, sin dueño;
- ``cuentas``: pública, sin dueño, con ``username`` y ``passwordHash`` (login propio de la app);
- ``vacia``: abierta y sin documentos.

Con ``third_party_docs=N`` agrega N documentos de otros usuarios al principio de ``logueados``.
Registra cada pedido (método, path y si mandó ``Bearer owner``) en ``requests``.
"""
from __future__ import annotations

import base64
import json
import secrets
import string
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

LOGIN = "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword"
ALNUM = string.ascii_letters + string.digits


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def rand_id(n: int = 20) -> str:
    return "".join(secrets.choice(ALNUM) for _ in range(n))


def emulator_token(uid: str, email: str, project: str) -> str:
    payload = {"email": email, "user_id": uid, "sub": uid, "aud": project,
               "iss": f"https://securetoken.google.com/{project}", "nonce": secrets.token_hex(8)}
    return f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(payload)}."


def encode(value) -> dict:
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, bool):
        return {"booleanValue": value}
    if isinstance(value, int):
        return {"integerValue": str(value)}
    if isinstance(value, list):
        return {"arrayValue": {"values": [encode(v) for v in value]}}
    if isinstance(value, dict):
        return {"mapValue": {"fields": {k: encode(v) for k, v in value.items()}}}
    return {"nullValue": None}


class FakeFirebase:
    def __init__(self, *, project: str = "demo-vibescan", third_party_docs: int = 0, third_party_open: int = 0):
        self.project = project
        self.api_key = "demo-" + secrets.token_hex(8)
        self.users: dict[str, dict] = {}  # email -> {password, uid, label}
        self.tokens: dict[str, str] = {}  # token -> uid
        self.refresh_tokens: list[str] = []
        self.requests: list[tuple[str, str]] = []
        self.owner_bearer_seen = 0
        self.faults: list[tuple[str, str | None, int]] = []  # (prefijo de ruta, uid o None, status a responder)
        for label in ("a", "b"):
            email = f"usuario-{label}-{secrets.token_hex(3)}@prueba.test"
            self.users[email] = {"password": secrets.token_urlsafe(18), "uid": rand_id(28), "label": label}
        ua, ub = self.user("a")[1]["uid"], self.user("b")[1]["uid"]
        self.docs: dict[str, dict] = {}  # ruta relativa a documents/ -> campos simples
        for uid, tag in ((ua, "a"), (ub, "b")):
            for col in ("abierta", "logueados", "por_dueno"):
                for n in range(2):
                    self.docs[f"{col}/{rand_id()}"] = {"userId": uid, "texto": f"{col}-{tag}-{n}"}
            for col in ("usuarios", "usuarios_mal", "usuarios_get"):
                self.docs[f"{col}/{uid}/notas/{rand_id()}"] = {"texto": f"nota-de-{tag}"}
        others = {f"logueados/{rand_id()}": {"userId": rand_id(28), "texto": "ajeno"} for _ in range(third_party_docs)}
        self.docs = {**others, **self.docs}  # los ajenos primero: los de A y B quedan en otra página
        (ea, _), (eb, _) = self.user("a"), self.user("b")
        for uid, email, tag in ((ua, ea, "a"), (ub, eb, "b")):
            self.docs[f"miembros/{rand_id()}"] = {"nombre": f"grupo-{tag}", "miembros": [uid]}
            self.docs[f"por_correo/{rand_id()}"] = {"autorEmail": email, "texto": f"correo-{tag}"}
        self.project_id = rand_id()
        for uid, tag in ((ua, "a"), (ub, "b")):  # ids con puntos: vibescan no los pide
            self.docs[f"usuarios_punto/{uid}/notas/nota.de.{tag}.{rand_id(12)}"] = {"texto": f"punto-de-{tag}"}
        self.docs[f"proyectos/{self.project_id}/tareas/{rand_id()}"] = {"userId": ua, "texto": "tarea-a"}
        for _ in range(third_party_open):
            self.docs[f"terceros/{rand_id()}"] = {"userId": rand_id(28), "texto": "de-otro"}
        self.docs[f"planes/{rand_id()}"] = {"nombre": "Gratis", "precio": 0}
        self.docs[f"cuentas/{rand_id()}"] = {"username": "admin", "passwordHash": secrets.token_hex(32),
                                             "isAdmin": True}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    # --- datos útiles para los tests -------------------------------------------------------------
    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def user(self, label: str) -> tuple[str, dict]:
        return next((e, u) for e, u in self.users.items() if u["label"] == label)

    def doc_of(self, collection: str, label: str) -> str:
        uid = self.user(label)[1]["uid"]
        return next(p for p, f in self.docs.items() if p.startswith(collection + "/") and f.get("userId") == uid)

    def env_file_text(self) -> str:
        (ea, ua), (eb, ub) = self.user("a"), self.user("b")
        return (f"VITE_FIREBASE_PROJECT_ID={self.project}\nVITE_FIREBASE_API_KEY={self.api_key}\n"
                f"FIREBASE_EMULADOR={self.base_url}\n"
                f"PRUEBA_A_EMAIL={ea}\nPRUEBA_A_PASSWORD={ua['password']}\n"
                f"PRUEBA_B_EMAIL={eb}\nPRUEBA_B_PASSWORD={ub['password']}\n")

    def secret_values(self) -> list[str]:
        values = [self.api_key, *self.tokens, *self.refresh_tokens]
        for email, u in self.users.items():
            values += [email, u["password"], u["uid"]]
        values += [seg for p in self.docs for i, seg in enumerate(p.split("/")) if i % 2 == 1]  # ids de documentos
        return values

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # --- reglas ------------------------------------------------------------------------------------
    def allowed(self, op: str, path: str, uid: str | None, fields: dict | None) -> bool:
        parts = path.split("/")
        col = parts[0]
        if col in ("abierta", "planes", "cuentas", "vacia", "terceros"):
            return True
        if col in ("logueados", "miembros", "por_correo"):
            return uid is not None
        if col == "por_dueno":
            return op == "get" and uid is not None and fields is not None and fields.get("userId") == uid
        if col in ("usuarios", "usuarios_mal", "usuarios_get", "usuarios_punto") and len(parts) >= 3 and parts[2] == "notas":
            if col == "usuarios":
                return uid == parts[1]
            if col == "usuarios_mal":
                return uid is not None
            return uid == parts[1] if op == "list" else uid is not None
        if col == "proyectos" and len(parts) >= 3 and parts[2] == "tareas":
            return op == "get" and uid is not None and fields is not None and fields.get("userId") == uid
        return False  # sin regla: 403, como el emulador

    # --- servidor ----------------------------------------------------------------------------------
    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silencio
                pass

            def _send(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                parts = urlsplit(self.path)
                fake.requests.append(("POST", parts.path))
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                if parts.path != LOGIN:
                    return self._send(404, {"error": {"code": 404, "message": "Not Found"}})
                key = self.headers.get("X-Goog-Api-Key") or parse_qs(parts.query).get("key", [None])[0]
                if not key:
                    return self._send(403, {"error": {"code": 403, "message": "The request is missing a valid API key."}})
                u = fake.users.get(body.get("email"))
                if not u or u["password"] != body.get("password"):
                    return self._send(400, {"error": {"code": 400, "message": "INVALID_PASSWORD"}})
                email = body["email"]
                token = emulator_token(u["uid"], email, fake.project)
                refresh = secrets.token_urlsafe(30)
                fake.tokens[token] = u["uid"]
                fake.refresh_tokens.append(refresh)
                return self._send(200, {"kind": "identitytoolkit#VerifyPasswordResponse", "localId": u["uid"],
                                        "email": email, "idToken": token, "refreshToken": refresh,
                                        "expiresIn": "3600", "registered": True})

            def do_GET(self):
                parts = urlsplit(self.path)
                fake.requests.append(("GET", parts.path))
                prefix = f"/v1/projects/{fake.project}/databases/(default)/documents/"
                if not parts.path.startswith(prefix):
                    return self._send(404, {"error": {"code": 404, "message": "Not Found"}})
                auth = self.headers.get("Authorization", "")
                uid = None
                if auth == "Bearer owner":
                    fake.owner_bearer_seen += 1
                    admin = True
                else:
                    admin = False
                    if auth.startswith("Bearer "):
                        token = auth[len("Bearer "):]
                        if token.count(".") != 2:
                            return self._send(400, {"error": {"code": 400, "message": "invalid jwt"}})
                        uid = fake.tokens.get(token)
                path = unquote(parts.path[len(prefix):]).strip("/")
                for start, who, status in fake.faults:
                    if path.startswith(start) and (who is None or who == uid):
                        return self._send(status, {"error": {"code": status, "message": "falla inyectada"}})
                denied = {"error": {"code": 403, "message": "PERMISSION_DENIED", "status": "PERMISSION_DENIED"}}
                if path.count("/") % 2 == 1:  # documento
                    fields = fake.docs.get(path)
                    if not admin and not fake.allowed("get", path, uid, fields):
                        return self._send(403, denied)
                    if fields is None:
                        return self._send(404, {"error": {"code": 404, "message": "not found"}})
                    return self._send(200, self._doc(prefix, path, fields))
                if not admin and not fake.allowed("list", path, uid, None):
                    return self._send(403, denied)
                q = parse_qs(parts.query)
                size = int(q.get("pageSize", ["20"])[0])
                start = int(q.get("pageToken", ["0"])[0] or 0)
                depth = path.count("/") + 1
                matches = [p for p in fake.docs if p.startswith(path + "/") and p.count("/") == depth]
                page = matches[start:start + size]
                body: dict = {}
                if page:
                    body["documents"] = [self._doc(prefix, p, fake.docs[p]) for p in page]
                if start + size < len(matches):
                    body["nextPageToken"] = str(start + size)
                return self._send(200, body)

            @staticmethod
            def _doc(prefix: str, path: str, fields: dict) -> dict:
                return {"name": f"projects/{fake.project}/databases/(default)/documents/{path}",
                        "fields": {k: encode(v) for k, v in fields.items()},
                        "createTime": "2026-12-09T00:00:00Z", "updateTime": "2026-12-09T00:00:00Z"}

        return Handler
