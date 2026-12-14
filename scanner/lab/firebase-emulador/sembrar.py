"""Siembra el emulador de Firebase del lab: dos usuarios de prueba (A y B) y los documentos de una semilla.

Es una herramienta del lab, no de vibescan: crea cuentas y escribe documentos, y solo habla con los
emuladores en 127.0.0.1. Para escribir usa ``Authorization: Bearer owner``, que solo el emulador acepta
(se saltea las reglas). Se niega a correr si el proyecto no empieza con demo-.

    py lab/firebase-emulador/sembrar.py <carpeta>

La carpeta tiene ``semilla.json``: {"proyecto": "demo-...", "documentos": {"ruta/del/doc": {campos}}}. En las
rutas y en los valores, {uid_a}, {uid_b}, {email_a} y {email_b} se reemplazan por los de los usuarios creados.
Escribe ``<carpeta>/.env.local`` (fuera de git) con el proyecto, una API key de mentira y los usuarios.
"""
from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path

import requests

AUTH = "http://127.0.0.1:9099/identitytoolkit.googleapis.com/v1"
FIRESTORE = "http://127.0.0.1:8085"


def encode(value) -> dict:
    if isinstance(value, bool):
        return {"booleanValue": value}
    if isinstance(value, int):
        return {"integerValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, list):
        return {"arrayValue": {"values": [encode(v) for v in value]}}
    if isinstance(value, dict):
        return {"mapValue": {"fields": {k: encode(v) for k, v in value.items()}}}
    return {"nullValue": None}


def fill(value, subs: dict[str, str]):
    if isinstance(value, str):
        for k, v in subs.items():
            value = value.replace("{" + k + "}", v)
        return value
    if isinstance(value, list):
        return [fill(v, subs) for v in value]
    if isinstance(value, dict):
        return {fill(k, subs): fill(v, subs) for k, v in value.items()}
    return value


def main(folder: str) -> int:
    base = Path(folder)
    seed = json.loads((base / "semilla.json").read_text(encoding="utf-8"))
    project = seed["proyecto"]
    if not project.startswith("demo-"):
        print("El proyecto tiene que empezar con demo-.", file=sys.stderr)
        return 2
    key = "demo-" + secrets.token_hex(8)
    users = {}
    for label in ("a", "b"):
        email = f"prueba-{label}-{secrets.token_hex(3)}@lab.test"
        password = secrets.token_urlsafe(18)
        r = requests.post(f"{AUTH}/accounts:signUp", headers={"X-Goog-Api-Key": key},
                          json={"email": email, "password": password, "returnSecureToken": True}, timeout=10)
        r.raise_for_status()
        users[label] = {"email": email, "password": password, "uid": r.json()["localId"]}
    subs = {"uid_a": users["a"]["uid"], "uid_b": users["b"]["uid"],
            "email_a": users["a"]["email"], "email_b": users["b"]["email"]}
    docs_url = f"{FIRESTORE}/v1/projects/{project}/databases/(default)/documents"
    for path, fields in seed["documentos"].items():
        body = {"fields": {k: encode(v) for k, v in fill(fields, subs).items()}}
        r = requests.patch(f"{docs_url}/{fill(path, subs)}", headers={"Authorization": "Bearer owner"},
                           json=body, timeout=10)
        r.raise_for_status()
    (base / ".env.local").write_text(
        "# Generado por lab/firebase-emulador/sembrar.py: usuarios del emulador, fuera de git.\n"
        f"VITE_FIREBASE_PROJECT_ID={project}\nVITE_FIREBASE_API_KEY={key}\n"
        f"PRUEBA_A_EMAIL={users['a']['email']}\nPRUEBA_A_PASSWORD={users['a']['password']}\n"
        f"PRUEBA_B_EMAIL={users['b']['email']}\nPRUEBA_B_PASSWORD={users['b']['password']}\n",
        encoding="utf-8",
    )
    print(f"Listo: 2 usuarios y {len(seed['documentos'])} documentos en {project}. Variables en {base / '.env.local'}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
