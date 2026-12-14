"""Prototipo: las sesiones de la Fase 3 exponen lo que usa el engine y registran uid y tokens en el Redactor."""
from __future__ import annotations

import pytest

from fake_firebase import FakeFirebase
from fake_supabase import FakeSupabase, make_jwt
from vibescan.firebase import FirebaseSession
from vibescan.http_client import RequestLog, Transport
from vibescan.pruebas import PruebasSession, Redactor, load_pruebas
import test_firebase as tf
import test_pruebas as tp

# Lo que leen de la sesión engine.py:78-133 y checks/base.py:37
CONTRATO = ("api", "config", "redactor", "users", "anon", "logins", "tables_read", "request_count",
            "remaining", "ready", "budget_exhausted", "ensure_login")
CONTRATO_CONFIG = ("backend", "api", "uses_tokens", "idor", "tables", "secret_values")


def _supabase_token(tmp_path, fake, monkeypatch):
    for label in ("a", "b"):
        _, user = fake.user(label)
        token = make_jwt({"sub": user["id"], "role": "authenticated"})
        fake.tokens[token] = user["id"]
        monkeypatch.setenv(f"TOKEN_{label.upper()}", token)
    cfg = tp.write_config(tmp_path, fake)
    text = cfg.read_text(encoding="utf-8")
    for l in ("A", "B"):
        text = text.replace(f"{{email: env:PRUEBA_{l}_EMAIL, password: env:PRUEBA_{l}_PASSWORD}}", f"{{token: env:TOKEN_{l}}}")
    cfg.write_text(text, encoding="utf-8")
    return cfg


BACKENDS = {
    "supabase-login": (FakeSupabase, lambda t, f, m: tp.write_config(t, f), PruebasSession),
    "supabase-token": (FakeSupabase, _supabase_token, PruebasSession),
    "firebase-login": (FakeFirebase, lambda t, f, m: tf.write_config(t, f), FirebaseSession),
}


@pytest.fixture(params=sorted(BACKENDS))
def sesion(request, tmp_path, monkeypatch):
    fake_cls, write_config, session_cls = BACKENDS[request.param]
    fake = fake_cls()
    try:
        config = load_pruebas(write_config(tmp_path, fake, monkeypatch))
        redactor = Redactor()
        transport = Transport(rps=500, log=RequestLog(tmp_path / "r.jsonl"), max_requests=20)
        yield fake, session_cls(config, transport, redactor), redactor
    finally:
        fake.close()


def test_expone_lo_que_usa_el_engine(sesion):
    _, s, _ = sesion
    for name in CONTRATO:
        assert hasattr(s, name), name
    for name in CONTRATO_CONFIG:
        assert hasattr(s.config, name), name


def test_tras_el_login_uid_y_tokens_estan_en_el_redactor(sesion):
    fake, s, redactor = sesion
    s.ensure_login()
    assert s.ready
    for ident in s.users.values():
        assert ident.token not in redactor(ident.token), f"token de {ident.key}"
        assert ident.uid not in redactor(ident.uid), f"uid de {ident.key}"
    for refresh in fake.refresh_tokens:
        assert refresh not in redactor(refresh)
