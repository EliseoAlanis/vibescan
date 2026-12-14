"""API key de la Fase 4: orden de búsqueda y almacén de credenciales (falso: nunca el real)."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

import vibescan.apikey as apikey
from vibescan.cli import main

ROOT = Path(__file__).resolve().parents[1]
FAKE_KEY = "sk-ant-api03-FAKEkeyNOTreal0000"


class FakeKeyring:
    def __init__(self, stored=None, broken=False):
        self.store = {} if stored is None else {(apikey.KEYRING_SERVICE, apikey.KEYRING_USER): stored}
        self.broken = broken

    def get_password(self, service, user):
        if self.broken:
            raise RuntimeError("sin backend")
        return self.store.get((service, user))

    def set_password(self, service, user, value):
        if self.broken:
            raise RuntimeError("sin backend")
        self.store[(service, user)] = value

    def delete_password(self, service, user):
        del self.store[(service, user)]


@pytest.fixture
def fake_keyring(monkeypatch):
    kr = FakeKeyring()
    monkeypatch.setattr(apikey, "_backend", lambda: kr)
    return kr


def test_nothing_configured():
    assert apikey.resolve() == (None, None)


def test_order_env_then_keyring_then_standard_env(monkeypatch, fake_keyring):
    monkeypatch.setenv(apikey.STANDARD_ENV_VAR, "estandar")
    assert apikey.resolve() == ("estandar", "env-standard")
    apikey.save("del-almacen")
    assert apikey.resolve() == ("del-almacen", "keyring")
    monkeypatch.setenv(apikey.ENV_VAR, "propia")
    assert apikey.resolve() == ("propia", "env")


def test_broken_keyring_falls_back_to_env(monkeypatch):
    monkeypatch.setattr(apikey, "_backend", lambda: FakeKeyring(broken=True))
    monkeypatch.setenv(apikey.STANDARD_ENV_VAR, "estandar")
    assert apikey.resolve() == ("estandar", "env-standard")
    with pytest.raises(apikey.ApiKeyError, match=apikey.ENV_VAR):
        apikey.save("x")


def test_save_rejects_empty_or_spaced_values(fake_keyring):
    for bad in ("", "   ", "sk-ant- con espacios"):
        with pytest.raises(apikey.ApiKeyError):
            apikey.save(bad)
    assert fake_keyring.store == {}


def test_uses_its_own_keyring_service(fake_keyring):
    apikey.save(FAKE_KEY)
    assert list(fake_keyring.store) == [("vibescan", "anthropic-api-key")]


def test_cli_key_save_status_delete_never_print_the_key(monkeypatch, fake_keyring, capsys):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": FAKE_KEY)
    assert main(["key", "guardar"]) == 0
    assert main(["key", "estado"]) == 0
    assert main(["key", "borrar"]) == 0
    assert main(["key", "estado"]) == 1
    out = capsys.readouterr()
    assert FAKE_KEY not in out.out + out.err
    assert "almacén de credenciales" in out.out and fake_keyring.store == {}


def test_client_receives_the_key_explicitly(monkeypatch, fake_keyring):
    pytest.importorskip("anthropic")
    from vibescan.llm_report import AnthropicClient

    apikey.save(FAKE_KEY)
    client = AnthropicClient()
    assert client._client.api_key == FAKE_KEY


def test_cli_without_key_never_reads_the_real_keyring(tmp_path):
    """El subproceso hereda el backend nulo de conftest: aunque el usuario tenga una key guardada,
    los tests no la usan ni llaman a la API."""
    assert os.environ["PYTHON_KEYRING_BACKEND"] == "keyring.backends.null.Keyring"
    proc = subprocess.run([sys.executable, "-m", "vibescan", "key", "estado"], cwd=ROOT,
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert proc.returncode == 1 and "No hay API key" in proc.stdout
