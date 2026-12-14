from __future__ import annotations

from types import SimpleNamespace

import pytest

from fixture_server import start_server
from vibescan.engine import run_scan
from vibescan.http_client import RequestLog, Transport
from vibescan.report import write_reports
from vibescan.target import parse_target

# Valores completos de las claves FALSAS plantadas en el fixture. Nunca deben
# aparecer completos en reportes ni logs.
FAKE_SECRETS = [
    "sk_live_51FAKEfakeKEYforTESTSonly0000NotReal",
    "AKIAFAKEEXAMPLE12345",
    "FAKEfakeFAKEfake/NOTreal+TESTonly0000000",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImZha2Vwcm9qZWN0cmVmMDAwIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoyMDAwMDAwMDAwfQ.FAKEsignatureNOTvalid0000FAKEsignatureNOTvalid00",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImZha2Vwcm9qZWN0cmVmMDAwIiwicm9sZSI6ImFub24iLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MjAwMDAwMDAwMH0.FAKEsignatureNOTvalid0000FAKEsignatureNOTvalid00",
    "AIzaSyFAKEfakeFAKEfakeTESTonly000000000",
    "q8Zr4Lw2Xv9Tn1Kp7Ys3Hd6Fb0Mc5Je",
    "sk-proj-FAKEfakeFAKEfakeTESTkeyNOTreal1234567890abcdefGHIJ",
    "FAKE-session-123",  # valor de la cookie de sesión
    "AIzaSyFAKEmapsKEYtestONLY0000000000000x",  # en el query de un script de otro host
    "FAKEqueryTOKENnotREAL0001",  # en el query de un CSS del mismo host
]


@pytest.fixture(scope="session")
def fixture_server():
    server = start_server()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="session")
def site_netloc(fixture_server) -> str:
    return f"127.0.0.1:{fixture_server.server_address[1]}"


@pytest.fixture(scope="session")
def scan(site_netloc, tmp_path_factory):
    out = tmp_path_factory.mktemp("scan")
    log = RequestLog(out / "requests.jsonl")
    transport = Transport(rps=50, log=log)
    result = run_scan(parse_target(site_netloc), transport)
    paths = write_reports(result, out)
    return SimpleNamespace(result=result, out=out, paths=paths, log=log, netloc=site_netloc)


@pytest.fixture(autouse=True)
def _no_real_api_key(monkeypatch):
    """Ningún test usa la key real: sin variables, sin el almacén de credenciales del sistema
    (ni en este proceso ni en los subprocesos de la CLI)."""
    import vibescan.apikey as apikey

    for var in (apikey.ENV_VAR, apikey.STANDARD_ENV_VAR, "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(apikey, "_backend", lambda: None)
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
    monkeypatch.setenv("PYTHONIOENCODING", "utf-8")  # la CLI en subprocesos imprime acentos
