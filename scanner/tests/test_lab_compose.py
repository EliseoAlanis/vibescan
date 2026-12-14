"""El lab publica sus apps vulnerables solo en 127.0.0.1, en todos sus docker-compose versionados."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml

SCANNER = Path(__file__).resolve().parents[1]
LAB = SCANNER / "lab"
# Puerto corto: "127.0.0.1:HOST:CONTENEDOR[/proto]". El del host puede venir interpolado con un
# valor por defecto (supabase-local: "127.0.0.1:${KONG_HTTP_PORT:-54321}:8000/tcp").
_SHORT_PORT_RE = re.compile(r"127\.0\.0\.1:(\d+|\$\{[A-Z_][A-Z0-9_]*:-\d+\}):\d+(/tcp|/udp)?")


def _composes() -> list[Path]:
    """Los docker-compose.yml versionados bajo lab/. Con git: lab/apps/ son clones de terceros que
    no se abren, y lab/vibenotas/ tiene node_modules/ y dist/ sin versionar."""
    out = subprocess.run(["git", "ls-files", "-z", "--", "lab"], cwd=SCANNER, capture_output=True, check=True).stdout
    paths = [SCANNER / p for p in out.decode("utf-8").split("\0") if p]
    return sorted(p for p in paths if p.name == "docker-compose.yml" and "apps" not in p.relative_to(LAB).parts[:1])


COMPOSES = _composes()


def test_se_revisan_todos_los_compose_del_lab():
    # Parametrizar sobre una lista vacía se saltea en silencio: que estén los que publican puertos hoy.
    rel = {p.relative_to(LAB).as_posix() for p in COMPOSES}
    assert {"docker-compose.yml", "firebase-emulador/docker-compose.yml", "supabase-local/docker-compose.yml",
            "vibenotas/docker-compose.yml"} <= rel, rel


@pytest.mark.parametrize("compose", COMPOSES, ids=lambda p: p.relative_to(LAB).as_posix())
def test_lab_ports_bind_only_to_loopback(compose):
    data = yaml.safe_load(compose.read_text(encoding="utf-8"))
    published = 0
    for name, service in data["services"].items():
        assert "network_mode" not in service, f"{name}: network_mode puede saltear el bind a 127.0.0.1"
        for port in service.get("ports", []):
            if isinstance(port, dict):  # sintaxis larga
                assert port.get("host_ip") == "127.0.0.1" and port.get("published"), f"{name}: {port}"
            else:
                assert _SHORT_PORT_RE.fullmatch(str(port)), f"{name}: {port}"
            published += 1
    assert published > 0


@pytest.mark.parametrize("port, ok", [
    ("127.0.0.1:3000:3000", True),
    ("127.0.0.1:${KONG_HTTP_PORT:-54321}:8000/tcp", True),
    ("127.0.0.1:8080:8080/udp", True),
    ("3000:3000", False),
    ("0.0.0.0:3000:3000", False),
    ("3000", False),
    ("127.0.0.1:${PORT}:80", False),  # sin valor por defecto: podría quedar vacío
    ("127.0.0.1::80", False),  # puerto del host al azar
    ("127.0.0.1:3000-3005:3000-3005", False),
    ("127.0.0.10:3000:3000", False),
])
def test_regex_de_puertos_cortos(port, ok):
    assert bool(_SHORT_PORT_RE.fullmatch(port)) is ok
