"""Tests que propone el juez (alcance de red de una entrada). Ninguno toca la red: solo parseo y validación."""
from __future__ import annotations

from datetime import date

import pytest
import yaml

from vibescan.allowlist import DEFAULT_TARGETS, PASIVO, AllowlistError, authorize, load_allowlist
from vibescan.target import TargetError, parse_target

TODAY = date(2026, 12, 5)
SITE = "sitio.example.test"


def entry(host=SITE, categoria="sitio-de-prueba", chequeos="pasivo", **auth):
    data = {"fuente": "x", "autorizado_por": "y", "fecha": "2026-01-01", "alcance": "z",
            "vencimiento": "2027-06-01", "evidencia": "lab/README.md"}
    data.update(auth)
    return {"host": host, "categoria": categoria, "chequeos": chequeos, "autorizacion": data}


def write_targets(tmp_path, entries):
    path = tmp_path / "targets.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "objetivos": entries}, sort_keys=False), encoding="utf-8")
    return path


# --- 1. puerto: la entrada cubre el host entero; cada escaneo, un esquema y un puerto --------

@pytest.mark.parametrize("raw", [SITE, f"{SITE}:8443", f"{SITE}:22", f"http://{SITE}:8080"])
def test_entry_covers_any_port_and_scheme_of_its_host(tmp_path, raw):
    perm = authorize(parse_target(raw), path=write_targets(tmp_path, [entry()]), today=TODAY)
    assert perm.modes == {PASIVO}


def test_each_scan_is_bound_to_one_scheme_and_port():
    t = parse_target(f"{SITE}:8443")
    assert t.in_scope(f"https://{SITE}:8443/x")
    assert not t.in_scope(f"https://{SITE}/x")
    assert not t.in_scope(f"http://{SITE}:8443/x")


# --- 2. fuera del lab, una IP literal tiene que ser pública ------------------------------------

NON_PUBLIC = ["127.0.0.2", "10.0.0.5", "192.168.1.10", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
              "::ffff:127.0.0.1", "0:0:0:0:0:0:0:1", "fe80::1", "fc00::1", "192.0.2.1", "224.0.0.1"]


@pytest.mark.parametrize("categoria", ["sitio-de-prueba", "autorizado"])
@pytest.mark.parametrize("host", NON_PUBLIC)
def test_non_public_ip_literal_is_rejected_outside_lab(tmp_path, host, categoria):
    (tmp_path / "autorizaciones").mkdir()
    (tmp_path / "autorizaciones" / "e.txt").write_text("x", encoding="utf-8")
    evidencia = "autorizaciones/e.txt" if categoria == "autorizado" else "lab/README.md"
    path = write_targets(tmp_path, [entry(host=host, categoria=categoria, evidencia=evidencia)])
    with pytest.raises(AllowlistError, match="no es una dirección pública"):
        load_allowlist(path)


@pytest.mark.parametrize("host", ["93.184.216.34", "2606:4700:4700::1111"])
def test_public_ip_literal_still_loads(tmp_path, host):  # solo validación: no se conecta
    (e,) = load_allowlist(write_targets(tmp_path, [entry(host=host)]))
    assert e.host == host


# --- 3. un nombre con forma de número no es un dominio ------------------------------------------

@pytest.mark.parametrize("raw", ["127.1", "2130706433", "0x7f.1", "0x7f000001", "127.0.0.01", "0", "0177.0.0.1",
                                 "10.5:8080", "http://167772165"])
def test_numeric_looking_hostnames_are_rejected(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


@pytest.mark.parametrize("raw", ["127.0.0.1.evil.test", "3m.example.test", "x1.example.test", "127.0.0.1:9",
                                 "[::1]:80", "0x.example.test", "example.0xyz"])
def test_normal_hosts_still_parse(raw):
    parse_target(raw)


# --- 4. disparador de la parte que queda pendiente ----------------------------------------------

def test_repo_allowlist_is_lab_only_until_resolved_ips_are_checked():
    """Hoy no se mira a qué IP resuelve un nombre autorizado. Antes de cargar la primera entrada que no
    sea lab: resolver y rechazar IPs no públicas en authorize, y fijar esa IP en el proxy."""
    assert all(e.categoria == "lab" for e in load_allowlist(DEFAULT_TARGETS))
