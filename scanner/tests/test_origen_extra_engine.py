"""Juez: el engine vuelve a pasar por la allowlist el segundo origen de Firebase (Auth). Fija el comportamiento
que hoy depende de getattr(pruebas, "extra_origins", [])."""
from __future__ import annotations

import dataclasses

import pytest

from fake_firebase import FakeFirebase
from vibescan.allowlist import ScopeDenied
from vibescan.engine import run_scan
from vibescan.firebase import FirebaseSession
from vibescan.http_client import Transport
from vibescan.pruebas import Redactor, load_pruebas
from vibescan.target import parse_target
import test_firebase as tf


def test_engine_denies_a_firebase_auth_origin_outside_the_allowlist(site_netloc, tmp_path):
    fake = FakeFirebase()
    try:
        config = load_pruebas(tf.write_config(tmp_path, fake))
        # load_firebase solo acepta orígenes locales: se arma a mano el caso que la config no deja pasar.
        config = dataclasses.replace(config, auth=parse_target("https://auth.no-autorizado.invalid"))
        session = FirebaseSession(config, Transport(rps=100), Redactor())
        with pytest.raises(ScopeDenied):
            run_scan(parse_target(site_netloc), Transport(rps=100), pruebas=session)
        assert fake.requests == []
    finally:
        fake.close()
