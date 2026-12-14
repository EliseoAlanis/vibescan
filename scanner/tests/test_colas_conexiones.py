"""Colas de conexiones del proxy y del relay. Con la cola por defecto (5), Nuclei perdía pedidos sin rastro:
EOF en el proxy y handshakes descartados en el relay (lab/medicion-fase2.md, Pedidos perdidos de Nuclei)."""
import re

from vibescan import herramientas as h
from vibescan.proxy import _Server

COLA = 256


def test_cola_del_proxy():
    assert _Server.request_queue_size == COLA


def test_cola_del_relay_en_la_linea_que_corre():
    entry = [line for line in h.RELAY_DOCKERFILE.read_text(encoding="utf-8").splitlines()
             if line.startswith("ENTRYPOINT")]
    assert len(entry) == 1
    assert re.findall(r"backlog=(\d+)", entry[0]) == [str(COLA)]


def test_imagen_del_relay_con_tag_nuevo():
    # Con otro tag, `herramientas preparar` construye la imagen nueva en vez de reusar la vieja.
    assert h.RELAY_IMAGE == "vibescan-relay:2"
