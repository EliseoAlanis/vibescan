"""El volumen de las plantillas oficiales de Nuclei se verifica por su marcador (herr-2).

``preparar`` escribe ``/plantillas/.vibescan-ok`` al final del script. ``estado``, ``preparar`` y
el runner (antes de correr Nuclei) lo verifican. Un volumen sin marcador (cortado a mitad, o el de
antes del marcador) cuenta como faltante y ``preparar`` lo rehace. Sin Docker: un ``_docker`` falso.
"""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

import vibescan.herramientas as h


class _Fake(h.DockerRunner):
    """``volume``: None (no existe), "vacio" (existe sin marcador) u "ok" (con marcador)."""

    def __init__(self, volume=None, raise_on_run=False, alpine=True):
        super().__init__()
        self.calls = []
        self.volume, self.raise_on_run, self.alpine = volume, raise_on_run, alpine

    def _docker(self, *args, check=True, timeout=120):
        self.calls.append(args)
        if args[:2] == ("volume", "inspect"):
            return subprocess.CompletedProcess(args, 0 if self.volume else 1, "", "no such volume")
        if args[:2] == ("volume", "create"):
            self.volume = "vacio"
        if args[:2] == ("volume", "rm"):
            self.volume = None
        if args[0] == "run" and h.ALPINE_IMAGE in args:
            if "test" in args:  # el chequeo del marcador
                return subprocess.CompletedProcess(args, 0 if self.volume == "ok" else 1, "", "")
            if self.raise_on_run:
                raise h.ToolError("Docker no respondió a tiempo (run).")
            self.volume = "ok"
            return subprocess.CompletedProcess(args, 0, "715\n", "")
        if args[0] == "pull" and h.ALPINE_IMAGE in args:
            self.alpine = True
        return subprocess.CompletedProcess(args, 0, "", "")

    def image_present(self, image):
        return self.alpine if image == h.ALPINE_IMAGE else True

    def _wait(self, name, proxy, timeout, grace=h.GRACIA_TOPE):
        return h.ToolRun(exit_code=0)


def _run_nuclei(r):
    return r.run("nuclei", h.NUCLEI_IMAGE, [], SimpleNamespace(port=1), out_dir="/out", outputs=[], timeout=5,
                 mounts=[f"{h.NUCLEI_TEMPLATES_VOLUME}:/plantillas:ro"])


def _ran_nuclei(r):
    return any(c[0] == "run" and h.NUCLEI_IMAGE in c for c in r.calls)


@pytest.mark.parametrize("volume", [None, "vacio"])
def test_el_runner_no_corre_nuclei_sin_el_volumen_completo(volume):
    r = _Fake(volume=volume)
    with pytest.raises(h.ToolError, match="herramientas preparar"):
        _run_nuclei(r)
    assert not _ran_nuclei(r)
    assert not any(c[:2] == ("network", "create") for c in r.calls)  # falla antes de crear nada


def test_el_runner_no_baja_alpine_para_verificar():
    r = _Fake(volume="ok", alpine=False)
    with pytest.raises(h.ToolError, match="herramientas preparar"):
        _run_nuclei(r)
    assert not any(c[0] in ("pull", "run") for c in r.calls)


def test_el_runner_corre_nuclei_con_el_volumen_completo():
    r = _Fake(volume="ok")
    _run_nuclei(r)
    assert _ran_nuclei(r)
    check = next(c for c in r.calls if c[0] == "run" and "test" in c)
    # El chequeo no baja nada, no tiene red y monta el volumen en solo lectura.
    assert "--pull=never" in check and check[check.index("--network") + 1] == "none"
    assert f"{h.NUCLEI_TEMPLATES_VOLUME}:/plantillas:ro" in check
    assert check[-3:] == ("test", "-f", h.NUCLEI_TEMPLATES_MARKER)


def test_volume_ready_no_crea_el_volumen_si_no_existe():
    r = _Fake(volume=None)
    assert r.volume_ready() is False
    assert not any(c[0] == "run" for c in r.calls)  # docker run -v crearía un volumen vacío


def test_preparar_borra_el_volumen_si_el_run_lanza():
    r = _Fake(raise_on_run=True)
    with pytest.raises(h.ToolError):
        h._preparar_plantillas(r)
    assert ("volume", "create", h.NUCLEI_TEMPLATES_VOLUME) in r.calls
    run_at = next(i for i, c in enumerate(r.calls) if c[0] == "run")
    assert any(c[:2] == ("volume", "rm") for c in r.calls[run_at:]), "el volumen creado quedó vacío"
    assert r.volume is None


def test_el_script_escribe_el_marcador_al_final():
    r = _Fake()
    out = h._preparar_plantillas(r)
    script = next(c for c in r.calls if c[0] == "run")[-1]
    assert script.index("-delete") < script.index(h.NUCLEI_TEMPLATES_MARKER)  # el find no lo borra
    assert script.rstrip().endswith(f"echo $n > {h.NUCLEI_TEMPLATES_MARKER}; echo $n")
    assert '"' not in script  # sin comillas dobles: el script pasa como argumento a docker.exe
    assert "715 archivos" in out


def test_preparar_rehace_un_volumen_sin_marcador():
    # El volumen de antes del marcador (o uno cortado a mitad): existe, pero no cuenta como preparado.
    r = _Fake(volume="vacio")
    done = h.preparar(r)
    assert r.volume == "ok"
    rm_at = r.calls.index(("volume", "rm", h.NUCLEI_TEMPLATES_VOLUME))
    assert rm_at < r.calls.index(("volume", "create", h.NUCLEI_TEMPLATES_VOLUME))
    assert any("incompleto" in d for d in done) and any("715 archivos" in d for d in done)


def test_preparar_no_toca_un_volumen_completo():
    r = _Fake(volume="ok")
    assert not any("Plantillas" in d for d in h.preparar(r))
    assert not any(c[:2] in (("volume", "rm"), ("volume", "create")) for c in r.calls)


def test_preparar_baja_alpine_antes_de_verificar():
    # Sin alpine no se puede leer el marcador: se baja primero, para no rehacer un volumen completo.
    r = _Fake(volume="ok", alpine=False)
    done = h.preparar(r)
    assert ("pull", h.ALPINE_IMAGE) in [c[:2] for c in r.calls]
    assert not any(c[:2] == ("volume", "create") for c in r.calls)
    assert any(h.ALPINE_IMAGE in d for d in done)


@pytest.mark.parametrize("volume, ok", [(None, False), ("vacio", False), ("ok", True)])
def test_estado_mira_el_marcador(volume, ok):
    items = dict(h.estado(_Fake(volume=volume)))
    plantillas = [v for k, v in items.items() if "Plantillas de Nuclei" in k]
    assert plantillas == [ok]
