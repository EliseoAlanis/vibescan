"""Regresión de rc-8 (revisión de código del 2026-12-10)."""
import pytest
from vibescan.cli import build_parser

@pytest.mark.parametrize("value", ["0", "-1"])
@pytest.mark.parametrize("flag", ["--max-requests-pruebas", "--max-assets"])
def test_topes_no_aceptan_cero_ni_negativos(flag, value):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["scan", "localhost", flag, value])
