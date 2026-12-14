"""Regresión de esc-9 (revisión de código del 2026-12-10)."""
from vibescan.checks.headers import hosting_hint

def test_prompt_local_no_dice_desplegada():
    assert "desplegada en http://127.0.0.1" not in hosting_hint("http://127.0.0.1:3000")
