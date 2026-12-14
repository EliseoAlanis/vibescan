"""Regresión de rc-4 (revisión de código del 2026-12-10)."""
import json
from vibescan.llm_report import generate

def test_reporte_simple_de_escaneo_incompleto(tmp_path):
    aviso = "ESCANEO INCOMPLETO: la página principal respondió HTTP 403, así que no se analizaron sus headers."
    data = {"target": {"host": "localhost", "scheme": "http", "port": 4173, "base_url": "http://localhost:4173"},
            "notes": [aviso], "errors": [], "skipped_checks": [], "passed": [], "findings": []}
    (tmp_path / "findings.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    out = generate(tmp_path, client=None)
    md = out["paths"]["md"].read_text(encoding="utf-8")
    assert "no encontró problemas" not in md and "INCOMPLETO" in md.upper(), md
