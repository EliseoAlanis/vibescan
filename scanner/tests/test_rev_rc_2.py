"""Regresión de rc-2 (revisión de código del 2026-12-10)."""
import json
from vibescan.llm_report import LLMReply, generate

class FakeClient:
    def __init__(self, *r): self.r = list(r)
    def complete(self, *, system, messages, schema):
        return LLMReply(text=json.dumps(self.r.pop(0)), model="m", usage={})

def test_secreto_local_no_puede_ir_a_confirmar(tmp_path):
    f = {"id": "F1", "check_id": "secrets", "rule_id": "r", "title": "Clave secreta de Stripe expuesta",
         "severity": "CRITICA", "severity_label": "Crítica", "explanation": "e", "fix": "f", "prompt": "p",
         "locations": ["http://localhost:4173/"], "evidence": ""}
    data = {"target": {"host": "localhost", "scheme": "http", "port": 4173, "base_url": "http://localhost:4173"},
            "notes": [], "errors": [], "skipped_checks": [], "passed": [], "findings": [f]}
    (tmp_path / "findings.json").write_text(json.dumps(data), encoding="utf-8")
    pt = {"ids": ["F1"], "prioridad": "a_confirmar", "titulo": "T", "que_pasa": "x", "por_que_importa": "y", "que_hacer": "z"}
    out = generate(tmp_path, FakeClient({"resumen": "R", "puntos": [pt], "advertencias_sobre_los_datos": []}))
    md = out["paths"]["md"].read_text(encoding="utf-8")
    assert "## Para confirmar en el sitio publicado" not in md, "un secreto crítico quedó como 'a_confirmar'"
