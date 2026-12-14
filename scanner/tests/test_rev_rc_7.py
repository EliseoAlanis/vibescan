"""Regresión de rc-7 (revisión de código del 2026-12-10)."""
import json
import pytest
from vibescan.llm_report import ReportError, load_scan

def test_findings_malformado_es_error_claro(tmp_path):
    (tmp_path / "findings.json").write_text(json.dumps({"findings": ["x"]}), encoding="utf-8")
    with pytest.raises(ReportError):
        load_scan(tmp_path)
