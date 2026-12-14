"""Regresión de esc-3 (revisión de código del 2026-12-10)."""
from vibescan.checks.secrets import find_secrets
from vibescan.models import Severity

KEY = "AIza" + "Sy" + "Q7w3Ez9Rt5Yu1Io8Pa2Sd6Fg4Hj0KlZxCv"[:33]

def test_clave_gemini_no_es_publica_por_diseno():
    assert len(KEY) == 39
    hits = find_secrets('import{GoogleGenAI}from"@google/genai";const ai=new GoogleGenAI({apiKey:"%s"});' % KEY)
    assert hits
    assert hits[0].kind.severity >= Severity.ALTA, (hits[0].kind.rule_id, hits[0].kind.severity)
