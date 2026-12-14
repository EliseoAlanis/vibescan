"""Tests de la combinación acotada (prototipo del juez, fuera del repo)."""
import json
from pathlib import Path

import pytest

from test_llm_report import FakeClient, finding, point, reply, write_scan
from vibescan.llm_report import generate, normalize, render, validate

ROOT = Path(__file__).resolve().parents[1]


def puntos(out):
    meta = json.loads(out["paths"]["json"].read_text(encoding="utf-8"))
    return [(p["prioridad"], p.get("prioridad_llm")) for p in meta["respuesta"]["puntos"]]


def test_severity_sets_a_floor_and_the_correction_is_recorded(tmp_path):
    folder = write_scan(tmp_path, [finding("F1", severity="CRITICA"), finding("F2", severity="ALTA"),
                                   finding("F3", severity="BAJA")], host="ejemplo.test")
    client = FakeClient(reply(point(["F1"], "mejora", "Detalle menor"), point(["F2"], "mejora"), point(["F3"], "mejora")))
    out = generate(folder, client)
    assert len(client.calls) == 1  # sin reintento: siempre hay reporte
    assert puntos(out) == [("urgente", "mejora"), ("importante", "mejora"), ("mejora", None)]
    md = out["paths"]["md"].read_text(encoding="utf-8")
    assert md.index("## Qué arreglar primero") < md.index("Detalle menor") < md.index("## Importante")
    assert md.count("_Nota del código: el LLM había puesto este punto en \"Mejoras recomendadas\"") == 2


def test_llm_can_raise_but_not_lower(tmp_path):
    folder = write_scan(tmp_path, [finding("F1", severity="BAJA"), finding("F2", severity="ALTA")], host="ejemplo.test")
    out = generate(folder, FakeClient(reply(point(["F1"], "urgente"), point(["F2"], "urgente"))))
    assert puntos(out) == [("urgente", None), ("urgente", None)]
    assert "Nota del código" not in out["paths"]["md"].read_text(encoding="utf-8")


def test_grouped_point_takes_the_worst_severity(tmp_path):
    folder = write_scan(tmp_path, [finding("F1", severity="CRITICA"), finding("F2", severity="BAJA")], host="ejemplo.test")
    assert puntos(generate(folder, FakeClient(reply(point(["F1", "F2"], "mejora"))))) == [("urgente", "mejora")]


@pytest.mark.parametrize("severity,expected", [("CRITICA", "urgente"), ("MEDIA", "importante")])
def test_local_target_non_hosting_finding_cannot_stay_in_a_confirmar(tmp_path, severity, expected):
    """El hueco de :251-258: en un objetivo local, lo que no depende del hosting no queda en 'a_confirmar'."""
    folder = write_scan(tmp_path, [finding("F1", check_id="headers"), finding("F2", check_id="secrets", severity=severity)])
    out = generate(folder, FakeClient(reply(point(["F1"], "a_confirmar"), point(["F2"], "a_confirmar"))))
    assert puntos(out) == [("a_confirmar", None), (expected, "a_confirmar")]


def test_uncited_critical_goes_first_with_scanner_text(tmp_path):
    leaked = "sk_live_51FAKEfakeKEYforTESTSonly0000NotReal"
    folder = write_scan(tmp_path, [finding("F1", severity="CRITICA", title="Clave de Stripe", fix=f"Rotá {leaked}"),
                                   finding("F2", severity="BAJA", title="Falta Referrer")], host="ejemplo.test")
    out = generate(folder, FakeClient(reply(point(["F2"], "mejora"), resumen="El sitio está bien protegido.")))
    md = out["paths"]["md"].read_text(encoding="utf-8")
    assert md.index("## Hallazgos graves que el LLM no redactó") < md.index("## Mejoras recomendadas")
    assert "**Clave de Stripe**" in md and "## Otros hallazgos" not in md
    assert leaked not in md  # el texto del escáner pasa por redact() igual que lo que va al LLM


def test_spoofed_prioridad_llm_is_dropped(tmp_path):
    spoof = point(["F1"], "mejora")
    spoof["prioridad_llm"] = "cualquier cosa"
    out = generate(write_scan(tmp_path, [finding("F1", severity="BAJA")], host="ejemplo.test"), FakeClient(reply(spoof)))
    assert puntos(out) == [("mejora", None)]


@pytest.mark.parametrize("d", ["examples", "examples/juice-shop"])
def test_measured_replies_are_untouched(d):
    """Camino normal: con las respuestas reales guardadas no cambia ni una prioridad ni una línea del md."""
    scan = normalize(json.loads((ROOT / d / "findings.json").read_text(encoding="utf-8")))
    meta = json.loads((ROOT / d / "reporte-simple.json").read_text(encoding="utf-8"))
    before = [p["prioridad"] for p in meta["respuesta"]["puntos"]]
    out = validate(meta["respuesta"], scan, meta["servidor_propio"])
    assert [p["prioridad"] for p in out["puntos"]] == before and not any("prioridad_llm" in p for p in out["puntos"])
    md = render(out, scan, meta["modelo"], meta["generado"], meta["servidor_propio"])
    assert md == (ROOT / d / "reporte-simple.md").read_text(encoding="utf-8")


def test_point_without_priority_is_a_clean_error(tmp_path):
    from vibescan.llm_report import ReportError
    bad = point(["F1"])
    del bad["prioridad"]
    with pytest.raises(ReportError, match="prioridad inválida"):
        generate(write_scan(tmp_path, [finding("F1", check_id="headers"), finding("F2")]), FakeClient(reply(bad), reply(bad)))
    mixed = point(["F1", "F2"])
    del mixed["prioridad"]
    with pytest.raises(ReportError, match="mezcla"):
        generate(write_scan(tmp_path, [finding("F1", check_id="headers"), finding("F2")]), FakeClient(reply(mixed), reply(mixed)))


def test_existing_hosting_rule_stays_silent(tmp_path):
    """La corrección que ya existía (headers locales -> a_confirmar) no cambia: sin nota ni registro."""
    folder = write_scan(tmp_path, [finding("F1", check_id="headers"), finding("F2", check_id="secrets")])
    out = generate(folder, FakeClient(reply(point(["F1"], "urgente"), point(["F2"], "importante"))))
    assert puntos(out) == [("a_confirmar", None), ("importante", None)]
    assert "Nota del código" not in out["paths"]["md"].read_text(encoding="utf-8")
