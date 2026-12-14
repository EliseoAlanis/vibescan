"""Modelos de datos compartidos por todos los módulos de chequeo."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    BAJA = 1
    MEDIA = 2
    ALTA = 3
    CRITICA = 4

    @property
    def label(self) -> str:
        return _LABELS[self]


_LABELS = {
    Severity.INFO: "Informativa",
    Severity.BAJA: "Baja",
    Severity.MEDIA: "Media",
    Severity.ALTA: "Alta",
    Severity.CRITICA: "Crítica",
}


@dataclass
class Finding:
    """Un hallazgo listo para el reporte.

    Regla de oro: ``evidence`` y ``locations`` nunca contienen un secreto completo.
    Los módulos que detectan secretos deben enmascararlos ANTES de crear el Finding.
    """

    check_id: str
    rule_id: str
    title: str
    severity: Severity
    explanation: str  # qué significa, en lenguaje simple
    fix: str  # cómo arreglarlo
    prompt: str  # prompt para pegar en Lovable/Cursor
    locations: list[str] = field(default_factory=list)
    evidence: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name
        data["severity_label"] = self.severity.label
        return data
