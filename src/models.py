"""Modelos de datos y utilidades de puntuación compartidas entre módulos."""

from dataclasses import asdict, dataclass

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

# Penalización por severidad sobre una escala base de 100 puntos
SEVERITY_PENALTIES: dict[str, int] = {
    "CRITICAL": 20,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 3,
    "INFO": 0,
}


@dataclass(frozen=True)
class Finding:
    """Representa un hallazgo individual de seguridad mapeado a OWASP Top 10."""

    module: str
    rule_id: str
    title: str
    severity: str
    owasp_category: str
    cwe: str
    target: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        """Convierte el hallazgo a diccionario serializable en JSON."""
        return asdict(self)


def calculate_score(findings: list[Finding]) -> int:
    """Calcula un puntaje de seguridad entre 0 y 100 según la severidad de los hallazgos."""
    penalty = sum(SEVERITY_PENALTIES.get(f.severity.upper(), 0) for f in findings)
    return max(0, 100 - penalty)


def score_to_grade(score: int) -> str:
    """Convierte un puntaje numérico (0-100) a una calificación alfabética (A-F)."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"
