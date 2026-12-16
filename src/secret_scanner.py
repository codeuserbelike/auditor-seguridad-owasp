"""Módulo 3: Escáner estático de secretos en código fuente (Regex + Entropía de Shannon).

Recorre un directorio de archivos fuente ignorando `.git`, entornos virtuales y
archivos binarios para detectar credenciales hardcodeadas (claves AWS, llaves
privadas PEM, URIs de bases de datos con contraseña, SECRET_KEY y tokens de alta
entropía). Todos los hallazgos se reportan SIEMPRE con valores enmascarados.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.models import Finding, calculate_score, score_to_grade

MODULE_NAME = "Secret Scanner"
OWASP_CRYPTO = "A02:2021 Cryptographic Failures"
CWE_HARDCODED = "CWE-798"

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    "node_modules",
    ".mypy_cache",
    ".ruff_cache",
}

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".exe",
    ".dll",
    ".so",
    ".pyc",
    ".woff",
    ".woff2",
    ".ttf",
    ".mp4",
    ".mp3",
}


@dataclass(frozen=True)
class SecretRule:
    """Regla compilada para detectar patrones conocidos de credenciales."""

    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    remediation: str
    secret_group: int = 0


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC-001",
        title="Clave de acceso AWS hardcodeada (AKIA...)",
        severity="CRITICAL",
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        remediation=(
            "Revocar la credencial en AWS IAM, migrar a roles IAM temporales o "
            "variables de entorno gestionadas (AWS Secrets Manager)."
        ),
        secret_group=1,
    ),
    SecretRule(
        rule_id="SEC-002",
        title="Cabecera de llave privada criptográfica (PEM) en el código",
        severity="CRITICAL",
        pattern=re.compile(
            r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"
        ),
        remediation=(
            "Eliminar inmediatamente la llave privada del repositorio, rotar el par "
            "de llaves y cargarla desde un vault seguro en tiempo de ejecución."
        ),
        secret_group=1,
    ),
    SecretRule(
        rule_id="SEC-003",
        title="Cadena de conexión a base de datos con contraseña embebida",
        severity="CRITICAL",
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql)://"
            r"[^:\s\"']+:([^@\s\"']+)@[^\s\"']+)"
        ),
        remediation=(
            "Inyectar la cadena de conexión mediante variables de entorno (DATABASE_URL) "
            "y rotar la contraseña comprometida."
        ),
        secret_group=2,
    ),
    SecretRule(
        rule_id="SEC-004",
        title="Clave de firma o secreto de aplicación hardcodeado (SECRET_KEY)",
        severity="HIGH",
        pattern=re.compile(
            r"(?i)\b(?:SECRET_KEY|JWT_SECRET|APP_SECRET|SIGNING_KEY)\s*[:=]\s*[\"']([^\"'\n]{6,})[\"']"
        ),
        remediation=(
            "Leer SECRET_KEY desde variables de entorno (`os.getenv`) o un gestor de "
            "secretos y nunca versionar claves reales."
        ),
        secret_group=1,
    ),
    SecretRule(
        rule_id="SEC-005",
        title="API Key o credencial de servicio hardcodeada",
        severity="HIGH",
        pattern=re.compile(
            r"(?i)\b(?:[A-Z0-9_]*API_KEY|[A-Z0-9_]*API_TOKEN|ACCESS_TOKEN|"
            r"CLIENT_SECRET|STRIPE_KEY|GITHUB_TOKEN|DB_PASSWORD)\s*[:=]\s*[\"']([^\"'\n]{8,})[\"']"
        ),
        remediation=(
            "Rotar la API key y almacenarla en variables de entorno o secretos de CI/CD."
        ),
        secret_group=1,
    ),
)

# Patrón genérico para inspección por entropía de Shannon en asignaciones sospechosas
ENTROPY_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|KEY|AUTH|CRED|PASS)[A-Z0-9_]*)\s*[:=]\s*[\"']([^\"'\n]{20,})[\"']"
)

MIN_SHANNON_ENTROPY = 3.8
PLACEHOLDER_HINTS = ("example", "placeholder", "your_", "changeme", "dummy", "xxx")


def shannon_entropy(text: str) -> float:
    """Calcula la entropía de Shannon H(X) en bits por carácter.

    Fórmula: H(X) = -sum(p_i * log2(p_i))
    Valores cercanos a 0 indican texto repetitivo; valores altos (>= 3.8-4.5)
    suelen corresponder a claves aleatorias o tokens criptográficos.
    """
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_secret(secret: str) -> str:
    """Enmascara un secreto para que nunca se muestre completo en consola o reportes."""
    if len(secret) <= 6:
        return "*" * len(secret)
    visible_prefix = 4 if len(secret) >= 12 else 2
    visible_suffix = 2 if len(secret) >= 12 else 0
    hidden_len = max(4, len(secret) - visible_prefix - visible_suffix)
    suffix = secret[-visible_suffix:] if visible_suffix else ""
    return f"{secret[:visible_prefix]}{'*' * hidden_len}{suffix}"


def _build_masked_snippet(line: str, secret_value: str, rule_id: str) -> str:
    """Construye un fragmento seguro de la línea reemplazando el secreto real."""
    clean_line = line.strip()
    if rule_id == "SEC-002":
        return f"{secret_value} [CONTENIDO REDACTADO]"
    masked = mask_secret(secret_value)
    snippet = clean_line.replace(secret_value, masked)
    if len(snippet) > 120:
        return snippet[:117] + "..."
    return snippet


def _is_binary_file(path: Path) -> bool:
    """Determina de forma rápida si un archivo es binario (por extensión o bytes nulos)."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        chunk = path.read_bytes()[:1024]
    except OSError:
        return True
    return b"\x00" in chunk


def _looks_like_placeholder(value: str) -> bool:
    """Filtra cadenas de ejemplo obvias o URLs sin credenciales en el detector de entropía."""
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")) and "@" not in lowered:
        return True
    return any(hint in lowered for hint in PLACEHOLDER_HINTS)


def scan_file(file_path: Path, base_dir: Path | None = None) -> list[Finding]:
    """Escanea un archivo de texto línea por línea buscando secretos hardcodeados."""
    if _is_binary_file(file_path):
        return []

    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []

    display_path = (
        file_path.relative_to(base_dir).as_posix()
        if base_dir is not None
        else file_path.name
    )

    findings: list[Finding] = []
    for line_num, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        matched_by_regex = False
        for rule in SECRET_RULES:
            match = rule.pattern.search(line)
            if match:
                secret_val = match.group(rule.secret_group)
                findings.append(
                    Finding(
                        module=MODULE_NAME,
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        owasp_category=OWASP_CRYPTO,
                        cwe=CWE_HARDCODED,
                        target=f"{display_path}:{line_num}",
                        evidence=_build_masked_snippet(line, secret_val, rule.rule_id),
                        remediation=rule.remediation,
                    )
                )
                matched_by_regex = True
                break

        # Regla heurística por entropía de Shannon si ninguna regex específica coincidió
        if not matched_by_regex:
            entropy_match = ENTROPY_ASSIGNMENT_PATTERN.search(line)
            if entropy_match:
                var_name, candidate = entropy_match.group(1), entropy_match.group(2)
                if not _looks_like_placeholder(candidate):
                    entropy = shannon_entropy(candidate)
                    if entropy >= MIN_SHANNON_ENTROPY:
                        snippet = _build_masked_snippet(line, candidate, "SEC-006")
                        findings.append(
                            Finding(
                                module=MODULE_NAME,
                                rule_id="SEC-006",
                                title=f"Secreto potencial de alta entropía en '{var_name}'",
                                severity="MEDIUM",
                                owasp_category=OWASP_CRYPTO,
                                cwe=CWE_HARDCODED,
                                target=f"{display_path}:{line_num}",
                                evidence=f"{snippet} (entropía={entropy:.2f} bits/car)",
                                remediation=(
                                    "Verificar si el valor es una credencial real; de serlo, "
                                    "moverlo a variables de entorno y rotarlo."
                                ),
                            )
                        )

    return findings


def scan_directory(target_dir: str | Path) -> dict[str, Any]:
    """Escanea recursivamente un directorio de código fuente y retorna hallazgos y puntaje."""
    root = Path(target_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"El directorio a escanear no existe: {root}")

    files_scanned = 0
    all_findings: list[Finding] = []

    if root.is_file():
        files_scanned = 1
        all_findings.extend(scan_file(root, base_dir=root.parent))
    else:
        for path in sorted(root.rglob("*")):
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            if path.is_file() and not _is_binary_file(path):
                files_scanned += 1
                all_findings.extend(scan_file(path, base_dir=root))

    score = calculate_score(all_findings)
    return {
        "module": MODULE_NAME,
        "scan_dir": str(root),
        "files_scanned": files_scanned,
        "score": score,
        "grade": score_to_grade(score),
        "findings": all_findings,
    }
