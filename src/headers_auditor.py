"""Módulo 1: Auditor de cabeceras de seguridad HTTP según OWASP Secure Headers.

Evalúa un diccionario de cabeceras HTTP de forma 100% offline/defensiva (sin hacer
solicitudes a servidores externos), detecta configuraciones débiles o fuga de
información y asigna un puntaje 0-100 (calificación A-F).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from src.models import Finding, calculate_score, score_to_grade

MODULE_NAME = "HTTP Headers"
OWASP_MISCONFIG = "A05:2021 Security Misconfiguration"
OWASP_CRYPTO = "A02:2021 Cryptographic Failures"

# Umbral mínimo recomendado por OWASP para HSTS: 1 año en segundos
MIN_HSTS_MAX_AGE = 31_536_000
VERSION_PATTERN = re.compile(r"\d+\.\d+")
MAX_AGE_PATTERN = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)

WEAK_REFERRER_POLICIES = {"unsafe-url", "no-referrer-when-downgrade"}
VALID_XFO_VALUES = {"DENY", "SAMEORIGIN"}


def _normalize_headers(headers: dict[str, str]) -> dict[str, str]:
    """Normaliza nombres de cabeceras a minúsculas para búsquedas insensibles a mayúsculas."""
    return {k.strip().lower(): str(v).strip() for k, v in headers.items()}


def audit_http_headers(headers: dict[str, str], endpoint: str = "default") -> dict[str, Any]:
    """Audita un diccionario de cabeceras HTTP y retorna hallazgos, puntaje y nota."""
    norm = _normalize_headers(headers)
    findings: list[Finding] = []

    # 1. Strict-Transport-Security (HSTS) -> previene ataques downgrade SSL/TLS
    hsts = norm.get("strict-transport-security")
    if not hsts:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-001",
                title="Cabecera Strict-Transport-Security (HSTS) ausente",
                severity="HIGH",
                owasp_category=OWASP_CRYPTO,
                cwe="CWE-319",
                target=f"{endpoint} :: Strict-Transport-Security",
                evidence="Cabecera no presente en la respuesta HTTP.",
                remediation=(
                    "Agregar 'Strict-Transport-Security: max-age=31536000; "
                    "includeSubDomains; preload'."
                ),
            )
        )
    else:
        match = MAX_AGE_PATTERN.search(hsts)
        max_age = int(match.group(1)) if match else 0
        if max_age < MIN_HSTS_MAX_AGE:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    rule_id="HDR-002",
                    title="HSTS con max-age inferior al mínimo recomendado (1 año)",
                    severity="MEDIUM",
                    owasp_category=OWASP_CRYPTO,
                    cwe="CWE-319",
                    target=f"{endpoint} :: Strict-Transport-Security",
                    evidence=f"Strict-Transport-Security: {hsts}",
                    remediation="Incrementar max-age al menos a 31536000 segundos (1 año).",
                )
            )

    # 2. Content-Security-Policy (CSP) -> mitiga XSS e inyección de scripts
    csp = norm.get("content-security-policy")
    if not csp:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-003",
                title="Cabecera Content-Security-Policy (CSP) ausente",
                severity="HIGH",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-693",
                target=f"{endpoint} :: Content-Security-Policy",
                evidence="Cabecera no presente en la respuesta HTTP.",
                remediation=(
                    "Definir una política estricta, ej.: "
                    "\"Content-Security-Policy: default-src 'self'; object-src 'none'; "
                    "frame-ancestors 'none'\"."
                ),
            )
        )
    elif "'unsafe-inline'" in csp.lower() or "'unsafe-eval'" in csp.lower():
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-004",
                title="Content-Security-Policy permisiva ('unsafe-inline' o 'unsafe-eval')",
                severity="MEDIUM",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-693",
                target=f"{endpoint} :: Content-Security-Policy",
                evidence=f"Content-Security-Policy: {csp}",
                remediation=(
                    "Eliminar 'unsafe-inline' y 'unsafe-eval'; utilizar nonces o hashes "
                    "criptográficos para scripts legítimos."
                ),
            )
        )

    # 3. X-Content-Type-Options -> previene MIME-type sniffing
    xcto = norm.get("x-content-type-options")
    if not xcto or xcto.lower() != "nosniff":
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-005",
                title="Cabecera X-Content-Type-Options ausente o incorrecta",
                severity="MEDIUM",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-16",
                target=f"{endpoint} :: X-Content-Type-Options",
                evidence=f"Valor actual: {xcto or 'Ausente'}",
                remediation="Configurar 'X-Content-Type-Options: nosniff'.",
            )
        )

    # 4. X-Frame-Options -> protege contra Clickjacking (salvo si CSP define frame-ancestors)
    xfo = norm.get("x-frame-options")
    has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo and not has_frame_ancestors:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-006",
                title="Protección anti-Clickjacking ausente (X-Frame-Options / frame-ancestors)",
                severity="MEDIUM",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-1021",
                target=f"{endpoint} :: X-Frame-Options",
                evidence="Ni X-Frame-Options ni CSP frame-ancestors están definidos.",
                remediation="Establecer 'X-Frame-Options: DENY' (o SAMEORIGIN) y CSP frame-ancestors.",
            )
        )
    elif xfo and xfo.upper() not in VALID_XFO_VALUES:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-007",
                title="Valor inválido o débil en X-Frame-Options",
                severity="LOW",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-1021",
                target=f"{endpoint} :: X-Frame-Options",
                evidence=f"X-Frame-Options: {xfo}",
                remediation="Usar exclusivamente 'DENY' o 'SAMEORIGIN'.",
            )
        )

    # 5. Referrer-Policy -> controla fuga de URLs internas hacia terceros
    referrer = norm.get("referrer-policy")
    if not referrer:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-008",
                title="Cabecera Referrer-Policy ausente",
                severity="LOW",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-200",
                target=f"{endpoint} :: Referrer-Policy",
                evidence="Cabecera no presente en la respuesta HTTP.",
                remediation="Configurar 'Referrer-Policy: strict-origin-when-cross-origin' o 'no-referrer'.",
            )
        )
    elif referrer.lower() in WEAK_REFERRER_POLICIES:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-009",
                title="Referrer-Policy insegura",
                severity="LOW",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-200",
                target=f"{endpoint} :: Referrer-Policy",
                evidence=f"Referrer-Policy: {referrer}",
                remediation="Cambiar a 'strict-origin-when-cross-origin' o 'no-referrer'.",
            )
        )

    # 6. Permissions-Policy -> restringe APIs sensibles del navegador (cámara, micrófono, etc.)
    if not norm.get("permissions-policy"):
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-010",
                title="Cabecera Permissions-Policy ausente",
                severity="LOW",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-693",
                target=f"{endpoint} :: Permissions-Policy",
                evidence="Cabecera no presente en la respuesta HTTP.",
                remediation="Definir 'Permissions-Policy: geolocation=(), camera=(), microphone=()'.",
            )
        )

    # 7. Fuga de información: Server con versión específica
    server = norm.get("server")
    if server and VERSION_PATTERN.search(server):
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-011",
                title="Exposición de versión en cabecera Server (Information Disclosure)",
                severity="LOW",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-200",
                target=f"{endpoint} :: Server",
                evidence=f"Server: {server}",
                remediation="Ocultar o suprimir el número de versión del servidor web (ej. server_tokens off).",
            )
        )

    # 8. Fuga de información: X-Powered-By
    powered_by = norm.get("x-powered-by")
    if powered_by:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-012",
                title="Exposición de tecnología en cabecera X-Powered-By",
                severity="LOW",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-200",
                target=f"{endpoint} :: X-Powered-By",
                evidence=f"X-Powered-By: {powered_by}",
                remediation="Eliminar la cabecera X-Powered-By en la configuración del framework o proxy.",
            )
        )

    # 9. CORS inseguro: Access-Control-Allow-Origin: *
    acao = norm.get("access-control-allow-origin")
    acac = norm.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-013",
                title="CORS crítico: origen comodín '*' combinado con credenciales habilitadas",
                severity="CRITICAL",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-942",
                target=f"{endpoint} :: Access-Control-Allow-Origin",
                evidence="Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true",
                remediation=(
                    "Reemplazar '*' por una lista blanca estricta de orígenes confiables "
                    "al usar Access-Control-Allow-Credentials: true."
                ),
            )
        )
    elif acao == "*":
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="HDR-014",
                title="CORS permisivo: Access-Control-Allow-Origin configurado como '*'",
                severity="MEDIUM",
                owasp_category=OWASP_MISCONFIG,
                cwe="CWE-942",
                target=f"{endpoint} :: Access-Control-Allow-Origin",
                evidence="Access-Control-Allow-Origin: *",
                remediation="Restringir el origen permitido solo a dominios autorizados si la API no es pública.",
            )
        )

    score = calculate_score(findings)
    return {
        "endpoint": endpoint,
        "headers_checked": len(norm),
        "score": score,
        "grade": score_to_grade(score),
        "findings": findings,
    }


def audit_headers_file(file_path: str | Path) -> dict[str, Any]:
    """Audita uno o varios endpoints definidos en un archivo JSON de cabeceras."""
    data = json.loads(Path(file_path).read_text(encoding="utf-8"))
    endpoints_data = data.get("endpoints", [])

    endpoint_results: list[dict[str, Any]] = []
    all_findings: list[Finding] = []

    for item in endpoints_data:
        name = item.get("name", "endpoint-sin-nombre")
        headers = item.get("headers", {})
        result = audit_http_headers(headers, endpoint=name)
        endpoint_results.append(result)
        all_findings.extend(result["findings"])

    avg_score = (
        round(sum(r["score"] for r in endpoint_results) / len(endpoint_results))
        if endpoint_results
        else 100
    )
    return {
        "module": MODULE_NAME,
        "endpoints": endpoint_results,
        "score": avg_score,
        "grade": score_to_grade(avg_score),
        "findings": all_findings,
    }
