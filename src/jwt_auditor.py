"""Módulo 2: Auditor de seguridad de tokens JWT (JSON Web Tokens) en Python puro.

Decodifica tokens JWT usando la biblioteca estándar (base64, json, hmac, hashlib)
para auditar fallas comunes de autenticación y criptografía:
- Bypass `alg: none`
- Ausencia de `exp`, tokens expirados o TTL excesivo (> 24 horas)
- Ausencia de claims estándar (`iss`, `sub`, `iat`)
- Secretos HMAC débiles (diccionario educativo para auditar tokens propios de desarrollo)
- Fuga de PII o secretos dentro del payload (Base64URL no es cifrado)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any

from src.models import Finding, calculate_score, score_to_grade

MODULE_NAME = "JWT Security"
OWASP_AUTH = "A07:2021 Identification and Authentication Failures"
OWASP_CRYPTO = "A02:2021 Cryptographic Failures"

MAX_RECOMMENDED_TTL_SECONDS = 24 * 3600  # 24 horas
RECOMMENDED_CLAIMS = ("iss", "sub", "iat")

# Diccionario educativo pequeño para auditar únicamente tokens propios en entornos dev/QA
COMMON_WEAK_SECRETS: tuple[str, ...] = (
    "secret",
    "123456",
    "12345678",
    "password",
    "admin",
    "jwt_secret",
    "supersecret",
    "ES_UN_SECRETO",
    "clave123",
    "changeme",
    "dev-secret",
    "mysecretkey",
)

HMAC_ALGORITHMS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

# Claves que no deberían viajar en texto claro (Base64URL) dentro del payload JWT
SENSITIVE_PAYLOAD_KEYS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "credit_card",
    "card_number",
    "cvv",
    "ssn",
    "dni",
    "cedula",
    "api_key",
    "private_key",
}


def _b64url_encode(data: bytes) -> str:
    """Codifica bytes en Base64URL sin padding '='."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    """Decodifica un segmento Base64URL agregando el padding faltante."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def create_hs256_jwt(
    payload: dict[str, Any],
    secret: str,
    header: dict[str, Any] | None = None,
) -> str:
    """Construye un JWT firmado con HS256 (útil para pruebas unitarias y muestras sintéticas)."""
    jwt_header = header or {"alg": "HS256", "typ": "JWT"}
    h_b64 = _b64url_encode(json.dumps(jwt_header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}"

    alg = str(jwt_header.get("alg", "")).upper()
    if alg == "NONE":
        return f"{signing_input}."

    digestmod = HMAC_ALGORITHMS.get(alg, hashlib.sha256)
    sig = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), digestmod).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    """Decodifica header y payload de un JWT sin verificar su firma criptográfica."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Formato JWT inválido: se esperaban exactamente 3 segmentos separados por '.'.")

    header_b64, payload_b64, signature_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"No fue posible decodificar JSON/Base64URL del JWT: {exc}") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("Header y payload del JWT deben ser objetos JSON válidos.")

    return header, payload, f"{header_b64}.{payload_b64}", signature_b64


def _mask_value(value: str) -> str:
    """Enmascara valores sensibles para evitar fugas en reportes o consola."""
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * (len(value) - 2)}"


def _find_sensitive_keys(obj: dict[str, Any], prefix: str = "") -> list[str]:
    """Busca recursivamente claves sensibles (PII/secretos) dentro del payload JWT."""
    found: list[str] = []
    for key, val in obj.items():
        full_key = f"{prefix}.{key}" if prefix else str(key)
        normalized = str(key).lower().replace("-", "_")
        if normalized in SENSITIVE_PAYLOAD_KEYS:
            found.append(full_key)
        if isinstance(val, dict):
            found.extend(_find_sensitive_keys(val, prefix=full_key))
    return found


def _check_weak_hmac_secret(
    alg: str,
    signing_input: str,
    signature_b64: str,
    wordlist: tuple[str, ...] = COMMON_WEAK_SECRETS,
) -> str | None:
    """Verifica si una firma HMAC coincide con un secreto débil del diccionario educativo."""
    digestmod = HMAC_ALGORITHMS.get(alg.upper())
    if not digestmod or not signature_b64:
        return None

    signing_bytes = signing_input.encode("ascii")
    for candidate in wordlist:
        expected_sig = _b64url_encode(
            hmac.new(candidate.encode("utf-8"), signing_bytes, digestmod).digest()
        )
        if hmac.compare_digest(expected_sig, signature_b64):
            return candidate
    return None


def audit_jwt(
    token: str,
    label: str = "jwt-sample",
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Ejecuta todas las comprobaciones de seguridad OWASP sobre un token JWT."""
    findings: list[Finding] = []
    current_ts = int(time.time()) if now_ts is None else int(now_ts)

    try:
        header, payload, signing_input, signature_b64 = decode_jwt_unverified(token)
    except ValueError as exc:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="JWT-000",
                title="Token JWT malformado",
                severity="HIGH",
                owasp_category=OWASP_AUTH,
                cwe="CWE-345",
                target=label,
                evidence=str(exc),
                remediation="Validar estrictamente la estructura RFC 7519 antes de procesar tokens.",
            )
        )
        score = calculate_score(findings)
        return {
            "label": label,
            "alg": "INVALID",
            "score": score,
            "grade": score_to_grade(score),
            "findings": findings,
        }

    alg = str(header.get("alg", "")).strip()

    # 1. Vulnerabilidad crítica: alg: none o firma ausente
    if alg.lower() == "none" or not alg or not signature_b64:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="JWT-001",
                title="Bypass de firma JWT detectado (alg: none o firma vacía)",
                severity="CRITICAL",
                owasp_category=OWASP_AUTH,
                cwe="CWE-347",
                target=f"{label} :: header.alg",
                evidence=f"alg='{alg or 'ausente'}', longitud de firma={len(signature_b64)}",
                remediation=(
                    "Rechazar explícitamente 'alg: none' y fijar en servidor una lista blanca "
                    "de algoritmos permitidos (ej. RS256 o HS256 con clave robusta)."
                ),
            )
        )

    # 2. Control de expiración (exp) y tiempo de vida (TTL)
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None or not isinstance(exp, (int, float)):
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="JWT-002",
                title="Token JWT sin fecha de expiración (claim 'exp' ausente)",
                severity="HIGH",
                owasp_category=OWASP_AUTH,
                cwe="CWE-613",
                target=f"{label} :: payload.exp",
                evidence="Claim 'exp' ausente; el token sería válido indefinidamente.",
                remediation="Incluir siempre 'exp' con vida útil corta (ej. 15-60 minutos) y usar refresh tokens.",
            )
        )
    else:
        if exp < current_ts:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    rule_id="JWT-003",
                    title="Token JWT expirado",
                    severity="MEDIUM",
                    owasp_category=OWASP_AUTH,
                    cwe="CWE-613",
                    target=f"{label} :: payload.exp",
                    evidence=f"exp={int(exp)} es anterior al timestamp de referencia ({current_ts}).",
                    remediation="Asegurar que el backend rechace tokens expirados y rotar sesiones caducadas.",
                )
            )
        base_ts = int(iat) if isinstance(iat, (int, float)) else current_ts
        ttl = int(exp) - base_ts
        if ttl > MAX_RECOMMENDED_TTL_SECONDS:
            ttl_hours = round(ttl / 3600, 1)
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    rule_id="JWT-004",
                    title="Token JWT con TTL excesivo (> 24 horas)",
                    severity="MEDIUM",
                    owasp_category=OWASP_AUTH,
                    cwe="CWE-613",
                    target=f"{label} :: payload.exp",
                    evidence=f"TTL calculado de {ttl_hours} horas (máximo recomendado: 24h).",
                    remediation="Reducir la vigencia del access token a <= 1 hora e implementar refresh tokens rotativos.",
                )
            )

    # 3. Claims estándar recomendados (iss, sub, iat)
    missing_claims = [c for c in RECOMMENDED_CLAIMS if c not in payload]
    if missing_claims:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="JWT-005",
                title="Faltan claims estándar de identidad/trazabilidad (iss, sub, iat)",
                severity="LOW",
                owasp_category=OWASP_AUTH,
                cwe="CWE-287",
                target=f"{label} :: payload",
                evidence=f"Claims ausentes: {', '.join(missing_claims)}",
                remediation="Emitir y validar 'iss' (emisor), 'sub' (sujeto) e 'iat' (fecha de emisión).",
            )
        )

    # 4. Auditoría de secreto HMAC débil (uso estrictamente defensivo en tokens propios)
    if alg.upper() in HMAC_ALGORITHMS and signature_b64:
        weak_secret = _check_weak_hmac_secret(alg, signing_input, signature_b64)
        if weak_secret is not None:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    rule_id="JWT-006",
                    title="Firma HMAC vulnerable a secreto débil o por defecto",
                    severity="CRITICAL",
                    owasp_category=OWASP_CRYPTO,
                    cwe="CWE-798",
                    target=f"{label} :: signature ({alg})",
                    evidence=(
                        f"Firma validada con secreto común de diccionario "
                        f"(enmascarado: '{_mask_value(weak_secret)}')."
                    ),
                    remediation=(
                        "Rotar inmediatamente la clave de firma por un secreto aleatorio de al menos "
                        "256 bits almacenado en un gestor de secretos, o migrar a firma asimétrica (RS256/EdDSA)."
                    ),
                )
            )

    # 5. Fuga de datos sensibles / PII en el payload (Base64URL es reversible, NO cifrado)
    leaked_keys = _find_sensitive_keys(payload)
    if leaked_keys:
        findings.append(
            Finding(
                module=MODULE_NAME,
                rule_id="JWT-007",
                title="Exposición de PII o credenciales en texto claro dentro del payload JWT",
                severity="HIGH",
                owasp_category=OWASP_CRYPTO,
                cwe="CWE-312",
                target=f"{label} :: payload",
                evidence=f"Campos sensibles detectados en payload: {', '.join(sorted(leaked_keys))}",
                remediation=(
                    "Nunca incluir contraseñas, tarjetas ni PII sensible en un JWT (JWS); "
                    "almacenar solo identificadores mínimos (sub, roles) o usar JWE si requiere cifrado."
                ),
            )
        )

    score = calculate_score(findings)
    return {
        "label": label,
        "alg": alg or "NONE",
        "score": score,
        "grade": score_to_grade(score),
        "findings": findings,
    }


def audit_tokens_file(file_path: str | Path, now_ts: int | None = None) -> dict[str, Any]:
    """Audita un conjunto de tokens definidos en un archivo JSON de muestras."""
    data = json.loads(Path(file_path).read_text(encoding="utf-8"))
    ref_ts = now_ts if now_ts is not None else data.get("capture_timestamp")
    tokens = data.get("tokens", [])

    token_results: list[dict[str, Any]] = []
    all_findings: list[Finding] = []

    for item in tokens:
        label = item.get("name", "token-sin-nombre")
        raw_token = item.get("token", "")
        result = audit_jwt(raw_token, label=label, now_ts=ref_ts)
        token_results.append(result)
        all_findings.extend(result["findings"])

    avg_score = (
        round(sum(r["score"] for r in token_results) / len(token_results))
        if token_results
        else 100
    )
    return {
        "module": MODULE_NAME,
        "tokens": token_results,
        "score": avg_score,
        "grade": score_to_grade(avg_score),
        "findings": all_findings,
    }
