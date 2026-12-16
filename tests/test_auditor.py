"""Pruebas unitarias para el Auditor de Seguridad Web/API (OWASP Top 10)."""

from __future__ import annotations

from pathlib import Path

from main import main as cli_main
from src.headers_auditor import audit_http_headers
from src.html_report import write_html_report
from src.jwt_auditor import audit_jwt, create_hs256_jwt
from src.models import Finding
from src.secret_scanner import scan_directory


def test_http_headers_secure_vs_insecure() -> None:
    """Valida que cabeceras endurecidas obtengan nota A y cabeceras inseguras nota F."""
    secure_headers = {
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    }
    secure_result = audit_http_headers(secure_headers, endpoint="api-segura")
    assert secure_result["score"] == 100
    assert secure_result["grade"] == "A"
    assert secure_result["findings"] == []

    insecure_headers = {
        "Server": "Apache/2.4.49 (Unix)",
        "X-Powered-By": "PHP/7.4.3",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    }
    insecure_result = audit_http_headers(insecure_headers, endpoint="api-vulnerable")
    rule_ids = {f.rule_id for f in insecure_result["findings"]}
    owasp_cats = {f.owasp_category for f in insecure_result["findings"]}

    assert insecure_result["grade"] == "F"
    assert insecure_result["score"] < 60
    assert {"HDR-001", "HDR-003", "HDR-005", "HDR-011", "HDR-012", "HDR-013"}.issubset(rule_ids)
    assert "A05:2021 Security Misconfiguration" in owasp_cats
    assert "A02:2021 Cryptographic Failures" in owasp_cats


def test_jwt_auditor_vulnerabilities() -> None:
    """Detecta alg:none, secreto HMAC débil, expiración/TTL largo, PII y valida token seguro."""
    ref_ts = 1_797_379_200

    # 1. Bypass alg: none + sin exp + claims faltantes
    alg_none_token = create_hs256_jwt(
        payload={"sub": "admin"},
        secret="",
        header={"alg": "none", "typ": "JWT"},
    )
    res_none = audit_jwt(alg_none_token, label="alg-none", now_ts=ref_ts)
    none_rules = {f.rule_id for f in res_none["findings"]}
    assert {"JWT-001", "JWT-002", "JWT-005"}.issubset(none_rules)
    assert any(f.severity == "CRITICAL" for f in res_none["findings"])

    # 2. Secreto débil + expirado + TTL > 24h + PII en payload
    weak_token = create_hs256_jwt(
        payload={
            "iss": "dev-auth",
            "sub": "u-100",
            "iat": ref_ts - 40 * 86_400,
            "exp": ref_ts - 10 * 86_400,  # expirado y TTL de 30 días
            "password": "FakePassword123",
            "credit_card": "4111-1111-1111-1111",
        },
        secret="ES_UN_SECRETO",
    )
    res_weak = audit_jwt(weak_token, label="weak-pii", now_ts=ref_ts)
    weak_rules = {f.rule_id for f in res_weak["findings"]}
    assert {"JWT-003", "JWT-004", "JWT-006", "JWT-007"}.issubset(weak_rules)
    assert all("ES_UN_SECRETO" not in f.evidence for f in res_weak["findings"])

    # 3. Token endurecido de referencia
    strong_token = create_hs256_jwt(
        payload={
            "iss": "https://auth.ejemplo.local",
            "sub": "svc-01",
            "iat": ref_ts - 600,
            "exp": ref_ts + 3000,
        },
        secret="a9f4c8e1b7d205639a8f1e4c7b2d5a90e3f6c1b4d8a2e5f7c0b3d6e9a1c4f8b2",
    )
    res_strong = audit_jwt(strong_token, label="strong", now_ts=ref_ts)
    assert res_strong["score"] == 100
    assert res_strong["grade"] == "A"
    assert res_strong["findings"] == []


def test_secret_scanner_detects_and_masks_synthetic_secrets(tmp_path: Path) -> None:
    """Detecta clave AWS sintética y URI de BD con contraseña, enmascarando siempre la salida."""
    fake_aws = "AKIAIOSFODNN7EXAMPLE"
    fake_db_pass = "SuperClaveFalsa987!"
    vulnerable_file = tmp_path / "settings_demo.py"
    vulnerable_file.write_text(
        "\n".join(
            [
                f'AWS_KEY = "{fake_aws}"',
                f'DB_URI = "postgresql://admin:{fake_db_pass}@localhost:5432/app"',
                'PEM = "-----BEGIN RSA PRIVATE KEY-----"',
                'CUSTOM_AUTH_TOKEN = "xK9#mP2$vL8@nQ4!rT7&wZ3*bC6^fH1%jM5"',
            ]
        ),
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)
    findings = result["findings"]
    rule_ids = {f.rule_id for f in findings}

    assert {"SEC-001", "SEC-002", "SEC-003", "SEC-006"}.issubset(rule_ids)
    assert all(f.owasp_category == "A02:2021 Cryptographic Failures" for f in findings)
    assert all(f.cwe == "CWE-798" for f in findings)
    # Garantiza que ningún secreto completo aparezca sin enmascarar en la evidencia
    for finding in findings:
        assert fake_aws not in finding.evidence
        assert fake_db_pass not in finding.evidence
        assert "xK9#mP2$vL8@nQ4!rT7&wZ3*bC6^fH1%jM5" not in finding.evidence


def test_secret_scanner_clean_code_zero_findings(tmp_path: Path) -> None:
    """Código limpio usando variables de entorno debe producir 0 hallazgos y nota A."""
    clean_file = tmp_path / "config_segura.py"
    clean_file.write_text(
        "\n".join(
            [
                "import os",
                'SECRET_KEY = os.getenv("SECRET_KEY", "")',
                'DATABASE_URL = os.environ.get("DATABASE_URL")',
                'API_ENDPOINT = "https://api.ejemplo.local/v1/health"',
                "TIMEOUT_SECONDS = 15",
            ]
        ),
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)
    assert result["findings"] == []
    assert result["score"] == 100
    assert result["grade"] == "A"


def test_html_report_generation_and_xss_escaping(tmp_path: Path) -> None:
    """El reporte HTML se genera correctamente y escapa payloads XSS en campos dinámicos."""
    xss_payload = '<script>alert("xss")</script>'
    fake_report = {
        "generated_at": "2026-12-16 00:00:00 UTC",
        "scan_dir": f"demo/{xss_payload}",
        "global_score": 80,
        "global_grade": "B",
        "module_scores": {"HTTP Headers": 80},
        "findings": [
            Finding(
                module="HTTP Headers",
                rule_id="HDR-003",
                title=f"Hallazgo con payload {xss_payload}",
                severity="HIGH",
                owasp_category="A05:2021 Security Misconfiguration",
                cwe="CWE-693",
                target=f"endpoint::{xss_payload}",
                evidence=f"Header: {xss_payload}",
                remediation="Escapar toda salida dinámica.",
            )
        ],
    }

    html_path = tmp_path / "reporte_test.html"
    write_html_report(fake_report, html_path)

    content = html_path.read_text(encoding="utf-8")
    assert html_path.is_file()
    assert "<script>alert" not in content
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in content


def test_cli_fail_on_critical_exit_code(tmp_path: Path) -> None:
    """El flag --fail-on-critical devuelve código 1 con críticos y 0 cuando el código es limpio."""
    dirty_dir = tmp_path / "dirty"
    dirty_dir.mkdir()
    (dirty_dir / "leak.py").write_text('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")

    exit_dirty = cli_main(
        [
            "--scan-dir",
            str(dirty_dir),
            "--output-html",
            str(tmp_path / "dirty.html"),
            "--output-json",
            str(tmp_path / "dirty.json"),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert exit_dirty == 1

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "app.py").write_text('import os\nKEY = os.getenv("KEY")\n', encoding="utf-8")

    exit_clean = cli_main(
        [
            "--scan-dir",
            str(clean_dir),
            "--output-html",
            str(tmp_path / "clean.html"),
            "--output-json",
            str(tmp_path / "clean.json"),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert exit_clean == 0
