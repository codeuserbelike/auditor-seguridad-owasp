"""CLI principal del Auditor de Seguridad Web/API (OWASP Top 10).

Ejecución estándar (auditoría completa sobre muestras sintéticas):
    python main.py

Escaneo de código fuente propio con compuerta CI/CD (DevSecOps):
    python main.py --scan-dir ./mi_proyecto --fail-on-critical
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.charts import generate_all_charts
from src.headers_auditor import audit_headers_file
from src.html_report import write_html_report
from src.jwt_auditor import audit_tokens_file
from src.models import Finding, SEVERITY_ORDER, score_to_grade
from src.secret_scanner import scan_directory

PROJECT_ROOT = Path(__file__).resolve().parent


def build_parser() -> argparse.ArgumentParser:
    """Define los argumentos de línea de comandos del auditor."""
    parser = argparse.ArgumentParser(
        description=(
            "Auditor defensivo AppSec (OWASP Top 10): cabeceras HTTP, tokens JWT "
            "y escáner estático de secretos."
        )
    )
    parser.add_argument(
        "--scan-dir",
        type=Path,
        default=None,
        help="Directorio de código fuente a escanear (por defecto: samples/).",
    )
    parser.add_argument(
        "--headers-file",
        type=Path,
        default=None,
        help="Archivo JSON con cabeceras HTTP a auditar (por defecto: samples/headers_sample.json).",
    )
    parser.add_argument(
        "--tokens-file",
        type=Path,
        default=None,
        help="Archivo JSON con tokens JWT a auditar (por defecto: samples/tokens_sample.json).",
    )
    parser.add_argument(
        "--output-html",
        type=Path,
        default=PROJECT_ROOT / "output" / "reporte_auditoria_owasp.html",
        help="Ruta del reporte HTML generado.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=PROJECT_ROOT / "reports" / "resumen_auditoria.json",
        help="Ruta del resumen JSON generado.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=PROJECT_ROOT / "docs" / "img",
        help="Directorio donde se guardan los gráficos PNG.",
    )
    parser.add_argument(
        "--no-charts",
        action="store_true",
        help="Omite la generación de gráficos PNG (útil para ejecuciones rápidas en CI).",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Devuelve código de salida 1 si existe al menos un hallazgo CRITICAL (CI Gate).",
    )
    return parser


def _resolve_inputs(
    scan_dir: Path | None,
    headers_file: Path | None,
    tokens_file: Path | None,
) -> tuple[Path, Path | None, Path | None]:
    """Resuelve rutas de entrada para auditoría completa o escaneo focalizado."""
    default_samples = PROJECT_ROOT / "samples"
    if scan_dir is None:
        resolved_scan = default_samples
        resolved_headers = headers_file or (default_samples / "headers_sample.json")
        resolved_tokens = tokens_file or (default_samples / "tokens_sample.json")
    else:
        resolved_scan = scan_dir
        candidate_headers = scan_dir / "headers_sample.json"
        candidate_tokens = scan_dir / "tokens_sample.json"
        resolved_headers = headers_file or (
            candidate_headers if candidate_headers.is_file() else None
        )
        resolved_tokens = tokens_file or (
            candidate_tokens if candidate_tokens.is_file() else None
        )
    return resolved_scan, resolved_headers, resolved_tokens


def run_audit(
    scan_dir: Path | None = None,
    headers_file: Path | None = None,
    tokens_file: Path | None = None,
    output_html: Path | None = None,
    output_json: Path | None = None,
    charts_dir: Path | None = None,
    generate_charts: bool = True,
) -> dict[str, Any]:
    """Ejecuta los módulos activos y genera los artefactos de salida."""
    resolved_scan, resolved_headers, resolved_tokens = _resolve_inputs(
        scan_dir, headers_file, tokens_file
    )

    all_findings: list[Finding] = []
    module_scores: dict[str, int] = {}
    details: dict[str, Any] = {}

    # Módulo 1: HTTP Security Headers
    if resolved_headers and resolved_headers.is_file():
        headers_res = audit_headers_file(resolved_headers)
        module_scores[headers_res["module"]] = headers_res["score"]
        all_findings.extend(headers_res["findings"])
        details["http_headers"] = {
            "score": headers_res["score"],
            "grade": headers_res["grade"],
            "endpoints": [
                {
                    "endpoint": ep["endpoint"],
                    "score": ep["score"],
                    "grade": ep["grade"],
                    "findings_count": len(ep["findings"]),
                }
                for ep in headers_res["endpoints"]
            ],
        }

    # Módulo 2: JWT Security Auditor
    if resolved_tokens and resolved_tokens.is_file():
        jwt_res = audit_tokens_file(resolved_tokens)
        module_scores[jwt_res["module"]] = jwt_res["score"]
        all_findings.extend(jwt_res["findings"])
        details["jwt_security"] = {
            "score": jwt_res["score"],
            "grade": jwt_res["grade"],
            "tokens": [
                {
                    "label": tk["label"],
                    "alg": tk["alg"],
                    "score": tk["score"],
                    "grade": tk["grade"],
                    "findings_count": len(tk["findings"]),
                }
                for tk in jwt_res["tokens"]
            ],
        }

    # Módulo 3: Static Code Secret Scanner
    secrets_res = scan_directory(resolved_scan)
    module_scores[secrets_res["module"]] = secrets_res["score"]
    all_findings.extend(secrets_res["findings"])
    details["secret_scanner"] = {
        "score": secrets_res["score"],
        "grade": secrets_res["grade"],
        "files_scanned": secrets_res["files_scanned"],
        "findings_count": len(secrets_res["findings"]),
    }

    global_score = (
        round(sum(module_scores.values()) / len(module_scores)) if module_scores else 100
    )
    global_grade = score_to_grade(global_score)
    by_severity = {
        sev: sum(1 for f in all_findings if f.severity.upper() == sev)
        for sev in SEVERITY_ORDER
        if sev != "INFO"
    }
    by_owasp = dict(Counter(f.owasp_category for f in all_findings).most_common())
    has_critical = by_severity.get("CRITICAL", 0) > 0

    try:
        scan_dir_label = resolved_scan.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        scan_dir_label = str(resolved_scan.resolve())

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "scan_dir": scan_dir_label,
        "global_score": global_score,
        "global_grade": global_grade,
        "module_scores": module_scores,
        "total_findings": len(all_findings),
        "by_severity": by_severity,
        "by_owasp": by_owasp,
        "has_critical": has_critical,
        "details": details,
        "findings": all_findings,
    }

    # Exportar resumen JSON
    if output_json is not None:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        serializable = {
            **{k: v for k, v in report.items() if k != "findings"},
            "findings": [f.to_dict() for f in all_findings],
        }
        output_json.write_text(
            json.dumps(serializable, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    # Exportar reporte HTML (XSS-escaped)
    if output_html is not None:
        write_html_report(report, output_html)

    # Generar gráficos PNG
    if generate_charts and charts_dir is not None:
        generate_all_charts(report, charts_dir)

    return report


def _print_console_summary(report: dict[str, Any], fail_on_critical: bool) -> None:
    """Imprime un resumen legible de la auditoría en consola."""
    print("=" * 68)
    print(" AUDITOR DE SEGURIDAD WEB/API — OWASP TOP 10 (MODO DEFENSIVO)")
    print("=" * 68)
    print(f" Directorio escaneado : {report['scan_dir']}")
    print(f" Puntaje Global       : {report['global_score']}/100 (Nota {report['global_grade']})")
    print(f" Total de hallazgos   : {report['total_findings']}")
    print(" Por severidad        :", report["by_severity"])
    print("-" * 68)
    print(" Puntajes por módulo:")
    for mod, score in report["module_scores"].items():
        print(f"   • {mod:<18}: {score:>3}/100 (Nota {score_to_grade(score)})")
    print("-" * 68)
    print(" Mapeo OWASP Top 10 (2021):")
    if report["by_owasp"]:
        for cat, count in report["by_owasp"].items():
            print(f"   • {cat}: {count}")
    else:
        print("   • Sin hallazgos OWASP.")
    print("-" * 68)
    if fail_on_critical and report["has_critical"]:
        print(" [CI GATE] FALLIDO: Se detectaron hallazgos CRITICAL (--fail-on-critical).")
    else:
        print(" [CI GATE] OK.")
    print("=" * 68)


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada del CLI; retorna el código de salida del proceso."""
    parser = build_parser()
    args = parser.parse_args(argv)

    report = run_audit(
        scan_dir=args.scan_dir,
        headers_file=args.headers_file,
        tokens_file=args.tokens_file,
        output_html=args.output_html,
        output_json=args.output_json,
        charts_dir=args.charts_dir,
        generate_charts=not args.no_charts,
    )
    _print_console_summary(report, fail_on_critical=args.fail_on_critical)

    if args.fail_on_critical and report["has_critical"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
