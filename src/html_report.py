"""Generador de reporte HTML AppSec en modo oscuro con escape estricto contra XSS."""

from __future__ import annotations

import html
from collections import Counter
from pathlib import Path
from typing import Any

from src.models import Finding, SEVERITY_ORDER, score_to_grade


def _esc(value: Any) -> str:
    """Escapa cualquier cadena dinámica para prevenir XSS al renderizar el reporte."""
    return html.escape(str(value), quote=True)


def _severity_badge_class(severity: str) -> str:
    """Mapea severidad a clase CSS segura."""
    allowed = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    sev = severity.upper()
    return f"badge-{sev.lower()}" if sev in allowed else "badge-info"


def render_html_report(audit_report: dict[str, Any]) -> str:
    """Construye el documento HTML completo del reporte de auditoría OWASP."""
    findings: list[Finding] = audit_report["findings"]
    module_scores: dict[str, int] = audit_report["module_scores"]
    global_score: int = audit_report["global_score"]
    global_grade: str = audit_report["global_grade"]
    generated_at: str = audit_report["generated_at"]
    scan_dir: str = audit_report["scan_dir"]

    sev_counts = Counter(f.severity.upper() for f in findings)
    owasp_counts = Counter(f.owasp_category for f in findings)
    critical_count = sev_counts.get("CRITICAL", 0)
    high_count = sev_counts.get("HIGH", 0)
    ci_gate_status = "BLOQUEADO (Critical detectados)" if critical_count > 0 else "APROBADO"
    ci_gate_class = "gate-fail" if critical_count > 0 else "gate-pass"

    # Tarjetas de puntaje por módulo
    module_cards_html = []
    for mod_name, mod_score in module_scores.items():
        mod_grade = score_to_grade(mod_score)
        module_cards_html.append(
            f"""
            <div class="module-card">
                <div class="module-title">{_esc(mod_name)}</div>
                <div class="module-score">{_esc(mod_score)}<span>/100</span></div>
                <div class="module-grade">Calificación: <strong>{_esc(mod_grade)}</strong></div>
            </div>
            """
        )

    # Tabla resumen OWASP Top 10
    owasp_rows = []
    if owasp_counts:
        for cat, count in owasp_counts.most_common():
            owasp_rows.append(
                f"<tr><td>{_esc(cat)}</td><td class='num'>{_esc(count)}</td></tr>"
            )
    else:
        owasp_rows.append(
            "<tr><td colspan='2'>Sin hallazgos OWASP registrados en esta ejecución.</td></tr>"
        )

    # Filas de detalle de hallazgos ordenados por severidad
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    sorted_findings = sorted(findings, key=lambda f: (rank.get(f.severity.upper(), 99), f.rule_id))

    finding_rows = []
    if sorted_findings:
        for f in sorted_findings:
            badge_cls = _severity_badge_class(f.severity)
            finding_rows.append(
                f"""
                <tr>
                    <td><span class="badge {badge_cls}">{_esc(f.severity)}</span></td>
                    <td><code>{_esc(f.rule_id)}</code></td>
                    <td>{_esc(f.module)}</td>
                    <td>
                        <div class="finding-title">{_esc(f.title)}</div>
                        <div class="meta">{_esc(f.owasp_category)} · {_esc(f.cwe)}</div>
                    </td>
                    <td><code>{_esc(f.target)}</code></td>
                    <td><code class="evidence">{_esc(f.evidence)}</code></td>
                    <td>{_esc(f.remediation)}</td>
                </tr>
                """
            )
    else:
        finding_rows.append(
            "<tr><td colspan='7' class='empty'>Excelente: no se detectaron hallazgos de seguridad.</td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Reporte de Auditoría AppSec — OWASP Top 10</title>
  <style>
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #38bdf8;
      --pass: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 28px;
    }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    header {{
      background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 24px 28px;
      margin-bottom: 24px;
    }}
    h1 {{ margin: 0 0 6px; font-size: 1.75rem; }}
    .subtitle {{ color: var(--muted); font-size: 0.95rem; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }}
    .kpi-card, .module-card, .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-value {{ font-size: 2rem; font-weight: 700; margin-top: 6px; }}
    .gate-fail {{ color: var(--critical); font-size: 1.1rem; font-weight: 700; margin-top: 10px; }}
    .gate-pass {{ color: var(--pass); font-size: 1.1rem; font-weight: 700; margin-top: 10px; }}
    .modules-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }}
    .module-title {{ color: var(--muted); font-weight: 600; }}
    .module-score {{ font-size: 1.9rem; font-weight: 700; margin: 6px 0; }}
    .module-score span {{ font-size: 1rem; color: var(--muted); }}
    .module-grade {{ font-size: 0.9rem; color: #cbd5e1; }}
    .panel {{ margin-bottom: 24px; overflow-x: auto; }}
    .panel h2 {{ margin: 0 0 14px; font-size: 1.2rem; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{ color: var(--muted); font-weight: 600; background: var(--surface-alt); }}
    td.num {{ text-align: right; font-weight: 700; }}
    code {{
      background: #0f172a;
      color: #e2e8f0;
      padding: 2px 6px;
      border-radius: 5px;
      font-size: 0.83rem;
      word-break: break-word;
    }}
    code.evidence {{ color: #fde68a; }}
    .finding-title {{ font-weight: 600; margin-bottom: 3px; }}
    .meta {{ color: var(--muted); font-size: 0.8rem; }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .badge-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid var(--critical); }}
    .badge-high {{ background: rgba(249,115,22,0.2); color: #fdba74; border: 1px solid var(--high); }}
    .badge-medium {{ background: rgba(234,179,8,0.2); color: #fde047; border: 1px solid var(--medium); }}
    .badge-low {{ background: rgba(56,189,248,0.2); color: #7dd3fc; border: 1px solid var(--low); }}
    .badge-info {{ background: rgba(148,163,184,0.2); color: #cbd5e1; border: 1px solid var(--muted); }}
    .empty {{ text-align: center; color: var(--pass); padding: 20px; font-weight: 600; }}
    footer {{
      color: var(--muted);
      font-size: 0.82rem;
      text-align: center;
      margin-top: 20px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Reporte de Auditoría de Seguridad AppSec (OWASP Top 10)</h1>
      <div class="subtitle">
        Análisis 100% defensivo y offline · Generado: {_esc(generated_at)} · Directorio escaneado: <code>{_esc(scan_dir)}</code>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Puntaje Global</div>
        <div class="kpi-value">{_esc(global_score)}/100 ({_esc(global_grade)})</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Total de Hallazgos</div>
        <div class="kpi-value">{_esc(len(findings))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Críticos / Altos</div>
        <div class="kpi-value">{_esc(critical_count)} / {_esc(high_count)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">DevSecOps CI Gate</div>
        <div class="{ci_gate_class}">{_esc(ci_gate_status)}</div>
      </div>
    </section>

    <section class="modules-grid">
      {''.join(module_cards_html)}
    </section>

    <section class="panel">
      <h2>Resumen por Categoría OWASP Top 10 (2021)</h2>
      <table>
        <thead>
          <tr><th>Categoría OWASP</th><th style="text-align:right">Hallazgos</th></tr>
        </thead>
        <tbody>
          {''.join(owasp_rows)}
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Detalle de Hallazgos y Remediación</h2>
      <table>
        <thead>
          <tr>
            <th>Severidad</th>
            <th>Regla</th>
            <th>Módulo</th>
            <th>Hallazgo &amp; Mapeo OWASP</th>
            <th>Objetivo</th>
            <th>Evidencia (Enmascarada)</th>
            <th>Remediación</th>
          </tr>
        </thead>
        <tbody>
          {''.join(finding_rows)}
        </tbody>
      </table>
    </section>

    <footer>
      Auditor de Seguridad OWASP · Uso estrictamente defensivo, educativo y sobre activos propios o sintéticos.
      Todos los valores dinámicos fueron escapados con <code>html.escape</code> para prevenir XSS.
    </footer>
  </div>
</body>
</html>
"""


def write_html_report(audit_report: dict[str, Any], output_path: str | Path) -> Path:
    """Genera y guarda el reporte HTML en disco."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html_report(audit_report), encoding="utf-8")
    return target
