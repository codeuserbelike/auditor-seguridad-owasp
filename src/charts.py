"""Generación de gráficos PNG de auditoría AppSec con Matplotlib (sin GUI)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from src.models import Finding, score_to_grade

# Paleta oscura de alto contraste orientada a reportes de ciberseguridad
BG_COLOR = "#0f172a"
PANEL_COLOR = "#1e293b"
TEXT_COLOR = "#f8fafc"
MUTED_COLOR = "#94a3b8"
GRID_COLOR = "#334155"

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
}

OWASP_COLORS = ["#ef4444", "#f97316", "#a855f7", "#38bdf8", "#22c55e"]


def _style_axes(ax: plt.Axes, fig: plt.Figure) -> None:
    """Aplica estilo oscuro consistente a la figura y ejes."""
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=10)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(GRID_COLOR)


def _score_color(score: int) -> str:
    """Devuelve color semántico según puntaje 0-100."""
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    if score >= 40:
        return "#f97316"
    return "#ef4444"


def generate_severity_chart(findings: list[Finding], output_path: Path) -> Path:
    """Gráfico 1: Distribución de hallazgos por nivel de severidad."""
    severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    counts_map = Counter(f.severity.upper() for f in findings)
    values = [counts_map.get(sev, 0) for sev in severities]
    total = sum(values) or 1
    colors = [SEVERITY_COLORS[sev] for sev in severities]

    fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=150)
    _style_axes(ax, fig)

    bars = ax.bar(severities, values, color=colors, width=0.55, edgecolor="#0f172a", linewidth=1.2)
    ax.yaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax.set_axisbelow(True)

    max_val = max(values) if values else 1
    ax.set_ylim(0, max(max_val + 2, 4))
    ax.set_ylabel("Cantidad de hallazgos", color=TEXT_COLOR, fontsize=11, fontweight="bold")
    ax.set_title(
        "Distribución de Hallazgos de Seguridad por Severidad",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        pad=14,
    )

    for bar, val in zip(bars, values):
        pct = (val / total) * 100
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + 0.18,
            f"{val} ({pct:.0f}%)",
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=10,
            fontweight="bold",
        )

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_owasp_chart(findings: list[Finding], output_path: Path) -> Path:
    """Gráfico 2: Mapeo de hallazgos hacia categorías OWASP Top 10 (2021)."""
    counts = Counter(f.owasp_category for f in findings)
    if not counts:
        categories = ["Sin hallazgos"]
        values = [0]
    else:
        ordered = counts.most_common()
        categories = [item[0] for item in reversed(ordered)]
        values = [item[1] for item in reversed(ordered)]

    fig, ax = plt.subplots(figsize=(9.5, 4.6), dpi=150)
    _style_axes(ax, fig)

    bar_colors = [OWASP_COLORS[i % len(OWASP_COLORS)] for i in range(len(categories))]
    bars = ax.barh(categories, values, color=bar_colors, height=0.52, edgecolor="#0f172a")
    ax.xaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax.set_axisbelow(True)

    max_val = max(values) if values else 1
    ax.set_xlim(0, max(max_val * 1.35, 4))
    ax.set_xlabel("Número de hallazgos", color=TEXT_COLOR, fontsize=11, fontweight="bold")
    ax.set_title(
        "Mapeo de Hallazgos según OWASP Top 10 (2021)",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        pad=14,
    )

    for bar, val in zip(bars, values):
        ax.text(
            val + 0.18,
            bar.get_y() + bar.get_height() / 2,
            f"{val} hallazgos",
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=10,
            fontweight="bold",
        )

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_module_scores_chart(
    module_scores: dict[str, int],
    global_score: int,
    output_path: Path,
) -> Path:
    """Gráfico 3: Puntaje de seguridad (0-100) y nota por módulo auditado."""
    labels = list(module_scores.keys()) + ["Score Global"]
    scores = list(module_scores.values()) + [global_score]
    colors = [_score_color(s) for s in scores]

    fig, ax = plt.subplots(figsize=(8.8, 4.8), dpi=150)
    _style_axes(ax, fig)

    bars = ax.bar(labels, scores, color=colors, width=0.5, edgecolor="#0f172a", linewidth=1.2)
    ax.yaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax.set_axisbelow(True)

    # Línea de referencia objetivo para entornos productivos
    ax.axhline(80, color="#22c55e", linestyle="--", linewidth=1.3, alpha=0.85, label="Objetivo mínimo (80 - Nota B)")

    ax.set_ylim(0, 112)
    ax.set_ylabel("Puntaje de Seguridad (0 - 100)", color=TEXT_COLOR, fontsize=11, fontweight="bold")
    ax.set_title(
        "Calificación de Seguridad por Módulo Auditado (Escala OWASP 0-100)",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        pad=14,
    )
    ax.legend(loc="upper right", facecolor=BG_COLOR, edgecolor=GRID_COLOR, labelcolor=TEXT_COLOR)

    for bar, val in zip(bars, scores):
        grade = score_to_grade(val)
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + 2.4,
            f"{val}/100 ({grade})",
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=10,
            fontweight="bold",
            bbox=dict(facecolor=PANEL_COLOR, edgecolor="none", pad=1.8, alpha=0.9),
        )

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_all_charts(audit_report: dict[str, Any], charts_dir: str | Path) -> list[Path]:
    """Genera los 3 gráficos oficiales del proyecto dentro de `charts_dir`."""
    out_dir = Path(charts_dir)
    findings: list[Finding] = audit_report["findings"]
    module_scores: dict[str, int] = audit_report["module_scores"]
    global_score: int = audit_report["global_score"]

    return [
        generate_severity_chart(findings, out_dir / "01_hallazgos_por_severidad.png"),
        generate_owasp_chart(findings, out_dir / "02_mapeo_owasp_top10.png"),
        generate_module_scores_chart(
            module_scores, global_score, out_dir / "03_score_seguridad_modulos.png"
        ),
    ]
