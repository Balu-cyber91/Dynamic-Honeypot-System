"""
PDF Report Generator

Generates structured cybersecurity incident & analytics PDF reports directly
from SQLite honeypot records and evaluated Random Forest metrics using ReportLab.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ml_engine.evaluate_model import load_evaluation_report
from storage.database import HoneypotDatabase


LIVE_PREFIX = '[Live virtual shell] '
INLINE_SOURCE = 'Live virtual shell'
OTHER_SOURCE = 'Historical / analysis'
SOURCE_NOTE = (
    'Live virtual shell marks a reply generated inline, not confirmed delivery or an active connection. '
    'Unmarked records may be historical, simulated or analysis only.'
)


def response_source(description: object) -> str:
    if isinstance(description, str) and description.startswith(LIVE_PREFIX):
        return INLINE_SOURCE
    return OTHER_SOURCE


def _make_table(data: List[List[Any]], col_widths: Optional[List[float]] = None) -> Table:
    # Wrap long identifiers and treat recorded text as literal, not ReportLab markup.
    cell = ParagraphStyle('Cell', fontSize=8.5, leading=10.5)
    rows = [data[0]] + [[Paragraph(escape(str(value)), cell) for value in row] for row in data[1:]]
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def generate_honeypot_report(
    db: HoneypotDatabase,
    output_path: str | Path = "reports/generated/honeypot_security_report.pdf",
    metrics_path: str | Path = "ml_engine/models/evaluation_metrics.json",
) -> Path:
    """Builds a comprehensive PDF security report from SQLite data."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=8,
    )
    h2_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = styles["Normal"]

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    overview = db.get_overview_metrics()
    sessions = db.fetch_all(
        """
        SELECT session_id, src_ip, start_time, total_commands, predicted_category,
               risk_level, prediction_confidence, q_state, total_reward
        FROM sessions ORDER BY start_time DESC LIMIT 20
        """
    )
    attackers = db.fetch_all(
        """
        SELECT src_ip, total_sessions, total_commands, failed_logins, highest_risk_level, last_seen
        FROM attackers ORDER BY total_commands DESC, failed_logins DESC LIMIT 15
        """
    )
    category_dist = db.fetch_all(
        """
        SELECT predicted_category, risk_level, COUNT(*) AS cnt, ROUND(AVG(prediction_confidence), 3) AS avg_conf
        FROM sessions
        GROUP BY predicted_category, risk_level
        ORDER BY cnt DESC
        """
    )
    risk_dist = db.fetch_all(
        "SELECT risk_level, COUNT(*) AS cnt FROM sessions GROUP BY risk_level ORDER BY cnt DESC"
    )
    responses = db.fetch_all(
        """
        SELECT timestamp, session_id, response_mode, deception_strategy, description
        FROM adaptive_responses ORDER BY response_id DESC LIMIT 15
        """
    )
    ml_metrics = load_evaluation_report(metrics_path)

    story: List[Any] = [
        Paragraph("AI-Driven Dynamic Honeypot Security Report", title_style),
        Paragraph(f"Generated: {generated_at}", body_style),
        Paragraph("Deployment: AsyncSSH on port 2222 | Q-Cowrie policy | Random Forest classifier", body_style),
        Paragraph("SQLite snapshot including any historical or sample data. Not a listener status check.", body_style),
        Spacer(1, 0.15 * inch),
    ]

    # 1. Executive & Session Summary
    story.append(Paragraph("1. Executive Session Summary", h2_style))
    summary_rows = [
        ["Metric", "Value", "Metric", "Value"],
        ["Total Sessions", overview["total_sessions"], "Unique Attacker IPs", overview["unique_attacker_ips"]],
        ["Total Commands", overview["total_commands"], "ML Predictions", overview["total_predictions"]],
        ["Q-Learning Decisions", overview["total_q_decisions"], "Adaptive Responses", overview["total_adaptive_responses"]],
        ["Avg ML Confidence", f"{overview['avg_confidence']:.2%}", "Cumulative Q-Reward", f"{overview['total_q_reward']:.1f}"],
    ]
    story.append(_make_table(summary_rows, col_widths=[1.7 * inch, 1.5 * inch, 1.7 * inch, 1.5 * inch]))

    # 2. Risk Analysis
    story.append(Paragraph("2. Risk Analysis & Attack Classification Summary", h2_style))
    if risk_dist:
        risk_rows = [["Risk Level", "Session Count"]] + [[r["risk_level"], r["cnt"]] for r in risk_dist]
        story.append(_make_table(risk_rows, col_widths=[3.2 * inch, 3.2 * inch]))
        story.append(Spacer(1, 0.1 * inch))
    if category_dist:
        cat_rows = [["Attack Category", "Risk", "Sessions", "Avg Confidence"]] + [
            [c["predicted_category"], c["risk_level"], c["cnt"], f"{float(c['avg_conf'] or 0):.2%}"]
            for c in category_dist
        ]
        story.append(_make_table(cat_rows, col_widths=[2.6 * inch, 1.2 * inch, 1.1 * inch, 1.5 * inch]))
    else:
        story.append(Paragraph("No session classifications recorded in database yet.", body_style))

    # 3. Attacker Activity
    story.append(Paragraph("3. Top Attacker Activity", h2_style))
    if attackers:
        att_rows = [["Attacker IP", "Sessions", "Commands", "Failed Logins", "Max Risk", "Last Seen"]] + [
            [a["src_ip"], a["total_sessions"], a["total_commands"], a["failed_logins"], a["highest_risk_level"], str(a["last_seen"])[:19]]
            for a in attackers
        ]
        story.append(_make_table(att_rows, col_widths=[1.3 * inch, 0.8 * inch, 0.85 * inch, 0.95 * inch, 0.9 * inch, 1.6 * inch]))
    else:
        story.append(Paragraph("No attacker activity recorded yet.", body_style))

    # 4. Recent Sessions & ML Predictions
    story.append(Paragraph("4. Recent Sessions & ML Predictions", h2_style))
    if sessions:
        sess_rows = [["Session ID", "IP", "Cmds", "ML Classification", "Conf", "Q-State", "Reward"]] + [
            [
                s["session_id"][:14],
                s["src_ip"],
                s["total_commands"],
                str(s["predicted_category"])[:22],
                f"{float(s['prediction_confidence'] or 0):.2f}",
                str(s["q_state"])[:18],
                f"{float(s['total_reward'] or 0):.1f}",
            ]
            for s in sessions
        ]
        story.append(_make_table(sess_rows, col_widths=[1.05 * inch, 1.0 * inch, 0.45 * inch, 1.45 * inch, 0.55 * inch, 1.3 * inch, 0.6 * inch]))
    else:
        story.append(Paragraph("No sessions recorded yet.", body_style))

    # 5. Adaptive Deception Responses
    story.append(Paragraph("5. Adaptive Responses & Deception Activity", h2_style))
    if responses:
        story.append(Paragraph('Latest 15 records. ' + SOURCE_NOTE, body_style))
        story.append(Spacer(1, 0.1 * inch))
        resp_rows = [["Timestamp", "Session", "Source", "Mode", "Strategy", "Description"]] + [
            [
                str(r["timestamp"])[:19],
                str(r["session_id"])[:12],
                response_source(r['description']),
                r["response_mode"],
                str(r["deception_strategy"])[:40],
                (r['description'] or '').removeprefix(LIVE_PREFIX)[:100],
            ]
            for r in responses
        ]
        story.append(_make_table(resp_rows, col_widths=[inch, .85 * inch, inch, .75 * inch, 1.1 * inch, 1.9 * inch]))
    else:
        story.append(Paragraph("No adaptive responses recorded yet.", body_style))

    # 6. ML Model Evaluation Snapshot
    story.append(Paragraph("6. Supervised ML Model Evaluation", h2_style))
    if ml_metrics:
        ml_rows = [
            ["Evaluation Metric", "Score"],
            ["Dataset", str(ml_metrics.get("dataset_path", "N/A"))],
            ["Test Samples", str(ml_metrics.get("sample_count", 0))],
            ["Accuracy", f"{ml_metrics.get('accuracy', 0.0):.4f}"],
            ["Weighted Precision", f"{ml_metrics.get('precision_weighted', 0.0):.4f}"],
            ["Weighted Recall", f"{ml_metrics.get('recall_weighted', 0.0):.4f}"],
            ["Weighted F1-Score", f"{ml_metrics.get('f1_weighted', 0.0):.4f}"],
        ]
        story.append(_make_table(ml_rows, col_widths=[2.6 * inch, 3.8 * inch]))
    else:
        story.append(Paragraph("ML evaluation metrics file not found.", body_style))

    doc = SimpleDocTemplate(
        str(out),
        pagesize=letter,
        leftMargin=0.8 * inch,
        rightMargin=0.8 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch,
    )
    doc.build(story)
    return out
