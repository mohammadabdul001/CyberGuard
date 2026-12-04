"""PDF security report generator using ReportLab."""

import os
from pathlib import Path
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, ListFlowable, ListItem
)
from reportlab.lib.units import inch


def create_pdf_report(report, context=None, output_dir=None):
    """Generate a professional PDF security report.

    Args:
        report: The scan report dict from run_security_scan().
        context: Optional additional context dict.
        output_dir: Directory to save the PDF. Defaults to reports/ folder.

    Returns:
        The filename of the generated PDF.
    """
    if output_dir is None:
        output_dir = Path(__file__).resolve().parent / "reports"
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = output_dir / f"security_report_{stamp}.pdf"

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CustomTitle", parent=styles["Title"],
        fontSize=20, textColor=colors.HexColor("#1e3a8a"), spaceAfter=12
    )
    h2_style = ParagraphStyle(
        "CustomH2", parent=styles["Heading2"],
        fontSize=14, textColor=colors.HexColor("#1e3a8a"), spaceBefore=12, spaceAfter=6
    )
    normal_style = styles["Normal"]

    story = []

    # Title
    story.append(Paragraph("Cyber Security Monitor Report", title_style))
    story.append(Paragraph(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        normal_style
    ))
    story.append(Spacer(1, 16))

    # Summary
    story.append(Paragraph("Scan Summary", h2_style))
    summary = report.get("summary", {})
    summary_data = [
        ["Metric", "Value"],
        ["Total Connections", str(summary.get("total_connections", 0))],
        ["Listening Ports", str(summary.get("listening_ports", 0))],
        ["Established Connections", str(summary.get("established_connections", 0))],
        ["Warnings", str(summary.get("warnings", 0))],
        ["Threats Detected", str(summary.get("threats", 0))],
        ["Scan Time", report.get("scan_time", "N/A")],
    ]
    summary_table = Table(summary_data, colWidths=[220, 300])
    summary_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 16))

    # Firewall
    story.append(Paragraph("Firewall Status", h2_style))
    firewall = report.get("firewall", {}) or {}
    fw_status = firewall.get("status", "unknown")
    story.append(Paragraph(f"Status: {fw_status}", normal_style))
    if firewall.get("enabled_profiles"):
        story.append(Paragraph(
            f"Enabled profiles: {', '.join(firewall['enabled_profiles'])}",
            normal_style
        ))
    if firewall.get("disabled_profiles"):
        story.append(Paragraph(
            f"Disabled profiles: {', '.join(firewall['disabled_profiles'])}",
            normal_style
        ))
    story.append(Spacer(1, 12))

    # Threats
    story.append(Paragraph("Threat Detection", h2_style))
    threats = (report.get("threats", {}) or {}).get("threats", []) or []
    if threats:
        threat_data = [["Severity", "Reason", "Process", "PID", "Remote"]]
        for t in threats[:20]:
            threat_data.append([
                t.get("severity", "low").upper(),
                t.get("reason", "")[:60],
                t.get("process", "Unknown"),
                str(t.get("pid", "N/A")),
                f"{t.get('remote_ip', 'N/A')}:{t.get('remote_port', 'N/A')}"
            ])
        threat_table = Table(threat_data, colWidths=[70, 150, 80, 40, 100])
        threat_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
        ]))
        story.append(threat_table)
    else:
        story.append(Paragraph("No threats detected.", normal_style))
    story.append(Spacer(1, 12))

    # Warnings / Alerts
    story.append(Paragraph("Security Alerts & Warnings", h2_style))
    warnings = report.get("warnings", []) or []
    if warnings:
        for w in warnings[:20]:
            story.append(Paragraph(
                f"[{w.get('severity', 'info').upper()}] {w.get('message', '')}",
                normal_style
            ))
    else:
        story.append(Paragraph("No warnings generated.", normal_style))
    story.append(Spacer(1, 12))

    # Recommendations
    story.append(Paragraph("Recommended Actions", h2_style))
    recommendations = [
        "Review all high-severity threats and investigate flagged processes.",
        "Ensure the firewall is enabled on all network profiles.",
        "Close unnecessary listening ports and block unknown remote IPs.",
        "Run pip-audit regularly and upgrade vulnerable Python packages.",
        "Monitor login events for repeated failed attempts.",
        "Create security incidents for confirmed threats and track resolution.",
    ]
    story.append(ListFlowable(
        [ListItem(Paragraph(r, normal_style)) for r in recommendations],
        bulletType="bullet",
        start="circle",
    ))
    story.append(Spacer(1, 16))

    # Footer
    story.append(Spacer(1, 20))
    story.append(Paragraph(
        "CyberGuard Monitoring System | Defensive monitoring for authorized systems",
        ParagraphStyle("Footer", parent=normal_style, fontSize=8, textColor=colors.grey)
    ))

    doc = SimpleDocTemplate(str(path), pagesize=A4)
    doc.build(story)
    return path.name
