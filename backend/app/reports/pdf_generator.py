"""Forensic PDF report generator using ReportLab."""

from datetime import datetime, timezone
from pathlib import Path
from typing import List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.database.models import Finding, Investigation, Partition


def _format_bytes(size: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.2f} {unit}" if unit != "B" else f"{size} B"
        size /= 1024
    return f"{size} B"


def generate_forensic_pdf(
    output_path: Path,
    investigation: Investigation,
    partitions: List[Partition],
    findings: List[Finding],
) -> Path:
    """Generate a structured forensic PDF report from actual analysis results."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"SentinelFS Forensic Report - {investigation.id}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodySmall",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )
    mono_style = ParagraphStyle(
        "MonoSmall",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0F172A"),
    )

    story = []

    # 1. Report Title & Header
    story.append(Paragraph("SentinelFS — Digital Storage Forensic Report", title_style))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    story.append(
        Paragraph(
            f"Generated: {generated_at} | Investigation ID: {investigation.id}",
            subtitle_style,
        )
    )

    # 2-7 & 13. Evidence & Integrity Summary
    story.append(Paragraph("1. Evidence Metadata & Integrity Verification", h2_style))
    analysis_ts = (
        investigation.completion_timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
        if investigation.completion_timestamp
        else "Pending / In Progress"
    )
    meta_rows = [
        ["Investigation ID", Paragraph(investigation.id, body_style)],
        ["Evidence Source", Paragraph("Uploaded Forensic Disk Image (Read-Only Analysis)", body_style)],
        ["Disk Image Filename", Paragraph(investigation.image_filename, body_style)],
        ["Disk Image Size", Paragraph(f"{investigation.image_size:,} bytes ({_format_bytes(investigation.image_size)})", body_style)],
        ["Partition Scheme", Paragraph(investigation.partition_scheme or "Not yet determined", body_style)],
        ["Analysis Timestamp", Paragraph(analysis_ts, body_style)],
        ["Pre-Analysis SHA-256", Paragraph(investigation.sha256_hash, mono_style)],
        ["Post-Analysis SHA-256", Paragraph(investigation.post_analysis_sha256 or "N/A", mono_style)],
        ["Integrity Status", Paragraph(investigation.integrity_status, body_style)],
    ]
    meta_table = Table(meta_rows, colWidths=[1.8 * inch, 5.4 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 10))

    # 8. Partition Analysis
    story.append(Paragraph("2. Partition Analysis", h2_style))
    if partitions:
        part_data = [["#", "Start LBA", "End LBA", "Size", "Type", "Filesystem", "Classification"]]
        for p in partitions:
            part_data.append(
                [
                    str(p.partition_number),
                    f"{p.start_sector:,}",
                    f"{p.end_sector:,}",
                    _format_bytes(p.size),
                    Paragraph(p.partition_type, body_style),
                    p.filesystem,
                    Paragraph(p.classification, body_style),
                ]
            )
        part_table = Table(
            part_data,
            colWidths=[0.35 * inch, 0.85 * inch, 0.85 * inch, 0.8 * inch, 1.85 * inch, 0.9 * inch, 1.6 * inch],
        )
        part_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(part_table)
    else:
        story.append(Paragraph("No partitions were identified in the analyzed image.", body_style))

    story.append(Spacer(1, 10))

    # 9. Encryption Detection Results
    story.append(Paragraph("3. Encryption Metadata Detection", h2_style))
    if partitions:
        enc_data = [["Part #", "Status Classification", "Format", "Signature", "Confidence"]]
        for p in partitions:
            enc_data.append(
                [
                    str(p.partition_number),
                    Paragraph(p.encryption_status, body_style),
                    p.encryption_format or "None",
                    Paragraph(p.encryption_signature or "None", body_style),
                    p.encryption_confidence or "N/A",
                ]
            )
        enc_table = Table(enc_data, colWidths=[0.55 * inch, 2.3 * inch, 1.15 * inch, 2.2 * inch, 1.0 * inch])
        enc_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(enc_table)
    else:
        story.append(Paragraph("No partition headers available for encryption metadata inspection.", body_style))

    story.append(Spacer(1, 10))

    # 10. Anomaly Findings
    story.append(Paragraph("4. Structural Anomaly Findings", h2_style))
    if findings:
        for f in findings:
            story.append(
                Paragraph(
                    f"<b>[{f.severity}] {f.finding_code} — {f.title}</b><br/>"
                    f"Affected Range: {f.affected_range}<br/>"
                    f"Description: {f.description}<br/>"
                    f"Evidence: {f.evidence}<br/>"
                    f"Recommendation: {f.recommendation}",
                    body_style,
                )
            )
            story.append(Spacer(1, 6))
    else:
        story.append(Paragraph("No structural anomalies were flagged by the deterministic rule engine.", body_style))

    # 11. Classification Summary
    story.append(Paragraph("5. Classification Summary", h2_style))
    encrypted_count = sum(1 for p in partitions if p.encryption_status == "Encryption metadata detected")
    unknown_count = sum(1 for p in partitions if p.classification == "Unknown")
    story.append(
        Paragraph(
            f"Total Partitions Discovered: {len(partitions)} | "
            f"Encryption Metadata Detected: {encrypted_count} | "
            f"Unknown Partition Types: {unknown_count} | "
            f"Total Findings: {len(findings)}",
            body_style,
        )
    )

    # 12. Investigation Limitations
    story.append(Paragraph("6. Investigation Limitations & Methodology Notes", h2_style))
    story.append(
        Paragraph(
            "1. SentinelFS performs strictly read-only metadata and signature analysis on RAW/DD disk images.<br/>"
            "2. Encryption detection is signature-based (BitLocker '-FVE-FS-' and LUKS 'LUKS\\xBA\\xBE') and does not "
            "decrypt volumes, recover keys, or guarantee full-volume encryption.<br/>"
            "3. SHA-256 verification confirms the uploaded image file remained unmodified between ingestion and "
            "analysis completion; hashing alone does not establish external chain of custody or source authenticity.<br/>"
            "4. Partition mount status reflects forensic image state (unmounted) rather than live host OS mount tables.",
            body_style,
        )
    )

    doc.build(story)
    return output_path
