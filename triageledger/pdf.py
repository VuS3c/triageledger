"""Optional, paginated PDF reports. Requires the 'pdf' extra."""
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape
from .core import Finding, InputError, SEVERITIES, summary


def render_pdf(findings: list[Finding], title: str) -> bytes:
    try:
        import reportlab
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    except ImportError as exc:
        raise InputError("PDF export requires ReportLab: install with python -m pip install '.[pdf]' (or export HTML and use browser Print to PDF)") from exc
    fonts = Path(reportlab.__file__).parent / "fonts"
    # ReportLab ships Bitstream Vera; optional font coverage follows that font.
    pdfmetrics.registerFont(TTFont("TriageVera", str(fonts / "Vera.ttf")))
    pdfmetrics.registerFont(TTFont("TriageVeraBold", str(fonts / "VeraBd.ttf")))
    regular, bold = "TriageVera", "TriageVeraBold"
    def para(value, style):
        text = ''.join(ch if ch in '\n\r\t' or ord(ch) >= 32 else '\ufffd' for ch in str(value))
        return Paragraph(escape(text).replace('\n','<br/>'), style)
    navy, slate = colors.HexColor("#18324D"), colors.HexColor("#43566B")
    styles = {"title": ParagraphStyle("title", fontName=bold, fontSize=25, leading=30, textColor=navy, spaceAfter=8),
              "sub": ParagraphStyle("sub", fontName=regular, fontSize=10, leading=15, textColor=slate, spaceAfter=14),
              "h2": ParagraphStyle("h2", fontName=bold, fontSize=14, leading=20, textColor=navy, spaceBefore=12, spaceAfter=6),
              "finding": ParagraphStyle("finding", fontName=bold, fontSize=11, leading=16, textColor=navy, spaceBefore=10, spaceAfter=3, keepWithNext=True),
              "detail": ParagraphStyle("detail", fontName=regular, fontSize=9, leading=13, textColor=slate, spaceAfter=4),
              "body": ParagraphStyle("body", fontName=regular, fontSize=10, leading=15, textColor=colors.HexColor("#172033"), spaceAfter=7, splitLongWords=True)}
    out = BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=42, rightMargin=42, topMargin=44, bottomMargin=54,
                            title=title, author="TriageLedger", subject="Security finding triage report")
    stats = summary(findings)
    story = [para(title, styles["title"]), para(f"TriageLedger | {stats['active']} active findings | {stats['occurrences']} occurrences | {stats['status']['resolved']} no longer present", styles["sub"])]
    labels = [s.title() for s in SEVERITIES]
    table = Table([labels, [str(stats['severity'][s]) for s in SEVERITIES]], colWidths=[(A4[0]-84)/6]*6)
    table.setStyle(TableStyle([("FONTNAME",(0,0),(-1,0),regular),("FONTNAME",(0,1),(-1,1),bold),("FONTSIZE",(0,0),(-1,0),9),("FONTSIZE",(0,1),(-1,1),15),("BACKGROUND",(0,0),(-1,-1),colors.HexColor("#EDF3F9")),("TEXTCOLOR",(0,0),(-1,-1),navy),("ALIGN",(0,0),(-1,-1),"CENTER"),("BOTTOMPADDING",(0,0),(-1,-1),9),("TOPPADDING",(0,0),(-1,-1),8)]))
    story.extend([table, para("Findings", styles["h2"])])
    if not findings:
        story.append(para("No findings in the supplied input.", styles["body"]))
    for f in findings:
        where = f.path + (f":{f.line}" if f.line else "") if f.path else "Location not reported"
        story.extend([para(f"{f.severity.upper()} | {f.status} | {f.tool} / {f.rule}", styles["finding"]),
                      para(f"{where} | Observations: {f.occurrences}", styles["detail"]), para(f.message, styles["body"])])
    story.extend([Spacer(1,8), para("Absence from current input is not proof of remediation. Review sensitive content before sharing this report.", styles["sub"])])
    def footer(canvas, _):
        canvas.setStrokeColor(colors.HexColor("#D8E0E9")); canvas.line(42,39,A4[0]-42,39)
        canvas.setFont(regular,8); canvas.setFillColor(slate)
        canvas.drawString(42,26,"TriageLedger | Local report")
        canvas.drawRightString(A4[0]-42,26,f"Page {canvas.getPageNumber()}")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
