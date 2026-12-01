"""Report exports.

Both formats render from stored scan documents - no client-side printing,
no placeholder pages. Output is deterministic and offline so it behaves
the same on Render's free tier as it does locally.
"""

import csv
import io
from datetime import datetime, timezone

from fpdf import FPDF

SEVERITY_COLORS = {
    "Critical": (185, 28, 28),
    "High": (220, 38, 38),
    "Medium": (217, 119, 6),
    "Low": (22, 130, 90),
    "Unknown": (100, 116, 139),
}


def to_csv(scans):
    """Flatten scan history to CSV text. Returns a str ready to stream."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "scanned_at_utc", "scan_type", "target", "classification", "severity",
        "risk_score", "confidence", "primary_reason",
    ])
    for s in scans:
        created = s.get("created_at")
        if isinstance(created, datetime):
            created = created.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        report = s.get("report") or {}
        reasoning = report.get("reasoning") or []
        writer.writerow([
            created or "",
            s.get("scan_type", "url"),
            s.get("url", ""),
            s.get("prediction", ""),
            s.get("severity", "Unknown"),
            s.get("risk_score", ""),
            s.get("confidence", ""),
            (reasoning[0] if reasoning else "")[:300],
        ])
    return buf.getvalue()


class ScanPDF:
    """A scan report as PDF, laid out by hand rather than via HTML."""

    MARGIN = 14
    WIDTH = 190  # A4 width 210mm minus margins

    def __init__(self, report, scan_doc=None):
        self.report = report or {}
        self.doc = scan_doc or {}
        self.pdf = self._new_pdf()

    def _new_pdf(self):
        # Built-in Helvetica (no font embedding) keeps the file small and
        # renders identically without any font download.
        return FPDF(format="A4")

    def build(self) -> bytes:
        summary = self.report.get("summary", {})
        self.pdf.add_page()
        self._header(summary)
        self._verdict(summary)
        self._reasons()
        self._technical(summary)
        self._advice()
        self._footer()
        # fpdf hands back a bytearray; a WSGI body iterable must yield bytes, and
        # the dev server asserts it mid-response, which breaks the connection
        # after the headers are already sent.
        return bytes(self.pdf.output())

    def _header(self, summary):
        p = self.pdf
        p.set_fill_color(15, 23, 42)
        p.rect(0, 0, 210, 26, style="F")
        p.set_text_color(255, 255, 255)
        p.set_font("Helvetica", "B", 15)
        p.set_xy(self.MARGIN, 8)
        p.cell(self.WIDTH, 7, "AI Phishing Detector - Scan Report")
        p.set_font("Helvetica", "", 9)
        p.set_xy(self.MARGIN, 16)
        when = self.doc.get("created_at")
        when_text = (when.astimezone(timezone.utc).strftime("%d %b %Y %H:%M UTC")
                     if isinstance(when, datetime) else datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC"))
        p.cell(self.WIDTH, 6, f"Generated {when_text}")
        p.set_text_color(30, 41, 59)
        p.set_y(32)

    def _verdict(self, summary):
        p = self.pdf
        severity = summary.get("severity") or self.doc.get("severity") or "Unknown"
        risk = summary.get("risk_score")
        risk = 0 if risk is None else float(risk)

        p.set_font("Helvetica", "B", 12)
        p.cell(self.WIDTH, 8, "Verdict")
        p.ln(9)

        color = SEVERITY_COLORS.get(severity, SEVERITY_COLORS["Unknown"])
        p.set_fill_color(*color)
        p.set_text_color(255, 255, 255)
        p.set_font("Helvetica", "B", 11)
        p.cell(90, 9, f"  {summary.get('classification', 'Unknown')}  ", "F")
        p.set_font("Helvetica", "", 10)
        p.set_text_color(30, 41, 59)
        p.cell(10, 9, "   ")
        p.set_font("Helvetica", "B", 10)
        p.cell(0, 9, f"Threat severity: {severity}", new_x="LMARGIN", new_y="NEXT")

        p.ln(3)
        p.set_font("Helvetica", "", 10)
        p.multi_cell(self.WIDTH, 6, f"Target: {self._safe(summary.get('url') or self.doc.get('url', ''))}",
                     new_x="LMARGIN", new_y="NEXT")
        p.cell(self.WIDTH, 6,
               f"Risk score: {risk:.1f} / 100    Confidence: "
               f"{summary.get('confidence') if summary.get('confidence') is not None else 'n/a'}%",
               new_x="LMARGIN", new_y="NEXT")

        # Score bar - drawn, not asserted, so it cannot disagree with the number above.
        p.ln(1)
        p.set_draw_color(203, 213, 225)
        p.set_line_width(0.3)
        p.rect(self.MARGIN, p.get_y(), self.WIDTH, 4)
        p.set_fill_color(*color)
        p.rect(self.MARGIN, p.get_y(), max(self.WIDTH * min(risk, 100) / 100.0, 0.5), 4, style="F")
        p.ln(7)

    def _reasons(self):
        p = self.pdf
        reasons = self.report.get("reasoning") or []
        p.set_font("Helvetica", "B", 12)
        p.cell(self.WIDTH, 8, "Why this result was reached")
        p.ln(9)
        p.set_font("Helvetica", "", 10)
        if not reasons:
            p.set_text_color(100, 116, 139)
            p.multi_cell(self.WIDTH, 6, "No factors were recorded for this scan.",
                         new_x="LMARGIN", new_y="NEXT")
            p.ln(2)
            return
        for line in reasons[:14]:
            text = self._safe(str(line))
            p.set_text_color(30, 41, 59)
            p.set_x(self.MARGIN)
            p.cell(5, 6, chr(149))
            p.multi_cell(self.WIDTH - 6, 6, text, new_x="LMARGIN", new_y="NEXT")
            p.ln(0.6)
        p.ln(2)

    def _technical(self, summary):
        p = self.pdf
        details = self.report.get("details") or {}
        conn = details.get("connectivity") or {}
        trust = details.get("trust_analysis") or {}
        ml = details.get("ml_prediction") or {}

        p.set_font("Helvetica", "B", 12)
        p.cell(self.WIDTH, 9, "Technical detail")
        p.ln(10)
        p.set_font("Helvetica", "", 10)

        if conn.get("ssl_valid"):
            ssl_state = "Yes"
        elif not conn.get("https_enabled"):
            ssl_state = "n/a"
        elif conn.get("ssl_check") == "rejected":
            ssl_state = "No"
        else:
            ssl_state = "not assessed by this scan"

        rows = [
            ("Reachable", "Yes" if conn.get("reachable") else "No"),
            ("HTTP status", conn.get("http_status")),
            ("HTTPS", "Yes" if conn.get("https_enabled") else "No"),
            ("SSL certificate valid", ssl_state),
            ("SSL issuer", conn.get("ssl_issuer")),
            ("SSL expires", conn.get("ssl_expires")),
            ("Redirects followed", conn.get("redirect_count", 0) if conn else "n/a"),
            ("Response time", f"{conn.get('response_time')} ms" if conn.get("response_time") else "n/a"),
            ("ML phishing risk", f"{ml.get('risk_score'):.1f}%" if ml.get("risk_score") is not None else "Not run"),
            ("Page trust score", f"{trust.get('trust_score')}/100" if trust.get("trust_score") is not None else "Not run"),
        ]
        headers = trust.get("details", {}).get("security_headers", {}) if isinstance(trust, dict) else {}
        present = headers.get("present") or {}
        missing = headers.get("missing") or {}
        rows.append(("Security headers sent", ", ".join(sorted(present)) or "None"))

        p.set_fill_color(241, 245, 249)
        p.set_font("Helvetica", "B", 9)
        p.cell(70, 7, "Check", border=1, fill=True)
        p.cell(0, 7, "Result", border=1, new_x="LMARGIN", new_y="NEXT")
        p.set_font("Helvetica", "", 9)
        for label, value in rows:
            if value is None or value == "":
                value = "n/a"
            p.cell(70, 7, self._safe(str(label)), border=1)
            p.multi_cell(0, 7, self._safe(str(value)), border=1, new_x="LMARGIN", new_y="NEXT")
        if missing:
            p.ln(1)
            p.set_text_color(120, 53, 15)
            p.multi_cell(self.WIDTH, 6,
                         "Hardening headers not sent: " + ", ".join(sorted(missing)) +
                         " (common on legitimate sites; informational only.)",
                         new_x="LMARGIN", new_y="NEXT")
            p.set_text_color(30, 41, 59)
        p.ln(4)

    def _advice(self):
        p = self.pdf
        severity = self.report.get("summary", {}).get("severity") or self.doc.get("severity") or "Unknown"
        advice = {
            "Critical": ["Do not enter any details on this page.",
                         "If you already submitted credentials, change that password now from a trusted device.",
                         "Report it to the impersonated organisation and your IT team."],
            "High": ["Treat this destination as unsafe until independently verified.",
                     "Reach the service through a bookmark you trust or its official app.",
                     "Do not open attachments or follow in-page prompts to log in."],
            "Medium": ["Proceed only if you were expecting to visit this site.",
                       "Confirm the domain spelling and certificate before entering data."],
            "Low": ["No significant phishing indicators were found at scan time.",
                    "A low score is not a guarantee of safety - always verify the domain before entering credentials."],
            "Unknown": ["This scan did not produce a verdict.",
                        "The destination may have been internal, unreachable, or refused."],
        }.get(severity, [])
        if not advice:
            return
        p.set_font("Helvetica", "B", 12)
        p.cell(self.WIDTH, 8, "What to do")
        p.ln(9)
        p.set_font("Helvetica", "", 10)
        for line in advice:
            p.set_x(self.MARGIN)
            p.cell(5, 6, chr(149))
            p.multi_cell(self.WIDTH - 6, 6, self._safe(line), new_x="LMARGIN", new_y="NEXT")
        p.ln(3)

    def _footer(self):
        p = self.pdf
        p.set_draw_color(203, 213, 225)
        y = 283
        p.line(self.MARGIN, y, 210 - self.MARGIN, y)
        p.set_y(y + 2)
        p.set_font("Helvetica", "", 8)
        p.set_text_color(100, 116, 139)
        p.multi_cell(self.WIDTH, 4.5,
                     "Automated analysis of URL structure, transport security and page content. "
                     "Not a guarantee that a site is safe or malicious. Do not act on this report "
                     "alone for a security decision.",
                     new_x="LMARGIN", new_y="NEXT")

    @staticmethod
    def _safe(text):
        """Core Helvetica cannot encode arbitrary Unicode; latin-1 with
        replacement keeps multi_cell from raising on a stray glyph."""
        if not isinstance(text, str):
            text = str(text)
        return text.encode("latin-1", "replace").decode("latin-1")


def to_pdf_bytes(report, scan_doc=None):
    return ScanPDF(report, scan_doc).build()


def history_pdf(rows, query=None):
    """Summary report over a filtered set of scans: verdict mix, then a
    table of the individual results actually included."""
    p = FPDF(format="A4")
    p.set_auto_page_break(auto=True, margin=18)
    p.add_page()

    p.set_fill_color(15, 23, 42)
    p.rect(0, 0, 210, 26, style="F")
    p.set_text_color(255, 255, 255)
    p.set_font("Helvetica", "B", 15)
    p.set_xy(14, 8)
    p.cell(182, 7, "AI Phishing Detector - Security History Report")
    p.set_font("Helvetica", "", 9)
    p.set_xy(14, 16)
    p.cell(182, 6, f"Generated {datetime.now(timezone.utc).strftime('%d %b %Y %H:%M UTC')}   |   "
                   f"{len(rows)} scan(s) included")
    p.set_text_color(30, 41, 59)
    p.set_y(32)

    # Verdict mix
    mix = {}
    for r in rows:
        key = r.get("severity") or "Unknown"
        mix[key] = mix.get(key, 0) + 1
    p.set_font("Helvetica", "B", 12)
    p.cell(182, 8, "Threat severity mix")
    p.ln(9)
    p.set_font("Helvetica", "", 10)
    if not mix:
        p.cell(182, 6, "No scans match the current filter.", new_x="LMARGIN", new_y="NEXT")
    for sev in ("Critical", "High", "Medium", "Low", "Unknown"):
        if sev not in mix:
            continue
        color = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["Unknown"])
        p.set_fill_color(*color)
        p.set_text_color(255, 255, 255)
        p.cell(34, 7, f"  {sev}  ", "F")
        p.set_text_color(30, 41, 59)
        pct = round(mix[sev] / len(rows) * 100, 1) if rows else 0
        p.cell(0, 7, f"   {mix[sev]} scan(s)  ({pct}%)", new_x="LMARGIN", new_y="NEXT")
    p.ln(4)

    # Table
    p.set_font("Helvetica", "B", 12)
    p.cell(182, 8, "Scans")
    p.ln(9)
    p.set_font("Helvetica", "B", 8)
    p.set_fill_color(241, 245, 249)
    widths = [30, 74, 32, 22, 24]
    for label, w in zip(["Date (UTC)", "Target", "Verdict", "Risk", "Severity"], widths):
        p.cell(w, 7, label, border=1, fill=True)
    p.ln()
    p.set_font("Helvetica", "", 8)
    for r in rows:
        created = r.get("created_at")
        created_text = (created.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
                        if isinstance(created, datetime) else "-")
        cells = [
            created_text,
            ScanPDF._safe((r.get("url") or "")[:58]),
            ScanPDF._safe(str(r.get("prediction") or ""))[:22],
            f"{r.get('risk_score'):.0f}" if r.get("risk_score") is not None else "-",
            str(r.get("severity") or "Unknown"),
        ]
        # Rows are single-line in the table; the full target text stays
        # available in the CSV export and the per-scan PDF.
        for c, w in zip(cells, widths):
            p.cell(w, 6.5, str(c), border=1)
        p.ln()

    p.ln(4)
    p.set_font("Helvetica", "", 8)
    p.set_text_color(100, 116, 139)
    p.multi_cell(182, 4.5,
                 "Automated analysis of URL structure, transport security and page content. "
                 "A scan reflects conditions at the time it ran and is not a guarantee about a site.",
                 new_x="LMARGIN", new_y="NEXT")
    return bytes(p.output())
