import io
from datetime import datetime

# ============================================================
# BRIDG SECURITY - NATIVE PDF REPORT GENERATION ENGINE
# Compliant with PDF 1.4 specification without external C-libraries.
# Produces valid, beautifully structured PDF assessment reports.
# ============================================================

SEVERITY_COLORS = {
    "critical": (0.85, 0.15, 0.15),      # Red
    "high": (0.95, 0.45, 0.10),          # Orange
    "medium": (0.95, 0.75, 0.10),        # Amber
    "low": (0.20, 0.60, 0.90),           # Blue
    "informational": (0.50, 0.55, 0.60), # Slate Gray
    "healthy": (0.15, 0.75, 0.40),       # Green
}


def sanitize_text(text: str) -> str:
    """Sanitize and escape string for PDF content streams."""
    if text is None:
        return ""
    text = str(text)
    # Filter non-ascii or map characters
    text = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    text = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in text)
    return text


class SimplePDFBuilder:
    """Lightweight, reliable PDF 1.4 document builder."""

    def __init__(self, title: str = "Bridg Security Report"):
        self.title = title
        self.objects: list[bytes] = []
        self.pages: list[int] = []  # Object indices for pages
        self.current_stream: list[str] = []
        self.y = 750
        self.page_number = 1
        self.margin_left = 50
        self.page_width = 612
        self.page_height = 792

    def _start_new_page(self):
        """Finalize current page stream and begin new page."""
        if self.current_stream:
            # End text if open, add footer
            self.draw_footer()
            stream_data = "\n".join(self.current_stream).encode("latin-1")
            stream_obj = (
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("latin-1")
                + stream_data
                + b"\nendstream"
            )
            self.objects.append(stream_obj)
            stream_obj_idx = len(self.objects)

            # Page object
            page_obj = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Contents {stream_obj_idx} 0 R /Resources 3 0 R >>"
            ).encode("latin-1")
            self.objects.append(page_obj)
            self.pages.append(len(self.objects))

            self.current_stream = []
            self.page_number += 1

        self.y = 730
        self.draw_header()

    def check_space(self, needed_points: int = 50):
        """Check if enough vertical space remains on current page; if not, wrap."""
        if self.y - needed_points < 70:
            self._start_new_page()

    def draw_header(self):
        """Draw running header on each page."""
        self.current_stream.append("q")
        self.current_stream.append("0.1 0.12 0.15 rg")
        self.current_stream.append(f"{self.margin_left} 755 512 1 re f")
        self.current_stream.append("0.4 0.45 0.5 rg")
        self.current_stream.append("BT /F1 9 Tf")
        self.current_stream.append(f"{self.margin_left} 762 Td (BRIDG SECURITY  |  API POSTURE & VULNERABILITY ASSESSMENT) Tj ET")
        self.current_stream.append("Q")

    def draw_footer(self):
        """Draw running footer with page number."""
        self.current_stream.append("q")
        self.current_stream.append("0.1 0.12 0.15 rg")
        self.current_stream.append(f"{self.margin_left} 45 512 0.5 re f")
        self.current_stream.append("0.5 0.55 0.6 rg")
        self.current_stream.append("BT /F1 8 Tf")
        self.current_stream.append(
            f"{self.margin_left} 32 Td (CONFIDENTIAL  -  AUTOMATED API SECURITY ASSESSMENT REPORT) Tj ET"
        )
        self.current_stream.append("BT /F1 8 Tf")
        self.current_stream.append(
            f"510 32 Td (Page {self.page_number}) Tj ET"
        )
        self.current_stream.append("Q")

    def add_title_block(self, title: str, subtitle: str, metadata: dict[str, str]):
        """Render modern report hero header."""
        self.check_space(140)

        # Background banner
        self.current_stream.append("q")
        self.current_stream.append("0.08 0.09 0.11 rg")
        self.current_stream.append(f"{self.margin_left} {self.y - 75} 512 85 re f")

        # Accent border
        self.current_stream.append("0.62 1.0 0.0 rg")  # Electric lime accent
        self.current_stream.append(f"{self.margin_left} {self.y - 75} 4 85 re f")

        # Title text
        self.current_stream.append("1.0 1.0 1.0 rg")
        self.current_stream.append("BT /F2 18 Tf")
        self.current_stream.append(f"{self.margin_left + 16} {self.y - 25} Td ({sanitize_text(title)}) Tj ET")

        self.current_stream.append("0.7 0.75 0.8 rg")
        self.current_stream.append("BT /F1 10 Tf")
        self.current_stream.append(f"{self.margin_left + 16} {self.y - 45} Td ({sanitize_text(subtitle)}) Tj ET")
        self.current_stream.append("Q")

        self.y -= 95

        # Metadata grid
        self.check_space(45)
        self.current_stream.append("q")
        self.current_stream.append("0.12 0.14 0.16 rg")
        self.current_stream.append(f"{self.margin_left} {self.y - 30} 512 35 re f")

        col_x = self.margin_left + 10
        for idx, (label, val) in enumerate(metadata.items()):
            self.current_stream.append("0.5 0.55 0.6 rg")
            self.current_stream.append("BT /F1 8 Tf")
            self.current_stream.append(f"{col_x} {self.y - 12} Td ({sanitize_text(label.upper())}) Tj ET")

            self.current_stream.append("0.9 0.92 0.95 rg")
            self.current_stream.append("BT /F2 9 Tf")
            self.current_stream.append(f"{col_x} {self.y - 25} Td ({sanitize_text(val)}) Tj ET")
            col_x += 125

        self.current_stream.append("Q")
        self.y -= 50

    def add_section_header(self, text: str):
        """Add section separator header."""
        self.check_space(40)
        self.current_stream.append("q")
        self.current_stream.append("0.62 1.0 0.0 rg")
        self.current_stream.append(f"{self.margin_left} {self.y - 4} 12 2 re f")
        self.current_stream.append("1.0 1.0 1.0 rg")
        self.current_stream.append("BT /F2 13 Tf")
        self.current_stream.append(f"{self.margin_left + 18} {self.y - 8} Td ({sanitize_text(text)}) Tj ET")
        self.current_stream.append("0.18 0.20 0.24 rg")
        self.current_stream.append(f"{self.margin_left} {self.y - 16} 512 0.5 re f")
        self.current_stream.append("Q")
        self.y -= 30

    def add_summary_cards(self, severity_counts: dict[str, int], risk_score: float, risk_level: str):
        """Add severity distribution and risk score overview cards."""
        self.check_space(80)
        card_width = 75
        gap = 12

        # Risk Score Card
        self.current_stream.append("q")
        self.current_stream.append("0.10 0.12 0.14 rg")
        self.current_stream.append(f"{self.margin_left} {self.y - 55} 85 55 re f")
        r, g, b = SEVERITY_COLORS.get(risk_level.lower(), (0.6, 0.6, 0.6))
        self.current_stream.append(f"{r} {g} {b} rg")
        self.current_stream.append(f"{self.margin_left} {self.y - 55} 3 55 re f")

        self.current_stream.append("0.6 0.65 0.7 rg")
        self.current_stream.append("BT /F1 8 Tf")
        self.current_stream.append(f"{self.margin_left + 10} {self.y - 18} Td (RISK SCORE) Tj ET")

        self.current_stream.append(f"{r} {g} {b} rg")
        self.current_stream.append("BT /F2 16 Tf")
        self.current_stream.append(f"{self.margin_left + 10} {self.y - 38} Td ({risk_score}/100) Tj ET")

        self.current_stream.append("0.8 0.85 0.9 rg")
        self.current_stream.append("BT /F1 8 Tf")
        self.current_stream.append(f"{self.margin_left + 10} {self.y - 50} Td ({risk_level.upper()}) Tj ET")
        self.current_stream.append("Q")

        # Severity cards
        x = self.margin_left + 100
        for sev in ("critical", "high", "medium", "low", "informational"):
            count = severity_counts.get(sev, 0)
            r, g, b = SEVERITY_COLORS.get(sev, (0.5, 0.5, 0.5))

            self.current_stream.append("q")
            self.current_stream.append("0.10 0.12 0.14 rg")
            self.current_stream.append(f"{x} {self.y - 55} {card_width} 55 re f")
            self.current_stream.append(f"{r} {g} {b} rg")
            self.current_stream.append(f"{x} {self.y - 4} {card_width} 3 re f")

            self.current_stream.append("0.6 0.65 0.7 rg")
            self.current_stream.append("BT /F1 8 Tf")
            self.current_stream.append(f"{x + 8} {self.y - 18} Td ({sev.upper()[:7]}) Tj ET")

            self.current_stream.append("1.0 1.0 1.0 rg")
            self.current_stream.append("BT /F2 16 Tf")
            self.current_stream.append(f"{x + 8} {self.y - 40} Td ({count}) Tj ET")
            self.current_stream.append("Q")
            x += card_width + gap

        self.y -= 75

    def add_finding_card(self, finding: dict, index: int):
        """Render single security finding with severity pill, affected endpoint, and remediation."""
        self.check_space(110)
        sev = str(finding.get("severity") or "informational").lower()
        title = finding.get("title", "Untitled finding")
        rule_id = finding.get("rule_id", "SEC-UNKNOWN")
        desc = finding.get("description", "No description provided.")
        remediation = finding.get("remediation", "Review endpoint configuration.")

        # Card container
        self.current_stream.append("q")
        self.current_stream.append("0.09 0.10 0.12 rg")
        self.current_stream.append(f"{self.margin_left} {self.y - 95} 512 95 re f")

        # Severity colored bar
        r, g, b = SEVERITY_COLORS.get(sev, (0.5, 0.5, 0.5))
        self.current_stream.append(f"{r} {g} {b} rg")
        self.current_stream.append(f"{self.margin_left} {self.y - 95} 3 95 re f")

        # Severity Badge
        self.current_stream.append(f"{r} {g} {b} rg")
        self.current_stream.append("BT /F2 8 Tf")
        self.current_stream.append(f"{self.margin_left + 12} {self.y - 16} Td ([{sev.upper()}]) Tj ET")

        # Rule ID badge
        self.current_stream.append("0.5 0.55 0.6 rg")
        self.current_stream.append("BT /F1 8 Tf")
        self.current_stream.append(f"{self.margin_left + 80} {self.y - 16} Td ({sanitize_text(rule_id)}) Tj ET")

        # Status badge
        status = str(finding.get("status") or "open").upper()
        self.current_stream.append("0.4 0.7 0.9 rg")
        self.current_stream.append("BT /F1 8 Tf")
        self.current_stream.append(f"{self.margin_left + 150} {self.y - 16} Td (STATUS: {sanitize_text(status)}) Tj ET")

        # Finding Title
        self.current_stream.append("0.95 0.96 0.98 rg")
        self.current_stream.append("BT /F2 10 Tf")
        self.current_stream.append(f"{self.margin_left + 12} {self.y - 32} Td ({sanitize_text(title)[:75]}) Tj ET")

        # Description
        self.current_stream.append("0.7 0.72 0.76 rg")
        self.current_stream.append("BT /F1 8 Tf")
        self.current_stream.append(f"{self.margin_left + 12} {self.y - 48} Td ({sanitize_text(desc)[:105]}) Tj ET")
        if len(desc) > 105:
            self.current_stream.append(f"{self.margin_left + 12} {self.y - 60} Td ({sanitize_text(desc)[105:210]}) Tj ET")

        # Remediation
        self.current_stream.append("0.62 1.0 0.0 rg")
        self.current_stream.append("BT /F2 8 Tf")
        self.current_stream.append(f"{self.margin_left + 12} {self.y - 78} Td (Remediation: ) Tj ET")
        self.current_stream.append("0.8 0.82 0.85 rg")
        self.current_stream.append("BT /F1 8 Tf")
        self.current_stream.append(f"{self.margin_left + 82} {self.y - 78} Td ({sanitize_text(remediation)[:85]}) Tj ET")

        self.current_stream.append("Q")
        self.y -= 105

    def build(self) -> bytes:
        """Construct valid PDF/1.4 byte output."""
        self._start_new_page()

        # Object 1: Catalog
        catalog = b"<< /Type /Catalog /Pages 2 0 R >>"

        # Object 2: Pages tree
        kids = " ".join(f"{p} 0 R" for p in self.pages)
        pages_tree = f"<< /Type /Pages /Kids [{kids}] /Count {len(self.pages)} >>".encode("latin-1")

        # Object 3: Resources (Fonts)
        resources = (
            b"<< /Font << "
            b"/F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> "
            b"/F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> "
            b">> >>"
        )

        all_objects = [catalog, pages_tree, resources] + self.objects

        out = io.BytesIO()
        out.write(b"%PDF-1.4\n")
        out.write(b"%\xe2\xe3\xcf\xd3\n")

        offsets = []
        for obj in all_objects:
            offsets.append(out.tell())
            out.write(f"{len(offsets)} 0 obj\n".encode("latin-1"))
            out.write(obj)
            out.write(b"\nendobj\n")

        xref_offset = out.tell()
        out.write(b"xref\n")
        out.write(f"0 {len(offsets) + 1}\n".encode("latin-1"))
        out.write(b"0000000000 65535 f \n")
        for off in offsets:
            out.write(f"{off:010d} 00000 n \n".encode("latin-1"))

        out.write(b"trailer\n")
        out.write(
            f"<< /Size {len(offsets) + 1} /Root 1 0 R >>\n".encode("latin-1")
        )
        out.write(b"startxref\n")
        out.write(f"{xref_offset}\n".encode("latin-1"))
        out.write(b"%%EOF\n")

        return out.getvalue()
