# pdf_writer.py: a Report (see report_data.py) -> the bytes of a PDF file, using ReportLab.
#
# Safety, in one place:
#   - Text is DRAWN, never parsed as HTML. The only markup is what we add ourselves (<b>, <font>); every piece of package text
#     goes through TextCleaner.markup(), which escapes < > & and shows hidden or undrawable characters as visible \uXXXX.
#   - Long unbroken names wrap (splitLongWords), and any single text over a limit is shortened WITH a visible "(shortened)".
#   - The PDF is built in memory. Nothing is written to disk, and nothing from a package is ever executed or imported.
#   - Only scan data goes in: no tokens, no email address, no password.
import io
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.config import PDF_MAX_FILE_BYTES, PDF_MAX_PAGES
from app.pdf_report.report_data import Group, Item, Report
from app.pdf_report.text_safety import TextCleaner

MAX_TEXT_CHARACTERS = 700  # one piece of text longer than this is shortened, and says so
INK = colors.HexColor("#111827")
MUTED = colors.HexColor("#4b5563")
RULE = colors.HexColor("#9ca3af")
BAND = colors.HexColor("#f3f4f6")
MARGIN = 18 * mm

BASE = ParagraphStyle("base", fontName="Helvetica", fontSize=9.5, leading=13, textColor=INK, alignment=TA_LEFT, splitLongWords=1)
STYLES = {
    "title": ParagraphStyle("title", parent=BASE, fontName="Helvetica-Bold", fontSize=20, leading=24, spaceAfter=2),
    "h2": ParagraphStyle("h2", parent=BASE, fontName="Helvetica-Bold", fontSize=13, leading=16, spaceBefore=14, spaceAfter=4),
    "h3": ParagraphStyle("h3", parent=BASE, fontName="Helvetica-Bold", fontSize=10, leading=13, spaceBefore=6),
    "body": BASE,
    "small": ParagraphStyle("small", parent=BASE, fontSize=8.5, leading=11.5, textColor=MUTED),
    "mono": ParagraphStyle("mono", parent=BASE, fontName="Courier", fontSize=8.5, leading=11),
    "cell": ParagraphStyle("cell", parent=BASE, fontSize=8, leading=10),
    "cellhead": ParagraphStyle("cellhead", parent=BASE, fontName="Helvetica-Bold", fontSize=8, leading=10),
}


class NumberedCanvas(pdf_canvas.Canvas):
    """A canvas that draws 'Page 2 of 5' and the footer line. The page count is only known at the end, so pages are kept
    until save() and then drawn one by one."""

    footer_text = ""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_pages: list[dict] = []

    def showPage(self) -> None:  # noqa: N802 (ReportLab's name)
        if len(self._saved_pages) >= PDF_MAX_PAGES:
            raise ValueError("The report would be too long to create.")  # stops a huge report while it is being laid out
        self._saved_pages.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_pages)
        for state in self._saved_pages:
            self.__dict__.update(state)
            self.draw_footer(total)
            super().showPage()
        super().save()

    def draw_footer(self, total: int) -> None:
        width, _ = A4
        self.setStrokeColor(RULE)
        self.setLineWidth(0.5)
        self.line(MARGIN, 14 * mm, width - MARGIN, 14 * mm)
        self.setFont("Helvetica", 8)
        self.setFillColor(MUTED)
        self.drawString(MARGIN, 10 * mm, self.footer_text)
        self.drawRightString(width - MARGIN, 10 * mm, f"Page {self._pageNumber} of {total}")


class Writer:
    """Builds the 'story' (the list of things to print) from a Report, then renders it."""

    def __init__(self, report: Report) -> None:
        self.report = report
        self.cleaner = TextCleaner()
        self.story: list = []
        self.usable_width = A4[0] - 2 * MARGIN

    # -- text helpers: every piece of outside text goes through here
    def text(self, value: object, limit: int = MAX_TEXT_CHARACTERS) -> str:
        raw = "" if value is None else str(value)
        if len(raw) > limit:
            raw = f"{raw[:limit]}... (shortened)"
        return self.cleaner.markup(raw)

    def para(self, value: object, style: str = "body", bold: bool = False) -> Paragraph:
        text = self.text(value)
        return Paragraph(f"<b>{text}</b>" if bold else text, STYLES[style])

    def heading(self, title: str) -> None:
        self.story.append(self.para(title, "h2"))

    def lines(self, values: list[str], style: str = "body") -> None:
        for value in values:
            self.story.append(self.para(value, style))
            self.story.append(Spacer(1, 3))

    def item(self, item: Item, mono_prefix: str = "Command: ") -> KeepTogether:
        parts: list = [self.para(item.title, "h3")]
        for line in item.lines:
            style = "mono" if line.startswith(mono_prefix) else "small"
            parts.append(self.para(line, style))
        parts.append(Spacer(1, 4))
        return KeepTogether(parts)

    def hidden_line(self, count: int, what: str) -> None:
        if count > 0:
            self.story.append(self.para(f"{count} more {what} not shown. The full list is on the Results page.", "body", bold=True))

    # -- the sections, in print order
    def build(self) -> list:
        report = self.report
        self.story.append(self.para("Chain Inspector: supply chain risk report", "small"))
        self.story.append(self.para(report.project_name, "title"))
        meta = [("Scan id", str(report.scan_id)), ("Date", report.date), ("Source", report.source)]
        table = Table([[self.para(label, "cellhead"), self.para(value, "cell")] for label, value in meta], colWidths=[22 * mm, self.usable_width - 22 * mm])
        table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
        self.story.append(table)

        for note in report.notes:
            self.story.append(Spacer(1, 6))
            self.story.append(self.boxed([self.para("Note", "h3"), self.para(note)]))

        if report.malware:
            self.heading(f"Malware reports ({report.malware_total})")
            self.story.append(self.boxed([self.para("These packages are reported as malicious code, which is more serious than a vulnerability.", "body", bold=True)]))
            self.story.append(Spacer(1, 4))
            for item in report.malware:
                self.story.append(self.item(item))
            self.hidden_line(report.malware_hidden, "malware reports")

        self.heading("Project risk score")
        self.story.append(self.para(report.score_text, "title"))
        self.lines(report.verdict)
        rows = [[self.para(label, "cellhead"), self.para(value, "cell")] for label, value in report.counts]
        counts = Table(rows, colWidths=[45 * mm, self.usable_width - 45 * mm])
        counts.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.3, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        self.story.append(counts)

        self.heading("About the checks")
        self.lines(report.checks)
        for item in report.check_counts:
            self.story.append(self.item(item))

        if report.alert_groups:
            self.heading("Alerts")
            self.story.append(self.para("Warning signs are hints for a human to check, not proof that a package is bad. They are based on public package data.", "small"))
            for group in report.alert_groups:
                self.group(group)

        self.heading(f"Vulnerabilities ({report.vulnerabilities_total})")
        if report.vulnerabilities_total == 0:
            self.story.append(self.para("No known vulnerabilities were found in the packages that could be checked."))
        else:
            self.story.append(self.vulnerability_table())
            self.hidden_line(report.vulnerabilities_hidden, "vulnerabilities")

        if report.fixes:
            self.heading("Fix suggestions")
            self.story.append(self.para("Do these in order: the first one removes the most risk.", "small"))
            for number, item in enumerate(report.fixes, start=1):
                numbered = Item(f"{number}. {item.title}", item.lines)
                self.story.append(self.item(numbered))
            self.hidden_line(report.fixes_hidden, "fix suggestions")

        if report.routes:
            self.heading("Shortest route to each risky package")
            self.story.append(self.para("Only the shortest route is stored, so a package that can be reached in several ways is shown once.", "small"))
            for item in report.routes:
                self.story.append(self.item(item))
            self.hidden_line(report.routes_hidden, "routes")

        self.heading("Please read")
        self.story.append(self.para(report.closing))
        if self.cleaner.used_escapes:  # known only now, after all text was cleaned
            self.story.insert(1, self.para(
                "Some characters are shown as escapes (for example \\u202e) because they are hidden characters or cannot be drawn in this PDF.",
                "small", bold=True,
            ))
        return self.story

    def boxed(self, parts: list) -> Table:
        box = Table([[parts]], colWidths=[self.usable_width])
        box.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, INK), ("BACKGROUND", (0, 0), (-1, -1), BAND), ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8)]))
        return box

    def group(self, group: Group) -> None:
        self.story.append(self.para(group.title, "h3"))
        self.story.append(self.para(group.intro, "small"))
        for item in group.items:
            self.story.append(self.item(item))
        self.hidden_line(group.hidden, "packages in this group")

    def vulnerability_table(self) -> Table:
        widths = [34 * mm, 28 * mm, 22 * mm, 17 * mm, 19 * mm]
        widths.append(self.usable_width - sum(widths))
        head = ["Package", "Vulnerability", "Severity", "Exploit chance", "Fixed in", "Description"]
        data = [[self.para(label, "cellhead") for label in head]]
        for row in self.report.vulnerabilities:
            data.append([self.para(value, "cell") for value in (row.package, row.vulnerability_id, row.severity, row.exploit_chance, row.fixed_in, row.description)])
        table = Table(data, colWidths=widths, repeatRows=1)  # the header row is printed again on every page
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), BAND), ("LINEBELOW", (0, 0), (-1, -1), 0.3, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ]))
        return table


def render_pdf(report: Report, compress: bool = True) -> bytes:
    """The PDF file for this report. Raises ValueError if it would be bigger than PDF_MAX_FILE_BYTES.

    compress=False writes readable page streams (only the tests use it, to look for text in the file).
    """
    writer = Writer(report)
    story = writer.build()
    footer = f"Scan {writer.cleaner.plain(report.scan_id)}  |  {writer.cleaner.plain(report.date)}  |  Risk estimates, not proof"
    buffer = io.BytesIO()

    class Canvas(NumberedCanvas):
        footer_text = footer

    document = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=MARGIN, bottomMargin=20 * mm,
        title=writer.cleaner.plain(f"Chain Inspector report: {report.project_name}")[:120], author="Chain Inspector",
        pageCompression=1 if compress else 0, invariant=0,
    )
    document.build(story, canvasmaker=Canvas)
    data = buffer.getvalue()
    if len(data) > PDF_MAX_FILE_BYTES:
        raise ValueError("The report is too large to create.")
    return data
