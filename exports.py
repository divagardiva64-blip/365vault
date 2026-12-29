"""Zero-dependency PDF and Excel (.xlsx) report exporters for 365Vault."""

from __future__ import annotations

import io
from typing import Any
from xml.sax.saxutils import escape as xml_escape
import zipfile


def _fmt_rs(value: Any) -> str:
    num = float(value or 0.0)
    if abs(num - round(num)) < 1e-9:
        return f"Rs. {int(round(num)):,}"
    return f"Rs. {num:,.2f}"


def _pdf_escape(text: str) -> str:
    # Restrict to WinAnsi/ASCII-safe text so Helvetica Type1 renders cleanly in all viewers.
    safe = text.encode("latin-1", "replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _PDFBuilder:
    """Minimal multi-page PDF 1.4 generator using built-in Helvetica fonts."""

    PAGE_W = 595.0  # A4 portrait width (pt)
    PAGE_H = 842.0  # A4 portrait height (pt)
    MARGIN_X = 42.0
    TOP_Y = 800.0
    BOTTOM_Y = 48.0

    def __init__(self) -> None:
        self.pages: list[list[str]] = []
        self._current: list[str] = []
        self.y = self.TOP_Y
        self.new_page()

    def new_page(self) -> None:
        if self._current:
            self.pages.append(self._current)
        self._current = []
        self.y = self.TOP_Y

    def ensure_space(self, needed: float) -> None:
        if self.y - needed < self.BOTTOM_Y:
            self.new_page()

    def rect(self, x: float, y: float, w: float, h: float, fill_rgb: tuple[float, float, float]) -> None:
        r, g, b = fill_rgb
        self._current.append(f"q {r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f Q")

    def line(self, x1: float, y1: float, x2: float, y2: float, rgb: tuple[float, float, float] = (0.82, 0.86, 0.90), width: float = 0.6) -> None:
        r, g, b = rgb
        self._current.append(f"q {width:.2f} w {r:.3f} {g:.3f} {b:.3f} RG {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S Q")

    def text(
        self,
        x: float,
        y: float,
        content: str,
        size: float = 9.5,
        bold: bool = False,
        rgb: tuple[float, float, float] = (0.09, 0.13, 0.18),
    ) -> None:
        font = "/F2" if bold else "/F1"
        r, g, b = rgb
        escaped = _pdf_escape(content)
        self._current.append(f"BT {font} {size:.1f} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.1f} {y:.1f} Tm ({escaped}) Tj ET")

    def build(self) -> bytes:
        if self._current:
            self.pages.append(self._current)
            self._current = []

        # Stamp page footers.
        total_pages = len(self.pages)
        for idx, page_cmds in enumerate(self.pages, start=1):
            footer_text = f"365Vault - 365 Days Money Saving Challenge   |   Page {idx} of {total_pages}"
            escaped = _pdf_escape(footer_text)
            page_cmds.append(
                f"BT /F1 8.0 Tf 0.45 0.52 0.60 rg 1 0 0 1 {self.MARGIN_X:.1f} 26.0 Tm ({escaped}) Tj ET"
            )

        objects: list[bytes] = []

        def add_obj(body: str | bytes) -> int:
            raw = body.encode("latin-1") if isinstance(body, str) else body
            objects.append(raw)
            return len(objects)

        catalog_id = add_obj("")  # placeholder 1
        pages_id = add_obj("")  # placeholder 2
        font_regular_id = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        font_bold_id = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

        page_ids: list[int] = []
        for cmds in self.pages:
            stream_data = "\n".join(cmds).encode("latin-1")
            content_obj = b"<< /Length " + str(len(stream_data)).encode("ascii") + b" >>\nstream\n" + stream_data + b"\nendstream"
            content_id = add_obj(content_obj)
            page_id = add_obj(
                f"<< /Type /Page /Parent {pages_id} 0 R "
                f"/MediaBox [0 0 {self.PAGE_W:.0f} {self.PAGE_H:.0f}] "
                f"/Resources << /Font << /F1 {font_regular_id} 0 R /F2 {font_bold_id} 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            )
            page_ids.append(page_id)

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")
        objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")

        out = io.BytesIO()
        out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(out.tell())
            out.write(f"{idx} 0 obj\n".encode("ascii"))
            out.write(obj)
            out.write(b"\nendobj\n")

        xref_start = out.tell()
        out.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.write(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.write(f"{off:010d} 00000 n \n".encode("ascii"))
        out.write(
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
            f"startxref\n{xref_start}\n%%EOF\n".encode("ascii")
        )
        return out.getvalue()


def generate_pdf_report(state: dict[str, Any]) -> bytes:
    """Generate a formatted PDF savings report from authenticated user state."""
    pdf = _PDFBuilder()
    user = state["user"]
    challenge = state["challenge"]
    d = state["dashboard"]
    monthly = state["monthly_reports"]
    txs = state["transactions"]

    # Header banner
    pdf.rect(pdf.MARGIN_X, pdf.y - 54, pdf.PAGE_W - 2 * pdf.MARGIN_X, 62, (0.04, 0.25, 0.19))
    pdf.text(pdf.MARGIN_X + 16, pdf.y - 16, "365Vault - Savings Report", size=18, bold=True, rgb=(1.0, 1.0, 1.0))
    pdf.text(pdf.MARGIN_X + 16, pdf.y - 32, challenge["tagline"], size=10, rgb=(0.72, 0.94, 0.85))
    pdf.text(
        pdf.MARGIN_X + 16,
        pdf.y - 45,
        f"Account: {user['display_name']} (@{user['username']})   |   {challenge['start_label']} - {challenge['end_label']}",
        size=8.5,
        rgb=(0.86, 0.93, 0.90),
    )
    pdf.y -= 76

    # KPI Summary cards
    pdf.text(pdf.MARGIN_X, pdf.y, "Challenge Summary", size=12, bold=True)
    pdf.y -= 10
    card_w = (pdf.PAGE_W - 2 * pdf.MARGIN_X - 24) / 3.0
    kpis = [
        ("Total Saved", _fmt_rs(d["total_savings"])),
        ("Target Amount", _fmt_rs(d["target_total"])),
        ("Progress", f"{d['progress_percent']:.2f}%"),
        ("Completed Days", f"{d['completed_days']} / {challenge['total_days']}"),
        ("Remaining Days", str(d["remaining_days"])),
        (
            "Strike Out",
            f"Used ({_fmt_rs(d['strike_out_amount'])} on Day {d['strike_out_day']})"
            if d["strike_out_used"]
            else "Available",
        ),
    ]
    for row_idx in range(2):
        pdf.ensure_space(48)
        top_y = pdf.y - 42
        for col_idx in range(3):
            label, value = kpis[row_idx * 3 + col_idx]
            x = pdf.MARGIN_X + col_idx * (card_w + 12)
            pdf.rect(x, top_y, card_w, 38, (0.95, 0.97, 0.96))
            pdf.text(x + 10, top_y + 24, label.upper(), size=7.2, bold=True, rgb=(0.35, 0.44, 0.49))
            pdf.text(x + 10, top_y + 9, value, size=10.5, bold=True, rgb=(0.05, 0.25, 0.19))
        pdf.y -= 50

    pdf.y -= 10

    # Monthly Savings Report Table
    pdf.ensure_space(220)
    pdf.text(pdf.MARGIN_X, pdf.y, "Monthly Savings Report (2027)", size=12, bold=True)
    pdf.y -= 18

    cols = [
        ("Month", 0),
        ("Days", 82),
        ("Done", 122),
        ("Missed", 162),
        ("Target", 215),
        ("Saved", 315),
        ("Progress", 420),
    ]
    pdf.rect(pdf.MARGIN_X, pdf.y - 5, pdf.PAGE_W - 2 * pdf.MARGIN_X, 18, (0.09, 0.14, 0.19))
    for label, offset in cols:
        pdf.text(pdf.MARGIN_X + offset + 6, pdf.y + 1, label, size=8.5, bold=True, rgb=(1.0, 1.0, 1.0))
    pdf.y -= 19

    for idx, m in enumerate(monthly):
        if idx % 2 == 1:
            pdf.rect(pdf.MARGIN_X, pdf.y - 4, pdf.PAGE_W - 2 * pdf.MARGIN_X, 16, (0.96, 0.97, 0.98))
        vals = [
            m["label"],
            str(m["days_count"]),
            str(m["completed_days"]),
            str(m["missed_days"]),
            _fmt_rs(m["target_total"]),
            _fmt_rs(m["saved_total"]),
            f"{m['progress_percent']:.1f}%",
        ]
        for val, (_, offset) in zip(vals, cols):
            pdf.text(pdf.MARGIN_X + offset + 6, pdf.y + 1, val, size=8.5)
        pdf.y -= 16

    pdf.line(pdf.MARGIN_X, pdf.y + 10, pdf.PAGE_W - pdf.MARGIN_X, pdf.y + 10, rgb=(0.06, 0.45, 0.31), width=1.0)
    pdf.y -= 18

    # Transaction History Table
    pdf.ensure_space(60)
    pdf.text(pdf.MARGIN_X, pdf.y, f"Savings Transaction History ({len(txs)} entries)", size=12, bold=True)
    pdf.y -= 18

    if not txs:
        pdf.text(pdf.MARGIN_X, pdf.y, "No transactions recorded yet.", size=9.5, rgb=(0.40, 0.48, 0.56))
    else:
        tx_cols = [
            ("Day", 0),
            ("Date", 54),
            ("Type", 140),
            ("Amount", 230),
            ("Recorded At (UTC)", 335),
        ]

        def draw_tx_header() -> None:
            pdf.rect(pdf.MARGIN_X, pdf.y - 5, pdf.PAGE_W - 2 * pdf.MARGIN_X, 18, (0.09, 0.14, 0.19))
            for label, offset in tx_cols:
                pdf.text(pdf.MARGIN_X + offset + 6, pdf.y + 1, label, size=8.5, bold=True, rgb=(1.0, 1.0, 1.0))
            pdf.y -= 19

        draw_tx_header()
        for idx, tx in enumerate(txs):
            if pdf.y - 18 < pdf.BOTTOM_Y:
                pdf.new_page()
                pdf.text(pdf.MARGIN_X, pdf.y, "Savings Transaction History (continued)", size=11, bold=True)
                pdf.y -= 18
                draw_tx_header()
            if idx % 2 == 1:
                pdf.rect(pdf.MARGIN_X, pdf.y - 4, pdf.PAGE_W - 2 * pdf.MARGIN_X, 15, (0.96, 0.97, 0.98))
            tlabel = "Strike Out" if tx["save_type"] == "strike_out" else "Normal Save"
            vals = [
                f"Day {tx['day_number']}",
                tx["scheduled_date"],
                tlabel,
                _fmt_rs(tx["amount"]),
                tx["created_at"],
            ]
            for val, (_, offset) in zip(vals, tx_cols):
                pdf.text(pdf.MARGIN_X + offset + 6, pdf.y + 1, val, size=8.2)
            pdf.y -= 15

    return pdf.build()


def _col_letter(index_zero_based: int) -> str:
    n = index_zero_based + 1
    result = ""
    while n > 0:
        n, rem = divmod(n - 1, 26)
        result = chr(65 + rem) + result
    return result


def _sheet_xml(rows: list[list[Any]], col_widths: list[int], header_rows: set[int] | None = None) -> str:
    header_set = header_rows if header_rows is not None else {0}
    parts = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        "<cols>",
    ]
    for idx, width in enumerate(col_widths, start=1):
        parts.append(f'<col min="{idx}" max="{idx}" width="{width}" customWidth="1"/>')
    parts.append("</cols><sheetData>")

    for r_idx, row in enumerate(rows):
        row_num = r_idx + 1
        style = "1" if r_idx in header_set else "0"
        parts.append(f'<row r="{row_num}">')
        for c_idx, value in enumerate(row):
            ref = f"{_col_letter(c_idx)}{row_num}"
            if value is None:
                continue
            if isinstance(value, bool):
                v = "1" if value else "0"
                parts.append(f'<c r="{ref}" s="{style}" t="b"><v>{v}</v></c>')
            elif isinstance(value, (int, float)):
                parts.append(f'<c r="{ref}" s="{style}"><v>{value}</v></c>')
            else:
                text = xml_escape(str(value))
                parts.append(f'<c r="{ref}" s="{style}" t="inlineStr"><is><t>{text}</t></is></c>')
        parts.append("</row>")

    parts.append("</sheetData></worksheet>")
    return "".join(parts)


def generate_xlsx_report(state: dict[str, Any]) -> bytes:
    """Generate a valid multi-sheet OpenXML Excel (.xlsx) report with zero external deps."""
    user = state["user"]
    challenge = state["challenge"]
    d = state["dashboard"]
    monthly = state["monthly_reports"]
    txs = state["transactions"]
    days = state["days"]

    summary_rows: list[list[Any]] = [
        ["Metric", "Value"],
        ["Application", challenge["name"]],
        ["Subtitle", challenge["subtitle"]],
        ["Tagline", challenge["tagline"]],
        ["User", f"{user['display_name']} (@{user['username']})"],
        ["Challenge Start Date", challenge["start_date"]],
        ["Challenge End Date", challenge["end_date"]],
        ["Total Saved (INR)", d["total_savings"]],
        ["Target Amount (INR)", d["target_total"]],
        ["Progress (%)", d["progress_percent"]],
        ["Completed Days", d["completed_days"]],
        ["Remaining Days", d["remaining_days"]],
        ["Missed Days", d["missed_days"]],
        ["Locked Future Days", d["locked_days"]],
        ["Longest Streak (days)", d.get("longest_streak", 0)],
        ["Strike Out Status", d["strike_out_status"]],
        ["Strike Out Day", d["strike_out_day"] if d["strike_out_day"] is not None else ""],
        ["Strike Out Amount (INR)", d["strike_out_amount"] if d["strike_out_amount"] is not None else ""],
    ]

    monthly_rows: list[list[Any]] = [
        [
            "Month",
            "Total Days",
            "Completed Days",
            "Normal Saves",
            "Strike Out",
            "Missed Days",
            "Locked Days",
            "Target (INR)",
            "Saved (INR)",
            "Progress (%)",
        ]
    ]
    for m in monthly:
        monthly_rows.append(
            [
                m["label"],
                m["days_count"],
                m["completed_days"],
                m["normal_days"],
                m["strike_out_days"],
                m["missed_days"],
                m["locked_days"],
                m["target_total"],
                m["saved_total"],
                m["progress_percent"],
            ]
        )

    tx_rows: list[list[Any]] = [["ID", "Day", "Scheduled Date", "Save Type", "Amount (INR)", "Recorded At (UTC)"]]
    for tx in txs:
        tx_rows.append(
            [
                tx["id"],
                tx["day_number"],
                tx["scheduled_date"],
                "Strike Out" if tx["save_type"] == "strike_out" else "Normal Save",
                tx["amount"],
                tx["created_at"],
            ]
        )

    day_rows: list[list[Any]] = [
        ["Day", "Scheduled Date", "Target (INR)", "Status", "Save Type", "Saved Amount (INR)", "Completed At (UTC)"]
    ]
    for day in days:
        status_label = "Completed" if day["status"] == "completed" else ("Locked" if day["is_future"] else ("Missed" if day["is_missed"] else "Pending"))
        type_label = "Strike Out" if day["save_type"] == "strike_out" else ("Normal Save" if day["save_type"] == "normal" else "")
        day_rows.append(
            [
                day["day_number"],
                day["scheduled_date"],
                day["target_amount"],
                status_label,
                type_label,
                day["saved_amount"] if day["saved_amount"] is not None else "",
                day["completed_at"] or "",
            ]
        )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/worksheets/sheet4.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        '<sheet name="Summary" sheetId="1" r:id="rId1"/>'
        '<sheet name="Monthly Report" sheetId="2" r:id="rId2"/>'
        '<sheet name="Transactions" sheetId="3" r:id="rId3"/>'
        '<sheet name="All 365 Days" sheetId="4" r:id="rId4"/>'
        "</sheets></workbook>"
    )
    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>'
        '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet4.xml"/>'
        '<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        "</Relationships>"
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="2">'
        '<font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        "</fonts>"
        '<fills count="3">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF0F5132"/></patternFill></fill>'
        "</fills>"
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="2">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
        "</cellXfs>"
        "</styleSheet>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        zf.writestr("xl/styles.xml", styles_xml)
        zf.writestr("xl/worksheets/sheet1.xml", _sheet_xml(summary_rows, [28, 36]))
        zf.writestr("xl/worksheets/sheet2.xml", _sheet_xml(monthly_rows, [14, 12, 16, 14, 12, 13, 13, 15, 15, 14]))
        zf.writestr("xl/worksheets/sheet3.xml", _sheet_xml(tx_rows, [8, 8, 16, 14, 15, 24]))
        zf.writestr("xl/worksheets/sheet4.xml", _sheet_xml(day_rows, [8, 16, 14, 12, 14, 18, 24]))
    return buf.getvalue()
