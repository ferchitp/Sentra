"""Render the five vector figures and PDF from the sanitized export and Markdown."""

import argparse
from html import escape
import json
from pathlib import Path
import re

from reportlab.graphics import renderSVG
from reportlab.graphics.shapes import Circle, Drawing, Line, Polygon, Rect, String
from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


REPORT = Path(__file__).resolve().parent
WIDTH = 492
NAVY = HexColor("#101344")
BLUE = HexColor("#23588A")
TEAL = HexColor("#007970")
INK = HexColor("#1B2C45")
MUTED = HexColor("#435772")
LINE = HexColor("#D5DEE9")
ICE = HexColor("#F4F7FB")
PALE_TEAL = HexColor("#E2F3EF")
ENGINE = {"bandit": BLUE, "llm": TEAL, "hybrid": NAVY, "hybrid_reconstructed": NAVY}
NAMES = {"bandit": "Bandit", "llm": "LLM", "hybrid": "Hybrid", "hybrid_reconstructed": "Hybrid"}


def label(drawing, x, y, text, *, size=10, color=INK, bold=False, anchor="start"):
    drawing.add(String(x, y, str(text), fontName="Helvetica-Bold" if bold else "Helvetica",
                       fontSize=size, fillColor=color, textAnchor=anchor))


def arrow(drawing, x1, y1, x2, y2):
    drawing.add(Line(x1, y1, x2, y2, strokeColor=MUTED, strokeWidth=1.3))
    if x1 == x2:
        points = [x2, y2, x2 - 3, y2 + 5, x2 + 3, y2 + 5]
    else:
        step = 5 if x2 > x1 else -5
        points = [x2, y2, x2 - step, y2 + 3, x2 - step, y2 - 3]
    drawing.add(Polygon(points, fillColor=MUTED, strokeColor=None))


def box(drawing, x, y, width, title, detail, *, fill=ICE):
    drawing.add(Rect(x, y, width, 39, rx=5, ry=5, fillColor=fill, strokeColor=LINE))
    label(drawing, x + width / 2, y + 24, title, bold=True, anchor="middle")
    label(drawing, x + width / 2, y + 10, detail, size=8.5, color=MUTED, anchor="middle")


def architecture(_results):
    d = Drawing(WIDTH, 245)
    box(d, 153, 197, 186, "Pinned Python input", "Exact bytes verified against manifest")
    d.add(Line(246, 197, 246, 187, strokeColor=MUTED))
    d.add(Line(125, 187, 367, 187, strokeColor=MUTED))
    for x in (125, 367):
        arrow(d, x, 187, x, 176)
    box(d, 30, 137, 190, "Bandit capture", "Local AST rules · one scan")
    box(d, 272, 137, 190, "LLM capture", "Structured review · one request", fill=PALE_TEAL)
    label(d, 8, 95, "Original findings", bold=True, color=NAVY, size=9)
    label(d, 8, 81, "Outcomes and timings", color=MUTED, size=8.5)
    label(d, 484, 95, "LLM safeguards", bold=True, color=NAVY, size=9, anchor="end")
    label(d, 484, 81, "Evidence and budget checks", color=MUTED, size=8.5, anchor="end")
    for x in (125, 367):
        d.add(Line(x, 137, x, 126, strokeColor=MUTED))
    d.add(Line(125, 126, 367, 126, strokeColor=MUTED))
    arrow(d, 246, 126, 246, 117)
    box(d, 153, 78, 186, "Local Hybrid matching", "Preserve both original captures")
    arrow(d, 246, 78, 246, 61)
    box(d, 153, 22, 186, "Scoped scoring by authority", "Bandit · LLM · reconstructed Hybrid")
    label(d, 8, 44, "Frozen labels", bold=True)
    label(d, 8, 30, "Scoring input only", color=MUTED, size=8.5)
    arrow(d, 93, 42, 151, 42)
    label(d, 484, 8, "No additional model call for matching", size=8.5, color=MUTED, anchor="end")
    return d


def metric_chart(results):
    d = Drawing(WIDTH, 219)
    left, right, base, height = 44, 484, 41, 133
    for i in range(6):
        y = base + height * i / 5
        d.add(Line(left, y, right, y, strokeColor=LINE, strokeWidth=0.6))
        label(d, left - 7, y - 3, f"{i / 5:.1f}", size=8, anchor="end", color=MUTED)
    scores = results["strata"]["benchmark_defined"]["modes"]
    for i, metric in enumerate(("precision", "recall", "f1")):
        center = 108 + i * 151
        for j, mode in enumerate(("bandit", "llm", "hybrid")):
            val = scores[mode]["scoring"]["exact"][metric]
            x = center + (j - 1) * 35
            d.add(Rect(x - 13, base, 26, height * val, strokeColor=None, fillColor=ENGINE[mode]))
            label(d, x, base + height * val + 5, f"{val:.3f}", size=8, anchor="middle")
        label(d, center, 20, "F1" if metric == "f1" else metric.title(), bold=True, anchor="middle")
    for i, mode in enumerate(("bandit", "llm", "hybrid")):
        x = 183 + i * 94
        d.add(Rect(x, 196, 10, 10, fillColor=ENGINE[mode], strokeColor=None))
        label(d, x + 15, 197, NAMES[mode], size=9)
    return d


def detection_matrix(results):
    d = Drawing(WIDTH, 236)
    columns = (305, 377, 449)
    for x, mode in zip(columns, ("bandit", "llm", "hybrid"), strict=True):
        label(d, x, 216, NAMES[mode], anchor="middle", bold=True)
    y = 196
    for authority, group in (("benchmark_defined", "OWASP benchmark"), ("independently_verified_real_world", "OAuthLib advisory pair")):
        d.add(Rect(0, y - 5, WIDTH, 16, fillColor=ICE, strokeColor=None))
        label(d, 6, y, group, bold=True, color=NAVY)
        y -= 19
        for case in results["cases"]:
            if case["label_authority"] != authority:
                continue
            for finding in case["ground_truth_occurrences"]:
                spans = ", ".join(str(lo) if lo == hi else f"{lo}–{hi}" for lo, hi in finding["spans"])
                label(d, 6, y, f'{case["case_id"]}   {finding["cwe"]}   line {spans}', size=9)
                for x, mode in zip(columns, ("bandit", "llm", "hybrid"), strict=True):
                    hit = finding["exact"][mode]
                    d.add(Rect(x - 26, y - 4, 52, 15, rx=3, ry=3, strokeColor=LINE,
                               fillColor=PALE_TEAL if hit else white))
                    label(d, x, y, "HIT" if hit else "MISS", size=8.5, color=TEAL if hit else MUTED,
                          anchor="middle", bold=hit)
                y -= 20
        y -= 7
    return d


def latency_plot(results):
    d = Drawing(WIDTH, 351)
    left, right, base, scale = 137, 478, 35, 126
    for i in range(6):
        n = i / 2
        x = left + n * scale
        d.add(Line(x, base, x, 310, strokeColor=LINE, strokeWidth=0.6))
        label(d, x, 20, f"{n:.1f}", anchor="middle", size=8.5, color=MUTED)
    label(d, (left + right) / 2, 6, "Seconds per case", anchor="middle", size=8.5)
    d.add(Circle(147, 334, 3.5, fillColor=BLUE, strokeColor=None))
    d.add(Rect(252, 331, 6.4, 6.4, fillColor=TEAL, strokeColor=None))
    d.add(Polygon([351, 338, 355, 334, 351, 330, 347, 334], fillColor=white, strokeColor=NAVY))
    label(d, 155, 331, "Bandit measured", color=BLUE, size=9)
    label(d, 262, 331, "LLM measured", color=TEAL, size=9)
    label(d, 360, 331, "Hybrid reconstructed", color=NAVY, size=9)
    y = 306
    for authority, group in (("benchmark_defined", "OWASP benchmark"), ("independently_verified_real_world", "OAuthLib advisory pair")):
        label(d, 4, y, group, bold=True, color=NAVY)
        y -= 20
        for case in results["cases"]:
            if case["label_authority"] != authority:
                continue
            label(d, 4, y - 3, case["case_id"], size=9)
            latency = case["latency_seconds"]
            bx, lx, hx = [left + latency[mode] * scale for mode in ("bandit", "llm", "hybrid_reconstructed")]
            d.add(Line(bx, y, hx, y, strokeColor=LINE))
            d.add(Circle(bx, y, 3.5, fillColor=BLUE, strokeColor=None))
            d.add(Rect(lx - 3.2, y - 3.2, 6.4, 6.4, fillColor=TEAL, strokeColor=None))
            d.add(Polygon([hx, y + 4.1, hx + 4.1, y, hx, y - 4.1, hx - 4.1, y],
                          fillColor=white, strokeColor=NAVY, strokeWidth=1.2))
            y -= 17
        y -= 12
    return d


def cost_chart(results):
    d = Drawing(WIDTH, 157)
    left, scale = 145, 1180
    costs = results["api_cost_nanodollars"]
    for i, (title, key, color) in enumerate((
        ("Usage-based cost", "reported", TEAL), ("Estimated reservation", "reservation", BLUE),
        ("Planning ceiling", "planning_ceiling", NAVY),
    )):
        value = costs[key] / 1_000_000_000
        y = 126 - 36 * i
        label(d, 0, y + 4, title, bold=True, size=9)
        d.add(Rect(left, y, scale * value, 14, fillColor=color if i != 2 else white, strokeColor=color))
        end = left + scale * value
        label(d, min(end + 8, WIDTH - 1), y + 3, f"${value:.8f}" if i < 2 else f"${value:.2f}",
              size=9, anchor="start")
    for step in range(6):
        x = left + scale * step * 0.05
        d.add(Line(x, 38, x, 34, strokeColor=MUTED, strokeWidth=0.6))
        label(d, x, 21, f"${step * 0.05:.2f}", size=8.5, anchor="middle", color=MUTED)
    d.add(Line(left, 38, left + scale * 0.25, 38, strokeColor=MUTED, strokeWidth=0.6))
    label(d, 292, 5, "US dollars", size=8.5, anchor="middle")
    return d


FIGURES = {
    "01-architecture.svg": architecture,
    "02-owasp-metrics.svg": metric_chart,
    "03-detection-matrix.svg": detection_matrix,
    "04-latency.svg": latency_plot,
    "05-cost.svg": cost_chart,
}
SVG_METADATA = {
    "01-architecture.svg": ("Sentra pilot architecture", "Bandit and the LLM each capture one output. Hybrid is computed locally. Labels enter scoring only."),
    "02-owasp-metrics.svg": ("OWASP precision, recall, and F1", "Grouped bars compare Bandit, LLM and Hybrid using the frozen scope."),
    "03-detection-matrix.svg": ("Detection by labeled occurrence", "Five OWASP and two OAuthLib occurrences, marked hit or miss by mode."),
    "04-latency.svg": ("Per-case analysis latency", "Bandit and LLM timings are measured. Open diamonds mark reconstructed Hybrid latency."),
    "05-cost.svg": ("API cost and planning envelope", "Three bars show usage-based cost, estimated reservation and approved planning ceiling."),
}
GITHUB = "https://github.com/ferchitp/Sentra/blob/main/"


def link(match):
    text, target = match.groups()
    if not target.startswith("https://"):
        target = GITHUB + (REPORT / target).resolve().relative_to(REPORT.parents[1]).as_posix()
    return f'<a href="{target}" color="#23588A">{text}</a>'


def markup(text):
    text = escape(text, quote=False)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", link, text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"\*([^*]+)\*", r"<i>\1</i>", text)
    return re.sub(r"`([^`]+)`", r'<font name="Courier" size="9">\1</font>', text)


def render_pdf(markdown, drawings, destination):
    body = ParagraphStyle("body", fontName="Helvetica", fontSize=10.2, leading=13.2,
                          textColor=INK, spaceAfter=7, splitLongWords=True)
    heading = ParagraphStyle("section", parent=body, fontName="Helvetica-Bold", fontSize=15,
                             leading=19, spaceBefore=13, spaceAfter=8, keepWithNext=True, textColor=NAVY)
    title = ParagraphStyle("title", parent=heading, fontSize=25, leading=28.5, spaceAfter=13)
    byline = ParagraphStyle("byline", parent=body, leading=12.2, spaceAfter=7, keepWithNext=True)
    subsection = ParagraphStyle("subsection", parent=heading, fontSize=11.5, leading=14,
                                spaceBefore=7, spaceAfter=5)
    caption = ParagraphStyle("caption", parent=body, fontSize=9, leading=12, textColor=MUTED)
    reference = ParagraphStyle("reference", parent=body, fontSize=9.4, leading=12.3,
                               leftIndent=17, firstLineIndent=-17, allowWidows=0, allowOrphans=0)
    table_title = ParagraphStyle("table_title", parent=caption, keepWithNext=True, spaceBefore=7)
    header = ParagraphStyle("header", parent=body, fontName="Helvetica-Bold", fontSize=8.2,
                            leading=10.5, textColor=white, alignment=TA_CENTER)
    cell = ParagraphStyle("cell", parent=body, fontSize=8.7, leading=11.5, alignment=TA_CENTER)
    left_cell = ParagraphStyle("left_cell", parent=cell, alignment=TA_LEFT)

    story = []
    lines = iter(markdown.splitlines())
    for line in lines:
        if not line:
            continue
        if line.startswith("# "):
            report_title = line[2:]
            story.append(Paragraph(markup(report_title), title))
            next(lines)
            affiliation = [next(lines).strip() for _ in range(4)]
            story.append(Paragraph("<br/>".join(map(markup, affiliation)), byline))
        elif line.startswith("## "):
            story.append(Paragraph(markup(line[3:]), heading))
        elif line.startswith("### "):
            story.append(Paragraph(markup(line[4:]), subsection))
        elif line.startswith("!["):
            path = re.search(r"\(figures/([^)]+)\)", line).group(1)
            figure_caption = next(line for line in lines if line)
            story.append(KeepTogether([drawings[path], Paragraph(markup(figure_caption), caption)]))
        elif line.startswith("|"):
            data = [line.strip("|").split("|")]
            next(lines)  # Markdown column alignment
            for row in lines:
                if not row.startswith("|"):
                    break
                data.append(row.strip("|").split("|"))
            columns = len(data[0])
            weights = {
                2: (0.22, 0.78), 4: (0.22, 0.24, 0.24, 0.30), 6: (0.21, 0.09, 0.28, 0.12, 0.15, 0.15),
                9: (0.13, 0.065, 0.065, 0.065, 0.15, 0.12, 0.12, 0.14, 0.145),
            }[columns]
            cells = [
                [Paragraph(markup(text.strip()), header if i == 0 else left_cell if columns == 2 or j == 0 else cell)
                 for j, text in enumerate(row)]
                for i, row in enumerate(data)
            ]
            table = Table(cells, colWidths=[WIDTH * w / sum(weights) for w in weights],
                          repeatRows=1, hAlign="LEFT")
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [ICE, white]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LINEBELOW", (0, 1), (-1, -1), 0.3, LINE),
            ]))
            story.extend((table, Spacer(1, 7)))
        elif re.match(r"^\[\d+\] ", line):
            story.append(Paragraph(markup(line), reference))
        else:
            story.append(Paragraph(markup(line), table_title if line.startswith("**Table ") else body))

    def page(canvas, doc):
        canvas.setStrokeColor(LINE)
        canvas.line(60, 748, 552, 748)
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawString(60, 756, "SENTRA  /  EXPLORATORY PYTHON SECURITY STUDY")
        canvas.setFont("Helvetica", 8)
        canvas.drawString(60, 34, "Cinthia Terceros Perez  ·  November 2026")
        canvas.drawRightString(552, 34, f"{doc.page}")

    doc = SimpleDocTemplate(str(destination), pagesize=letter, rightMargin=54, leftMargin=54,
                            topMargin=48, bottomMargin=46, title=report_title, author="Cinthia Terceros Perez",
                            subject="Independent undergraduate research on hybrid Python vulnerability detection",
                            keywords="Python security, static analysis, large language models, CWE, hybrid detection, reproducibility")
    doc.build(story, onFirstPage=page, onLaterPages=page)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=REPORT / "pilot_results.json")
    parser.add_argument("--output-dir", type=Path, default=REPORT)
    args = parser.parse_args()
    figures = args.output_dir / "figures"
    figures.mkdir(parents=True, exist_ok=True)
    results = json.loads(args.results.read_bytes())
    drawings = {name: plot(results) for name, plot in FIGURES.items()}
    for name, drawing in drawings.items():
        title, description = SVG_METADATA[name]
        svg = renderSVG.drawToString(drawing).replace("<title>...</title>", f"<title>{escape(title)}</title>")
        svg = svg.replace("<desc>...</desc>", f"<desc>{escape(description)}</desc>")
        (figures / name).write_text(svg, encoding="utf-8")
    render_pdf((REPORT / "README.md").read_text(), drawings, args.output_dir / "sentra-research-report.pdf")


if __name__ == "__main__":
    main()
