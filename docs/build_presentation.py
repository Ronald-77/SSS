from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "SentinelFlow_SOC_Workflow_Presentation.pptx"
SCREENSHOT = ROOT / "role-queue-check.png"
LOGO = ROOT / "docs" / "uitlogo.png"

NAVY = "0B1830"
NAVY_2 = "122442"
BLUE = "397BF2"
BLUE_SOFT = "EAF2FF"
TEAL = "1EB99A"
TEAL_SOFT = "E4F8F3"
RED = "E95752"
RED_SOFT = "FDECEB"
AMBER = "E5A33B"
AMBER_SOFT = "FFF4DE"
PURPLE = "8855D9"
PURPLE_SOFT = "F1EAFE"
INK = "14223A"
MUTED = "60708A"
LINE = "DCE5F2"
PALE = "F5F8FD"
WHITE = "FFFFFF"


def rgb(value):
    return RGBColor.from_string(value)


prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]


def set_bg(slide, color=PALE):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = rgb(color)


def text(slide, value, x, y, w, h, size=18, color=INK, bold=False,
         font="Aptos", align=PP_ALIGN.LEFT, valign=MSO_ANCHOR.TOP,
         margin=0.04, rotation=0):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    box.rotation = rotation
    frame = box.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.margin_left = frame.margin_right = Inches(margin)
    frame.margin_top = frame.margin_bottom = Inches(margin)
    frame.vertical_anchor = valign
    paragraph = frame.paragraphs[0]
    paragraph.text = value
    paragraph.alignment = align
    paragraph.font.name = font
    paragraph.font.size = Pt(size)
    paragraph.font.bold = bold
    paragraph.font.color.rgb = rgb(color)
    return box


def box(slide, x, y, w, h, fill=WHITE, line=LINE, radius=True,
        value=None, size=16, color=INK, bold=False, align=PP_ALIGN.CENTER):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(shape_type, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = rgb(fill)
    shape.line.color.rgb = rgb(line)
    shape.line.width = Pt(1)
    if value is not None:
        frame = shape.text_frame
        frame.clear()
        frame.word_wrap = True
        frame.margin_left = frame.margin_right = Inches(0.10)
        frame.margin_top = frame.margin_bottom = Inches(0.06)
        frame.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = frame.paragraphs[0]
        p.text = value
        p.alignment = align
        p.font.name = "Aptos"
        p.font.size = Pt(size)
        p.font.bold = bold
        p.font.color.rgb = rgb(color)
    return shape


def line(slide, x1, y1, x2, y2, color=LINE, width=1.5):
    shp = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x1), Inches(y1), Inches(x2-x1), Inches(y2-y1))
    shp.fill.solid()
    shp.fill.fore_color.rgb = rgb(color)
    shp.line.fill.background()
    return shp


def arrow(slide, x, y, w=0.35, h=0.24, color=BLUE):
    shp = slide.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = rgb(color)
    shp.line.fill.background()
    return shp


def chip(slide, value, x, y, w, fill=BLUE_SOFT, color=BLUE):
    return box(slide, x, y, w, 0.34, fill=fill, line=fill, value=value,
               size=9, color=color, bold=True)


def icon_tile(slide, label, x, y, fill=BLUE_SOFT, color=BLUE, size=13):
    return box(slide, x, y, 0.52, 0.52, fill=fill, line=fill, value=label,
               size=size, color=color, bold=True)


def add_logo(slide, x, y, width):
    if LOGO.exists():
        return slide.shapes.add_picture(str(LOGO), Inches(x), Inches(y), width=Inches(width))
    return box(slide, x, y, width, width, fill=BLUE, line=BLUE, value="SF",
               size=12, color=WHITE, bold=True)


def header(slide, kicker, title_value, subtitle=None, dark=False):
    title_color = WHITE if dark else INK
    muted_color = "AFC2DE" if dark else MUTED
    text(slide, kicker.upper(), 0.65, 0.36, 5.5, 0.24, 10, BLUE if not dark else "65A0FF", True, font="Aptos Display")
    text(slide, title_value, 0.65, 0.68, 11.8, 0.55, 27, title_color, True, font="Aptos Display")
    if subtitle:
        text(slide, subtitle, 0.65, 1.22, 11.7, 0.42, 12, muted_color)
    add_logo(slide, 12.02, 0.30, 0.68)


def footer(slide, number, dark=False):
    color = "8497B3" if dark else "8390A5"
    text(slide, "SENTINELFLOW  /  SOC WORKFLOW", 0.65, 7.12, 4.5, 0.18, 7.5, color, True)
    text(slide, f"{number:02d}", 12.2, 7.08, 0.45, 0.22, 8, color, True, align=PP_ALIGN.RIGHT)


def bullet_list(slide, items, x, y, w, h, size=15, color=INK, accent=BLUE, gap=0.44):
    for index, item in enumerate(items):
        yy = y + index * gap
        box(slide, x, yy + 0.07, 0.12, 0.12, fill=accent, line=accent, radius=True)
        text(slide, item, x + 0.25, yy, w - 0.25, gap, size, color)


def section_card(slide, x, y, w, h, title_value, body, accent=BLUE, icon="01"):
    box(slide, x, y, w, h, fill=WHITE, line=LINE)
    icon_tile(slide, icon, x + 0.22, y + 0.22, fill=BLUE_SOFT if accent == BLUE else TEAL_SOFT, color=accent)
    text(slide, title_value, x + 0.86, y + 0.22, w - 1.05, 0.30, 15, INK, True)
    text(slide, body, x + 0.22, y + 0.86, w - 0.44, h - 1.03, 11, MUTED)


# Slide 1: Title
slide = prs.slides.add_slide(BLANK)
set_bg(slide, NAVY)
add_logo(slide, 0.65, 0.53, 0.82)
text(slide, "PROJECT TITLE", 1.58, 0.69, 4.0, 0.32, 12, "B9CBE4", True)
text(slide, "SentinelFlow\nEnterprise SOC & SOAR Workflow", 0.72, 1.52, 7.8, 1.62, 30, WHITE, True, font="Aptos Display")
text(slide, "Dynamic log ingestion · MITRE ATT&CK mapping\nAutomated containment · role-based investigation", 0.74, 3.14, 7.65, 0.78, 14, "B7C7DD")
chip(slide, "DYNAMIC API LOGS", 0.74, 4.15, 1.78, fill="183661", color="73A8FF")
chip(slide, "AUTOMATED SOAR", 2.68, 4.15, 1.72, fill="123E40", color="58D7BD")
chip(slide, "L1 · L2 · MANAGER", 4.56, 4.15, 1.85, fill="382B53", color="C6A8FF")
box(slide, 9.10, 1.20, 3.45, 4.85, fill=NAVY_2, line="274366")
text(slide, "ONE-CLICK DEMO", 9.48, 1.62, 2.7, 0.30, 10, "75A7F8", True)
text(slide, "24+", 9.46, 2.15, 2.7, 0.68, 38, WHITE, True)
text(slide, "different events per click", 9.48, 2.78, 2.55, 0.35, 12, "B8C9E0")
line(slide, 9.48, 3.48, 12.05, 3.50, "335074", 0.02)
text(slide, "Detect", 9.48, 3.83, 1.0, 0.28, 12, WHITE, True)
text(slide, "→", 10.40, 3.81, 0.35, 0.3, 14, "65A0FF", True, align=PP_ALIGN.CENTER)
text(slide, "Contain", 10.82, 3.83, 1.1, 0.28, 12, WHITE, True)
text(slide, "→", 11.83, 3.81, 0.35, 0.3, 14, "65A0FF", True, align=PP_ALIGN.CENTER)
text(slide, "Review", 9.48, 4.52, 1.0, 0.28, 12, WHITE, True)
text(slide, "→", 10.40, 4.50, 0.35, 0.3, 14, "65A0FF", True, align=PP_ALIGN.CENTER)
text(slide, "Decide", 10.82, 4.52, 1.1, 0.28, 12, WHITE, True)
text(slide, "→ Audit", 11.69, 4.50, 0.72, 0.3, 11, "65A0FF", True, align=PP_ALIGN.CENTER)
text(slide, "Presented by Group IV", 0.74, 6.32, 5.0, 0.30, 13, "AFC2DE", True)
footer(slide, 1, dark=True)


# Slide 2: Group members
slide = prs.slides.add_slide(BLANK)
set_bg(slide, WHITE)
header(slide, "Project team", "Group IV Members", "Replace the editable placeholders below with each member's name and student ID.")
member_positions = [(0.72, 2.08), (4.78, 2.08), (8.84, 2.08)]
for index, (xx, yy) in enumerate(member_positions, start=1):
    box(slide, xx, yy, 3.76, 2.62, fill=PALE, line=LINE)
    icon_tile(slide, f"{index:02d}", xx + 0.24, yy + 0.30, fill=BLUE_SOFT, color=BLUE, size=10)
    text(slide, f"Member {index}", xx + 0.94, yy + 0.30, 2.42, 0.28, 15, INK, True)
    text(slide, "GROUP IV", xx + 0.94, yy + 0.70, 2.42, 0.20, 9, BLUE, True)
    text(slide, "Name", xx + 0.28, yy + 1.28, 0.78, 0.22, 9, MUTED, True)
    text(slide, "________________________", xx + 1.10, yy + 1.27, 2.20, 0.24, 11, INK)
    text(slide, "Student ID", xx + 0.28, yy + 1.82, 0.82, 0.22, 9, MUTED, True)
    text(slide, "________________________", xx + 1.10, yy + 1.81, 2.20, 0.24, 11, INK)
box(slide, 3.80, 5.28, 5.72, 0.72, fill=NAVY, line=NAVY, value="GROUP IV  ·  SENTINELFLOW PROJECT TEAM", size=11, color=WHITE, bold=True)
footer(slide, 2)


# Slide 3: Introduction
slide = prs.slides.add_slide(BLANK)
set_bg(slide)
header(slide, "Introduction", "What is this project?", "SentinelFlow demonstrates how a modern Security Operations Center detects and responds to threats.")
section_card(slide, 0.72, 1.90, 3.76, 2.42, "SOC", "A Security Operations Center continuously monitors security telemetry, investigates alerts, and coordinates incident response.", BLUE, "01")
section_card(slide, 4.78, 1.90, 3.76, 2.42, "SOAR", "Security Orchestration, Automation and Response turns repeatable investigation and containment steps into controlled playbooks.", TEAL, "02")
section_card(slide, 8.84, 1.90, 3.76, 2.42, "SentinelFlow", "This project combines dynamic logs, detection rules, MITRE mapping, role queues, simulated containment, and audit history.", PURPLE, "03")
box(slide, 0.72, 4.78, 11.88, 1.48, fill=NAVY, line=NAVY)
text(slide, "PROJECT IDEA", 1.02, 5.06, 1.28, 0.22, 9, "74A8FF", True)
text(slide, "Collect → Detect → Score → Contain → Review → Decide → Audit", 1.02, 5.45, 10.86, 0.38, 20, WHITE, True, font="Aptos Display", align=PP_ALIGN.CENTER)
footer(slide, 3)


# Slide 4: Goals
slide = prs.slides.add_slide(BLANK)
set_bg(slide)
header(slide, "Project purpose", "What problem does SentinelFlow solve?", "A compact SOC demonstration that connects telemetry, decisions, people, and response.")
section_card(slide, 0.65, 1.90, 3.78, 2.08, "Too many raw logs", "Security logs arrive from many systems and are difficult to review one by one.", RED, "01")
section_card(slide, 4.77, 1.90, 3.78, 2.08, "Slow manual decisions", "Analysts need consistent scoring, evidence, escalation, and repeatable response steps.", AMBER, "02")
section_card(slide, 8.89, 1.90, 3.78, 2.08, "Disconnected response", "Detection is useful only when the correct role can contain, approve, release, and audit.", TEAL, "03")
box(slide, 0.65, 4.40, 12.02, 1.82, fill=NAVY, line=NAVY)
text(slide, "PROJECT OUTCOME", 0.98, 4.72, 2.1, 0.25, 10, "74A8FF", True)
text(slide, "Turn dynamic JSON telemetry into risk-scored incidents, map them to MITRE ATT&CK, apply simulated containment, and route each case to the correct SOC role.", 0.98, 5.12, 10.95, 0.62, 19, WHITE, True)
footer(slide, 4)


# Slide 3: Architecture
slide = prs.slides.add_slide(BLANK)
set_bg(slide)
header(slide, "System design", "High-level architecture", "FastAPI, SQLite, browser UI, external intelligence, and simulated response adapters.")
layers = [
    ("DATA SOURCES", "Firewall  ·  VPN  ·  EDR  ·  IAM  ·  DNS  ·  Proxy  ·  Cloud", BLUE, BLUE_SOFT),
    ("INGESTION", "REST event API  ·  Batch API  ·  Pull connectors  ·  Dynamic demo generator", TEAL, TEAL_SOFT),
    ("ANALYTICS", "Normalization  ·  Rules  ·  Correlation  ·  Risk score  ·  MITRE mapping", PURPLE, PURPLE_SOFT),
    ("CASE + SOAR", "Incidents  ·  Auto-written playbooks  ·  Blocklist  ·  Quarantine  ·  Audit", RED, RED_SOFT),
    ("SOC CONSOLE", "Overview  ·  Event stream  ·  Role queues  ·  Notifications  ·  Response state", AMBER, AMBER_SOFT),
]
for idx, (name, body, accent, soft) in enumerate(layers):
    yy = 1.76 + idx * 0.95
    box(slide, 0.84, yy, 11.65, 0.70, fill=WHITE, line=LINE)
    box(slide, 0.84, yy, 2.00, 0.70, fill=soft, line=soft, value=name, size=11, color=accent, bold=True)
    text(slide, body, 3.15, yy + 0.17, 8.85, 0.32, 13, INK)
    if idx < len(layers) - 1:
        text(slide, "↓", 6.38, yy + 0.69, 0.55, 0.28, 13, BLUE, True, align=PP_ALIGN.CENTER)
text(slide, "External intelligence", 10.28, 0.92, 1.72, 0.24, 9, MUTED, True, align=PP_ALIGN.CENTER)
chip(slide, "MITRE STIX", 10.18, 1.22, 1.06, fill=BLUE_SOFT, color=BLUE)
chip(slide, "AbuseIPDB", 11.36, 1.22, 1.10, fill=TEAL_SOFT, color=TEAL)
footer(slide, 5)


# Slide 4: End-to-end workflow
slide = prs.slides.add_slide(BLANK)
set_bg(slide, WHITE)
header(slide, "Core workflow", "From log to SOC decision", "Every event follows the same observable and auditable pipeline.")
steps = [
    ("1", "Fetch logs", "24+ varied events", BLUE, BLUE_SOFT),
    ("2", "Normalize", "Validate JSON", TEAL, TEAL_SOFT),
    ("3", "Detect", "Rules + correlation", PURPLE, PURPLE_SOFT),
    ("4", "Enrich", "MITRE + reputation", AMBER, AMBER_SOFT),
    ("5", "Score", "Risk + confidence", RED, RED_SOFT),
]
for idx, (num, name, desc, accent, soft) in enumerate(steps):
    xx = 0.62 + idx * 2.54
    box(slide, xx, 1.83, 2.12, 1.18, fill=WHITE, line=LINE)
    icon_tile(slide, num, xx + 0.16, 2.03, fill=soft, color=accent, size=12)
    text(slide, name, xx + 0.82, 1.98, 1.13, 0.25, 13, INK, True)
    text(slide, desc, xx + 0.82, 2.35, 1.15, 0.34, 9.5, MUTED)
    if idx < 4:
        arrow(slide, xx + 2.17, 2.30, 0.30, 0.20, BLUE)
text(slide, "DECISION", 5.55, 3.44, 2.2, 0.24, 9, MUTED, True, align=PP_ALIGN.CENTER)
diamond = slide.shapes.add_shape(MSO_SHAPE.DIAMOND, Inches(5.64), Inches(3.78), Inches(2.05), Inches(1.24))
diamond.fill.solid(); diamond.fill.fore_color.rgb = rgb(NAVY); diamond.line.color.rgb = rgb(NAVY)
text(slide, "Threat level?", 6.00, 4.16, 1.32, 0.28, 13, WHITE, True, align=PP_ALIGN.CENTER)
text(slide, "↙", 4.72, 4.58, 0.4, 0.35, 17, TEAL, True, align=PP_ALIGN.CENTER)
text(slide, "↓", 6.38, 5.08, 0.55, 0.28, 15, RED, True, align=PP_ALIGN.CENTER)
text(slide, "↘", 8.25, 4.58, 0.4, 0.35, 17, RED, True, align=PP_ALIGN.CENTER)
box(slide, 0.92, 5.27, 3.20, 0.98, fill=TEAL_SOFT, line="B9E9DC")
text(slide, "NORMAL", 1.18, 5.48, 0.78, 0.24, 10, TEAL, True)
text(slide, "Pass and retain telemetry", 1.18, 5.82, 2.52, 0.24, 11, INK)
box(slide, 5.10, 5.55, 3.20, 0.98, fill=AMBER_SOFT, line="F0D59F")
text(slide, "SUSPICIOUS / MALICIOUS", 5.36, 5.73, 2.42, 0.24, 9.5, AMBER, True)
text(slide, "Contain → L2 review", 5.36, 6.07, 2.50, 0.24, 11, INK)
box(slide, 9.20, 5.27, 3.20, 0.98, fill=RED_SOFT, line="F1BEBB")
text(slide, "CRITICAL", 9.46, 5.48, 0.90, 0.24, 10, RED, True)
text(slide, "Immediate contain → Manager", 9.46, 5.82, 2.50, 0.30, 11, INK)
footer(slide, 6)


# Slide 5: Dynamic logs and connectors
slide = prs.slides.add_slide(BLANK)
set_bg(slide)
header(slide, "Telemetry", "Dynamic—not static", "One click creates a fresh multi-source batch; the next click rotates to another attack scenario.")
box(slide, 0.65, 1.82, 3.15, 4.70, fill=NAVY, line=NAVY)
text(slide, "EVENT SOURCES", 0.98, 2.14, 1.6, 0.25, 10, "73A7FA", True)
sources = [("FW", "Firewall"), ("VP", "VPN"), ("ED", "EDR"), ("ID", "Identity"), ("PX", "Proxy"), ("CL", "Cloud")]
for idx, (abbr, name) in enumerate(sources):
    yy = 2.62 + idx * 0.57
    icon_tile(slide, abbr, 0.98, yy, fill="18385F", color="8AB5F8", size=9)
    text(slide, name, 1.68, yy + 0.12, 1.35, 0.24, 12, WHITE, True)
box(slide, 4.15, 2.12, 4.15, 1.22, fill=WHITE, line=LINE)
chip(slide, "POST", 4.46, 2.43, 0.68, fill=TEAL_SOFT, color=TEAL)
text(slide, "/api/demo/events?count=24", 5.34, 2.42, 2.50, 0.31, 13, INK, True, font="Consolas")
text(slide, "Built-in generator", 4.46, 3.54, 1.60, 0.24, 10, BLUE, True)
bullet_list(slide, ["Unique event IDs and timestamps", "Different users, hosts, and IPs", "Rotating credential / endpoint / network / ransomware scenario", "Normal background traffic mixed with attacks"], 4.46, 3.95, 3.52, 2.25, 11, INK, BLUE, 0.50)
box(slide, 8.70, 1.82, 3.97, 4.70, fill=WHITE, line=LINE)
text(slide, "REAL API CONNECTORS", 9.02, 2.14, 2.15, 0.24, 10, BLUE, True)
text(slide, "Pull JSON logs from an external endpoint.", 9.02, 2.53, 3.17, 0.50, 14, INK, True)
box(slide, 9.02, 3.23, 3.32, 1.15, fill="F7F9FC", line=LINE)
text(slide, '{ "events": [ ... ] }', 9.28, 3.58, 2.80, 0.30, 14, MUTED, False, font="Consolas")
text(slide, "Use connectors for firewall, EDR, VPN, or cloud APIs that return normalized event arrays.", 9.02, 4.70, 3.10, 0.82, 11, MUTED)
chip(slide, "MAX 1,000 / SYNC", 9.02, 5.72, 1.62, fill=AMBER_SOFT, color=AMBER)
footer(slide, 7)


# Slide 6: Detection and MITRE
slide = prs.slides.add_slide(BLANK)
set_bg(slide, WHITE)
header(slide, "Detection engineering", "How detection and MITRE ATT&CK work", "The detection engine decides whether behavior is risky; MITRE supplies the technique vocabulary and knowledge.")
box(slide, 0.65, 1.76, 12.02, 0.72, fill=BLUE_SOFT, line="C9DCF9")
text(slide, "IMPORTANT", 0.94, 1.99, 1.00, 0.20, 9, BLUE, True)
text(slide, "MITRE does not mark an event malicious. SentinelFlow detects and scores the behavior, then maps it to ATT&CK.", 2.05, 1.94, 9.95, 0.32, 13, INK, True)
headers = ["EVENT BEHAVIOR", "DETECTION LOGIC", "MITRE TECHNIQUE"]
xs = [0.78, 4.38, 8.66]
ws = [3.40, 4.08, 3.68]
for x, w, label in zip(xs, ws, headers):
    box(slide, x, 2.82, w, 0.52, fill=NAVY, line=NAVY, value=label, size=9, color=WHITE, bold=True)
rows_data = [
    ("Repeated login failures", "5+ failures inside 10 minutes", "T1110  Brute Force"),
    ("Success after failures", "Correlate login sequence", "T1078  Valid Accounts"),
    ("Encoded PowerShell", "Command-line pattern match", "T1059.001  PowerShell"),
    ("Large outbound transfer", "50 MB or more", "T1048  Exfiltration"),
    ("Mass file encryption", "Ransomware behavior", "T1486  Data Encrypted for Impact"),
]
for idx, values in enumerate(rows_data):
    yy = 3.42 + idx * 0.60
    fill = "F8FAFD" if idx % 2 == 0 else WHITE
    for x, w, value in zip(xs, ws, values):
        box(slide, x, yy, w, 0.50, fill=fill, line=LINE, radius=False, value=value, size=10.5, color=INK, align=PP_ALIGN.LEFT)
chip(slide, "OFFICIAL STIX SYNC", 9.76, 6.55, 1.70, fill=TEAL_SOFT, color=TEAL)
text(slide, "TAXII → GitHub fallback → local cache", 7.27, 6.58, 2.30, 0.22, 9, MUTED, align=PP_ALIGN.RIGHT)
footer(slide, 8)


# Slide 7: Decision matrix
slide = prs.slides.add_slide(BLANK)
set_bg(slide)
header(slide, "Automated response", "Risk classification and routing", "Automation is immediate, but high-impact final decisions remain approval-gated.")
columns = [
    ("NORMAL", "0–39", "Pass", "No incident response", TEAL, TEAL_SOFT),
    ("SUSPICIOUS", "40–69", "Review", "Triage or escalate", AMBER, AMBER_SOFT),
    ("MALICIOUS", "70–89", "Contain", "Block IP / quarantine host → L2", PURPLE, PURPLE_SOFT),
    ("CRITICAL", "90–100", "Contain now", "Temporary containment → Manager", RED, RED_SOFT),
]
for idx, (name, score, action_name, owner, accent, soft) in enumerate(columns):
    xx = 0.62 + idx * 3.10
    box(slide, xx, 1.90, 2.78, 4.33, fill=WHITE, line=LINE)
    box(slide, xx, 1.90, 2.78, 0.68, fill=soft, line=soft, value=name, size=12, color=accent, bold=True)
    text(slide, score, xx + 0.26, 2.91, 2.26, 0.55, 27, INK, True, align=PP_ALIGN.CENTER)
    text(slide, "RISK SCORE", xx + 0.26, 3.48, 2.26, 0.22, 8, MUTED, True, align=PP_ALIGN.CENTER)
    line(slide, xx + 0.30, 3.95, xx + 2.48, 3.97, LINE, 0.02)
    text(slide, action_name, xx + 0.26, 4.24, 2.26, 0.35, 16, accent, True, align=PP_ALIGN.CENTER)
    text(slide, owner, xx + 0.31, 4.88, 2.16, 0.72, 11, MUTED, align=PP_ALIGN.CENTER)
    chip(slide, "SIMULATED", xx + 0.82, 5.66, 1.12, fill=soft, color=accent)
box(slide, 3.62, 6.50, 6.08, 0.42, fill=NAVY, line=NAVY, value="No real firewall, endpoint, or user account is changed", size=10, color=WHITE, bold=True)
footer(slide, 9)


# Slide 8: Roles
slide = prs.slides.add_slide(BLANK)
set_bg(slide, WHITE)
header(slide, "SOC operations", "Role-based queues and authority", "The account switcher changes dashboards, notifications, incidents, playbooks, and permitted actions.")
roles = [
    ("L1", "Maya Chen", "TRIAGE QUEUE", ["New / investigating alerts", "Validate evidence", "Add notes", "Escalate to L2", "No containment approval"], BLUE, BLUE_SOFT),
    ("L2", "Alex Nguyen", "RESPONSE QUEUE", ["High-risk / escalated cases", "Blocked / quarantined cases", "Block, quarantine, disable", "Non-critical verdict", "Escalate critical to Manager"], PURPLE, PURPLE_SOFT),
    ("MANAGER", "Sarah Mitchell", "COMMAND QUEUE", ["Critical incidents", "Manager escalations", "Review business impact", "Approve permanent block", "Pass and release safely"], RED, RED_SOFT),
]
for idx, (role, person, queue, items, accent, soft) in enumerate(roles):
    xx = 0.72 + idx * 4.20
    box(slide, xx, 1.84, 3.78, 4.80, fill=WHITE, line=LINE)
    box(slide, xx, 1.84, 3.78, 1.08, fill=soft, line=soft)
    icon_tile(slide, role if role != "MANAGER" else "M", xx + 0.24, 2.11, fill=WHITE, color=accent, size=10)
    text(slide, person, xx + 0.92, 2.06, 2.45, 0.30, 15, INK, True)
    text(slide, queue, xx + 0.92, 2.42, 2.45, 0.20, 8.5, accent, True)
    bullet_list(slide, items, xx + 0.28, 3.33, 3.20, 2.68, 11, INK, accent, 0.52)
    chip(slide, role, xx + 1.25, 6.10, 1.28, fill=soft, color=accent)
footer(slide, 10)


# Slide 9: Auto-written playbook
slide = prs.slides.add_slide(BLANK)
set_bg(slide)
header(slide, "SOAR automation", "Incident-specific playbooks are written automatically", "Each incident receives a reproducible response workflow with an analyst-verdict branch.")
flow = [
    ("START", 0.62, 2.15, 1.20, 0.55, TEAL, TEAL),
    ("Collect evidence", 2.20, 2.02, 1.92, 0.82, BLUE, BLUE_SOFT),
    ("MITRE + risk", 4.50, 2.02, 1.92, 0.82, PURPLE, PURPLE_SOFT),
    ("Temporary contain", 6.80, 2.02, 1.92, 0.82, RED, RED_SOFT),
    ("Analyst verdict", 9.10, 1.93, 1.48, 1.00, NAVY, NAVY),
]
for idx, (label, x, y, w, h, accent, soft) in enumerate(flow):
    if label == "Analyst verdict":
        shp = slide.shapes.add_shape(MSO_SHAPE.DIAMOND, Inches(x), Inches(y), Inches(w), Inches(h))
        shp.fill.solid(); shp.fill.fore_color.rgb = rgb(accent); shp.line.color.rgb = rgb(accent)
        text(slide, label, x + 0.22, y + 0.36, w - 0.44, 0.28, 10.5, WHITE, True, align=PP_ALIGN.CENTER)
    else:
        box(slide, x, y, w, h, fill=soft, line=accent, value=label, size=11, color=WHITE if soft == accent else accent, bold=True)
    if idx < len(flow) - 1:
        arrow(slide, x + w + 0.18, 2.32, 0.30, 0.20, BLUE)
text(slide, "MALICIOUS", 9.02, 3.27, 1.17, 0.22, 8.5, RED, True, align=PP_ALIGN.CENTER)
text(slide, "SAFE", 10.78, 3.27, 0.78, 0.22, 8.5, TEAL, True, align=PP_ALIGN.CENTER)
text(slide, "↙", 9.35, 3.48, 0.4, 0.35, 17, RED, True, align=PP_ALIGN.CENTER)
text(slide, "↘", 10.48, 3.48, 0.4, 0.35, 17, TEAL, True, align=PP_ALIGN.CENTER)
box(slide, 7.82, 4.02, 2.32, 0.86, fill=RED_SOFT, line="F1BEBB", value="Keep permanent block", size=11, color=RED, bold=True)
box(slide, 10.42, 4.02, 2.32, 0.86, fill=TEAL_SOFT, line="B9E9DC", value="Pass and release", size=11, color=TEAL, bold=True)
text(slide, "↘", 9.76, 4.97, 0.45, 0.32, 15, MUTED, True, align=PP_ALIGN.CENTER)
text(slide, "↙", 10.52, 4.97, 0.45, 0.32, 15, MUTED, True, align=PP_ALIGN.CENTER)
box(slide, 8.87, 5.35, 2.78, 0.78, fill=WHITE, line=LINE, value="Report + immutable audit", size=11, color=INK, bold=True)
box(slide, 9.62, 6.36, 1.28, 0.46, fill=NAVY, line=NAVY, value="END", size=10, color=WHITE, bold=True)
text(slide, "Generated from severity, MITRE technique,\navailable entity, and required reviewer.", 0.82, 4.12, 5.80, 0.82, 15, INK, True)
bullet_list(slide, ["Editable flow diagram", "Approval-gated execution", "Every step recorded in audit history"], 0.82, 5.12, 5.55, 1.42, 11, MUTED, BLUE, 0.43)
footer(slide, 11)


# Slide 10: UI and demo
slide = prs.slides.add_slide(BLANK)
set_bg(slide, WHITE)
header(slide, "Live demonstration", "How to present the project", "A short demo proves that the system is dynamic, role-aware, and auditable.")
box(slide, 0.65, 1.78, 4.05, 4.95, fill=NAVY, line=NAVY)
text(slide, "DEMO SEQUENCE", 0.96, 2.10, 1.55, 0.24, 10, "74A8FF", True)
demo_steps = [
    "Open Overview and explain metrics",
    "Fetch & analyze 24 dynamic logs",
    "Open a detected incident and evidence",
    "Switch L1 → L2 → Manager",
    "Approve block or pass and release",
    "Show Playbook, Response state, Audit",
]
for idx, item in enumerate(demo_steps):
    yy = 2.62 + idx * 0.58
    box(slide, 0.96, yy, 0.34, 0.34, fill="193B67", line="31547C", value=str(idx + 1), size=9, color="8BB8FF", bold=True)
    text(slide, item, 1.48, yy + 0.03, 2.78, 0.37, 11, WHITE, idx in {1, 3})
text(slide, "Tip: use Ctrl+F5 before the demo.", 0.96, 6.26, 3.10, 0.24, 9, "94A8C4")
if SCREENSHOT.exists():
    box(slide, 4.98, 1.78, 7.69, 4.95, fill="E8EEF7", line=LINE)
    slide.shapes.add_picture(str(SCREENSHOT), Inches(5.10), Inches(1.92), width=Inches(7.45), height=Inches(4.66))
else:
    box(slide, 4.98, 1.78, 7.69, 4.95, fill=PALE, line=LINE, value="Live SentinelFlow dashboard", size=20, color=MUTED, bold=True)
footer(slide, 12)


# Slide 11: APIs and persistence
slide = prs.slides.add_slide(BLANK)
set_bg(slide)
header(slide, "Implementation", "APIs, storage, and auditability", "The project is small enough to explain, but each component represents a real SOC responsibility.")
api_groups = [
    ("INGEST", ["POST /api/events", "POST /api/events/batch", "POST /api/demo/events"], BLUE),
    ("OPERATE", ["GET /api/incidents", "POST /incidents/{id}/actions", "GET /api/notifications"], PURPLE),
    ("ENRICH", ["POST /api/mitre/sync", "GET /api/threat-intel/{ip}", "POST /api/connectors"], TEAL),
]
for idx, (name, endpoints, accent) in enumerate(api_groups):
    xx = 0.65 + idx * 4.08
    box(slide, xx, 1.85, 3.72, 2.52, fill=WHITE, line=LINE)
    text(slide, name, xx + 0.28, 2.12, 1.05, 0.22, 9, accent, True)
    for row, endpoint in enumerate(endpoints):
        text(slide, endpoint, xx + 0.28, 2.58 + row * 0.46, 3.15, 0.26, 10.5, INK, row == 0, font="Consolas")
text(slide, "SQLite persistence", 0.68, 4.85, 1.80, 0.28, 14, INK, True)
tables = ["events", "incidents", "playbooks", "actions", "blocklist", "quarantines", "audit_log"]
for idx, name in enumerate(tables):
    xx = 2.60 + idx * 1.39
    chip(slide, name.upper(), xx, 4.82, 1.18, fill=BLUE_SOFT if idx < 3 else TEAL_SOFT, color=BLUE if idx < 3 else TEAL)
text(slide, "All evidence, decisions, response actions, actors, and timestamps remain available for investigation and presentation.", 0.68, 5.72, 11.40, 0.54, 16, INK, True)
box(slide, 0.68, 6.42, 11.99, 0.44, fill=NAVY, line=NAVY, value="Interactive API documentation:  http://127.0.0.1:8000/docs", size=10, color=WHITE, bold=True)
footer(slide, 13)


# Slide 12: Testing and conclusion
slide = prs.slides.add_slide(BLANK)
set_bg(slide, NAVY)
header(slide, "Validation", "Demo-ready today; production hardening next", "The current build is a functional, safe SOC/SOAR MVP.", dark=True)
box(slide, 0.68, 1.92, 3.62, 3.75, fill=NAVY_2, line="294565")
text(slide, "14", 1.02, 2.22, 1.05, 0.68, 38, WHITE, True)
text(slide, "automated tests passed", 1.04, 2.92, 2.65, 0.32, 13, "B7C9E1", True)
bullet_list(slide, ["Detection and correlation", "Dynamic response routing", "Role permission enforcement", "MITRE fallback behavior", "Notifications and playbooks"], 1.04, 3.50, 2.90, 1.92, 11, "D6E1EF", TEAL, 0.39)
box(slide, 4.65, 1.92, 3.62, 3.75, fill=NAVY_2, line="294565")
text(slide, "SAFE MVP", 4.98, 2.22, 2.65, 0.34, 15, "68D8C0", True)
bullet_list(slide, ["Containment is simulated", "No real firewall changes", "No endpoint isolation", "No user account changes", "Full audit trail"], 4.98, 2.94, 2.92, 2.05, 11, "D6E1EF", TEAL, 0.43)
box(slide, 8.62, 1.92, 4.02, 3.75, fill=NAVY_2, line="294565")
text(slide, "PRODUCTION NEXT", 8.96, 2.22, 2.72, 0.34, 15, "76AAFF", True)
bullet_list(slide, ["SSO / MFA and server-side RBAC", "Message queues and scalable search", "Secret management and TLS", "Real EDR / firewall adapters", "HA, retention, and signed audit"], 8.96, 2.94, 3.26, 2.05, 11, "D6E1EF", BLUE, 0.43)
text(slide, "SentinelFlow demonstrates the complete SOC story:", 0.72, 6.16, 5.62, 0.28, 13, "9FB3D0")
text(slide, "Collect → Detect → Contain → Review → Decide → Audit", 0.72, 6.53, 11.76, 0.40, 21, WHITE, True, font="Aptos Display")
footer(slide, 14, dark=True)


for slide in prs.slides:
    for shape in slide.shapes:
        if not shape.has_text_frame:
            continue
        for paragraph in shape.text_frame.paragraphs:
            paragraph.space_after = Pt(0)
            paragraph.space_before = Pt(0)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUTPUT)
print(OUTPUT)
