"""Theme and drawing helpers for the ADAPT pitch deck (python-pptx)."""
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

W, H, M = 13.333, 7.5, 0.6  # 16:9 slide in inches, side margin

BG, PANEL, PANEL2, LINE = "0B0F19", "121A2B", "18233A", "26375A"
CYAN, EMERALD, RED = "00F0FF", "10B981", "FF3B5C"
TEXT, MUTED = "E6EDF7", "8B9BB4"
HEAD, BODY = "Arial", "Calibri"

LEFT, CENTER = PP_ALIGN.LEFT, PP_ALIGN.CENTER
TOP, MIDDLE, BOTTOM = MSO_ANCHOR.TOP, MSO_ANCHOR.MIDDLE, MSO_ANCHOR.BOTTOM
ROUND, OVAL = MSO_SHAPE.ROUNDED_RECTANGLE, MSO_SHAPE.OVAL


def rgb(h):
    return RGBColor.from_string(h)


def new_slide(prs, notes):
    s = prs.slides.add_slide(prs.slide_layouts[6])  # blank layout
    s.background.fill.solid()
    s.background.fill.fore_color.rgb = rgb(BG)
    s.notes_slide.notes_text_frame.text = notes
    return s


def box(s, x, y, w, h, fill=PANEL, line=LINE, shape=ROUND, radius=0.08):
    sh = s.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    style = sh._element.find(qn("p:style"))  # no inherited theme shadow or outline
    if style is not None:
        sh._element.remove(style)
    if shape == ROUND:
        sh.adjustments[0] = radius
    if fill:
        sh.fill.solid()
        sh.fill.fore_color.rgb = rgb(fill)
    else:
        sh.fill.background()
    if line:
        sh.line.color.rgb = rgb(line)
        sh.line.width = Pt(1)
    else:
        sh.line.fill.background()
    return sh


def text(s, x, y, w, h, paras, size=16, color=TEXT, bold=False, font=BODY, align=LEFT, anchor=TOP,
         spacing=None, after=0):
    """paras: a string, or a list of paragraphs; a paragraph is a string or a list of (text, overrides) runs."""
    tb = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = anchor
    for i, para in enumerate([paras] if isinstance(paras, str) else paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.space_after = Pt(after)
        for run_text, opt in ([(para, {})] if isinstance(para, str) else para):
            r = p.add_run()
            r.text = run_text
            r.font.name = opt.get("font", font)
            r.font.size = Pt(opt.get("size", size))
            r.font.bold = opt.get("bold", bold)
            r.font.color.rgb = rgb(opt.get("color", color))
            sp = opt.get("spacing", spacing)
            if sp:
                r._r.get_or_add_rPr().set("spc", str(sp))
    return tb


def arrow(s, x1, y1, x2, y2, color=MUTED):
    c = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = rgb(color)
    c.line.width = Pt(1.75)
    ln = c.line._get_or_add_ln()
    ln.append(ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"}))
    return c


def dot(s, cx, cy, d, color):
    return box(s, cx - d / 2, cy - d / 2, d, d, fill=color, line=None, shape=OVAL)


def header(s, eyebrow, title, rubric):
    """Identical position, size and font on every content slide."""
    text(s, M, 0.42, 8.4, 0.3, eyebrow, size=12, color=CYAN, bold=True, font=HEAD, spacing=200)
    text(s, M, 0.86, W - 2 * M, 0.62, title, size=32, bold=True, font=HEAD)
    box(s, W - M - 3.1, 0.40, 3.1, 0.36, fill=PANEL2, line=LINE, radius=0.5)
    text(s, W - M - 3.1, 0.40, 3.1, 0.36, [[("RUBRIC  ", {"color": MUTED}), (rubric, {"color": EMERALD})]],
         size=11, bold=True, font=HEAD, align=CENTER, anchor=MIDDLE)


def stat(s, x, y, w, h, value, label, color=CYAN, vsize=36):
    box(s, x, y, w, h)
    text(s, x + 0.25, y + 0.12, w - 0.5, h * 0.5, value, size=vsize, bold=True, color=color, font=HEAD, anchor=BOTTOM)
    text(s, x + 0.25, y + 0.2 + h * 0.5, w - 0.5, h * 0.42, label, size=13, color=MUTED)


def card(s, x, y, w, h, title, body, accent=CYAN, edge=LINE, body_size=14):
    box(s, x, y, w, h, line=edge)
    dot(s, x + 0.42, y + 0.42, 0.28, accent)
    text(s, x + 0.72, y + 0.24, w - 0.95, 0.36, title, size=16, bold=True, font=HEAD, anchor=MIDDLE)
    text(s, x + 0.3, y + 0.75, w - 0.6, h - 0.9, body, size=body_size, color=MUTED)
