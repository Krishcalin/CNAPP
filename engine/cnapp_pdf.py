#!/usr/bin/env python3
"""cnapp_pdf.py — a minimal, correct PDF 1.4 writer for reports (P0.6).

Stdlib only. The product ships air-gapped with a pinned wheelhouse, and a PDF library
would be a new dependency for a format whose subset here is small: text in the 14
standard fonts, filled and stroked rectangles, and pages.

WHAT IS WRITTEN
  * objects numbered from 1, each ``N 0 obj ... endobj``;
  * a classic cross-reference table whose entries are the EXACT byte offset of each
    object (20 bytes per entry, ``\\r\\n`` line ends), a trailer naming the catalog and
    the info dictionary, ``startxref`` pointing at the table, and ``%%EOF``;
  * standard Type1 Helvetica, Helvetica-Bold and Helvetica-Oblique with
    ``/WinAnsiEncoding`` — built into every PDF reader, so nothing is embedded;
  * uncompressed content streams, so a reader (or a test) can see every operator.

TEXT. Every string a page shows goes through ``encode``: a character WinAnsi can carry
becomes its byte; a few typographic characters it cannot carry become their ASCII
equivalent (``->`` for an arrow); EVERYTHING ELSE becomes ``[U+XXXX]``. Nothing is
dropped, and the document ends with a note counting the replacements, because the
DOCX of the same report carries those characters unchanged and a reader comparing the
two should know why they differ. In the content stream ``\\``, ``(`` and ``)`` are
escaped and every byte above 0x7E is written as an octal escape, so the stream is
pure ASCII and an unbalanced parenthesis in a resource name cannot end a string
early and inject an operator.

LAYOUT. A4 portrait. Paragraphs wrap on spaces using the fonts' real advance widths
(the AFM metrics below); a word wider than the line is broken by character rather
than overflowing the margin. Tables repeat their header row on every page; a row
taller than the space left moves to the next page, and a row taller than a whole page
is split across pages line by line. Nothing is clipped.

DETERMINISM. No clock is read: the creation date in the info dictionary is the
report's own generation timestamp, passed in. Same document, same bytes.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

import math
import re
from typing import Dict, List, Optional, Sequence, Tuple

from engine import cnapp_doc

MEDIA_TYPE = "application/pdf"

PAGE_W, PAGE_H = 595.28, 841.89          # A4, points
MARGIN = 54.0
BOTTOM = 62.0                            # the body stops here; the footer sits below
CONTENT_W = PAGE_W - 2 * MARGIN

FONTS = (("F1", "Helvetica"), ("F2", "Helvetica-Bold"), ("F3", "Helvetica-Oblique"))

# ── metrics (Adobe Core14 AFM advance widths, 1/1000 em) ─────────────────────
# Codes 32..126. Helvetica-Oblique shares Helvetica's widths.
_HELV_ASCII = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584)
_BOLD_ASCII = (
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
    975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
    333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
    611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584)
# WinAnsi codes 128..255 (Helvetica). Bold is taken 10% wider, which over- rather than
# under-estimates: a line that wraps a little early is fine, one that overflows is not.
_HELV_HIGH = {
    128: 556, 130: 222, 131: 556, 132: 333, 133: 1000, 134: 556, 135: 556, 136: 333,
    137: 1000, 138: 667, 139: 333, 140: 1000, 142: 611, 145: 222, 146: 222, 147: 333,
    148: 333, 149: 350, 150: 556, 151: 1000, 152: 333, 153: 1000, 154: 500, 155: 333,
    156: 944, 158: 500, 159: 667, 160: 278, 161: 333, 162: 556, 163: 556, 164: 556,
    165: 556, 166: 260, 167: 556, 168: 333, 169: 737, 170: 370, 171: 556, 172: 584,
    173: 333, 174: 737, 175: 333, 176: 400, 177: 584, 178: 333, 179: 333, 180: 333,
    181: 556, 182: 537, 183: 278, 184: 333, 185: 333, 186: 365, 187: 556, 188: 834,
    189: 834, 190: 834, 191: 611, 198: 1000, 199: 722, 208: 722, 209: 722, 215: 584,
    216: 778, 221: 667, 222: 667, 223: 611, 230: 889, 231: 500, 240: 556, 241: 556,
    247: 584, 248: 611, 253: 500, 254: 556, 255: 500,
}
for _lo, _hi, _w in ((192, 197, 667), (200, 203, 667), (204, 207, 278), (210, 214, 778),
                     (217, 220, 722), (224, 229, 556), (232, 235, 556), (236, 239, 278),
                     (242, 246, 556), (249, 252, 556)):
    for _c in range(_lo, _hi + 1):
        _HELV_HIGH[_c] = _w


def _widths(ascii_widths: Sequence[int], scale: float) -> Tuple[int, ...]:
    w = [0] * 256
    for i, v in enumerate(ascii_widths):
        w[32 + i] = v
    for c, v in _HELV_HIGH.items():
        w[c] = int(math.ceil(v * scale))
    return tuple(w)


WIDTHS = {"F1": _widths(_HELV_ASCII, 1.0), "F2": _widths(_BOLD_ASCII, 1.1),
          "F3": _widths(_HELV_ASCII, 1.0)}

# ── text: WinAnsi or a visible replacement ───────────────────────────────────
#: Characters WinAnsi cannot carry that have a conventional ASCII spelling.
_ASCII_EQUIV = {
    "\u2192": "->", "\u2190": "<-", "\u2194": "<->", "\u21d2": "=>", "\u2264": "<=",
    "\u2265": ">=", "\u2260": "!=", "\u2212": "-", "\u2010": "-", "\u2011": "-",
    "\u2012": "-", "\u2032": "'", "\u2033": '"', "\u2215": "/", "\u2217": "*",
    "\u2713": "[x]", "\u2717": "[ ]", "\u2248": "~", "\u221e": "inf",
}
_UNDEFINED_1252 = {0x81, 0x8D, 0x8F, 0x90, 0x9D}


def encode(text: str) -> Tuple[bytes, int]:
    """``text`` as WinAnsi bytes, and how many characters had to be replaced.

    Tabs become a space; other control characters, and every character WinAnsi has no
    glyph for, become their ASCII equivalent or ``[U+XXXX]``. The count includes both
    kinds, because both differ from what the DOCX shows."""
    out = bytearray()
    replaced = 0
    for ch in str(text):
        o = ord(ch)
        if ch == "\t":
            out += b" "
            continue
        if 32 <= o <= 126:
            out.append(o)
            continue
        b = None
        if o >= 0xA0:                      # DEL and the C1 controls are never printed
            try:
                b = ch.encode("cp1252")
            except UnicodeEncodeError:
                b = None
        if b is not None and len(b) == 1 and b[0] not in _UNDEFINED_1252:
            out += b
            continue
        replaced += 1
        out += (_ASCII_EQUIV.get(ch) or "[U+%04X]" % o).encode("ascii")
    return bytes(out), replaced


def winansi_text(text: str) -> str:
    """What a PDF page shows for ``text``, as a str (for comparing the two formats)."""
    return encode(text)[0].decode("cp1252")


def measure(data: bytes, font: str, size: float) -> float:
    w = WIDTHS[font]
    return sum(w[b] for b in data) * size / 1000.0


def _break_word(word: bytes, font: str, size: float, width: float) -> List[bytes]:
    """A word wider than ``width``, cut into pieces that each fit (at least one byte)."""
    out, cur, cur_w = [], bytearray(), 0.0
    w = WIDTHS[font]
    for b in word:
        cw = w[b] * size / 1000.0
        if cur and cur_w + cw > width:
            out.append(bytes(cur))
            cur, cur_w = bytearray(), 0.0
        cur.append(b)
        cur_w += cw
    if cur:
        out.append(bytes(cur))
    return out


def wrap(text: str, font: str, size: float, width: float) -> Tuple[List[bytes], int]:
    """``text`` wrapped to ``width`` points: (lines, characters replaced).

    Explicit newlines are kept; runs of spaces collapse at a line break. An empty text
    is one empty line, so a blank cell still has a height."""
    lines: List[bytes] = []
    replaced = 0
    space = measure(b" ", font, size)
    for raw in str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        data, n = encode(raw)
        replaced += n
        cur, cur_w = b"", 0.0
        for word in data.split(b" "):
            if not word:
                continue
            ww = measure(word, font, size)
            if ww > width:
                pieces = _break_word(word, font, size, width)
            else:
                pieces = [word]
            for p in pieces:
                pw = measure(p, font, size)
                if not cur:
                    cur, cur_w = p, pw
                elif cur_w + space + pw <= width:
                    cur, cur_w = cur + b" " + p, cur_w + space + pw
                else:
                    lines.append(cur)
                    cur, cur_w = p, pw
        lines.append(cur)
    return (lines or [b""]), replaced


def pdf_string(data: bytes) -> bytes:
    """A PDF literal string for ``data``: ``\\``, ``(`` and ``)`` escaped, every byte
    outside printable ASCII written as an octal escape. The result is pure ASCII."""
    out = bytearray(b"(")
    for b in data:
        if b in (0x5C, 0x28, 0x29):
            out += b"\\" + bytes([b])
        elif 32 <= b <= 126:
            out.append(b)
        else:
            out += b"\\%03o" % b
    out += b")"
    return bytes(out)


def _num(x: float) -> bytes:
    s = ("%.2f" % x).rstrip("0").rstrip(".")
    return (s if s not in ("-0", "") else "0").encode("ascii")


# ── layout ───────────────────────────────────────────────────────────────────
_INK = (0.06, 0.09, 0.16)
_GREY = (0.39, 0.45, 0.55)
_RULE = (0.80, 0.84, 0.88)
_HEAD_FILL = (0.89, 0.91, 0.94)
_ACCENT = (0.22, 0.74, 0.97)
_TONE = {  # paragraph tone -> (font, size, ink, bar colour, label)
    "body": ("F1", 10.0, _INK, None),
    "note": ("F3", 9.0, (0.20, 0.25, 0.33), (0.58, 0.64, 0.72)),
    "withheld": ("F1", 9.5, (0.47, 0.21, 0.06), (0.96, 0.71, 0.24)),
    "disclaimer": ("F3", 9.0, (0.19, 0.18, 0.51), (0.39, 0.40, 0.95)),
}
_HEADING = {1: (15.0, 19.0, 14.0), 2: (12.5, 16.0, 10.0), 3: (10.5, 13.5, 8.0)}  # size, lh, before


def _rgb(c, op: bytes) -> bytes:
    return b"%s %s %s %s" % (_num(c[0]), _num(c[1]), _num(c[2]), op)


def _text_op(x: float, baseline: float, font: str, size: float, data: bytes, ink) -> bytes:
    return _rgb(ink, b"rg") + b" BT /%s %s Tf %s %s Td %s Tj ET" % (
        font.encode("ascii"), _num(size), _num(x), _num(baseline), pdf_string(data))


def _rect_ops(x: float, y: float, w: float, h: float, *, fill=None, stroke=None) -> List[bytes]:
    out = []
    box = b"%s %s %s %s re" % (_num(x), _num(y), _num(w), _num(h))
    if fill is not None:
        out.append(_rgb(fill, b"rg") + b" " + box + b" f")
    if stroke is not None:
        out.append(_rgb(stroke, b"RG") + b" 0.5 w " + box + b" S")
    return out


class _Pages:
    def __init__(self):
        self.pages: List[List[bytes]] = []
        self.y = 0.0
        self.replaced = 0
        self.new_page()

    def new_page(self):
        self.pages.append([])
        self.y = PAGE_H - MARGIN

    @property
    def ops(self) -> List[bytes]:
        return self.pages[-1]

    def room(self) -> float:
        return self.y - BOTTOM

    def ensure(self, h: float):
        if h > self.room() and self.y < PAGE_H - MARGIN:
            self.new_page()

    def text(self, x: float, baseline: float, font: str, size: float, data: bytes, ink=_INK):
        if data:
            self.ops.append(_text_op(x, baseline, font, size, data, ink))

    def rect(self, x: float, y: float, w: float, h: float, *, fill=None, stroke=None):
        self.ops.extend(_rect_ops(x, y, w, h, fill=fill, stroke=stroke))

    def wrapped(self, text: str, font: str, size: float, width: float) -> List[bytes]:
        lines, n = wrap(text, font, size, width)
        self.replaced += n
        return lines

    # ── blocks ──
    def title(self, text: str):
        lines = self.wrapped(text, "F2", 19.0, CONTENT_W)
        for ln in lines:
            self.ensure(24.0)
            self.y -= 24.0
            self.text(MARGIN, self.y + 5.0, "F2", 19.0, ln)
        self.y -= 6.0
        self.rect(MARGIN, self.y, CONTENT_W, 1.5, fill=_ACCENT)
        self.y -= 12.0

    def heading(self, h: cnapp_doc.Heading):
        size, lh, before = _HEADING[h.level]
        lines = self.wrapped(h.text, "F2", size, CONTENT_W)
        # keep a heading with at least three lines of what follows it
        self.ensure(before + lh * len(lines) + 40.0)
        if self.y < PAGE_H - MARGIN:
            self.y -= before
        for ln in lines:
            self.ensure(lh)
            self.y -= lh
            self.text(MARGIN, self.y + 3.5, "F2", size, ln, ink=(0.12, 0.23, 0.54))
        self.y -= 3.0

    def paragraph(self, p: cnapp_doc.Paragraph):
        font, size, ink, bar = _TONE[p.tone]
        if p.bold and font == "F1":
            font = "F2"
        indent = 10.0 if bar else 0.0
        lh = size * 1.32
        lines = self.wrapped(p.text, font, size, CONTENT_W - indent)
        for ln in lines:
            self.ensure(lh)
            self.y -= lh
            if bar:
                self.rect(MARGIN, self.y - 1.5, 2.5, lh, fill=bar)
            self.text(MARGIN + indent, self.y + size * 0.3, font, size, ln, ink=ink)
        self.y -= 6.0

    def bullets(self, b: cnapp_doc.Bullets):
        size, lh = 10.0, 13.0
        for item in b.items:
            lines = self.wrapped(item, "F1", size, CONTENT_W - 14.0)
            for i, ln in enumerate(lines):
                self.ensure(lh)
                self.y -= lh
                if i == 0:
                    self.text(MARGIN + 2.0, self.y + 3.0, "F1", size, b"\x95")
                self.text(MARGIN + 14.0, self.y + 3.0, "F1", size, ln)
            self.y -= 2.0
        self.y -= 4.0

    def table(self, t: cnapp_doc.Table):
        size, lh, pad = 8.5, 10.5, 3.0
        colw = [f * CONTENT_W for f in t.fractions()]
        head = [self.wrapped(c, "F2", size, w - 2 * pad) for c, w in zip(t.columns, colw)]
        head_h = max(len(c) for c in head) * lh + 2 * pad

        def draw_row(cells: List[List[bytes]], n: int, font: str, fill=None):
            h = n * lh + 2 * pad
            x = MARGIN
            top = self.y
            for w, lines in zip(colw, cells):
                self.rect(x, top - h, w, h, fill=fill, stroke=_RULE)
                for i, ln in enumerate(lines[:n]):
                    self.text(x + pad, top - pad - (i + 1) * lh + 2.5, font, size, ln)
                x += w
            self.y -= h

        def header():
            draw_row(head, max(len(c) for c in head), "F2", fill=_HEAD_FILL)

        self.ensure(head_h + lh + 2 * pad)
        header()
        full = (PAGE_H - MARGIN - BOTTOM) - head_h      # room for rows on a fresh page
        for r in t.rows:
            cells = [self.wrapped(c, "F1", size, w - 2 * pad) for c, w in zip(r, colw)]
            while True:
                n = max(len(c) for c in cells)
                h = n * lh + 2 * pad
                if h <= self.room():
                    draw_row(cells, n, "F1")
                    break
                if h <= full or self.room() < 2 * lh + 2 * pad:
                    # it fits whole on a fresh page, or nothing useful fits here
                    self.new_page()
                    header()
                    continue
                fit = int((self.room() - 2 * pad) // lh)
                draw_row(cells, fit, "F1")             # the first `fit` lines of each cell
                cells = [c[fit:] or [b""] for c in cells]
                self.new_page()
                header()
        self.y -= 8.0


# ── assembly ─────────────────────────────────────────────────────────────────

def _info_string(text: str) -> bytes:
    """A PDF text string in the info dictionary: UTF-16BE with a BOM, hex-encoded, so
    no character needs escaping and none is lost."""
    safe = re.sub("[\ud800-\udfff]", lambda m: "[U+%04X]" % ord(m.group(0)), str(text))
    return b"<FEFF" + safe.encode("utf-16-be").hex().upper().encode("ascii") + b">"


_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$")


def pdf_date(iso: str) -> Optional[bytes]:
    """``2026-11-10T09:30:00Z`` -> ``D:20261110093000Z``; None for anything else."""
    m = _ISO.match(str(iso or ""))
    return ("D:%s%s%s%s%s%sZ" % m.groups()).encode("ascii") if m else None


def layout(doc: cnapp_doc.Document) -> Tuple[List[List[bytes]], int]:
    """The page content (one op list per page) and the replacement count."""
    pg = _Pages()
    pg.title(doc.title)
    for b in doc.blocks:
        if isinstance(b, cnapp_doc.Heading):
            pg.heading(b)
        elif isinstance(b, cnapp_doc.Paragraph):
            pg.paragraph(b)
        elif isinstance(b, cnapp_doc.Table):
            pg.table(b)
        elif isinstance(b, cnapp_doc.Bullets):
            pg.bullets(b)
    if pg.replaced:
        n = pg.replaced
        pg.paragraph(cnapp_doc.Paragraph(
            "%d character%s in this PDF %s no glyph in its built-in font and %s shown as "
            "an ASCII equivalent or as a [U+XXXX] code point. The DOCX of this report "
            "carries %s unchanged." % (n, "" if n == 1 else "s", "has" if n == 1 else "have",
                                       "is" if n == 1 else "are", "it" if n == 1 else "them"),
            tone="note"))
    return pg.pages, pg.replaced


def _footer_ops(doc: cnapp_doc.Document, i: int, total: int) -> List[bytes]:
    """The rule, the footer text and "page i of N" at the foot of page ``i``."""
    label, _ = encode("page %d of %d" % (i, total))
    lw = measure(label, "F1", 7.5)
    ops = _rect_ops(MARGIN, 44.0, CONTENT_W, 0.5, fill=_RULE)
    ops.append(_text_op(PAGE_W - MARGIN - lw, 32.0, "F1", 7.5, label, _GREY))
    lines = wrap(doc.footer, "F1", 7.5, CONTENT_W - lw - 12.0)[0] if doc.footer else []
    for k, ln in enumerate(lines):
        if ln:
            ops.append(_text_op(MARGIN, 32.0 - 9.0 * k, "F1", 7.5, ln, _GREY))
    return ops


def render(doc: cnapp_doc.Document, *, created: str = "") -> bytes:
    """The PDF bytes for ``doc``. ``created`` is the report's generation timestamp
    (``YYYY-MM-DDTHH:MM:SSZ``); it becomes the info dictionary's CreationDate and is
    the only time the file carries. Same inputs, same bytes."""
    pages, _ = layout(doc)
    total = len(pages)
    n_fonts = len(FONTS)
    first_page = 3 + n_fonts + 1                      # catalog, pages, fonts, info
    objs: List[bytes] = []
    kids = b" ".join(b"%d 0 R" % (first_page + 2 * i) for i in range(total))
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(b"<< /Type /Pages /Kids [ %s ] /Count %d >>" % (kids, total))
    for _alias, base in FONTS:
        objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>"
                    % base.encode("ascii"))
    info = [b"/Title " + _info_string(doc.title), b"/Producer (MonitorCloud CNAPP)",
            b"/Creator (MonitorCloud report renderer)"]
    when = pdf_date(created)
    if when:
        info.append(b"/CreationDate (" + when + b")")
    objs.append(b"<< " + b" ".join(info) + b" >>")
    fonts = b" ".join(b"/%s %d 0 R" % (alias.encode("ascii"), 3 + k)
                      for k, (alias, _b) in enumerate(FONTS))
    for i, ops in enumerate(pages, 1):
        content = b"\n".join(ops + _footer_ops(doc, i, total))
        page_no = first_page + 2 * (i - 1)
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] "
                    b"/Resources << /Font << %s >> >> /Contents %d 0 R >>"
                    % (_num(PAGE_W), _num(PAGE_H), fonts, page_no + 1))
        # /Length counts the data only; the EOL before `endstream` is not part of it.
        objs.append(b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: List[int] = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f\r\n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n\r\n" % off
    info_no = 3 + n_fonts
    out += (b"trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objs) + 1, info_no, xref))
    return bytes(out)


def page_count(pdf: bytes) -> int:
    """The /Count of the page tree (for callers that report it)."""
    m = re.search(rb"/Type /Pages /Kids \[[^\]]*\] /Count (\d+)", pdf)
    return int(m.group(1)) if m else 0


__all__ = ["render", "layout", "encode", "wrap", "pdf_string", "winansi_text", "measure",
           "pdf_date", "page_count", "MEDIA_TYPE"]

# The mapping a reader of ``encode`` needs to predict: kept beside it for the tests.
ASCII_EQUIVALENTS: Dict[str, str] = dict(_ASCII_EQUIV)
