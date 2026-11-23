"""engine/cnapp_pdf — the stdlib PDF 1.4 writer behind the DOCX/PDF reports (P0.6).

What a PDF must get exactly right, and what each test below pins:

  * the cross-reference table: every entry is 20 bytes and is the EXACT byte offset of
    its object, the trailer's /Size matches, startxref points at the table, every
    stream's /Length is its data length. A reader that is lenient about these hides a
    writer that is wrong about them, so _report_readers.pdf_objects is strict;
  * text: ``\\``, ``(`` and ``)`` are escaped, so a resource name with an unbalanced
    parenthesis cannot end a string and smuggle in an operator; a character WinAnsi has
    no glyph for is replaced VISIBLY and counted, never dropped;
  * layout: lines fit the measure, an over-long word is broken rather than overflowing,
    a long table repeats its header on every page, and a row taller than a page is split
    across pages rather than clipped;
  * determinism: no clock is read, so the same document is the same bytes.
"""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import cnapp_doc as D  # noqa: E402
from engine import cnapp_pdf as P  # noqa: E402
import _report_readers as RR  # noqa: E402

OPERATORS = {"rg", "RG", "BT", "ET", "Tf", "Td", "Tj", "re", "f", "S", "w"}


def _doc(*blocks, title="Report", footer="MonitorCloud test | generated 2026-11-10T09:30:00Z"):
    return D.Document(title=title, blocks=tuple(blocks), footer=footer)


def _render(*blocks, **kw):
    return P.render(_doc(*blocks, **kw), created="2026-11-10T09:30:00Z")


def _shown(pdf, doc_footer="MonitorCloud test | generated 2026-11-10T09:30:00Z"):
    return RR.pdf_strings(pdf, drop={doc_footer})


# ── structure ────────────────────────────────────────────────────────────────

def test_the_xref_offsets_are_exact_and_the_file_parses():
    pdf = _render(D.Heading("One"), D.Paragraph("Two"),
                  D.table(["a", "b"], [["1", "2"]]), D.Bullets(("x",)))
    objs = RR.pdf_objects(pdf)                  # raises on any wrong offset
    assert len(objs) == 3 + len(P.FONTS) + 2 * P.page_count(pdf)


def test_every_xref_entry_is_twenty_bytes_and_points_at_its_object():
    pdf = _render(D.Paragraph("x " * 4000))     # several pages, several objects
    xref = int(re.search(rb"startxref\n(\d+)\n", pdf).group(1))
    n = int(re.match(rb"xref\n0 (\d+)\n", pdf[xref:]).group(1))
    start = xref + len(b"xref\n0 %d\n" % n)
    for i in range(1, n):
        entry = pdf[start + 20 * i: start + 20 * (i + 1)]
        assert len(entry) == 20 and entry.endswith(b" n\r\n")
        off = int(entry[:10])
        assert pdf[off:].startswith(b"%d 0 obj\n" % i)


def test_a_wrong_offset_is_caught_by_the_reader():
    """The reader is the oracle, so it must be able to fail."""
    pdf = bytearray(_render(D.Paragraph("x")))
    xref = int(re.search(rb"startxref\n(\d+)\n", bytes(pdf)).group(1))
    first = bytes(pdf).index(b" 00000 n\r\n", xref) - 10      # object 1's entry
    pdf[first:first + 10] = b"%010d" % (int(pdf[first:first + 10]) + 1)
    with pytest.raises(RR.PdfError):
        RR.pdf_objects(bytes(pdf))


def test_stream_lengths_are_exact():
    pdf = _render(D.Paragraph("hello"), D.table(["a"], [["b"]]))
    for body in RR.pdf_objects(pdf).values():
        m = re.match(rb"<< /Length (\d+) >>\nstream\n", body)
        if m:
            assert body[m.end() + int(m.group(1)):] == b"\nendstream"


def test_the_trailer_names_catalog_and_info_and_size():
    pdf = _render(D.Paragraph("x"))
    objs = RR.pdf_objects(pdf)
    m = re.search(rb"trailer\n<< /Size (\d+) /Root (\d+) 0 R /Info (\d+) 0 R >>", pdf)
    assert int(m.group(1)) == len(objs) + 1
    assert b"/Type /Catalog" in objs[int(m.group(2))]
    assert b"/Producer (MonitorCloud CNAPP)" in objs[int(m.group(3))]


def test_fonts_are_the_standard_fourteen_with_winansi():
    objs = RR.pdf_objects(_render(D.Paragraph("x")))
    fonts = [b for b in objs.values() if b.startswith(b"<< /Type /Font")]
    assert {re.search(rb"/BaseFont /(\S+)", f).group(1) for f in fonts} == {
        b"Helvetica", b"Helvetica-Bold", b"Helvetica-Oblique"}
    assert all(b"/Subtype /Type1" in f and b"/Encoding /WinAnsiEncoding" in f for f in fonts)


def test_the_content_streams_are_ascii_only():
    pdf = _render(D.Paragraph("café — naïve €"))
    for s in RR.pdf_streams(pdf):
        assert all(b < 0x80 for b in s), "a raw high byte in a content stream"


def test_the_creation_date_is_the_input_timestamp_not_the_clock():
    pdf = P.render(_doc(D.Paragraph("x")), created="2031-02-03T04:05:06Z")
    assert b"/CreationDate (D:20310203040506Z)" in pdf
    assert b"/CreationDate" not in P.render(_doc(D.Paragraph("x")), created="yesterday")


def test_the_title_survives_in_the_info_dictionary_as_utf16():
    pdf = P.render(_doc(D.Paragraph("x"), title="Posture (中) report"), created="")
    hexed = "FEFF" + "Posture (中) report".encode("utf-16-be").hex().upper()
    assert ("/Title <%s>" % hexed).encode() in pdf


# ── text and escaping ────────────────────────────────────────────────────────

INJECTION = ") Tj ET BT /F2 99 Tf 0 0 Td (pwned) Tj ET BT ("


def test_unbalanced_parentheses_cannot_inject_an_operator():
    pdf = _render(D.Paragraph(INJECTION), D.table(["c"], [[INJECTION]]))
    assert RR.pdf_operators(pdf) <= OPERATORS
    assert _shown(pdf).count(INJECTION) == 2       # shown as text, twice, verbatim
    # every Tf the tokenizer sees as an OPERATOR is one of the renderer's own sizes
    sizes = set()
    for s in RR.pdf_streams(pdf):
        toks = RR.tokens(s)
        sizes |= {float(toks[k - 1][1]) for k, t in enumerate(toks) if t == ("op", b"Tf")}
    assert sizes and 99.0 not in sizes


@pytest.mark.parametrize("text", ["(", ")", "\\", "((()", "a\\)b", "\\\\(", ")))((("])
def test_the_string_escaper_round_trips(text):
    data, _ = P.encode(text)
    lit = P.pdf_string(data)
    (kind, back), = RR.tokens(lit)
    assert kind == "str" and back == data


def test_characters_outside_winansi_are_replaced_visibly_and_counted():
    data, n = P.encode("a→b 中 ☃ \x01 \ud800")
    text = data.decode("cp1252")
    assert text == "a->b [U+4E2D] [U+2603] [U+0001] [U+D800]"
    assert n == 5


def test_winansi_characters_are_kept_not_replaced():
    data, n = P.encode("é€—‘“•©")
    assert n == 0 and data.decode("cp1252") == "é€—‘“•©"


def test_a_document_with_replacements_says_so_at_its_end():
    pdf = _render(D.Paragraph("resource 文件"))
    shown = " ".join(_shown(pdf))
    assert "[U+6587][U+4EF6]" in shown
    assert "2 characters in this PDF have no glyph" in shown
    assert "carries them unchanged" in shown


def test_a_document_without_replacements_carries_no_such_note():
    assert "no glyph" not in " ".join(_shown(_render(D.Paragraph("plain ascii"))))


# ── layout ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("font", ["F1", "F2", "F3"])
def test_wrapped_lines_fit_the_measure(font):
    text = ("arn:aws:iam::123456789012:role/" + "x" * 300 + " " +
            "lorem ipsum dolor sit amet " * 40)
    lines, _ = P.wrap(text, font, 10, 200)
    assert len(lines) > 5
    assert all(P.measure(ln, font, 10) <= 200 for ln in lines)
    assert b"".join(lines).replace(b" ", b"") == P.encode(text)[0].replace(b" ", b"")


def test_an_over_long_word_is_broken_not_dropped():
    lines, _ = P.wrap("y" * 500, "F1", 9, 60)
    assert b"".join(lines) == b"y" * 500


def test_explicit_newlines_start_new_lines():
    lines, _ = P.wrap("one\ntwo", "F1", 10, 400)
    assert lines == [b"one", b"two"]


def test_metrics_cover_printable_ascii():
    assert len(P._HELV_ASCII) == 95 and len(P._BOLD_ASCII) == 95
    for f in ("F1", "F2", "F3"):
        assert all(P.WIDTHS[f][c] > 0 for c in range(32, 127))


def test_a_long_table_breaks_pages_and_repeats_its_header():
    rows = [["row-%04d" % i, "value %d" % i] for i in range(400)]
    pdf = _render(D.table(["Identifier", "Measured value"], rows))
    pages = P.page_count(pdf)
    assert pages > 3
    for s in RR.pdf_streams(pdf):
        shown = [v for k, v in RR.tokens(s) if k == "str"]
        assert b"Identifier" in shown and b"Measured value" in shown
    shown = _shown(pdf)
    assert [s for s in shown if s.startswith("row-")] == ["row-%04d" % i for i in range(400)]


def test_a_row_taller_than_a_page_is_split_across_pages_not_clipped():
    words = ["w%05d" % i for i in range(3000)]
    pdf = _render(D.table(["k", "v"], [["huge", " ".join(words)], ["after", "x"]]))
    assert P.page_count(pdf) >= 3
    shown = _shown(pdf)
    got = [w for s in shown for w in s.split() if re.fullmatch(r"w\d{5}", w)]
    assert got == words
    assert "after" in shown


def test_a_paragraph_longer_than_a_page_flows_onto_the_next():
    words = ["p%05d" % i for i in range(5000)]
    pdf = _render(D.Paragraph(" ".join(words)))
    title, *shown = _shown(pdf)
    assert title == "Report"
    assert [w for s in shown for w in s.split()] == words
    assert P.page_count(pdf) > 2


def test_every_page_carries_its_footer_and_number():
    pdf = _render(D.Paragraph("x " * 5000))
    total = P.page_count(pdf)
    for i, s in enumerate(RR.pdf_streams(pdf), 1):
        shown = [v for k, v in RR.tokens(s) if k == "str"]
        assert b"page %d of %d" % (i, total) in shown
        assert b"MonitorCloud test | generated 2026-11-10T09:30:00Z" in shown


def test_tones_draw_a_bar_and_body_does_not():
    plain = RR.pdf_streams(_render(D.Paragraph("body")))[0]
    withheld = RR.pdf_streams(_render(D.Paragraph("held", tone="withheld")))[0]
    bars = lambda s: len(re.findall(rb" 2\.5 [0-9.]+ re f", s))  # noqa: E731
    assert bars(withheld) == bars(plain) + 1


# ── determinism ──────────────────────────────────────────────────────────────

def test_the_same_document_gives_the_same_bytes():
    blocks = (D.Heading("H"), D.Paragraph("x → y"), D.table(["a"], [["b"]] * 50))
    assert P.render(_doc(*blocks), created="2026-11-10T09:30:00Z") == \
        P.render(_doc(*blocks), created="2026-11-10T09:30:00Z")


def test_the_writer_reads_no_clock():
    src = open(os.path.join(os.path.dirname(HERE), "engine", "cnapp_pdf.py"),
               encoding="utf-8").read()
    for banned in ("time.time", "datetime.now", "utcnow", "import time", "date.today"):
        assert banned not in src, banned
