"""engine/cnapp_docx — the stdlib WordprocessingML writer behind the DOCX reports (P0.6).

A .docx is a zip of XML parts, and Word refuses one that is wrong in ways an XML
parser does not notice. Each test pins one of them:

  * the parts a package needs are present, each is well-formed XML, each has a content
    type, and every relationship resolves to a part that exists;
  * elements inside pPr / rPr / tblPr / tcPr / sectPr / style come in SCHEMA ORDER
    (Word reports "unreadable content" for a valid element in the wrong place);
  * text from a scanned account cannot become markup: the five metacharacters are
    escaped, and a character XML 1.0 cannot carry is replaced visibly, never dropped;
  * the same document gives the same bytes.
"""
import io
import os
import sys
import zipfile
import xml.etree.ElementTree as ET

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import cnapp_doc as D  # noqa: E402
from engine import cnapp_docx as X  # noqa: E402
import _report_readers as RR  # noqa: E402

W = RR.W
CT = "{http://schemas.openxmlformats.org/package/2006/content-types}"
PR = "{http://schemas.openxmlformats.org/package/2006/relationships}"


def _doc(*blocks, title="Report", footer="MonitorCloud test | generated 2026-11-10T09:30:00Z"):
    return D.Document(title=title, blocks=tuple(blocks), footer=footer)


FULL = _doc(D.Heading("H1"), D.Heading("H2", 2), D.Heading("H3", 3),
            D.Paragraph("body"), D.Paragraph("bold", bold=True),
            D.Paragraph("a note", tone="note"), D.Paragraph("held", tone="withheld"),
            D.Paragraph("caveat", tone="disclaimer"),
            D.table(["a", "b"], [["1", "2"], ["3", "4"]], [1, 3]), D.Bullets(("x", "y")))


def _parts(doc=FULL):
    return RR.docx_parts(X.render(doc))


# ── the package ──────────────────────────────────────────────────────────────

def test_the_required_parts_are_present():
    names = set(_parts())
    assert {"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml",
            "word/_rels/document.xml.rels"} <= names
    assert {"word/numbering.xml", "word/footer1.xml"} <= names


def test_content_types_is_the_first_entry():
    with zipfile.ZipFile(io.BytesIO(X.render(FULL))) as z:
        assert z.namelist()[0] == "[Content_Types].xml"


def test_every_part_is_well_formed_utf8_xml_with_a_declaration():
    for name, data in _parts().items():
        assert data.startswith(b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'), name
        ET.fromstring(data)                                  # raises if ill-formed


def test_every_part_has_a_content_type():
    parts = _parts()
    ct = ET.fromstring(parts["[Content_Types].xml"])
    defaults = {d.get("Extension"): d.get("ContentType") for d in ct.findall(CT + "Default")}
    overrides = {o.get("PartName"): o.get("ContentType") for o in ct.findall(CT + "Override")}
    for name in parts:
        if name == "[Content_Types].xml":
            continue
        assert "/" + name in overrides or name.rsplit(".", 1)[-1] in defaults, name
    assert overrides["/word/document.xml"] == (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml")
    assert defaults["rels"] == "application/vnd.openxmlformats-package.relationships+xml"
    for part in overrides:
        assert part.lstrip("/") in parts, "an override names a part that does not exist"


def test_every_relationship_resolves_to_a_part():
    parts = _parts()
    root = ET.fromstring(parts["_rels/.rels"])
    (rel,) = root.findall(PR + "Relationship")
    assert rel.get("Type").endswith("/relationships/officeDocument")
    assert rel.get("Target") == "word/document.xml"
    doc_rels = ET.fromstring(parts["word/_rels/document.xml.rels"])
    ids = set()
    for r in doc_rels.findall(PR + "Relationship"):
        assert "word/" + r.get("Target") in parts, r.get("Target")
        ids.add(r.get("Id"))
    # every r:id the document uses is declared
    used = set(re_findall(rb'r:id="([^"]+)"', parts["word/document.xml"]))
    assert used and used <= ids


def re_findall(pat, data):
    import re
    return [m.decode() for m in re.findall(pat, data)]


def test_the_body_ends_with_its_section_properties():
    body = ET.fromstring(_parts()["word/document.xml"]).find(W + "body")
    kids = list(body)
    assert kids[-1].tag == W + "sectPr"
    assert kids[-2].tag == W + "p", "a table must never be the last block before sectPr"


def test_every_table_cell_holds_a_paragraph():
    body = ET.fromstring(_parts()["word/document.xml"]).find(W + "body")
    cells = list(body.iter(W + "tc"))
    assert cells and all(c.find(W + "p") is not None for c in cells)


def test_the_header_row_repeats_and_the_grid_matches_the_page():
    body = ET.fromstring(_parts()["word/document.xml"]).find(W + "body")
    tbl = body.find(W + "tbl")
    rows = tbl.findall(W + "tr")
    assert rows[0].find(W + "trPr/" + W + "tblHeader") is not None
    grid = [int(g.get(W + "w")) for g in tbl.find(W + "tblGrid")]
    assert sum(grid) == X.CONTENT_W and grid[1] > grid[0]
    # no row is forbidden to split: Word clips a cantSplit row taller than a page
    assert not list(tbl.iter(W + "cantSplit"))


def test_tones_and_headings_use_their_styles():
    body = ET.fromstring(_parts()["word/document.xml"]).find(W + "body")
    used = [p.find(W + "pPr/" + W + "pStyle").get(W + "val") for p in body.iter(W + "p")
            if p.find(W + "pPr/" + W + "pStyle") is not None]
    for s in ("Title", "Heading1", "Heading2", "Heading3", "OWNote", "OWWithheld",
              "OWDisclaimer", "OWBullet", "OWTableHead", "OWTableText"):
        assert s in used, s
    styles = ET.fromstring(_parts()["word/styles.xml"])
    declared = {s.get(W + "styleId") for s in styles.findall(W + "style")}
    assert set(used) <= declared


def test_bullets_are_numbered_against_a_declared_list():
    parts = _parts()
    body = ET.fromstring(parts["word/document.xml"]).find(W + "body")
    num_ids = {n.get(W + "val") for n in body.iter(W + "numId")}
    numbering = ET.fromstring(parts["word/numbering.xml"])
    declared = {n.get(W + "numId") for n in numbering.findall(W + "num")}
    assert num_ids == {"1"} and num_ids <= declared


def test_the_footer_carries_the_text_and_page_fields():
    ftr = ET.fromstring(_parts()["word/footer1.xml"])
    text = RR.paragraph_text(ftr.find(W + "p"))
    assert text.startswith("MonitorCloud test | generated 2026-11-10T09:30:00Z  |  page ")
    instrs = [f.get(W + "instr").strip() for f in ftr.iter(W + "fldSimple")]
    assert instrs == ["PAGE", "NUMPAGES"]


# ── schema order: what Word checks and an XML parser does not ─────────────────
SEQ = {
    "pPr": ["pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr", "widowControl",
            "numPr", "suppressLineNumbers", "pBdr", "shd", "tabs", "suppressAutoHyphens",
            "kinsoku", "wordWrap", "overflowPunct", "topLinePunct", "autoSpaceDE",
            "autoSpaceDN", "bidi", "adjustRightInd", "snapToGrid", "spacing", "ind",
            "contextualSpacing", "mirrorIndents", "suppressOverlap", "jc", "textDirection",
            "textAlignment", "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr",
            "sectPr", "pPrChange"],
    "rPr": ["rStyle", "rFonts", "b", "bCs", "i", "iCs", "caps", "smallCaps", "strike",
            "dstrike", "outline", "shadow", "emboss", "imprint", "noProof", "snapToGrid",
            "vanish", "webHidden", "color", "spacing", "w", "kern", "position", "sz", "szCs",
            "highlight", "u", "effect", "bdr", "shd", "fitText", "vertAlign", "rtl", "cs",
            "em", "lang", "eastAsianLayout", "specVanish", "oMath"],
    "tblPr": ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize",
              "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders",
              "shd", "tblLayout", "tblCellMar", "tblLook"],
    "tcPr": ["cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd", "noWrap",
             "tcMar", "textDirection", "tcFitText", "vAlign", "hideMark"],
    "tblBorders": ["top", "left", "start", "bottom", "right", "end", "insideH", "insideV"],
    "sectPr": ["headerReference", "footerReference", "footnotePr", "endnotePr", "type",
               "pgSz", "pgMar", "paperSrc", "pgBorders", "lnNumType", "pgNumType", "cols",
               "formProt", "vAlign", "noEndnote", "titlePg", "textDirection", "bidi",
               "rtlGutter", "docGrid"],
    "style": ["name", "aliases", "basedOn", "next", "link", "autoRedefine", "hidden",
              "uiPriority", "semiHidden", "unhideWhenUsed", "qFormat", "locked", "personal",
              "rsid", "pPr", "rPr", "tblPr", "trPr", "tcPr", "tblStylePr"],
    "lvl": ["start", "numFmt", "lvlRestart", "pStyle", "isLgl", "suff", "lvlText",
            "lvlPicBulletId", "legacy", "lvlJc", "pPr", "rPr"],
    "docDefaults": ["rPrDefault", "pPrDefault"],
}


@pytest.mark.parametrize("part", ["word/document.xml", "word/styles.xml",
                                  "word/numbering.xml", "word/footer1.xml"])
def test_children_appear_in_schema_order(part):
    root = ET.fromstring(_parts()[part])
    checked = 0
    for parent in root.iter():
        local = parent.tag.replace(W, "")
        if local not in SEQ:
            continue
        order = SEQ[local]
        idx = []
        for c in parent:
            name = c.tag.replace(W, "")
            assert name in order, "%s is not a known child of %s in %s" % (name, local, part)
            idx.append(order.index(name))
        assert idx == sorted(idx), "%s children out of schema order in %s: %s" % (
            local, part, [c.tag.replace(W, "") for c in parent])
        checked += 1
    assert checked, "the order check inspected nothing in %s" % part


# ── escaping ─────────────────────────────────────────────────────────────────

INJECTIONS = [
    '</w:t></w:r><w:r><w:t>evil',
    '<w:p><w:r><w:t>new paragraph</w:t></w:r></w:p>',
    ']]><![CDATA[x',
    '&amp; &lt; "quoted" \'single\'',
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>&e;',
]


@pytest.mark.parametrize("text", INJECTIONS)
def test_markup_in_text_stays_text(text):
    doc = _doc(D.Paragraph(text), D.table(["c"], [[text]]), D.Bullets((text,)))
    paras = RR.docx_paragraphs(X.render(doc))
    assert paras.count(text) == 3
    body = ET.fromstring(RR.docx_parts(X.render(doc))["word/document.xml"]).find(W + "body")
    base = ET.fromstring(RR.docx_parts(X.render(_doc(D.Paragraph("t"), D.table(["c"], [["t"]]),
                                                       D.Bullets(("t",)))))["word/document.xml"])
    assert len(list(body.iter(W + "r"))) == len(list(base.iter(W + "r")))
    assert len(list(body.iter(W + "p"))) == len(list(base.iter(W + "p")))


def test_characters_xml_cannot_carry_are_replaced_visibly():
    doc = _doc(D.Paragraph("a\x01b\x0bc\ud800d\ufffe e\x85f\x7f"))
    assert ("a[U+0001]b[U+000B]c[U+D800]d[U+FFFE] e[U+0085]f[U+007F]"
            in RR.docx_paragraphs(X.render(doc)))


def test_tabs_and_newlines_become_word_breaks_not_lost():
    paras = RR.docx_paragraphs(X.render(_doc(D.Paragraph("one\ttwo\nthree"))))
    assert "one\ttwo\nthree" in paras


def test_non_ascii_text_is_kept_as_is():
    text = "café → 中文 \U0001F512"
    assert text in RR.docx_paragraphs(X.render(_doc(D.Paragraph(text))))


def test_the_title_and_footer_are_escaped_too():
    doc = _doc(D.Paragraph("x"), title="T <b>&", footer="F </w:t>&")
    parts = RR.docx_parts(X.render(doc))
    assert RR.docx_paragraphs(X.render(doc))[0] == "T <b>&"
    ftr = ET.fromstring(parts["word/footer1.xml"])
    assert RR.paragraph_text(ftr.find(W + "p")).startswith("F </w:t>&")


# ── determinism ──────────────────────────────────────────────────────────────

def test_the_same_document_gives_the_same_bytes():
    assert X.render(FULL) == X.render(FULL)


def test_zip_entries_carry_no_host_time_or_host_os():
    with zipfile.ZipFile(io.BytesIO(X.render(FULL))) as z:
        for info in z.infolist():
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.create_system == 0
            assert info.compress_type == zipfile.ZIP_DEFLATED


def test_the_writer_reads_no_clock():
    src = open(os.path.join(os.path.dirname(HERE), "engine", "cnapp_docx.py"),
               encoding="utf-8").read()
    for banned in ("time.time", "datetime.now", "utcnow", "import time", "date.today"):
        assert banned not in src, banned


def test_the_media_type_is_the_wordprocessingml_document():
    assert X.MEDIA_TYPE == (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document")


def test_the_document_model_refuses_a_ragged_table():
    with pytest.raises(ValueError):
        D.table(["a", "b"], [["only one"]])
    with pytest.raises(TypeError):
        D.Table(("a",), ((1,),))
