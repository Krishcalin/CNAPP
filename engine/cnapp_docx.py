#!/usr/bin/env python3
"""cnapp_docx.py — a minimal WordprocessingML (.docx) writer for reports (P0.6).

Stdlib only (``zipfile`` + escaped XML). The product ships air-gapped with a pinned
wheelhouse, and a document library would be a new dependency for something a few
hundred lines of the standard library does: a .docx is a zip of XML parts.

THE PARTS (ECMA-376 Part 2, Open Packaging Conventions):

    [Content_Types].xml            what each part is
    _rels/.rels                    the package's entry point -> word/document.xml
    word/document.xml              the body
    word/styles.xml                the paragraph/character/table styles the body names
    word/numbering.xml             the bullet list definition
    word/footer1.xml               title, timestamp, "page N of M"
    word/_rels/document.xml.rels   document -> styles, numbering, footer

Element order inside ``w:pPr``, ``w:rPr``, ``w:tblPr`` and ``w:tcPr`` follows the
schema sequence. Word refuses ("unreadable content") a part whose children are out of
order even when every element is individually valid, so the order here is deliberate.

ESCAPING. Every string that reaches XML goes through ``_text``: the five XML
metacharacters are escaped, and a character XML 1.0 cannot carry at all (C0 controls
other than tab/newline/CR, lone surrogates, U+FFFE/U+FFFF) is REPLACED VISIBLY by its
code point, ``[U+0001]``, never dropped. A resource name or tag value from a scanned
account therefore cannot close a ``w:t`` element or inject a run, and cannot make the
part ill-formed either.

DETERMINISM. No clock is read. Zip entries carry a fixed timestamp and a fixed host
system, so the same document gives byte-identical output.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

import io
import re
import zipfile
from typing import List, Sequence, Tuple

from engine import cnapp_doc

MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

# ── namespaces and relationship types: IDENTIFIERS, never fetched ────────────
# tests/test_zero_telemetry.py lists each of these, matched on the FULL URI, in its
# _XML_NAMESPACES. A .docx without them does not open.
NS_CT = "http://schemas.openxmlformats.org/package/2006/content-types"
NS_PR = "http://schemas.openxmlformats.org/package/2006/relationships"
NS_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
NS_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
REL_DOC = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
REL_STYLES = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles"
REL_NUMBERING = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering"
REL_FOOTER = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer"

_CT_WML = "application/vnd.openxmlformats-officedocument.wordprocessingml."
CONTENT_TYPES = {
    "/word/document.xml": _CT_WML + "document.main+xml",
    "/word/styles.xml": _CT_WML + "styles+xml",
    "/word/numbering.xml": _CT_WML + "numbering+xml",
    "/word/footer1.xml": _CT_WML + "footer+xml",
}

_DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'

# A4 portrait, 0.75in margins, in twentieths of a point (twips).
PAGE_W, PAGE_H, MARGIN = 11906, 16838, 1080
CONTENT_W = PAGE_W - 2 * MARGIN

#: The zip timestamp every entry carries (the earliest a zip can state). The report's
#: own generation time is in its text, where a reader sees it.
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)

#: What XML 1.0 cannot carry (C0 controls other than tab/LF/CR, lone surrogates,
#: U+FFFE/U+FFFF), plus DEL and the C1 controls, which XML permits but discourages and
#: which no report has a reason to print: all replaced visibly.
_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")
_ESC = (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ('"', "&quot;"), ("'", "&apos;"))


def visible(text: str) -> str:
    """``text`` with every character XML cannot (or should not) carry replaced by
    ``[U+XXXX]``, so it is shown rather than dropped and cannot break the part."""
    return _ILLEGAL.sub(lambda m: "[U+%04X]" % ord(m.group(0)), str(text))


def _text(text: str) -> str:
    out = visible(text)
    for raw, ent in _ESC:
        out = out.replace(raw, ent)
    return out


# ── runs and paragraphs ──────────────────────────────────────────────────────

def _run(text: str, rpr: str = "") -> str:
    """One run: ``\\n`` becomes a line break and ``\\t`` a tab, inside the same run."""
    inner: List[str] = []
    for i, line in enumerate(str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")):
        if i:
            inner.append("<w:br/>")
        for j, seg in enumerate(line.split("\t")):
            if j:
                inner.append("<w:tab/>")
            if seg:
                inner.append('<w:t xml:space="preserve">%s</w:t>' % _text(seg))
    return "<w:r>%s%s</w:r>" % (rpr, "".join(inner))


def _para(text: str, style: str, *, bold: bool = False, numbered: bool = False) -> str:
    ppr = '<w:pStyle w:val="%s"/>' % style
    if numbered:
        ppr += '<w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr>'
    rpr = "<w:rPr><w:b/><w:bCs/></w:rPr>" if bold else ""
    return "<w:p><w:pPr>%s</w:pPr>%s</w:p>" % (ppr, _run(text, rpr) if text else "")


_TONE_STYLE = {"body": "Normal", "note": "OWNote", "withheld": "OWWithheld",
               "disclaimer": "OWDisclaimer"}
_HEADING_STYLE = {1: "Heading1", 2: "Heading2", 3: "Heading3"}


def _column_widths(t: cnapp_doc.Table) -> List[int]:
    fr = t.fractions()
    w = [max(1, int(round(f * CONTENT_W))) for f in fr]
    w[-1] += CONTENT_W - sum(w)          # rounding lands on the last column
    if w[-1] < 1:                        # pathological fractions: fall back to equal
        w = [CONTENT_W // len(fr)] * len(fr)
    return w


_BORDER = 'w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"'


def _table(t: cnapp_doc.Table) -> str:
    widths = _column_widths(t)
    tblpr = ('<w:tblPr><w:tblW w:w="5000" w:type="pct"/>'
             '<w:tblBorders><w:top %s/><w:left %s/><w:bottom %s/><w:right %s/>'
             '<w:insideH %s/><w:insideV %s/></w:tblBorders>'
             '<w:tblLayout w:type="fixed"/>'
             '<w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="80" w:type="dxa"/>'
             '<w:bottom w:w="40" w:type="dxa"/><w:right w:w="80" w:type="dxa"/>'
             '</w:tblCellMar></w:tblPr>' % ((_BORDER,) * 6))
    grid = "<w:tblGrid>%s</w:tblGrid>" % "".join(
        '<w:gridCol w:w="%d"/>' % w for w in widths)

    def row(cells: Sequence[str], header: bool) -> str:
        trpr = "<w:trPr><w:tblHeader/></w:trPr>" if header else ""
        tcs = []
        for w, c in zip(widths, cells):
            shd = '<w:shd w:val="clear" w:color="auto" w:fill="E2E8F0"/>' if header else ""
            tcs.append('<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>%s</w:tcPr>%s</w:tc>'
                       % (w, shd, _para(c, "OWTableHead" if header else "OWTableText")))
        return "<w:tr>%s%s</w:tr>" % (trpr, "".join(tcs))

    # No cantSplit: a row taller than a page would be CLIPPED by Word rather than moved,
    # which is a silent truncation. Rows flow across pages; the header row repeats.
    return "<w:tbl>%s%s%s%s</w:tbl>" % (
        tblpr, grid, row(t.columns, True), "".join(row(r, False) for r in t.rows))


def _body(doc: cnapp_doc.Document) -> str:
    out = [_para(doc.title, "Title")]
    for b in doc.blocks:
        if isinstance(b, cnapp_doc.Heading):
            out.append(_para(b.text, _HEADING_STYLE[b.level]))
        elif isinstance(b, cnapp_doc.Paragraph):
            out.append(_para(b.text, _TONE_STYLE[b.tone], bold=b.bold))
        elif isinstance(b, cnapp_doc.Table):
            out.append(_table(b))
            out.append(_para("", "OWAfterTable"))   # a table never ends the body or abuts another
        elif isinstance(b, cnapp_doc.Bullets):
            out.extend(_para(it, "OWBullet", numbered=True) for it in b.items)
    return "".join(out)


# ── parts ────────────────────────────────────────────────────────────────────

def _document_xml(doc: cnapp_doc.Document) -> str:
    sect = ('<w:sectPr><w:footerReference w:type="default" r:id="rId3"/>'
            '<w:pgSz w:w="%d" w:h="%d"/>'
            '<w:pgMar w:top="%d" w:right="%d" w:bottom="%d" w:left="%d" w:header="720" '
            'w:footer="540" w:gutter="0"/></w:sectPr>'
            % (PAGE_W, PAGE_H, MARGIN, MARGIN, MARGIN, MARGIN))
    return (_DECL + '<w:document xmlns:w="%s" xmlns:r="%s"><w:body>%s%s</w:body></w:document>'
            % (NS_W, NS_R, _body(doc), sect))


def _footer_xml(doc: cnapp_doc.Document) -> str:
    lead = (doc.footer + "  |  page ") if doc.footer else "page "
    return (_DECL + '<w:ftr xmlns:w="%s" xmlns:r="%s"><w:p><w:pPr><w:pStyle w:val="Footer"/>'
            '</w:pPr>%s<w:fldSimple w:instr=" PAGE "><w:r><w:t>1</w:t></w:r></w:fldSimple>'
            '%s<w:fldSimple w:instr=" NUMPAGES "><w:r><w:t>1</w:t></w:r></w:fldSimple>'
            '</w:p></w:ftr>' % (NS_W, NS_R, _run(lead), _run(" of ")))


def _style(sid: str, name: str, *, ppr: str = "", rpr: str = "", based: str = "Normal",
           nxt: str = "", outline: bool = False) -> str:
    s = ['<w:style w:type="paragraph" w:styleId="%s"><w:name w:val="%s"/>' % (sid, name)]
    if based:
        s.append('<w:basedOn w:val="%s"/>' % based)
    if nxt:
        s.append('<w:next w:val="%s"/>' % nxt)
    s.append("<w:qFormat/>" if outline or sid == "Title" else "")
    if ppr:
        s.append("<w:pPr>%s</w:pPr>" % ppr)
    if rpr:
        s.append("<w:rPr>%s</w:rPr>" % rpr)
    s.append("</w:style>")
    return "".join(s)


def _bar(color: str, fill: str) -> str:
    return ('<w:pBdr><w:left w:val="single" w:sz="18" w:space="6" w:color="%s"/></w:pBdr>'
            '<w:shd w:val="clear" w:color="auto" w:fill="%s"/>' % (color, fill))


def _styles_xml() -> str:
    font = "Calibri"
    styles = [
        '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="%s" w:hAnsi="%s" '
        'w:eastAsia="%s" w:cs="%s"/><w:sz w:val="20"/><w:szCs w:val="20"/>'
        '<w:lang w:val="en-US"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr>'
        '<w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault>'
        '</w:docDefaults>' % (font, font, font, font),
        '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/>'
        '<w:qFormat/></w:style>',
        '<w:style w:type="character" w:default="1" w:styleId="DefaultParagraphFont">'
        '<w:name w:val="Default Paragraph Font"/><w:uiPriority w:val="1"/><w:semiHidden/>'
        '<w:unhideWhenUsed/></w:style>',
        '<w:style w:type="table" w:default="1" w:styleId="TableNormal"><w:name w:val="Normal Table"/>'
        '<w:uiPriority w:val="99"/><w:semiHidden/><w:unhideWhenUsed/><w:tblPr>'
        '<w:tblInd w:w="0" w:type="dxa"/><w:tblCellMar><w:top w:w="0" w:type="dxa"/>'
        '<w:left w:w="108" w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/>'
        '<w:right w:w="108" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>',
        '<w:style w:type="numbering" w:default="1" w:styleId="NoList"><w:name w:val="No List"/>'
        '<w:uiPriority w:val="99"/><w:semiHidden/><w:unhideWhenUsed/></w:style>',
        _style("Title", "Title", nxt="Normal",
               ppr='<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="4" w:color="38BDF8"/>'
                   '</w:pBdr><w:spacing w:after="240"/>',
               rpr='<w:b/><w:bCs/><w:color w:val="0B1120"/><w:sz w:val="40"/><w:szCs w:val="40"/>'),
        _style("Heading1", "heading 1", nxt="Normal", outline=True,
               ppr='<w:keepNext/><w:spacing w:before="320" w:after="120"/><w:outlineLvl w:val="0"/>',
               rpr='<w:b/><w:bCs/><w:color w:val="1E3A8A"/><w:sz w:val="30"/><w:szCs w:val="30"/>'),
        _style("Heading2", "heading 2", nxt="Normal", outline=True,
               ppr='<w:keepNext/><w:spacing w:before="240" w:after="80"/><w:outlineLvl w:val="1"/>',
               rpr='<w:b/><w:bCs/><w:color w:val="1E3A8A"/><w:sz w:val="25"/><w:szCs w:val="25"/>'),
        _style("Heading3", "heading 3", nxt="Normal", outline=True,
               ppr='<w:keepNext/><w:spacing w:before="200" w:after="60"/><w:outlineLvl w:val="2"/>',
               rpr='<w:b/><w:bCs/><w:color w:val="334155"/><w:sz w:val="21"/><w:szCs w:val="21"/>'),
        _style("OWNote", "MonitorCloud Note", ppr=_bar("94A3B8", "F1F5F9") + '<w:ind w:left="120"/>',
               rpr='<w:i/><w:iCs/><w:color w:val="334155"/><w:sz w:val="18"/><w:szCs w:val="18"/>'),
        _style("OWWithheld", "MonitorCloud Withheld", ppr=_bar("F5B53D", "FEF3C7") + '<w:ind w:left="120"/>',
               rpr='<w:color w:val="78350F"/><w:sz w:val="19"/><w:szCs w:val="19"/>'),
        _style("OWDisclaimer", "MonitorCloud Disclaimer", ppr=_bar("6366F1", "EEF2FF") + '<w:ind w:left="120"/>',
               rpr='<w:i/><w:iCs/><w:color w:val="312E81"/><w:sz w:val="18"/><w:szCs w:val="18"/>'),
        _style("OWTableText", "MonitorCloud Table Text", ppr='<w:spacing w:after="0" w:line="240" '
               'w:lineRule="auto"/>', rpr='<w:sz w:val="17"/><w:szCs w:val="17"/>'),
        _style("OWTableHead", "MonitorCloud Table Header", ppr='<w:keepNext/><w:spacing w:after="0"/>',
               rpr='<w:b/><w:bCs/><w:sz w:val="17"/><w:szCs w:val="17"/>'),
        _style("OWAfterTable", "MonitorCloud After Table", ppr='<w:spacing w:after="60"/>',
               rpr='<w:sz w:val="8"/><w:szCs w:val="8"/>'),
        _style("OWBullet", "MonitorCloud Bullet", ppr='<w:spacing w:after="40"/>'),
        _style("Footer", "footer", rpr='<w:color w:val="64748B"/><w:sz w:val="16"/><w:szCs w:val="16"/>'),
    ]
    return _DECL + '<w:styles xmlns:w="%s">%s</w:styles>' % (NS_W, "".join(styles))


def _numbering_xml() -> str:
    return (_DECL + '<w:numbering xmlns:w="%s"><w:abstractNum w:abstractNumId="0">'
            '<w:multiLevelType w:val="singleLevel"/><w:lvl w:ilvl="0"><w:start w:val="1"/>'
            '<w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/>'
            '<w:pPr><w:ind w:left="360" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'
            '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>' % NS_W)


def _content_types_xml() -> str:
    over = "".join('<Override PartName="%s" ContentType="%s"/>' % (p, t)
                   for p, t in sorted(CONTENT_TYPES.items()))
    return (_DECL + '<Types xmlns="%s">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.'
            'relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
            '%s</Types>' % (NS_CT, over))


def _rels_xml(rels: Sequence[Tuple[str, str, str]]) -> str:
    return (_DECL + '<Relationships xmlns="%s">%s</Relationships>' % (NS_PR, "".join(
        '<Relationship Id="%s" Type="%s" Target="%s"/>' % r for r in rels)))


def parts(doc: cnapp_doc.Document) -> List[Tuple[str, bytes]]:
    """Every (zip path, bytes) of the package, in the order they are written."""
    return [
        ("[Content_Types].xml", _content_types_xml()),
        ("_rels/.rels", _rels_xml([("rId1", REL_DOC, "word/document.xml")])),
        ("word/document.xml", _document_xml(doc)),
        ("word/styles.xml", _styles_xml()),
        ("word/numbering.xml", _numbering_xml()),
        ("word/footer1.xml", _footer_xml(doc)),
        ("word/_rels/document.xml.rels", _rels_xml([
            ("rId1", REL_STYLES, "styles.xml"),
            ("rId2", REL_NUMBERING, "numbering.xml"),
            ("rId3", REL_FOOTER, "footer1.xml")])),
    ]


def render(doc: cnapp_doc.Document) -> bytes:
    """The .docx bytes for ``doc``. Same document, same bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, xml in parts(doc):
            zi = zipfile.ZipInfo(name, date_time=_ZIP_EPOCH)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 0                    # ZipInfo defaults to the host's OS
            zi.external_attr = 0
            z.writestr(zi, xml.encode("utf-8"))
    return buf.getvalue()
