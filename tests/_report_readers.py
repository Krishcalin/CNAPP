"""Independent readers for the report renderers' output (P0.6).

The renderers are tested against these rather than against themselves: a reader that
re-used the writer's own escaping would agree with any mistake the writer made. So the
PDF reader below walks the cross-reference table from ``startxref``, checks every
offset, and tokenises content streams the way a viewer does; the DOCX reader opens the
zip and parses each part with ElementTree.
"""
from __future__ import annotations

import io
import re
import zipfile
import xml.etree.ElementTree as ET

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


# ── PDF ──────────────────────────────────────────────────────────────────────

class PdfError(AssertionError):
    pass


def pdf_objects(pdf: bytes) -> dict:
    """Parse ``pdf`` through its xref table: {object number: body bytes}.

    Raises PdfError unless the header, startxref, xref offsets, trailer and every
    stream's /Length are exactly right."""
    if not pdf.startswith(b"%PDF-1.4\n"):
        raise PdfError("missing %PDF-1.4 header")
    if not pdf.rstrip(b"\n").endswith(b"%%EOF"):
        raise PdfError("missing %%EOF")
    m = re.search(rb"startxref\n(\d+)\n%%EOF\n?$", pdf)
    if not m:
        raise PdfError("missing startxref")
    xref_at = int(m.group(1))
    if pdf[xref_at:xref_at + 5] != b"xref\n":
        raise PdfError("startxref %d does not point at the xref table" % xref_at)
    head = re.match(rb"xref\n0 (\d+)\n", pdf[xref_at:])
    if not head:
        raise PdfError("malformed xref subsection header")
    n = int(head.group(1))
    pos = xref_at + head.end()
    entries = [pdf[pos + 20 * i: pos + 20 * (i + 1)] for i in range(n)]
    if entries[0] != b"0000000000 65535 f\r\n":
        raise PdfError("object 0 must be the free-list head")
    objs = {}
    for i, e in enumerate(entries[1:], 1):
        em = re.fullmatch(rb"(\d{10}) (\d{5}) n\r\n", e)
        if not em:
            raise PdfError("xref entry %d is not 20 bytes of 'oooooooooo ggggg n\\r\\n': %r" % (i, e))
        off = int(em.group(1))
        tag = b"%d 0 obj\n" % i
        if pdf[off:off + len(tag)] != tag:
            raise PdfError("xref offset %d for object %d points at %r"
                           % (off, i, pdf[off:off + 20]))
        end = pdf.index(b"\nendobj\n", off)
        objs[i] = pdf[off + len(tag):end]
    trailer = pdf[pos + 20 * n:]
    tm = re.match(rb"trailer\n<< /Size (\d+) /Root (\d+) 0 R /Info (\d+) 0 R >>\n", trailer)
    if not tm or int(tm.group(1)) != n:
        raise PdfError("trailer /Size does not match the xref table: %r" % trailer[:80])
    if b"/Type /Catalog" not in objs[int(tm.group(2))]:
        raise PdfError("trailer /Root is not the catalog")
    for i, body in objs.items():
        sm = re.match(rb"<< /Length (\d+) >>\nstream\n", body)
        if sm:
            data = body[sm.end():]
            if not data.endswith(b"\nendstream"):
                raise PdfError("object %d's stream is not closed by EOL + endstream" % i)
            if len(data) - len(b"\nendstream") != int(sm.group(1)):
                raise PdfError("object %d's /Length %s is not its data length %d"
                               % (i, sm.group(1), len(data) - len(b"\nendstream")))
    return objs


def pdf_streams(pdf: bytes) -> list:
    """The content streams of every page, in page order."""
    objs = pdf_objects(pdf)
    pages = re.search(rb"/Kids \[ ([^\]]*) \]", objs[2]).group(1)
    out = []
    for ref in re.findall(rb"(\d+) 0 R", pages):
        page = objs[int(ref)]
        content = int(re.search(rb"/Contents (\d+) 0 R", page).group(1))
        body = objs[content]
        sm = re.match(rb"<< /Length (\d+) >>\nstream\n", body)
        out.append(body[sm.end(): sm.end() + int(sm.group(1))])
    return out


_DELIM = b"()<>[]{}/% \t\r\n"


def tokens(stream: bytes) -> list:
    """Tokenise a content stream: [("str", bytes) | ("name", bytes) | ("op"|"num", bytes)]."""
    out, i, n = [], 0, len(stream)
    while i < n:
        c = stream[i:i + 1]
        if c in b" \t\r\n":
            i += 1
        elif c == b"(":
            depth, i, buf = 1, i + 1, bytearray()
            while True:
                if i >= n:
                    raise PdfError("unterminated string")
                ch = stream[i]
                if ch == 0x5C:                                # backslash
                    nx = stream[i + 1:i + 2]
                    if nx.isdigit():
                        oct_ = re.match(rb"[0-7]{1,3}", stream[i + 1:i + 4]).group(0)
                        buf.append(int(oct_, 8))
                        i += 1 + len(oct_)
                        continue
                    buf += {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b",
                            b"f": b"\f"}.get(nx, nx)
                    i += 2
                    continue
                if ch == 0x28:
                    depth += 1
                elif ch == 0x29:
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                buf.append(ch)
                i += 1
            out.append(("str", bytes(buf)))
        elif c == b"/":
            j = i + 1
            while j < n and stream[j:j + 1] not in _DELIM:
                j += 1
            out.append(("name", stream[i + 1:j]))
            i = j
        else:
            j = i
            while j < n and stream[j:j + 1] not in _DELIM:
                j += 1
            if j == i:
                raise PdfError("unexpected delimiter %r at %d" % (c, i))
            tok = stream[i:j]
            out.append(("num" if re.fullmatch(rb"-?[0-9.]+", tok) else "op", tok))
            i = j
    return out


def pdf_strings(pdf: bytes, *, drop=()) -> list:
    """Every shown string (the operand of Tj), decoded from WinAnsi, in stream order.
    ``drop`` removes strings equal to one of its members (the page footer)."""
    out = []
    for s in pdf_streams(pdf):
        toks = tokens(s)
        for k, (kind, val) in enumerate(toks):
            if kind == "str" and k + 1 < len(toks) and toks[k + 1] == ("op", b"Tj"):
                text = val.decode("cp1252")
                if text not in drop and not re.fullmatch(r"page \d+ of \d+", text):
                    out.append(text)
    return out


def pdf_operators(pdf: bytes) -> set:
    return {v.decode() for s in pdf_streams(pdf) for k, v in tokens(s) if k == "op"}


# ── DOCX ─────────────────────────────────────────────────────────────────────

def docx_parts(docx: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(docx)) as z:
        return {n: z.read(n) for n in z.namelist()}


def paragraph_text(p) -> str:
    out = []
    for el in p.iter():
        if el.tag == W + "t":
            out.append(el.text or "")
        elif el.tag == W + "br":
            out.append("\n")
        elif el.tag == W + "tab":
            out.append("\t")
    return "".join(out)


def docx_paragraphs(docx: bytes) -> list:
    """The text of every body paragraph (cells included), in document order."""
    root = ET.fromstring(docx_parts(docx)["word/document.xml"])
    body = root.find(W + "body")
    return [paragraph_text(p) for p in body.iter(W + "p")]
