#!/usr/bin/env python3
"""cnapp_doc.py — the document model both report renderers draw from (P0.6).

A report is built ONCE, as a sequence of the blocks below, and then rendered to DOCX
(``cnapp_docx``) and PDF (``cnapp_pdf``). Neither renderer decides what a report says:
they only decide how a heading, a paragraph, a table or a list looks. That split is the
point. A withheld grade, a "not available" input or a declared row cap is a fact about
the report, so it lives here, in the model, where both formats inherit it; a renderer
that had to remember it separately could forget it in one format and not the other.

Four block kinds are enough for every template, and every renderer handles all four:

  * ``Heading``    — level 1..3.
  * ``Paragraph``  — body text, or one of the TONES a reader must not skim past:
                     ``note`` (context), ``withheld`` (a figure this report refuses to
                     state, with its reason), ``disclaimer`` (what a figure does not
                     claim). A tone is rendered visibly differently in both formats.
  * ``Table``      — a header row, string cells and relative column widths.
  * ``Bullets``    — a flat list.

All text is plain ``str``. Escaping is the renderer's job and only the renderer's: the
model never holds markup, so finding text from a scanned account (a tag value, a
resource name) can never be read as structure by either format.

Pure: stdlib only, no I/O, no clock.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Sequence, Tuple, Union

#: Paragraph tones. ``body`` is ordinary text; the others are rendered so a reader sees
#: them as qualifications rather than prose.
TONES = ("body", "note", "withheld", "disclaimer")


@dataclass(frozen=True)
class Heading:
    text: str
    level: int = 1

    def __post_init__(self):
        if self.level not in (1, 2, 3):
            raise ValueError("heading level must be 1, 2 or 3, not %r" % (self.level,))


@dataclass(frozen=True)
class Paragraph:
    text: str
    tone: str = "body"
    bold: bool = False

    def __post_init__(self):
        if self.tone not in TONES:
            raise ValueError("unknown paragraph tone %r (one of %s)" % (self.tone, TONES))


@dataclass(frozen=True)
class Table:
    """``columns`` names the header row; every row has exactly that many cells.

    ``widths`` are relative (they are normalised by each renderer to its own page);
    absent, every column is equal. A cell is always a string: the model has already
    decided how a number, a withheld figure or a missing value reads."""
    columns: Tuple[str, ...]
    rows: Tuple[Tuple[str, ...], ...] = ()
    widths: Optional[Tuple[float, ...]] = None

    def __post_init__(self):
        n = len(self.columns)
        if n == 0:
            raise ValueError("a table needs at least one column")
        for i, r in enumerate(self.rows):
            if len(r) != n:
                raise ValueError("row %d has %d cells, the table has %d columns"
                                 % (i, len(r), n))
            for c in r:
                if not isinstance(c, str):
                    raise TypeError("row %d holds a %s; cells are strings"
                                    % (i, type(c).__name__))
        if self.widths is not None:
            if len(self.widths) != n or any(w <= 0 for w in self.widths):
                raise ValueError("widths must be %d positive numbers" % n)

    def fractions(self) -> Tuple[float, ...]:
        w = self.widths or tuple(1.0 for _ in self.columns)
        total = float(sum(w))
        return tuple(x / total for x in w)


@dataclass(frozen=True)
class Bullets:
    items: Tuple[str, ...] = ()


Block = Union[Heading, Paragraph, Table, Bullets]


@dataclass(frozen=True)
class Document:
    """A rendered report's content. ``title`` and ``footer`` appear on every page (PDF)
    or in the document's footer (DOCX); ``blocks`` is the body, in order."""
    title: str
    blocks: Tuple[Block, ...] = field(default_factory=tuple)
    footer: str = ""

    def __post_init__(self):
        for b in self.blocks:
            if not isinstance(b, (Heading, Paragraph, Table, Bullets)):
                raise TypeError("not a document block: %r" % (b,))


def table(columns: Sequence[str], rows: Sequence[Sequence[str]],
          widths: Optional[Sequence[float]] = None) -> Table:
    """A ``Table`` from any sequences (lists are convenient to build, tuples are what a
    frozen block holds)."""
    return Table(tuple(columns), tuple(tuple(r) for r in rows),
                 tuple(widths) if widths is not None else None)


def plain_text(doc: Document) -> Tuple[str, ...]:
    """Every string a reader would see, in order: the title, then each block's text.

    Both renderers are tested against this, which is how "DOCX and PDF cannot disagree"
    is a test rather than a hope: each format's extracted text must carry every one of
    these strings."""
    out = [doc.title]
    for b in doc.blocks:
        if isinstance(b, (Heading, Paragraph)):
            out.append(b.text)
        elif isinstance(b, Table):
            out.extend(b.columns)
            for r in b.rows:
                out.extend(r)
        elif isinstance(b, Bullets):
            out.extend(b.items)
    if doc.footer:
        out.append(doc.footer)
    return tuple(out)
