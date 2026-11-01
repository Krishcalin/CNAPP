"""The provider plugin conformance suite (F15 of docs/MULTICLOUD_ROADMAP.md, §9).

Three properties every provider plugin must hold, stated once, so each cloud is held to
the same bar:

  1. **Read only.** Every remote operation the plugin makes, in every mode below, is a
     read in that provider's own grammar.
  2. **Denied is never PASS.** With every read refused (except the one that establishes
     who the plugin is), the plugin reports no check as PASS and says that coverage is
     missing. A refusal that reads as "nothing wrong" is the false-clean this product
     exists to refuse.
  3. **Every page is read.** With every paginated listing split across two pages, the
     plugin reports exactly what it reports from one page. A plugin that stops at page
     one finds nothing on page two, and says nothing about it.

A provider supplies a HARNESS: something that can run its plugin against a fake of its
cloud in each mode and say which calls were reads. The AWS harness drives the AWS plugin
over the golden estates (tests/_fake_aws.py), and tests/test_plugin_conformance.py also
runs a stub provider and three deliberately broken ones, so each property is seen to
fail when it should.

What this does not prove: the properties hold for the code paths the harness's estates
reach. An estate that never scripts a resource never tests the pagination of its list.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, List, Protocol, Tuple

Row = Tuple[str, str, str]          # (check_id, resource, status)


@dataclass(frozen=True)
class Outcome:
    rows: FrozenSet[Row]
    calls: Tuple[str, ...]           # every remote operation, in order
    coverage_complete: bool          # the plugin's own claim that nothing was missed
    pages_split: int = 0             # how many responses paged mode actually split


class Harness(Protocol):
    name: str

    def scan(self, *, deny: bool = False, paged: bool = False) -> Outcome: ...

    def is_read(self, call: str) -> bool: ...


def read_only(h: Harness) -> List[str]:
    bad = set()
    for mode in ({}, {"deny": True}, {"paged": True}):
        bad |= {c for c in h.scan(**mode).calls if not h.is_read(c)}
    return sorted(bad)


def denied_is_never_pass(h: Harness) -> List[str]:
    out = h.scan(deny=True)
    bad = sorted(f"{cid} {res} reported PASS" for cid, res, st in out.rows if st == "PASS")
    if out.coverage_complete:
        bad.append("coverage is reported complete although every read was refused")
    return bad


def every_page_is_read(h: Harness) -> List[str]:
    whole, paged = h.scan(), h.scan(paged=True)
    if paged.pages_split == 0:
        return ["paged mode split nothing, so this property was not tested"]
    lost = sorted(whole.rows - paged.rows)
    gained = sorted(paged.rows - whole.rows)
    return ([f"lost on page two: {r}" for r in lost]
            + [f"only when paged: {r}" for r in gained])


PROPERTIES: Dict[str, Callable[[Harness], List[str]]] = {
    "read_only": read_only,
    "denied_is_never_pass": denied_is_never_pass,
    "every_page_is_read": every_page_is_read,
}


def violations(h: Harness) -> Dict[str, List[str]]:
    """Every property's violations for ``h``; an empty dict means it conforms."""
    return {name: v for name, prop in PROPERTIES.items() if (v := prop(h))}
