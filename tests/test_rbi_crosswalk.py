"""P0.9 — the Reserve Bank of India IT directions in the crosswalk.

Two documents, because the one the plan named was repealed while it was waiting:

* **RBI-MD-ITF-2023** — Reserve Bank of India (Information Technology Governance, Risk,
  Controls and Assurance Practices) Directions, 2023 (RBI/2023-24/107, November 7, 2023).
  Repealed on July 31, 2026 for every entity type it governed and gone from the RBI's
  Master Directions index; kept, and labelled superseded, for audits of earlier periods.
* **RBI-CTRRA-CB-2026** — its commercial-bank successor, the Cybersecurity, Technology:
  Risk, Resilience and Assurance Framework Directions, 2026 (RBI/DoS/2026-27/410), as
  updated on October 01, 2026.

Both are derived from the NIST 800-53 spine. No official NIST -> RBI crosswalk exists, so
every edge is this project's reading of one paragraph, and these tests hold each edge to
the paragraph numbering of the text itself: a target that names a paragraph or a lettered
sub-paragraph the direction does not have fails here.
"""
from __future__ import annotations

import io
import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import aws_live_scanner as als                               # noqa: E402
from engine import compliance_crosswalk as cx                            # noqa: E402

DOC = json.loads(io.open(os.path.join(ROOT, "compliance", "crosswalk.json"),
                         encoding="utf-8").read())
FRAMEWORKS = {f["id"]: f for f in DOC["frameworks"]}
CROSSWALK = DOC["crosswalk"]

RBI23, RBI26 = "RBI-MD-ITF-2023", "RBI-CTRRA-CB-2026"
URL23 = "https://www.rbi.org.in/scripts/BS_ViewMasDirections.aspx?id=12562"
URL26 = "https://www.rbi.org.in/scripts/BS_ViewMasDirections.aspx?id=13643"

#: The 2023 Direction's paragraphs 1-32 and the last lettered sub-paragraph each carries,
#: read from the text on rbi.org.in. A paragraph absent here has no lettered sub-paragraphs.
SUB_2023 = {1: "c", 2: "c", 3: "b", 4: "c", 5: "b", 6: "d", 7: "d", 8: "c", 9: "e", 11: "c",
            12: "h", 13: "d", 15: "c", 17: "b", 18: "c", 19: "c", 20: "d", 21: "c", 23: "d",
            24: "d", 25: "c", 26: "f", 27: "e", 28: "b", 29: "j", 30: "f"}
#: The 2026 Directions run 1-233; the only numbered sub-items an edge cites are 98's (1)-(4).
SUB_2026 = {98: 4}


def _edges(fid):
    return {n: e[fid] for n, e in CROSSWALK.items() if fid in e}


# ── the documents ───────────────────────────────────────────────────────────────
def test_both_directions_are_registered_as_derived_financial_frameworks():
    for fid in (RBI23, RBI26):
        fw = FRAMEWORKS[fid]
        assert fw["native"] is False and fw["family"] == "financial"
        assert fw["authority"] == "Reserve Bank of India"
        assert any(s.startswith("https://www.rbi.org.in/") for s in fw["sources"])


def test_the_2023_direction_is_cited_exactly_and_labelled_superseded():
    fw = FRAMEWORKS[RBI23]
    d = fw["description"]
    assert "Information Technology Governance, Risk, Controls and Assurance Practices" in d
    assert "RBI/2023-24/107" in d and "DoS.CO.CSITEG/SEC.7/31.01.015/2023-24" in d
    assert "November 7, 2023" in d and "April 1, 2024" in d
    assert "SUPERSEDED" in d and "July 31, 2026" in d
    assert fw["catalog_size"] == 32 and URL23 in fw["sources"]


def test_the_2026_directions_are_the_commercial_bank_text_as_updated():
    fw = FRAMEWORKS[RBI26]
    d = fw["description"]
    assert "RBI/DoS/2026-27/410" in d and "DoS.CO.CSITEG.4/31.01.015/2026-27" in d
    assert "July 31, 2026" in d and "October 01, 2026" in d
    assert "Commercial banks only" in d
    assert fw["catalog_size"] == 233 and URL26 in fw["sources"]


# ── every edge cites a paragraph the text has ───────────────────────────────────
@pytest.mark.parametrize("target", sorted({t for e in _edges(RBI23).values()
                                           for t in e["targets"]}))
def test_every_2023_target_is_a_real_paragraph(target):
    m = re.fullmatch(r"(\d+)(?:\(([a-z])\))?", target)
    assert m, target
    para, letter = int(m.group(1)), m.group(2)
    assert 4 <= para <= 30, f"{target}: chapters I and VII carry no control"
    if letter:
        assert para in SUB_2023 and letter <= SUB_2023[para], target
    else:
        assert para not in SUB_2023, f"{target}: cite the lettered sub-paragraph"


@pytest.mark.parametrize("target", sorted({t for e in _edges(RBI26).values()
                                           for t in e["targets"]}))
def test_every_2026_target_is_a_real_paragraph(target):
    m = re.fullmatch(r"(\d+)(?:\((\d+)\))?", target)
    assert m, target
    para, item = int(m.group(1)), m.group(2)
    assert 7 <= para <= 229, f"{target}: chapter I and the repeal chapter carry no control"
    if item:
        assert para in SUB_2026 and 1 <= int(item) <= SUB_2026[para], target


@pytest.mark.parametrize("fid,url", [(RBI23, URL23), (RBI26, URL26)])
def test_every_edge_carries_a_note_a_tier_and_its_source(fid, url):
    edges = _edges(fid)
    assert len(edges) >= 20
    for nist, e in edges.items():
        assert e["confidence"] in ("high", "medium", "low"), nist
        assert len(e["note"]) > 30 and e["targets"], nist
        assert e["sources"] == [url], nist
        for t in e["targets"]:
            assert t.split("(")[0] in e["note"], f"{fid} {nist}: the note does not cite {t}"


def test_the_edges_stay_inside_the_frozen_nist_universe():
    universe = set(DOC["nist_universe"])
    assert set(_edges(RBI23)) <= universe and set(_edges(RBI26)) <= universe
    # the loader is the production guard; it must still accept the file
    xw, fw, _ = cx.load_crosswalk(nist_universe=als._nist_universe_from_map(als.COMPLIANCE_MAP))
    assert RBI23 in fw and RBI26 in fw


# ── the readings an auditor would check first ───────────────────────────────────
def test_privileged_mfa_lands_on_the_mfa_paragraphs():
    """2026's 110 makes MFA MANDATORY for privileged users of critical systems: high. The
    2023 text asks it 'basis the RE's risk assessment' and of critical systems only, where
    IA-2(1) asks it of every privileged account, so that edge is medium (review 2026-11-11)."""
    assert _edges(RBI23)["IA-2(1)"]["targets"] == ["19(c)"]
    assert _edges(RBI26)["IA-2(1)"]["targets"] == ["110"]
    assert _edges(RBI26)["IA-2(1)"]["confidence"] == "high"
    assert _edges(RBI23)["IA-2(1)"]["confidence"] == "medium"
    assert "risk assessment" in _edges(RBI23)["IA-2(1)"]["note"]


def test_dormant_accounts_only_exist_in_the_2026_text():
    """The 2023 Direction has no dormant-account clause; 2026 paragraph 112 does. An edge
    invented for symmetry would be exactly the fabrication this test file guards against."""
    assert "AC-2(3)" not in _edges(RBI23)
    assert _edges(RBI26)["AC-2(3)"]["targets"] == ["112"]


def test_nothing_maps_where_the_text_says_nothing():
    for nist in ("AC-14", "SC-20", "SC-12(1)", "AU-5"):
        assert nist not in _edges(RBI23) and nist not in _edges(RBI26), nist


# ── the fold: an AWS failure reaches the RBI paragraphs, with provenance ────────
def test_a_failing_nist_control_fails_the_rbi_paragraphs_it_maps_to():
    xw, fw, _ = cx.load_crosswalk()
    card = {"NIST": {"failed_controls": ["IA-2(1)"]}}
    derived = als.crosswalk_scorecard(card, xw, fw)
    assert "110" in derived[RBI26]["failed_controls"]
    assert "19(c)" in derived[RBI23]["failed_controls"]
    prov = derived[RBI26]["control_provenance"]["110"]
    assert "IA-2(1)" in prov["via_nist"] and prov["sources"] == [URL26]


def test_the_frameworks_endpoint_lists_them():
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    svc = PlatformService(registry=AccountRegistry.open(":memory:"),
                          results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                          secret_reader=lambda r: "x", clock=lambda: 1)
    ids = {f["id"] for f in svc.list_compliance_frameworks()["frameworks"]}
    assert {RBI23, RBI26, "DISA-STIG-K8S"} <= ids


def test_the_console_sample_carries_the_same_reference_data():
    """Sample mode derives the crosswalk in the browser from this copy. It had drifted 12
    frameworks behind; held equal now, so a framework added to the spine reaches the
    offline console too."""
    sample = json.loads(io.open(os.path.join(ROOT, "frontend", "public", "sample",
                                             "crosswalk.json"), encoding="utf-8").read())
    assert sample == DOC
