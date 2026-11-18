"""The NIST universe widened with IA-8, AC-20 and CA-3 (Phase 1, compliance half;
docs/MULTICLOUD_ROADMAP.md section 8, decision #8).

THE UNIVERSE IS DERIVED, NOT DECLARED. ``compliance/crosswalk.json`` may only reference a
NIST control that some check carries (``_nist_universe_from_map``), so widening it meant
finding the checks that had been carrying a neighbouring control for want of the right
one: a grant to an account outside the estate was "access enforcement" (AC-3) when NIST
calls it the use of an external system (AC-20); a peering into another account's VPC was
"boundary protection" (SC-7) when NIST calls it an information exchange between systems
(CA-3); a workload authenticated by an external issuer was AC-3 when NIST calls that a
non-organizational principal (IA-8). Eight AWS checks and two Azure checks moved.

WHAT IS PINNED HERE
  * the three controls are in the universe because checks carry them, on AWS (where the
    universe comes from) and on Azure (where the derived scorecard reads them);
  * the edges read from a primary source are what that source says, and the edges a
    primary source RULES OUT are absent: SP 800-171 has no IA-8 (federal-only), and CMMC
    Level 2 has neither IA-8 nor CA-3 (FED and NFO in Rev 2's Appendix E);
  * every new edge explains itself, and a high-confidence edge names what was read;
  * the console's bundled copy of the crosswalk is the file, byte for byte.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_live_scanner as als                               # noqa: E402
from engine import compliance_crosswalk as cx                            # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NEW = ("IA-8", "AC-20", "CA-3")

#: check -> (the control it carried, the control it carries now)
RETAGGED_AWS = {
    "S3-10": ("AC-3", "AC-20"), "KMS-04": ("AC-6", "AC-20"), "LMB-14": ("AC-3", "AC-20"),
    "EXTACCESS-02": ("AC-3", "AC-20"), "NHI-04": ("AC-3", "AC-20"),
    "NHI-05": ("AC-3", "IA-8"),
    "VPC-06": ("SC-7", "CA-3"), "SNS-04": ("SC-8", "CA-3"),
}


def _file():
    with open(cx._DEFAULT_PATH, encoding="utf-8") as f:
        return json.load(f)


# ── the universe ─────────────────────────────────────────────────────────────

def test_the_universe_holds_the_three_because_aws_checks_carry_them():
    universe = als._nist_universe_from_map(als.COMPLIANCE_MAP)
    assert set(NEW) <= universe
    assert len(universe) == 42, sorted(universe)
    carriers = {c: sorted(cid for cid, m in als.COMPLIANCE_MAP.items() if m.get("NIST") == c)
                for c in NEW}
    assert carriers == {
        "IA-8": ["NHI-05"],
        "AC-20": ["EXTACCESS-02", "KMS-04", "LMB-14", "NHI-04", "S3-10"],
        "CA-3": ["SNS-04", "VPC-06"],
    }
    for cid, (was, now) in RETAGGED_AWS.items():
        assert als.COMPLIANCE_MAP[cid]["NIST"] == now, cid
        # the control each check left still has carriers, so nothing fell out of the universe
        assert any(m.get("NIST") == was for m in als.COMPLIANCE_MAP.values()), was


def test_the_public_and_mixed_cases_stay_where_they_were():
    """A public grant is access enforcement, not an external system: the retag took only
    the checks whose subject is a named outside party."""
    assert als.COMPLIANCE_MAP["EXTACCESS-01"]["NIST"] == "AC-3"
    assert als.COMPLIANCE_MAP["CNT-03"]["NIST"] == "AC-3"      # public OR external: public leads
    assert als.COMPLIANCE_MAP["SEC-05"]["NIST"] == "AC-3"
    assert als.COMPLIANCE_MAP["VPC-07"]["NIST"] == "SC-7"      # the filtering on a peering
    assert als.COMPLIANCE_MAP["SNS-03"]["NIST"] == "AC-3"      # plain HTTP is not an exchange partner
    assert als.COMPLIANCE_MAP["COG-05"]["NIST"] == "AC-14"     # anonymous: no identification at all


def test_the_azure_checks_carry_them_too():
    from engine import azure_entra, azure_graph
    assert azure_entra.DEFS["AZ-ENT-05"].compliance["NIST"] == "IA-8"
    assert azure_entra.DEFS["AZ-ENT-06"].compliance["NIST"] == "AC-2"     # guest permissions: unchanged
    path06 = next(d for d in azure_graph.DEFS.values() if d.id == "AZ-PATH-06")
    path03 = next(d for d in azure_graph.DEFS.values() if d.id == "AZ-PATH-03")
    assert path06.compliance["NIST"] == "AC-20"
    assert path03.compliance["NIST"] == "SC-7"                            # the other paths: unchanged
    assert {k: v for k, v in path06.compliance.items() if k != "NIST"} == \
        {k: v for k, v in path03.compliance.items() if k != "NIST"}


def test_the_data_file_declares_the_derived_universe():
    assert set(_file()["nist_universe"]) == als._nist_universe_from_map(als.COMPLIANCE_MAP)
    xw, fw, _ = cx.load_crosswalk(nist_universe=als._nist_universe_from_map(als.COMPLIANCE_MAP))
    assert set(NEW) <= set(xw)


# ── what the primary sources say, and rule out ───────────────────────────────

def test_sp_800_171_rev_3_edges_are_nists_own_source_control_citations():
    xw = _file()["crosswalk"]
    assert xw["AC-20"]["NIST-800-171-R3"]["targets"] == ["03.01.20"]
    assert xw["CA-3"]["NIST-800-171-R3"]["targets"] == ["03.12.05"]
    assert "NIST-800-171-R3" not in xw["IA-8"], \
        "IA-8 is federal-only (FED) in NIST's 800-53-to-171 tailoring; an edge here would be invented"


def test_cmmc_edges_follow_rev_2_appendix_d_and_e():
    xw = _file()["crosswalk"]
    assert xw["AC-20"]["CMMC-2-L2"]["targets"] == ["AC.L2-3.1.20", "AC.L2-3.1.21"]
    assert "CMMC-2-L2" not in xw["CA-3"], "CA-3 is NFO in SP 800-171 Rev 2 Appendix E"
    assert "CMMC-2-L2" not in xw["IA-8"], "IA-8 is FED in SP 800-171 Rev 2 Appendix E"


def test_iso_edges_follow_nists_appendix_h_through_isos_correspondence():
    xw = _file()["crosswalk"]
    # Rev 4 Appendix H, Table H-1: IA-8 -> A.9.2.1; AC-20 -> A.11.2.6, A.13.1.1, A.13.2.1;
    # CA-3 -> A.13.1.2, A.13.2.1, A.13.2.2. ISO/IEC 27002:2022 Annex B carries them to 2022.
    assert xw["IA-8"]["ISO-27017-2015"]["targets"][0] == "9.2.1"
    assert xw["AC-20"]["ISO-27017-2015"]["targets"] == ["11.2.6", "13.1.1", "13.2.1"]
    assert xw["CA-3"]["ISO-27017-2015"]["targets"] == ["13.1.2", "13.2.1", "13.2.2"]
    assert xw["IA-8"]["ISO-27001-2022"]["targets"][0] == "A.5.16"
    assert xw["AC-20"]["ISO-27001-2022"]["targets"] == ["A.5.14", "A.7.9", "A.8.20"]
    assert xw["CA-3"]["ISO-27001-2022"]["targets"] == ["A.5.14", "A.8.21"]
    for c in NEW:
        assert xw[c]["ISO-27001-2022"]["confidence"] == "high"
        assert any("800-53r4" in s for s in xw[c]["ISO-27001-2022"]["sources"])


def test_the_cra_gains_only_the_identification_edge():
    xw = _file()["crosswalk"]
    assert xw["IA-8"]["EU-CRA"]["targets"] == ["I(d)"]
    assert "EU-CRA" not in xw["AC-20"] and "EU-CRA" not in xw["CA-3"], \
        "Annex I has no external-system or interconnection requirement for a product"


def test_fedramp_edges_are_the_moderate_baseline_members():
    xw = _file()["crosswalk"]
    assert xw["IA-8"]["FEDRAMP-MOD"]["targets"] == ["IA-8", "IA-8(1)", "IA-8(2)", "IA-8(4)"]
    assert xw["AC-20"]["FEDRAMP-MOD"]["targets"] == ["AC-20", "AC-20(1)", "AC-20(2)"]
    assert xw["CA-3"]["FEDRAMP-MOD"]["targets"] == ["CA-3"]


def test_attack_edges_are_ctids_cloud_techniques():
    xw = _file()["crosswalk"]
    expected = {"IA-8": {"T1087.004", "T1528", "T1530", "T1537", "T1538"},
                "AC-20": {"T1078.004", "T1021.007", "T1133", "T1098.001", "T1098.003", "T1136.003"},
                "CA-3": {"T1041", "T1048", "T1078", "T1567"}}
    for c, techniques in expected.items():
        edge = xw[c]["ATTACK-CLOUD"]
        assert set(edge["targets"]) == techniques
        assert edge["confidence"] == "high"
        assert any("mappings-explorer" in s for s in edge["sources"])


def test_the_csa_ccm_targets_resolve_in_the_matrix_this_repository_ships():
    import yaml
    xw = _file()["crosswalk"]
    with open(os.path.join(ROOT, "compliance", "ccm", "ownership.yaml"), encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    ids = {row["control_id"] for section in doc["content"] for row in section["content"]}
    for c in NEW:
        for t in xw[c]["CSA-CCM-4"]["targets"]:
            assert t in ids, t


# ── every new edge explains itself ───────────────────────────────────────────

def test_every_new_edge_has_a_note_and_a_tier_and_a_high_one_names_its_source():
    data = _file()
    frameworks = {f["id"]: f for f in data["frameworks"]}
    for c in NEW:
        edges = data["crosswalk"][c]
        assert len(edges) >= 24, (c, len(edges))
        for fid, edge in edges.items():
            assert not frameworks[fid]["native"], (c, fid)
            assert edge["confidence"] in ("high", "medium", "low"), (c, fid)
            assert len(edge["note"]) >= 40, (c, fid, edge["note"])
            if edge["confidence"] == "high":
                # a high tier means a mapping was READ: NIST's own, CTID's, the baseline, or
                # the Security Rule's text (HIPAA cites the rule at framework level)
                assert edge.get("sources") or fid == "HIPAA-SECURITY", (c, fid)
            else:
                judged = "Judged from the control text" in edge["note"]
                assert judged or edge.get("sources") or edge["confidence"] == "low" \
                    or fid in ("HIPAA-SECURITY", "PIPEDA", "CIS-AWS-FOUNDATIONS-3"), (c, fid)


def test_a_failing_retagged_check_fails_the_derived_controls_it_now_feeds():
    """The point of the widening: a bucket shared with an outside account now fails the
    external-systems requirement of every derived framework, not an access-control one."""
    universe = als._nist_universe_from_map(als.COMPLIANCE_MAP)
    xw, fw, _ = cx.load_crosswalk(nist_universe=universe)
    # built as the scanner's _add builds it: the tags come from COMPLIANCE_MAP
    card = als.compliance_scorecard([als.Result("FAIL", "S3-10", "S3", "b", "shared",
                                                compliance=als.COMPLIANCE_MAP["S3-10"])])
    assert "AC-20" in card["NIST"]["failed_controls"]
    assert "AC-3" not in card["NIST"]["failed_controls"]
    derived = als.crosswalk_scorecard(card, xw, fw, nist_universe=universe)
    assert "03.01.20" in derived["NIST-800-171-R3"]["failed_controls"]
    assert "AC.L2-3.1.20" in derived["CMMC-2-L2"]["failed_controls"]
    assert {"A.5.14", "A.7.9", "A.8.20"} <= set(derived["ISO-27001-2022"]["failed_controls"])
    assert "AC-20" in derived["FEDRAMP-MOD"]["failed_controls"]


# ── the console's copy ───────────────────────────────────────────────────────

def test_the_console_bundles_the_same_crosswalk_byte_for_byte():
    sample = os.path.join(ROOT, "frontend", "public", "sample", "crosswalk.json")
    with open(cx._DEFAULT_PATH, "rb") as a, open(sample, "rb") as b:
        assert a.read() == b.read(), \
            "frontend/public/sample/crosswalk.json is the compliance file, copied; copy it again"


# ── compliance, second half: the NIST High baseline (Phase 2) ────────────────
HIGH = "NIST-800-53B-HIGH"


def test_every_control_of_the_universe_is_in_the_nist_high_baseline_and_says_where_it_was_read():
    """All 42 were looked up in NIST's own OSCAL profile of the High baseline. Each edge is
    the control itself, at high confidence, and cites the file it was read from."""
    doc = _file()
    (fw,) = [f for f in doc["frameworks"] if f["id"] == HIGH]
    assert fw["authority"] == "NIST" and fw["near_identity"] is True and fw["native"] is False
    assert any("HIGH-baseline_profile.json" in s for s in fw["sources"])
    for ctrl in doc["nist_universe"]:
        edge = doc["crosswalk"][ctrl][HIGH]
        assert edge["targets"] == [ctrl] and edge["confidence"] == "high", ctrl
        assert any("HIGH-baseline_profile.json" in s for s in edge["sources"]), ctrl


def test_fedramp_high_is_not_claimed():
    """FedRAMP High is tailored from the NIST High baseline and is not the same list. Its
    baseline could not be read from a primary source, so no framework and no edge names
    it: the absence is the record."""
    doc = _file()
    ids = {f["id"] for f in doc["frameworks"]}
    assert not [i for i in ids if "FEDRAMP" in i and "HIGH" in i]
    assert not [fw for edges in doc["crosswalk"].values() for fw in edges
                if "FEDRAMP" in fw and "HIGH" in fw]
    (fw,) = [f for f in doc["frameworks"] if f["id"] == HIGH]
    assert "not FedRAMP High" in fw["description"]
