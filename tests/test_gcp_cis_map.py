"""engine/gcp_cis_map — the CIS Google Cloud Platform Foundation mapping, and the checks that
cite it (Phase 2, GCP; roadmap §8).

What is pinned: the catalogue is the 93 recommendations of edition 5.0.0, by number and
the benchmark's own level and status; every recommendation has a verdict; a recommendation
a check owns names that check, the check exists, can fail, and cites exactly that number,
and no GCP check cites a number the mapping does not give it; what has no check says why;
the framework is registered at the same edition; and docs/CIS_GCP_BENCHMARK.md is the
document the mapping renders.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from engine import aws_checkdef as D                                     # noqa: E402
from engine import gcp_checks, gcp_cis_map as M                          # noqa: E402,F401


def test_the_catalogue_is_the_93_recommendations_of_edition_5():
    recs = M.recommendations()
    assert len(recs) == len(set(recs)) == 93 and M.VERSION == "5.0.0"
    assert recs[0] == "1.1.1" and recs[-1] == "8.1"
    levels = [row[1] for row in M.RECOMMENDATIONS.values()]
    assert (levels.count(M.L1), levels.count(M.L2)) == (54, 39)     # Tenable's v5.0.0 counts
    status = [row[2] for row in M.RECOMMENDATIONS.values()]
    assert (status.count(M.AUTOMATED), status.count(M.MANUAL)) == (71, 22)  # Prowler's


def test_the_sections_add_up_to_the_catalogue():
    assert sum(n for _s, _w, n in M.SECTIONS) == 93
    for sec, _what, n in M.SECTIONS:
        deeper = [s for s, _w, _n in M.SECTIONS if s.startswith(sec + ".")]
        held = [r for r in M.RECOMMENDATIONS if r.startswith(sec + ".")
                and not any(r.startswith(d + ".") for d in deeper)]
        assert len(held) == n, sec


def test_the_renumbering_register_maps_v4_onto_v5_without_collision():
    targets = list(M.RENUMBERED.values())
    assert len(targets) == len(set(targets))
    assert set(targets) <= set(M.RECOMMENDATIONS)
    assert set(M.NEW_IN_5) <= set(M.RECOMMENDATIONS)
    assert not (set(M.NEW_IN_5) & set(targets)), "a new number cannot also be a renumbering target"
    # v4 had 84 items: 93 - 9 new
    assert len(M.RECOMMENDATIONS) - len(M.NEW_IN_5) == 84


def test_every_recommendation_has_a_verdict_and_says_why_when_it_has_no_check():
    for num, (label, _lvl, _st, verdict, checks, note) in M.RECOMMENDATIONS.items():
        assert verdict in M.VERDICTS and 10 <= len(label) <= 90, num
        if verdict in M.OWNING:
            assert checks, num
        else:
            assert not checks, num
        if verdict == M.BLOCKED:
            assert note in M.BLOCKERS, num
        elif verdict != M.COVERED:
            assert len(note) > 12, num
    assert set(M.BLOCKERS) == {r[5] for r in M.RECOMMENDATIONS.values() if r[3] == M.BLOCKED}


def test_every_owned_recommendation_names_a_registered_gcp_check_that_cites_it():
    gcp = D.for_provider("gcp")
    homes = M.homes()
    for cid, number in homes.items():
        assert cid in gcp, cid
        assert gcp[cid].compliance.get("CIS-GCP") == number, cid
    cited = {cid: d.compliance["CIS-GCP"] for cid, d in gcp.items() if "CIS-GCP" in d.compliance}
    assert cited == homes                    # no GCP check cites a number it was not given
    assert not {c for c in gcp if c in D.for_provider("aws")}


def test_every_owning_check_can_fail_in_the_exposed_estate():
    import _fake_gcp as F
    import _fake_gcp_ext_reads as XR
    from engine import gcp_inventory as I, gcp_reads
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    # the owning checks of 1.1.2, 1.3 and 2.16 decide from the declared reads beyond CAI,
    # answered here by the scripted fake the plugin harness scans with
    gcp_reads.collect_all(XR.exposed_reads(), snap, workspace=XR.exposed_reads(), customer=XR.CUSTOMER)
    failing = {r.check_id for r in gcp_checks.evaluate(snap).results if r.status == "FAIL"}
    never = sorted(c for c in M.homes() if c not in failing)
    assert never == [], f"owning checks that never FAIL on the exposed estate: {never}"


def test_the_framework_is_registered_at_the_mapped_edition():
    doc = json.load(open(os.path.join(ROOT, "compliance", "crosswalk.json"), encoding="utf-8"))
    (fw,) = [f for f in doc["frameworks"] if f["id"] == M.FRAMEWORK]
    assert fw["native"] is True and fw["version"] == M.VERSION
    assert fw["catalog_size"] == len(M.RECOMMENDATIONS)
    c = M.counts()
    assert f"{c[M.COVERED] + c[M.NARROWED]} by a GCP- check" in fw["description"]


def test_the_document_is_what_the_mapping_renders():
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "cis_gcp_benchmark.py"),
                          "--check"], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0, out.stdout + out.stderr
