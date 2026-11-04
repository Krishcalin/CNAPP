"""engine/azure_cis_map — the CIS Microsoft Azure Foundations mapping, and the checks that
cite it (Phase 1, Azure A; roadmap §8).

What is pinned: the catalogue is the 127 recommendations of edition 6.0.0, by number and
the benchmark's own level and status; every recommendation has a verdict; a recommendation
a check owns names that check, the check exists, can fail, and cites exactly that number,
and no Azure check cites a number the mapping does not give it; what has no check says why;
the framework is registered at the same edition; and docs/CIS_AZURE_BENCHMARK.md is the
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
from engine import azure_checks, azure_cis, azure_cis_map as M           # noqa: E402,F401
from engine import azure_graph                                           # noqa: E402


def test_the_catalogue_is_the_127_recommendations_of_edition_6():
    recs = M.recommendations()
    assert len(recs) == len(set(recs)) == 127 and M.VERSION == "6.0.0"
    assert recs[0] == "2.1.1" and recs[-1] == "9.3.11"
    assert not [r for r in recs if r.split(".")[0] in ("1", "4")]  # 6.0.0 numbers none there
    levels = [row[1] for row in M.RECOMMENDATIONS.values()]
    assert (levels.count(M.L1), levels.count(M.L2)) == (74, 53)    # Tenable's 6.0.0 counts
    status = [row[2] for row in M.RECOMMENDATIONS.values()]
    assert (status.count(M.AUTOMATED), status.count(M.MANUAL)) == (89, 38)


def test_the_sections_add_up_to_the_catalogue():
    assert sum(n for _s, _w, n in M.SECTIONS) == 127
    for sec, _what, n in M.SECTIONS:
        deeper = [s for s, _w, _n in M.SECTIONS if s.startswith(sec + ".")]
        held = [r for r in M.RECOMMENDATIONS if r.startswith(sec + ".")
                and not any(r.startswith(d + ".") for d in deeper)]
        assert len(held) == n, sec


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


def test_every_owned_recommendation_names_a_registered_azure_check_that_cites_it():
    azure = D.for_provider("azure")
    homes = M.homes()
    for cid, number in homes.items():
        assert cid in azure, cid
        assert azure[cid].compliance.get("CIS-AZURE") == number, cid
    cited = {cid: d.compliance["CIS-AZURE"] for cid, d in azure.items()
             if "CIS-AZURE" in d.compliance}
    assert cited == homes                     # no Azure check cites a number it was not given
    assert not {c for c in azure if c in D.for_provider("aws")}


def test_every_new_check_owns_a_recommendation_and_every_owner_can_fail():
    assert set(azure_cis.CHECKS) <= set(M.homes())
    owners = {c for row in M.RECOMMENDATIONS.values() if row[3] in M.OWNING for c in row[4]}
    assert owners == set(M.homes())


def test_the_framework_is_registered_at_the_mapped_edition():
    doc = json.load(open(os.path.join(ROOT, "compliance", "crosswalk.json"), encoding="utf-8"))
    (fw,) = [f for f in doc["frameworks"] if f["id"] == M.FRAMEWORK]
    assert fw["native"] is True and fw["version"] == M.VERSION
    assert fw["catalog_size"] == len(M.RECOMMENDATIONS)
    c = M.counts()
    assert f"{c[M.COVERED] + c[M.NARROWED]} by an AZ- check" in fw["description"]


def test_the_document_is_what_the_mapping_renders():
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "cis_azure_benchmark.py"),
                          "--check"], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0, out.stdout + out.stderr


def test_the_built_in_role_ids_are_microsofts():
    """User Access Administrator was 18d7d88d-d35e-4fb4-a5c3-7773c4a72abd here, which is no
    role at all: every real UAA assignment was invisible to path #1 and to AZ-RBAC-01's
    predecessors. The ids are Microsoft Learn's (Azure built-in roles), and test_azure_iac
    holds the same table for the roles the IaC must never grant."""
    from test_azure_iac import WRITE_ROLES
    assert azure_graph.USER_ACCESS_ADMIN == WRITE_ROLES["User Access Administrator"] == \
        "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
    assert azure_graph.OWNER == "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
    assert azure_graph.CONTRIBUTOR == "b24988ac-6180-42a0-ab88-20f7382dd24c"
    assert azure_graph.READER == "acdd72a7-3385-48ef-bd42-f606fba81ae7"
    assert azure_cis.VM_LOGIN_ROLES == {
        "1c0163c0-47e6-4577-8991-ea5c82e286e4": "Virtual Machine Administrator Login",
        "fb879df8-f326-4884-b1cf-06f3ad86be52": "Virtual Machine User Login"}
