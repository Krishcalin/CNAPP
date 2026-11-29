"""Checkov / KICS rule ids -> MonitorCloud check ids (P1.3), and the SARIF ingest that uses them.

The map is data that was verified against the engines' published catalogues on one day;
these tests keep it internally honest: every target is a real check, every id has the
engine's shape, the rules left out for being broader than the control stay out, and an
engine result is filed under the MonitorCloud control so two engines and MonitorCloud reporting
one misconfiguration at one line converge on one row.
"""
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import aws_ingest                                              # noqa: E402
from engine import cnapp_iac as I                                          # noqa: E402
from engine import cnapp_iac_rulemap as M                                  # noqa: E402
from engine import azure_checks, azure_cis, gcp_checks, k8s_checks         # noqa: E402

_CHECKOV = re.compile(r"^CKV2?_(AZURE|GCP|K8S|DOCKER)_\d+$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _known(cid):
    return (cid in azure_checks.DEFS or cid in azure_cis.DEFS or cid in gcp_checks.DEFS
            or cid in k8s_checks.DEFS or any(c.id == cid for c in I.checks_for()))


@pytest.mark.parametrize("rule", M.RULES, ids=lambda r: f"{r.engine}:{r.rule_id}")
def test_every_entry_is_well_formed_and_targets_a_real_check(rule):
    assert (_CHECKOV if rule.engine == "checkov" else _UUID).match(rule.rule_id)
    assert rule.controls and all(_known(c) for c in rule.controls), rule.controls
    assert set(rule.formats) <= set(I.FORMATS) and rule.formats
    if rule.engine == "kics":
        assert rule.name, "a KICS query is recorded with the queryName it was verified by"


def test_a_mapped_control_is_one_the_iac_scanner_decides_on_that_format():
    """So an engine's result and MonitorCloud's own land on the same control and format.
    The one exception is stated: GCP-STG-03 is not an IaC check (a file cannot fail it)."""
    iac = {(c.id, c.fmt) for c in I.checks_for()}
    missing = {(c, f) for r in M.RULES for c in r.controls for f in r.formats
               if (c, f) not in iac}
    assert missing == {("GCP-STG-03", "terraform")}


@pytest.mark.parametrize("engine, rid", [
    ("kics", "17f75827-0684-48f4-8747-61129c7e4198"),   # public storage: also network rules
    ("checkov", "CKV_AZURE_115"),                       # private cluster only
    ("kics", "599318f2-6653-4569-9e21-041d06c63a89"),   # private cluster only
    ("checkov", "CKV_AZURE_236"),                       # half of AZ-AI-01
    ("checkov", "CKV_AZURE_134"),                       # half of AZ-AI-01
    ("checkov", "CKV_AZURE_218"),                       # rejects TLS 1.2 policies AZ-AGW-02 passes
    ("kics", "6ccb85d7-0420-4907-9380-50313f80946b"),   # needs a private endpoint too
    ("kics", "bc280331-27b9-4acb-a010-018e8098aa5d"),   # any account: GCP-VM-02 or -39
])
def test_a_rule_broader_than_the_control_is_not_mapped(engine, rid):
    assert M.overwatch_ids(engine, rid) == ()


def test_the_arm_form_of_ckv_azure_6_is_left_out():
    rule = next(r for r in M.RULES if r.rule_id == "CKV_AZURE_6")
    assert rule.formats == ("terraform",)


def test_lookup_is_by_engine_case_insensitive_and_never_guesses():
    assert M.overwatch_ids("Checkov", "ckv_azure_59") == ("AZ-STG-07",)
    assert M.overwatch_ids("KICS", "A5613650-32EC-4975-A305-31AF783153EA") == \
        ("AZ-STG-05", "AZ-STG-07")
    assert M.overwatch_ids("checkov", "CKV_AZURE_99999") == ()
    assert M.overwatch_ids("semgrep", "CKV_AZURE_59") == ()


def test_equivalents_by_format():
    tf = M.equivalents("AZ-STG-02", "terraform")
    assert "CKV_AZURE_3" in tf["checkov"] and "12944ec4-1fa0-47be-8b17-42a034f937c2" in tf["kics"]
    arm = M.equivalents("AZ-STG-02", "arm")
    assert arm["kics"] == ["1367dd13-2c90-4020-80b7-e4339a3dc2c4"]
    assert M.equivalents("IAC-DKR-04") == {}


def test_the_map_size_is_a_deliberate_number():
    assert M.counts() == {"checkov": 77, "kics": 70}


def test_citations_carry_no_scheme_so_nothing_reads_them_as_egress():
    src = open(os.path.join(ROOT, "engine", "cnapp_iac_rulemap.py"), encoding="utf-8").read()
    assert not re.search(r"https?://", src)


# ── the SARIF ingest lane ────────────────────────────────────────────────────
def _sarif(tool, results, rules=()):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool,
                                                             "rules": list(rules)}},
                                         "results": results}]}


def _res(rule_id, uri="infra/main.tf", line=12, level="error"):
    return {"ruleId": rule_id, "level": level, "message": {"text": "x"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                "region": {"startLine": line}}}]}


def test_checkov_results_land_in_the_sast_lane_under_the_overwatch_control():
    doc = _sarif("Checkov", [_res("CKV_AZURE_59"), _res("CKV_AZURE_99999", line=20)],
                 rules=[{"id": "CKV_AZURE_59", "name": "Storage public network access"}])
    parsed = aws_ingest.parse_sarif(doc, "d1")
    assert parsed.lane == "sast"
    by_rule = {s.rule_id: s for s in parsed.sast}
    assert set(by_rule) == {"AZ-STG-07", "CKV_AZURE_99999"}
    assert "checkov CKV_AZURE_59" in by_rule["AZ-STG-07"].rule_name
    assert by_rule["AZ-STG-07"].iac_control == "AZ-STG-07"
    assert by_rule["CKV_AZURE_99999"].iac_control == "", "an unmapped rule is never guessed"


def test_a_kics_rule_that_decides_two_controls_is_two_rows():
    parsed = aws_ingest.parse_sarif(
        _sarif("KICS", [_res("a5613650-32ec-4975-a305-31af783153ea")]), "d2")
    assert sorted(s.rule_id for s in parsed.sast) == ["AZ-STG-05", "AZ-STG-07"]


def test_the_same_control_at_the_same_line_converges_across_engines():
    ow = aws_ingest.parse_sarif(_sarif("MonitorCloud IaC Scanner", [_res("AZ-STG-07")]), "a")
    ck = aws_ingest.parse_sarif(_sarif("Checkov", [_res("CKV_AZURE_59")]), "b")
    kx = aws_ingest.parse_sarif(_sarif("KICS", [_res("a5613650-32ec-4975-a305-31af783153ea")]),
                                "c")
    ids = {aws_ingest.sast_weakness_id(s) for p in (ow, ck, kx) for s in p.sast
           if s.rule_id == "AZ-STG-07"}
    assert len(ids) == 1
    other_line = aws_ingest.parse_sarif(_sarif("Checkov", [_res("CKV_AZURE_59", line=40)]), "e")
    assert aws_ingest.sast_weakness_id(other_line.sast[0]) not in ids


def test_a_sast_tool_that_is_not_an_iac_engine_is_unchanged():
    parsed = aws_ingest.parse_sarif(_sarif("Semgrep", [_res("python.lang.x", uri="a.py")]), "f")
    s = parsed.sast[0]
    assert s.rule_id == "python.lang.x" and s.iac_control == ""
    assert aws_ingest.sast_weakness_id(s).startswith("sast:semgrep:python.lang.x:")
