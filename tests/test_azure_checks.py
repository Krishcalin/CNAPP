"""engine/azure_checks — the first Azure posture checks (Phase 1, Azure A).

Each check's verdicts on a configured, a misconfigured and an unstated resource; the
NSG port and source rules; what a gap and an empty family report (never PASS); that the
declarations validate as Azure checks and never reach an AWS projection; and that the
hub's serializer projects an Azure scan.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
from engine import aws_checkdef as D                                     # noqa: E402
from engine import azure_checks as C, azure_inventory as I               # noqa: E402


def _verdict(cid, row):
    query, check = C.CHECKS[cid]
    rec = I.normalize(I.Snapshot(scope_uid=F.SCOPE, rows={query: [row]}))[query][0]
    return check(rec)[0]


@pytest.mark.parametrize("cid, row, want", [
    ("AZ-STG-01", F.storage("s", allowBlobPublicAccess=True), "FAIL"),
    ("AZ-STG-01", F.storage("s", allowBlobPublicAccess=False), "PASS"),
    ("AZ-STG-01", F.storage("s"), "WARN"),
    ("AZ-STG-02", F.storage("s", supportsHttpsTrafficOnly=False), "FAIL"),
    ("AZ-STG-02", F.storage("s", supportsHttpsTrafficOnly=True), "PASS"),
    ("AZ-STG-02", F.storage("s"), "WARN"),
    ("AZ-STG-03", F.storage("s", minimumTlsVersion="TLS1_1"), "FAIL"),
    ("AZ-STG-03", F.storage("s", minimumTlsVersion="TLS1_2"), "PASS"),
    ("AZ-STG-03", F.storage("s"), "WARN"),
    ("AZ-STG-04", F.storage("s", allowSharedKeyAccess=False), "PASS"),
    ("AZ-STG-04", F.storage("s", allowSharedKeyAccess=True), "FAIL"),
    ("AZ-STG-04", F.storage("s"), "FAIL"),                 # null is documented as true
    ("AZ-STG-05", F.storage("s", networkAcls={"defaultAction": "Allow"}), "FAIL"),
    ("AZ-STG-05", F.storage("s", networkAcls={"defaultAction": "Deny"}), "PASS"),
    ("AZ-STG-05", F.storage("s", publicNetworkAccess="Disabled"), "PASS"),
    ("AZ-STG-05", F.storage("s"), "WARN"),
    ("AZ-PIP-01", F.public_ip("p", "Basic"), "FAIL"),
    ("AZ-PIP-01", F.public_ip("p", "Standard"), "PASS"),
    ("AZ-PIP-01", F.public_ip("p", ""), "WARN"),
    ("AZ-KV-01", F.vault("v", enablePurgeProtection=True), "PASS"),
    ("AZ-KV-01", F.vault("v"), "FAIL"),
    ("AZ-KV-02", F.vault("v", enableRbacAuthorization=True), "PASS"),
    ("AZ-KV-02", F.vault("v", enableRbacAuthorization=False), "FAIL"),
    ("AZ-KV-03", F.vault("v", networkAcls={"defaultAction": "Deny"}), "PASS"),
    ("AZ-KV-03", F.vault("v", publicNetworkAccess="Disabled"), "PASS"),
    ("AZ-KV-03", F.vault("v"), "FAIL"),                    # no firewall: every network
    ("AZ-APP-01", F.webapp("a", httpsOnly=False), "FAIL"),
    ("AZ-APP-01", F.webapp("a", httpsOnly=True), "PASS"),
    ("AZ-APP-01", F.webapp("a"), "WARN"),
    ("AZ-ACR-01", F.registry("r", adminUserEnabled=True), "FAIL"),
    ("AZ-ACR-01", F.registry("r", adminUserEnabled=False), "PASS"),
    ("AZ-ACR-02", F.registry("r", anonymousPullEnabled=True), "FAIL"),
    ("AZ-ACR-02", F.registry("r"), "WARN"),
    ("AZ-AKS-01", F.aks("k", disableLocalAccounts=True), "PASS"),
    ("AZ-AKS-01", F.aks("k"), "FAIL"),
    ("AZ-AKS-02", F.aks("k", apiServerAccessProfile={"enablePrivateCluster": True}), "PASS"),
    ("AZ-AKS-02", F.aks("k", apiServerAccessProfile={"authorizedIPRanges": ["1.2.3.0/24"]}),
     "PASS"),
    ("AZ-AKS-02", F.aks("k"), "FAIL"),
    # AZ-AI-01: keys are on unless disableLocalAuth is true, and no network rules means
    # every network (both documented); only the pair is the finding.
    ("AZ-AI-01", F.ai_account("a", disableLocalAuth=True), "PASS"),
    ("AZ-AI-01", F.ai_account("a", disableLocalAuth=True,
                              networkAcls={"defaultAction": "Allow"}), "PASS"),
    ("AZ-AI-01", F.ai_account("a"), "FAIL"),
    ("AZ-AI-01", F.ai_account("a", kind="OpenAI", disableLocalAuth=False,
                              networkAcls={"defaultAction": "Allow"}), "FAIL"),
    ("AZ-AI-01", F.ai_account("a", publicNetworkAccess="Disabled"), "PASS"),
    ("AZ-AI-01", F.ai_account("a", networkAcls={"defaultAction": "Deny",
                                                "ipRules": [{"value": "203.0.113.0/24"}]}),
     "PASS"),
])
def test_each_check_on_a_configured_a_misconfigured_and_an_unstated_resource(cid, row, want):
    assert _verdict(cid, row) == want


@pytest.mark.parametrize("rules, want", [
    ([F.rule("r", port="22")], "FAIL"),
    ([F.rule("r", port="*", source="Internet")], "FAIL"),
    ([F.rule("r", port="3000-4000")], "FAIL"),             # the range covers 3389
    ([F.rule("r", port="", ports=["80", "3389"])], "FAIL"),
    ([F.rule("r", source="", sources=["10.0.0.0/8", "0.0.0.0/0"])], "FAIL"),
    ([F.rule("r", protocol="*")], "FAIL"),
    ([F.rule("r", source="203.0.113.0/24")], "PASS"),
    ([F.rule("r", access="Deny")], "PASS"),
    ([F.rule("r", direction="Outbound")], "PASS"),
    ([F.rule("r", protocol="Udp")], "PASS"),
    ([F.rule("r", port="443")], "PASS"),
    ([F.rule("r", port="23-3388")], "PASS"),               # misses both 22 and 3389
    ([], "PASS"),
])
def test_the_management_port_rule(rules, want):
    assert _verdict("AZ-NSG-01", F.nsg("n", *rules)) == want


def test_an_nsg_without_reported_rules_is_not_evaluated():
    row = F.nsg("n")
    row["properties"] = {}
    assert _verdict("AZ-NSG-01", row) == "WARN"


def test_a_gap_is_not_evaluated_and_names_its_cause():
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate(), deny={"storage"},
                                         throttle={"aks"}), F.SCOPE)
    scan = C.evaluate(snap)
    by = {(r.check_id, r.status) for r in scan.results}
    for cid in ("AZ-STG-01", "AZ-STG-05", "AZ-AKS-01", "AZ-AKS-02"):
        assert (cid, "INFO") in by and (cid, "PASS") not in by and (cid, "FAIL") not in by
    nev = scan._coverage.not_evaluated
    assert "Microsoft.ResourceGraph/resources/read" in nev["AZ-STG-01"]
    assert "throttled" in nev["AZ-AKS-01"]
    assert scan._coverage.missing_actions == ["Microsoft.ResourceGraph/resources/read"]
    assert not scan._coverage.complete


def test_an_empty_family_is_info_never_pass():
    scan = C.evaluate(I.collect(F.FakeResourceGraph({}), F.SCOPE))
    assert {r.status for r in scan.results} == {"INFO"} and scan._coverage.complete
    assert all(r.message.startswith("No ") for r in scan.results)


def test_every_check_finds_its_fail_and_pass_in_the_exposed_estate():
    scan = C.evaluate(I.collect(F.FakeResourceGraph(F.exposed_estate()), F.SCOPE))
    seen = {(r.check_id, r.status) for r in scan.results}
    for cid in C.CHECKS:
        assert (cid, "FAIL") in seen, cid
    fails = [r for r in scan.results if r.status == "FAIL"]
    assert all(r.severity and r.remediation_cmd.startswith("az ") for r in fails)


def test_the_declarations_are_azure_checks_and_never_reach_an_aws_projection():
    from engine import azure_entra, azure_graph, azure_public_data
    assert set(C.DEFS) == set(C.CHECKS)
    assert set(C.DEFS) | set(azure_entra.DEFS) | set(azure_graph.DEFS) | \
        set(azure_public_data.DEFS) == set(D.for_provider("azure"))
    assert all(d.provider == "azure" and d.id.startswith("AZ-") for d in C.DEFS.values())
    assert not set(C.DEFS) & set(D.for_provider("aws"))
    assert not set(C.DEFS) & set(D.severities())


def test_the_hub_serializer_projects_an_azure_scan():
    from hub.cnapp_service import serialize_scanner
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate(), deny={"acr"}), F.SCOPE)
    out = serialize_scanner(C.evaluate(snap))
    assert out["account"] == F.SCOPE and out["graph"]["nodes"] > 0     # the access graph
    assert out["summary"]["FAIL"] > 0 and out["coverage"]["complete"] is False
    assert {r["check_id"] for r in out["results"]} == set(C.CHECKS) | {
        "AZ-PATH-01", "AZ-PATH-02", "AZ-PATH-04", "AZ-PATH-07", "AZ-PATH-08", "AZ-STG-06",
        "AZ-WI-01"}
    cat = {e["check_id"]: e for e in out["finding_catalog"]}
    assert len(cat["AZ-STG-04"]["risk"]) >= 200 and cat["AZ-STG-04"]["affected"]
    assert out["posture_coverage"], "the grade is qualified by what was not evaluated"
