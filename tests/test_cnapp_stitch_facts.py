"""The facts the cross-cloud stitcher reads, checked against the scans that write them.

tests/test_cnapp_stitch.py builds its graphs by hand, so on its own it would pass even if no
real scan ever wrote the props the stitcher reads: the fixtures and the reader were written
by the same hand. These run the REAL graph builders (the AWS identity graph, the Azure
access graph, the Google Cloud access graph over the GA-gate estates) and check that each
states what the stitcher needs, in the shape it reads, and then stitch them.

Also pinned: the AWS facts are OPT-IN. Without ``--federation-facts`` an AWS graph carries
no ``federated_trusts`` prop at all, which is what keeps tests/test_aws_golden_parity.py
byte-identical until contract v2 (docs/MULTICLOUD_ROADMAP.md, decision #7).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as A                                                   # noqa: E402
import _synthetic_gcp as SG                                               # noqa: E402
from engine import azure_directory as Dir                                 # noqa: E402
from engine import azure_graph, azure_inventory as I                      # noqa: E402
from engine import aws_live_scanner as als, cnapp_stitch as X             # noqa: E402
from engine.aws_graph import SecurityGraph                                # noqa: E402
from engine.cnapp_provider import ScanRequest                             # noqa: E402
from test_cnapp_phase1 import ACCT, make_scanner, principal, stmt         # noqa: E402

GITHUB = "token.actions.githubusercontent.com"
OIDC = f"arn:aws:iam::{ACCT}:oidc-provider/"


# ── AWS: opt-in, and in the stitcher's shape ─────────────────────────────────
def _trust(federated, condition=None):
    return als.parse_trust_policy({"Statement": [{
        "Effect": "Allow", "Principal": {"Federated": federated},
        "Action": "sts:AssumeRoleWithWebIdentity", "Condition": condition or {}}]})


def _aws_principals():
    admin = [stmt("Allow", "*", "*")]
    return [
        principal("role", "ci-pinned", admin, trust=_trust(OIDC + GITHUB, {"StringEquals": {
            GITHUB + ":sub": "repo:acme/app:ref:refs/heads/main",
            GITHUB + ":aud": "sts.amazonaws.com"}})),
        principal("role", "ci-open", admin, trust=_trust(OIDC + GITHUB, {"StringEquals": {
            GITHUB + ":aud": "sts.amazonaws.com"}})),
        principal("role", "from-entra", admin, trust=_trust(
            f"{OIDC}sts.windows.net/{A.TENANT}/",
            {"StringEquals": {f"sts.windows.net/{A.TENANT}/:sub": "pid-mi"}})),
        principal("role", "plain", admin, trust=als.parse_trust_policy({"Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole"}]})),
    ]


def _aws_graph(*, facts: bool) -> SecurityGraph:
    sc = make_scanner()
    sc.federation_facts = facts
    return sc._build_identity_graph(_aws_principals())


def _role(name):
    return f"arn:aws:iam::{ACCT}:role/{name}"


def test_without_the_flag_an_aws_graph_carries_no_federation_facts():
    g = _aws_graph(facts=False)
    assert all("federated_trusts" not in n["props"] for n in g.nodes())
    assert "federated_trusts" not in json.dumps(g.to_dict())


def test_the_flag_defaults_to_off_everywhere_it_is_carried():
    """The scanner, the plugin contract and the hub's scan spec: three places, one default."""
    from hub import cnapp_service
    assert make_scanner().federation_facts is False
    assert ScanRequest(scope_uid="x").federation_facts is False
    assert cnapp_service.ScanSpec().federation_facts is False


def test_with_the_flag_each_role_states_its_oidc_trusts_and_a_plain_role_states_none():
    g = _aws_graph(facts=True)
    props = {n["props"]["name"]: n["props"].get("federated_trusts")
             for n in g.nodes("IAMRole")}
    assert props["plain"] == []
    assert props["ci-pinned"] == [{"issuer": GITHUB, "other_conditions": [], "patterns": [],
                                   "subjects": ["repo:acme/app:ref:refs/heads/main"]}]
    assert props["ci-open"] == [{"issuer": GITHUB, "other_conditions": [], "patterns": [],
                                 "subjects": []}]
    assert props["from-entra"][0]["issuer"] == f"entra:{A.TENANT}"
    # users carry none: only a role has a trust policy
    assert all("federated_trusts" not in n["props"] for n in g.nodes("IAMUser"))


def test_the_plugin_passes_the_flag_to_the_scanner(monkeypatch):
    from providers import aws_plugin
    seen = {}

    class _Scanner:
        def __init__(self, **kw):
            seen.update(kw)

        def run(self):
            pass
    monkeypatch.setattr(aws_plugin.als, "AWSLiveScanner", _Scanner)
    aws_plugin.PROVIDER.scan(object(), ScanRequest(scope_uid=ACCT, federation_facts=True))
    assert seen["federation_facts"] is True
    aws_plugin.PROVIDER.scan(object(), ScanRequest(scope_uid=ACCT))
    assert seen["federation_facts"] is False


def test_the_worker_switches_the_flag_on_only_where_the_hub_opted_in():
    import dataclasses
    from hub import cnapp_service

    def spec_for(opted_in):
        spec = cnapp_service.ScanSpec()
        svc = type("Svc", (), {"aws_federation_facts": opted_in})()
        if getattr(svc, "aws_federation_facts", False) and not spec.federation_facts:
            spec = dataclasses.replace(spec, federation_facts=True)
        return spec
    assert spec_for(False).federation_facts is False
    assert spec_for(True).federation_facts is True
    src = open(os.path.join(os.path.dirname(HERE), "hub", "cnapp_worker.py"),
               encoding="utf-8").read()
    assert 'getattr(svc, "aws_federation_facts", False) and not spec.federation_facts' in src


# ── Azure: the tenant and the app registrations' credentials ─────────────────
def _azure_graph():
    e = A.exposed_estate()
    e["managed_identity"] = [A.managed_identity("mi-app", principal="pid-mi")]
    e["role_assignments"] = list(e["role_assignments"]) + [
        A.role_assignment("pid-mi", A.OWNER, name="mi-owner")]
    snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
    I.collect_federated_credentials(A.FakeFederatedCredentials(
        {"mi-app": [A.fic("gh", "https://" + GITHUB, "repo:acme/app:ref:refs/heads/main")]}),
        snap)
    directory = Dir.collect(A.FakeGraph(A.entra_estate()), A.TENANT)
    return azure_graph.build(snap, directory)[0]


def test_every_azure_principal_states_its_tenant():
    g = _azure_graph()
    idents = [n for n in g.nodes()
              if n["kind"] in ("AzureManagedIdentity", "EntraServicePrincipal")]
    assert idents and all(n["props"].get("tenant_id") == A.TENANT for n in idents)
    sources = {s.holder: s for s in X.token_sources(g)}
    mi = sources["ow:azure:principal:pid-mi"]
    assert (mi.issuer, mi.subject) == (f"entra:{A.TENANT}", "pid-mi")


def test_a_managed_identity_states_its_tenant_without_the_directory():
    """A subscription scope reads no directory; the identity's own ARM record names it."""
    e = A.exposed_estate()
    e["managed_identity"] = [A.managed_identity("mi-app", principal="pid-mi")]
    snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
    g = azure_graph.build(snap, None)[0]
    assert g.node("ow:azure:principal:pid-mi")["props"]["tenant_id"] == A.TENANT


def test_an_app_registrations_credentials_are_on_its_service_principal():
    g = _azure_graph()
    with_fics = [n for n in g.nodes("EntraServicePrincipal")
                 if n["props"].get("federated_subjects")]
    assert with_fics, "the failing tenant's ci-deployer has a pull_request credential"
    (t,) = [t for t in X.trusts(g) if t.target == with_fics[0]["id"]]
    assert t.issuer == GITHUB and t.basis == X.BASIS_AZURE and t.subjects[0].startswith("repo:")


# ── Google Cloud: providers, gated edges, unique ids ─────────────────────────
def _gcp_graph():
    return SG.build(0).scan().graph


def test_every_provider_states_its_kind_and_whether_it_is_in_use():
    g = _gcp_graph()
    provs = g.nodes("GcpWorkloadIdentityProvider")
    assert provs
    for n in provs:
        assert n["props"].get("provider_type") == "oidc" and n["props"].get("active") is True
    conditioned = [n for n in provs if n["props"].get("attribute_condition")]
    assert conditioned, "the gate plants providers with an attribute condition"


def test_a_provider_that_admits_nobody_named_draws_a_gated_edge_not_an_entry():
    g = _gcp_graph()
    gated = [(n["id"], e) for n in g.nodes("GcpWorkloadIdentityProvider")
             for e in g.out_edges(n["id"], {"CAN_ASSUME"}) if e["props"].get("gate")]
    assert gated
    entries = {e["dst"] for e in g.out_edges("internet", {"EXPOSED_TO"})}
    for prov, e in gated:
        assert e["props"]["conditioned"] is True and e["props"]["gate"] == "provider"
        assert prov not in entries


def test_every_listed_service_account_states_its_unique_id():
    g = _gcp_graph()
    listed = {str(r["resource"]["data"].get("email")).lower():
              str(r["resource"]["data"].get("uniqueId"))
              for r in SG.build(0).rows["service_accounts"]}
    assert listed
    for email, uid in listed.items():
        assert g.node(f"ow:gcp:sa:{email}")["props"]["unique_id"] == uid


# ── the three together ───────────────────────────────────────────────────────
def test_real_graphs_stitch_one_github_subject_across_three_clouds():
    """The pinned subject AWS and Azure both trust is ONE node reaching both; "any GitHub
    workflow", which the open AWS role and Google's open providers trust, is another, and
    it is the internet's way into both clouds."""
    aws = {ACCT: _aws_graph(facts=True).to_dict()}
    gcp_graph = _gcp_graph()
    was_entries = {e["dst"] for e in gcp_graph.out_edges("internet", {"EXPOSED_TO"})
                   if (gcp_graph.node(e["dst"]) or {}).get("kind")
                   == "GcpWorkloadIdentityProvider"}
    res = X.analyze(aws, {A.SCOPE: _azure_graph().to_dict(),
                          SG.SCOPE: gcp_graph.to_dict()})
    rows = {r["subject"]: r for r in res.subjects if r["issuer"] == GITHUB}
    pinned = rows["repo:acme/app:ref:refs/heads/main"]
    assert pinned["providers"] == ["aws", "azure"] and not pinned["internet_exposed"]
    assert _role("ci-pinned") in pinned["trusted_by"]
    any_ = rows[X.ANY]
    assert any_["internet_exposed"] and any_["providers"] == ["aws", "gcp"]
    assert _role("ci-open") in any_["trusted_by"]
    # Google's open GitHub providers are entered through the shared node now
    assert was_entries and was_entries <= set(any_["trusted_by"])
    still = {e["dst"] for e in res.graph.out_edges("internet", {"EXPOSED_TO"})}
    assert not (was_entries & still)
    assert f"capability:admin:{ACCT}" in any_["reaches_admin"]
    assert any(a.startswith("ow:gcp:admin:") for a in any_["reaches_admin"])
    # the Azure identity the AWS role names exactly
    e = [e for e in res.edges if e.target == _role("from-entra")]
    assert [(x.source, x.conditioned) for x in e] == [("ow:azure:principal:pid-mi", False)]
    # and the paths: every one crosses a provider boundary, through the shared node
    assert res.paths
    node = X.subject_node(GITHUB, X.ANY)
    assert all(node in p.nodes or "ow:azure:principal:pid-mi" in p.nodes for p in res.paths)
    assert res.chokes and res.chokes[0].node_id == node


# ── the hub's default (the owner's delegation of 2026-11-17) ─────────────────
def test_the_hub_records_the_facts_unless_it_is_told_not_to():
    """The cross-cloud view is a hub feature, and without the facts it can only call
    itself incomplete. So the HUB's default is on; the scanner's own default stays off
    (above), which is what keeps every CLI output and the golden harness byte-identical."""
    from hub import cnapp_server
    for raw in (None, "", "1", "true", "yes", "on", "anything-else"):
        assert cnapp_server.federation_facts_enabled(raw) is True, raw
    for raw in ("0", "false", "no", "off", " OFF ", "False"):
        assert cnapp_server.federation_facts_enabled(raw) is False, raw


def test_a_service_built_directly_keeps_the_flag_off():
    """Only the deployed hub (hub/cnapp_server.build_service) turns it on: a service a
    test or a tool constructs asks for it explicitly."""
    import inspect
    from hub import cnapp_service
    sig = inspect.signature(cnapp_service.PlatformService.__init__)
    assert sig.parameters["aws_federation_facts"].default is False
