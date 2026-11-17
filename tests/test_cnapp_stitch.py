"""engine/cnapp_stitch — the cross-cloud stitcher (Phase 2, docs/MULTICLOUD_ROADMAP.md §7).

Every scan stores its own graph and stops at its own edge. These pin the edges the stitcher
draws between them, one rule at a time, on graphs small enough to read:

  * only a trust the ACCEPTING cloud states draws an edge;
  * an exact issuer and subject, matched to a scanned identity, is proven (unconditioned);
  * what is not evaluated is a condition: never a no, never a yes;
  * an issuer nothing connected holds is an OPEN TRUST BOUNDARY, never a path, never clean;
  * a public issuer is one shared node per subject, internet-exposed only when a trust
    admits ANY subject of it;
  * nothing is stitched from a pod annotation, and the stored graphs are never edited.

The synthetic estate with planted paths and decoys is tests/test_crosscloud_gate.py.
"""
import copy
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import cnapp_kinds, cnapp_stitch as X                          # noqa: E402
from engine.aws_graph import SecurityGraph                                # noqa: E402

GITHUB = "token.actions.githubusercontent.com"
TENANT = "0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55"
OTHER_TENANT = "11111111-2222-4333-8444-555555555555"
ACCT = "111122223333"
PROJECT = "prj-data"
PROVIDER = ("//iam.googleapis.com/projects/7/locations/global/workloadIdentityPools/"
            "pool/providers/prov")


# ── small estates, in the shapes the scans store ─────────────────────────────
def aws_graph(account=ACCT, *, role="deploy", facts=None, legacy=None, admin=True,
              extra_roles=()):
    g = SecurityGraph()
    cap = f"capability:admin:{account}"
    g.add_node(cap, "AdminCapability", account=account)
    for name in (role, *extra_roles):
        arn = f"arn:aws:iam::{account}:role/{name}"
        g.add_node(arn, "IAMRole", name=name, account=account,
                   federated_trusts=facts if name == role else None)
        if admin and name == role:
            g.add_edge(arn, cap, "CAN_PRIVESC_TO", conditioned=False, rules=["IAMPE-19"])
    if legacy:
        # (issuer, the class IAMPE-23 gave the subject test[, does the trust carry ANY
        # condition]): all a scan without --federation-facts leaves in the graph
        issuer, scope, has_condition = (*legacy, False)[:3]
        g.add_node("federated:" + issuer, "FederatedPrincipal", provider=issuer,
                   provider_type="oidc", public=True)
        g.add_edge("federated:" + issuer, f"arn:aws:iam::{account}:role/{role}",
                   "FEDERATED_CAN_ASSUME", has_condition=has_condition, sub_scope=scope)
    return g.to_dict()


def role_arn(account=ACCT, role="deploy"):
    return f"arn:aws:iam::{account}:role/{role}"


def azure_graph(*, pid="pid-app", tenant=TENANT, fics=(), sub="sub-1", owner=True,
                kind="AzureManagedIdentity"):
    g = SecurityGraph()
    ident = f"ow:azure:principal:{pid}"
    admin = f"ow:azure:admin:azure.sub.{sub}"
    g.add_node(admin, "AdminCapability", scope=f"azure.sub.{sub}")
    g.add_node(ident, kind, principal_id=pid, tenant_id=tenant,
               federated_subjects=[{"issuer": i, "subject": s, "fic_name": n,
                                    "audiences": ["api://AzureADTokenExchange"]}
                                   for (n, i, s) in fics] or None)
    if owner:
        g.add_edge(ident, admin, "CAN_PRIVESC_TO", conditioned=False)
    return g.to_dict()


def gcp_graph(*, uid="1090", email="deployer@prj-data.iam.gserviceaccount.com",
              provider=None, binding="whole", owner=True, entry=False):
    """A project with one service account. ``provider`` is the provider node's props;
    ``binding`` is how its pool is bound to the account: ``whole`` (gated only by who the
    provider admits), ``narrowed`` (a subject or attribute member), or None."""
    g = SecurityGraph()
    sa = f"ow:gcp:sa:{email}"
    admin = f"ow:gcp:admin:gcp.project.{PROJECT}"
    g.add_node(admin, "AdminCapability", scope=f"gcp.project.{PROJECT}")
    g.add_node(sa, "GcpServiceAccount", email=email, project=PROJECT, unique_id=uid)
    if owner:
        g.add_edge(sa, admin, "CAN_PRIVESC_TO", conditioned=False)
    if provider is not None:
        g.add_node(PROVIDER, "GcpWorkloadIdentityProvider", name="prov", project=PROJECT,
                   **{"active": True, **provider})
        if entry:
            g.add_edge("internet", PROVIDER, "EXPOSED_TO", conditioned=False)
            g.add_edge(PROVIDER, sa, "CAN_ASSUME", conditioned=binding != "whole")
        elif binding == "whole":
            g.add_edge(PROVIDER, sa, "CAN_ASSUME", conditioned=True, gate="provider")
        elif binding == "narrowed":
            g.add_edge(PROVIDER, sa, "CAN_ASSUME", conditioned=True)
    return g.to_dict()


SA = "ow:gcp:sa:deployer@prj-data.iam.gserviceaccount.com"
GCP_ADMIN = f"ow:gcp:admin:gcp.project.{PROJECT}"
AZ_IDENT = "ow:azure:principal:pid-app"
AZ_ADMIN = "ow:azure:admin:azure.sub.sub-1"
AWS_ADMIN = f"capability:admin:{ACCT}"


def run(aws=None, scopes=None):
    return X.analyze(aws or {}, scopes or {})


def edge_of(res, source, target):
    hits = [e for e in res.edges if (e.source, e.target) == (source, target)]
    assert len(hits) == 1, [(e.source, e.target) for e in res.edges]
    return hits[0]


def facts(issuer, *, subjects=(), patterns=(), other=()):
    return [{"issuer": issuer, "subjects": list(subjects), "patterns": list(patterns),
             "other_conditions": list(other)}]


# ── identifiers ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize("raw, key", [
    ("https://token.actions.githubusercontent.com", GITHUB),
    ("https://token.actions.githubusercontent.com/", GITHUB),
    ("HTTPS://Token.Actions.GithubUserContent.com", GITHUB),
    (f"https://sts.windows.net/{TENANT}/", f"entra:{TENANT}"),
    (f"https://login.microsoftonline.com/{TENANT}/v2.0", f"entra:{TENANT}"),
    (f"https://login.microsoftonline.us/{TENANT}/v2.0", f"entra:{TENANT}"),
    (f"sts.windows.net/{TENANT}", f"entra:{TENANT}"),
    ("https://oidc.example.invalid/cluster", "oidc.example.invalid/cluster"),
    ("", ""), (None, ""),
])
def test_an_issuer_is_compared_in_one_form(raw, key):
    assert X.issuer_key(raw) == key


def test_only_a_tenant_shaped_path_on_a_registered_host_is_an_entra_issuer():
    # a look-alike host, a non-GUID path and a v2 path on the v1 host are just themselves
    assert X.issuer_key(f"https://login.example.invalid/{TENANT}/v2.0") == \
        f"login.example.invalid/{TENANT}/v2.0"
    assert X.issuer_key("https://sts.windows.net/contoso") == "sts.windows.net/contoso"
    assert not X.issuer_key(f"https://sts.windows.net/{TENANT}/v2.0").startswith("entra:")


def test_an_enterprise_issuer_under_a_shared_host_is_not_the_shared_issuer():
    assert X.issuer_key("https://token.actions.githubusercontent.com/acme") \
        not in X.PUBLIC_ISSUERS


def test_the_shared_issuer_list_covers_what_the_aws_and_gcp_scans_call_shared():
    from engine import aws_live_scanner as als, gcp_graph
    assert set(als.AWSLiveScanner._PUBLIC_OIDC_ISSUERS) <= set(X.PUBLIC_ISSUERS)
    assert set(gcp_graph.SHARED_ISSUERS) <= set(X.PUBLIC_ISSUERS)


def test_the_shared_subject_kind_leaves_the_aws_vocabulary_alone():
    """Its provider is "federation", so vocabulary(("aws",)) is still the frozen one."""
    info = cnapp_kinds.kind_info(X.K_SUBJECT)
    assert info.provider == "federation" and info.choke_eligible
    assert X.K_SUBJECT not in cnapp_kinds.exclude_kinds(("aws",))
    assert X.K_SUBJECT not in cnapp_kinds.remediation_hints(("aws",))


# ── what an AWS trust policy says ────────────────────────────────────────────
def _stmt(federated, condition=None, effect="Allow",
          actions=("sts:assumerolewithwebidentity",)):
    return {"effect": effect, "federated": [federated], "aws": [], "service": [],
            "wildcard": False, "actions": set(actions),
            "has_condition": bool(condition), "condition": condition}


OIDC = f"arn:aws:iam::{ACCT}:oidc-provider/"


def test_an_exact_subject_and_an_audience_are_read_as_one_subject():
    (f,) = X.aws_trust_facts([_stmt(OIDC + GITHUB, {"StringEquals": {
        GITHUB + ":sub": "repo:acme/app:ref:refs/heads/main",
        GITHUB + ":aud": "sts.amazonaws.com"}})])
    assert f == {"issuer": GITHUB, "subjects": ["repo:acme/app:ref:refs/heads/main"],
                 "patterns": [], "other_conditions": []}


def test_a_pattern_a_missing_subject_and_another_claim_are_each_stated():
    (like,) = X.aws_trust_facts([_stmt(OIDC + GITHUB, {"StringLike": {
        GITHUB + ":sub": ["repo:acme/*"]}})])
    assert like["patterns"] == ["repo:acme/*"] and like["subjects"] == []
    (open_,) = X.aws_trust_facts([_stmt(OIDC + GITHUB, {"StringEquals": {
        GITHUB + ":aud": "sts.amazonaws.com"}})])
    assert open_["subjects"] == [] and open_["patterns"] == [] \
        and open_["other_conditions"] == []
    (other,) = X.aws_trust_facts([_stmt(OIDC + GITHUB, {
        "StringEquals": {GITHUB + ":sub": "repo:acme/app:ref:refs/heads/main"},
        "IpAddress": {"aws:SourceIp": "198.51.100.0/24"}})])
    assert other["other_conditions"] == ["aws:SourceIp"]


def test_a_negated_subject_test_is_not_a_subject():
    (f,) = X.aws_trust_facts([_stmt(OIDC + GITHUB, {"StringNotEquals": {
        GITHUB + ":sub": "repo:acme/app:ref:refs/heads/main"}})])
    assert f["subjects"] == [] and f["other_conditions"] == [GITHUB + ":sub"]


def test_an_entra_and_a_google_trust_are_keyed_by_their_issuer():
    (e,) = X.aws_trust_facts([_stmt(f"{OIDC}sts.windows.net/{TENANT}/", {"StringEquals": {
        f"sts.windows.net/{TENANT}/:sub": "PID-APP"}})])
    assert e["issuer"] == f"entra:{TENANT}" and e["subjects"] == ["PID-APP"]
    (g,) = X.aws_trust_facts([_stmt("accounts.google.com", {"StringEquals": {
        "accounts.google.com:sub": "1090", "accounts.google.com:aud": "1090"}})])
    # Google's aud names the client, not a requested audience: it is a narrowing
    assert g["issuer"] == X.GOOGLE and g["subjects"] == ["1090"] \
        and g["other_conditions"] == ["accounts.google.com:aud"]


def test_a_saml_a_cognito_and_a_non_web_identity_statement_yield_nothing():
    assert X.aws_trust_facts([
        _stmt(f"arn:aws:iam::{ACCT}:saml-provider/corp"),
        _stmt("cognito-identity.amazonaws.com"),
        _stmt(OIDC + GITHUB, actions=("sts:assumerolewithsaml",))]) == []


def test_a_deny_statement_beside_the_allow_conditions_every_record():
    (f,) = X.aws_trust_facts([
        _stmt(OIDC + GITHUB, {"StringEquals": {GITHUB + ":sub": "repo:acme/app:x"}}),
        _stmt(OIDC + GITHUB, effect="Deny")])
    assert "a Deny statement in the trust policy" in f["other_conditions"]


# ── rule 2: exact is proven ──────────────────────────────────────────────────
def test_an_azure_identity_an_aws_role_names_exactly_is_an_unconditioned_edge():
    res = run({ACCT: aws_graph(facts=facts(f"entra:{TENANT}", subjects=["PID-APP"]))},
              {"azure.sub.sub-1": azure_graph(owner=False)})
    e = edge_of(res, AZ_IDENT, role_arn())
    assert not e.conditioned and e.basis == X.BASIS_AWS and e.issuer == f"entra:{TENANT}"
    assert res.boundaries == []


def test_a_google_service_account_is_matched_by_its_unique_id_into_aws_and_azure():
    res = run({ACCT: aws_graph(facts=facts(X.GOOGLE, subjects=["1090"]))},
              {"gcp.project.prj-data": gcp_graph(owner=False),
               "azure.sub.sub-1": azure_graph(fics=[("gcp", "https://accounts.google.com",
                                                    "1090")])})
    assert not edge_of(res, SA, role_arn()).conditioned
    assert not edge_of(res, SA, AZ_IDENT).conditioned
    # no shared node is made for a subject a scanned identity holds
    assert res.subjects == []


def test_a_subject_no_scanned_identity_holds_is_a_boundary_not_an_edge():
    res = run({ACCT: aws_graph(facts=facts(f"entra:{TENANT}", subjects=["someone-else"]))},
              {"azure.sub.sub-1": azure_graph()})
    assert res.edges == [] and res.paths == []
    (b,) = res.boundaries
    assert b.target == role_arn() and "has this subject" in b.reason


# ── rule 4: an issuer nobody connected ───────────────────────────────────────
def test_a_trust_of_an_unconnected_tenant_is_an_open_boundary():
    res = run({ACCT: aws_graph(facts=facts(f"entra:{OTHER_TENANT}", subjects=["x"])),
               "999900001111": aws_graph("999900001111")},
              {})
    assert res.edges == [] and res.paths == []
    (b,) = res.boundaries
    assert b.issuer == f"entra:{OTHER_TENANT}" and "not established" in b.reason


def test_a_google_provider_of_an_unconnected_aws_account_is_an_open_boundary():
    res = run({}, {"gcp.project.prj-data": gcp_graph(
        provider={"provider_type": "aws", "aws_account": "999900001111"}),
        "azure.sub.sub-1": azure_graph()})
    assert res.edges == []
    (b,) = res.boundaries
    assert b.target == PROVIDER and "999900001111 is not connected" in b.reason


def test_a_provider_kind_that_is_not_stitched_is_said_so():
    res = run({}, {"gcp.project.prj-data": gcp_graph(provider={"provider_type": "saml"})})
    (b,) = res.boundaries
    assert "saml provider is not stitched" in b.reason


# ── an AWS account into Google Cloud ─────────────────────────────────────────
def test_an_aws_account_a_google_provider_trusts_reaches_the_bound_account():
    """Every principal of the account comes through one anchor; the provider's own edge,
    conditioned only because the GCP scan could not name who comes through, is lifted."""
    res = run({ACCT: aws_graph(admin=False)},
              {"gcp.project.prj-data": gcp_graph(
                  provider={"provider_type": "aws", "aws_account": ACCT})})
    anchor = f"{ACCT}:root-estate"
    assert not edge_of(res, anchor, PROVIDER).conditioned
    (lifted,) = [e for e in res.graph.out_edges(PROVIDER, {"CAN_ASSUME"})]
    assert lifted["props"]["conditioned"] is False
    assert GCP_ADMIN in res.graph.reachable(role_arn(), None, max_hops=8,
                                            edge_filter=X._uncond)


def test_a_narrowed_binding_stays_conditioned_after_the_stitch():
    res = run({ACCT: aws_graph(admin=False)},
              {"gcp.project.prj-data": gcp_graph(
                  provider={"provider_type": "aws", "aws_account": ACCT},
                  binding="narrowed")})
    assert not edge_of(res, f"{ACCT}:root-estate", PROVIDER).conditioned
    (kept,) = res.graph.out_edges(PROVIDER, {"CAN_ASSUME"})
    assert kept["props"]["conditioned"] is True


def test_an_attribute_condition_is_a_condition_on_the_stitched_edge():
    res = run({ACCT: aws_graph(admin=False)},
              {"gcp.project.prj-data": gcp_graph(provider={
                  "provider_type": "aws", "aws_account": ACCT,
                  "attribute_condition": "attribute.aws_role=='arn:aws:sts::1:assumed-role/x'"})})
    e = edge_of(res, f"{ACCT}:root-estate", PROVIDER)
    assert e.conditioned and "attribute condition" in e.condition


def test_an_inactive_provider_is_not_a_trust():
    res = run({ACCT: aws_graph(admin=False)},
              {"gcp.project.prj-data": gcp_graph(provider={
                  "provider_type": "aws", "aws_account": ACCT, "active": False})})
    assert res.edges == [] and res.boundaries == []


# ── any identity of a private issuer ─────────────────────────────────────────
def test_a_trust_of_a_whole_tenant_is_reached_through_one_node_by_each_identity():
    res = run({ACCT: aws_graph(facts=facts(f"entra:{TENANT}"))},
              {"azure.sub.sub-1": azure_graph(owner=False)})
    node = X.subject_node(f"entra:{TENANT}", X.ANY)
    assert not edge_of(res, node, role_arn()).conditioned
    assert any(e["dst"] == node for e in res.graph.out_edges(AZ_IDENT, {"CAN_ASSUME"}))
    # a tenant is not the internet: its "any identity" node is not exposed
    assert not any(e["dst"] == node for e in res.graph.out_edges("internet"))
    (row,) = res.subjects
    assert row["internet_exposed"] is False and row["reaches_admin"] == [AWS_ADMIN]


# ── rule 5: a public issuer is a shared node ─────────────────────────────────
def test_any_github_workflow_into_aws_and_google_is_one_exposed_node_and_one_cut():
    """The Phase 2 gate, in miniature: a role with no subject test and a provider with no
    attribute condition both trust GitHub. One node, internet-exposed, reaches admin in
    both clouds, and the cut that severs both is that node."""
    res = run({ACCT: aws_graph(facts=facts(GITHUB))},
              {"gcp.project.prj-data": gcp_graph(
                  provider={"provider_type": "oidc", "issuer": "https://" + GITHUB},
                  entry=True)})
    node = X.subject_node(GITHUB, X.ANY)
    assert not edge_of(res, node, role_arn()).conditioned
    assert not edge_of(res, node, PROVIDER).conditioned
    # the provider's own internet entry is replaced by the shared node
    assert [e["dst"] for e in res.graph.out_edges("internet")] == [node]
    assert {tuple(p.nodes) for p in res.paths} == {
        ("internet", node, role_arn(), AWS_ADMIN),
        ("internet", node, PROVIDER, SA, GCP_ADMIN)}
    assert all(not p.conditioned for p in res.paths)
    (row,) = res.subjects
    assert row["internet_exposed"] and row["providers"] == ["aws", "gcp"]
    assert row["reaches_admin"] == sorted([AWS_ADMIN, GCP_ADMIN])
    top = res.chokes[0]
    assert top.node_id == node and top.paths_severed == 2


def test_a_pinned_github_subject_is_a_shared_node_that_starts_no_path():
    subject = "repo:acme/app:ref:refs/heads/main"
    res = run({ACCT: aws_graph(facts=facts(GITHUB, subjects=[subject]))},
              {"azure.sub.sub-1": azure_graph(fics=[("gh", "https://" + GITHUB, subject)])})
    node = X.subject_node(GITHUB, subject)
    assert not edge_of(res, node, role_arn()).conditioned
    assert not edge_of(res, node, AZ_IDENT).conditioned
    assert res.paths == [], "a pinned subject is not the internet"
    (row,) = res.subjects
    assert row["internet_exposed"] is False and row["providers"] == ["aws", "azure"]
    assert row["reaches_admin"] == sorted([AWS_ADMIN, AZ_ADMIN])


def test_an_exact_subject_one_cloud_trusts_is_admitted_by_anothers_pattern():
    subject = "repo:acme/app:ref:refs/heads/main"
    res = run({ACCT: aws_graph(facts=facts(GITHUB, patterns=["repo:acme/*"]))},
              {"azure.sub.sub-1": azure_graph(fics=[("gh", "https://" + GITHUB, subject)])})
    exact = X.subject_node(GITHUB, subject)
    pattern = X.subject_node(GITHUB, "repo:acme/*", X.SUBJECT_PATTERN)
    assert not edge_of(res, exact, role_arn()).conditioned
    assert not edge_of(res, pattern, role_arn()).conditioned
    assert not any(e.source == pattern and e.target == AZ_IDENT for e in res.edges)


def test_a_pattern_that_is_only_wildcards_admits_any_subject():
    res = run({ACCT: aws_graph(facts=facts(GITHUB, patterns=["*"])),
               "999900001111": aws_graph("999900001111")}, {})
    node = X.subject_node(GITHUB, X.ANY)
    assert not edge_of(res, node, role_arn()).conditioned
    assert [p.nodes[1] for p in res.paths] == [node]


# ── rule 3: what is not evaluated is a condition ─────────────────────────────
def test_a_subject_wildcarding_the_organisation_is_a_conditioned_edge_without_the_facts():
    """IAMPE-23 fails this role as open to more than one tenant; without the recorded
    pattern the stitcher cannot say how wide, so the path is drawn conditioned."""
    res = run({ACCT: aws_graph(legacy=(GITHUB, "org-wildcard", True)),
               "999900001111": aws_graph("999900001111")}, {})
    e = edge_of(res, X.subject_node(GITHUB, X.ANY), role_arn())
    assert e.conditioned and "organisation or repository" in e.condition
    assert "--federation-facts" in e.condition
    assert [p.conditioned for p in res.paths] == [True]


def test_a_trust_pinned_by_an_unevaluated_test_is_a_boundary_not_an_internet_path():
    """A subject scoped to one repository (its pattern not recorded) and a provider with an
    attribute condition are the recommended configuration. Neither is "any tenant"."""
    res = run({ACCT: aws_graph(legacy=(GITHUB, "branch-wildcard", True))},
              {"gcp.project.prj-data": gcp_graph(provider={
                  "provider_type": "oidc", "issuer": "https://" + GITHUB,
                  "attribute_condition": "assertion.repository_owner=='acme'"})})
    assert res.edges == [] and res.paths == [] and res.subjects == []
    assert sorted(b.target for b in res.boundaries) == sorted([role_arn(), PROVIDER])
    assert all("not established" in b.reason for b in res.boundaries)
    # the provider's own edge stays as the GCP scan drew it
    (kept,) = res.graph.out_edges(PROVIDER, {"CAN_ASSUME"})
    assert kept["props"]["conditioned"] is True


def test_the_recorded_facts_replace_the_class_the_scan_drew_for_the_same_role():
    """With the facts on the node, the exact subject is known: the wide class IAMPE-23
    drew for the same role must not also be stitched."""
    res = run({ACCT: aws_graph(facts=facts(GITHUB, subjects=["repo:acme/app:x"]),
                               legacy=(GITHUB, "open", False)),
               "999900001111": aws_graph("999900001111")}, {})
    assert [e.subject for e in res.edges] == ["repo:acme/app:x"]
    assert res.paths == []


def test_a_role_scanned_with_the_facts_and_no_oidc_trust_draws_nothing():
    res = run({ACCT: aws_graph(facts=[]), "999900001111": aws_graph("999900001111")}, {})
    assert res.edges == [] and res.boundaries == [] and res.paths == []


def test_another_condition_on_the_trust_conditions_the_edge():
    res = run({ACCT: aws_graph(facts=facts(f"entra:{TENANT}", subjects=["pid-app"],
                                           other=["aws:SourceIp"]))},
              {"azure.sub.sub-1": azure_graph(owner=False)})
    e = edge_of(res, AZ_IDENT, role_arn())
    assert e.conditioned and "aws:SourceIp" in e.condition


# ── Kubernetes ───────────────────────────────────────────────────────────────
ISSUER = "https://oidc.example.invalid/cluster"
SUBJECT = "system:serviceaccount:app:wi"
K8S_SA = "k8s:uid-1:app:ServiceAccount:wi"


def k8s_graph(*, issuer=ISSUER, uid="uid-1"):
    g = SecurityGraph()
    sa = f"k8s:{uid}:app:ServiceAccount:wi"
    pod = f"k8s:{uid}:app:Pod:web"
    g.add_node(f"k8s:{uid}:admin", "KubeAdminCapability", issuer=issuer, cluster_uid=uid)
    g.add_node(sa, "KubeServiceAccount", cluster_issuer=issuer, wi_subject=SUBJECT)
    g.add_node(pod, "KubePod")
    g.add_edge(pod, sa, "HAS_ROLE", conditioned=False,
               exchange_audiences=["api://AzureADTokenExchange"])
    return g.to_dict()


def test_a_cluster_account_into_aws_is_conditioned_on_the_pods_audience():
    res = run({ACCT: aws_graph(facts=facts("oidc.example.invalid/cluster",
                                           subjects=[SUBJECT]))},
              {"k8s.cluster.uid-1": k8s_graph()})
    e = edge_of(res, K8S_SA, role_arn())
    assert e.conditioned and "audience" in e.condition
    (p,) = res.paths
    assert p.nodes[0] == "k8s:uid-1:app:Pod:web" and p.conditioned


def test_two_clusters_claiming_one_issuer_say_so_on_the_edge():
    res = run({ACCT: aws_graph(facts=facts("oidc.example.invalid/cluster",
                                           subjects=[SUBJECT]))},
              {"k8s.cluster.uid-1": k8s_graph(), "k8s.cluster.uid-2": k8s_graph(uid="uid-2")})
    assert all("2 connected clusters" in e.condition for e in res.edges)


def test_a_cluster_whose_issuer_was_not_read_is_no_generic_source():
    res = run({ACCT: aws_graph(facts=facts("oidc.example.invalid/cluster",
                                           subjects=[SUBJECT]))},
              {"k8s.cluster.uid-1": k8s_graph(issuer=None)})
    assert res.edges == []
    (b,) = res.boundaries
    assert "not established" in b.reason


def test_the_kubernetes_to_azure_edge_is_drawn_once_by_the_join_that_owns_it():
    res = run({}, {"k8s.cluster.uid-1": k8s_graph(),
                   "azure.sub.sub-1": azure_graph(fics=[("k8s", ISSUER, SUBJECT)])})
    assert len(res.wi_edges) == 1 and res.edges == [] and res.boundaries == []
    (p,) = res.paths
    assert list(p.nodes) == ["k8s:uid-1:app:Pod:web", K8S_SA, AZ_IDENT, AZ_ADMIN]


# ── what the stitcher never does ─────────────────────────────────────────────
def test_a_single_cloud_path_is_not_a_cross_cloud_path():
    g = SecurityGraph.from_dict(aws_graph())
    g.add_edge("internet", role_arn(), "EXPOSED_TO", conditioned=False)
    res = run({ACCT: g.to_dict(), "999900001111": aws_graph("999900001111")}, {})
    assert res.paths == []


def test_the_stored_graphs_are_not_edited_and_the_result_is_deterministic():
    aws = {ACCT: aws_graph(facts=facts(GITHUB))}
    scopes = {"gcp.project.prj-data": gcp_graph(
        provider={"provider_type": "oidc", "issuer": "https://" + GITHUB}, entry=True)}
    before = copy.deepcopy((aws, scopes))
    a, b = run(aws, scopes), run(aws, scopes)
    assert (aws, scopes) == before
    assert [e.to_dict() for e in a.edges] == [e.to_dict() for e in b.edges]
    assert [p.to_dict() for p in a.paths] == [p.to_dict() for p in b.paths]
    assert a.subjects == b.subjects


def test_nothing_connected_is_nothing_stitched():
    res = run({}, {})
    assert (res.edges, res.boundaries, res.paths, res.subjects) == ([], [], [], [])


# ── the adversarial review of 2026-11-17, one regression per finding ─────────
def test_r1_any_deny_statement_conditions_the_trust_whatever_its_principal():
    """A Deny on Principal "*" (or through NotPrincipal) covers a web-identity caller as
    much as one naming the provider; only the latter was seen."""
    allow = _stmt(OIDC + GITHUB, {"StringEquals": {GITHUB + ":sub": "repo:acme/app:x"}})
    for deny in ({"effect": "Deny", "federated": [], "aws": [], "wildcard": True,
                  "actions": {"sts:assumerolewithwebidentity"}, "condition": None},
                 {"effect": "Deny", "federated": [], "aws": [], "wildcard": False,
                  "actions": set(), "condition": None, "not_principal": True}):
        (f,) = X.aws_trust_facts([allow, deny])
        assert "a Deny statement in the trust policy" in f["other_conditions"]


def test_r1_the_scanner_parses_notaction_and_notprincipal_instead_of_dropping_them():
    from engine import aws_live_scanner as als
    rows = als.parse_trust_policy({"Statement": [
        {"Effect": "Deny", "NotPrincipal": {"AWS": "arn:aws:iam::1:root"},
         "Action": "sts:AssumeRoleWithWebIdentity"},
        {"Effect": "Allow", "Principal": {"Federated": OIDC + GITHUB},
         "NotAction": "sts:AssumeRoleWithWebIdentity"},
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
         "Action": "sts:AssumeRole"}]})
    assert rows[0].get("not_principal") is True and rows[1].get("not_action") is True
    assert "not_action" not in rows[2] and "not_principal" not in rows[2]


def test_r2_an_open_trust_carrying_a_condition_is_conditioned_without_the_facts():
    """Without the facts only "there is a condition" is known: it may be the audience
    test, and it may be a source address or a Deny. So it is not proven."""
    res = run({ACCT: aws_graph(legacy=(GITHUB, "open", True)),
               "999900001111": aws_graph("999900001111")}, {})
    e = edge_of(res, X.subject_node(GITHUB, X.ANY), role_arn())
    assert e.conditioned and "--federation-facts" in e.condition
    assert [p.conditioned for p in res.paths] == [True]


def test_r2_an_open_trust_with_no_condition_at_all_is_proven_without_the_facts():
    res = run({ACCT: aws_graph(legacy=(GITHUB, "open", False)),
               "999900001111": aws_graph("999900001111")}, {})
    assert not edge_of(res, X.subject_node(GITHUB, X.ANY), role_arn()).conditioned
    assert [p.conditioned for p in res.paths] == [False]


@pytest.mark.parametrize("pattern", ["repo:*", "repo:*/app:*", "repo:acme*/app:ref:x",
                                     "*:acme/app:ref:x"])
def test_r3_a_pattern_that_wildcards_the_tenant_admits_any_tenant(pattern):
    """With the facts on, ``repo:*`` used to become a pinned node and the internet path
    disappeared: opting in produced a false clean."""
    res = run({ACCT: aws_graph(facts=facts(GITHUB, patterns=[pattern])),
               "999900001111": aws_graph("999900001111")}, {})
    node = X.subject_node(GITHUB, X.ANY)
    assert not edge_of(res, node, role_arn()).conditioned
    assert [tuple(p.nodes) for p in res.paths] == [("internet", node, role_arn(), AWS_ADMIN)]


@pytest.mark.parametrize("pattern", ["repo:acme/*", "repo:acme/app:*",
                                     "repo:acme/app:ref:refs/heads/*"])
def test_r3_a_pattern_inside_one_tenant_is_not_the_internet(pattern):
    res = run({ACCT: aws_graph(facts=facts(GITHUB, patterns=[pattern])),
               "999900001111": aws_graph("999900001111")}, {})
    assert res.paths == []
    (row,) = res.subjects
    assert row["internet_exposed"] is False


def test_r4_a_cluster_account_an_app_registration_trusts_is_drawn_here():
    """cnapp_join owns the edge into a MANAGED IDENTITY only. A credential on an app
    registration's service principal drew nothing and said nobody had the subject."""
    res = run({}, {"k8s.cluster.uid-1": k8s_graph(),
                   "azure.sub.sub-1": azure_graph(fics=[("k8s", ISSUER, SUBJECT)],
                                                  kind="EntraServicePrincipal")})
    assert res.wi_edges == [] and res.boundaries == []
    e = edge_of(res, K8S_SA, AZ_IDENT)
    assert e.conditioned and "audience" in e.condition
    (p,) = res.paths
    assert list(p.nodes) == ["k8s:uid-1:app:Pod:web", K8S_SA, AZ_IDENT, AZ_ADMIN]


def test_r5_tests_in_one_statement_are_anded():
    exact, other = "repo:o/r:environment:prod", "repo:o/r:environment:dev"
    both = {"StringEquals": {GITHUB + ":sub": [exact, other]},
            "StringLike": {GITHUB + ":sub": "repo:o/r:environment:p*"}}
    (f,) = X.aws_trust_facts([_stmt(OIDC + GITHUB, both)])
    assert f["subjects"] == [exact] and f["patterns"] == []
    # tests that contradict admit nobody: no record, so no edge and no boundary
    nobody = {"StringEquals": {GITHUB + ":sub": exact},
              "StringLike": {GITHUB + ":sub": "repo:other/*"}}
    assert X.aws_trust_facts([_stmt(OIDC + GITHUB, nobody)]) == []


def test_r6_notaction_is_not_an_allow_of_web_identity():
    st = _stmt(OIDC + GITHUB, {"StringEquals": {GITHUB + ":sub": "repo:acme/app:x"}},
               actions=())
    st["not_action"] = True
    (f,) = X.aws_trust_facts([st])
    assert "NotAction" in f["other_conditions"]


@pytest.mark.parametrize("action, is_trust", [
    ("sts:assumerole*", True), ("sts:assumerolewith*", True), ("sts:*", True), ("*", True),
    ("sts:assumerolewithwebidentity", True), ("sts:assumerole", False),
    ("sts:assumerolewithsaml", False), ("sts:tagsession", False),
])
def test_r7_an_action_is_a_pattern(action, is_trust):
    got = X.aws_trust_facts([_stmt(OIDC + GITHUB, actions=(action,))])
    assert bool(got) is is_trust


def test_r8_a_literal_star_subject_is_not_any_subject():
    """StringEquals does not expand "*": a role naming that literal admits nobody real, and
    must never share the node an open role is entered through."""
    res = run({ACCT: aws_graph(facts=facts(GITHUB, subjects=["*"])),
               "999900001111": aws_graph("999900001111", facts=facts(GITHUB))}, {})
    literal = X.subject_node(GITHUB, "*", X.SUBJECT_EXACT)
    any_ = X.subject_node(GITHUB, X.ANY)
    assert literal != any_
    assert edge_of(res, literal, role_arn()).subject == "*"
    assert [tuple(p.nodes) for p in res.paths] == [
        ("internet", any_, role_arn("999900001111"), "capability:admin:999900001111")]


def test_r8_an_exact_subject_with_a_star_is_not_the_pattern_of_the_same_text():
    text = "repo:acme/*"
    res = run({ACCT: aws_graph(facts=facts(GITHUB, patterns=[text]))},
              {"azure.sub.sub-1": azure_graph(fics=[("gh", "https://" + GITHUB, text)])})
    exact = X.subject_node(GITHUB, text, X.SUBJECT_EXACT)
    pattern = X.subject_node(GITHUB, text, X.SUBJECT_PATTERN)
    assert {e.source for e in res.edges if e.target == AZ_IDENT} == {exact}
    assert pattern in {e.source for e in res.edges if e.target == role_arn()}
    assert all(len(r["providers"]) == 1 or r["node"] == exact for r in res.subjects)


def test_r9_an_account_scanned_without_the_facts_is_named_not_called_assessed():
    res = run({ACCT: aws_graph(), "999900001111": aws_graph("999900001111", facts=[])},
              {"azure.sub.sub-1": azure_graph()})
    assert res.aws_without_facts == [ACCT]


def test_r11_a_pattern_is_matched_as_stringlike_not_as_fnmatch():
    assert X.like("pid-app", "pid-*") and X.like("pid-app", "pid-a?p")
    assert not X.like("pid-app", "pid-[a-z]pp"), "AWS has no character classes"
    assert X.like("pid-[a-z]pp", "pid-[a-z]pp") and not X.like("PID-APP", "pid-*")
    res = run({ACCT: aws_graph(facts=facts(f"entra:{TENANT}", patterns=["pid-[a-z]pp"]))},
              {"azure.sub.sub-1": azure_graph(owner=False)})
    assert res.edges == []


@pytest.mark.parametrize("prop, value", [
    ("federated_trusts", "oops"), ("federated_trusts", ["x"]),
    ("federated_trusts", [{"issuer": GITHUB}, 7]),
])
def test_r12_unreadable_aws_facts_are_a_boundary_not_a_crash(prop, value):
    g = SecurityGraph.from_dict(aws_graph())
    g.add_node(role_arn(), "IAMRole", **{prop: value})
    res = run({ACCT: g.to_dict(), "999900001111": aws_graph("999900001111")}, {})
    (b,) = res.boundaries
    assert b.target == role_arn() and "not readable" in b.reason


@pytest.mark.parametrize("value", ["abc", ["x"], [None], 7])
def test_r12_unreadable_azure_credentials_do_not_crash(value):
    g = SecurityGraph.from_dict(azure_graph())
    g.add_node(AZ_IDENT, "AzureManagedIdentity", federated_subjects=value)
    res = run({ACCT: aws_graph(facts=[])}, {"azure.sub.sub-1": g.to_dict()})
    assert res.edges == []
    assert X.aws_trust_facts([None, "x", 3]) == []


def test_r13_an_issuer_written_differently_is_said_so_not_called_a_missing_subject():
    """The join compares the credential's issuer as written; a trailing slash is not a
    match there. The boundary must say that, not that nobody has the subject."""
    res = run({}, {"k8s.cluster.uid-1": k8s_graph(),
                   "azure.sub.sub-1": azure_graph(fics=[("k8s", ISSUER + "/", SUBJECT)])})
    assert res.wi_edges == [] and res.edges == []
    (b,) = res.boundaries
    assert "not written exactly" in b.reason and "has this subject, but" in b.reason


def test_r14_a_subject_test_in_a_form_not_read_pins_the_trust():
    """A negated subject test on a public issuer admits "everyone but": not any tenant the
    stitcher can name. It is a boundary, like a provider's attribute condition."""
    st = _stmt(OIDC + GITHUB, {"StringNotLike": {GITHUB + ":sub": "repo:evil/*"}})
    (f,) = X.aws_trust_facts([st])
    assert f["subject_unevaluated"] is True
    res = run({ACCT: aws_graph(facts=[f]), "999900001111": aws_graph("999900001111")}, {})
    assert res.edges == [] and res.paths == []
    (b,) = res.boundaries
    assert b.target == role_arn() and "not established" in b.reason


# ── cross-cloud slice 2: the shared identity provider ────────────────────────
GROUP = "5a3c1d2e-0000-4000-8000-00000000aaaa"
STORE = "d-9067000001"
IC_GROUP = f"identitystore:{STORE}:group:g-1@999900001111"
SSO_ROLE = f"arn:aws:iam::{ACCT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef"


def ic_graph(account="999900001111", *, external_ids=(GROUP,), assignments=((ACCT, "Admin"),),
             assignments_read=True):
    """The account Identity Center lives in, as --identity-center leaves it."""
    g = SecurityGraph()
    g.add_node(f"capability:admin:{account}", "AdminCapability", account=account)
    g.add_node(f"identitystore:{STORE}:group:g-1@{account}", "IdentityCenterGroup",
               name="cloud-admins", identity_store=STORE, group_key=f"{STORE}:g-1",
               account=account, external_ids=list(external_ids),
               assignments=[{"account": a, "permission_set": p} for a, p in assignments],
               assignments_read=assignments_read)
    return g.to_dict()


def member_account(account=ACCT, *, role_name="AWSReservedSSO_Admin_0123456789abcdef",
                   admin=True):
    g = SecurityGraph()
    cap = f"capability:admin:{account}"
    arn = f"arn:aws:iam::{account}:role/aws-reserved/sso.amazonaws.com/{role_name}"
    g.add_node(cap, "AdminCapability", account=account)
    g.add_node(arn, "IAMRole", name=role_name, account=account, federated_trusts=[])
    if admin:
        g.add_edge(arn, cap, "CAN_PRIVESC_TO", conditioned=False, rules=["IAMPE-19"])
    return g.to_dict()


def entra_group_graph(*, gid=GROUP, owner=True, members_read=True):
    """An Azure scope whose directory read a group: the node, and what it holds here."""
    g = SecurityGraph()
    node = f"ow:azure:group:{gid}"
    g.add_node(AZ_ADMIN, "AdminCapability", scope="azure.sub.sub-1")
    g.add_node(node, "EntraGroup", principal_id=gid, tenant_id=TENANT,
               members_read=members_read, member_count=3 if members_read else None,
               user_count=2 if members_read else None)
    if owner:
        g.add_edge(node, AZ_ADMIN, "CAN_PRIVESC_TO", conditioned=False)
    return g.to_dict()


ENTRA_GROUP = f"ow:azure:group:{GROUP}"


def test_a_group_is_followed_from_entra_into_the_role_identity_center_provisions():
    res = run({"999900001111": ic_graph(), ACCT: member_account()},
              {"azure.sub.sub-1": entra_group_graph()})
    join = edge_of(res, ENTRA_GROUP, IC_GROUP)
    assert not join.conditioned and join.basis == X.BASIS_SCIM and join.subject == GROUP
    grant = edge_of(res, IC_GROUP, SSO_ROLE)
    assert grant.basis == X.BASIS_ASSIGNMENT and grant.subject == f"Admin in {ACCT}"
    (row,) = res.groups
    assert row["node"] == ENTRA_GROUP and row["providers"] == ["aws", "azure"]
    assert row["reaches_admin"] == sorted([AWS_ADMIN, AZ_ADMIN])
    assert row["granted_in"] == [IC_GROUP] and row["user_count"] == 2
    assert res.boundaries == []


def test_a_group_starts_no_internet_path():
    """A group is how people sign in, and nothing in the graph exposes a person."""
    res = run({"999900001111": ic_graph(), ACCT: member_account()},
              {"azure.sub.sub-1": entra_group_graph()})
    assert res.paths == []


def test_the_object_id_is_matched_whatever_its_case():
    res = run({"999900001111": ic_graph(external_ids=[GROUP.upper()]), ACCT: member_account()},
              {"azure.sub.sub-1": entra_group_graph()})
    assert edge_of(res, ENTRA_GROUP, IC_GROUP).subject == GROUP


def test_an_external_id_no_directory_holds_is_a_boundary_and_joins_nothing():
    res = run({"999900001111": ic_graph(external_ids=["someone-elses-group"]),
               ACCT: member_account()}, {"azure.sub.sub-1": entra_group_graph()})
    assert res.edges == [] and res.groups == []
    (b,) = res.boundaries
    assert b.target == IC_GROUP and "not established" in b.reason


def test_a_group_created_in_identity_center_is_no_trust_at_all():
    res = run({"999900001111": ic_graph(external_ids=()), ACCT: member_account()},
              {"azure.sub.sub-1": entra_group_graph()})
    assert res.edges == [] and res.boundaries == [] and res.groups == []


def test_an_assignment_into_an_unconnected_account_is_a_boundary_of_a_joined_group():
    res = run({"999900001111": ic_graph(assignments=[(ACCT, "Admin"), ("123400005678", "Admin")]),
               ACCT: member_account()}, {"azure.sub.sub-1": entra_group_graph()})
    assert [e.target for e in res.edges if e.basis == X.BASIS_ASSIGNMENT] == [SSO_ROLE]
    (b,) = res.boundaries
    assert "123400005678 is not connected" in b.reason


def test_a_provisioned_role_the_scan_does_not_show_is_a_boundary():
    res = run({"999900001111": ic_graph(), ACCT: member_account(role_name="SomeOtherRole")},
              {"azure.sub.sub-1": entra_group_graph()})
    (b,) = res.boundaries
    assert "is not in account" in b.reason
    (row,) = res.groups
    assert row["providers"] == ["azure"], "the group is joined, but reaches no AWS admin"


def test_assignments_that_were_not_fully_read_are_said_so():
    res = run({"999900001111": ic_graph(assignments_read=False), ACCT: member_account()},
              {"azure.sub.sub-1": entra_group_graph()})
    assert any("not fully read" in b.reason for b in res.boundaries)
    assert edge_of(res, IC_GROUP, SSO_ROLE), "what WAS read is still drawn"


@pytest.mark.parametrize("role_name, matches", [
    ("AWSReservedSSO_Admin_0123456789abcdef", True),
    ("AWSReservedSSO_Admin_ReadOnly_0123456789abcdef", False),
    ("AWSReservedSSO_AdminX_0123456789abcdef", False),
    ("AWSReservedSSO_Admin_notahexsuffix", False),
    ("Admin", False),
])
def test_a_permission_sets_role_is_matched_whole_never_by_prefix(role_name, matches):
    res = run({"999900001111": ic_graph(), ACCT: member_account(role_name=role_name)},
              {"azure.sub.sub-1": entra_group_graph()})
    assert bool([e for e in res.edges if e.basis == X.BASIS_ASSIGNMENT]) is matches


def test_a_group_that_holds_no_admin_in_aws_is_listed_with_what_it_does_reach():
    res = run({"999900001111": ic_graph(), ACCT: member_account(admin=False)},
              {"azure.sub.sub-1": entra_group_graph()})
    (row,) = res.groups
    assert row["providers"] == ["azure"] and row["reaches_admin"] == [AZ_ADMIN]


def test_a_group_whose_members_were_not_read_says_so():
    res = run({"999900001111": ic_graph(), ACCT: member_account()},
              {"azure.sub.sub-1": entra_group_graph(members_read=False)})
    (row,) = res.groups
    assert row["members_read"] is False and row["user_count"] is None


@pytest.mark.parametrize("prop, value", [("external_ids", "oops"), ("external_ids", [None, 7]),
                                         ("assignments", "oops"), ("assignments", [7, {}])])
def test_a_malformed_identity_center_node_does_not_crash(prop, value):
    g = SecurityGraph.from_dict(ic_graph())
    g.add_node(IC_GROUP, "IdentityCenterGroup", **{prop: value})
    res = run({"999900001111": g.to_dict(), ACCT: member_account()},
              {"azure.sub.sub-1": entra_group_graph()})
    assert res.paths == []


# ── the Google leg: a workforce pool group ───────────────────────────────────
def workforce_graph(*, group_id=GROUP, owner=True):
    g = SecurityGraph()
    member = ("principalSet://iam.googleapis.com/locations/global/workforcePools/corp/"
              f"group/{group_id}")
    node = f"ow:gcp:workforce:{member}"
    g.add_node(GCP_ADMIN, "AdminCapability", scope=f"gcp.project.{PROJECT}")
    g.add_node(node, "GcpWorkforceGroup", pool="locations/global/workforcePools/corp",
               group_id=group_id, member=member)
    if owner:
        g.add_edge(node, GCP_ADMIN, "CAN_PRIVESC_TO", conditioned=False)
    return g.to_dict(), node


def test_one_entra_group_reaches_admin_in_three_clouds():
    """The Phase 2 gate's second path: the same group is an owner in Azure, an
    administrator through Identity Center in AWS, and an owner through a workforce pool
    in Google Cloud."""
    gcp, wf = workforce_graph()
    res = run({"999900001111": ic_graph(), ACCT: member_account()},
              {"azure.sub.sub-1": entra_group_graph(), "gcp.project.prj-data": gcp})
    assert edge_of(res, ENTRA_GROUP, wf).basis == X.BASIS_WORKFORCE
    (row,) = res.groups
    assert row["providers"] == ["aws", "azure", "gcp"]
    assert row["reaches_admin"] == sorted([AWS_ADMIN, AZ_ADMIN, GCP_ADMIN])
    assert sorted(row["granted_in"]) == sorted([IC_GROUP, wf])
    assert res.boundaries == [] and res.paths == []


def test_a_workforce_group_whose_id_no_directory_holds_is_a_boundary():
    gcp, wf = workforce_graph(group_id="99999999-0000-4000-8000-000000000000")
    res = run({}, {"azure.sub.sub-1": entra_group_graph(), "gcp.project.prj-data": gcp})
    assert res.edges == [] and res.groups == []
    (b,) = res.boundaries
    assert b.target == wf and "not established" in b.reason


@pytest.mark.parametrize("group_id", ["cloud-admins@example.com", "Cloud Admins"])
def test_a_workforce_group_named_by_mail_or_name_is_not_called_unmatched(group_id):
    """The customer mapped something other than the object id, or federates another
    provider: that is not a trust this join could have matched."""
    gcp, _wf = workforce_graph(group_id=group_id)
    res = run({}, {"azure.sub.sub-1": entra_group_graph(), "gcp.project.prj-data": gcp})
    assert res.edges == [] and res.boundaries == [] and res.groups == []


def test_the_widest_group_is_listed_first():
    gcp, _ = workforce_graph()
    other = "7b7b7b7b-0000-4000-8000-00000000bbbb"
    azure = SecurityGraph.from_dict(entra_group_graph())
    azure.add_node(f"ow:azure:group:{other}", "EntraGroup", principal_id=other,
                   tenant_id=TENANT, members_read=True, member_count=1, user_count=1)
    gcp2 = SecurityGraph.from_dict(gcp)
    m2 = f"principalSet://iam.googleapis.com/locations/global/workforcePools/corp/group/{other}"
    gcp2.add_node(f"ow:gcp:workforce:{m2}", "GcpWorkforceGroup", group_id=other, member=m2)
    res = run({"999900001111": ic_graph(), ACCT: member_account()},
              {"azure.sub.sub-1": azure.to_dict(), "gcp.project.prj-data": gcp2.to_dict()})
    assert [r["group_id"] for r in res.groups] == [GROUP, other]
    assert res.groups[1]["providers"] == []


# ── the second adversarial review (2026-11-18), slice 2 ──────────────────────
@pytest.mark.parametrize("arn_path, name, is_role", [
    ("aws-reserved/sso.amazonaws.com/", "AWSReservedSSO_Admin_0123456789abcdef", True),
    ("aws-reserved/sso.amazonaws.com/eu-west-1/", "AWSReservedSSO_Admin_0123456789abcdef",
     True),
    ("", "AWSReservedSSO_Admin_0123456789abcdef", False),        # the default path
    ("team/", "AWSReservedSSO_Admin_0123456789abcdef", False),
    ("aws-reserved/sso.amazonaws.com/", "AWSReservedSSO_Admin_dead", False),
    ("aws-reserved/sso.amazonaws.com/", "AWSReservedSSO_Admin_0123456789ABCDEF", False),
])
def test_r2_5_only_a_role_under_the_reserved_path_is_identity_centers(arn_path, name, is_role):
    """A customer can name a role AWSReservedSSO_Admin_x on any path they own. Crediting
    the group with it is a false reach."""
    arn = f"arn:aws:iam::{ACCT}:role/{arn_path}{name}"
    assert X.is_sso_role(arn, name, "Admin") is is_role
    g = SecurityGraph()
    cap = f"capability:admin:{ACCT}"
    g.add_node(cap, "AdminCapability", account=ACCT)
    g.add_node(arn, "IAMRole", name=name, account=ACCT, federated_trusts=[])
    g.add_edge(arn, cap, "CAN_PRIVESC_TO", conditioned=False)
    res = run({"999900001111": ic_graph(), ACCT: g.to_dict()},
              {"azure.sub.sub-1": entra_group_graph()})
    (row,) = res.groups
    assert ("aws" in row["providers"]) is is_role


def test_r2_5_a_permission_set_name_is_matched_literally():
    assert X.is_sso_role(f"arn:aws:iam::1:role/aws-reserved/sso.amazonaws.com/"
                         f"AWSReservedSSO_Admin+Ops.v1_0123456789abcdef",
                         "AWSReservedSSO_Admin+Ops.v1_0123456789abcdef", "Admin+Ops.v1")
    assert not X.is_sso_role("arn:aws:iam::1:role/aws-reserved/sso.amazonaws.com/"
                             "AWSReservedSSO_AdminX_0123456789abcdef",
                             "AWSReservedSSO_AdminX_0123456789abcdef", "Admin.")


def test_r2_7_one_group_scanned_from_two_accounts_keeps_the_complete_read():
    """The management account read everything; a delegated administrator read nothing.
    In a union the second used to overwrite the first, and the assignment vanished."""
    partial = SecurityGraph.from_dict(member_account())
    partial.add_node(f"identitystore:{STORE}:group:g-1@{ACCT}", "IdentityCenterGroup",
                     name="cloud-admins", group_key=f"{STORE}:g-1", account=ACCT,
                     external_ids=[GROUP], assignments=[], assignments_read=False)
    res = run({"999900001111": ic_graph(), ACCT: partial.to_dict()},
              {"azure.sub.sub-1": entra_group_graph()})
    assert [e.target for e in res.edges if e.basis == X.BASIS_ASSIGNMENT] == [SSO_ROLE]
    assert res.boundaries == [], "one scan read every assignment"
    (row,) = res.groups
    assert row["providers"] == ["aws", "azure"]


def test_r2_7_two_partial_reads_are_still_not_a_complete_one():
    a = SecurityGraph.from_dict(ic_graph(assignments_read=False))
    b = SecurityGraph.from_dict(member_account())
    b.add_node(f"identitystore:{STORE}:group:g-1@{ACCT}", "IdentityCenterGroup",
               group_key=f"{STORE}:g-1", account=ACCT, external_ids=[GROUP],
               assignments=[], assignments_read=False)
    res = run({"999900001111": a.to_dict(), ACCT: b.to_dict()},
              {"azure.sub.sub-1": entra_group_graph()})
    assert any("not fully read" in x.reason for x in res.boundaries)


def test_r2_3_and_11_a_row_separates_proven_conditioned_and_undetermined():
    azure = SecurityGraph.from_dict(entra_group_graph(owner=False))
    azure.add_edge(ENTRA_GROUP, AZ_ADMIN, "CAN_PRIVESC_TO", conditioned=True)
    azure.add_node(ENTRA_GROUP, "EntraGroup", undetermined="a role definition was not read")
    gcp, wf = workforce_graph(owner=False)
    gcp = SecurityGraph.from_dict(gcp)
    gcp.add_node(wf, "GcpWorkforceGroup", undetermined="roles/x is not decided")
    res = run({"999900001111": ic_graph(), ACCT: member_account()},
              {"azure.sub.sub-1": azure.to_dict(), "gcp.project.prj-data": gcp.to_dict()})
    (row,) = res.groups
    assert row["providers"] == ["aws"], "only what is proven"
    assert row["providers_conditioned"] == ["azure"]
    assert set(row["undetermined"]) == {"azure", "gcp"}
    assert row["reaches_admin"] == [AWS_ADMIN]


def test_r2_10_the_boundary_does_not_blame_a_scan_that_may_not_exist():
    res = run({"999900001111": ic_graph(external_ids=["someone-elses-group"]),
               ACCT: member_account()}, {})
    (b,) = res.boundaries
    assert "only where the directory is read" in b.reason
