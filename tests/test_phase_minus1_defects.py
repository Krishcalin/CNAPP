"""Phase -1 of docs/MULTICLOUD_ROADMAP.md — regressions for the eight defects found while
planning multi-cloud, each pinned so it cannot come back:

  1. admission admitted ``capabilities.add: [ALL]``;
  2. the webhook never saw ``pods/ephemeralcontainers`` (``kubectl debug`` bypass);
  3. the console's ``method: 'stackset'`` hit a CHECK constraint (500) after an
     ExternalId had already been written;
  4. the estate graph used only the FIRST AdminCapability, dropping every other
     account's admin terminal;
  5. an IRSA edge was drawn from the SA annotation alone, never from the role's trust;
  6. denied K8s LISTs and a failed Pod Identity read looked like "nothing found";
  7. MCP redaction knew only AWS identifiers;
  8. (the SDK-import confinement lives with the other egress guards, in
     test_zero_telemetry.py).
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import aws_admission as adm
from engine import aws_kube as K
from engine import aws_live_scanner as A
from engine.aws_graph import SecurityGraph
from hub import cnapp_mcp as M

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ── 1. admission: ALL is the most dangerous capability of all ──────────────────
def _pod(caps, where="containers"):
    return {"kind": "Pod", "metadata": {"name": "p", "namespace": "prod"},
            "spec": {where: [{"name": "c", "image": "r.example/x@sha256:ab",
                              "securityContext": {"capabilities": {"add": caps}}}]}}


@pytest.mark.parametrize("cap", ["ALL", "all", "CAP_ALL"])
def test_admission_denies_capability_all(cap):
    d = adm.evaluate(_pod([cap]))
    assert d["allowed"] is False
    assert any("ALL" in x for x in d["denials"])


def test_admission_is_at_least_as_strict_as_the_scanner():
    """The webhook re-implements the scanner's pod-escape rule standalone. Standalone is
    fine; weaker is not — a capability the scanner flags must never be admitted."""
    missing = A.AWSLiveScanner._DANGEROUS_CAPS - adm.DANGEROUS_CAPS
    assert not missing, f"admission admits capabilities the scanner flags: {sorted(missing)}"


# ── 2. the webhook must see ephemeral containers ───────────────────────────────
def test_webhook_rule_covers_ephemeral_containers():
    yaml = pytest.importorskip("yaml")
    path = os.path.join(ROOT, "deploy", "admission", "webhook-configuration.yaml")
    cfg = yaml.safe_load(open(path, encoding="utf-8"))
    resources = {r for wh in cfg["webhooks"] for rule in wh["rules"]
                 for r in rule["resources"]}
    assert "pods/ephemeralcontainers" in resources, \
        "kubectl debug adds an ephemeral container via this subresource; without it the " \
        "webhook never sees the request"


def test_privileged_ephemeral_container_is_denied():
    review = {"request": {"uid": "u1", "subResource": "ephemeralcontainers",
                          "object": {"kind": "Pod", "metadata": {"name": "p", "namespace": "prod"},
                                     "spec": {"containers": [],
                                              "ephemeralContainers": [
                                                  {"name": "debug", "image": "busybox@sha256:ab",
                                                   "securityContext": {"privileged": True}}]}}}}
    resp = adm.admission_response(review)
    assert resp["response"]["allowed"] is False


# ── 3. onboarding method: validated before any secret is written ──────────────
def _onboard_svc():
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    writes = []

    def writer(account_id, value):
        writes.append(account_id)
        return f"secretsmanager://x/{account_id}"
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="arn:aws:iam::5:role/Hub",
        cfn_template_url="https://h/x.yaml", secret_writer=writer,
        secret_reader=lambda r: "ext", clock=lambda: 1000)
    return svc, reg, writes


def test_onboarding_methods_match_the_accounts_check_constraint():
    """The API refuses a method up front by restating the table's CHECK; the two must not
    drift, in either dialect."""
    import re
    from hub import cnapp_onboarding
    from store import aws_state, aws_state_dialect
    for ddl in (aws_state._DDL, aws_state_dialect.POSTGRES_DDL):
        ddl = ddl if isinstance(ddl, str) else "\n".join(ddl)
        m = re.search(r"CHECK\(onboarding_method IN \(([^)]*)\)\)", ddl)
        assert m, "onboarding_method CHECK not found"
        allowed = tuple(v.strip().strip("'") for v in m.group(1).split(","))
        assert allowed == cnapp_onboarding.ONBOARDING_METHODS


def test_stackset_is_accepted_as_org():
    svc, reg, _ = _onboard_svc()
    svc.init_onboarding("123456789012", method="stackset")
    assert reg.get_account("123456789012")["onboarding_method"] == "org"


def test_unknown_method_is_refused_before_a_secret_is_written():
    svc, reg, writes = _onboard_svc()
    with pytest.raises(ValueError):
        svc.init_onboarding("123456789012", method="bogus")
    assert writes == [], "an ExternalId was minted for an onboarding that could never land"
    assert reg.get_account("123456789012") is None


def test_api_maps_stackset_and_rejects_unknown_method():
    from hub import cnapp_api
    if not cnapp_api._HAVE_FASTAPI:
        pytest.skip("fastapi not installed")
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    svc, reg, _ = _onboard_svc()
    c = TestClient(cnapp_api.create_app(svc, current_role=lambda: "admin"))
    ok = c.post("/accounts", json={"account_id": "123456789012", "method": "stackset"})
    assert ok.status_code == 201, ok.text
    assert reg.get_account("123456789012")["onboarding_method"] == "org"
    bad = c.post("/accounts", json={"account_id": "210987654321", "method": "bogus"})
    assert bad.status_code == 422, bad.text            # never a 500


# ── 4. the estate graph keeps EVERY account's admin terminal ───────────────────
DEV, PROD = "111111111111", "222222222222"
DEV_ENI = f"arn:aws:ec2:us-east-1:{DEV}:network-interface/eni-dev"
DEV_INST = f"arn:aws:ec2:us-east-1:{DEV}:instance/i-dev"
DEV_PROF = f"arn:aws:iam::{DEV}:instance-profile/p-dev"
DEV_ROLE = f"arn:aws:iam::{DEV}:role/app"
PROD_ROLE = f"arn:aws:iam::{PROD}:role/deployer"


def _admin_graphs():
    """dev: internet -> instance -> role, plus dev's own (unreached) admin capability.
    prod: a role trusting dev's role that escalates to PROD's admin capability. Sorted
    account order puts dev's AdminCapability first, which is the one the bug kept."""
    d = SecurityGraph()
    d.add_node("internet", "InternetSource")
    d.add_node(DEV_ENI, "NetworkInterface")
    d.add_node(DEV_INST, "EC2Instance")
    d.add_edge("internet", DEV_ENI, "EXPOSED_TO", ports="tcp/443")
    d.add_edge(DEV_ENI, DEV_INST, "ATTACHED_TO")
    d.add_node(DEV_PROF, "InstanceProfile")
    d.add_edge(DEV_INST, DEV_PROF, "HAS_INSTANCE_PROFILE")
    d.add_node(DEV_ROLE, "IAMRole", name="app")
    d.add_edge(DEV_PROF, DEV_ROLE, "HAS_ROLE")
    d.add_node(f"capability:admin:{DEV}", "AdminCapability", account=DEV)
    p = SecurityGraph()
    p.add_node(PROD_ROLE, "IAMRole", name="deployer")
    p.add_node(f"capability:admin:{PROD}", "AdminCapability", account=PROD)
    p.add_edge(PROD_ROLE, f"capability:admin:{PROD}", "CAN_PRIVESC_TO", conditioned=False)
    p.add_node(DEV_ROLE, "IAMPrincipalRef", account=DEV, external=True)
    p.add_edge(DEV_ROLE, PROD_ROLE, "CAN_ASSUME", has_condition=False, external=True)
    return {DEV: d.to_dict(), PROD: p.to_dict()}


def test_estate_paths_reach_an_admin_terminal_that_is_not_the_first():
    from test_crossaccount import _svc_with
    out = _svc_with(_admin_graphs()).org_attack_paths()
    terminals = {p["terminal"] for p in out["paths"]}
    assert f"capability:admin:{PROD}" in terminals, \
        f"the path to PROD's admin was dropped; terminals={sorted(terminals)}"


# ── 5. IRSA: the role's trust is the authority, the annotation only a hint ────
ISSUER = "https://oidc.eks.us-east-1.amazonaws.com/id/ABC123"
PROVIDER = "oidc.eks.us-east-1.amazonaws.com/id/ABC123"
OWN = "123456789012"
CLUSTER = "prod"
CLUSTER_ARN = f"arn:aws:eks:us-east-1:{OWN}:cluster/{CLUSTER}"
IRSA_ROLE = f"arn:aws:iam::{OWN}:role/app-irsa"


def _trust(sub_op="StringEquals", sub="system:serviceaccount:prod:app", provider=PROVIDER,
           extra=None, effect="Allow", action="sts:AssumeRoleWithWebIdentity"):
    cond = {}
    if sub is not None:
        cond.setdefault(sub_op, {})[f"{provider}:sub"] = sub
    cond.setdefault("StringEquals", {})[f"{provider}:aud"] = "sts.amazonaws.com"
    if extra:
        for op, kv in extra.items():
            cond.setdefault(op, {}).update(kv)
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": effect, "Action": action, "Condition": cond,
        "Principal": {"Federated": f"arn:aws:iam::{OWN}:oidc-provider/{provider}"}}]}
    return A.parse_trust_policy(doc)


def test_oidc_provider_path_from_issuer():
    assert K.oidc_provider_path(ISSUER) == PROVIDER
    assert K.oidc_provider_path(ISSUER + "/") == PROVIDER
    assert K.oidc_provider_path(None) is None and K.oidc_provider_path("") is None


@pytest.mark.parametrize("trust,ns,sa,expected", [
    (_trust(), "prod", "app", ("match", False)),
    (_trust(), "prod", "other", ("no_match", False)),
    (_trust(sub_op="StringLike", sub="system:serviceaccount:prod:*"), "prod", "anything",
     ("match", False)),
    (_trust(sub_op="StringLike", sub="system:serviceaccount:prod:*"), "dev", "app",
     ("no_match", False)),
    (_trust(sub=None), "kube-system", "whatever", ("match", False)),     # no :sub = every SA
    (_trust(provider="oidc.eks.us-east-1.amazonaws.com/id/OTHER"), "prod", "app",
     ("no_match", False)),                                               # another cluster
    (_trust(sub_op="StringNotEquals"), "prod", "app", (None, False)),    # not modelled
    (_trust(extra={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}), "prod", "app",
     ("match", True)),
    (None, "prod", "app", (None, False)),                                # trust unreadable
    ([], "prod", "app", ("no_match", False)),                            # trusts nobody
])
def test_irsa_trust_verdict(trust, ns, sa, expected):
    assert K.irsa_trust_verdict(trust, PROVIDER, ns, sa) == expected


def test_irsa_trust_verdict_deny_wins():
    allow = _trust()
    deny = A.parse_trust_policy({"Statement": [{
        "Effect": "Deny", "Action": "sts:AssumeRoleWithWebIdentity",
        "Principal": {"Federated": f"arn:aws:iam::{OWN}:oidc-provider/{PROVIDER}"}}]})
    assert K.irsa_trust_verdict(allow + deny, PROVIDER, "prod", "app") == ("no_match", False)


def _irsa_scanner(trust):
    from test_phase3_kspm_kiem import _scanner
    s = _scanner()
    s._iam_principals = [] if trust is None else [
        {"type": "role", "name": "app-irsa", "arn": IRSA_ROLE, "trust": trust}]
    return s


def _sa(name="app", ns="prod", role=IRSA_ROLE):
    ann = {K.IRSA_ANNOTATION: role} if role else {}
    return {"metadata": {"name": name, "namespace": ns, "annotations": ann}}


def _sa_roles(s):
    return [p for p in s._kube_payloads if p["kind"] == "sa_role"]


def test_irsa_edge_kept_when_the_trust_admits_the_sa():
    s = _irsa_scanner(_trust())
    s._stash_kube_workload_graph(CLUSTER_ARN, "vpc-1", [], [_sa()], oidc_issuer=ISSUER,
                                 cname=CLUSTER)
    (p,) = _sa_roles(s)
    assert p["role_arn"] == IRSA_ROLE and p["basis"] == "irsa" and p["conditioned"] is False


def test_irsa_annotation_the_trust_does_not_admit_draws_no_edge():
    s = _irsa_scanner(_trust(sub="system:serviceaccount:prod:someone-else"))
    s._stash_kube_workload_graph(CLUSTER_ARN, "vpc-1", [], [_sa()], oidc_issuer=ISSUER,
                                 cname=CLUSTER)
    assert _sa_roles(s) == [], "a phantom SA->role edge from the annotation alone"
    info = [r for r in s.results if r.check_id == "KIEM-01" and r.status == "INFO"]
    assert info and "does not admit" in info[0].message


def test_irsa_unreadable_trust_keeps_a_conditioned_edge():
    s = _irsa_scanner(None)                     # principals unreadable -> cannot decide
    s._stash_kube_workload_graph(CLUSTER_ARN, "vpc-1", [], [_sa()], oidc_issuer=ISSUER,
                                 cname=CLUSTER)
    (p,) = _sa_roles(s)
    assert p["conditioned"] is True             # never dropped, never presented as proven


def test_wildcard_trust_reaches_unannotated_service_accounts():
    s = _irsa_scanner(_trust(sub_op="StringLike", sub="system:serviceaccount:prod:*"))
    sas = [_sa(), _sa(name="batch", role=None), _sa(name="web", ns="dev", role=None)]
    s._stash_kube_workload_graph(CLUSTER_ARN, "vpc-1", [], sas, oidc_issuer=ISSUER,
                                 cname=CLUSTER)
    by_sa = {(p["namespace"], p["sa_name"]): p for p in _sa_roles(s)}
    assert by_sa[("prod", "app")]["basis"] == "irsa"
    assert by_sa[("prod", "batch")]["basis"] == "irsa-trust"
    assert by_sa[("prod", "batch")]["conditioned"] is True   # needs a projected token
    assert ("dev", "web") not in by_sa


def test_emitted_irsa_edge_carries_the_conditioned_flag():
    g = SecurityGraph()
    A.AWSLiveScanner._emit_one_kube(g, {
        "kind": "sa_role", "sa_node": "k8s:sa:x:prod:app", "cluster_arn": "x",
        "namespace": "prod", "sa_name": "app", "role_arn": IRSA_ROLE, "basis": "irsa",
        "conditioned": True})
    (e,) = g.out_edges("k8s:sa:x:prod:app", {"CAN_ASSUME"})
    assert e["props"]["conditioned"] is True


# ── 6. a denied read is "not evaluated", never "nothing found" ─────────────────
def test_denied_k8s_lists_are_reported_not_evaluated():
    from test_phase3_kspm_kiem import _scanner, _reachable_cluster, K8S_ADMIN
    s = _scanner()
    denied = {"/api/v1/pods", "/api/v1/serviceaccounts",
              "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"}
    s._k8s_get = lambda ctx, path: None if path in denied else {"items": []}
    s._check_kspm(CLUSTER, _reachable_cluster(), CLUSTER_ARN, K8S_ADMIN)
    info = {r.resource: r.message for r in s.results
            if r.check_id == "KSPM-00" and r.status == "INFO"}
    for what in ("pods", "serviceaccounts", "clusterrolebindings"):
        assert f"{CLUSTER}/{what}" in info, f"denied LIST of {what} was silent: {sorted(info)}"
        assert "NOT evaluated" in info[f"{CLUSTER}/{what}"]


def test_failed_pod_identity_read_is_reported():
    from unittest.mock import MagicMock
    from test_phase3_kspm_kiem import _scanner, _eks, _cluster
    s = _scanner()
    eks = _eks()
    boom = MagicMock()
    boom.paginate.side_effect = RuntimeError("AccessDeniedException")
    base = eks.get_paginator.side_effect
    eks.get_paginator.side_effect = (
        lambda op: boom if op == "list_pod_identity_associations" else base(op))
    s._check_eks_kiem(eks, CLUSTER, _cluster())
    info = [r for r in s.results
            if r.check_id == "KIEM-01" and r.resource == f"{CLUSTER}/pod-identity"]
    assert info and info[0].status == "INFO" and "NOT evaluated" in info[0].message


# ── 7. redaction covers every cloud's identifiers ─────────────────────────────
SECRETS = {
    "azure arm id": "/subscriptions/0b1f6471-1bf0-4dda-aec3-111122223333/resourceGroups/"
                    "prod-rg/providers/Microsoft.Storage/storageAccounts/custpii",
    "azure tenant guid": "tenant 72f988bf-86f1-41af-91ab-2d7cd011db47 consented",
    "oci ocid": "ocid1.instance.oc1.iad.anuwcljrabcdefghijklmnopqrstuvwxyz0123456789",
    "alibaba arn": "acs:ram::1234567890123456:role/prod-admin",
    "gcp resource": "//storage.googleapis.com/projects/_/buckets/acme-customer-pii",
    "gcp service account": "deployer@acme-prod-4471.iam.gserviceaccount.com",
}


@pytest.mark.parametrize("label,text", sorted(SECRETS.items()))
def test_redaction_covers_non_aws_identifiers(label, text):
    out = M.Redactor(enabled=True).text(text)
    for leak in ("custpii", "prod-rg", "72f988bf", "abcdefghijklmnop", "1234567890123456",
                 "prod-admin", "acme-customer-pii", "acme-prod-4471", "0b1f6471"):
        assert leak not in out, f"{label}: {leak!r} survived redaction -> {out!r}"


def test_aws_redaction_is_unchanged():
    r = M.Redactor(enabled=True, salt=b"fixed")
    out = r.text("arn:aws:s3:::prod-customer-pii in 123456789012 from 203.0.113.7")
    assert out.startswith("arn:aws:s3:::s3-")
    assert "123456789012" not in out and "203.0.113.7" not in out and "prod-customer" not in out


def test_redaction_pseudonyms_are_stable_for_new_kinds():
    r = M.Redactor(enabled=True)
    a = r.text(SECRETS["oci ocid"])
    assert a == r.text(SECRETS["oci ocid"])
    assert json.dumps(r.walk({SECRETS["oci ocid"]: 1})).count("ocid-") == 1
