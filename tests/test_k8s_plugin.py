"""Phase 1, Kubernetes slice 2: the generic Kubernetes connector (providers/k8s_plugin.py).

The session asserts which cluster it reached before reading anything, refuses a CA that is
not the one the connection was made with, and names the distribution only on positive
evidence. The probe says which grants are missing. The plugin passes the conformance suite
every provider is held to, and the reader role it asks customers to apply grants exactly
the reads it makes.
"""
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from _plugin_conformance import Outcome, violations                      # noqa: E402
from engine import k8s_source as S                                       # noqa: E402
from engine.cnapp_collect import ReadDenied                              # noqa: E402
from engine.cnapp_provider import IdentityMismatch, ScanRequest          # noqa: E402
from providers import k8s_plugin as P                                    # noqa: E402

ROOT_UID = S.cluster_scope_uid(F.UID)


def _conn(**trust):
    return {"provider": "kubernetes", "root_scope_uid": ROOT_UID,
            "auth_method": "registered_token", "credential_ref": "secretsmanager://ow/k8s-x",
            "trust_binding": {"api_server": F.API, "ca_sha256": S.ca_fingerprint(F.CA),
                              **trust}}


def _secret(ca=F.CA, token=F.TOKEN):
    return json.dumps({"token": token, "ca_pem": ca})


# ── the session ──────────────────────────────────────────────────────────────
def test_a_session_reaches_the_connections_cluster_and_says_what_it_is():
    t = F.FakeApiServer(F.builtins(), version="v1.31.2+k3s1")
    s = P.open_session(_conn(), lambda ref: _secret(), transport=t)
    assert (s.cluster.uid, s.cluster.distro, s.scope_uid) == (F.UID, "k3s", ROOT_UID)
    assert t.calls[0] == "/api/v1/namespaces/kube-system", "identity is read first"


def test_another_cluster_at_the_same_address_is_refused():
    t = F.FakeApiServer(F.builtins(), uid=F.OTHER_UID)
    with pytest.raises(IdentityMismatch, match=F.OTHER_UID):
        P.open_session(_conn(), lambda ref: _secret(), transport=t)
    assert t.calls == ["/api/v1/namespaces/kube-system", "/version", "/apis"]


def test_a_token_that_cannot_read_kube_system_is_unauthorized():
    t = F.FakeApiServer(refuse_identity=True)
    with pytest.raises(ReadDenied) as e:
        P.open_session(_conn(), lambda ref: _secret(), transport=t)
    assert P.PROVIDER.classify_error(e.value) == "unauthorized"


def test_the_real_transport_is_built_from_the_secret_and_pinned_to_its_ca(monkeypatch):
    from engine import aws_kube
    built = {}

    def fake_transport(api, pem, token):
        built.update(api=api, pem=pem, token=token)
        return F.FakeApiServer(F.builtins())
    monkeypatch.setattr(aws_kube, "bearer_transport", fake_transport)
    P.open_session(_conn(), lambda ref: _secret())
    assert built == {"api": F.API, "pem": F.CA, "token": F.TOKEN}


@pytest.mark.parametrize("secret, says", [
    ("not json", "not a MonitorCloud cluster credential"),
    (json.dumps({"token": F.TOKEN}), "no token or no CA"),
    (json.dumps(["x"]), "no token or no CA"),
    (_secret(ca=F.CA.replace("MIIB", "MIIC")), "not the one this connection was made with"),
])
def test_a_secret_that_cannot_be_used_as_stored_is_refused(secret, says):
    with pytest.raises(P.K8sConnectionError, match=says) as e:
        P.open_session(_conn(), lambda ref: secret)
    assert P.PROVIDER.classify_error(e.value) == "unauthorized"


@pytest.mark.parametrize("version, groups, distro", [
    ("v1.30.4+k3s1", [], "k3s"),
    ("v1.29.6+rke2r1", [], "rke2"),
    ("v1.30.2-eks-1552ad0", [], "eks"),
    ("v1.30.3-gke.1225000", [], "gke"),
    ("v1.29.5", ["config.openshift.io", "apps"], "openshift"),
    ("v1.30.4", ["apps", "batch"], "generic"),
    ("", [], "generic"),
])
def test_the_distribution_is_claimed_only_on_positive_evidence(version, groups, distro):
    assert S.detect_distro(version, groups) == distro


# ── the probe ────────────────────────────────────────────────────────────────
def _session(**server):
    t = F.FakeApiServer(F.exposed_cluster(), **server)
    return P.open_session(_conn(), lambda ref: _secret(), transport=t), t


def test_the_probe_reads_one_item_of_each_list():
    s, t = _session()
    out = P.PROVIDER.probe(s)
    assert out["healthy"] is True and "every read a scan makes is allowed" in out["detail"]
    assert set(t.calls[3:]) == {r.path for r in S.RESOURCES.values()}


def test_the_probe_names_each_missing_grant():
    s, _ = _session(deny=["pods", "clusterroles"])
    out = P.PROVIDER.probe(s)
    assert out["healthy"] is False
    assert "list pods" in out["detail"] and \
        "list clusterroles.rbac.authorization.k8s.io" in out["detail"]
    assert "overwatch-reader.yaml" in out["detail"]


def test_the_probe_says_which_reads_failed():
    s, _ = _session(unavailable=["networkpolicies"])
    out = P.PROVIDER.probe(s)
    assert out["healthy"] is False and "networkpolicies (timeout)" in out["detail"]


def test_a_scan_runs_every_check():
    s, _ = _session()
    sc = P.PROVIDER.scan(s, ScanRequest(scope_uid=ROOT_UID))
    assert sc.account == ROOT_UID and sc.region == "generic" and sc._coverage.complete
    assert any(r.status == "FAIL" for r in sc.results)


# ── the conformance suite ────────────────────────────────────────────────────
class K8sHarness:
    name = "kubernetes/exposed"

    def scan(self, *, deny=False, paged=False) -> Outcome:
        t = F.FakeApiServer(F.exposed_cluster(), deny_all=deny, page_size=1 if paged else 0)
        s = P.open_session(_conn(), lambda ref: _secret(), transport=t)
        sc = P.PROVIDER.scan(s, ScanRequest(scope_uid=ROOT_UID))
        return Outcome(rows=frozenset((r.check_id, r.resource, r.status) for r in sc.results),
                       calls=tuple(t.calls), coverage_complete=sc._coverage.complete,
                       pages_split=t.split)

    def is_read(self, call: str) -> bool:
        # The transport issues GET only (aws_kube); every path here is a GET of a list,
        # the kube-system namespace, cluster discovery, or the OpenID issuer document.
        return call in {r.path for r in S.RESOURCES.values()} | {
            "/api/v1/namespaces/kube-system", "/version", "/apis",
            "/.well-known/openid-configuration"}


def test_the_kubernetes_plugin_passes_the_conformance_suite():
    h = K8sHarness()
    assert violations(h) == {}
    assert h.scan(paged=True).pages_split >= 5
    assert any(st == "PASS" for _c, _r, st in h.scan().rows), "nothing to lose under denial"


def test_the_plugin_is_registered_for_cluster_scopes():
    from hub.cnapp_service import provider_registry
    assert provider_registry().for_scope(ROOT_UID) is P.PROVIDER


# ── review 2026-11-09, R-52: every check answers under every denial ──────────
# A check with no row is indistinguishable from a check that never existed. K8S-WI-01
# declared that it read only service accounts, yet its rows were built behind the RBAC
# reads; with RBAC refused and service accounts readable it said nothing at all, and the
# coverage ledger did not name it either.
_RBAC = ("clusterroles", "clusterrolebindings", "roles", "rolebindings")
_DENIALS = [(n,) for n in sorted(S.RESOURCES)] + [_RBAC, tuple(sorted(S.RESOURCES))]


def _wi_exposed():
    return F.merge(F.exposed_cluster(),
                   {"serviceaccounts": [F.sa("wi", "app", wi_client_id="client-wi")]})


def _evaluate(**server):
    from engine import k8s_checks as K
    t = F.FakeApiServer(_wi_exposed(), **server)
    return K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t))


@pytest.mark.parametrize("how", ["deny", "unavailable"])
@pytest.mark.parametrize("names", _DENIALS,
                         ids=lambda d: "all" if len(d) > len(_RBAC) else "+".join(d))
def test_r52_every_check_answers_under_every_denial(names, how):
    from engine import k8s_checks as K
    sc = _evaluate(**{how: names})
    silent = sorted(set(K.CHECKS) - {r.check_id for r in sc.results})
    assert silent == [], f"no row at all from {silent} with {names} {how}"


def test_r52_wi_01_is_not_evaluated_when_rbac_is_refused_and_service_accounts_are_read():
    sc = _evaluate(deny=_RBAC)
    (row,) = [r for r in sc.results if r.check_id == "K8S-WI-01"]
    assert row.status == "INFO" and row.message.startswith("NOT EVALUATED")
    assert "clusterroles" in row.message
    assert "K8S-WI-01" in sc._coverage.not_evaluated
    assert not sc._coverage.complete


def test_r52_wi_01_still_reports_the_annotation_when_every_read_completes():
    (row,) = [r for r in _evaluate().results if r.check_id == "K8S-WI-01"]
    assert row.status == "INFO" and "app/wi" in row.message
    assert not row.message.startswith("NOT EVALUATED")


# ── the reader role customers apply ──────────────────────────────────────────
def _manifest():
    yaml = pytest.importorskip("yaml")
    with open(os.path.join(ROOT, "deploy", "kubernetes", "overwatch-reader.yaml"),
              encoding="utf-8") as f:
        return list(yaml.safe_load_all(f))


def _group_of(path: str) -> str:
    m = re.match(r"^/apis/([^/]+)/", path)
    return m.group(1) if m else ""


def test_the_reader_role_grants_exactly_the_reads_a_scan_makes():
    (role,) = [d for d in _manifest() if d["kind"] == "ClusterRole"]
    granted = {(g, r) for rule in role["rules"] for g in rule["apiGroups"]
               for r in rule["resources"]}
    needed = {(_group_of(res.path), name)
              for name, res in {**S.RESOURCES, **S.ADAPTER_RESOURCES}.items()}
    assert granted == needed


def test_the_reader_role_can_only_read_and_never_secrets_or_the_kubelet():
    (role,) = [d for d in _manifest() if d["kind"] == "ClusterRole"]
    granted = set()
    for rule in role["rules"]:
        assert set(rule["verbs"]) <= {"get", "list"}, rule
        # the kubelet is reached through a node's subresources, never through the object
        assert not {"secrets", "nodes/proxy", "nodes/log", "nodes/stats", "nodes/metrics",
                    "pods/exec", "pods/log", "serviceaccounts/token", "*"} \
            & set(rule["resources"]), rule
        assert "*" not in rule["apiGroups"]
        granted |= set(rule["resources"])
    if "nodes" in granted:
        # listing the Node objects is the owner's decision D37, and only while it stands
        import re
        doc = open(os.path.join(ROOT, "docs", "DECISIONS.md"), encoding="utf-8").read()
        head = re.search(r"^## D37 .*$", doc, re.M)
        assert head and "TAKEN" in head.group(0).split("—")[-1], "nodes needs D37"


def test_the_reader_service_account_is_bound_and_mounts_no_token_of_its_own():
    docs = {d["kind"]: d for d in _manifest()}
    assert docs["ServiceAccount"]["automountServiceAccountToken"] is False
    (subject,) = docs["ClusterRoleBinding"]["subjects"]
    assert (subject["name"], subject["namespace"]) == ("overwatch-reader", "overwatch")
    assert docs["ClusterRoleBinding"]["roleRef"]["name"] == docs["ClusterRole"]["metadata"]["name"]


def test_the_generic_transport_refuses_an_unsafe_address_without_sending(monkeypatch):
    """A stored connection is checked again at every request, not only when it was made."""
    from engine import aws_kube
    sent = []
    monkeypatch.setattr(aws_kube, "_https_get", lambda *a, **k: sent.append(a))
    bad = aws_kube.bearer_transport("https://169.254.169.254", F.CA, F.TOKEN)
    assert bad("/api/v1/namespaces/kube-system", {}).status == 0 and sent == []
    good = aws_kube.bearer_transport(F.API, F.CA, F.TOKEN)
    good("/version", {})
    assert sent == [(F.API, F.CA, F.TOKEN, "/version", {})]
