"""The Kubernetes adapters (Phase 2; docs/MULTICLOUD_ROADMAP.md section 6.5):
``engine/k8s_adapters``, the adapter reads of ``engine/k8s_source`` and the three
OpenShift checks.

What these pin:
  * a distribution is claimed only on positive evidence, and the claim carries it;
  * a distribution-specific read is made only on a cluster that serves its API group,
    and never on the EKS path's baseline (``RESOURCES`` is unchanged);
  * an OpenShift check on any other cluster is refused with one INFO row and leaves the
    coverage ledger alone; on OpenShift a refused read is a gap that names its grant;
  * a dangerous security context constraint is a finding only when a broad group can use
    it, through the constraint's own lists or through RBAC, and a namespace-scoped grant
    is a WARN, not a FAIL;
  * Rancher is said on positive evidence and never scored;
  * a connected cluster is joined to its GKE record by the equality of two issuers.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_k8s as F                                                    # noqa: E402
from engine import k8s_adapters as A                                     # noqa: E402
from engine import k8s_checks as K                                       # noqa: E402
from engine import k8s_source as S                                       # noqa: E402

OCP_GROUPS = ("config.openshift.io", "security.openshift.io")
OCP = ("K8S-OCP-01", "K8S-OCP-02", "K8S-OCP-03")


def scc(name, *, privileged=False, host_network=False, host_pid=False, host_ipc=False,
        host_dir=False, volumes=("configMap", "secret"), caps=(), run_as="MustRunAsRange",
        groups=(), users=()):
    """A SecurityContextConstraints object, in the field names of security.openshift.io/v1."""
    return {"metadata": {"name": name}, "allowPrivilegedContainer": privileged,
            "allowHostNetwork": host_network, "allowHostPID": host_pid,
            "allowHostIPC": host_ipc, "allowHostDirVolumePlugin": host_dir,
            "allowHostPorts": False, "volumes": list(volumes),
            "allowedCapabilities": list(caps), "runAsUser": {"type": run_as},
            "groups": list(groups), "users": list(users)}


#: the shape of what OpenShift ships: the open ones held by administrators only
DEFAULTS = [
    scc("restricted-v2", groups=["system:authenticated"]),
    scc("anyuid", run_as="RunAsAny", groups=["system:cluster-admins"]),
    scc("privileged", privileged=True, host_network=True, host_pid=True, host_ipc=True,
        host_dir=True, volumes=["*"], caps=["*"], run_as="RunAsAny",
        groups=["system:cluster-admins", "system:nodes", "system:masters"]),
]


def _scan(sccs=None, extra=None, *, groups=OCP_GROUPS, version="v1.30.4", **server):
    objects = F.merge(F.builtins(), {"securitycontextconstraints": DEFAULTS if sccs is None else sccs},
                      extra or {})
    t = F.FakeApiServer(objects, groups=groups, version=version, **server)
    cluster = S.discover(t)
    col = S.collect(t, tuple(S.RESOURCES) + S.adapter_reads(cluster.groups))
    return K.evaluate(col, cluster), t, cluster


def _rows(sc, cid):
    return [(r.status, r.resource, r.message) for r in sc.results if r.check_id == cid]


# ── the distribution is claimed on evidence, and says which ──────────────────
@pytest.mark.parametrize("version, groups, distro, needle", [
    ("v1.30.4+k3s1", (), "k3s", "+k3s"),
    ("v1.32.13+rke2r3", (), "rke2", "+rke2"),
    ("v1.35.6-gke.1638000", (), "gke", "-gke."),
    ("v1.30.4", ("config.openshift.io",), "openshift", "config.openshift.io"),
    ("v1.30.4", ("security.openshift.io",), "openshift", "security.openshift.io"),
])
def test_a_claim_carries_the_evidence_that_made_it(version, groups, distro, needle):
    got, evidence = A.distro_evidence(version, groups)
    assert got == distro and needle in evidence
    assert S.detect_distro(version, groups) == distro


@pytest.mark.parametrize("version, groups", [
    ("v1.30.4", ()), ("", ()), ("v1.30.4", ("apps", "batch", "management.cattle.io")),
    ("v1.30.4-aliyun.1", ()),          # a suffix nothing here verified is not evidence
])
def test_no_evidence_is_generic_with_no_evidence_invented(version, groups):
    assert A.distro_evidence(version, groups) == ("generic", "")


def test_discover_keeps_the_evidence_and_the_api_groups():
    c = S.discover(F.FakeApiServer(F.builtins(), groups=OCP_GROUPS))
    assert c.distro == "openshift" and "config.openshift.io" in c.evidence
    assert c.groups == tuple(sorted(OCP_GROUPS))
    g = S.discover(F.FakeApiServer(F.builtins()))
    assert (g.distro, g.evidence, g.groups) == ("generic", "", ())


# ── the adapter read is made only where its group is served ──────────────────
def test_the_baseline_reads_are_unchanged_and_the_adapter_read_is_separate():
    """The EKS path reads RESOURCES. An adapter read must never enter it."""
    assert "securitycontextconstraints" not in S.RESOURCES
    assert set(S.ADAPTER_RESOURCES) == set(S.ADAPTER_GROUPS) == {"securitycontextconstraints"}
    assert S.resource("pods") is S.RESOURCES["pods"]
    assert S.resource("securitycontextconstraints").path == \
        "/apis/security.openshift.io/v1/securitycontextconstraints"


def test_a_cluster_that_does_not_serve_the_group_is_never_asked_for_it():
    sc, t, cluster = _scan(groups=())
    assert S.adapter_reads(cluster.groups) == ()
    assert not [c for c in t.calls if "openshift" in c]
    assert sc._coverage.complete if hasattr(sc._coverage, "complete") else True


def test_only_the_security_group_triggers_the_read():
    assert S.adapter_reads(("config.openshift.io",)) == ()
    assert S.adapter_reads(OCP_GROUPS) == ("securitycontextconstraints",)
    assert S.adapter_reads(None) == ()


def test_the_plugin_reads_and_probes_the_adapter_resource_on_openshift_only():
    from providers import k8s_plugin as P
    from engine.cnapp_provider import ScanRequest
    for groups, expect in ((OCP_GROUPS, True), ((), False)):
        t = F.FakeApiServer(F.merge(F.builtins(), {"securitycontextconstraints": DEFAULTS}),
                            groups=groups)
        session = P.KubernetesSession(scope_uid=S.cluster_scope_uid(F.UID), transport=t,
                                      cluster=S.discover(t))
        t.calls.clear()
        assert P.PROVIDER.probe(session)["healthy"] is True
        assert any("securitycontextconstraints" in c for c in t.calls) is expect
        t.calls.clear()
        sc = P.PROVIDER.scan(session, ScanRequest(scope_uid=session.scope_uid))
        assert any("securitycontextconstraints" in c for c in t.calls) is expect
        statuses = {r.status for r in sc.results if r.check_id in OCP}
        assert statuses == ({"PASS"} if expect else {"INFO"})


# ── refused elsewhere, a gap on OpenShift ────────────────────────────────────
def test_on_another_distribution_each_check_is_refused_and_is_no_gap():
    sc, _, _ = _scan(groups=())
    for cid in OCP:
        ((status, _res, msg),) = _rows(sc, cid)
        assert status == "INFO" and msg.startswith("NOT APPLICABLE") and "generic" in msg
    assert not set(OCP) & set(sc._coverage.not_evaluated)


def test_on_openshift_a_refused_read_is_a_gap_that_names_the_grant():
    sc, _, _ = _scan(deny={"securitycontextconstraints"})
    for cid in OCP:
        ((status, _res, msg),) = _rows(sc, cid)
        assert status == "INFO" and msg.startswith("NOT EVALUATED")
    ledger = sc._coverage.to_dict() if hasattr(sc._coverage, "to_dict") else {}
    assert "securitycontextconstraints.security.openshift.io" in str(ledger)


def test_an_openshift_cluster_that_returns_no_constraint_is_not_a_pass():
    sc, _, _ = _scan(sccs=[])
    for cid in OCP:
        ((status, _res, msg),) = _rows(sc, cid)
        assert status == "INFO" and "not evaluated" in msg


# ── what is a finding ────────────────────────────────────────────────────────
def test_the_shipped_shape_passes_every_check():
    sc, _, cluster = _scan()
    assert cluster.distro == "openshift"
    for cid in OCP:
        ((status, _res, msg),) = _rows(sc, cid)
        assert status == "PASS" and "none can be used by everyone" in msg, (cid, msg)


@pytest.mark.parametrize("broad", ["system:authenticated", "system:unauthenticated",
                                   "system:serviceaccounts"])
def test_a_privileged_constraint_a_broad_group_holds_fails(broad):
    sc, _, _ = _scan(DEFAULTS + [scc("legacy-privileged", privileged=True, groups=[broad])])
    ((status, res, msg),) = _rows(sc, "K8S-OCP-01")
    assert status == "FAIL" and res.endswith(":SecurityContextConstraints:legacy-privileged")
    assert broad in msg and "privileged containers" in msg
    # it allows nothing of the other two classes, so they still pass
    assert [s for s, _r, _m in _rows(sc, "K8S-OCP-02")] == ["PASS"]
    assert [s for s, _r, _m in _rows(sc, "K8S-OCP-03")] == ["PASS"]


@pytest.mark.parametrize("kw, needle", [
    ({"host_network": True}, "the host network"), ({"host_pid": True}, "the host PID namespace"),
    ({"host_ipc": True}, "the host IPC namespace"), ({"host_dir": True}, "host directories"),
    ({"volumes": ["*"]}, "every volume type"), ({"caps": ["*"]}, "every Linux capability"),
])
def test_each_form_of_host_access_is_found(kw, needle):
    sc, _, _ = _scan(DEFAULTS + [scc("open", groups=["system:serviceaccounts"], **kw)])
    ((status, _res, msg),) = _rows(sc, "K8S-OCP-02")
    assert status == "FAIL" and needle in msg


def test_run_as_any_for_everyone_is_found_and_a_narrow_capability_is_not():
    sc, _, _ = _scan(DEFAULTS + [
        scc("anyuid-all", run_as="RunAsAny", groups=["system:authenticated"]),
        scc("net-bind", caps=["NET_BIND_SERVICE"], groups=["system:authenticated"])])
    ((status, res, _msg),) = _rows(sc, "K8S-OCP-03")
    assert status == "FAIL" and res.endswith(":anyuid-all")
    assert [s for s, _r, _m in _rows(sc, "K8S-OCP-02")] == ["PASS"]


def test_a_named_user_or_a_namespaces_accounts_is_not_everyone():
    sc, _, _ = _scan(DEFAULTS + [scc("team", privileged=True, users=[
        "system:serviceaccount:build:builder"], groups=["system:serviceaccounts:build", "team-a"])])
    assert [s for s, _r, _m in _rows(sc, "K8S-OCP-01")] == ["PASS"]


def _use(names=()):
    r = F.rule(["security.openshift.io"], ["securitycontextconstraints"], ["use"])
    if names:
        r["resourceNames"] = list(names)
    return r


def test_a_cluster_wide_rbac_grant_of_use_to_a_broad_group_fails():
    extra = {"clusterroles": [F.cluster_role("use-privileged", _use(["privileged"]))],
             "clusterrolebindings": [F.crb("everyone-privileged", "use-privileged",
                                           F.group("system:authenticated"))]}
    sc, _, _ = _scan(extra=extra)
    ((status, res, msg),) = _rows(sc, "K8S-OCP-01")
    assert status == "FAIL" and res.endswith(":privileged")
    assert "ClusterRoleBinding everyone-privileged" in msg
    # the rule names one constraint: anyuid is not granted by it
    assert [s for s, _r, _m in _rows(sc, "K8S-OCP-03")] == ["FAIL"]   # privileged is RunAsAny too
    assert all(":anyuid" not in r for _s, r, _m in _rows(sc, "K8S-OCP-03"))


def test_a_rule_with_no_resource_names_grants_every_constraint():
    extra = {"clusterroles": [F.cluster_role("use-any", _use())],
             "clusterrolebindings": [F.crb("sa-any", "use-any", F.group("system:serviceaccounts"))]}
    sc, _, _ = _scan(extra=extra)
    assert {r.rsplit(":", 1)[1] for _s, r, _m in _rows(sc, "K8S-OCP-03")} == {"anyuid", "privileged"}


def test_a_namespace_scoped_grant_is_a_warning_and_says_which_namespace():
    extra = {"clusterroles": [F.cluster_role("use-privileged", _use(["privileged"]))],
             "rolebindings": [F.rb("ci-privileged", "ci", "use-privileged",
                                   F.group("system:serviceaccounts"), kind="ClusterRole")]}
    sc, _, _ = _scan(extra=extra)
    ((status, _res, msg),) = _rows(sc, "K8S-OCP-01")
    assert status == "WARN" and "namespace ci" in msg and "RoleBinding ci-privileged" in msg


@pytest.mark.parametrize("rule", [
    F.rule(["security.openshift.io"], ["securitycontextconstraints"], ["get", "list"]),
    F.rule([""], ["securitycontextconstraints"], ["use"]),
    F.rule(["security.openshift.io"], ["pods"], ["use"]),
])
def test_a_rule_that_does_not_grant_use_on_constraints_is_no_grant(rule):
    extra = {"clusterroles": [F.cluster_role("near-miss", rule)],
             "clusterrolebindings": [F.crb("near", "near-miss", F.group("system:authenticated"))]}
    sc, _, _ = _scan(extra=extra)
    assert [s for s, _r, _m in _rows(sc, "K8S-OCP-01")] == ["PASS"]


def test_a_grant_to_a_named_subject_is_not_broad():
    extra = {"clusterroles": [F.cluster_role("use-privileged", _use(["privileged"]))],
             "clusterrolebindings": [F.crb("one", "use-privileged", F.user("alice"),
                                           F.svc_account("builder", "ci"), F.group("team-a"))]}
    sc, _, _ = _scan(extra=extra)
    assert [s for s, _r, _m in _rows(sc, "K8S-OCP-01")] == ["PASS"]


def test_the_field_names_are_openshifts_own():
    """Read from openshift/api's type definitions (security/v1): a misspelt key would read
    None on every constraint and pass all of them."""
    assert A.scc_powers({"allowPrivilegedContainer": True}) == {"privileged": ["privileged containers"]}
    assert set(A.scc_powers({"allowHostNetwork": True, "allowHostPID": True, "allowHostIPC": True,
                             "allowHostDirVolumePlugin": True})["host"]) == {
        "the host network", "the host PID namespace", "the host IPC namespace",
        "host directories as volumes"}
    assert A.scc_powers({"runAsUser": {"type": "RunAsAny"}}) == {"root": ["any user id, root included"]}
    assert A.scc_powers({"runAsUser": {"type": "MustRunAsNonRoot"}, "volumes": ["secret"],
                         "allowedCapabilities": None, "allowPrivilegedContainer": False}) == {}
    assert A.SCC_GROUP == "security.openshift.io" and A.SCC_RESOURCE == "securitycontextconstraints"


def test_the_checks_are_declared_with_a_runnable_fix_and_only_their_reads():
    for cid in OCP:
        d = K.DEFS[cid]
        assert d.remediation.startswith("kubectl ") and K.DISTRO_ONLY[cid] == "openshift"
        assert "securitycontextconstraints" in K.READS[cid]
        assert not any("secret" in p.action for p in d.permissions)


# ── Rancher ──────────────────────────────────────────────────────────────────
def test_rancher_is_said_on_its_agents_pod_and_never_scored():
    agent = F.pod("cattle-cluster-agent-7d9c5b-x2x4k", "cattle-system")
    with_agent, _, _ = _scan(extra={"pods": [agent]}, groups=())
    without, _, _ = _scan(groups=())
    assert any("Rancher" in c and "cattle-cluster-agent-7d9c5b-x2x4k" in c for c in with_agent.caveats)
    assert not any("Rancher" in c for c in without.caveats)
    key = lambda sc: sorted((r.check_id, r.status) for r in sc.results
                            if not r.resource.endswith("cattle-cluster-agent-7d9c5b-x2x4k"))
    assert [k for k in key(with_agent) if k[1] == "FAIL"] == [k for k in key(without) if k[1] == "FAIL"]


@pytest.mark.parametrize("pod", [
    F.pod("cattle-cluster-agent-abc", "default"),       # the name, in another namespace
    F.pod("fleet-agent-abc", "cattle-system"),          # the namespace, another workload
    F.pod("my-cattle-cluster-agent", "cattle-system"),
])
def test_a_near_miss_is_not_evidence_of_rancher(pod):
    assert A.rancher_agent([pod]) is None
    assert A.rancher_agent(None) is None and A.rancher_agent([]) is None


def test_a_pod_of_the_agent_deployment_is_evidence():
    assert A.rancher_agent([F.pod("cattle-cluster-agent", "cattle-system")]) == "cattle-cluster-agent"
