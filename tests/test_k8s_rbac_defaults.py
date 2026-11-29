"""The table of the RBAC grants Kubernetes itself ships (``engine/k8s_rbac_defaults``), and
the two findings of the 2026-11-22 adversarial review it closes:

  * K-4  any subject named ``system:<anything>`` was a Kubernetes component, so
         ``system:backdoor`` holding cluster-admin passed K8S-RBAC-02;
  * K-1  K8S-RBAC-01 and K8S-KIEM-01 (and the K8S-RBAC grant checks) took a binding as
         Kubernetes' own on its bootstrap label, so a subject added to a built-in binding
         passed.

The table is generated from Kubernetes' own bootstrap policy files, vendored as fetched
under ``tests/k8s_bootstrap_rbac/``. The first tests hold the committed table to those
files, and the files to their recorded sha256, so the fact cannot drift from its source.
Nothing here reaches the network.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
import _k8s_bootstrap_rbac_refresh as SRC                                # noqa: E402
from engine import cnapp_iac, cnapp_iac_k8s, k8s_checks as K, k8s_core   # noqa: E402
from engine import k8s_kiem as KIEM, k8s_rbac_defaults as D              # noqa: E402
from engine import k8s_source as S                                       # noqa: E402

CLUSTER = S.ClusterInfo(uid=F.UID, version="v1.30.4", distro="generic")
RBAC_AND_KIEM = [c for c in K.CHECKS if c.startswith(("K8S-RBAC-", "K8S-KIEM-"))]


def _scan(objects):
    t = F.FakeApiServer(objects, issuer="https://oidc.example.invalid/cluster")
    return K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t))


def _rows(sc, cid, status="FAIL"):
    return [(r.resource, r.message) for r in sc.results
            if r.check_id == cid and r.status == status]


def _crb_id(name):
    return f"k8s:{F.UID}:_:ClusterRoleBinding:{name}"


def _with(*crbs, roles=(), **more):
    return F.merge(F.builtins(), {"clusterroles": list(roles),
                                  "clusterrolebindings": list(crbs), **more})


def _replace(objects, name, binding):
    """The estate with its built-in ClusterRoleBinding ``name`` replaced."""
    crbs = objects["clusterrolebindings"]
    (i,) = [n for n, b in enumerate(crbs) if b["metadata"]["name"] == name]
    crbs[i] = binding
    return objects


# ── the table is its source ──────────────────────────────────────────────────
def test_the_committed_table_is_what_the_vendored_upstream_files_build():
    yaml = pytest.importorskip("yaml")
    assert yaml
    with open(SRC.TABLE_PATH, encoding="utf-8", newline="") as fh:
        committed = fh.read()
    assert committed == SRC.render(SRC.build()), (
        "engine/k8s_rbac_defaults.json is not what tests/k8s_bootstrap_rbac/ builds: run "
        "python tests/_k8s_bootstrap_rbac_refresh.py --build")


def test_every_vendored_upstream_file_is_the_one_whose_sha256_is_recorded():
    with open(SRC.TABLE_PATH, encoding="utf-8") as fh:
        source = json.load(fh)["source"]
    assert source["repository"] == "kubernetes/kubernetes"
    assert source["directory"] == \
        "plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata"
    assert source["tags"] == list(SRC.TAGS) and set(source["sha256"]) == set(SRC.TAGS)
    assert sorted(os.listdir(SRC.RAW_DIR)) == sorted(SRC.TAGS)
    for tag in SRC.TAGS:
        assert sorted(os.listdir(os.path.join(SRC.RAW_DIR, tag))) == sorted(SRC.FILES)
        for name in SRC.FILES:
            assert SRC.sha256(SRC.raw_path(tag, name)) == source["sha256"][tag][name], \
                f"{tag}/{name} is not the file that was fetched"


def test_the_table_states_the_releases_it_covers_and_each_rows_releases():
    with open(SRC.TABLE_PATH, encoding="utf-8") as fh:
        doc = json.load(fh)
    covered = doc["covers"]["releases"]
    assert covered == [SRC.minor(t) for t in SRC.TAGS]
    assert D.COVERS == f"Kubernetes {covered[0]} to {covered[-1]}"
    for s in doc["subjects"]:
        assert s["releases"] and set(s["releases"]) <= set(covered), s
    assert len(D.SHIPPED) == len(doc["subjects"])


def test_the_engine_holds_no_address_for_the_source():
    """Rule 8: the table names a repository and a path, never a URL."""
    for name in ("k8s_rbac_defaults.json", "k8s_rbac_defaults.py"):
        with open(os.path.join(os.path.dirname(SRC.TABLE_PATH), name), encoding="utf-8") as fh:
            assert "://" not in fh.read(), name


def test_a_table_that_holds_nothing_or_a_malformed_row_refuses_to_load(tmp_path):
    """No fallback to the label or the prefix: an unreadable table stops the import."""
    with open(SRC.TABLE_PATH, encoding="utf-8") as fh:
        doc = json.load(fh)
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({**doc, "subjects": []}), encoding="utf-8")
    with pytest.raises(ValueError):
        D._load(str(empty))
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({**doc, "subjects": [{**doc["subjects"][0], "subject": 7}]}),
                   encoding="utf-8")
    with pytest.raises(ValueError):
        D._load(str(bad))


# ── what is, and is not, Kubernetes' own ─────────────────────────────────────
MASTERS = F.crb("cluster-admin", "cluster-admin", F.group("system:masters"))


def test_the_shipped_subject_is_matched_whatever_the_label_says():
    assert D.is_shipped(MASTERS, F.group("system:masters"), True)
    labelled = F.crb("cluster-admin", "cluster-admin", F.group("system:masters"),
                     builtin=True)
    assert D.is_shipped(labelled, F.group("system:masters"), True)


@pytest.mark.parametrize("binding, subject, cluster_scope", [
    # another subject on the built-in binding
    (F.crb("cluster-admin", "cluster-admin", F.user("eve"), builtin=True), F.user("eve"), True),
    # the shipped name under another kind
    (F.crb("cluster-admin", "cluster-admin", F.user("system:masters"), builtin=True),
     F.user("system:masters"), True),
    # the shipped subject on a binding Kubernetes does not ship
    (F.crb("more-masters", "cluster-admin", F.group("system:masters"), builtin=True),
     F.group("system:masters"), True),
    # a built-in binding's name reused for another role
    (F.crb("system:discovery", "cluster-admin", F.group("system:authenticated"),
           builtin=True), F.group("system:authenticated"), True),
    # a controller's account from another namespace
    (F.crb("system:controller:replicaset-controller",
           "system:controller:replicaset-controller",
           F.svc_account("replicaset-controller", "app"), builtin=True),
     F.svc_account("replicaset-controller", "app"), True),
    # a ClusterRoleBinding's row does not cover a RoleBinding of the same name
    (F.rb("cluster-admin", "app", "cluster-admin", F.group("system:masters"),
          kind="ClusterRole"), F.group("system:masters"), False),
    # a namespaced built-in in another namespace
    (F.rb("system::leader-locking-kube-scheduler", "app",
          "system::leader-locking-kube-scheduler", F.user("system:kube-scheduler")),
     F.user("system:kube-scheduler"), False),
    # values that are not stated strings
    (F.crb("cluster-admin", "cluster-admin", {"kind": "Group", "name": None}),
     {"kind": "Group", "name": None}, True),
    ({"metadata": None, "roleRef": None}, F.group("system:masters"), True),
])
def test_nothing_else_is_kubernetes_own(binding, subject, cluster_scope):
    assert not D.is_shipped(binding, subject, cluster_scope)


def test_a_shipped_namespaced_binding_is_matched_in_its_own_namespace():
    b = F.rb("system::leader-locking-kube-scheduler", "kube-system",
             "system::leader-locking-kube-scheduler", F.user("system:kube-scheduler"))
    assert D.is_shipped(b, F.user("system:kube-scheduler"), False)


def test_operator_grants_keeps_only_what_kubernetes_did_not_ship():
    added = F.crb("cluster-admin", "cluster-admin", F.group("system:masters"), F.user("eve"),
                  builtin=True)
    own = F.crb("team", "view", F.user("ann"))
    out = D.operator_grants([MASTERS, added, own], True)
    assert [(b["metadata"]["name"], b["subjects"]) for b in out] == [
        ("cluster-admin", [F.user("eve")]), ("team", [F.user("ann")])]
    assert out[1] is own and added["subjects"] == [F.group("system:masters"), F.user("eve")]


# ── K-4: a `system:` name is not a component because it says so ───────────────
@pytest.mark.parametrize("subject", [F.user("system:backdoor"), F.group("system:backdoor"),
                                     F.user("system:kube-scheduler"),
                                     F.group("system:masters")],
                         ids=["user-backdoor", "group-backdoor", "a-real-component-name",
                              "masters-on-another-binding"])
def test_k4_a_system_name_holding_cluster_admin_fails_k8s_rbac_02(subject):
    sc = _scan(_with(F.crb("backdoor", "cluster-admin", subject)))
    (row,) = _rows(sc, "K8S-RBAC-02")
    assert row[0] == _crb_id("backdoor") and subject["name"] in row[1]


def test_k4_a_system_name_holding_an_escalation_fails_the_grant_check_and_kiem():
    sc = _scan(_with(
        F.crb("backdoor", "secret-reader", F.user("system:backdoor")),
        roles=[F.cluster_role("secret-reader", F.rule([""], ["secrets"], ["list"]))]))
    (row,) = _rows(sc, "K8S-RBAC-03")
    assert row[0] == _crb_id("backdoor") and "system:backdoor" in row[1]
    (row,) = _rows(sc, "K8S-KIEM-01")
    assert "system:backdoor" in row[1] and "read Secrets" in row[1]
    (edge,) = sc.graph.edges("CAN_PRIVESC_TO")
    assert edge["src"] == f"k8s:{F.UID}:_:User:system:backdoor"


def test_k4_the_engines_judgement_of_a_subject_no_longer_reads_the_prefix():
    assert not k8s_core.is_system_account(F.user("system:backdoor"))
    assert not k8s_core.is_component_admin(F.group("system:masters"))
    # a system namespace's accounts stay components (K-3 is the owner's decision)
    assert k8s_core.is_system_account(F.svc_account("coredns", "kube-system"))
    assert k8s_core.is_system_account(F.group("system:serviceaccounts:kube-system"))


# ── K-1: the label does not make a subject Kubernetes' own ───────────────────
def test_k1_a_subject_added_to_the_builtin_cluster_admin_binding_fails_kiem_and_rbac_02():
    sc = _scan(_replace(F.builtins(), "cluster-admin", F.crb(
        "cluster-admin", "cluster-admin", F.group("system:masters"), F.user("eve"),
        builtin=True)))
    (row,) = _rows(sc, "K8S-RBAC-02")
    assert row[0] == _crb_id("cluster-admin") and "eve" in row[1]
    # KIEM reports a holder of cluster-admin under K8S-RBAC-02 and carries the edge
    (edge,) = sc.graph.edges("CAN_PRIVESC_TO")
    assert edge["src"] == f"k8s:{F.UID}:_:User:eve"
    assert "cluster-admin" in edge["props"]["primitives"]


def test_k1_everyone_added_to_the_builtin_cluster_admin_binding_fails_k8s_rbac_01():
    sc = _scan(_replace(F.builtins(), "cluster-admin", F.crb(
        "cluster-admin", "cluster-admin", F.group("system:masters"),
        F.group("system:authenticated"), builtin=True)))
    (row,) = _rows(sc, "K8S-RBAC-01")
    assert row[0] == _crb_id("cluster-admin")
    assert "system:authenticated" in row[1] and "administrator role" in row[1]


def test_k1_a_builtin_bindings_name_and_label_on_another_role_fails_k8s_rbac_01():
    """Delete system:discovery and make it again for cluster-admin, label and all."""
    sc = _scan(_replace(F.builtins(), "system:discovery", F.crb(
        "system:discovery", "cluster-admin", F.group("system:authenticated"), builtin=True)))
    (row,) = _rows(sc, "K8S-RBAC-01")
    assert row[0] == _crb_id("system:discovery") and "administrator role" in row[1]


def test_k1_a_labelled_binding_kubernetes_does_not_ship_fails_k8s_rbac_01():
    sc = _scan(_with(F.crb("everyone-views", "view", F.group("system:unauthenticated"),
                           builtin=True)))
    (row,) = _rows(sc, "K8S-RBAC-01")
    assert row[0] == _crb_id("everyone-views")


def test_k1_a_user_added_to_a_builtin_controller_binding_fails_k8s_kiem_01():
    """The replicaset controller's role creates pods. Somebody added to its binding holds
    that too, and the label said the whole binding was Kubernetes' own."""
    sc = _scan(_replace(F.builtins(), "system:controller:replicaset-controller", F.crb(
        "system:controller:replicaset-controller", "system:controller:replicaset-controller",
        F.svc_account("replicaset-controller", "kube-system"), F.user("mallory"),
        builtin=True)))
    (row,) = _rows(sc, "K8S-KIEM-01")
    assert "mallory" in row[1] and "create pods" in row[1] and "cluster-wide" in row[1]
    (row,) = _rows(sc, "K8S-RBAC-05")
    assert row[0] == _crb_id("system:controller:replicaset-controller")
    assert "mallory" in row[1] and "replicaset-controller" not in row[1].split(" can ")[0]


def test_k1_kiem_alone_reads_the_table_not_the_label():
    col = S.Collection(items={
        "clusterroles": [F.cluster_role("secret-reader", F.rule([""], ["secrets"], ["list"]))],
        "clusterrolebindings": [F.crb("labelled", "secret-reader", F.user("someone"),
                                      builtin=True)],
        "roles": [], "rolebindings": [], "serviceaccounts": [], "pods": []})
    a = KIEM.analyze(col, CLUSTER, None)
    (row,) = a.rows["subject"]
    assert row[0] == "FAIL" and "someone" in row[2]


# ── the guard: what Kubernetes ships is still not a finding ──────────────────
def test_a_fresh_clusters_own_bindings_fail_no_rbac_or_kiem_check():
    sc = _scan(F.builtins())
    for cid in RBAC_AND_KIEM:
        assert _rows(sc, cid) == [], cid
    assert sc.graph.edges("CAN_PRIVESC_TO") == []


def _upstream_bindings(tag):
    yaml = pytest.importorskip("yaml")
    out = {"clusterrolebindings": [], "rolebindings": []}
    for name in SRC.FILES:
        with open(SRC.raw_path(tag, name), encoding="utf-8") as fh:
            for item in yaml.safe_load(fh.read())["items"]:
                out[item["kind"].lower() + "s"].append(item)
    return out


@pytest.mark.parametrize("tag", SRC.TAGS)
def test_every_binding_a_covered_release_ships_fails_no_rbac_or_kiem_check(tag):
    """Each release's real bindings, as fetched, over roles that grant everything: were one
    shipped subject judged, every check here would fail on it."""
    shipped = _upstream_bindings(tag)
    everything = F.rule(["*"], ["*"], ["*"])
    objects = F.merge(F.builtins(), {
        "clusterroles": [F.cluster_role(n, everything) for n in sorted(
            {b["roleRef"]["name"] for b in shipped["clusterrolebindings"]
             if b["roleRef"]["kind"] == "ClusterRole"} - {"cluster-admin", "system:discovery",
                                                         "system:controller:replicaset-controller"})],
        "roles": [F.role(b["roleRef"]["name"], b["metadata"]["namespace"], everything)
                  for b in shipped["rolebindings"]]})
    have = {b["metadata"]["name"] for b in shipped["clusterrolebindings"]}
    objects["clusterrolebindings"] = [b for b in objects["clusterrolebindings"]
                                      if b["metadata"]["name"] not in have]
    objects["clusterrolebindings"] += shipped["clusterrolebindings"]
    objects["rolebindings"] = shipped["rolebindings"]
    sc = _scan(objects)
    for cid in RBAC_AND_KIEM:
        if cid == "K8S-RBAC-04":
            continue                    # judges the roles planted above, not a binding
        assert _rows(sc, cid) == [], cid
    assert sc.graph.edges("CAN_PRIVESC_TO") == []


def test_a_release_newer_than_the_table_is_a_finding_not_a_pass():
    """Never a false clean: a binding the table has not got is judged, label or no label."""
    sc = _scan(_with(
        F.crb("system:controller:not-yet-vendored", "system:controller:not-yet-vendored",
              F.user("system:not-yet-vendored"), builtin=True),
        roles=[F.cluster_role("system:controller:not-yet-vendored",
                              F.rule([""], ["secrets"], ["list"]), builtin=True)]))
    assert _rows(sc, "K8S-RBAC-03") and _rows(sc, "K8S-KIEM-01")


# ── the same judgement over a manifest ───────────────────────────────────────
def _manifest(name, role, subject, label=False):
    labels = "\n  labels:\n    kubernetes.io/bootstrapping: rbac-defaults" if label else ""
    return (f"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\n"
            f"metadata:\n  name: {name}{labels}\n"
            f"roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n"
            f"  name: {role}\nsubjects:\n{subject}")


_MASTERS = "- apiGroup: rbac.authorization.k8s.io\n  kind: Group\n  name: system:masters\n"
_EVE = "- apiGroup: rbac.authorization.k8s.io\n  kind: User\n  name: eve\n"
_BACKDOOR = "- apiGroup: rbac.authorization.k8s.io\n  kind: User\n  name: system:backdoor\n"


def _iac(tmp_path, text):
    pytest.importorskip("yaml")
    assert cnapp_iac_k8s
    path = tmp_path / "rbac.yaml"
    path.write_text(text, encoding="utf-8")
    rep = cnapp_iac.scan_files([str(path)], root=str(tmp_path))
    assert not rep.gaps, rep.gaps
    return [(r.check_id, r.message) for r in rep.results
            if r.status == cnapp_iac.FAIL and r.check_id.startswith("K8S-RBAC-")]


def test_iac_a_system_name_in_a_manifest_fails_k8s_rbac_02(tmp_path):
    (hit,) = _iac(tmp_path, _manifest("backdoor", "cluster-admin", _BACKDOOR))
    assert hit[0] == "K8S-RBAC-02" and "system:backdoor" in hit[1]


def test_iac_a_subject_added_to_a_labelled_builtin_binding_fails_k8s_rbac_02(tmp_path):
    (hit,) = _iac(tmp_path, _manifest("cluster-admin", "cluster-admin", _MASTERS + _EVE,
                                      label=True))
    assert hit[0] == "K8S-RBAC-02" and "eve" in hit[1] and "system:masters" not in hit[1]


@pytest.mark.parametrize("label", [True, False])
def test_iac_kubernetes_own_cluster_admin_binding_in_a_manifest_is_not_a_finding(
        tmp_path, label):
    assert _iac(tmp_path, _manifest("cluster-admin", "cluster-admin", _MASTERS,
                                    label=label)) == []
