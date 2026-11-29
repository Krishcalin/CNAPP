"""Node identity: which cloud instance a Kubernetes node is (engine/k8s_nodes), and the join
from the node to that instance in the cross-cloud stitcher (cnapp_stitch.stitch_nodes).

What these pin:
  * ``spec.providerID`` is parsed by the shapes the cloud providers' own code builds, and
    by nothing else: any other value is undetermined, with a reason, and is never dropped;
  * a refused ``nodes`` read leaves K8S-NI-01 NOT EVALUATED with the grant named, draws no
    node, and stores no node identity (never "no node is a cloud instance");
  * a pod's edge to its node is CONDITIONED unless the pod is ``hostNetwork``;
  * the stitcher joins a node to an instance only when the union holds that instance, and
    a missing other side is stated with which scope would hold it;
  * the real Azure and Google Cloud graph builders name an instance the way the join reads
    it, and the real AWS scanner names an instance the way the join reads it.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import cnapp_kinds, cnapp_stitch as X                        # noqa: E402
from engine import k8s_checks as K, k8s_kiem as KIEM, k8s_nodes as N     # noqa: E402
from engine import k8s_source as S                                       # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402
from engine.k8s_source import ClusterInfo, Collection                    # noqa: E402

CLUSTER = ClusterInfo(uid=F.UID, version="v1.30.4", distro="generic")
SUB = "0b1f6471-1bf0-4dda-aec3-111122223333"
AWS_ID = "aws:///us-east-1a/i-0abc123def4567890"
GCE_ID = "gce://acme-prod/us-central1-a/gke-prod-pool-1-abcd"
VM_ID = (f"azure:///subscriptions/{SUB}/resourceGroups/mc_rg/providers/"
         f"Microsoft.Compute/virtualMachines/aks-nodepool1-27053986-0")
VMSS_ID = (f"azure:///subscriptions/{SUB}/resourceGroups/mc_rg/providers/"
           f"Microsoft.Compute/virtualMachineScaleSets/aks-agentpool-22126781-vmss/"
           f"virtualMachines/1")


def node(name, provider_id=None):
    spec = {"providerID": provider_id} if provider_id is not None else {}
    return {"metadata": {"name": name}, "spec": spec}


def on(pod, node_name):
    pod["spec"]["nodeName"] = node_name
    return pod


# ── the shapes ───────────────────────────────────────────────────────────────
def test_an_ec2_node_names_its_zone_and_instance_id():
    r = N.parse_provider_id(AWS_ID)
    assert (r.cloud, r.instance_kind) == ("aws", N.EC2)
    assert (r.aws_zone, r.aws_instance_id) == ("us-east-1a", "i-0abc123def4567890")
    assert not r.undetermined


def test_an_ec2_node_with_no_zone_is_the_providers_second_form():
    r = N.parse_provider_id("aws:////i-0abc123def4567890")
    assert (r.instance_kind, r.aws_zone, r.aws_instance_id) == (N.EC2, "", "i-0abc123def4567890")


def test_a_fargate_node_is_aws_and_is_not_an_instance():
    r = N.parse_provider_id("aws:///us-east-1a/fargate-10.0.1.25")
    assert (r.cloud, r.instance_kind, r.aws_instance_id) == ("aws", N.FARGATE, "")


def test_a_compute_engine_node_names_project_zone_and_instance():
    r = N.parse_provider_id(GCE_ID)
    assert (r.cloud, r.instance_kind) == ("gcp", N.GCE)
    assert (r.gcp_project, r.gcp_zone, r.gcp_instance) == (
        "acme-prod", "us-central1-a", "gke-prod-pool-1-abcd")


def test_an_azure_virtual_machine_node_names_its_resource_id_in_lower_case():
    r = N.parse_provider_id(VM_ID)
    assert (r.cloud, r.instance_kind) == ("azure", N.AZURE_VM)
    assert r.azure_resource_id == VM_ID[len("azure://"):].lower()
    assert r.azure_scale_set == ""


def test_an_azure_scale_set_instance_names_the_set_and_the_instance():
    r = N.parse_provider_id(VMSS_ID)
    assert (r.cloud, r.instance_kind) == ("azure", N.AZURE_VMSS_VM)
    assert r.azure_resource_id == VMSS_ID[len("azure://"):].lower()
    assert r.azure_scale_set == r.azure_resource_id.rsplit("/virtualmachines/", 1)[0]


def test_azure_shapes_match_whatever_case_the_resource_types_are_written_in():
    r = N.parse_provider_id(VM_ID.replace("Microsoft.Compute/virtualMachines",
                                          "microsoft.compute/virtualmachines"))
    assert r.instance_kind == N.AZURE_VM


UNVERIFIED = [
    "aws:///us-east-1a/mi-0123456789abcdef0",        # not an instance id, not Fargate
    "aws:///us-east-1a/fargate-",                    # the prefix and nothing after it
    "aws://us-east-1a/i-0abc",                       # a host where the provider writes none
    "aws:///us-east-1a/extra/i-0abc",                # one segment more than either form
    "i-0abc123def4567890",                           # a bare id names no cloud
    "gce://acme-prod/us-central1-a",                 # no instance
    "gce://acme-prod/us-central1-a/node/extra",
    "gce:///us-central1-a/node",                     # no project
    VMSS_ID[:-1] + "aks-agentpool-22126781-vmss_1",  # not the number the provider writes
    VM_ID + "/extensions/x",
    VM_ID.replace("azure:///", "azure://"),
    f"azure:///subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Network/"
    f"networkInterfaces/nic",
    "azure:///subscriptions//resourceGroups/rg/providers/Microsoft.Compute/"
    "virtualMachines/vm",
]


@pytest.mark.parametrize("value", UNVERIFIED)
def test_a_value_that_is_not_a_verified_shape_is_undetermined_never_guessed(value):
    r = N.parse_provider_id(value)
    assert r.instance_kind == "" and r.cloud == "" and r.undetermined
    assert r.provider_id == value, "the value is kept, so the row can show it"
    assert not (r.aws_instance_id or r.gcp_instance or r.azure_resource_id)


def test_a_cloud_scheme_with_an_unverified_shape_says_so():
    assert "not a shape verified" in N.parse_provider_id("aws:///zone/weird").undetermined


@pytest.mark.parametrize("value", ["k3s://node-1", "kind://docker/kind/kind-worker",
                                   "oci://ocid1.instance.oc1..aaaa"])
def test_another_providers_scheme_is_named_and_joined_to_nothing(value):
    r = N.parse_provider_id(value)
    assert r.instance_kind == "" and f"{r.scheme}://" in r.undetermined


@pytest.mark.parametrize("value", [None, "", 7, {"a": 1}])
def test_a_missing_provider_id_is_not_stated(value):
    r = N.parse_provider_id(value)
    assert r.undetermined == N.NOT_STATED and r.provider_id == ""


# ── the check ────────────────────────────────────────────────────────────────
def _estate(nodes, pods=(), **more):
    return F.merge(F.builtins(), {"nodes": list(nodes), "pods": list(pods),
                                  "namespaces": [F.ns("app")],
                                  "serviceaccounts": [F.sa("app", "app")]}, more)


def _scan(estate, **server):
    t = F.FakeApiServer(estate, **server)
    return K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t))


def _rows(sc):
    return [r for r in sc.results if r.check_id == "K8S-NI-01"]


def test_the_check_reports_each_kind_of_instance_as_a_relationship():
    sc = _scan(_estate([node("a", AWS_ID), node("b", AWS_ID.replace("0abc", "0abd")),
                        node("c", GCE_ID), node("d", VMSS_ID)]))
    rows = _rows(sc)
    assert {r.status for r in rows} == {"INFO"}
    text = " | ".join(r.message for r in rows)
    assert "AWS EC2 instances: 2 nodes (a, b)." in text
    assert "Google Compute Engine instances: 1 node (c)." in text
    assert "Azure scale set instances: 1 node (d)." in text


def test_a_fargate_node_is_reported_as_having_no_instance_identity():
    (row,) = _rows(_scan(_estate([node("f", "aws:///us-east-1a/fargate-10.0.1.25")])))
    assert row.status == "INFO" and row.message.startswith("AWS Fargate nodes: 1 node (f).")
    assert "no instance identity is behind it" in row.message


def test_a_node_that_names_no_instance_is_a_warn_and_never_a_pass():
    sc = _scan(_estate([node("bare"), node("odd", "aws:///zone/weird")]))
    rows = _rows(sc)
    assert [r.status for r in rows] == ["WARN", "WARN"]
    assert all("NOT established" in r.message for r in rows)
    assert not [r for r in rows if r.status == "PASS"]


def test_a_node_of_a_provider_nothing_is_joined_for_is_said_as_it_is():
    (row,) = _rows(_scan(_estate([node("k", "k3s://k")])))
    assert row.status == "INFO" and "k3s://" in row.message and "NOT established" in row.message


def test_many_nodes_are_one_row_that_says_how_many_it_left_out():
    (row,) = _rows(_scan(_estate([node(f"n{i:02d}", AWS_ID[:-2] + f"{i:02d}")
                                  for i in range(12)])))
    assert row.message.startswith(
        "AWS EC2 instances: 12 nodes (n00, n01, n02, n03, n04 and 7 more).")


def test_no_nodes_is_said_not_passed():
    (row,) = _rows(_scan(_estate([])))
    assert row.status == "INFO" and "no nodes" in row.message


@pytest.mark.parametrize("how", ["deny", "unavailable"])
def test_an_unread_nodes_list_is_not_evaluated_and_draws_nothing(how):
    sc = _scan(_estate([node("a", AWS_ID)], [on(F.pod("p", host_network=True), "a")]),
               **{how: ["nodes"]})
    (row,) = _rows(sc)
    assert row.status == "INFO" and row.message.startswith("NOT EVALUATED")
    assert sc.graph is not None and not sc.graph.nodes("KubeNode")
    assert not sc.graph.edges("ATTACHED_TO")
    assert sc._coverage.complete is False
    inv = sc.cluster_inventory
    assert inv["node_identity"] is None and "nodes" in inv["gaps"]


def test_a_refused_nodes_list_names_the_grant_to_add():
    sc = _scan(_estate([node("a", AWS_ID)]), deny=["nodes"])
    assert "list nodes" in repr(sc._coverage.to_dict()), "the missing grant is named"
    assert "K8S-NI-01" in repr(sc._coverage.to_dict())


def test_the_check_declares_the_nodes_read_and_only_it():
    assert K.READS["K8S-NI-01"] == ("nodes",)
    (perm,) = K.DEFS["K8S-NI-01"].permissions
    assert perm.action == "list nodes" and "nodes/proxy" in perm.why


def test_the_reader_role_grants_the_nodes_read_and_never_the_kubelet():
    role = open(os.path.join(os.path.dirname(HERE), "deploy", "kubernetes",
                             "overwatch-reader.yaml"), encoding="utf-8").read()
    rules = [line for line in role.splitlines() if "resources:" in line]
    assert any('"nodes"' in line for line in rules)
    assert not any("nodes/" in line for line in rules)
    assert S.RESOURCES["nodes"].path == "/api/v1/nodes"


# ── the inventory ────────────────────────────────────────────────────────────
def test_the_inventory_counts_instance_kinds_and_the_reasons_for_the_rest():
    inv = _scan(_estate([node("a", AWS_ID), node("b", VM_ID), node("c"),
                         node("d", "k3s://d")])).cluster_inventory
    ni = inv["node_identity"]
    assert ni["nodes"] == 4 and ni["undetermined"] == 2
    assert ni["instance_kinds"] == {N.AZURE_VM: 1, N.EC2: 1}
    assert N.NOT_STATED in ni["undetermined_reasons"]
    assert "i-0abc" not in repr(ni), "counts only: no instance id is kept in the inventory"


# ── the graph ────────────────────────────────────────────────────────────────
def _graph(nodes, pods, **objects):
    base = {"clusterroles": [], "clusterrolebindings": [], "roles": [], "rolebindings": [],
            "serviceaccounts": [], "pods": list(pods), "nodes": list(nodes)}
    base.update(objects)
    return KIEM.analyze(Collection(items=base), CLUSTER, None).graph


def _node_id(name):
    return S.node_id(F.UID, "Node", None, name)


def _pod_id(name, ns="app"):
    return S.node_id(F.UID, "Pod", ns, name)


def _escalating(*pods):
    """Objects that put ``pods`` (running as app/app) on the KIEM graph."""
    return dict(clusterroles=[F.cluster_role("risky", F.rule([""], ["secrets"], ["list"]))],
                clusterrolebindings=[F.crb("g", "risky", F.svc_account("app", "app"))],
                serviceaccounts=[F.sa("app", "app")])


def test_every_listed_node_is_drawn_with_what_its_provider_id_establishes():
    g = _graph([node("a", AWS_ID), node("b"), node("c", "aws:///z/weird")], [])
    a, b, c = (g.node(_node_id(n))["props"] for n in "abc")
    assert a["cloud"] == "aws" and a["aws_instance_id"] == "i-0abc123def4567890"
    assert a["provider_id"] == AWS_ID and a["cluster_uid"] == F.UID
    assert a["scope"] == S.cluster_scope_uid(F.UID)
    assert "provider_id" not in b and b["undetermined"] == N.NOT_STATED
    assert "cloud" not in b and "instance_kind" not in b
    assert c["provider_id"] == "aws:///z/weird" and "instance_kind" not in c
    assert cnapp_kinds.kind_info("KubeNode").provider == "kubernetes"


def test_a_pod_on_the_graph_reaches_its_node_only_conditioned():
    g = _graph([node("a", AWS_ID)], [on(F.pod("web"), "a")], **_escalating())
    (e,) = g.edges("ATTACHED_TO")
    assert (e["src"], e["dst"]) == (_pod_id("web"), _node_id("a"))
    assert e["props"]["conditioned"] is True and e["props"]["condition"] == N.CONDITION
    assert "metadata endpoint is not read" in N.CONDITION


def test_a_host_network_pod_is_on_its_node_and_is_drawn_for_that():
    g = _graph([node("a", AWS_ID)], [on(F.pod("agent", host_network=True), "a"),
                                     on(F.pod("quiet"), "a")])
    (e,) = g.edges("ATTACHED_TO")
    assert e["src"] == _pod_id("agent") and e["props"]["conditioned"] is False
    assert e["props"]["host_network"] is True and "condition" not in e["props"]
    assert g.node(_pod_id("quiet")) is None, "a pod with nothing else to say is not drawn"


def test_a_system_namespace_host_network_pod_is_not_drawn_for_that_alone():
    g = _graph([node("a", AWS_ID)],
               [on(F.pod("kube-proxy-x", "kube-system", host_network=True), "a")])
    assert not g.edges("ATTACHED_TO") and not g.nodes("KubePod")


def test_a_pod_the_internet_reaches_is_drawn_onto_its_node():
    pod = on(F.pod("web"), "a")
    pod["metadata"]["labels"] = {"app": "web"}
    svc = F.service("web", lb_ip="8.8.8.8")
    svc["spec"]["selector"] = {"app": "web"}
    g = _graph([node("a", AWS_ID)], [pod], services=[svc], ingresses=[])
    assert [(e["src"], e["dst"]) for e in g.edges("EXPOSED_TO")] == [("internet", _pod_id("web"))]
    (e,) = g.edges("ATTACHED_TO")
    assert e["src"] == _pod_id("web") and e["props"]["conditioned"] is True


def test_a_pod_whose_node_is_not_listed_or_not_named_gets_no_edge():
    g = _graph([node("a", AWS_ID)],
               [on(F.pod("gone", host_network=True), "node-that-left"),
                F.pod("pending", host_network=True)], **_escalating())
    assert not g.edges("ATTACHED_TO")


def test_nodes_add_no_in_cluster_path():
    with_nodes = KIEM.analyze(Collection(items={
        "clusterroles": [], "clusterrolebindings": [], "roles": [], "rolebindings": [],
        "serviceaccounts": [], "nodes": [node("a", AWS_ID)],
        "pods": [on(F.pod("agent", host_network=True), "a")]}), CLUSTER, None)
    assert with_nodes.paths == []


# ── the join ─────────────────────────────────────────────────────────────────
ACCT = "111122223333"
EC2_ARN = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-0abc123def4567890"
ROLE = f"arn:aws:iam::{ACCT}:role/node"
PROFILE = f"arn:aws:iam::{ACCT}:instance-profile/node"
AWS_ADMIN = f"capability:admin:{ACCT}"


def _cluster_graph(nodes, pods, uid=F.UID):
    base = {"clusterroles": [], "clusterrolebindings": [], "roles": [], "rolebindings": [],
            "serviceaccounts": [], "pods": list(pods), "nodes": list(nodes)}
    return KIEM.analyze(Collection(items=base),
                        ClusterInfo(uid=uid, version="v1.30.4", distro="generic"), None).graph


def _aws_graph(instance=True, admin=True):
    g = SecurityGraph()
    g.add_node(AWS_ADMIN, "AdminCapability", account=ACCT)
    g.add_node(ROLE, "IAMRole")
    if instance:
        g.add_node(EC2_ARN, "EC2Instance", instance_id="i-0abc123def4567890")
        g.add_node(PROFILE, "InstanceProfile", arn=PROFILE)
        g.add_edge(EC2_ARN, PROFILE, "HAS_INSTANCE_PROFILE")
        g.add_edge(PROFILE, ROLE, "HAS_ROLE")
    if admin:
        g.add_edge(ROLE, AWS_ADMIN, "CAN_PRIVESC_TO")
    return g


def _union(*graphs):
    g = SecurityGraph()
    for x in graphs:
        g.merge(SecurityGraph.from_dict(x.to_dict()))
    return g


def _row(rows, name):
    (row,) = [r for r in rows if r["name"] == name]
    return row


def test_a_node_is_joined_to_the_instance_a_connected_account_holds():
    g = _union(_cluster_graph([node("a", AWS_ID)], [on(F.pod("agent", host_network=True), "a")]),
               _aws_graph())
    (row,) = X.stitch_nodes(g)
    assert row["state"] == X.NODE_JOINED and row["instance"] == EC2_ARN
    assert row["identities"] == [PROFILE] and row["conditioned"] is False
    assert (row["pods"], row["pods_on_node_network"]) == (1, 1)
    (e,) = [e for e in g.edges("ATTACHED_TO") if e["dst"] == EC2_ARN]
    assert e["src"] == _node_id("a") and e["props"]["basis"] == X.BASIS_NODE
    assert e["props"]["conditioned"] is False and e["props"]["provider_id"] == AWS_ID


def test_no_edge_runs_from_the_instance_back_into_the_cluster():
    g = _union(_cluster_graph([node("a", AWS_ID)], []), _aws_graph())
    X.stitch_nodes(g)
    assert not [e for e in g.edges() if e["src"] == EC2_ARN and e["dst"].startswith("k8s:")]


def _analyze(cluster, aws):
    return X.analyze({ACCT: aws.to_dict()}, {S.cluster_scope_uid(F.UID): cluster.to_dict()})


def test_a_host_network_pod_has_a_proven_path_to_the_node_roles_admin():
    res = _analyze(_cluster_graph([node("a", AWS_ID)],
                                  [on(F.pod("agent", host_network=True), "a")]), _aws_graph())
    (p,) = res.paths
    assert list(p.nodes) == [_pod_id("agent"), _node_id("a"), EC2_ARN, PROFILE, ROLE,
                             AWS_ADMIN]
    assert not p.to_dict().get("conditioned")
    assert res.node_links[0]["state"] == X.NODE_JOINED


def test_any_other_pods_path_is_conditioned_on_reaching_the_metadata_endpoint():
    cluster = _graph([node("a", AWS_ID)], [on(F.pod("web"), "a")], **_escalating())
    res = _analyze(cluster, _aws_graph())
    cross = [p for p in res.paths if p.nodes[-1] == AWS_ADMIN]
    assert cross and all(p.to_dict().get("conditioned") for p in cross)
    assert list(cross[0].nodes[:3]) == [_pod_id("web"), _node_id("a"), EC2_ARN]


def test_an_instance_no_connected_account_holds_is_stated_and_draws_nothing():
    g = _union(_cluster_graph([node("a", AWS_ID)], [on(F.pod("agent", host_network=True), "a")]),
               _aws_graph(instance=False))
    before = len(g.edges())
    (row,) = X.stitch_nodes(g)
    assert row["state"] == X.NODE_UNRESOLVED and "instance" not in row
    assert "not connected in this workspace" in row["reason"]
    assert "did not draw this instance" in row["reason"]
    assert len(g.edges()) == before
    res = _analyze(_cluster_graph([node("a", AWS_ID)],
                                  [on(F.pod("agent", host_network=True), "a")]),
                   _aws_graph(instance=False))
    assert res.paths == []


def test_an_instance_id_two_accounts_hold_joins_neither():
    other = SecurityGraph()
    other.add_node(EC2_ARN.replace(ACCT, "999900001111"), "EC2Instance",
                   instance_id="i-0abc123def4567890")
    g = _union(_cluster_graph([node("a", AWS_ID)], []), _aws_graph(), other)
    (row,) = X.stitch_nodes(g)
    assert row["state"] == X.NODE_UNRESOLVED and "2 instances" in row["reason"]
    assert not [e for e in g.edges("ATTACHED_TO") if e["props"].get("basis") == X.BASIS_NODE]


def test_two_clusters_naming_one_instance_are_both_conditioned():
    other_uid = "9" * 8 + F.UID[8:]
    g = _union(_cluster_graph([node("a", AWS_ID)], []),
               _cluster_graph([node("z", AWS_ID)], [], uid=other_uid), _aws_graph())
    rows = X.stitch_nodes(g)
    assert [r["state"] for r in rows] == [X.NODE_JOINED] * 2
    assert all(r["conditioned"] and "2 connected clusters" in r["condition"] for r in rows)
    edges = [e for e in g.edges("ATTACHED_TO") if e["props"].get("basis") == X.BASIS_NODE]
    assert len(edges) == 2 and all(e["props"]["conditioned"] for e in edges)


def test_an_instance_the_scan_drew_without_an_identity_says_none_is_drawn():
    aws = SecurityGraph()
    aws.add_node(EC2_ARN, "EC2Instance", instance_id="i-0abc123def4567890")
    (row,) = X.stitch_nodes(_union(_cluster_graph([node("a", AWS_ID)], []), aws))
    assert row["state"] == X.NODE_JOINED and row["identities"] == []


def test_an_instance_node_without_the_prop_is_found_by_its_arn():
    aws = SecurityGraph()
    aws.add_node(EC2_ARN, "EC2Instance")
    (row,) = X.stitch_nodes(_union(_cluster_graph([node("a", AWS_ID)], []), aws))
    assert row["instance"] == EC2_ARN


def test_a_fargate_node_and_an_undetermined_node_are_rows_with_no_edge():
    g = _union(_cluster_graph([node("f", "aws:///us-east-1a/fargate-10.0.1.25"),
                               node("u", "aws:///zone/weird"), node("bare")], []),
               _aws_graph())
    rows = X.stitch_nodes(g)
    assert _row(rows, "f")["state"] == X.NODE_NO_INSTANCE
    assert _row(rows, "u")["state"] == X.NODE_UNDETERMINED
    assert _row(rows, "bare")["reason"] == N.NOT_STATED
    assert not [e for e in g.edges("ATTACHED_TO") if e["props"].get("basis") == X.BASIS_NODE]


def test_an_azure_scale_set_instance_is_stated_as_not_inventoried():
    azure = SecurityGraph()
    azure.add_node(f"ow:azure:admin:azure.sub.{SUB}", "AdminCapability", scope=f"azure.sub.{SUB}")
    (row,) = X.stitch_nodes(_union(_cluster_graph([node("s", VMSS_ID)], []), azure))
    assert row["state"] == X.NODE_UNRESOLVED and "scale set" in row["reason"]


def test_an_azure_vm_in_an_unconnected_or_a_connected_subscription_says_which():
    cluster = _cluster_graph([node("v", VM_ID)], [])
    (row,) = X.stitch_nodes(_union(cluster))
    assert row["state"] == X.NODE_UNRESOLVED and "is not connected" in row["reason"]
    azure = SecurityGraph()
    azure.add_node(f"ow:azure:admin:azure.sub.{SUB}", "AdminCapability", scope=f"azure.sub.{SUB}")
    (row,) = X.stitch_nodes(_union(cluster, azure))
    assert "is connected, but its graph holds no virtual machine" in row["reason"]


def test_a_compute_engine_node_in_an_unconnected_project_says_so():
    (row,) = X.stitch_nodes(_union(_cluster_graph([node("g", GCE_ID)], [])))
    assert row["state"] == X.NODE_UNRESOLVED
    assert "project acme-prod is not connected" in row["reason"]


# ── the real builders name an instance the way the join reads it ─────────────
def test_the_real_azure_graph_names_a_vm_the_way_a_provider_id_does():
    import _fake_azure as A
    from engine import azure_graph, azure_inventory as I
    e = A.exposed_estate()
    e["vm"] = [A.vm("vm-web", nics=["nic-web"], principal="pid-web")]
    e["nic"] = [A.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
                      subnet=A.subnet_id("vnet-app", "web"), nsg_name="nsg-open")]
    azure = azure_graph.build(I.collect(A.FakeResourceGraph(e), A.SCOPE), None)[0]
    # the resource group in other letters' case, as the provider lower-cases it
    pid = "azure://" + A.rid("Microsoft.Compute/virtualMachines", "vm-web", rg="RG-APP")
    g = _union(_cluster_graph([node("v", pid), node("w", pid.replace("vm-web", "vm-none"))],
                              []), azure)
    rows = X.stitch_nodes(g)
    joined = _row(rows, "v")
    assert joined["state"] == X.NODE_JOINED
    assert g.node(joined["instance"])["kind"] == "AzureVM"
    assert joined["identities"] == ["ow:azure:principal:pid-web"]
    assert "is connected, but its graph holds no virtual machine" in _row(rows, "w")["reason"]


def test_the_real_gcp_graph_names_an_instance_the_way_a_provider_id_does():
    import _fake_gcp as GF
    from engine import gcp_graph as GG, gcp_inventory as GI
    rows = {"projects": [GF.project()], "instances": [GF.instance("web-1")]}
    snap = GI.collect(GF.FakeAssets(rows), GF.SCOPE, clock=lambda: GF.COLLECTED_AT)
    gcp = GG.build(snap, GI.normalize(snap)).graph
    by_id = f"gce://{GF.PROJECT_ID}/us-central1-a/web-1"
    by_number = f"gce://{GF.PROJECT}/us-central1-a/web-1"
    g = _union(_cluster_graph([node("i", by_id), node("n", by_number),
                               node("x", f"gce://{GF.PROJECT_ID}/us-central1-a/none")], []),
               gcp)
    out = X.stitch_nodes(g)
    for name in ("i", "n"):
        row = _row(out, name)
        assert row["state"] == X.NODE_JOINED, row
        assert g.node(row["instance"])["kind"] == "GceInstance"
        assert len(row["identities"]) == 1
        assert g.node(row["identities"][0])["kind"] == "GcpServiceAccount"
    assert "is connected, but its graph holds no instance none" in _row(out, "x")["reason"]


def test_the_real_aws_scanner_names_an_instance_the_way_the_join_reads_it():
    from test_cnapp_phase1 import make_scanner
    arn = make_scanner()._instance_arn("i-0abc123def4567890")
    aws = SecurityGraph()
    aws.add_node(arn, "EC2Instance")
    (row,) = X.stitch_nodes(_union(_cluster_graph([node("a", AWS_ID)], []), aws))
    assert row["state"] == X.NODE_JOINED and row["instance"] == arn


# ── the hub's cross-cloud view ───────────────────────────────────────────────
def _hub_estate():
    import test_cross_cloud_paths as H
    objects = H._cluster_objects()
    objects["nodes"] = [node("a", AWS_ID), node("bare"), node("s", VMSS_ID)]
    objects["pods"] = [on(p, "a") for p in objects["pods"]]
    svc, client = H._hub(cluster_objects=objects)
    H._connect_cluster(client)
    H._connect_azure(client)
    H._scan_both(svc, client)
    svc.registry.upsert_account(ACCT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    svc.registry.set_onboarding_status(ACCT, "active", 1000)
    svc.registry.bind_account(ACCT, "ws-a", 1000)
    svc.results.put(ACCT, {"account": ACCT, "graph_full": _aws_graph().to_dict(),
                           "attack_paths": [], "finding_catalog": [], "results": []})
    return H, H._paths(client)


def test_the_hub_serves_each_node_and_the_instance_it_is_or_why_not():
    H, out = _hub_estate()
    assert out["node_link_counts"] == {"joined": 1, "undetermined": 1, "unresolved": 1}
    assert out["node_links_total"] == 3 and out["node_links_truncated"] is False
    joined, scale_set, bare = out["node_links"]
    assert joined["state"] == "joined" and joined["instance"] == EC2_ARN
    assert joined["cluster_scope"] == H.CLUSTER_SCOPE and joined["identities"] == [PROFILE]
    assert (joined["pods"], joined["pods_on_node_network"]) == (1, 0)
    assert scale_set["state"] == "unresolved" and "scale set" in scale_set["reason"]
    assert bare["state"] == "undetermined" and bare["reason"] == N.NOT_STATED
    assert out["nodes"][joined["node"]] == {"kind": "KubeNode", "provider": "kubernetes",
                                            "name": "a"}
    assert out["nodes"][EC2_ARN]["provider"] == "aws"


def test_the_hubs_path_from_a_pod_through_its_node_is_conditioned():
    H, out = _hub_estate()
    through = [p for p in out["paths"] if EC2_ARN in p["nodes"]]
    assert through and all(p["conditioned"] for p in through)
    assert through[0]["nodes"][:3] == [H.POD_NODE, _node_id("a"), EC2_ARN]
    assert through[0]["nodes"][-1] == AWS_ADMIN


def test_a_stored_estate_from_before_the_node_join_is_recomputed():
    from hub import cnapp_service
    assert cnapp_service.ESTATE_VIEW >= 6
