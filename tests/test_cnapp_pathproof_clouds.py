"""The per-hop proof of Azure, Google Cloud, Oracle and Kubernetes paths
(engine/cnapp_pathproof_clouds).

What must hold:

* every edge kind each cloud's graph writes in the golden estate has a rule (a new kind
  fails here until it gets one, or the proof shows it as "no rule written");
* every command a rule emits starts with one of the commands checked against the vendor's
  own reference (VERIFIED below, with the page each was read on), and carries no
  placeholder;
* a proof claims nothing firm that the edge does not record: a conditioned edge is
  conditioned, an unread layer is unverified.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import cnapp_pathproof_clouds as PC                         # noqa: E402

#: Command prefix -> the vendor reference page its syntax was checked on (2026-11-29).
VERIFIED = {
    "gcloud storage buckets get-iam-policy gs://": "cloud.google.com/sdk/gcloud/reference/storage/buckets/get-iam-policy",
    "gcloud compute instances describe ": "cloud.google.com/sdk/gcloud/reference/compute/instances/describe",
    "gcloud sql instances describe ": "cloud.google.com/sdk/gcloud/reference/sql/instances/describe",
    "gcloud run services describe ": "cloud.google.com/sdk/gcloud/reference/run/services/describe",
    "gcloud functions describe ": "cloud.google.com/sdk/gcloud/reference/functions/describe",
    "gcloud container clusters describe ": "cloud.google.com/sdk/gcloud/reference/container/clusters/describe",
    "gcloud secrets get-iam-policy ": "cloud.google.com/sdk/gcloud/reference/secrets/get-iam-policy",
    "gcloud iam service-accounts get-iam-policy ": "cloud.google.com/sdk/gcloud/reference/iam/service-accounts/get-iam-policy",
    "gcloud projects get-iam-policy ": "cloud.google.com/sdk/gcloud/reference/projects/get-iam-policy",
    "az network nic show --ids ": "learn.microsoft.com/cli/azure/network/nic",
    "az vm show --ids ": "learn.microsoft.com/cli/azure/vm",
    "az storage account show --ids ": "learn.microsoft.com/cli/azure/storage/account",
    "az role assignment list --assignee ": "learn.microsoft.com/cli/azure/role/assignment",
    "oci network vnic get --vnic-id ": "docs.oracle.com/iaas/tools/oci-cli/.../network/vnic/get",
    "oci compute instance get --instance-id ": "docs.oracle.com/iaas/tools/oci-cli/.../compute/instance/get",
    "oci iam dynamic-group get --dynamic-group-id ": "docs.oracle.com/iaas/tools/oci-cli/.../iam/dynamic-group/get",
    "oci iam policy list --compartment-id ": "docs.oracle.com/iaas/tools/oci-cli/.../iam/policy/list",
    "kubectl get ": "kubernetes.io/docs/reference/kubectl/generated/kubectl_get",
    "az network lb show --ids ": "learn.microsoft.com/cli/azure/network/lb",
    "az network application-gateway show --ids ": "learn.microsoft.com/cli/azure/network/application-gateway",
    "oci iam group list-users --group-id ": "docs.oracle.com/iaas/tools/oci-cli/.../iam/group/list-users",
}


def _golden(cloud):
    with open(os.path.join(HERE, "golden", "clouds", f"{cloud}.serialized.json"), encoding="utf-8") as fh:
        d = json.load(fh)
    found = {}

    def walk(o):
        if isinstance(o, dict):
            if "graph" not in found and isinstance(o.get("edges"), list) and \
                    isinstance(o.get("nodes"), list) and o["nodes"] and isinstance(o["nodes"][0], dict):
                found["graph"] = o
            if "paths" not in found and isinstance(o.get("attack_paths"), list):
                found["paths"] = o["attack_paths"]
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(d)
    return found["graph"], found.get("paths") or []


CLOUDS = ("azure", "gcp", "kubernetes", "oracle")


def _every_edge_as_a_path(graph):
    return [{"nodes": [e["source"], e["target"]], "edges": [[e["source"], e["target"], e["kind"]]]}
            for e in graph["edges"]]


def test_every_edge_kind_in_each_golden_graph_has_a_rule():
    missing = []
    for cloud in CLOUDS:
        graph, _paths = _golden(cloud)
        kinds = {n["id"]: n.get("kind") for n in graph["nodes"]}
        for proof in PC.prove_scope_paths(cloud, _every_edge_as_a_path(graph), graph):
            (hop,) = proof["hops"]
            if not hop["rule_written"]:
                missing.append((cloud, hop["kind"], kinds.get(hop["from"]), kinds.get(hop["to"])))
    assert not missing, sorted(set(missing))


def test_every_command_is_a_checked_one_with_its_ids_filled_in():
    seen = set()
    for cloud in CLOUDS:
        graph, _paths = _golden(cloud)
        for proof in PC.prove_scope_paths(cloud, _every_edge_as_a_path(graph), graph):
            for v in proof["hops"][0]["verify"]:
                cmd = v["command"]
                prefix = next((p for p in VERIFIED if cmd.startswith(p)), None)
                assert prefix, f"{cmd!r} is not a checked command"
                assert "None" not in cmd and "{" not in cmd and "<" not in cmd, cmd
                seen.add(prefix)
    # most of the checked commands are reached by the golden estates
    assert len(seen) >= 10, sorted(seen)


def test_a_proof_claims_nothing_firm_the_edge_does_not_record():
    for cloud in CLOUDS:
        graph, paths = _golden(cloud)
        for proof in PC.prove_scope_paths(cloud, paths, graph):
            for h in proof["hops"]:
                edge = next((e for e in graph["edges"] if e["source"] == h["from"]
                             and e["target"] == h["to"] and e["kind"] == h["kind"]), None)
                if edge and edge.get("conditioned"):
                    assert h["strength"] == "conditioned", (cloud, h)
                elif edge and edge.get("unreadable"):
                    assert h["strength"] == "unverified", (cloud, h)
                assert h["claim"] and "None" not in h["claim"], (cloud, h["claim"])


def test_a_gcp_store_inside_a_perimeter_names_the_ingress_verdict():
    graph = {"nodes": [{"id": "internet", "kind": "InternetSource"},
                       {"id": "//storage.googleapis.com/b1", "kind": "GcsBucket", "name": "b1"}],
             "edges": [{"source": "internet", "target": "//storage.googleapis.com/b1",
                        "kind": "EXPOSED_TO", "conditioned": True, "via": "allUsers as roles/storage.objectViewer",
                        "perimeter": "accessPolicies/1/servicePerimeters/p",
                        "ingress": "office admits unauthenticated requests only from access level x"}]}
    path = {"nodes": ["internet", "//storage.googleapis.com/b1"],
            "edges": [["internet", "//storage.googleapis.com/b1", "EXPOSED_TO"]]}
    (hop,) = PC.prove_scope_paths("gcp", [path], graph)[0]["hops"]
    assert hop["claim"] == "The internet reaches b1: allUsers as roles/storage.objectViewer."
    assert hop["verify"][0]["command"] == "gcloud storage buckets get-iam-policy gs://b1"
    assert "office admits unauthenticated requests only from access level x" in hop["limits"][0]
    assert hop["strength"] == "conditioned"


def _one(provider, nodes, edge):
    graph = {"nodes": nodes, "edges": [edge]}
    path = {"nodes": [edge["source"], edge["target"]],
            "edges": [[edge["source"], edge["target"], edge["kind"]]]}
    (hop,) = PC.prove_scope_paths(provider, [path], graph)[0]["hops"]
    return hop


def test_kubernetes_pod_exposure_and_identity_have_rules_and_commands():
    pod = "k8s:c1:shop:Pod:web-1"
    sa = "k8s:c1:shop:ServiceAccount:web"
    h = _one("kubernetes", [{"id": "internet", "kind": "InternetSource"}, {"id": pod, "kind": "KubePod"}],
             {"source": "internet", "target": pod, "kind": "EXPOSED_TO", "conditioned": True,
              "via": ["LoadBalancer shop/web"], "why": "exposed only by a load-balancer host name"})
    assert h["rule_written"] and h["claim"] == "The internet reaches pod shop/web-1 through LoadBalancer shop/web."
    assert [v["command"] for v in h["verify"]] == ["kubectl get services -n shop -o yaml",
                                                   "kubectl get ingresses -n shop -o yaml"]
    assert "exposed only by a load-balancer host name." in h["limits"]
    h = _one("kubernetes", [{"id": pod, "kind": "KubePod"}, {"id": sa, "kind": "KubeServiceAccount"}],
             {"source": pod, "target": sa, "kind": "HAS_ROLE", "conditioned": False, "api_token": True})
    assert h["claim"] == "Pod shop/web-1 runs as service account shop/web and mounts its API token."
    assert h["verify"][0]["command"] == "kubectl get pod web-1 -n shop -o yaml"


def test_azure_directory_hops_name_their_graph_reads_and_give_no_unchecked_command():
    user = "ow:azure:principal:u1"
    grp = "ow:azure:principal:g1"
    h = _one("azure", [{"id": user, "kind": "EntraUser", "name": "dana"}, {"id": grp, "kind": "EntraGroup", "name": "ops"}],
             {"source": user, "target": grp, "kind": "CAN_ASSUME", "conditioned": False, "basis": "group-membership"})
    assert h["rule_written"] and h["claim"] == "dana is a member of group ops." and h["verify"] == []
    assert h["reads"][0].startswith("Microsoft Graph: group_members")


def test_oracle_group_membership_gives_its_command():
    h = _one("oracle", [{"id": "ocid1.user.oc1..bob", "kind": "OracleUser"},
                        {"id": "ocid1.group.oc1..admins", "kind": "OracleGroup"}],
             {"source": "ocid1.user.oc1..bob", "target": "ocid1.group.oc1..admins", "kind": "HAS_ROLE"})
    assert h["verify"][0]["command"] == "oci iam group list-users --group-id ocid1.group.oc1..admins --all"
