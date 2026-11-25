"""Kubernetes Services and Ingresses in the outward view (the owner's decision, 2026-11-25:
widen the reader role to list them).

Held here:

* the cluster scan reads Services and Ingresses, and ``K8sScan.held_public`` holds their
  load balancers' public addresses and host names (status.loadBalancer.ingress[].ip /
  .hostname, Kubernetes' OpenAPI model); a ClusterIP Service adds nothing;
* an unread list makes the held list not whole and names the gap;
* a public DNS record another scan read, pointing at a cluster's load balancer, is scanned;
* a cluster has no DNS zones of its own, so its scan adds no "read no DNS records" gap;
* the hub's outward view reads the workspace's cluster scopes;
* the reader role grants list/get on services and ingresses, and nothing more.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                     # noqa: E402
import test_azure_dns as AZ                                               # noqa: E402
from test_nested_scope_scans import svc                                  # noqa: E402,F401 (fixture)
from engine import cnapp_outward as W                                     # noqa: E402
from engine import k8s_checks as K                                        # noqa: E402
from engine import k8s_source as S                                        # noqa: E402

LB_IP = "34.120.10.20"
LB_HOST = "a1b2c3-123456.us-east-1.elb.amazonaws.com"
CLUSTER = f"k8s.cluster.{F.UID}"


def _scan(**server):
    t = F.FakeApiServer(F.exposed_cluster(), **server)
    return K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t))


def _payload(**server):
    from hub.cnapp_service import serialize_scanner
    return serialize_scanner(_scan(**server))


def test_the_cluster_holds_its_load_balancers():
    hp = _scan().held_public
    assert hp["provider"] == "kubernetes" and hp["read"] is True and hp["gaps"] == []
    assert hp["addresses"] == [LB_IP] and hp["hosts"] == [LB_HOST]
    assert _payload()["held_public"] == hp


def test_an_unread_list_is_not_whole_and_says_so():
    hp = _scan(deny=["services"]).held_public
    assert hp["read"] is False and "services were not listed" in hp["gaps"][0]
    assert hp["addresses"] == [] and hp["hosts"] == [LB_HOST]


def test_a_record_at_the_cluster_load_balancer_is_scanned():
    az = AZ._payload()
    az["dns_inventory"]["records"] += [
        {"zone": "contoso.com", "name": "k8s.contoso.com", "type": "A", "targets": [LB_IP]},
        {"zone": "contoso.com", "name": "shop.contoso.com.x", "type": "CNAME",
         "targets": [LB_HOST]}]
    v = W.view({AZ.F.SCOPE: az, CLUSTER: _payload()}, [])
    names = {r["name"] for r in v["records"]}
    assert "k8s.contoso.com" not in names and "shop.contoso.com.x" not in names
    held = W.held({CLUSTER: _payload()})
    assert W.classify("x", LB_HOST, set(), held)[2] == \
        "a scanned cluster's LoadBalancer Service or Ingress holds it"


def test_a_cluster_adds_no_missing_dns_gap():
    gaps = W.view({CLUSTER: _payload()}, [])["coverage"]["gaps"]
    assert not any(CLUSTER in g for g in gaps)
    assert any("Kubernetes cluster's scan holds" in x
               for x in W.view({}, [])["coverage"]["limits"])


def test_the_hub_reads_cluster_scopes(svc):
    svc.scopes.create_connection("ws-a", {
        "provider": "kubernetes", "root_scope_kind": "cluster", "root_scope_native_id": F.UID,
        "auth_method": "collector"})
    az = AZ._payload()
    az["dns_inventory"]["records"].append(
        {"zone": "contoso.com", "name": "k8s.contoso.com", "type": "A", "targets": [LB_IP]})
    svc.results.put(AZ.F.SCOPE, az)
    before = {r["name"] for r in svc.outside_estate(workspace_id="ws-a")["records"]}
    svc.results.put(CLUSTER, _payload())
    after = {r["name"] for r in svc.outside_estate(workspace_id="ws-a")["records"]}
    assert "k8s.contoso.com" in before and "k8s.contoso.com" not in after


def test_the_probe_names_the_missing_reads_in_the_words_the_console_parses():
    """frontend/src/lib/clusterReader.ts reads this detail to show its re-apply notice."""
    from providers import k8s_plugin as P
    import test_k8s_plugin as KP
    s, _t = KP._session(deny=["services", "ingresses"])
    out = P.PROVIDER.probe(s)
    assert out["healthy"] is False
    assert out["detail"].endswith(
        ": the token cannot list services, list ingresses.networking.k8s.io; apply "
        "deploy/kubernetes/overwatch-reader.yaml")


def test_the_reader_role_reads_services_and_ingresses_and_only_reads():
    import yaml
    with open(os.path.join(os.path.dirname(HERE), "deploy", "kubernetes",
                           "overwatch-reader.yaml"), encoding="utf-8") as f:
        (role,) = [d for d in yaml.safe_load_all(f) if d["kind"] == "ClusterRole"]
    granted = {(g, r): set(rule["verbs"]) for rule in role["rules"]
               for g in rule["apiGroups"] for r in rule["resources"]}
    assert granted[("", "services")] == {"get", "list"}
    assert granted[("networking.k8s.io", "ingresses")] == {"get", "list"}
