"""Attack surface features 7, 9, 11 and 12: who owns an asset and why it is exposed, a
new known-exploited CVE between scans, ranking factors, and the Kubernetes service a
load balancer fronts.

Held here:

* (12) a controller's tags on a load balancer become ``k8s_*`` props, each value the
  tag's own text; tags that could not be read mark the node, never "not Kubernetes";
  tags are asked for twenty load balancers at a time;
* (7) the organisation walk gives each account its path of unit names, and says when
  it stopped; a DNS name is followed to the resource that holds its target, through
  other names in the same records; the hub puts an ownership block on every asset and
  says what it did not read;
* (11) each asset lists the facts it is ordered by, and factors order assets only
  within a severity;
* (9) a CVE that joins the known-exploited list is flagged on a resource a stored scan
  proved internet-reachable, recorded and sent; a refresh that brought no KEV list, or
  a first KEV list, is "not compared", never "nothing new".
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import aws_easm, aws_live_scanner as A, cnapp_outward as W    # noqa: E402
from engine.aws_graph import SecurityGraph                                # noqa: E402

ACCT = "111111111111"
MGMT = "222222222222"


# ── feature 12: the Kubernetes service a load balancer fronts ──────────────────────
def test_the_load_balancer_controller_tags_name_the_cluster_and_service():
    assert A._k8s_lb_facts({"elbv2.k8s.aws/cluster": "prod-eks",
                            "service.k8s.aws/stack": "shop/checkout",
                            "service.k8s.aws/resource": "LoadBalancer"}) == {
        "k8s_controller": "aws-load-balancer-controller", "k8s_cluster": "prod-eks",
        "k8s_service": "shop/checkout"}
    assert A._k8s_lb_facts({"elbv2.k8s.aws/cluster": "prod-eks",
                            "ingress.k8s.aws/stack": "edge-group"}) == {
        "k8s_controller": "aws-load-balancer-controller", "k8s_cluster": "prod-eks",
        "k8s_ingress": "edge-group"}


def test_the_in_tree_controller_tags_are_read_too_and_other_tags_say_nothing():
    assert A._k8s_lb_facts({"kubernetes.io/service-name": "default/web",
                            "kubernetes.io/cluster/dev-eks": "owned"}) == {
        "k8s_controller": "in-tree", "k8s_cluster": "dev-eks", "k8s_service": "default/web"}
    assert A._k8s_lb_facts({"Name": "web", "team": "shop"}) == {}


class _Elb:
    def __init__(self, tags=None, fail=False):
        self.tags, self.fail, self.calls = tags or {}, fail, []

    def describe_tags(self, **kw):
        ids = kw.get("ResourceArns") or kw.get("LoadBalancerNames")
        self.calls.append(list(ids))
        if self.fail:
            raise RuntimeError("AccessDenied")
        key = "ResourceArn" if "ResourceArns" in kw else "LoadBalancerName"
        return {"TagDescriptions": [
            {key: i, "Tags": [{"Key": k, "Value": v} for k, v in self.tags.get(i, {}).items()]}
            for i in ids]}


def _lb_graph(n=1):
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    drawn = []
    for i in range(n):
        node = f"lb/arn-{i}"
        g.add_node(node, "LoadBalancer", name=f"lb-{i}", dns=f"lb-{i}.elb.amazonaws.com")
        g.add_edge("internet", node, "EXPOSED_TO", ports="443")
        drawn.append((f"arn-{i}", node))
    return g, drawn


def test_the_tags_are_put_on_the_node_and_reach_the_surface():
    g, drawn = _lb_graph()
    elb = _Elb({"arn-0": {"elbv2.k8s.aws/cluster": "prod-eks",
                          "service.k8s.aws/stack": "shop/checkout"}})
    A.AWSLiveScanner._l7_k8s_tags(g, elb, drawn, "ResourceArns", "ResourceArn")
    asset = aws_easm.build_surface(g, [])["assets"][0]
    assert asset["kubernetes"] == {"read": True, "cluster": "prod-eks",
                                   "service": "shop/checkout", "ingress": None,
                                   "controller": "aws-load-balancer-controller"}


def test_tags_that_could_not_be_read_are_not_read_never_not_kubernetes():
    g, drawn = _lb_graph()
    A.AWSLiveScanner._l7_k8s_tags(g, _Elb(fail=True), drawn, "ResourceArns", "ResourceArn")
    k = aws_easm.build_surface(g, [])["assets"][0]["kubernetes"]
    assert k["read"] is False and k["service"] is None
    # tags read, naming no Kubernetes object: no block at all
    g2, drawn2 = _lb_graph()
    A.AWSLiveScanner._l7_k8s_tags(g2, _Elb({"arn-0": {"team": "x"}}), drawn2,
                                  "ResourceArns", "ResourceArn")
    assert aws_easm.build_surface(g2, [])["assets"][0]["kubernetes"] is None


def test_tags_are_asked_for_twenty_load_balancers_at_a_time():
    g, drawn = _lb_graph(45)
    elb = _Elb()
    A.AWSLiveScanner._l7_k8s_tags(g, elb, drawn, "LoadBalancerNames", "LoadBalancerName")
    assert [len(c) for c in elb.calls] == [20, 20, 5]


# ── feature 7: where an account sits, and which names point at a resource ──────────
class _Org:
    """An organisation: Root > Workloads > Prod, with one account at each level."""
    TREE = {"r-1": (["100000000001"], [("ou-w", "Workloads")]),
            "ou-w": (["100000000002"], [("ou-p", "Prod")]),
            "ou-p": (["100000000003"], [])}

    def __init__(self, deny=None):
        self.deny = deny

    def get_paginator(self, op):
        raise RuntimeError("no paginator")           # _paginate_strict falls back to the call

    def list_roots(self):
        return {"Roots": [{"Id": "r-1", "Name": "Root"}]}

    def list_accounts_for_parent(self, ParentId):
        if ParentId == self.deny:
            raise RuntimeError("AccessDenied")
        return {"Accounts": [{"Id": a} for a in self.TREE[ParentId][0]]}

    def list_organizational_units_for_parent(self, ParentId):
        return {"OrganizationalUnits": [{"Id": i, "Name": n} for i, n in self.TREE[ParentId][1]]}


def _scanner():
    return A.AWSLiveScanner.__new__(A.AWSLiveScanner)


def test_the_organisation_walk_gives_each_account_its_path_of_unit_names():
    paths, gap = _scanner()._org_ou_paths(_Org())
    assert gap is None
    assert paths == {"100000000001": ["Root"], "100000000002": ["Root", "Workloads"],
                     "100000000003": ["Root", "Workloads", "Prod"]}


def test_a_walk_that_stopped_says_so_and_keeps_what_it_read():
    paths, gap = _scanner()._org_ou_paths(_Org(deny="ou-p"))
    assert "ou-p" in gap and "100000000003" not in paths
    assert paths["100000000002"] == ["Root", "Workloads"]


def _rec(name, *targets, rtype="CNAME"):
    return {"zone": "example.com", "name": name, "type": rtype, "alias": False,
            "targets": list(targets)}


def _payload(records, *, nodes=(), addresses=(), truncated=False):
    return {"dns_inventory": {"read": True, "zones": ["example.com"], "gaps": [],
                              "records_total": len(records), "records_truncated": truncated,
                              "records": records},
            "net_index": {"addresses": [[ip, [[node]]] for ip, node in addresses],
                          "addresses_total": len(addresses), "addresses_truncated": False,
                          "gaps": []},
            "graph_full": {"nodes": list(nodes), "links": []}}


def test_a_name_is_followed_to_the_resource_that_holds_its_target():
    lb = {"id": "lb/1", "kind": "LoadBalancer", "props": {"dns": "lb-1.elb.amazonaws.com"}}
    bucket = {"id": "arn:aws:s3:::site.example.com", "kind": "S3Bucket", "props": {}}
    out = W.names_pointing_at({
        ACCT: _payload([_rec("app.example.com", "lb-1.elb.amazonaws.com"),
                        _rec("www.example.com", "app.example.com"),
                        _rec("site.example.com", "s3-website-us-east-1.amazonaws.com"),
                        _rec("ssh.example.com", "203.0.113.9", rtype="A"),
                        _rec("gone.example.com", "lb-9.elb.amazonaws.com")],
                       nodes=[lb, bucket], addresses=[("203.0.113.9", "eni-1")])})
    assert out["read"] is True
    assert out["names"] == {ACCT: {
        "lb/1": ["app.example.com", "www.example.com"],
        "arn:aws:s3:::site.example.com": ["site.example.com"],
        "eni-1": ["ssh.example.com"]}}


def test_a_name_in_one_account_reaches_a_resource_in_another_and_a_loop_ends():
    lb = {"id": "lb/2", "kind": "LoadBalancer", "props": {"dns": "lb-2.elb.amazonaws.com"}}
    out = W.names_pointing_at({
        ACCT: _payload([_rec("a.example.com", "lb-2.elb.amazonaws.com"),
                        _rec("x.example.com", "y.example.com"),
                        _rec("y.example.com", "x.example.com")]),
        MGMT: _payload([], nodes=[lb])})
    assert out["names"] == {MGMT: {"lb/2": ["a.example.com"]}}


def test_a_cut_inventory_means_the_names_are_not_all_read():
    assert W.names_pointing_at({ACCT: _payload([], truncated=True)})["read"] is False
    assert W.names_pointing_at({ACCT: {"graph_full": {"nodes": []}}})["read"] is False


def _svc():
    from store import aws_state
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), clock=lambda: 1000)
    for acct in (ACCT, MGMT):
        reg.upsert_account(acct, now_epoch=1)
        reg.set_onboarding_status(acct, "active", 1)
    return svc


def _scan(acct, *, org=None):
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("lb/1", "LoadBalancer", name="shop", dns="lb-1.elb.amazonaws.com")
    g.add_node("i-1", "EC2Instance", name="web")
    g.add_edge("internet", "lb/1", "EXPOSED_TO", ports="443")
    g.add_edge("lb/1", "i-1", "TARGETS")
    p = {"account": acct, "graph_full": g.to_dict(), "attack_paths": [],
         "results": [{"check_id": "EXPOSURE-02", "status": "PASS", "message": "ok"}],
         "coverage": {}, "dns_inventory": {
             "read": True, "zones": ["example.com"], "gaps": [], "records_total": 1,
             "records_truncated": False,
             "records": [_rec("shop.example.com", "lb-1.elb.amazonaws.com")]}}
    if org:
        p["org_accounts"] = org
    return p


def test_the_hub_puts_ownership_dns_names_and_the_chain_on_each_asset():
    svc = _svc()
    svc.results.put(ACCT, _scan(ACCT))
    svc.results.put(MGMT, {"account": MGMT, "org_accounts": {
        "read": True, "gaps": [], "ou_read": True, "accounts": [
            {"id": ACCT, "name": "dev", "status": "ACTIVE", "ou_path": ["Root", "Workloads"]}]}})
    surf = svc.get_external_surface(ACCT, own_ctx=svc.surface_ownership_ctx())
    a = surf["assets"][0]
    assert a["dns_names"] == ["shop.example.com"] and a["dns_names_total"] == 1
    assert a["why"]["hops"] == [{"from": "lb/1", "id": "i-1", "kind": "EC2Instance",
                                 "label": "web"}]
    own = a["ownership"]
    assert own["account_name"] == "dev" and own["ou_path"] == ["Root", "Workloads"]
    assert own["ou_read"] is True and own["ou_why"] == ""
    assert own["application"] is None
    assert own["application_basis"] == "no application registry is configured"
    # resource tags are not read, and the surface says so
    assert surf["ownership"]["tags_read"] is False and surf["ownership"]["tags_note"]
    # the management scan carries no DNS inventory, so the names are not all read
    assert surf["ownership"]["dns_read"] is False and a["dns_names_read"] is False


def test_an_account_no_scan_lists_has_no_path_and_says_why():
    svc = _svc()
    svc.results.put(ACCT, _scan(ACCT))
    surf = svc.get_external_surface(ACCT, own_ctx=svc.surface_ownership_ctx())
    own = surf["assets"][0]["ownership"]
    assert own["ou_path"] is None and own["ou_read"] is False
    assert "management account" in own["ou_why"]
    assert surf["ownership"]["dns_read"] is True and surf["ownership"]["org_read"] is False


def test_a_restricted_view_joins_only_what_it_sees_and_says_the_names_are_partial():
    class Vis:
        def keep(self, rows, key="account_id"):
            return [r for r in rows if r.get(key) == ACCT]

        def sees(self, uid):
            return uid == ACCT
    svc = _svc()
    svc.results.put(ACCT, _scan(ACCT))
    hidden = _scan(MGMT)
    hidden["dns_inventory"]["records"] = [_rec("secret.example.com", "lb-1.elb.amazonaws.com")]
    svc.results.put(MGMT, hidden)
    ctx = svc.surface_ownership_ctx(visible=Vis())
    surf = svc.get_external_surface(ACCT, own_ctx=ctx)
    assert surf["assets"][0]["dns_names"] == ["shop.example.com"]
    assert surf["ownership"]["dns_partial"] is True and surf["ownership"]["dns_read"] is False


def test_the_surface_without_a_context_carries_no_ownership():
    svc = _svc()
    svc.results.put(ACCT, _scan(ACCT))
    surf = svc.get_external_surface(ACCT)
    assert "ownership" not in surf and "ownership" not in surf["assets"][0]


# ── feature 11: ranking factors ────────────────────────────────────────────────────
def _factor_keys(asset):
    return [f["factor"] for f in asset["factors"]]


def test_each_asset_lists_the_facts_it_is_ordered_by():
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("eni-ssh", "NetworkInterface")
    g.add_edge("internet", "eni-ssh", "EXPOSED_TO", ports="tcp/22")
    g.add_node("apigw/open", "ApiGateway", authless=True, auth_posture="unauthenticated")
    g.add_edge("internet", "apigw/open", "EXPOSED_TO")
    g.add_node("lb/login", "LoadBalancer", auth_posture="authenticated", authless=False)
    g.add_edge("internet", "lb/login", "EXPOSED_TO", ports="443")
    g.add_node("agent-1", "BedrockAgent")
    g.add_edge("internet", "agent-1", "EXPOSED_TO")
    by = {a["id"]: a for a in aws_easm.build_surface(g, [])["assets"]}
    assert _factor_keys(by["eni-ssh"]) == ["sensitive_port"]
    assert by["eni-ssh"]["factors"][0]["evidence"] == "SSH"
    assert _factor_keys(by["apigw/open"]) == ["no_edge_auth"]
    assert _factor_keys(by["lb/login"]) == ["login_surface"]
    assert _factor_keys(by["agent-1"]) == ["ai_endpoint"]
    assert all(f["group"] in ("attractive", "discoverable") and f["label"]
               for a in by.values() for f in a["factors"])


def test_factors_order_within_a_severity_and_never_across_one():
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    for nid, kind in (("a-plain", "NetworkInterface"), ("z-ai", "BedrockAgent"),
                      ("m-ssh", "NetworkInterface")):
        g.add_node(nid, kind)
    g.add_edge("internet", "a-plain", "EXPOSED_TO", ports="tcp/443")
    g.add_edge("internet", "z-ai", "EXPOSED_TO", ports="tcp/443")
    g.add_edge("internet", "m-ssh", "EXPOSED_TO", ports="tcp/22")
    surf = aws_easm.build_surface(g, [])
    # HIGH (the sensitive port) stays first; among the MEDIUM pair the one with a factor leads
    assert [(a["id"], a["severity"]) for a in surf["assets"]] == [
        ("m-ssh", "HIGH"), ("z-ai", "MEDIUM"), ("a-plain", "MEDIUM")]
    assert surf["counts"]["total"] == 3                       # nothing is hidden


def test_a_public_dns_name_is_a_factor_and_an_unread_inventory_is_not_no_name():
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    for nid in ("a", "b"):
        g.add_node(nid, "NetworkInterface")
        g.add_edge("internet", nid, "EXPOSED_TO", ports="tcp/443")
    surf = aws_easm.add_dns_names(aws_easm.build_surface(g, []),
                                  {"b": ["x.example.com", "w.example.com"]}, read=False)
    first, second = surf["assets"]
    assert first["id"] == "b" and _factor_keys(first) == ["public_dns_name"]
    assert first["factors"][0]["evidence"] == "w.example.com and 1 more"
    assert second["dns_names"] == [] and second["dns_names_read"] is False


# ── feature 9: a new known-exploited CVE between scans ─────────────────────────────
class _Refresher:
    """A signature refresher whose KEV list changes on refresh."""
    def __init__(self, before, after, applied=("kev",)):
        self._kev, self._after, self._applied = before, after, set(applied)
        self._done: set = set()

    def bundle_callable(self):
        return None if self._kev is None else {"records": [], "kev": sorted(self._kev)}

    def refresh(self, *, triggered_by="", only=None):
        if "kev" in self._applied:
            self._kev = self._after
        self._done = set(self._applied)
        return {"enabled": True}

    def last_applied(self):
        return set(self._done)


def _kev_svc(before, after, applied=("kev",)):
    svc = _svc()
    svc._vulndb_refresher = _Refresher(before, after, applied)
    for node, cve, reach in (("i-1", "CVE-2026-0001", True), ("i-2", "CVE-2026-0001", False),
                             ("i-1", "CVE-2020-0009", True)):
        svc.state.upsert_ingested_vuln({
            "account": ACCT, "node_id": node, "cve": cve, "node_kind": "EC2Instance",
            "severity": "HIGH", "kev": False, "sources": ["ingest:test"],
            "suppressed": False, "last_seen_epoch": 1})
        svc.state.write_ingested_verdict(ACCT, node, cve, {"reachable_from_internet": reach})
    return svc


def test_a_cve_that_joins_kev_is_flagged_on_what_is_internet_reachable():
    svc = _kev_svc({"CVE-2020-0009"}, {"CVE-2020-0009", "CVE-2026-0001"})
    out = svc.vulndb_refresh(feed="kev")["kev_exposure"]
    assert out["compared"] is True and out["kev_added"] == 1
    assert out["exposed_total"] == 1 and out["held_not_exposed_total"] == 1
    acct = out["accounts"][0]
    assert acct["account"] == ACCT and acct["held_not_exposed"] == 1
    assert acct["exposed"] == [{"node_id": "i-1", "node_kind": "EC2Instance",
                                "cve": "CVE-2026-0001", "severity": "HIGH"}]
    assert out["limits"]
    # kept in the surface history, under the refresh that found it
    assert svc.surface_history.recent_kev(ACCT, 0) == [
        {"asset_id": "i-1", "label": "i-1", "kind": "EC2Instance",
         "cves": "CVE-2026-0001", "at": 1000}]
    svc.results.put(ACCT, _scan(ACCT))
    assert svc.get_external_surface(ACCT)["history"]["recently_kev_exposed"][0]["asset_id"] == "i-1"


def test_nothing_new_in_kev_is_a_compared_empty_answer():
    out = _kev_svc({"CVE-2020-0009"}, {"CVE-2020-0009"}).vulndb_refresh()["kev_exposure"]
    assert out["compared"] is True and out["kev_added"] == 0 and out["accounts"] == []


def test_a_refresh_with_no_kev_list_is_not_compared_never_nothing_new():
    svc = _kev_svc({"CVE-2020-0009"}, {"CVE-2020-0009", "CVE-2026-0001"}, applied=("epss",))
    out = svc.vulndb_refresh(feed="epss")["kev_exposure"]
    assert out["compared"] is False and "no usable KEV list" in out["why"]
    assert svc.surface_history.recent_kev(ACCT, 0) == []


def test_a_first_kev_list_is_a_baseline_not_news():
    out = _kev_svc(None, {"CVE-2026-0001"}).vulndb_refresh()["kev_exposure"]
    assert out["compared"] is False and out["baseline"] is True


def test_the_real_refresher_reports_which_feeds_it_replaced():
    from hub import cnapp_vulndb_refresh as R
    from test_vulndb_refresh import _fake_fetcher
    r = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"]]))
    assert r.last_applied() == set()
    r.refresh()
    assert "kev" in r.last_applied()
