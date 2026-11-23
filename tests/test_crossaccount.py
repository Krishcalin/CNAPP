"""Cross-account attack paths: union the per-account graphs and stitch the assume-role
hops so a path can run from a foothold in one account, across a trust, to crown data in
another — the canonical multi-account toxic combination Wiz surfaces and MonitorCloud did not.

The invariants that matter:
  * a hop is stitched ONLY between two onboarded accounts (never a guess into an unscanned
    account);
  * the union does not merge two accounts' unrelated wildcard/service pseudo-nodes, but
    DOES share one internet;
  * aws_correlate is untouched — it just sees a bigger graph and finds the path.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_crossaccount as xa
from engine import aws_correlate
from engine import aws_deepplane
from engine.aws_graph import SecurityGraph

DEV = "111111111111"
PROD = "222222222222"
DEV_INST = f"arn:aws:ec2:us-east-1:{DEV}:instance/i-dev"
DEV_ENI = f"arn:aws:ec2:us-east-1:{DEV}:network-interface/eni-dev"
DEV_PROF = f"arn:aws:iam::{DEV}:instance-profile/p-dev"
DEV_ROLE = f"arn:aws:iam::{DEV}:role/app"
PROD_ROLE = f"arn:aws:iam::{PROD}:role/data-reader"
PROD_BUCKET = "arn:aws:s3:::prod-crown"
CVE = "CVE-2021-44228"


def _dev_graph() -> dict:
    """Dev: internet → exposed instance (exploitable CVE) → its role."""
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node(DEV_ENI, "NetworkInterface")
    g.add_node(DEV_INST, "EC2Instance", instance_id="i-dev")
    g.add_edge("internet", DEV_ENI, "EXPOSED_TO", ports="tcp/443")
    g.add_edge(DEV_ENI, DEV_INST, "ATTACHED_TO")
    g.add_node(DEV_PROF, "InstanceProfile")
    g.add_edge(DEV_INST, DEV_PROF, "HAS_INSTANCE_PROFILE")
    g.add_node(DEV_ROLE, "IAMRole", name="app")
    g.add_edge(DEV_PROF, DEV_ROLE, "HAS_ROLE")
    # the exploit signal on the instance (so the data terminal is recorded, ATTACK-02 gate)
    g.add_node(CVE, "Vulnerability", severity="CRITICAL", epss=0.9, kev=True,
               exploit_available="yes", fix_available="yes")
    g.add_edge(DEV_INST, CVE, "HAS_VULN", severity="CRITICAL", epss=0.9, kev=True,
               exploit_available="yes", reachable_service="tcp/443")
    return g.to_dict()


def _prod_graph() -> dict:
    """Prod: a role that can read a crown bucket, with a trust policy admitting the DEV
    app role — which the scan recorded as an external CAN_ASSUME stub."""
    g = SecurityGraph()
    g.add_node(PROD_ROLE, "IAMRole", name="data-reader")
    g.add_node(PROD_BUCKET, "S3Bucket", crown_jewel=True)
    g.add_edge(PROD_ROLE, PROD_BUCKET, "CAN_READ_DATA", conditioned=False)
    # the external-principal stub the real scan emits for a cross-account trust: the DEV
    # role named in PROD_ROLE's trust policy, flagged external, dead-ending into the role.
    g.add_node(DEV_ROLE, "IAMPrincipalRef", account=DEV, external=True)
    g.add_edge(DEV_ROLE, PROD_ROLE, "CAN_ASSUME", has_condition=False, external=True)
    return g.to_dict()


def _run_paths(g: SecurityGraph):
    admin_id, crown_ids, is_uncond, threat = (
        next((n["id"] for n in g.nodes("AdminCapability")), None),
        aws_correlate.crown_nodes(g),
        lambda e: not e["props"].get("conditioned") and not e["props"].get("has_condition"),
        lambda nid: False,
    )
    return aws_correlate.enumerate_paths(
        g, {"internet"}, admin_id, crown_ids, is_uncond,
        aws_deepplane.is_exploitable, threat)


def test_cross_account_path_from_dev_foothold_to_prod_crown():
    g, hops = xa.build_estate_graph({DEV: _dev_graph(), PROD: _prod_graph()})
    # the stitched hop was recorded
    assert any(h.src_account == DEV and h.dst_account == PROD and h.target_role == PROD_ROLE
               for h in hops)
    # and a real attack path now runs internet → dev instance → … → prod crown bucket
    paths = _run_paths(g)
    assert paths, "expected at least one cross-account attack path"
    crossing = [p for p in paths if DEV_INST in p.nodes and PROD_BUCKET in p.nodes]
    assert crossing, "no path crosses from the dev foothold to the prod crown bucket"


def test_no_hop_invented_when_the_source_account_is_not_onboarded():
    # Only PROD is onboarded; its stub names a DEV principal we never scanned. We must NOT
    # stitch a hop into an account we have no graph for.
    g, hops = xa.build_estate_graph({PROD: _prod_graph()})
    assert hops == []
    # and no path exists (the stub stays a dead end)
    assert _run_paths(g) == []


def test_union_shares_one_internet_but_namespaces_wildcards():
    a = SecurityGraph()
    a.add_node("internet", "InternetSource")
    a.add_node("principal:*", "AnyPrincipal")
    a.add_node("service:ec2", "ServicePrincipal", service="ec2")
    b = SecurityGraph()
    b.add_node("internet", "InternetSource")
    b.add_node("principal:*", "AnyPrincipal")
    g = xa.union_graphs({DEV: a.to_dict(), PROD: b.to_dict()})
    # exactly one shared internet
    assert len([n for n in g.nodes() if n["id"] == "internet"]) == 1
    # the two accounts' wildcards did NOT merge
    assert g.node(f"acct:{DEV}:principal:*") is not None
    assert g.node(f"acct:{PROD}:principal:*") is not None
    assert g.node("principal:*") is None
    # a service pseudo-node is namespaced too
    assert g.node(f"acct:{DEV}:service:ec2") is not None


def test_conditioned_trust_stays_conditioned_end_to_end():
    prod = SecurityGraph.from_dict(_prod_graph())
    # make the trust conditioned
    for e in prod.edges("CAN_ASSUME"):
        e["props"]["has_condition"] = True
    g, hops = xa.build_estate_graph({DEV: _dev_graph(), PROD: prod.to_dict()})
    assert hops and all(h.conditioned for h in hops)


def test_union_is_deterministic():
    inp = {DEV: _dev_graph(), PROD: _prod_graph()}
    g1, _ = xa.build_estate_graph(dict(inp))
    g2, _ = xa.build_estate_graph(dict(inp))
    assert g1.to_dict() == g2.to_dict()


# ── hub orchestration ────────────────────────────────────────────────────────
def _svc_with(graphs: dict):
    from store import aws_state
    from hub import cnapp_connectors as cc
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    state = aws_state.StateStore(reg._be)
    results = InMemoryResultStore()
    for acct, gd in graphs.items():
        results.put(acct, {"account": acct, "graph_full": gd, "attack_paths": [],
                           "finding_catalog": [], "results": []})
        reg.upsert_account(acct, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
        reg.set_onboarding_status(acct, "active", 1000)
    return PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=state, clock=lambda: 5000)


def test_hub_surfaces_the_cross_account_path():
    svc = _svc_with({DEV: _dev_graph(), PROD: _prod_graph()})
    out = svc.org_attack_paths()
    assert sorted(out["accounts"]) == [DEV, PROD]
    assert any(h["src_account"] == DEV and h["dst_account"] == PROD
               for h in out["cross_account_hops"])
    assert out["paths"], "expected a cross-account path in the hub result"
    p0 = out["paths"][0]
    assert DEV_INST in p0["nodes"] and PROD_BUCKET in p0["nodes"]


def test_hub_needs_two_accounts_and_says_so():
    svc = _svc_with({PROD: _prod_graph()})
    out = svc.org_attack_paths()
    assert out["paths"] == [] and out["cross_account_hops"] == []
    assert "two scanned accounts" in out["note"]


def test_hub_excludes_single_account_paths():
    # a purely single-account path (dev-only, no cross-account trust) must NOT appear in the
    # cross-account result — those live on the account's own screen.
    import json
    dev = json.loads(json.dumps(_dev_graph()))
    # give dev its own crown bucket + a reader role so it has a self-contained path
    dev["nodes"].append({"id": "arn:aws:s3:::dev-crown", "kind": "S3Bucket", "crown_jewel": True})
    dev["edges"].append({"source": DEV_ROLE, "target": "arn:aws:s3:::dev-crown",
                         "kind": "CAN_READ_DATA", "conditioned": False})
    svc = _svc_with({DEV: dev, PROD: _prod_graph()})
    out = svc.org_attack_paths()
    for p in out["paths"]:
        accts = {xa._account_of(n) for n in p["nodes"] if xa._account_of(n)}
        assert len(accts) > 1, f"single-account path leaked into cross-account result: {p['nodes']}"


def test_hub_surfaces_cross_account_admin_takeover_into_a_non_first_account():
    """C3 regression: each account contributes its OWN capability:admin:<account>
    node. org_attack_paths once registered only the first (lowest-sorted) account's
    admin node as a terminal, so 'dev foothold -> assume into prod -> become PROD
    admin' — the account-takeover crown jewel — was never enumerated for any account
    but the first. Give DEV an admin node (what the old next() would pick) and make
    the reachable takeover land on PROD's admin node instead.
    """
    import json
    dev = json.loads(json.dumps(_dev_graph()))
    dev["nodes"].append({"id": f"capability:admin:{DEV}", "kind": "AdminCapability"})
    prod = json.loads(json.dumps(_prod_graph()))
    prod["nodes"].append({"id": f"capability:admin:{PROD}", "kind": "AdminCapability"})
    prod["edges"].append({"source": PROD_ROLE, "target": f"capability:admin:{PROD}",
                          "kind": "CAN_PRIVESC_TO", "conditioned": False})
    out = _svc_with({DEV: dev, PROD: prod}).org_attack_paths()
    admin_paths = [p for p in out["paths"]
                   if f"capability:admin:{PROD}" in p["nodes"] and DEV_INST in p["nodes"]]
    assert admin_paths, "cross-account admin-takeover into the non-first account was dropped"
