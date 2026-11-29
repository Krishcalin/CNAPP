"""Regressions for the follow-up review of the code merged after the 2026-11-22 review
(docs/reviews/2026-11-22-followup-review.md). The id in each name is the finding's.

The fixtures are the 2026-11-22 review's own (tests/test_review_2026_11_22.py), so these
tests exercise the same hub, the same two workspaces and the same signed-in clients.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from test_review_2026_11_22 import (HUB_SECRET, _create, _gcp_connection,  # noqa: E402,F401
                                    _webhook_with_rule, HOOK_A, hub, needs_fastapi, signin)

ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:"


# ── RF-1 / RF-3: a secret named under another spelling ───────────────────────
@needs_fastapi
@pytest.mark.parametrize("ref", [
    "secretsmanager://" + ARN + "overwatch/gcp-project-acme-prod",   # ARN of a hub secret
    "secretsmanager://OverWatch/gcp-project-acme-prod",             # case
    "secretsmanager:///overwatch/gcp-project-acme-prod",            # leading slash
    "secretsmanager:// overwatch/gcp-project-acme-prod",            # leading space
    "secretsmanager://overwatch/gcp-project-acme-prod\n",           # trailing control char
])
def test_rf1_a_hub_secret_under_another_spelling_is_refused(hub, ref):
    r = hub.b_admin().post("/connections", json=_gcp_connection("b-data", ref))
    assert r.status_code == 400, r.text
    assert hub.svc.scopes.list_connections("ws-b") == []


@needs_fastapi
@pytest.mark.parametrize("variant", [
    "secretsmanager://" + ARN + "ow/mine",      # the ARN of ws-a's secret
    "secretsmanager://ow/mine ",                # trailing space
    "secretsmanager://OW/MINE",                 # case
])
def test_rf1_another_workspaces_secret_under_another_spelling_is_refused(hub, variant):
    assert hub.a_admin().post("/connections", json=_gcp_connection(
        "a-prod", "secretsmanager://ow/mine")).status_code == 201
    r = hub.b_admin().post("/connections", json=_gcp_connection("b-data", variant))
    assert r.status_code == 400, r.text


@needs_fastapi
def test_rf3_a_connector_secret_the_hub_minted_is_refused_whatever_its_prefix(hub):
    """The fixture's writer mints under ow/, standing in for a deployment's own prefix."""
    minted = []
    orig = hub.svc.secret_writer

    def rec(name, val):
        ref = orig(name, val)
        minted.append(ref)
        return ref
    hub.svc.secret_writer = rec
    _webhook_with_rule(hub.a_admin(), "a-hook", HOOK_A)
    assert minted, "the webhook connector minted no secret"
    r = hub.b_admin().post("/connections", json=_gcp_connection("b-data", minted[0]))
    assert r.status_code == 400, r.text


def test_rf3_the_configured_prefix_and_the_writers_are_both_the_hubs():
    from hub import cnapp_secrets as S
    assert "custom/" in S.hub_prefixes(env={"CNAPP_SECRETS_PREFIX": "Custom/"})
    w = S.make_writer(lambda: None, prefix="tenant-x/")
    assert "tenant-x/" in S.hub_prefixes(env={}, writer=w)
    assert S.hub_prefixes(env={}) == ["overwatch/"]


@pytest.mark.parametrize("ref,name", [
    ("secretsmanager://ow/mine", "ow/mine"),
    ("secretsmanager://a.b+c=d@e-f_g/h", "a.b+c=d@e-f_g/h"),
    ("secretsmanager://" + ARN + "x", None),
    ("secretsmanager://x y", None),
    ("secretsmanager://ow/mine\n", None),
    ("secretsmanager://", None),
    ("ssm://x", None),
    ("secretsmanager://" + "a" * 513, None),
])
def test_rf1_only_a_plain_secret_name_is_accepted(ref, name):
    from hub import cnapp_secrets as S
    assert S.tenant_secret_name(ref) == name


def test_rf1_botocore_states_the_characters_a_secret_name_may_hold():
    import botocore.session
    shape = botocore.session.get_session().get_service_model("secretsmanager") \
        .operation_model("CreateSecret").input_shape.members["Name"]
    assert "/_+=.@-" in shape.documentation and shape.metadata.get("max") == 512


@needs_fastapi
def test_rf1_a_workspace_may_still_name_its_own_secret(hub):
    alice = hub.a_admin()
    assert alice.post("/connections", json=_gcp_connection(
        "a-prod", "secretsmanager://team-a/gcp-key")).status_code == 201


# ── RF-2: an admin on an issued password manages nobody ──────────────────────
@needs_fastapi
def test_rf2_an_admin_who_must_change_their_password_cannot_manage_users(signin):
    from test_review_2026_11_22 import ALICE, ALICE_PASSWORD
    alice = signin.login(ALICE, ALICE_PASSWORD)
    r = _create(alice, "priya@a.example", role="admin")
    assert r.status_code == 201, r.text
    priya = signin.login("priya@a.example", r.json()["password"])
    assert priya.get("/api/auth/me").json()["must_change_password"] is True

    assert _create(priya, "mallory@a.example", role="admin").status_code == 403
    assert priya.get("/api/auth/users", params={"workspace_id": "ws-a"}).status_code == 403
    assert priya.post(f"/api/auth/users/{ALICE}/password",
                      json={"workspace_id": "ws-a"}).status_code == 403
    assert priya.post(f"/api/auth/users/{ALICE}/status",
                      json={"workspace_id": "ws-a", "status": "disabled"}).status_code == 403
    assert signin.store.get_user("mallory@a.example") is None


@needs_fastapi
def test_rf2_the_same_admin_manages_users_once_the_password_is_theirs(signin):
    from test_review_2026_11_22 import ALICE, ALICE_PASSWORD
    alice = signin.login(ALICE, ALICE_PASSWORD)
    issued = _create(alice, "priya@a.example", role="admin").json()["password"]
    signin.store.set_password("priya@a.example", "PriyasOwnLongPassw0rd")
    priya = signin.login("priya@a.example", "PriyasOwnLongPassw0rd")
    assert issued
    assert _create(priya, "omar@a.example", role="auditor").status_code == 201


# ── CR-1: a scan that read too little gets no CloudRisk score ────────────────
def test_cr1_a_withheld_scan_is_not_scored_and_not_in_the_estate():
    import test_cloud_risk as T
    from engine import aws_live_scanner as als
    from store import aws_state
    q = als.qualified_posture([], {cid: "AccessDenied" for cid in list(als.CHECK_SEVERITY)[:500]})
    assert q.withheld
    svc = T._svc()
    T._account(svc, T.A1)
    svc.results.put(T.A1, {"account": T.A1, "region": "us-east-1", "posture_score": 100.0,
                           "posture_grade": None, "posture_coverage": q.to_dict(),
                           "graph": {"nodes": 3, "edges": 2}, "attack_paths": [],
                           "finding_catalog": []})
    svc.state.record_scan(T.A1, "s0", aws_state.make_scan_ts(T.T0), 100.0, {})
    d = T._get(svc)
    row = d["accounts"][0]
    assert row["risk"] is None and row["refused"] and row.get("grade_withheld")
    assert "withheld" in row["reason"]
    assert d["coverage"]["accounts_grade_withheld"] == 1
    assert d["score"]["grade"] is None, "the estate is not scored from a withheld scan"


# ── PP-1 / PP-2: a hop is firm only when something judged it ─────────────────
def _hop(kind, basis, props=None, dst_node=None):
    from engine import cnapp_pathproof as P
    edge = {"source": "a", "target": "b", "kind": kind, "basis": basis, **(props or {})}
    return P.prove_hop("a", "b", kind, edge, {"b": dst_node or {"id": "b"}})


def test_pp1_an_edge_with_an_unread_layer_is_not_established():
    h = _hop("CAN_PRIVESC_TO", "gcp-iam", {"conditioned": False, "unreadable": ["deny policies"]})
    assert h["strength"] == "unverified" and "deny policies" in h["strength_reason"]


def test_pp1_a_hop_no_rule_judges_is_not_counted_firm():
    h = _hop("EXPOSED_TO", "something-new", {"conditioned": False})
    assert h["rule_written"] is False and h["strength"] == "unverified"


def test_pp1_the_proof_route_uses_each_clouds_own_rules_never_the_aws_ones():
    from hub.cnapp_service import PlatformService
    nic = "/subscriptions/s1/resourcegroups/rg/providers/microsoft.network/networkinterfaces/n1"
    graph = {"nodes": [{"id": "internet", "kind": "InternetSource"},
                       {"id": nic, "kind": "AzureNetworkInterface", "name": "n1"}],
             "edges": [{"source": "internet", "target": nic, "kind": "EXPOSED_TO",
                        "conditioned": False, "ports": "tcp/22"}]}
    path = {"nodes": ["internet", nic], "edges": [["internet", nic, "EXPOSED_TO"]]}

    class R:
        def get_latest(self, _):
            return {"attack_paths": [path], "graph_full": graph}
    svc = PlatformService.__new__(PlatformService)
    svc.results = R()
    out = svc.path_proofs("azure.tenant.0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55")
    (hop,) = out["paths"][0]["hops"]
    assert out["provider"] == "azure" and hop["rule_written"] is True
    assert hop["verify"][0]["command"] == f"az network nic show --ids {nic}"
    # a cloud with no rule table proves nothing as firm
    from engine import cnapp_pathproof_clouds as PC
    (hop,) = PC.prove_scope_paths("alibaba", [path], graph)[0]["hops"]
    assert hop["rule_written"] is False and hop["strength"] == "unverified"


def test_pp2_an_api_whose_auth_was_not_read_is_not_established():
    exposed = _hop("EXPOSED_TO", "l7-apigatewayv2", {"conditioned": False},
                   dst_node={"id": "b", "kind": "ApiGateway"})
    assert exposed["strength"] == "unverified"
    backend = _hop("TARGETS", "l7-apigatewayv2-lambda", {"target_type": "lambda"})
    assert backend["strength"] == "unverified"
    read = _hop("EXPOSED_TO", "l7-apigatewayv2", {"conditioned": False},
                dst_node={"id": "b", "kind": "ApiGateway", "auth_posture": "unauthenticated"})
    assert read["strength"] == "established"


# ── TF-1 / TF-2: the OpenCTI pager ends, and a partial pull keeps the last good one ──
def test_tf1_a_page_of_null_nodes_ends_the_pull_with_a_reason():
    import json
    from engine import cnapp_threatfeed_fetch as X
    calls = {"n": 0}

    def post(url, body, **kw):
        calls["n"] += 1
        assert calls["n"] < 50, "the pager did not stop"
        root = "stixCoreRelationships" if "stixCoreRelationships" in body["query"] else "indicators"
        return json.dumps({"data": {root: {"pageInfo": {"hasNextPage": True, "endCursor": "c",
                                                        "globalCount": 1},
                                           "edges": [{"node": None}]}}}).encode()
    r = X.fetch_all([X.OpenCti("C", "https://cti.example.org", token="t", max_relationships=10)],
                    http_get=None, http_post_json=post)
    s = r["sources"][0]
    assert not s["ok"] and "no new node" in s["detail"]


def test_tf2_a_partial_pull_keeps_the_last_full_one_and_says_so():
    from engine import cnapp_threatfeed_fetch as X
    from hub import cnapp_threatintel_refresh as R
    from test_threatfeed import FakeOpenCti, rel
    ind = [{"name": "i1", "pattern": "[domain-name:value = 'c2.example.org']", "pattern_type": "stix"}]
    cur = {"f": FakeOpenCti([rel("IntrusionSet", "APT41", kev=True)], ind)}
    src = X.OpenCti("OpenCTI", "https://cti.example.org", token="t")
    ref = R.ThreatIntelRefresher([src], clock=lambda: 1000, fetcher=lambda sources, **kw: X.fetch_all(
        sources, http_get=None, http_post_json=lambda *a, **k: cur["f"].post(*a, **k)))
    ref.refresh()
    cur["f"] = FakeOpenCti([rel("IntrusionSet", "APT41", kev=True)], ind,
                           fail={"stixCoreRelationships": "Internal server error"})
    st = ref.refresh()
    row = st["sources"][0]
    assert "CVE-2021-44228" in ref.feed()["cve"]
    assert not row["ok"] and row["provenance"] == "stale" and st["any_source_failed"]
    assert "partial" in row["detail"]


# ── SB-1: every stated version is kept, and its CVEs stay with it ────────────
def test_sb1_two_versions_of_one_package_are_two_components():
    import test_sbom_document as T
    bundle = dict(T.BUNDLE)
    bundle["records"] = [{"id": "GHSA-x5rq-j2xg-h7qm", "aliases": ["CVE-2019-10744"],
                          "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                                        "ranges": [{"type": "SEMVER", "events": [
                                            {"introduced": "0"}, {"fixed": "4.17.12"}]}]}],
                          "database_specific": {"severity": "CRITICAL"}}]
    old = T.BUNDLE
    T.BUNDLE = bundle
    try:
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"type": "library", "bom-ref": "lodash-4", "name": "lodash", "version": "4.17.21",
             "purl": "pkg:npm/lodash@4.17.21"},
            {"type": "library", "bom-ref": "lodash-3", "name": "lodash", "version": "3.10.1",
             "purl": "pkg:npm/lodash@3.10.1"}]}
        svc = T._svc()
        sid = T._ingest(svc, doc)
        out = svc.sbom_cyclonedx(T.ACCT, sid)
    finally:
        T.BUNDLE = old
    assert sorted(c.get("version") for c in out["components"]) == ["3.10.1", "4.17.21"]
    affected = [a["ref"] for v in out.get("vulnerabilities") or [] for a in v.get("affects", [])]
    ref_of = {c["bom-ref"]: c.get("version") for c in out["components"]}
    assert affected and all(ref_of[r] == "3.10.1" for r in affected)


# ── PT-2: every ATT&CK label the planner shows is in the repo's own ATT&CK data ──
def test_pt2_every_technique_id_and_its_tactic_are_in_the_repos_attack_data():
    import json
    import re
    root = os.path.dirname(HERE)
    with open(os.path.join(root, "mitre", "attack_map.json"), encoding="utf-8") as f:
        attack = json.load(f)
    tactic_name = {t["id"]: t["name"] for t in attack["tactics"]}
    with open(os.path.join(root, "compliance", "crosswalk.json"), encoding="utf-8") as f:
        crosswalk_text = f.read()
    with open(os.path.join(root, "frontend", "src", "lib", "pentest.ts"), encoding="utf-8") as f:
        src = f.read()
    pairs = re.findall(r"tactic: '([^']+)',\s*\n\s*attack: '([^']+)'", src)
    assert pairs, "no tactic/technique pairs found: the file changed shape"
    for tactic, tid in pairs:
        known = attack["techniques"].get(tid)
        if known is not None:
            assert tactic in {tactic_name[t] for t in known["tactics"]}, (tid, tactic)
        else:
            # a sub-technique the repo holds only as an ATTACK-CLOUD crosswalk target
            assert f'"{tid}"' in crosswalk_text, f"{tid} is in none of the repo's ATT&CK data"


# ── PT-3: the planner names only tools the repository holds a source for ────
def test_pt3_every_tool_the_planner_names_is_named_elsewhere_in_the_repo():
    import re
    root = os.path.dirname(HERE)
    with open(os.path.join(root, "frontend", "src", "lib", "pentest.ts"), encoding="utf-8") as f:
        names = set(re.findall(r"\{ name: '([^']+)', purpose:", f.read()))
    assert names, "no tool entries found: the file changed shape"
    corpus = []
    for top in ("docs", "engine", "hub", "compliance", ".github"):
        for dirpath, _dirs, files in os.walk(os.path.join(root, top)):
            for fn in files:
                if fn.endswith((".md", ".py", ".json", ".yml", ".yaml", ".sh")):
                    with open(os.path.join(dirpath, fn), encoding="utf-8", errors="replace") as f:
                        corpus.append(f.read().lower())
    for fn in ("README.md", "CHANGELOG.md"):
        with open(os.path.join(root, fn), encoding="utf-8", errors="replace") as f:
            corpus.append(f.read().lower())
    text = "\n".join(corpus)
    missing = sorted(n for n in names if n.lower() not in text)
    assert not missing, f"tools the repository holds no source for: {missing}"


# ── CR-2: the estate's band is withheld when few accounts are scored ─────────
def test_cr2_one_scored_account_of_ten_gives_a_number_and_no_band():
    import test_cloud_risk as T
    from store import aws_state
    svc = T._svc()
    accts = [f"{i:012d}" for i in range(1, 11)]
    for a in accts:
        T._account(svc, a)
    svc.results.put(accts[0], {"account": accts[0], "region": "us-east-1", "posture_score": 100.0,
                               "posture_grade": "A", "graph": {"nodes": 1, "edges": 0},
                               "attack_paths": [], "finding_catalog": []})
    svc.state.record_scan(accts[0], "s0", aws_state.make_scan_ts(T.T0), 100.0, {})
    d = T._get(svc)
    assert d["score"]["grade"] is None and "Band withheld" in d["band_withheld"]
    assert d["score"]["risk"] is not None, "the number is still served"


# ── PP-7: a dual-stack interface keeps both families' exposure ───────────────
def test_pp7_a_dual_stack_interface_is_one_edge_that_keeps_both_families():
    import copy
    from test_quality_review_2026_11_20 import exposed, scan
    est = copy.deepcopy(exposed())
    eni = est[("ec2", "DescribeNetworkInterfaces")]["NetworkInterfaces"][0]
    eni["Ipv6Addresses"] = [{"Ipv6Address": "2600:1f18::10"}]
    est[("ec2", "DescribeRouteTables")]["RouteTables"][0]["Routes"].append(
        {"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1", "State": "active"})
    acl = est[("ec2", "DescribeNetworkAcls")]["NetworkAcls"][0]
    acl["Entries"] += [{"RuleNumber": 101, "Protocol": "-1", "RuleAction": "allow",
                        "Egress": e, "Ipv6CidrBlock": "::/0"} for e in (False, True)]
    sg = est[("ec2", "DescribeSecurityGroups")]["SecurityGroups"][0]
    sg["IpPermissions"].append({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                                "UserIdGroupPairs": [], "PrefixListIds": []})
    sc = scan(est, ["IAM", "IAMPRIVESC", "EXPOSURE", "CORRELATE"])
    edges = [e for e in sc.graph.edges("EXPOSED_TO") if e["dst"] == "eni-1"]
    assert len(edges) == 1
    p = edges[0]["props"]
    assert p["family"] == "ipv4,ipv6"
    assert p["ports_by_family"] == {"ipv4": "tcp/22", "ipv6": "tcp/443"}
    assert "tcp/22" in p["ports"] and "tcp/443" in p["ports"]
    from engine import cnapp_pathproof as P
    node = {"id": "eni-1", **(sc.graph.node("eni-1") or {}).get("props", {}),
            "kind": (sc.graph.node("eni-1") or {}).get("kind")}
    h = P.prove_hop("internet", "eni-1", "EXPOSED_TO", {**p, "kind": "EXPOSED_TO"}, {"eni-1": node})
    assert "tcp/22 over ipv4" in h["claim"] and "tcp/443 over ipv6" in h["claim"]
