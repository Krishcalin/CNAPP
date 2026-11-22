"""cnapp_pathproof: the evidence behind each hop of a ranked attack path.

A path that reads "internet -> instance -> role -> admin" is a claim. The proof says what
was read for each hop, how firmly, and how to re-read it. These tests pin the ways a proof
could say more than the scan knows:

  * a hop the stored graph does not hold reading as established
  * a conditioned or unverified edge reading as established
  * a verify command with a missing id in it
  * an operation that is not a read, or that the service model does not have
  * a CLI flag the API does not have
  * a hop edge the scanner writes that has neither a rule nor a stated reason for none
  * a rule borrowed for an edge it was not written for
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_kinds, cnapp_pathproof as pp  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACCT = "111111111111"
ENI, SG = "eni-1", "sg-open"
INST = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-1"
PROF = f"arn:aws:iam::{ACCT}:instance-profile/app"
ROLE = f"arn:aws:iam::{ACCT}:role/app-role"
ADMIN = f"capability:admin:{ACCT}"
BUCKET = "arn:aws:s3:::payroll"
RULES = [{"id": "IAMPE-10", "name": "PassRole to a new EC2 instance",
          "all_of": [["iam:PassRole"], ["ec2:RunInstances"]], "desc": "Can launch an instance"}]


def _graph(edges, **node_over):
    nodes = {
        "internet": {"id": "internet", "kind": "InternetSource"},
        ENI: {"id": ENI, "kind": "NetworkInterface", "vpc_id": "vpc-1", "subnet_id": "subnet-1",
              "sg_ids": [SG]},
        INST: {"id": INST, "kind": "EC2Instance"},
        PROF: {"id": PROF, "kind": "InstanceProfile"},
        ROLE: {"id": ROLE, "kind": "IAMRole"},
        ADMIN: {"id": ADMIN, "kind": "AdminCapability"},
        BUCKET: {"id": BUCKET, "kind": "S3Bucket", "crown_jewel": True},
    }
    for k, v in node_over.items():
        nodes[k] = {**nodes.get(k, {"id": k}), **v}
    return {"nodes": list(nodes.values()),
            "edges": [{"source": s, "target": t, "kind": k, **p} for s, t, k, p in edges]}


EDGES = [
    ("internet", ENI, "EXPOSED_TO", {"family": "ipv4", "ports": "tcp/22", "ip_kind": "auto", "stable": False}),
    (ENI, INST, "ATTACHED_TO", {}),
    (INST, PROF, "HAS_INSTANCE_PROFILE", {}),
    (PROF, ROLE, "HAS_ROLE", {}),
    (ROLE, ADMIN, "CAN_PRIVESC_TO", {"rules": ["IAMPE-10"], "conditioned": False}),
]
PATH = {"entry": "internet", "terminal": ADMIN, "terminal_kind": "admin",
        "nodes": ["internet", ENI, INST, PROF, ROLE, ADMIN],
        "edges": [[s, t, k] for s, t, k, _ in EDGES]}


def _prove(edges=EDGES, path=PATH, **node_over):
    return pp.prove_path(path, _graph(edges, **node_over), RULES)


# ── a fully evidenced path ──────────────────────────────────────────────────

def test_every_hop_of_a_config_read_path_is_established_and_says_what_was_read():
    p = _prove()
    assert [h["strength"] for h in p["hops"]] == ["established"] * 5
    assert p["hops_total"] == 5 and p["hops_firm"] == 5 and p["hops_with_rule"] == 5
    exp = p["hops"][0]
    assert "tcp/22" in exp["claim"] and ENI in exp["claim"]
    assert exp["reads"] == ["ec2.DescribeNetworkInterfaces", "ec2.DescribeRouteTables",
                            "ec2.DescribeNetworkAcls", "ec2.DescribeSecurityGroups"]
    assert [v["command"] for v in exp["verify"]] == [
        "aws ec2 describe-network-interfaces --network-interface-ids eni-1",
        "aws ec2 describe-security-groups --group-ids sg-open",
        "aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-1",
        "aws ec2 describe-network-acls --filters Name=vpc-id,Values=vpc-1",
    ]
    assert exp["limits"]          # what the four gates do not establish is said


def test_the_facts_are_the_edges_own_properties():
    exp = _prove()["hops"][0]
    assert exp["facts"] == [{"name": "family", "value": "ipv4"}, {"name": "ip_kind", "value": "auto"},
                            {"name": "ports", "value": "tcp/22"}, {"name": "stable", "value": False}]


def test_an_escalation_hop_names_its_rules_and_what_each_requires():
    h = _prove()["hops"][4]
    assert h["escalation_rules"] == [{
        "id": "IAMPE-10", "name": "PassRole to a new EC2 instance",
        "description": "Can launch an instance",
        "requires": [["iam:PassRole"], ["ec2:RunInstances"]]}]
    assert [v["command"] for v in h["verify"]] == [
        "aws iam list-attached-role-policies --role-name app-role",
        "aws iam list-role-policies --role-name app-role"]
    # the SCP layer fails open in the scanner, and the proof says the edge cannot tell
    assert any("service control policies" in lim for lim in h["limits"])


def test_a_rule_the_catalogue_does_not_hold_keeps_its_id_and_no_invented_name():
    edges = EDGES[:4] + [(ROLE, ADMIN, "CAN_PRIVESC_TO", {"rules": ["IAMPE-99"]})]
    assert _prove(edges)["hops"][4]["escalation_rules"] == [
        {"id": "IAMPE-99", "name": None, "description": None, "requires": []}]


# ── strength comes from the edge, never from the kind ───────────────────────

@pytest.mark.parametrize("props,strength", [
    ({"conditioned": True}, "conditioned"),
    ({"has_condition": True}, "conditioned"),
    ({"verified": False}, "unverified"),
    ({"confidence": "paths-to-verify"}, "unverified"),
    ({"observed": True}, "observed"),
    ({"verified": True}, "established"),
    ({}, "established"),
])
def test_the_strength_is_the_property_the_edge_carries(props, strength):
    edges = [(ROLE, ADMIN, "CAN_PRIVESC_TO", {"rules": ["IAMPE-10"], **props})]
    path = {"terminal": ADMIN, "nodes": [ROLE, ADMIN], "edges": [[ROLE, ADMIN, "CAN_PRIVESC_TO"]]}
    h = _prove(edges, path)["hops"][0]
    assert h["strength"] == strength and h["strength_reason"]


def test_a_condition_outranks_an_observation():
    edges = [("internet", ENI, "EXPOSED_TO", {"observed": True, "conditioned": True})]
    path = {"terminal": ENI, "nodes": ["internet", ENI], "edges": [["internet", ENI, "EXPOSED_TO"]]}
    assert _prove(edges, path)["hops"][0]["strength"] == "conditioned"


def test_a_hop_the_graph_does_not_hold_is_unknown_and_is_the_weakest():
    p = _prove(EDGES[:2] + EDGES[3:])           # the instance-profile edge is missing
    h = p["hops"][2]
    assert h["known"] is False and h["strength"] == "unknown"
    assert h["reads"] == [] and h["verify"] == [] and h["facts"] == []
    assert p["weakest_hop"] == 2 and p["weakest_strength"] == "unknown"
    assert p["hops_firm"] == 4


def test_another_kind_between_the_same_pair_is_not_the_paths_edge():
    edges = EDGES[:4] + [(ROLE, ADMIN, "CAN_ASSUME", {})]
    assert _prove(edges)["hops"][4]["known"] is False


def test_no_graph_makes_every_hop_unknown_and_says_the_graph_is_not_held():
    p = pp.prove_path(PATH, None, RULES)
    assert p["graph_held"] is False
    assert {h["strength"] for h in p["hops"]} == {"unknown"}


# ── a command is given only when every id is in the graph ───────────────────

def test_a_command_missing_an_id_is_withheld_and_counted():
    h = _prove(**{ENI: {"vpc_id": None, "sg_ids": []}})["hops"][0]
    assert [v["command"] for v in h["verify"]] == [
        "aws ec2 describe-network-interfaces --network-interface-ids eni-1"]
    assert h["verify_withheld"] == 3
    for v in h["verify"]:
        assert "None" not in v["command"] and "<" not in v["command"]


# ── no borrowed rules ───────────────────────────────────────────────────────

def test_an_edge_with_no_rule_shows_its_facts_and_says_no_rule_is_written():
    edges = [(ROLE, BUCKET, "CAN_READ_DATA", {"basis": "something-new", "conditioned": False})]
    path = {"terminal": BUCKET, "nodes": [ROLE, BUCKET], "edges": [[ROLE, BUCKET, "CAN_READ_DATA"]]}
    h = _prove(edges, path)["hops"][0]
    assert h["rule_written"] is False and h["claim"] == pp.NO_RULE_TEXT
    assert h["reads"] == [] and h["verify"] == []
    assert {"name": "basis", "value": "something-new"} in h["facts"]
    assert h["strength"] == "established"       # the strength is still the edge's own


def test_a_rule_does_not_apply_to_an_edge_it_was_not_written_for():
    # HAS_ROLE with no basis is the instance-profile rule only when it leaves a profile
    task = f"arn:aws:ecs:us-east-1:{ACCT}:task/t-1"
    edges = [(task, ROLE, "HAS_ROLE", {"role_type": "task"})]
    path = {"terminal": ROLE, "nodes": [task, ROLE], "edges": [[task, ROLE, "HAS_ROLE"]]}
    assert _prove(edges, path, **{task: {"kind": "ECSFargateTask"}})["hops"][0]["rule_written"] is False


def test_a_bucket_read_is_never_stronger_than_the_scanners_own_label():
    edges = [(ROLE, BUCKET, "CAN_READ_DATA", {"basis": "identity-policy", "confidence": "paths-to-verify"})]
    path = {"terminal": BUCKET, "terminal_kind": "data", "nodes": [ROLE, BUCKET],
            "edges": [[ROLE, BUCKET, "CAN_READ_DATA"]]}
    p = _prove(edges, path)
    h = p["hops"][0]
    assert h["strength"] == "unverified" and "paths-to-verify" in h["strength_reason"]
    assert "aws s3api get-bucket-policy --bucket payroll" in [v["command"] for v in h["verify"]]
    # a crown jewel is a mark the scan set, not a classification of contents
    assert p["terminal_basis"]["basis"] == "crown_jewel"
    assert "not a classification" in p["terminal_basis"]["statement"]


def test_the_admin_terminal_is_said_to_be_synthetic():
    assert _prove()["terminal_basis"]["basis"] == "synthetic"


# ── the table against the provider's service model and the scanner source ───

def _operations():
    ops = set()
    probes = [
        ("internet", ENI, "EXPOSED_TO", {}), (ENI, INST, "ATTACHED_TO", {}),
        (INST, PROF, "HAS_INSTANCE_PROFILE", {}), (PROF, ROLE, "HAS_ROLE", {}),
        (ROLE, ADMIN, "CAN_PRIVESC_TO", {"rules": ["x"]}),
        (f"arn:aws:iam::{ACCT}:user/al", ADMIN, "CAN_PRIVESC_TO", {"rules": ["x"]}),
        (PROF, ROLE, "CAN_ASSUME", {}),
        (ROLE, BUCKET, "CAN_READ_DATA", {"basis": "identity-policy"}),
    ]
    lb = f"lb/arn:aws:elasticloadbalancing:us-east-1:{ACCT}:loadbalancer/app/web/abc"
    probes += [("internet", lb, "EXPOSED_TO", {"basis": "l7-elbv2"}), (lb, INST, "TARGETS", {"basis": "l7-elbv2"})]
    for (_k, basis), _applies, _rule in pp.RULES:
        if basis and basis.startswith("l7-") and basis != "l7-elbv2" or basis in (
                "access-analyzer", "cloudtrail-bucket-policy", "cognito-unauth-identity-pool"):
            probes.append(("internet", ROLE, _k, {"basis": basis}))
    over = {f"arn:aws:iam::{ACCT}:user/al": {"kind": "IAMUser"}, lb: {"kind": "LoadBalancer"}}
    for s, t, k, props in probes:
        g = _graph([(s, t, k, props)], **over)
        h = pp.prove_path({"terminal": t, "nodes": [s, t], "edges": [[s, t, k]]}, g, [])["hops"][0]
        assert h["rule_written"], (k, props)
        ops |= set(h["reads"])
        for v in h["verify"]:
            ops.add(v["operation"])
            yield_members.setdefault(v["operation"], set()).update(v["members"])
    return ops


yield_members: dict = {}


def test_every_operation_named_is_a_read_the_service_model_has():
    botocore = pytest.importorskip("botocore.session")
    from botocore import xform_name
    sess = botocore.get_session()
    ops = _operations()
    assert len(ops) >= 25
    for op in sorted(ops):
        service, name = op.split(".", 1)
        model = sess.get_service_model(service)             # raises on an unknown service
        assert name in model.operation_names, op
        assert name.startswith(("Describe", "Get", "List")), f"{op} is not a read"
        # the CLI spelling this module derives is botocore's own
        assert pp.cli_flag(name)[2:] == xform_name(name, "-"), op
        shape = model.operation_model(name).input_shape
        for member in yield_members.get(op, ()):
            assert member in shape.members, f"{op} has no input member {member}"
            assert pp.cli_flag(member) == "--" + xform_name(member, "-"), member


def test_the_vpc_filter_is_one_the_api_documents():
    botocore = pytest.importorskip("botocore.session")
    model = botocore.get_session().get_service_model("ec2")
    for name in ("DescribeRouteTables", "DescribeNetworkAcls"):
        doc = model.operation_model(name).input_shape.members["Filters"].documentation
        assert "<code>vpc-id</code>" in doc, name


_SITE = re.compile(r'add_edge\(')


def _scanner_hop_edges():
    """(kind, basis token) for every traversable edge the AWS scanner source writes."""
    src = open(os.path.join(ROOT, "engine", "aws_live_scanner.py"), encoding="utf-8").read().split("\n")
    out = set()
    for i, line in enumerate(src):
        if not _SITE.search(line):
            continue
        stmt = " ".join(x.strip() for x in src[i:i + 5])
        k = re.search(r'"([A-Z_]+)"', stmt)
        if not k or k.group(1) not in cnapp_kinds.EDGE_ROLES:
            continue
        stmt = stmt[:stmt.find(")", stmt.find(k.group(1))) + 1]
        b = re.search(r'basis=(f?"[^"]*"|\w+)', stmt)
        tok = b.group(1) if b else "-"
        out.add((k.group(1), tok[1:-1] if tok.startswith('"') else tok))
    return out


def test_every_hop_edge_the_scanner_writes_has_a_rule_or_a_stated_reason_for_none():
    written = _scanner_hop_edges()
    assert len(written) >= 30                     # the parse found the scanner's edges
    ruled = {(k, b or "-") for (k, b), _a, _r in pp.RULES}
    missing = sorted(e for e in written if e not in ruled and e not in pp.NO_RULE)
    assert not missing, f"hop edges with neither a proof rule nor a NO_RULE reason: {missing}"


def test_no_declared_gap_has_gone_stale_or_unexplained():
    written = _scanner_hop_edges()
    for key, reason in pp.NO_RULE.items():
        assert key in written, f"NO_RULE lists {key}, which the scanner no longer writes"
        assert len(reason) > 15


def test_every_traversable_kind_is_one_the_proof_knows_how_to_look_for():
    kinds = {k for (k, _b), _a, _r in pp.RULES} | {k for k, _b in pp.NO_RULE}
    assert set(cnapp_kinds.EDGE_ROLES) <= kinds


def test_the_module_holds_no_url_and_imports_no_sdk():
    src = open(os.path.join(ROOT, "engine", "cnapp_pathproof.py"), encoding="utf-8").read()
    assert "http://" not in src and "https://" not in src
    assert not re.search(r"^\s*(import|from)\s+(boto|botocore)", src, re.M)


# ── the hub route ───────────────────────────────────────────────────────────

def test_the_route_serves_a_proof_per_path_and_404s_without_a_scan():
    from hub import cnapp_api
    if not cnapp_api._HAVE_FASTAPI:
        pytest.skip("fastapi not installed")
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    svc = PlatformService(registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
                          secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x")
    reg.upsert_account(ACCT, now_epoch=1)
    results.put(ACCT, {"attack_paths": [PATH], "graph_full": _graph(EDGES)})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: Principal(subject="r", is_superadmin=True)))
    d = c.get(f"/accounts/{ACCT}/paths/proof").json()
    assert d["graph_held"] is True and len(d["paths"]) == 1
    assert d["paths"][0]["hops_firm"] == 5
    assert [s["id"] for s in d["strengths"]] == list(pp.STRENGTH_ORDER)
    # the real catalogue is passed in: the rule's name comes from the scanner
    assert d["paths"][0]["hops"][4]["escalation_rules"][0]["name"] == "PassRole to a new EC2 instance"
    reg.upsert_account("222222222222", now_epoch=1)
    assert c.get("/accounts/222222222222/paths/proof").status_code == 404
