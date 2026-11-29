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
    assert [_no_region(v["command"]) for v in h["verify"]] == [
        "aws iam list-attached-role-policies --role-name app-role",
        "aws iam list-role-policies --role-name app-role"]
    # the SCP layer fails open in the scanner; an edge that does not record the outcome
    # (a scan from before it did) says the edge cannot tell
    assert pp.SCP_NOT_RECORDED in h["limits"] and h["depends_on"] == []


def test_a_rule_the_catalogue_does_not_hold_keeps_its_id_and_no_invented_name():
    edges = EDGES[:4] + [(ROLE, ADMIN, "CAN_PRIVESC_TO", {"rules": ["IAMPE-99"]})]
    assert _prove(edges)["hops"][4]["escalation_rules"] == [
        {"id": "IAMPE-99", "name": None, "description": None, "requires": []}]


# ── what a verdict depended on ──────────────────────────────────────────────

STATUSES = {"read": "evaluated against the SCPs", "scps_not_enabled": "no SCP applies",
            "policies_unreadable": "an SCP could not be read"}


def _privesc_hop(scp_layer):
    edges = [(ROLE, ADMIN, "CAN_PRIVESC_TO", {"rules": ["IAMPE-10"], "scp_layer": scp_layer})]
    path = {"terminal": ADMIN, "nodes": [ROLE, ADMIN], "edges": [[ROLE, ADMIN, "CAN_PRIVESC_TO"]]}
    return pp.prove_path(path, _graph(edges), RULES, STATUSES)


def test_an_escalation_held_against_the_scps_says_so_and_drops_the_caveat():
    p = _privesc_hop("read")
    h = p["hops"][0]
    assert h["depends_on"] == [{"layer": "Service control policies", "status": "read",
                                "gap": False, "statement": "evaluated against the SCPs"}]
    assert h["strength"] == "established" and pp.SCP_NOT_RECORDED not in h["limits"]
    assert p["hops_with_gap"] == 0


def test_scps_that_do_not_apply_are_a_fact_and_not_a_gap():
    h = _privesc_hop("scps_not_enabled")["hops"][0]
    assert h["depends_on"][0]["gap"] is False and h["strength"] == "established"


def test_an_escalation_evaluated_without_readable_scps_is_unverified():
    p = _privesc_hop("policies_unreadable")
    h = p["hops"][0]
    assert h["depends_on"][0]["gap"] is True
    assert h["strength"] == "unverified" and "could not be read" in h["strength_reason"]
    assert p["hops_with_gap"] == 1 and p["hops_firm"] == 0


def test_an_outcome_with_no_sentence_keeps_its_token_and_no_invented_meaning():
    d = _privesc_hop("something_new")["hops"][0]["depends_on"][0]
    assert d == {"layer": "Service control policies", "status": "something_new",
                 "gap": False, "statement": None}


def test_every_gap_status_is_one_the_scanner_writes_and_explains():
    from engine import aws_live_scanner as als
    assert pp.SCP_GAPS <= set(als.SCP_STATUSES)
    src = open(os.path.join(ROOT, "engine", "aws_live_scanner.py"), encoding="utf-8").read()
    written = set(re.findall(r'self\._scp_status = "(\w+)"', src))
    assert written == set(als.SCP_STATUSES), "a status is written with no sentence, or the reverse"


# ── strength comes from the edge, never from the kind ───────────────────────

@pytest.mark.parametrize("props,strength", [
    ({"conditioned": True}, "conditioned"),
    ({"has_condition": True}, "conditioned"),
    ({"verified": False}, "unverified"),
    ({"confidence": "paths-to-verify"}, "unverified"),
    ({"confidence": "exposed-secret"}, "assumed"),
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
    assert [_no_region(v["command"]) for v in h["verify"]] == [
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
    # Nothing judges what an unruled hop's properties mean, so it is not counted as firm
    # (review 2026-11-22 follow-up, PP-1); the edge's own facts are still shown above.
    assert h["strength"] == "unverified"
    assert "No proof rule is written" in h["strength_reason"]


def test_a_rule_does_not_apply_to_an_edge_it_was_not_written_for():
    # HAS_ROLE with no basis has a rule per source it was traced for (a profile, a task, a
    # pod). From any other kind of node it gets none, rather than the nearest one.
    other = f"arn:aws:sagemaker:us-east-1:{ACCT}:notebook-instance/nb"
    edges = [(other, ROLE, "HAS_ROLE", {})]
    path = {"terminal": ROLE, "nodes": [other, ROLE], "edges": [[other, ROLE, "HAS_ROLE"]]}
    h = _prove(edges, path, **{other: {"kind": "SageMakerNotebook"}})["hops"][0]
    assert h["rule_written"] is False and h["claim"] == pp.NO_RULE_TEXT


def test_a_bucket_read_is_never_stronger_than_the_scanners_own_label():
    edges = [(ROLE, BUCKET, "CAN_READ_DATA", {"basis": "identity-policy", "confidence": "paths-to-verify"})]
    path = {"terminal": BUCKET, "terminal_kind": "data", "nodes": [ROLE, BUCKET],
            "edges": [[ROLE, BUCKET, "CAN_READ_DATA"]]}
    p = _prove(edges, path)
    h = p["hops"][0]
    assert h["strength"] == "unverified" and "paths-to-verify" in h["strength_reason"]
    assert "aws s3api get-bucket-policy --bucket payroll" in [_no_region(v["command"]) for v in h["verify"]]
    # a crown jewel with no recorded basis (a scan from before it was recorded) is a
    # mark the scan set, not a classification of contents
    assert p["terminal_basis"]["basis"] == "crown_jewel"
    assert p["terminal_basis"]["statement"] == pp.CROWN_NOT_RECORDED
    assert p["terminal_basis"]["contents_established"] is False


def _crown_terminal(**props):
    edges = [(ROLE, BUCKET, "CAN_READ_DATA", {"basis": "identity-policy"})]
    path = {"terminal": BUCKET, "terminal_kind": "data", "nodes": [ROLE, BUCKET],
            "edges": [[ROLE, BUCKET, "CAN_READ_DATA"]]}
    return _prove(edges, path, **{BUCKET: props})["terminal_basis"]


def test_a_macie_crown_jewel_says_what_its_findings_report():
    t = _crown_terminal(crown_basis="macie", sensitivity=92, macie_findings="read",
                        data_categories=["FINANCIAL_INFORMATION", "CREDENTIALS"],
                        data_types=["CREDIT_CARD_NUMBER", "AWS_CREDENTIALS"], data_types_total=5,
                        classification_findings=3)
    assert t["basis"] == "macie" and t["contents_established"] is True
    assert t["data_categories"] == ["FINANCIAL_INFORMATION", "CREDENTIALS"]
    assert t["statement"] == (
        "Amazon Macie classifies this bucket as holding sensitive data (sensitivity score 92). "
        "Its findings report financial information, credentials, across 3 findings. "
        "Detected types: credit card number, aws credentials, and 3 more.")


def test_a_macie_score_without_readable_findings_does_not_claim_contents():
    unread = _crown_terminal(crown_basis="macie", sensitivity=80, macie_findings="not_read")
    assert unread["contents_established"] is False
    assert "could not be read" in unread["statement"]
    none = _crown_terminal(crown_basis="macie", sensitivity=80, macie_findings="read")
    assert none["contents_established"] is False
    assert "No unarchived classification finding names this bucket" in none["statement"]


def test_a_partial_read_says_its_list_is_a_lower_bound():
    t = _crown_terminal(crown_basis="macie", sensitivity=70, macie_findings="partial",
                        data_categories=["PERSONAL_INFORMATION"], classification_findings=1)
    assert "lower bound" in t["statement"] and "across 1 finding." in t["statement"]


def test_a_tag_is_said_to_be_the_owners_statement_not_a_classification():
    t = _crown_terminal(crown_basis="tag", crown_tag="DataClassification=confidential")
    assert t["contents_established"] is False
    assert t["statement"].startswith("Marked sensitive by its own tag (DataClassification=confidential).")
    assert "nothing read its contents" in t["statement"]


def test_the_other_bases_say_what_they_are_and_claim_no_contents():
    for basis, word in (("secret", "secret"), ("ai-data", "AI resource")):
        t = _crown_terminal(crown_basis=basis)
        assert t["basis"] == basis and word in t["statement"] and t["contents_established"] is False


def test_the_admin_terminal_is_said_to_be_synthetic():
    assert _prove()["terminal_basis"]["basis"] == "synthetic"


# ── the hops beyond the instance path ───────────────────────────────────────

CLUSTER = f"arn:aws:eks:us-east-1:{ACCT}:cluster/prod"
SA = f"k8s:sa:{CLUSTER}:pay:api"
POD = f"k8s:pod:{CLUSTER}:pay:api-1"
KCAP = f"capability:k8s-admin:{CLUSTER}"
TASK = f"arn:aws:ecs:us-east-1:{ACCT}:task/web/abc123"
FN = f"arn:aws:lambda:us-east-1:{ACCT}:function:checkout"
LB = f"lb/arn:aws:elasticloadbalancing:us-east-1:{ACCT}:loadbalancer/app/web/abc"
USER = f"arn:aws:iam::{ACCT}:user/al"
MORE = {
    SA: {"kind": "KubeServiceAccount", "cluster_arn": CLUSTER, "namespace": "pay", "name": "api"},
    POD: {"kind": "KubePod", "cluster_arn": CLUSTER, "namespace": "pay", "name": "api-1"},
    KCAP: {"kind": "KubeAdminCapability", "cluster_arn": CLUSTER, "crown_jewel": True},
    TASK: {"kind": "ECSFargateTask"}, FN: {"kind": "LambdaFunction"}, LB: {"kind": "LoadBalancer"},
    USER: {"kind": "IAMUser"}, "cf/E123": {"kind": "CloudFrontDistribution"},
    "apigw/a1": {"kind": "ApiGateway"}, "apigwv2/b2": {"kind": "ApiGateway"},
}
# (source, target, kind, properties, operations it reads, commands to re-check it)
BEYOND = [
    (ENI, TASK, "ATTACHED_TO", {}, ["ecs.ListTasks", "ecs.DescribeTasks", "ec2.DescribeNetworkInterfaces"],
     [f"aws ecs describe-tasks --cluster web --tasks {TASK}",
      "aws ec2 describe-network-interfaces --network-interface-ids eni-1"]),
    (TASK, ROLE, "HAS_ROLE", {"role_type": "task"},
     ["ecs.ListTasks", "ecs.DescribeTasks", "ecs.DescribeTaskDefinition"],
     [f"aws ecs describe-tasks --cluster web --tasks {TASK}"]),
    (POD, SA, "HAS_ROLE", {"role_type": "k8s-sa"}, [], []),
    (FN, ROLE, "HAS_ROLE", {"basis": "lambda-execution-role"}, ["lambda.ListFunctions"],
     [f"aws lambda get-function-configuration --function-name {FN}"]),
    (LB, INST, "TARGETS", {"basis": "l7-elbv2-ip"},
     ["elbv2.DescribeTargetGroups", "elbv2.DescribeTargetHealth", "ec2.DescribeNetworkInterfaces"],
     [f"aws elbv2 describe-target-groups --load-balancer-arn {LB[3:]}"]),
    (LB, TASK, "TARGETS", {"basis": "l7-elbv2-ip-fargate"},
     ["elbv2.DescribeTargetGroups", "elbv2.DescribeTargetHealth", "ec2.DescribeNetworkInterfaces"],
     [f"aws elbv2 describe-target-groups --load-balancer-arn {LB[3:]}"]),
    (LB, POD, "TARGETS", {"basis": "l7-elbv2-ip-kube"},
     ["elbv2.DescribeTargetGroups", "elbv2.DescribeTargetHealth", "ec2.DescribeNetworkInterfaces"],
     [f"aws elbv2 describe-target-groups --load-balancer-arn {LB[3:]}"]),
    (LB, LB + "2", "TARGETS", {"basis": "l7-elbv2-alb"},
     ["elbv2.DescribeTargetGroups", "elbv2.DescribeTargetHealth"],
     [f"aws elbv2 describe-target-groups --load-balancer-arn {LB[3:]}"]),
    (LB, FN, "TARGETS", {"basis": "l7-elbv2-lambda"},
     ["elbv2.DescribeTargetGroups", "elbv2.DescribeTargetHealth"],
     [f"aws elbv2 describe-target-groups --load-balancer-arn {LB[3:]}"]),
    ("cf/E123", BUCKET, "TARGETS", {"basis": "l7-cloudfront-s3"}, ["cloudfront.ListDistributions"],
     ["aws cloudfront get-distribution --id E123"]),
    ("cf/E123", LB, "TARGETS", {"basis": "l7-cloudfront-origin"},
     ["cloudfront.ListDistributions", "elbv2.DescribeLoadBalancers"],
     ["aws cloudfront get-distribution --id E123"]),
    ("apigw/a1", FN, "TARGETS", {"basis": "l7-apigateway-lambda", "auth": "none"},
     ["apigateway.GetRestApis", "apigateway.GetResources"],
     ["aws apigateway get-resources --rest-api-id a1 --embed methods"]),
    ("apigw/a1", LB, "TARGETS", {"basis": "l7-apigateway-http", "auth": "iam"},
     ["apigateway.GetRestApis", "apigateway.GetResources"],
     ["aws apigateway get-resources --rest-api-id a1 --embed methods"]),
    ("apigwv2/b2", FN, "TARGETS", {"basis": "l7-apigatewayv2-lambda", "auth": "jwt"},
     ["apigatewayv2.GetApis", "apigatewayv2.GetIntegrations", "apigatewayv2.GetRoutes"],
     ["aws apigatewayv2 get-integrations --api-id b2", "aws apigatewayv2 get-routes --api-id b2"]),
    ("apigwv2/b2", LB, "TARGETS", {"basis": "l7-apigatewayv2-http", "auth": "none"},
     ["apigatewayv2.GetApis", "apigatewayv2.GetIntegrations", "apigatewayv2.GetRoutes"],
     ["aws apigatewayv2 get-integrations --api-id b2", "aws apigatewayv2 get-routes --api-id b2"]),
    (ROLE, KCAP, "CAN_PRIVESC_TO", {"basis": "eks-access-entry"},
     ["eks.ListAccessEntries", "eks.DescribeAccessEntry", "eks.ListAssociatedAccessPolicies"],
     [f"aws eks describe-access-entry --cluster-name prod --principal-arn {ROLE}",
      f"aws eks list-associated-access-policies --cluster-name prod --principal-arn {ROLE}"]),
    (SA, KCAP, "CAN_PRIVESC_TO", {"basis": "k8s-rbac"}, [], []),
    (SA, ROLE, "CAN_ASSUME", {"basis": "irsa"}, ["iam.GetAccountAuthorizationDetails"],
     ["aws iam get-role --role-name app-role"]),
    (SA, ROLE, "CAN_ASSUME", {"basis": "irsa-trust", "conditioned": True},
     ["iam.GetAccountAuthorizationDetails"], ["aws iam get-role --role-name app-role"]),
    (SA, ROLE, "CAN_ASSUME", {"basis": "pod-identity"}, ["eks.ListPodIdentityAssociations"],
     ["aws eks list-pod-identity-associations --cluster-name prod --namespace pay --service-account api"]),
    ("internet", USER, "EXPOSED_TO", {"basis": "static-credential", "confidence": "exposed-secret"},
     ["iam.GetCredentialReport"], ["aws iam list-access-keys --user-name al"]),
]

def _no_region(cmd):
    """The command without its --region flag: these tests pin WHICH command is run;
    the region is tested by test_a_command_names_the_region_its_arn_states."""
    return re.sub(r" --region \S+$", "", cmd)


def _one(s, t, k, props, **over):
    g = _graph([(s, t, k, props)], **{**MORE, LB + "2": {"kind": "LoadBalancer"}, **over})
    return pp.prove_path({"terminal": t, "nodes": [s, t], "edges": [[s, t, k]]}, g, [])["hops"][0]


@pytest.mark.parametrize("s,t,k,props,reads,commands", BEYOND,
                         ids=[f"{b[2]}:{b[3].get('basis') or b[3].get('role_type') or 'task'}" for b in BEYOND])
def test_a_hop_beyond_the_instance_path_states_its_reads_and_commands(s, t, k, props, reads, commands):
    h = _one(s, t, k, props)
    assert h["rule_written"] and h["claim"] != pp.NO_RULE_TEXT
    assert h["reads"] == reads
    assert [_no_region(v["command"]) for v in h["verify"]] == commands
    assert h["verify_withheld"] == 0


def test_a_long_lived_key_is_an_assumed_way_in_and_says_no_leak_is_known():
    h = _one("internet", USER, "EXPOSED_TO", {"basis": "static-credential", "confidence": "exposed-secret"})
    assert h["strength"] == "assumed"
    assert any("does not know that this key has leaked" in lim for lim in h["limits"])


def test_a_hop_read_from_the_cluster_says_no_aws_call_rechecks_it():
    for s, t, k, props in ((SA, KCAP, "CAN_PRIVESC_TO", {"basis": "k8s-rbac"}), (POD, SA, "HAS_ROLE", {})):
        h = _one(s, t, k, props)
        assert h["reads"] == [] and h["verify"] == []
        assert h["limits"] == ["This is read through the cluster's own API. No AWS call re-reads it."]
        assert "pay/api" in h["claim"]


def test_an_api_edge_drawn_without_its_routes_says_it_carries_no_auth_posture():
    with_auth = _one("apigwv2/b2", FN, "TARGETS", {"basis": "l7-apigatewayv2-lambda", "auth": "jwt"})
    without = _one("apigwv2/b2", FN, "TARGETS", {"basis": "l7-apigatewayv2-lambda"})
    assert "weakest route auth: jwt" in with_auth["claim"]
    assert not any("no auth posture" in lim for lim in with_auth["limits"])
    assert any("no auth posture" in lim for lim in without["limits"])


def test_a_short_task_arn_withholds_the_command_that_needs_its_cluster():
    short = f"arn:aws:ecs:us-east-1:{ACCT}:task/abc123"
    h = _one(short, ROLE, "HAS_ROLE", {"role_type": "task"}, **{short: {"kind": "ECSFargateTask"}})
    assert h["rule_written"] and h["verify"] == [] and h["verify_withheld"] == 1


def test_a_kubernetes_hop_without_its_cluster_withholds_the_commands():
    h = _one(ROLE, KCAP, "CAN_PRIVESC_TO", {"basis": "eks-access-entry"}, **{KCAP: {"cluster_arn": None}})
    assert h["verify"] == [] and h["verify_withheld"] == 2


def test_only_the_ai_execution_role_is_left_without_a_rule():
    assert list(pp.NO_RULE) == [("HAS_ROLE", "ai-execution-role")]


@pytest.mark.parametrize("store,kind", [
    (f"arn:aws:dynamodb:us-east-1:{ACCT}:table/orders", "DynamoDBTable"),
    (f"arn:aws:rds:us-east-1:{ACCT}:db:customers", "RDSInstance"),
    (f"arn:aws:secretsmanager:us-east-1:{ACCT}:secret:db-pass-AbCdEf", "Secret"),
])
def test_a_read_of_a_store_that_is_not_a_bucket_has_a_rule(store, kind):
    """review 2026-11-22 follow-up, PP-4: the rule's predicate let every non-S3 store fall
    through, while the (kind, basis) test above said only one hop had no rule."""
    edges = [(ROLE, store, "CAN_READ_DATA", {"basis": "identity-policy",
                                             "confidence": "paths-to-verify"})]
    path = {"terminal": store, "nodes": [ROLE, store], "edges": [[ROLE, store, "CAN_READ_DATA"]]}
    h = _prove(edges, path, **{store: {"kind": kind, "name": store.rsplit(":", 1)[-1]}})["hops"][0]
    assert h["rule_written"] and h["claim"] != pp.NO_RULE_TEXT
    assert h["strength"] == "unverified"          # the scanner's own label still decides it
    assert ("secretsmanager.GetResourcePolicy" in h["reads"]) is (kind == "Secret")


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
    probes += [(b[0], b[1], b[2], b[3]) for b in BEYOND]
    over = {**MORE, f"arn:aws:iam::{ACCT}:user/al": {"kind": "IAMUser"}, lb: {"kind": "LoadBalancer"},
            LB + "2": {"kind": "LoadBalancer"}}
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
    assert len(ops) >= 45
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
    missing = sorted(e for e in written
                     if e not in ruled and e not in pp.NO_RULE and e not in pp.DYNAMIC_BASIS)
    assert not missing, f"hop edges with neither a proof rule nor a NO_RULE reason: {missing}"


def test_a_basis_computed_at_the_edge_site_has_a_rule_for_every_value_it_takes():
    written = _scanner_hop_edges()
    ruled = {(k, b) for (k, b), _a, _r in pp.RULES}
    src = open(os.path.join(ROOT, "engine", "aws_live_scanner.py"), encoding="utf-8").read()
    for (kind, token), values in pp.DYNAMIC_BASIS.items():
        assert (kind, token) in written, f"the scanner no longer writes {kind} with basis {token}"
        for v in values:
            assert (kind, v) in ruled, f"{kind} basis {v} has no rule"
            # the value is one the source can produce: spelled whole, or as its stem
            stem = v.rsplit("-", 1)[0]
            assert f'"{v}"' in src or f'"{stem}"' in src, v


def test_no_declared_gap_has_gone_stale_or_unexplained():
    written = _scanner_hop_edges()
    ruled = {(k, b or "-") for (k, b), _a, _r in pp.RULES}
    for key, reason in pp.NO_RULE.items():
        assert key in written, f"NO_RULE lists {key}, which the scanner no longer writes"
        assert key not in ruled, f"{key} has a rule now; remove it from NO_RULE"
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


def test_a_command_names_the_region_its_arn_states():
    """review 2026-11-22 follow-up, PP-5"""
    lb = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/app/web/abc"
    assert pp._cmd("elbv2.DescribeTargetGroups", LoadBalancerArn=lb)["command"].endswith(
        "--region eu-west-1")
    eni = pp._cmd("ec2.DescribeNetworkInterfaces", NetworkInterfaceIds=["eni-1"])
    assert "--region" not in eni["command"] and eni["region_unstated"]
    assert "--region" not in pp._cmd("iam.GetRole", RoleName="r")["command"]
