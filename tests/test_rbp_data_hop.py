"""Resource-based-policy union on the CAN_READ_DATA / crown-jewel hop.

The identity read decides whether a role COULD read a crown resource; the resource's
OWN policy (bucket / key / queue / topic / function / secret policy) then refines it:

  * same account — the resource policy can only SUBTRACT via an explicit Deny against
    the role (e.g. a data-perimeter deny) -> DROP; a conditioned deny -> DOWNGRADE;
    nothing -> edge UNCHANGED (identity already grants it)
  * cross account — a resource-policy Allow for the role is REQUIRED -> no grant means
    DROP; a conditioned grant -> DOWNGRADE
  * policy unreadable / absent, or a service not governed -> edge UNCHANGED (fail open)

These assert the scanner wiring; tests/test_effperm.py owns the pure-solver truth table.
The resource-policy FETCH is stubbed via the _resource_policy_doc seam so no AWS call is
made; the normalizer is tested directly.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_effperm as ep
from engine.aws_live_scanner import AWSLiveScanner
from engine.aws_graph import SecurityGraph


BUCKET = "arn:aws:s3:::crown-bucket"
SECRET = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-creds"
OWN = "123456789012"
ROLE = f"arn:aws:iam::{OWN}:role/reader"


def _st(effect, actions, resources=("*",), condition=None):
    return {"effect": effect, "actions": {a.lower() for a in actions},
            "not_actions": set(), "resources": {r.lower() for r in resources},
            "not_resources": set(), "condition": condition}


def _role(name="reader", actions=("s3:*",)):
    return {"type": "role", "name": name,
            "arn": f"arn:aws:iam::{OWN}:role/{name}",
            "statements": [_st("Allow", actions)]}


def _rp(effect, actions, aws=None, wildcard=False, condition=None):
    return {"effect": effect, "actions": {a.lower() for a in actions},
            "not_actions": set(), "aws": list(aws or []), "wildcard": wildcard,
            "has_condition": bool(condition), "condition": condition}


def _scanner(policy_by_arn, *, org_id=None):
    """A scanner with RCP disabled (fail open) and the resource-policy FETCH stubbed to
    return the given normalized policy per target ARN (None = unreadable)."""
    sc = AWSLiveScanner(region="us-east-1", sections=["CORRELATE"])
    sc.account = OWN
    sc._pruned_edges = []
    sc._downgraded_edges = []
    sc._get_rcp_context = lambda: None                      # isolate the RBP layer
    sc._resource_policy_doc = lambda arn: policy_by_arn.get(arn)
    sc._get_org_id = lambda: org_id
    return sc


# ── same-account S3: a bucket-policy deny against the role prunes the hop ─────
def test_rbp_no_policy_keeps_s3_edge_unchanged():
    sc = _scanner({BUCKET: None})                           # unreadable / absent
    sc._get_iam_principals = lambda: [_role()]
    g = SecurityGraph()
    sc._build_can_read_data(g, {BUCKET})
    e = g.out_edges(ROLE, ["CAN_READ_DATA"])
    assert len(e) == 1 and not e[0]["props"].get("conditioned")
    assert sc._pruned_edges == [] and sc._downgraded_edges == []


def test_rbp_same_account_explicit_deny_drops_s3_edge():
    pol = [_rp("Deny", ["s3:GetObject"], aws=[f"arn:aws:iam::{OWN}:root"])]
    sc = _scanner({BUCKET: pol})
    sc._get_iam_principals = lambda: [_role()]
    g = SecurityGraph()
    sc._build_can_read_data(g, {BUCKET})
    assert g.out_edges(ROLE, ["CAN_READ_DATA"]) == []
    assert len(sc._pruned_edges) == 1
    pr = sc._pruned_edges[0]
    assert pr["edge"] == "CAN_READ_DATA" and pr["target"] == BUCKET
    assert pr["reason"] == "resource_policy_explicit_deny"


def test_rbp_same_account_conditioned_deny_downgrades_s3_edge():
    pol = [_rp("Deny", ["s3:GetObject"], aws=["*"], wildcard=True,
               condition={"StringNotEquals": {"aws:SourceVpce": "vpce-1"}})]
    sc = _scanner({BUCKET: pol})
    sc._get_iam_principals = lambda: [_role()]
    g = SecurityGraph()
    sc._build_can_read_data(g, {BUCKET})
    e = g.out_edges(ROLE, ["CAN_READ_DATA"])
    assert len(e) == 1 and e[0]["props"].get("conditioned")
    assert len(sc._downgraded_edges) == 1


# ── cross-account verdict (direct) ───────────────────────────────────────────
def test_rbp_cross_account_no_grant_drops():
    sc = _scanner({})
    other_bucket = "arn:aws:s3:::other-acct-bucket"
    pol = [_rp("Allow", ["s3:GetObject"], aws=["arn:aws:iam::999999999999:root"])]
    sc._resource_policy_doc = lambda arn: pol
    v = sc._resource_policy_verdict(ROLE, OWN, other_bucket, "222222222222", "s3:getobject")
    assert v == ep.DROP
    assert sc._pruned_edges and sc._pruned_edges[0]["reason"] == "resource_policy_no_grant"


def test_rbp_cross_account_allow_keeps():
    sc = _scanner({})
    pol = [_rp("Allow", ["s3:GetObject"], aws=[f"arn:aws:iam::{OWN}:root"])]
    sc._resource_policy_doc = lambda arn: pol
    v = sc._resource_policy_verdict(ROLE, OWN, "arn:aws:s3:::x", "222222222222", "s3:getobject")
    assert v == ep.KEEP
    assert sc._pruned_edges == []


# ── service gate + fail-open ─────────────────────────────────────────────────
def test_rbp_service_gate_dynamodb_keeps():
    sc = _scanner({})
    assert sc._resource_policy_verdict(ROLE, OWN, "arn:aws:dynamodb:us-east-1:222:table/t",
                                       "222222222222", "dynamodb:getitem") == ep.KEEP
    assert sc._rbp_evaluated is False                       # gate short-circuits before eval


def test_rbp_empty_action_keeps():
    sc = _scanner({})
    assert sc._resource_policy_verdict(ROLE, OWN, SECRET, OWN, "") == ep.KEEP


# ── Secrets node: a secret resource-policy deny removes the reader ───────────
def test_rbp_secret_deny_removes_reader_no_node():
    pol = [_rp("Deny", ["secretsmanager:GetSecretValue"], aws=[f"arn:aws:iam::{OWN}:root"])]
    sc = _scanner({SECRET: pol})
    g = SecurityGraph()
    sc._secret_node(g, SECRET, "secret:db-creds",
                    [_role("app", actions=("secretsmanager:GetSecretValue",))])
    assert g.node(SECRET) is None
    assert len(sc._pruned_edges) == 1


def test_rbp_ssm_has_no_resource_policy_keeps_reader():
    # SSM Parameter Store has no resource policy; rcp_action is "" there, so the verdict
    # fails open to KEEP and the SSM reader survives.
    ssm = "arn:aws:ssm:us-east-1:123456789012:parameter/db-password"
    sc = _scanner({})
    g = SecurityGraph()
    sc._secret_node(g, ssm, "ssm:db-password",
                    [_role("app", actions=("ssm:GetParameter",))])
    assert g.node(ssm) is not None
    e = g.out_edges(f"arn:aws:iam::{OWN}:role/app", ["CAN_READ_DATA"])
    assert len(e) == 1 and not e[0]["props"].get("conditioned")
    assert sc._pruned_edges == []


# ── the normalizer ───────────────────────────────────────────────────────────
def test_rbp_normalizer_parses_allow_and_deny():
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111:root"},
         "Action": "s3:GetObject", "Resource": "*"},
        {"Effect": "Deny", "Principal": "*", "Action": ["s3:*"],
         "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
    sts = AWSLiveScanner._resource_policy_principals(doc)
    assert len(sts) == 2
    assert sts[0]["effect"] == "Allow" and "arn:aws:iam::111:root" in sts[0]["aws"]
    assert sts[1]["effect"] == "Deny" and sts[1]["wildcard"] and sts[1]["has_condition"]


def test_rbp_normalizer_none_for_empty():
    assert AWSLiveScanner._resource_policy_principals(None) is None
    assert AWSLiveScanner._resource_policy_principals("{not json") is None
    assert AWSLiveScanner._resource_policy_principals({"Version": "2012-10-17"}) is None


def test_rbp_normalizer_string_doc():
    sts = AWSLiveScanner._resource_policy_principals(
        '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject"}]}')
    assert sts and sts[0]["wildcard"] and sts[0]["effect"] == "Allow"
