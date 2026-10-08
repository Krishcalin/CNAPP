"""RCP (Resource Control Policy) ceiling on the CAN_READ_DATA / crown-jewel hop.

The identity-policy read decides whether a role COULD read a crown resource; the RCP
layer then refines that edge exactly as the SCP layer refines a pivot edge:

  * a provable, global, unconditional RCP deny  -> the edge is DROPPED (path pruned)
  * a conditioned / principal- / resource-scoped RCP deny -> the edge is DOWNGRADED to
    conditional, NEVER dropped (it cannot be proved offline to block the in-org caller)
  * RCP not evaluated (not enabled / mgmt account / unreadable) -> edge UNCHANGED (fail open)
  * a service RCPs do not govern (e.g. DynamoDB) -> edge UNCHANGED (service gate)

These assert the scanner wiring; tests/test_effperm.py owns the pure-solver truth table.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_effperm as ep
from engine.aws_live_scanner import AWSLiveScanner
from engine.aws_graph import SecurityGraph


BUCKET = "arn:aws:s3:::crown-bucket"
SECRET = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-creds"


def _st(effect, actions, resources=("*",), condition=None):
    return {"effect": effect,
            "actions": {a.lower() for a in actions},
            "not_actions": set(),
            "resources": {r.lower() for r in resources},
            "not_resources": set(),
            "condition": condition}


def _role(name="reader", actions=("s3:*",)):
    return {"type": "role", "name": name,
            "arn": f"arn:aws:iam::123456789012:role/{name}",
            "statements": [_st("Allow", actions)]}


def _scanner(rcp_levels):
    sc = AWSLiveScanner(region="us-east-1", sections=["CORRELATE"])
    sc.account = "123456789012"
    sc._pruned_edges = []
    sc._downgraded_edges = []
    sc._get_rcp_context = lambda: rcp_levels           # inject the resource-side ceiling
    return sc


def _rcp_full():
    return [_st("Allow", ["*"])]                        # RCPFullAWSAccess


# ── S3 crown-data edge (_build_can_read_data) ────────────────────────────────
def test_rcp_none_keeps_s3_edge_unchanged():
    sc = _scanner(None)                                 # fail open
    sc._get_iam_principals = lambda: [_role()]
    g = SecurityGraph()
    sc._build_can_read_data(g, {BUCKET})
    e = g.out_edges("arn:aws:iam::123456789012:role/reader", ["CAN_READ_DATA"])
    assert len(e) == 1 and not e[0]["props"].get("conditioned")
    assert sc._pruned_edges == [] and sc._downgraded_edges == []


def test_rcp_unconditional_deny_drops_s3_edge():
    levels = [[_rcp_full()], [[_st("Allow", ["*"]), _st("Deny", ["s3:GetObject"])]]]
    sc = _scanner(levels)
    sc._get_iam_principals = lambda: [_role()]
    g = SecurityGraph()
    sc._build_can_read_data(g, {BUCKET})
    assert g.out_edges("arn:aws:iam::123456789012:role/reader", ["CAN_READ_DATA"]) == []
    assert len(sc._pruned_edges) == 1
    pr = sc._pruned_edges[0]
    assert pr["edge"] == "CAN_READ_DATA" and pr["target"] == BUCKET
    assert pr["reason"] == "rcp_explicit_deny"


def test_rcp_conditioned_deny_keeps_s3_edge():
    # "deny s3 unless aws:PrincipalOrgID" alongside RCPFullAWSAccess -> the level still
    # ALLOWS, so an in-org principal keeps the (unconditioned) edge; never dropped.
    cond_deny = _st("Deny", ["s3:GetObject"],
                    condition={"StringNotEquals": {"aws:PrincipalOrgID": "o-abc"}})
    levels = [[[_st("Allow", ["*"]), cond_deny]]]
    sc = _scanner(levels)
    sc._get_iam_principals = lambda: [_role()]
    g = SecurityGraph()
    sc._build_can_read_data(g, {BUCKET})
    e = g.out_edges("arn:aws:iam::123456789012:role/reader", ["CAN_READ_DATA"])
    assert len(e) == 1 and not e[0]["props"].get("conditioned")
    assert sc._pruned_edges == []


def test_rcp_conditioned_allow_downgrades_s3_edge():
    levels = [[[_st("Allow", ["s3:GetObject"], condition={"Bool": {"x": "true"}})]]]
    sc = _scanner(levels)
    sc._get_iam_principals = lambda: [_role()]
    g = SecurityGraph()
    sc._build_can_read_data(g, {BUCKET})
    e = g.out_edges("arn:aws:iam::123456789012:role/reader", ["CAN_READ_DATA"])
    assert len(e) == 1 and e[0]["props"].get("conditioned")
    assert len(sc._downgraded_edges) == 1
    assert sc._downgraded_edges[0]["edge"] == "CAN_READ_DATA"


# ── service gate: a store RCPs do not govern is never pruned ──────────────────
def test_rcp_service_gate_dynamodb_not_pruned():
    deny_all = [[[_st("Deny", ["*"])]]]
    sc = _scanner(deny_all)
    assert sc._rcp_data_verdict("p", "t", "dynamodb:getitem") == ep.KEEP
    assert sc._pruned_edges == []
    # and an S3 read against the same deny-all IS dropped (proves the gate, not a no-op)
    assert sc._rcp_data_verdict("p", BUCKET, "s3:getobject") == ep.DROP


# ── Secrets node is not materialized when RCP drops every reader ─────────────
def test_rcp_drops_all_secret_readers_no_node():
    levels = [[[_st("Allow", ["*"]),
                _st("Deny", ["secretsmanager:GetSecretValue"])]]]
    sc = _scanner(levels)
    g = SecurityGraph()
    sc._secret_node(g, SECRET, "secret:db-creds",
                    [_role("app", actions=("secretsmanager:GetSecretValue",))])
    assert g.node(SECRET) is None                       # no reachable reader -> no clutter
    assert len(sc._pruned_edges) == 1


# ── the RCP-aware normalizer: scoped denies become conditioned ───────────────
def test_rcp_normalizer_marks_principal_scoped_deny_conditioned():
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Principal": {"AWS": "arn:aws:iam::999:root"},
         "Action": "s3:GetObject", "Resource": "*"}]}
    sts = AWSLiveScanner._rcp_policy_to_statements(doc)
    assert len(sts) == 1 and sts[0]["effect"] == "Deny" and sts[0]["condition"]


def test_rcp_normalizer_marks_resource_scoped_deny_conditioned():
    doc = {"Statement": [{"Effect": "Deny", "Action": "s3:GetObject",
                          "Resource": "arn:aws:s3:::other-bucket/*"}]}
    sts = AWSLiveScanner._rcp_policy_to_statements(doc)
    assert sts[0]["condition"]


def test_rcp_normalizer_keeps_global_unconditional_deny_hard():
    doc = {"Statement": [{"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*"}]}
    sts = AWSLiveScanner._rcp_policy_to_statements(doc)
    assert sts[0]["effect"] == "Deny" and not sts[0]["condition"]
    # and it drops through the solver as a hard deny
    assert ep.eval_scope("s3:getobject", sts) == ep.EXPLICIT_DENY


# ── regression: _secret_node serves SSM too; SSM is NOT RCP-governed ─────────
def test_rcp_does_not_drop_ssm_parameter_on_secretsmanager_deny():
    # A secretsmanager-denying RCP must NOT touch an SSM parameter read — RCPs do not
    # govern SSM. The probe action is derived from the target ARN's service, so an SSM
    # ARN hits the service gate (KEEP) regardless of the Secrets Manager RCP.
    sm_deny = [[_rcp_full()],
               [[_st("Allow", ["*"]), _st("Deny", ["secretsmanager:GetSecretValue"])]]]
    sc = _scanner(sm_deny)
    ssm_arn = "arn:aws:ssm:us-east-1:123456789012:parameter/db-password"
    g = SecurityGraph()
    sc._secret_node(g, ssm_arn, "ssm:db-password",
                    [_role("app", actions=("ssm:GetParameter",))])
    assert g.node(ssm_arn) is not None                  # the SSM path survives
    e = g.out_edges("arn:aws:iam::123456789012:role/app", ["CAN_READ_DATA"])
    assert len(e) == 1 and not e[0]["props"].get("conditioned")
    assert sc._pruned_edges == []


def test_rcp_fails_open_when_a_policy_is_unreadable():
    # If any RCP at a node cannot be read, the whole layer fails open (None) rather than
    # prune on half a ceiling — a partially-read node must never cause a false DROP.
    from unittest.mock import MagicMock
    sc = AWSLiveScanner(region="us-east-1", sections=["CORRELATE"])
    sc.account = "123456789012"
    org = MagicMock()
    org.describe_organization.return_value = {
        "Organization": {"FeatureSet": "ALL", "MasterAccountId": "999999999999"}}
    org.list_parents.return_value = {"Parents": [{"Id": "r-root", "Type": "ROOT"}]}
    org.describe_policy.side_effect = Exception("AccessDenied")
    sc._client = lambda service, region=None: org
    sc._paginate_all = lambda client, method, key, **kw: [{"Id": "p-rcp-full"}]
    assert sc._get_rcp_context() is None
