"""Review finding R-05 (2026-11-09): the effective-permissions chain read every Deny as a
Deny of the whole action, ignoring Resource / NotResource (and the privesc evaluator's own
deny set ignored Conditions too). A Deny that protects ONE resource dropped the escalation
edge for every other resource the principal can still reach, in the identity layer, the
permission boundary and every SCP level.

The differential tests in tests/test_cnapp_access.py cannot see this: their randomised
statements carry no resources. These pin the resource semantics directly, in both
directions: a scoped Deny that misses the target keeps the edge, one that covers every
target still drops it, and anything in between is a conditioned path, never a drop.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import aws_effperm as E                                      # noqa: E402
from engine import aws_live_scanner as L                                 # noqa: E402

P = L.AWSLiveScanner._policy_to_statements
ACCT = "111111111111"
FULL_ACCESS = P({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})


def _ids(findings):
    return sorted(f["id"] for f in findings)


# ── the reviewer's three cases ────────────────────────────────────────────────
def test_the_boundary_delegation_example_keeps_the_principals_own_policy_rewrite():
    """AWS's permissions-boundary delegation pattern: the boundary protects ITSELF
    (Deny CreatePolicyVersion on policy/DeveloperBoundary); the principal can still
    rewrite its own attached policy, which is IAMPE-01."""
    boundary = P({"Statement": [
        {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
        {"Effect": "Deny", "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
         "Resource": f"arn:aws:iam::{ACCT}:policy/DeveloperBoundary"}]})
    ident = P({"Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion",
                              "Resource": f"arn:aws:iam::{ACCT}:policy/TeamPolicy"}]})
    assert E.pivot_effective("iam:CreatePolicyVersion", ident, boundary) == E.KEEP
    assert _ids(L.evaluate_privesc_scoped(ident, boundary=boundary)) == ["IAMPE-01"]


def test_one_org_scp_protecting_one_role_does_not_erase_every_passrole_pivot():
    scp = [[FULL_ACCESS, P({"Statement": [
        {"Effect": "Deny", "Action": ["iam:PassRole", "sts:AssumeRole"],
         "Resource": "arn:aws:iam::*:role/OrgSecurityAuditRole"}]})]]
    ident = P({"Statement": [{"Effect": "Allow",
                              "Action": ["iam:PassRole", "lambda:CreateFunction",
                                         "lambda:InvokeFunction", "sts:AssumeRole"],
                              "Resource": "*"}]})
    pruned = []
    got = L.evaluate_privesc_scoped(ident, scp_levels=scp, pruned=pruned)
    assert {"IAMPE-11", "IAMPE-20"} <= set(_ids(got)) and pruned == []


def test_an_identity_deny_on_one_role_leaves_a_conditioned_passrole_path():
    ident = P({"Statement": [
        {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:PassRole",
         "Resource": f"arn:aws:iam::{ACCT}:role/Admin"}]})
    got = {f["id"]: f for f in L.evaluate_privesc_scoped(ident)}
    assert "IAMPE-10" in got
    assert got["IAMPE-10"]["conditioned"] is True, "a partly-denied pivot is a WARN to verify"


# ── a scoped Deny that covers everything still drops ──────────────────────────
def test_a_deny_on_exactly_the_granted_role_still_drops():
    role = f"arn:aws:iam::{ACCT}:role/Admin"
    ident = P({"Statement": [
        {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": role},
        {"Effect": "Deny", "Action": "iam:PassRole", "Resource": role}]})
    assert E.pivot_effective("iam:PassRole", ident) == E.DROP
    assert "IAMPE-10" not in _ids(L.evaluate_privesc_scoped(ident))


def test_an_scp_deny_whose_pattern_covers_every_granted_role_drops():
    ident = P({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole",
                              "Resource": [f"arn:aws:iam::{ACCT}:role/app-a",
                                           f"arn:aws:iam::{ACCT}:role/app-b"]}]})
    scp = [[FULL_ACCESS, P({"Statement": [{"Effect": "Deny", "Action": "iam:PassRole",
                                           "Resource": "arn:aws:iam::*:role/*"}]})]]
    assert E.pivot_effective("iam:PassRole", ident, scp_levels=scp) == E.DROP
    assert E.drop_reason("iam:PassRole", ident, scp_levels=scp) == "scp_explicit_deny"


def test_a_deny_with_resource_star_is_action_wide_as_before():
    ident = P({"Statement": [
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"}]})
    assert E.pivot_effective("iam:PassRole", ident) == E.DROP


def test_a_deny_that_misses_a_wildcard_grant_is_conditioned_not_a_drop():
    """The grant reaches role/* ; the Deny covers role/admin-* only. Some roles are still
    passable, so the ceiling cannot prove the pivot dead."""
    ident = P({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole",
                              "Resource": f"arn:aws:iam::{ACCT}:role/*"}]})
    boundary = P({"Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:PassRole",
         "Resource": f"arn:aws:iam::{ACCT}:role/admin-*"}]})
    assert E.pivot_effective("iam:PassRole", ident, boundary) != E.DROP


# ── NotResource ────────────────────────────────────────────────────────────────
def test_a_notresource_deny_spares_the_role_it_excludes_and_covers_the_rest():
    safe, other = (f"arn:aws:iam::{ACCT}:role/{n}" for n in ("safe", "other"))
    deny = {"Effect": "Deny", "Action": "iam:PassRole", "NotResource": safe}
    to_safe = P({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": safe},
                               deny]})
    to_other = P({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole",
                                 "Resource": other}, deny]})
    assert E.pivot_effective("iam:PassRole", to_safe) == E.KEEP
    assert E.pivot_effective("iam:PassRole", to_other) == E.DROP


# ── the assume-role gate is judged against the role being assumed ─────────────
def test_the_assume_role_ceiling_is_judged_per_target_role():
    ident = P({"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]})
    scp = [[FULL_ACCESS, P({"Statement": [
        {"Effect": "Deny", "Action": "sts:AssumeRole",
         "Resource": "arn:aws:iam::*:role/OrgSecurityAuditRole"}]})]]
    audit = f"arn:aws:iam::{ACCT}:role/OrgSecurityAuditRole"
    app = f"arn:aws:iam::{ACCT}:role/app"
    assert E.pivot_effective("sts:assumerole", ident, None, scp, targets={audit}) == E.DROP
    assert E.pivot_effective("sts:assumerole", ident, None, scp, targets={app}) == E.KEEP


# ── a Condition-gated Deny never erases admin ────────────────────────────────
def test_a_condition_gated_deny_all_leaves_admin_reported_as_conditioned():
    """"Deny everything unless the call comes from the corporate range" beside full
    admin: the principal IS admin from inside the range. It used to vanish entirely."""
    ident = P({"Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
        {"Effect": "Deny", "Action": "*", "Resource": "*",
         "Condition": {"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}}]})
    got = L.evaluate_privesc_scoped(ident)
    assert _ids(got) == ["IAMPE-19"] and got[0]["conditioned"] is True


# ── the coverage test itself is sound, not merely permissive ─────────────────
def test_a_question_mark_pattern_does_not_cover_a_wildcard_target():
    assert E._covers("arn:aws:iam::1:role/a*", "arn:aws:iam::1:role/ab*")
    assert not E._covers("arn:aws:iam::1:role/a?", "arn:aws:iam::1:role/a*")
    assert not E._covers("arn:aws:iam::1:role/x", "*")
    assert E._covers("*", "*")
