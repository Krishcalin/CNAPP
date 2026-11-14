"""Unit tests for aws_effperm — the pure IAM effective-permissions solver.

Truth table for pivot_effective + eval_scope/eval_scp_level, the AWS SCP
scenarios (deny-by-default across the org tree, deny-wins), and the permission-
boundary ceiling (Shirley/Nikhil style) cases. Fail-open when boundary/SCP are
absent is asserted first — it is the load-bearing invariant.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_effperm as ep


def stmt(effect, actions=None, not_actions=None, resources=None, condition=None):
    return {
        "effect": effect,
        "actions": set(a.lower() for a in (actions or [])),
        "not_actions": set(a.lower() for a in (not_actions or [])),
        "resources": set(r.lower() for r in (resources or ["*"])),
        "not_resources": set(),
        "condition": condition,
    }


ALLOW_PASSROLE = [stmt("Allow", ["iam:PassRole", "sts:AssumeRole"])]


# ── eval_scope truth table ───────────────────────────────────────────────────
def test_eval_scope_unconditional_allow():
    assert ep.eval_scope("iam:passrole", ALLOW_PASSROLE) == ep.ALLOWED


def test_eval_scope_implicit_deny_when_no_match():
    assert ep.eval_scope("s3:getobject", ALLOW_PASSROLE) == ep.IMPLICIT_DENY


def test_eval_scope_explicit_deny_wins_over_allow():
    s = ALLOW_PASSROLE + [stmt("Deny", ["iam:PassRole"])]
    assert ep.eval_scope("iam:passrole", s) == ep.EXPLICIT_DENY


def test_eval_scope_conditioned_allow_only():
    s = [stmt("Allow", ["iam:PassRole"], condition={"StringEquals": {"x": "y"}})]
    assert ep.eval_scope("iam:passrole", s) == ep.ALLOWED_COND


def test_eval_scope_conditioned_deny_only():
    s = [stmt("Deny", ["iam:PassRole"], condition={"Bool": {"aws:MultiFactorAuthPresent": "false"}})]
    assert ep.eval_scope("iam:passrole", s) == ep.EXPLICIT_DENY_COND


def test_eval_scope_unconditional_allow_beats_conditioned_deny():
    s = [stmt("Allow", ["iam:PassRole"]),
         stmt("Deny", ["iam:PassRole"], condition={"Bool": {"x": "false"}})]
    # unconditional allow present, only conditioned deny -> ALLOWED (deny is gated)
    assert ep.eval_scope("iam:passrole", s) == ep.ALLOWED


def test_eval_scope_wildcard_and_case_insensitive():
    s = [stmt("Allow", ["IAM:*"])]
    assert ep.eval_scope("iam:passrole", s) == ep.ALLOWED
    assert ep.eval_scope("s3:getobject", s) == ep.IMPLICIT_DENY


# ── NotAction inverse matching (Deny + NotAction guardrail) ──────────────────
def test_deny_notaction_denies_everything_except_listed():
    # Deny NotAction:[s3:*]  => denies all actions EXCEPT s3:*
    s = [stmt("Deny", not_actions=["s3:*"])]
    assert ep.eval_scope("iam:passrole", s) == ep.EXPLICIT_DENY   # not in s3:* -> denied
    assert ep.eval_scope("s3:getobject", s) == ep.IMPLICIT_DENY   # in s3:* -> not matched


def test_allow_notaction_allows_everything_except_listed():
    s = [stmt("Allow", not_actions=["iam:*"])]
    assert ep.eval_scope("sts:assumerole", s) == ep.ALLOWED
    assert ep.eval_scope("iam:passrole", s) == ep.IMPLICIT_DENY


# ── pivot_effective: fail-open invariant ─────────────────────────────────────
def test_failopen_no_boundary_no_scp_never_drops():
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, None) == ep.KEEP


def test_failopen_even_when_identity_does_not_grant():
    # identity doesn't grant the action, but with no ceiling data we still don't DROP
    assert ep.pivot_effective("s3:getobject", ALLOW_PASSROLE, None, None) == ep.KEEP


def test_identity_explicit_deny_drops_regardless():
    s = ALLOW_PASSROLE + [stmt("Deny", ["iam:PassRole"])]
    assert ep.pivot_effective("iam:passrole", s, None, None) == ep.DROP


# ── permission boundary as a ceiling (intersection) ──────────────────────────
def test_boundary_implicit_deny_drops():
    boundary = [stmt("Allow", ["s3:*"])]   # boundary doesn't mention iam:PassRole
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.DROP


def test_boundary_explicit_deny_drops():
    boundary = [stmt("Allow", ["*"]), stmt("Deny", ["iam:PassRole"])]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.DROP


def test_boundary_allows_keeps():
    boundary = [stmt("Allow", ["iam:*", "sts:*"])]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.KEEP


def test_boundary_conditioned_allow_downgrades():
    boundary = [stmt("Allow", ["iam:PassRole"], condition={"StringEquals": {"x": "y"}})]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.CONDITIONED


# ── SCP: deny-by-default across the org tree, AND across levels ──────────────
def _full_access_scp():
    return [stmt("Allow", ["*"])]   # AwsManaged FullAWSAccess


def test_scp_all_levels_allow_keeps():
    scp_levels = [[_full_access_scp()], [_full_access_scp()], [_full_access_scp()]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, scp_levels) == ep.KEEP


def test_scp_missing_allow_at_one_level_drops():
    # root allows *, but the account-level SCP only allows s3 -> iam:PassRole carved out
    scp_levels = [[_full_access_scp()], [[stmt("Allow", ["s3:*"])]]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, scp_levels) == ep.DROP


def test_scp_explicit_deny_at_any_level_drops():
    scp_levels = [[_full_access_scp()],
                  [[stmt("Allow", ["*"]), stmt("Deny", ["iam:PassRole"])]]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, scp_levels) == ep.DROP


def test_scp_within_level_or_of_allows():
    # one SCP allows s3, another allows iam -> union within the level allows both
    level = [[stmt("Allow", ["s3:*"])], [stmt("Allow", ["iam:*"])]]
    scp_levels = [level]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, scp_levels) == ep.KEEP


def test_scp_within_level_deny_still_wins():
    level = [[stmt("Allow", ["*"])], [stmt("Deny", ["iam:PassRole"])]]
    assert ep.eval_scp_level("iam:passrole", level) == ep.EXPLICIT_DENY


def test_scp_conditioned_allow_downgrades():
    scp_levels = [[[stmt("Allow", ["iam:PassRole"],
                         condition={"StringEquals": {"aws:RequestedRegion": "us-east-1"}})]]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, scp_levels) == ep.CONDITIONED


# ── combined boundary ∩ SCP; deny-wins across the whole chain ────────────────
def test_boundary_and_scp_both_must_allow():
    boundary = [stmt("Allow", ["iam:*"])]
    scp_levels = [[_full_access_scp()]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, scp_levels) == ep.KEEP
    # tighten SCP -> drop even though boundary allows
    scp_tight = [[[stmt("Allow", ["s3:*"])]]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, scp_tight) == ep.DROP


def test_conditioned_propagates_from_either_ceiling():
    boundary = [stmt("Allow", ["iam:*"])]
    scp_cond = [[[stmt("Allow", ["iam:PassRole"], condition={"Bool": {"x": "true"}})]]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, scp_cond) == ep.CONDITIONED


# ── drop_reason evidence ─────────────────────────────────────────────────────
def test_drop_reason_boundary():
    boundary = [stmt("Allow", ["s3:*"])]
    assert ep.drop_reason("iam:passrole", ALLOW_PASSROLE, boundary, None) == "boundary_implicit_deny"


def test_drop_reason_scp_no_allow():
    scp_levels = [[[stmt("Allow", ["s3:*"])]]]
    assert ep.drop_reason("iam:passrole", ALLOW_PASSROLE, None, scp_levels) == "scp_no_allow"


def test_drop_reason_none_when_kept():
    assert ep.drop_reason("iam:passrole", ALLOW_PASSROLE, None, None) is None


# ── regression (adversarial rank 6): a boundary that only CONDITIONALLY denies
# the action and never Allows it grants nothing -> the ceiling implicitly denies
# -> DROP (was wrongly scored CONDITIONED / edge kept). ────────────────────────
def test_boundary_conditioned_deny_no_allow_drops():
    boundary = [stmt("Deny", ["iam:PassRole"], condition={"Bool": {"x": "true"}})]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.DROP
    assert ep.drop_reason("iam:passrole", ALLOW_PASSROLE, boundary, None) == "boundary_implicit_deny"


def test_boundary_real_conditioned_allow_still_conditioned():
    # a genuine conditioned ALLOW must remain CONDITIONED (not regressed to DROP)
    boundary = [stmt("Allow", ["iam:PassRole"], condition={"Bool": {"x": "true"}})]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.CONDITIONED


def test_boundary_conditioned_allow_beats_conditioned_deny():
    # ALLOWED_COND wins over EXPLICIT_DENY_COND inside eval_scope -> CONDITIONED kept
    boundary = [stmt("Allow", ["iam:PassRole"], condition={"a": {"x": "1"}}),
                stmt("Deny", ["iam:PassRole"], condition={"b": {"y": "2"}})]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.CONDITIONED


# ── full-admin wildcard pivot ────────────────────────────────────────────────
def test_wildcard_pivot_capped_by_boundary():
    ident = [stmt("Allow", ["*"])]
    boundary = [stmt("Allow", ["s3:*"])]   # boundary caps admin down to s3
    # '*' is not covered by s3:* -> boundary implicit-deny -> DROP
    assert ep.pivot_effective("*", ident, boundary, None) == ep.DROP


def test_wildcard_pivot_kept_when_boundary_admin():
    ident = [stmt("Allow", ["*"])]
    boundary = [stmt("Allow", ["*"])]
    assert ep.pivot_effective("*", ident, boundary, None) == ep.KEEP


# ════════════════════════════════════════════════════════════════════════════
# Resource Control Policies (RCP) — the resource-side ceiling on CAN_READ_DATA.
# Same level structure as SCP, plus a service gate and a fail-open guarantee.
# ════════════════════════════════════════════════════════════════════════════
def _rcp_full():
    return [stmt("Allow", ["*"])]          # AWS-managed RCPFullAWSAccess (allow *)


def test_rcp_service_of():
    assert ep.service_of("s3:GetObject") == "s3"
    assert ep.service_of("secretsmanager:GetSecretValue") == "secretsmanager"
    assert ep.service_of("") == ""


def test_rcp_fail_open_when_no_levels():
    # No RCP layer evaluated (None / empty) -> KEEP, never DROP (byte-identical graph).
    assert ep.rcp_resource_effective("s3:getobject", None) == ep.KEEP
    assert ep.rcp_resource_effective("s3:getobject", []) == ep.KEEP


def test_rcp_service_gate_unsupported_service_keeps():
    # DynamoDB is NOT RCP-governed: even a level that denies everything has no effect.
    deny_all = [[[stmt("Deny", ["*"])]]]
    assert ep.rcp_resource_effective("dynamodb:getitem", deny_all) == ep.KEEP
    assert ep.rcp_drop_reason("dynamodb:getitem", deny_all) is None


def test_rcp_full_access_only_keeps():
    levels = [[_rcp_full()], [_rcp_full()]]
    assert ep.rcp_resource_effective("s3:getobject", levels) == ep.KEEP


def test_rcp_unconditional_deny_drops():
    # A provable, global, unconditional RCP deny on the read action prunes the path.
    levels = [[_rcp_full()], [[stmt("Allow", ["*"]), stmt("Deny", ["s3:GetObject"])]]]
    assert ep.rcp_resource_effective("s3:getobject", levels) == ep.DROP
    assert ep.rcp_drop_reason("s3:getobject", levels) == "rcp_explicit_deny"


def test_rcp_narrowed_full_access_implicit_deny_drops():
    # RCPFullAWSAccess replaced by a narrow allow that does not cover the read -> DROP.
    levels = [[[stmt("Allow", ["sqs:*"])]]]
    assert ep.rcp_resource_effective("s3:getobject", levels) == ep.DROP
    assert ep.rcp_drop_reason("s3:getobject", levels) == "rcp_no_allow"


def test_rcp_conditioned_deny_downgrades_not_drops():
    # The common data-perimeter RCP ("deny unless aws:PrincipalOrgID") is a CONDITIONED
    # deny; alongside RCPFullAWSAccess the level still ALLOWS -> KEEP (the condition is
    # satisfied for an in-org principal). It must never DROP.
    cond_deny = stmt("Deny", ["s3:GetObject"],
                     condition={"StringNotEquals": {"aws:PrincipalOrgID": "o-abc"}})
    levels = [[[stmt("Allow", ["*"]), cond_deny]]]
    assert ep.rcp_resource_effective("s3:getobject", levels) == ep.KEEP


def test_rcp_conditioned_allow_only_downgrades():
    levels = [[[stmt("Allow", ["s3:GetObject"], condition={"Bool": {"x": "true"}})]]]
    assert ep.rcp_resource_effective("s3:getobject", levels) == ep.CONDITIONED


def test_rcp_deny_at_any_level_drops():
    levels = [[[stmt("Allow", ["*"]), stmt("Deny", ["s3:*"])]], [_rcp_full()]]
    assert ep.rcp_resource_effective("s3:getobject", levels) == ep.DROP


# ════════════════════════════════════════════════════════════════════════════
# Resource-based policy union (cross-account) — the resource SIDE of access.
# Same-account: the policy can only SUBTRACT via explicit Deny. Cross-account: a
# resource-policy Allow for the caller is REQUIRED. Fail-open when unreadable.
# ════════════════════════════════════════════════════════════════════════════
ROLE_A = "arn:aws:iam::111111111111:role/reader"
ACCT_A = "111111111111"
ACCT_B = "222222222222"


def rp_stmt(effect, actions, aws=None, wildcard=False, condition=None):
    return {
        "effect": effect,
        "actions": set(a.lower() for a in actions),
        "not_actions": set(),
        "aws": list(aws or []),
        "wildcard": wildcard,
        "has_condition": bool(condition),
        "condition": condition,
    }


def _rp(action, policy, *, caller=ROLE_A, ca=ACCT_A, ra=ACCT_B, org=None):
    return ep.resource_policy_effective(action, caller, ca, ra, policy, caller_org_id=org)


def test_rbp_service_gate_unsupported_keeps():
    # DynamoDB is not in RBP_SUPPORTED_SERVICES -> never pruned here.
    pol = [rp_stmt("Deny", ["dynamodb:GetItem"], aws=["*"], wildcard=True)]
    assert _rp("dynamodb:getitem", pol) == ep.KEEP
    assert "dynamodb" not in ep.RBP_SUPPORTED_SERVICES


def test_rbp_unreadable_policy_fails_open():
    assert _rp("s3:getobject", None) == ep.KEEP
    assert ep.resource_policy_drop_reason(
        "s3:getobject", ROLE_A, ACCT_A, ACCT_B, None) is None


def test_rbp_same_account_no_match_keeps():
    # Identity policy already grants a same-account read; an empty/irrelevant resource
    # policy leaves the edge untouched.
    assert _rp("s3:getobject", [], ra=ACCT_A) == ep.KEEP


def test_rbp_same_account_explicit_deny_drops():
    pol = [rp_stmt("Deny", ["s3:GetObject"], aws=[f"arn:aws:iam::{ACCT_A}:root"])]
    assert _rp("s3:getobject", pol, ra=ACCT_A) == ep.DROP
    assert ep.resource_policy_drop_reason(
        "s3:getobject", ROLE_A, ACCT_A, ACCT_A, pol) == "resource_policy_explicit_deny"


def test_rbp_same_account_conditioned_deny_downgrades():
    pol = [rp_stmt("Deny", ["s3:GetObject"], aws=["*"], wildcard=True,
                   condition={"StringNotEquals": {"aws:SourceVpce": "vpce-1"}})]
    assert _rp("s3:getobject", pol, ra=ACCT_A) == ep.CONDITIONED


def test_rbp_cross_account_no_grant_drops():
    # The bucket policy grants only a THIRD account -> the caller has no resource grant.
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=["arn:aws:iam::999999999999:root"])]
    assert _rp("s3:getobject", pol) == ep.DROP
    assert ep.resource_policy_drop_reason(
        "s3:getobject", ROLE_A, ACCT_A, ACCT_B, pol) == "resource_policy_no_grant"


def test_rbp_cross_account_allow_root_keeps():
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=[f"arn:aws:iam::{ACCT_A}:root"])]
    assert _rp("s3:getobject", pol) == ep.KEEP


def test_rbp_cross_account_allow_exact_arn_keeps():
    pol = [rp_stmt("Allow", ["s3:*"], aws=[ROLE_A])]
    assert _rp("s3:getobject", pol) == ep.KEEP


def test_rbp_cross_account_public_unconditional_keeps():
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=["*"], wildcard=True)]
    assert _rp("s3:getobject", pol) == ep.KEEP


def test_rbp_cross_account_org_condition_match_keeps_or_conditions():
    # A wildcard Allow gated by aws:PrincipalOrgID the caller satisfies: the grant
    # exists but is condition-gated -> CONDITIONED (honest; we weigh it as WARN).
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=["*"], wildcard=True,
                   condition={"StringEquals": {"aws:PrincipalOrgID": "o-abc"}})]
    assert _rp("s3:getobject", pol, org="o-abc") == ep.CONDITIONED


def test_rbp_cross_account_org_condition_mismatch_drops():
    # The caller's org provably does not satisfy the only Allow -> no grant -> DROP.
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=["*"], wildcard=True,
                   condition={"StringEquals": {"aws:PrincipalOrgID": "o-abc"}})]
    assert _rp("s3:getobject", pol, org="o-xyz") == ep.DROP


def test_rbp_cross_account_org_condition_unknown_org_conditions():
    # Org unknown -> cannot disprove the condition -> CONDITIONED, never DROP.
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=["*"], wildcard=True,
                   condition={"StringEquals": {"aws:PrincipalOrgID": "o-abc"}})]
    assert _rp("s3:getobject", pol, org=None) == ep.CONDITIONED


def test_rbp_cross_account_unconditional_deny_wins():
    pol = [rp_stmt("Allow", ["s3:*"], aws=[f"arn:aws:iam::{ACCT_A}:root"]),
           rp_stmt("Deny", ["s3:GetObject"], aws=[f"arn:aws:iam::{ACCT_A}:root"])]
    assert _rp("s3:getobject", pol) == ep.DROP


def test_rbp_cross_account_allow_with_conditioned_deny_downgrades():
    pol = [rp_stmt("Allow", ["s3:*"], aws=[f"arn:aws:iam::{ACCT_A}:root"]),
           rp_stmt("Deny", ["s3:GetObject"], aws=["*"], wildcard=True,
                   condition={"Bool": {"aws:SecureTransport": "false"}})]
    assert _rp("s3:getobject", pol) == ep.CONDITIONED


def test_rbp_principal_matches_variants():
    pm = ep.principal_matches
    exact = {"aws": [ROLE_A], "wildcard": False, "has_condition": False, "condition": None}
    root = {"aws": [f"arn:aws:iam::{ACCT_A}:root"], "wildcard": False,
            "has_condition": False, "condition": None}
    other = {"aws": ["arn:aws:iam::999999999999:root"], "wildcard": False,
             "has_condition": False, "condition": None}
    assert pm(exact, ROLE_A, ACCT_A) is True
    assert pm(root, ROLE_A, ACCT_A) is True
    assert pm(other, ROLE_A, ACCT_A) is False


def test_rbp_sns_and_lambda_are_governed():
    assert "sns" in ep.RBP_SUPPORTED_SERVICES
    assert "lambda" in ep.RBP_SUPPORTED_SERVICES
    pol = [rp_stmt("Allow", ["sns:Subscribe"], aws=["arn:aws:iam::999999999999:root"])]
    assert _rp("sns:subscribe", pol) == ep.DROP


# ── review R-10: negated condition operators are not equality ────────────────

def test_r10_condition_scope_value_ignores_negated_operators():
    assert ep._condition_scope_value(
        {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}) == ("org", "o-abc")
    assert ep._condition_scope_value(
        {"StringNotEquals": {"aws:PrincipalOrgID": "o-abc"}}) is None
    assert ep._condition_scope_value(
        {"ArnNotEquals": {"aws:PrincipalAccount": ACCT_A}}) is None


def test_r10_ifexists_is_not_a_scope():
    # With the key absent, ...IfExists evaluates TRUE: it restricts nobody it cannot see.
    assert ep._condition_scope(
        {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-abc"}}) is None


def test_r10_negated_allow_grants_the_callers_outside_the_named_org():
    # Allow * unless the caller is in o-other. A caller in o-mine IS granted; reading
    # the operator as equality excluded it and dropped a real cross-account read.
    cond = {"StringNotEquals": {"aws:PrincipalOrgID": "o-other"}}
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=["*"], wildcard=True, condition=cond)]
    assert _rp("s3:getobject", pol, org="o-mine") != ep.DROP
    assert _rp("s3:getobject", pol, org="o-other") == ep.DROP


def test_r10_data_perimeter_deny_reaches_the_caller_outside_the_org():
    # The canonical data perimeter: Allow the caller, Deny anyone not in o-mine.
    cond = {"StringNotEquals": {"aws:PrincipalOrgID": "o-mine"}}
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=[ROLE_A]),
           rp_stmt("Deny", ["s3:GetObject"], aws=["*"], wildcard=True, condition=cond)]
    # Outside the org the Deny covers the caller: never a clean KEEP.
    assert _rp("s3:getobject", pol, org="o-outside") != ep.KEEP
    # Inside the org the Deny does not apply, so the explicit Allow stands.
    assert _rp("s3:getobject", pol, org="o-mine") == ep.KEEP


def test_r10_a_value_list_means_any_of_them():
    cond = {"StringEquals": {"aws:PrincipalOrgID": ["o-a", "o-b"]}}
    pol = [rp_stmt("Allow", ["s3:GetObject"], aws=["*"], wildcard=True, condition=cond)]
    assert _rp("s3:getobject", pol, org="o-b") != ep.DROP   # was read as o-a only
    assert _rp("s3:getobject", pol, org="o-c") == ep.DROP


# ── R-87 (2026-11-09 review): a conditioned Deny beside an Allow downgrades ──────
# A Deny under a Condition we cannot evaluate offline may or may not apply to the
# caller. Beside an unconditional Allow it contributed nothing (KEEP), so a pivot the
# Condition may block was reported as proven. cnapp_access invariant 3: a condition
# downgrades and never drops; it does not vanish either.
_UNLESS_ADMIN = {"StringNotEquals": {"aws:PrincipalArn": "arn:aws:iam::1:role/Admin"}}


def test_r87_full_access_beside_a_conditioned_deny_scp_in_one_level_is_conditioned():
    level = [_full_access_scp(), [stmt("Deny", ["iam:PassRole"], condition=_UNLESS_ADMIN)]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, [level]) == ep.CONDITIONED
    assert ep.drop_reason("iam:passrole", ALLOW_PASSROLE, None, [level]) is None


def test_r87_an_allow_and_a_conditioned_deny_in_one_scp_is_conditioned():
    scp = [[[stmt("Allow", ["*"]), stmt("Deny", ["iam:PassRole"], condition=_UNLESS_ADMIN)]]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, scp) == ep.CONDITIONED


def test_r87_a_boundary_allow_beside_a_conditioned_deny_is_conditioned():
    boundary = [stmt("Allow", ["*"]), stmt("Deny", ["iam:PassRole"], condition=_UNLESS_ADMIN)]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.CONDITIONED


def test_r87_an_identity_conditioned_deny_downgrades_and_never_drops():
    ident = ALLOW_PASSROLE + [stmt("Deny", ["iam:PassRole"], condition=_UNLESS_ADMIN)]
    assert ep.pivot_effective("iam:passrole", ident, None, None) == ep.CONDITIONED
    assert ep.drop_reason("iam:passrole", ident, None, None) is None


def test_r87_a_conditioned_deny_of_another_action_changes_nothing():
    other = stmt("Deny", ["s3:*"], condition=_UNLESS_ADMIN)
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE + [other]) == ep.KEEP
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE,
                              [stmt("Allow", ["*"]), other], None) == ep.KEEP
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None,
                              [[_full_access_scp(), [other]]]) == ep.KEEP


def test_r87_an_unconditional_deny_still_wins_over_a_conditioned_one():
    level = [_full_access_scp(), [stmt("Deny", ["iam:PassRole"], condition=_UNLESS_ADMIN)],
             [stmt("Deny", ["iam:PassRole"])]]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, None, [level]) == ep.DROP
    # and a ceiling holding only a conditioned Deny still grants nothing (adversarial rank 6)
    boundary = [stmt("Deny", ["iam:PassRole"], condition=_UNLESS_ADMIN)]
    assert ep.pivot_effective("iam:passrole", ALLOW_PASSROLE, boundary, None) == ep.DROP
