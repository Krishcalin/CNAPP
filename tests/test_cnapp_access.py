"""F9 of docs/MULTICLOUD_ROADMAP.md — cnapp_access, the provider-neutral effective-
permission decision, and the AWS pivot chain rebuilt on it.

Three things are pinned:
  * the conformance kit (``INVARIANT_CASES``): what every cloud's chain must obey;
  * the AWS MAPPING — native statements -> layer outcomes — where a cloud-specific bug
    would actually live;
  * a differential test: ``aws_effperm.pivot_effective`` / ``drop_reason`` agree with the
    pre-F9 implementation (kept below, verbatim) on randomised chains.
"""
import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_effperm as E
from engine import cnapp_access as A


# ── the conformance kit ───────────────────────────────────────────────────────
@pytest.mark.parametrize("name,layers,expected", A.INVARIANT_CASES,
                         ids=[c[0] for c in A.INVARIANT_CASES])
def test_invariant(name, layers, expected):
    assert A.decide(layers).verdict == expected


def test_the_verdict_says_what_it_could_not_read():
    v = A.decide([A.Layer("grant", A.GRANT, A.ALLOWS),
                  A.Layer("pab", A.CEILING, A.UNREADABLE),
                  A.Layer("deny", A.SUBTRACTIVE, A.DENIES_COND)])
    assert v.verdict == A.CONDITIONED and v.reason is None
    assert v.layers_unreadable == ("pab",) and v.conditioned_by == ("deny",)
    assert v.layers_evaluated == ("grant", "deny")


def test_the_first_provable_denial_is_the_one_reported():
    v = A.decide([A.Layer("boundary", A.CEILING, A.NO_GRANT, "boundary_implicit_deny"),
                  A.Layer("scp[0]", A.CEILING, A.DENIES, "scp_explicit_deny")])
    assert (v.verdict, v.reason) == (A.DROP, "boundary_implicit_deny")


@pytest.mark.parametrize("role,outcome", [
    (A.SUBTRACTIVE, A.ALLOWS), (A.SUBTRACTIVE, A.NO_GRANT),
    (A.CEILING, A.DENIES_COND), (A.GRANT, A.DENIES_COND), ("other", A.ALLOWS),
])
def test_an_ambiguous_layer_cannot_be_constructed(role, outcome):
    with pytest.raises(ValueError):
        A.Layer("x", role, outcome)


# ── the AWS mapping (native policy -> layer outcome) ─────────────────────────
def _st(effect, actions, cond=False):
    return {"effect": effect, "actions": set(actions),
            "condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}} if cond else None}


@pytest.mark.parametrize("boundary,outcome,reason", [
    ([_st("Allow", ["iam:*"])], A.ALLOWS, "boundary_implicit_deny"),
    ([_st("Allow", ["iam:*"], cond=True)], A.ALLOWS_COND, "boundary_implicit_deny"),
    ([_st("Allow", ["s3:*"])], A.NO_GRANT, "boundary_implicit_deny"),
    ([_st("Deny", ["iam:passrole"])], A.DENIES, "boundary_explicit_deny"),
    # a boundary holding only a conditioned deny grants nothing: NO_GRANT, never a
    # conditioned deny — that is what made it DROP before F9, and still does
    ([_st("Deny", ["iam:passrole"], cond=True)], A.NO_GRANT, "boundary_implicit_deny"),
])
def test_the_aws_boundary_maps_to_a_ceiling_layer(boundary, outcome, reason):
    layers = E.pivot_layers("iam:PassRole", [], boundary)
    (b,) = [l for l in layers if l.name == "boundary"]
    assert (b.role, b.outcome, b.reason) == (A.CEILING, outcome, reason)


def test_an_aws_identity_layer_is_subtractive_and_ignores_a_conditioned_deny():
    """Pre-F9 behaviour, kept: only an UNCONDITIONAL identity Deny prunes a pivot."""
    (ident,) = E.pivot_layers("iam:PassRole", [_st("Deny", ["iam:passrole"])])
    assert (ident.role, ident.outcome) == (A.SUBTRACTIVE, A.DENIES)
    (ident,) = E.pivot_layers("iam:PassRole", [_st("Deny", ["iam:passrole"], cond=True)])
    assert ident.outcome == A.NOT_APPLICABLE


def test_absent_ceilings_add_no_layers_so_the_chain_fails_open():
    assert [l.name for l in E.pivot_layers("iam:PassRole", [], None, None)] == ["identity"]
    assert [l.name for l in E.pivot_layers("iam:PassRole", [], None, [])] == ["identity"]


# ── differential: the pre-F9 implementation, verbatim ────────────────────────
def _legacy_pivot_effective(action, identity_stmts, boundary=None, scp_levels=None):
    conditioned = False
    if E.eval_scope(action, identity_stmts) == E.EXPLICIT_DENY:
        return E.DROP
    if boundary is not None:
        b = E.eval_scope(action, boundary)
        if b in (E.EXPLICIT_DENY, E.IMPLICIT_DENY, E.EXPLICIT_DENY_COND):
            return E.DROP
        if b == E.ALLOWED_COND:
            conditioned = True
    if scp_levels:
        for level in scp_levels:
            s = E.eval_scp_level(action, level)
            if s in (E.EXPLICIT_DENY, E.IMPLICIT_DENY):
                return E.DROP
            if s == E.ALLOWED_COND:
                conditioned = True
    return E.CONDITIONED if conditioned else E.KEEP


def _legacy_drop_reason(action, identity_stmts, boundary=None, scp_levels=None):
    if E.eval_scope(action, identity_stmts) == E.EXPLICIT_DENY:
        return "explicit_deny"
    if boundary is not None:
        b = E.eval_scope(action, boundary)
        if b == E.EXPLICIT_DENY:
            return "boundary_explicit_deny"
        if b in (E.IMPLICIT_DENY, E.EXPLICIT_DENY_COND):
            return "boundary_implicit_deny"
    if scp_levels:
        for level in scp_levels:
            s = E.eval_scp_level(action, level)
            if s == E.EXPLICIT_DENY:
                return "scp_explicit_deny"
            if s == E.IMPLICIT_DENY:
                return "scp_no_allow"
    return None


_PATTERNS = ("iam:passrole", "iam:*", "*", "sts:assumerole", "s3:*", "iam:pass*", "ec2:*")


def _rand_stmts(rng, n_max=3):
    out = []
    for _ in range(rng.randint(0, n_max)):
        st = {"effect": rng.choice(["Allow", "Allow", "Deny"]),
              "condition": {"StringEquals": {"aws:x": "y"}} if rng.random() < .3 else None}
        if rng.random() < .2:
            st["not_actions"] = set(rng.sample(_PATTERNS, rng.randint(1, 2)))
            st["actions"] = set()
        else:
            st["actions"] = set(rng.sample(_PATTERNS, rng.randint(1, 3)))
        out.append(st)
    return out


@pytest.mark.parametrize("seed", range(400))
def test_the_rebuilt_pivot_chain_matches_the_pre_f9_solver(seed):
    rng = random.Random(seed)
    action = rng.choice(["iam:PassRole", "sts:AssumeRole", "iam:CreateAccessKey"])
    ident = _rand_stmts(rng)
    boundary = None if rng.random() < .4 else _rand_stmts(rng)
    scp = rng.choice([None, [], [[_rand_stmts(rng) for _ in range(rng.randint(1, 2))]
                                 for _ in range(rng.randint(1, 3))]])
    assert E.pivot_effective(action, ident, boundary, scp) == \
        _legacy_pivot_effective(action, ident, boundary, scp)
    assert E.drop_reason(action, ident, boundary, scp) == \
        _legacy_drop_reason(action, ident, boundary, scp)


def test_the_randomised_chains_reach_every_verdict_and_reason():
    """Non-vacuity: the 400 seeds above exercise every verdict and every drop reason."""
    verdicts, reasons = set(), set()
    for seed in range(400):
        rng = random.Random(seed)
        action = rng.choice(["iam:PassRole", "sts:AssumeRole", "iam:CreateAccessKey"])
        ident = _rand_stmts(rng)
        boundary = None if rng.random() < .4 else _rand_stmts(rng)
        scp = rng.choice([None, [], [[_rand_stmts(rng) for _ in range(rng.randint(1, 2))]
                                     for _ in range(rng.randint(1, 3))]])
        verdicts.add(E.pivot_effective(action, ident, boundary, scp))
        reasons.add(E.drop_reason(action, ident, boundary, scp))
    assert verdicts == {E.KEEP, E.CONDITIONED, E.DROP}
    assert reasons >= {None, "explicit_deny", "boundary_explicit_deny",
                       "boundary_implicit_deny", "scp_explicit_deny", "scp_no_allow"}
