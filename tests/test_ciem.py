"""Unit tests for aws_ciem — effective-permissions CIEM + right-sizing.

Built on hand-made statement lists (same shape aws_live_scanner._policy_to_statements
produces), so the whole module is exercised without boto3 or a live scan. The load-
bearing cases: the fail-open inheritance from aws_effperm (no ceiling => grants are
effective), that a boundary/SCP that caps a service removes it from the effective set,
that admin/privesc/wildcard are detected, that "unused" is only claimed when usage is
supplied, and that the right-sized policy never re-emits a wildcard.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ciem


def stmt(effect, actions=None, not_actions=None, resources=None, condition=None):
    return {
        "effect": effect,
        "actions": set(a.lower() for a in (actions or [])),
        "not_actions": set(a.lower() for a in (not_actions or [])),
        "resources": set(r.lower() for r in (resources or ["*"])),
        "not_resources": set(),
        "condition": condition,
    }


def principal(name, stmts, boundary=None, scp_levels=None, used=None, kind="IAMRole"):
    return {
        "arn": f"arn:aws:iam::123456789012:role/{name}",
        "name": name, "kind": kind, "account": "123456789012",
        "identity_stmts": stmts, "boundary": boundary,
        "scp_levels": scp_levels, "used_services": used,
    }


# ── admin detection ──────────────────────────────────────────────────────────
def test_star_grant_is_effective_admin():
    r = aws_ciem.summarize_principal(principal("admin", [stmt("Allow", ["*"])]))
    assert r["admin"] is True
    assert r["risk_score"] >= 60
    assert any(f["id"] == "CIEM-ADMIN" for f in r["over_privilege"])
    assert "*" in r["granted_services"]


def test_specific_grant_is_not_admin():
    r = aws_ciem.summarize_principal(principal("reader", [stmt("Allow", ["s3:GetObject"])]))
    assert r["admin"] is False
    assert r["granted_services"] == ["s3"]
    assert r["effective_services"] == ["s3"]


# ── fail-open: no ceiling => identity grants are effective ───────────────────
def test_fail_open_without_ceiling():
    r = aws_ciem.summarize_principal(
        principal("x", [stmt("Allow", ["s3:GetObject", "dynamodb:GetItem"])]))
    assert set(r["effective_services"]) == {"dynamodb", "s3"}


# ── boundary that caps a service removes it from the effective set ───────────
def test_boundary_caps_a_service_out():
    # identity grants s3 + ec2; boundary only allows s3 -> ec2 is not effective
    r = aws_ciem.summarize_principal(principal(
        "capped",
        [stmt("Allow", ["s3:GetObject", "ec2:RunInstances"])],
        boundary=[stmt("Allow", ["s3:*"])],
    ))
    assert "s3" in r["effective_services"]
    assert "ec2" not in r["effective_services"]


def test_boundary_narrower_than_wildcard_still_leaves_residual():
    # identity grants s3:* ; boundary only allows s3:GetObject -> s3 still effective
    r = aws_ciem.summarize_principal(principal(
        "wild",
        [stmt("Allow", ["s3:*"])],
        boundary=[stmt("Allow", ["s3:GetObject"])],
    ))
    assert "s3" in r["effective_services"]


# ── SCP explicit deny removes a service ──────────────────────────────────────
def test_scp_deny_removes_service():
    scp = [[[stmt("Allow", ["*"]), stmt("Deny", ["s3:*"])]]]  # one level, two SCPs
    r = aws_ciem.summarize_principal(principal(
        "s", [stmt("Allow", ["s3:GetObject", "ec2:RunInstances"])], scp_levels=scp))
    assert "s3" not in r["effective_services"]
    assert "ec2" in r["effective_services"]


# ── privesc detection + conditioned downgrade ────────────────────────────────
def test_privesc_detected():
    r = aws_ciem.summarize_principal(principal("p", [stmt("Allow", ["iam:PassRole"])]))
    assert r["privesc"] is True
    assert r["privesc_conditioned"] is False
    assert any(f["id"] == "CIEM-PRIVESC" for f in r["over_privilege"])


def test_privesc_conditioned_when_only_under_condition():
    r = aws_ciem.summarize_principal(principal(
        "pc",
        [stmt("Allow", ["iam:PassRole"], condition={"StringEquals": {"x": "y"}})]))
    assert r["privesc"] is True
    assert r["privesc_conditioned"] is True


def test_explicit_deny_kills_privesc():
    r = aws_ciem.summarize_principal(principal(
        "pd", [stmt("Allow", ["iam:PassRole"]), stmt("Deny", ["iam:PassRole"])]))
    assert r["privesc"] is False


# ── wildcard services ────────────────────────────────────────────────────────
def test_wildcard_services_flagged():
    r = aws_ciem.summarize_principal(principal(
        "w", [stmt("Allow", ["s3:*", "ec2:*", "logs:CreateLogGroup"])]))
    assert set(r["wildcard_services"]) == {"ec2", "s3"}
    assert any(f["id"] == "CIEM-WILDCARD" for f in r["over_privilege"])


def test_admin_suppresses_wildcard_finding():
    # a bare "*" is admin; we report ADMIN, not a redundant WILDCARD finding
    r = aws_ciem.summarize_principal(principal("a", [stmt("Allow", ["*"])]))
    ids = {f["id"] for f in r["over_privilege"]}
    assert "CIEM-ADMIN" in ids
    assert "CIEM-WILDCARD" not in ids


# ── unused only when usage supplied ──────────────────────────────────────────
def test_unused_none_when_usage_unknown():
    r = aws_ciem.summarize_principal(principal(
        "u", [stmt("Allow", ["s3:GetObject", "ec2:RunInstances"])]))
    assert r["unused_services"] is None
    assert not any(f["id"] == "CIEM-UNUSED" for f in r["over_privilege"])
    assert r["rightsize"]["basis"] == "de-wildcard"


def test_unused_computed_from_usage():
    r = aws_ciem.summarize_principal(principal(
        "u2",
        [stmt("Allow", ["s3:GetObject", "ec2:RunInstances", "sts:AssumeRole"])],
        used=["s3", "sts"],
    ))
    assert r["unused_services"] == ["ec2"]
    assert any(f["id"] == "CIEM-UNUSED" for f in r["over_privilege"])
    assert r["rightsize"]["basis"] == "usage"
    assert "ec2" in r["rightsize"]["removable_services"]
    assert "ec2" not in r["rightsize"]["keep_services"]
    assert r["rightsize"]["reduction_pct"] > 0


# ── right-sizing never re-emits a wildcard ───────────────────────────────────
def test_rightsize_policy_has_no_wildcard_action():
    r = aws_ciem.summarize_principal(principal("w", [stmt("Allow", ["s3:*", "ec2:*"])]))
    actions = [a for s in r["rightsize"]["policy"]["Statement"] for a in s.get("Action", [])]
    assert actions, "expected at least one scoped statement"
    assert all(not a.endswith(":*") and a != "*" for a in actions)
    assert r["rightsize"]["policy"]["Version"] == "2012-10-17"


def test_rightsize_de_wildcard_basis_removes_wildcard_services():
    r = aws_ciem.summarize_principal(principal("w", [stmt("Allow", ["s3:*", "ec2:*"])]))
    assert set(r["rightsize"]["removable_services"]) == {"ec2", "s3"}
    assert r["rightsize"]["reduction_pct"] == 100


# ── reach ────────────────────────────────────────────────────────────────────
def test_reach_lists_surviving_sensitive_actions():
    r = aws_ciem.summarize_principal(principal(
        "r", [stmt("Allow", ["s3:GetObject", "kms:Decrypt"])]))
    assert "s3:GetObject" in r["reach"]
    assert "kms:Decrypt" in r["reach"]
    assert "ec2:RunInstances" not in r["reach"]


# ── estate roll-up ───────────────────────────────────────────────────────────
def test_summarize_sorts_and_counts():
    ps = [
        principal("low", [stmt("Allow", ["s3:GetObject"])]),
        principal("admin", [stmt("Allow", ["*"])]),
        principal("priv", [stmt("Allow", ["iam:PassRole"])]),
    ]
    out = aws_ciem.summarize(ps)
    assert out["counts"]["principals"] == 3
    assert out["counts"]["admin"] == 1
    assert out["counts"]["privesc"] >= 1  # admin principal also matches privesc probes
    # worst first
    assert out["principals"][0]["name"] == "admin"
    assert out["principals"][0]["risk_score"] >= out["principals"][-1]["risk_score"]


def test_empty_input_is_safe():
    out = aws_ciem.summarize([])
    assert out == {"principals": [], "basis": "statements", "counts": {
        "principals": 0, "admin": 0, "privesc": 0, "wildcard": 0, "with_unused": 0}}


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
