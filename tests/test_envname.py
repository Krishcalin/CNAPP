"""The product's settings are read under both of its names.

The rename from OverWatch to MonitorCloud must not cost an existing install its first
administrator, its evidence signing key or its MCP gate. `engine/cnapp_envname.py` holds
the rule; these tests pin the rule and each place that relies on it.
"""
from __future__ import annotations

import pytest

from engine import cnapp_envname as E


# ── the rule ────────────────────────────────────────────────────────────────
def test_the_new_name_is_read():
    assert E.read("X", env={"MONITORCLOUD_X": "new"}) == "new"


def test_the_old_name_is_still_read():
    assert E.read("X", env={"OVERWATCH_X": "old"}) == "old"


def test_the_new_name_wins_when_both_are_set():
    assert E.read("X", env={"MONITORCLOUD_X": "new", "OVERWATCH_X": "old"}) == "new"


def test_an_empty_new_name_does_not_mask_the_old_one():
    """A compose file passes `${VAR:-}` for an unset variable: empty is "not set"."""
    assert E.read("X", env={"MONITORCLOUD_X": "", "OVERWATCH_X": "old"}) == "old"


def test_neither_name_gives_the_default():
    assert E.read("X", env={}) is None
    assert E.read("X", "d", env={}) == "d"
    assert E.read("X", "d", env={"MONITORCLOUD_X": "", "OVERWATCH_X": ""}) == "d"


def test_a_different_setting_is_not_read():
    assert E.read("X", env={"MONITORCLOUD_XY": "1", "OVERWATCH_Y": "1", "X": "1"}) is None


def test_the_process_environment_is_the_default(monkeypatch):
    monkeypatch.delenv("MONITORCLOUD_ENVNAME_PROBE", raising=False)
    monkeypatch.setenv("OVERWATCH_ENVNAME_PROBE", "old")
    assert E.read("ENVNAME_PROBE") == "old"
    monkeypatch.setenv("MONITORCLOUD_ENVNAME_PROBE", "new")
    assert E.read("ENVNAME_PROBE") == "new"


def test_the_names_are_spelled_as_documented():
    assert E.names("BOOTSTRAP_USER") == ("MONITORCLOUD_BOOTSTRAP_USER",
                                         "OVERWATCH_BOOTSTRAP_USER")
    assert E.current("A") == "MONITORCLOUD_A" and E.legacy("A") == "OVERWATCH_A"


# ── the first administrator ─────────────────────────────────────────────────
GOOD = "correct-horse-battery"


def _user_store(tmp_path):
    from hub import cnapp_authn
    from store import cnapp_backend
    be = cnapp_backend.backend_for("sqlite:///%s" % (tmp_path / "t.db").as_posix())
    return cnapp_authn, cnapp_authn.UserStore(be)


@pytest.mark.parametrize("prefix", ["MONITORCLOUD_", "OVERWATCH_"])
def test_the_first_administrator_is_made_under_either_name(prefix, tmp_path):
    authn, store = _user_store(tmp_path)
    made = authn.bootstrap_admin(store, env={prefix + "BOOTSTRAP_USER": "Admin",
                                             prefix + "BOOTSTRAP_PASSWORD": GOOD})
    assert made == "admin"


def test_the_new_bootstrap_names_win_over_the_old(tmp_path):
    authn, store = _user_store(tmp_path)
    made = authn.bootstrap_admin(store, env={
        "MONITORCLOUD_BOOTSTRAP_USER": "newroot", "MONITORCLOUD_BOOTSTRAP_PASSWORD": GOOD,
        "OVERWATCH_BOOTSTRAP_USER": "oldroot", "OVERWATCH_BOOTSTRAP_PASSWORD": GOOD})
    assert made == "newroot"


def test_no_bootstrap_setting_makes_no_administrator(tmp_path):
    authn, store = _user_store(tmp_path)
    assert authn.bootstrap_admin(store, env={}) is None


# ── the MCP gate stays closed unless one of the names opens it ──────────────
def test_the_mcp_gate_opens_under_either_name_and_only_on_1():
    from hub import cnapp_mcp as M
    assert M.gate({}) == (False, False)
    assert M.gate({"MONITORCLOUD_MCP_ACK_CLIENT_EGRESS": "1"}) == (True, False)
    assert M.gate({"OVERWATCH_MCP_ACK_CLIENT_EGRESS": "1"}) == (True, False)
    assert M.gate({"OVERWATCH_MCP_ACK_CLIENT_EGRESS": "1",
                   "OVERWATCH_MCP_SERVE_IDENTIFIERS": "1"}) == (True, True)
    assert M.gate({"OVERWATCH_MCP_ACK_CLIENT_EGRESS": "true"})[0] is False


def test_a_new_name_that_says_no_is_not_overridden_by_an_old_yes():
    """The new name, once set, is the decision. An old `1` left in a manifest must not
    reopen a gate the operator has closed under the current name."""
    from hub import cnapp_mcp as M
    assert M.gate({"MONITORCLOUD_MCP_ACK_CLIENT_EGRESS": "0",
                   "OVERWATCH_MCP_ACK_CLIENT_EGRESS": "1"})[0] is False
    assert M.gate({"MONITORCLOUD_MCP_SERVE_IDENTIFIERS": "0",
                   "MONITORCLOUD_MCP_ACK_CLIENT_EGRESS": "1",
                   "OVERWATCH_MCP_SERVE_IDENTIFIERS": "1"}) == (True, False)


def test_the_mcp_messages_name_the_current_setting():
    from hub import cnapp_mcp as M
    assert M.ACK_ENV == "MONITORCLOUD_MCP_ACK_CLIENT_EGRESS"
    assert M.ACK_ENV in M.REFUSAL and M.IDENTIFIERS_ENV in M.REFUSAL
    assert "OVERWATCH_" not in M.REFUSAL


def test_the_mcp_report_path_is_read_under_either_name(monkeypatch):
    from hub import cnapp_mcp as M
    monkeypatch.delenv("MONITORCLOUD_MCP_REPORT", raising=False)
    monkeypatch.setenv("OVERWATCH_MCP_REPORT", "old.json")
    assert M.build_parser().parse_args([]).report == "old.json"
    monkeypatch.setenv("MONITORCLOUD_MCP_REPORT", "new.json")
    assert M.build_parser().parse_args([]).report == "new.json"


# ── the scanner's AMI naming convention ─────────────────────────────────────
@pytest.mark.parametrize("prefix", ["MONITORCLOUD_", "OVERWATCH_"])
def test_the_ami_name_pattern_is_read_under_either_name(monkeypatch, prefix):
    from engine.aws_live_scanner import AWSLiveScanner
    for p in ("MONITORCLOUD_", "OVERWATCH_"):
        monkeypatch.delenv(p + "AMI_NAME_PATTERN", raising=False)
    monkeypatch.setenv(prefix + "AMI_NAME_PATTERN", "^golden-")
    assert AWSLiveScanner(region="us-east-1").ami_name_pattern == "^golden-"


def test_no_ami_name_pattern_is_none_not_an_empty_pattern(monkeypatch):
    """None is what makes AMI-04 report NOT EVALUATED rather than judge every image
    against an empty pattern."""
    from engine.aws_live_scanner import AWSLiveScanner
    for p in ("MONITORCLOUD_", "OVERWATCH_"):
        monkeypatch.delenv(p + "AMI_NAME_PATTERN", raising=False)
    assert AWSLiveScanner(region="us-east-1").ami_name_pattern is None
