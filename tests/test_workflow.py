"""The finding workflow's pure core (hub/cnapp_workflow.py, parity plan P0.5).

What it pins: the closure / exception refusal on status names and labels, the match
predicate, action and rule validation, and plan(): priority order, stop_on_match, the
"one rule wins a single-valued field per run" rule, noop / done / superseded, the
snapshot semantics that stop a label -> match -> label loop, and snooze bounds.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_workflow as W                                        # noqa: E402

NOW = 1_800_000_000
DAY = 86400
STATUSES = {"fs-tri": "Triaged", "fs-rem": "In remediation"}
CONNECTORS = {"conn-jira": "jira", "conn-slack": "slack"}
LIVE_CONNECTORS = {"conn-jira": ("jira", True), "conn-slack": ("slack", True)}


def _rule(rid="wf-1", *, match=None, actions=None, priority=100, **kw):
    body = {"name": kw.pop("name", rid), "priority": priority,
            "match": {"severities": ["CRITICAL"]} if match is None else match,
            "actions": actions if actions is not None else [{"type": "assign", "assignee": "alice@acme.example"}], **kw}
    return W.validate_rule(body, statuses=STATUSES, connectors=CONNECTORS, now_epoch=NOW,
                           rule_id=rid)


def _view(check_id="S3-01", severity="CRITICAL", **kw):
    entry = {"check_id": check_id, "section": kw.pop("section", "S3"), "severity": severity,
             "status": kw.pop("status", "FAIL"),
             "compliance": kw.pop("compliance", {"CIS": "2.1.4", "NIST 800-53": "AC-3"})}
    return W.finding_view(entry, kw.pop("account", "111111111111"),
                          on_attack_path=kw.pop("on_path", False),
                          annotation=kw.pop("annotation", None), apps=kw.pop("apps", ()),
                          owners=kw.pop("owners", ()))


def _plan(rules, views, done=(), now=NOW, statuses=STATUSES, connectors=LIVE_CONNECTORS,
          delivered=lambda c, a, k: False):
    done = set(done)
    return W.plan(rules, views, is_done=lambda r, k, a, c: (r, k, a, c) in done,
                  now_epoch=now, statuses=statuses, connectors=connectors, delivered=delivered)


# ── the closure / exception refusal ─────────────────────────────────────────────
@pytest.mark.parametrize("name", [
    "Resolved", "RESOLVED", "closed", "Fixed", "remediated", "Done", "verified", "Mitigated",
    "fixed - pending verification", "not fixed", "Closed (duplicate)", "auto-closed",
    "Risk accepted", "accepted risk", "Waived", "won't fix", "Wont-Fix", "False positive",
    "false_positive", "not applicable", "N/A", "by design", "exception granted",
    "suppressed", "snoozed", "muted", "compliant",
    "open", "New", "reopened", "PASS", "fail",
])
def test_a_name_that_claims_closure_or_an_exception_is_refused(name):
    assert W.closure_problem(name) is not None
    with pytest.raises(W.WorkflowError):
        W.check_status_name(name)


@pytest.mark.parametrize("name", [
    "Triaged", "in remediation", "risk accepted pending approval", "awaiting rescan",
    "ready for retest", "unresolved", "waiver requested", "suspected false positive",
    "exception proposed", "needs owner", "in progress", "blocked by vendor", "New - untriaged",
])
def test_an_honest_status_is_accepted(name):
    assert W.closure_problem(name) is None
    assert W.check_status_name(name) == " ".join(name.split())


def test_a_homoglyph_cannot_smuggle_a_closure_word_past_the_check():
    with pytest.raises(W.WorkflowError, match="ASCII"):
        W.check_status_name("rеsolved")              # Cyrillic e
    with pytest.raises(W.WorkflowError):
        W.check_status_name("Res​olved")             # zero-width space


def test_the_refusal_says_what_to_do_instead():
    msg = W.closure_problem("Resolved")
    assert "rescan" in msg and "awaiting rescan" in msg
    msg = W.closure_problem("Risk accepted")
    assert "waiver" in msg and "pending approval" in msg


@pytest.mark.parametrize("label", ["fixed", "false-positive", "wont-fix", "resolved", "open"])
def test_a_label_is_held_to_the_same_rule(label):
    with pytest.raises(W.WorkflowError):
        W.check_label(label)


def test_labels_are_normalised_and_shaped():
    assert W.check_label("  PCI ") == "pci"
    assert W.check_label("team:payments") == "team:payments"
    for bad in ("", "-x", "a b", "x" * 49, "naïve"):
        with pytest.raises(W.WorkflowError):
            W.check_label(bad)


# ── the match predicate ───────────────────────────────────────────────────────
def test_a_rule_must_say_what_it_matches():
    with pytest.raises(W.WorkflowError, match="must say what it matches"):
        _rule(match={})
    with pytest.raises(W.WorkflowError, match="must say what it matches"):
        _rule(match={"not_check_globs": ["IAM-*"], "statuses": ["FAIL"]})


def test_unknown_match_fields_and_mixed_severity_forms_are_refused():
    with pytest.raises(W.WorkflowError, match="unknown match field"):
        _rule(match={"severity": ["HIGH"]})
    with pytest.raises(W.WorkflowError, match="not both"):
        _rule(match={"severities": ["HIGH"], "min_severity": "LOW"})


def test_a_custom_status_from_another_vocabulary_is_refused_in_a_match():
    with pytest.raises(W.WorkflowError, match="not defined in this workspace"):
        _rule(match={"custom_statuses": ["fs-other-workspace"]})


@pytest.mark.parametrize("match, view, expect", [
    ({"check_globs": ["S3-*"]}, {}, True),
    ({"check_globs": ["EC2-*"]}, {}, False),
    ({"check_globs": ["S3-0?"], "not_check_globs": ["S3-01"]}, {}, False),
    ({"min_severity": "HIGH"}, {"severity": "MEDIUM"}, False),
    ({"min_severity": "HIGH"}, {"severity": "CRITICAL"}, True),
    ({"severities": ["LOW"]}, {"severity": "CRITICAL"}, False),
    ({"sections": ["S3"]}, {}, True),
    ({"account_globs": ["2222*"]}, {}, False),
    ({"account_globs": ["1111*"]}, {}, True),
    ({"on_attack_path": True}, {"on_path": False}, False),
    ({"on_attack_path": False}, {"on_path": False}, True),
    ({"frameworks": ["PCI-DSS"]}, {}, False),
    ({"frameworks": ["CIS"]}, {}, True),
    ({"controls": ["2.1.*"]}, {}, True),
    ({"controls": ["AC-6"]}, {}, False),
    ({"applications": ["payments"]}, {"apps": ["payments"]}, True),
    ({"applications": ["payments"]}, {"apps": []}, False),
    ({"owners": ["team-pay"]}, {"owners": ["team-pay"]}, True),
    ({"labels_any": ["pci"]}, {"annotation": {"labels": ["pci"]}}, True),
    ({"labels_any": ["pci"]}, {}, False),
    ({"severities": ["CRITICAL"], "labels_none": ["pci"]}, {"annotation": {"labels": ["pci"]}}, False),
    ({"custom_statuses": ["fs-tri"]}, {"annotation": {"status_id": "fs-tri"}}, True),
    ({"unassigned": True}, {"annotation": {"assignee": "bob"}}, False),
    ({"unassigned": True}, {}, True),
    ({"severities": ["CRITICAL"], "statuses": ["WARN"]}, {}, False),
    ({"severities": ["CRITICAL"]}, {"status": "PASS"}, False),
])
def test_matches(match, view, expect):
    m = W.validate_match(match, statuses=STATUSES)
    assert W.matches(m, _view(**view)) is expect


def test_glob_is_whole_string_and_literal_outside_wildcards():
    assert W.glob_match("S3-*", "S3-01")
    assert not W.glob_match("S3", "S3-01")
    assert not W.glob_match("S3.01", "S3-01")      # '.' is literal, not "any character"
    assert W.glob_match("S3?01", "S3-01")
    with pytest.raises(W.WorkflowError):
        _rule(match={"check_globs": ["S3-[0-9]"]})


# ── actions and rules ──────────────────────────────────────────────────────────
def test_a_ticket_needs_a_ticketing_connector_of_this_workspace():
    with pytest.raises(W.WorkflowError, match="names a connector of this workspace"):
        _rule(actions=[{"type": "ticket", "connector_id": "conn-of-another-workspace"}])
    with pytest.raises(W.WorkflowError, match="does not file tickets"):
        _rule(actions=[{"type": "ticket", "connector_id": "conn-slack"}])
    r = _rule(actions=[{"type": "notify", "connector_id": "conn-slack"},
                       {"type": "ticket", "connector_id": "conn-jira"}])
    assert [a["type"] for a in r["actions"]] == ["notify", "ticket"]


def test_set_status_needs_a_status_of_this_workspace():
    with pytest.raises(W.WorkflowError, match="defined in this workspace"):
        _rule(actions=[{"type": "set_status", "status_id": "fs-nope"}])


def test_one_action_of_a_kind_per_rule():
    with pytest.raises(W.WorkflowError, match="one assign action"):
        _rule(actions=[{"type": "assign", "assignee": "a"}, {"type": "assign", "assignee": "b"}])
    with pytest.raises(W.WorkflowError, match="per connector"):
        _rule(actions=[{"type": "notify", "connector_id": "conn-slack"}] * 2)


@pytest.mark.parametrize("snooze, ok", [
    ({"days": 1}, True), ({"days": 90}, True), ({"days": 91}, False), ({"days": 0}, False),
    ({"days": True}, False), ({"until": NOW + 10 * DAY}, True), ({"until": NOW - 1}, False),
    ({"until": NOW + 91 * DAY}, False), ({"until": "2027-02-01"}, True),
    ({"until": "not-a-date"}, False), ({"days": 3, "until": NOW + DAY}, False), ({}, False),
])
def test_a_snooze_is_bounded_and_in_the_future(snooze, ok):
    act = {"type": "snooze", **snooze}
    if ok:
        assert _rule(actions=[act])["actions"][0]["type"] == "snooze"
    else:
        with pytest.raises(W.WorkflowError):
            _rule(actions=[act])


def test_a_label_action_cannot_add_a_closure_label_or_contradict_itself():
    with pytest.raises(W.WorkflowError):
        _rule(actions=[{"type": "label", "add": ["resolved"]}])
    with pytest.raises(W.WorkflowError, match="same label"):
        _rule(actions=[{"type": "label", "add": ["pci"], "remove": ["pci"]}])


def test_action_key_follows_what_the_action_does_not_where_it_sits():
    a = {"type": "assign", "assignee": "alice"}
    assert W.action_key(a) == W.action_key(dict(reversed(list(a.items()))))
    assert W.action_key(a) != W.action_key({"type": "assign", "assignee": "bob"})


# ── plan ──────────────────────────────────────────────────────────────────────
def test_the_highest_priority_rule_wins_a_single_valued_field_in_a_run():
    hi = _rule("wf-hi", priority=10, actions=[{"type": "assign", "assignee": "alice"}])
    lo = _rule("wf-lo", priority=50, actions=[{"type": "assign", "assignee": "bob"}])
    out = _plan([lo, hi], [_view()])
    assert [(p.rule_id, p.outcome) for p in out] == [("wf-hi", "apply"), ("wf-lo", "superseded")]
    assert out[0].effect == {"assignee": "alice"}


def test_stop_on_match_ends_the_finding_s_evaluation():
    first = _rule("wf-a", priority=1, stop_on_match=True,
                  actions=[{"type": "label", "add": ["pci"]}])
    second = _rule("wf-b", priority=2, actions=[{"type": "label", "add": ["sox"]}])
    out = _plan([first, second], [_view()])
    assert [p.rule_id for p in out] == ["wf-a"]


def test_a_rule_that_already_acted_is_done_and_an_unchanged_value_is_a_noop():
    r = _rule(actions=[{"type": "assign", "assignee": "alice"}])
    key = W.action_key(r["actions"][0])
    assert _plan([r], [_view()], done={("wf-1", key, "111111111111", "S3-01")})[0].outcome == "done"
    out = _plan([r], [_view(annotation={"assignee": "alice"})])
    assert out[0].outcome == "noop"


def test_a_disabled_rule_does_nothing():
    r = _rule(enabled=False)
    assert _plan([r], [_view()]) == []


def test_predicates_read_the_snapshot_so_a_label_cycle_terminates():
    """Rule A adds x when x is absent; rule B removes x when x is present. Simulate the
    runs: each rule acts once per finding, so the sequence settles instead of flapping."""
    add_x = _rule("wf-add", priority=1, match={"severities": ["CRITICAL"], "labels_none": ["x"]},
                  actions=[{"type": "label", "add": ["x"]}])
    del_x = _rule("wf-del", priority=2, match={"labels_any": ["x"]},
                  actions=[{"type": "label", "remove": ["x"]}])
    labels, done, history = set(), set(), []
    for _run in range(6):
        out = _plan([add_x, del_x], [_view(annotation={"labels": sorted(labels)})], done=done)
        applied = [p for p in out if p.outcome == "apply"]
        # within ONE run the second rule never sees the first rule's label
        assert len(applied) <= 1
        for p in out:
            if p.outcome in W.RECORDED:
                done.add((p.rule_id, p.action_key, p.account, p.check_id))
            if p.outcome == "apply":
                labels = (labels | set(p.effect["add"])) - set(p.effect["remove"])
        history.append(sorted(labels))
    assert history == [["x"], [], [], [], [], []]


def test_snooze_effect_is_bounded_even_from_a_far_absolute_date():
    act = {"type": "snooze", "until": NOW + 200 * DAY}
    assert W.snooze_end(act, now_epoch=NOW) == NOW + W.MAX_SNOOZE_DAYS * DAY
    assert W.snooze_end({"type": "snooze", "until": NOW - 5}, now_epoch=NOW) is None
    assert W.snooze_end({"type": "snooze", "days": 3}, now_epoch=NOW) == NOW + 3 * DAY


def test_a_snooze_whose_date_has_passed_is_skipped_not_recorded():
    r = _rule(actions=[{"type": "snooze", "until": NOW + 2 * DAY}])
    out = _plan([r], [_view()], now=NOW + 3 * DAY)
    assert out[0].outcome == "skip" and "passed" in out[0].note
    assert "skip" not in W.RECORDED


def test_is_snoozed_is_a_read_time_comparison():
    a = {"snoozed_until": NOW + 10}
    assert W.is_snoozed(a, now_epoch=NOW) and not W.is_snoozed(a, now_epoch=NOW + 10)
    assert not W.is_snoozed({}, now_epoch=NOW) and not W.is_snoozed(None, now_epoch=NOW)


def test_a_connector_that_left_the_workspace_or_was_disabled_is_skipped():
    r = _rule(actions=[{"type": "ticket", "connector_id": "conn-jira"}])
    assert _plan([r], [_view()], connectors={})[0].outcome == "skip"
    assert _plan([r], [_view()], connectors={"conn-jira": ("jira", False)})[0].outcome == "skip"
    assert _plan([r], [_view()])[0].outcome == "apply"


def test_a_finding_a_connector_rule_already_delivered_is_not_ticketed_twice():
    r = _rule(actions=[{"type": "ticket", "connector_id": "conn-jira"}])
    out = _plan([r], [_view()], delivered=lambda c, a, k: (c, k) == ("conn-jira", "S3-01"))
    assert out[0].outcome == "noop" and "already delivered" in out[0].note


def test_plan_is_deterministic():
    rules = [_rule(f"wf-{i}", priority=100 - i, name=f"r{i}",
                   actions=[{"type": "label", "add": [f"l{i}"]}]) for i in range(5)]
    views = [_view(f"S3-0{i}") for i in range(5)]
    a = [p.to_dict() for p in _plan(rules, views)]
    b = [p.to_dict() for p in _plan(list(reversed(rules)), list(reversed(views)))]
    assert a == b


# ── a person's change ─────────────────────────────────────────────────────────
def test_a_status_or_snooze_change_needs_a_reason():
    with pytest.raises(W.WorkflowError, match="needs a reason"):
        W.validate_annotation_change({"status_id": "fs-tri"}, statuses=STATUSES, current={},
                                     now_epoch=NOW)
    with pytest.raises(W.WorkflowError, match="needs a reason"):
        W.validate_annotation_change({"snooze_days": 3}, statuses=STATUSES, current={},
                                     now_epoch=NOW)
    ch, why = W.validate_annotation_change({"assignee": "bob"}, statuses=STATUSES, current={},
                                           now_epoch=NOW)
    assert ch == {"assignee": "bob"} and why == ""


def test_a_change_reports_only_what_changed_and_clears_with_empty_values():
    cur = {"assignee": "bob", "labels": ["pci"], "status_id": "fs-tri",
           "snoozed_until": NOW + DAY}
    ch, _ = W.validate_annotation_change(
        {"assignee": "bob", "labels_add": ["pci"], "status_id": "", "snooze_days": 0,
         "reason": "triage done"}, statuses=STATUSES, current=cur, now_epoch=NOW)
    assert ch == {"status_id": None, "snoozed_until": None}


def test_a_person_cannot_snooze_past_the_bound_either():
    with pytest.raises(W.WorkflowError):
        W.validate_annotation_change({"snooze_days": 120, "reason": "r"}, statuses=STATUSES,
                                     current={}, now_epoch=NOW)
    with pytest.raises(W.WorkflowError):
        W.validate_annotation_change({"snooze_until": NOW - 1, "reason": "r"},
                                     statuses=STATUSES, current={}, now_epoch=NOW)
