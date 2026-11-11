#!/usr/bin/env python3
"""gen_workflow_parity.py — the SHARED cross-language fixture for the finding workflow.

The workflow rules engine runs in hub/cnapp_workflow.py on a live hub and in
frontend/src/lib/workflow.ts in SAMPLE mode (where the console's dry-run preview and the
status-name check run in the browser). A preview that differs from the real evaluation is
the defect the parity plan named, so the Python module is the ORACLE: this script runs a
battery through it and writes {closure, globs, matches, snooze, plans} to
frontend/src/lib/__fixtures__/workflow_parity.json. workflow.test.ts replays every case
through the TS mirror; tests/test_workflow_parity.py fails when the committed file no
longer equals what the Python produces. Regenerate with:

    python scripts/gen_workflow_parity.py

Plans are compared without ``action_key`` (a hash the TS mirror does not reproduce: it
keys its in-memory ledger by the action's canonical JSON) and without ``note`` (prose).
A plan case's ``done`` names actions by INDEX, and each language maps an index to its own
key, so the ledger semantics are compared exactly.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_workflow as W

FIXTURE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "frontend", "src", "lib", "__fixtures__", "workflow_parity.json")

NOW = 1_800_000_000
DAY = 86400
ACCT = "111111111111"
STATUSES = {"fs-tri": "Triaged", "fs-rem": "In remediation"}
CONNECTORS = {"conn-jira": ["jira", True], "conn-slack": ["slack", True],
              "conn-off": ["jira", False]}

CLOSURE_NAMES = [
    "Resolved", "closed", "Fixed", "remediated", "Done", "verified", "fixed - pending verify",
    "not fixed", "auto-closed", "Risk accepted", "accepted risk", "Waived", "won't fix",
    "Wont-Fix", "False positive", "false_positive", "not applicable", "N/A", "by design",
    "exception granted", "suppressed", "snoozed", "muted", "compliant", "open", "New",
    "reopened", "PASS", "fail", "Triaged", "in remediation", "risk accepted pending approval",
    "awaiting rescan", "ready for retest", "unresolved", "waiver requested",
    "suspected false positive", "exception proposed", "needs owner", "in progress",
    "New - untriaged", "team:payments", "pci", "sox-404", "accepted", "risk-accepted-pending",
]

GLOBS = [("S3-*", "S3-01"), ("S3", "S3-01"), ("S3.01", "S3-01"), ("S3?01", "S3-01"),
         ("*", ""), ("1111*", ACCT), ("*-0?", "EC2-07"), ("CTRL-*", "CTRL-x-1"),
         ("a|b", "a|b"), ("2.1.*", "2.1.4"), ("2.1.*", "2x1x4")]


def _view(check_id="S3-01", severity="CRITICAL", **kw):
    entry = {"check_id": check_id, "section": kw.pop("section", "S3"), "severity": severity,
             "status": kw.pop("status", "FAIL"),
             "compliance": kw.pop("compliance", {"CIS": "2.1.4", "NIST 800-53": "AC-3"})}
    return W.finding_view(entry, kw.pop("account", ACCT), on_attack_path=kw.pop("on_path", False),
                          annotation=kw.pop("annotation", None), apps=kw.pop("apps", ()),
                          owners=kw.pop("owners", ()))


MATCHES = [
    ({"check_globs": ["S3-*"]}, {}),
    ({"check_globs": ["EC2-*"]}, {}),
    ({"check_globs": ["S3-0?"], "not_check_globs": ["S3-01"]}, {}),
    ({"min_severity": "HIGH"}, {"severity": "MEDIUM"}),
    ({"min_severity": "HIGH"}, {"severity": "CRITICAL"}),
    ({"min_severity": "INFO"}, {"severity": "INFO"}),
    ({"severities": ["LOW", "MEDIUM"]}, {"severity": "medium"}),
    ({"sections": ["S3"]}, {}),
    ({"sections": ["EC2"]}, {}),
    ({"account_globs": ["2222*"]}, {}),
    ({"account_globs": ["1111*"]}, {}),
    ({"on_attack_path": True}, {"on_path": False}),
    ({"on_attack_path": True}, {"on_path": True}),
    ({"on_attack_path": False}, {"on_path": False}),
    ({"frameworks": ["PCI-DSS"]}, {}),
    ({"frameworks": ["CIS"]}, {}),
    ({"controls": ["2.1.*"]}, {}),
    ({"controls": ["AC-6"]}, {}),
    ({"applications": ["payments"]}, {"apps": ["payments", "ledger"]}),
    ({"applications": ["payments"]}, {"apps": []}),
    ({"owners": ["team-pay"]}, {"owners": ["team-pay"]}),
    ({"owners": ["team-pay"]}, {"owners": ["other"]}),
    ({"labels_any": ["pci"]}, {"annotation": {"labels": ["pci", "sox"]}}),
    ({"labels_any": ["pci"]}, {}),
    ({"severities": ["CRITICAL"], "labels_none": ["pci"]}, {"annotation": {"labels": ["pci"]}}),
    ({"custom_statuses": ["fs-tri"]}, {"annotation": {"status_id": "fs-tri"}}),
    ({"custom_statuses": ["fs-tri"]}, {"annotation": {"status_id": "fs-rem"}}),
    ({"unassigned": True}, {"annotation": {"assignee": "bob"}}),
    ({"unassigned": True}, {}),
    ({"severities": ["CRITICAL"], "statuses": ["WARN"]}, {}),
    ({"severities": ["CRITICAL"]}, {"status": "PASS"}),
    ({"severities": ["CRITICAL"]}, {"status": "WARN"}),
    ({"check_globs": ["S3-*"], "sections": ["S3"], "min_severity": "HIGH",
      "frameworks": ["CIS"], "on_attack_path": True}, {"on_path": True}),
]


def _rule(rid, *, match, actions, priority=100, **kw):
    return W.validate_rule({"name": kw.pop("name", rid), "priority": priority, "match": match,
                            "actions": actions, **kw},
                           statuses=STATUSES, connectors={k: v[0] for k, v in CONNECTORS.items()},
                           now_epoch=NOW, rule_id=rid)


def _plans():
    crit = {"severities": ["CRITICAL"]}
    every = {"check_globs": ["*"]}
    views = [_view(), _view("EC2-07", "HIGH", section="EC2"),
             _view("LOG-02", "MEDIUM", section="LOGGING", status="WARN",
                   annotation={"labels": ["pci"], "assignee": "bob", "status_id": "fs-rem"})]
    cases = []

    def case(name, rules, *, done=(), delivered=(), now=NOW, vs=None, connectors=CONNECTORS,
             statuses=STATUSES):
        done_keys = {(r, W.action_key(next(x for x in rules if x["id"] == r)["actions"][i]), a, c)
                     for r, i, a, c in done}
        planned = W.plan(rules, vs if vs is not None else views,
                         is_done=lambda r, k, a, c: (r, k, a, c) in done_keys, now_epoch=now,
                         statuses=statuses,
                         connectors={k: (v[0], v[1]) for k, v in connectors.items()},
                         delivered=lambda c, a, k: [c, a, k] in [list(d) for d in delivered])
        cases.append({
            "name": name, "rules": rules, "views": vs if vs is not None else views,
            "done": [list(d) for d in done], "delivered": [list(d) for d in delivered],
            "now": now, "connectors": connectors, "statuses": statuses,
            "expected": [{k: v for k, v in p.to_dict().items() if k not in ("action_key", "note")}
                         for p in planned]})

    case("one rule, every annotation action", [_rule("wf-1", match=every, actions=[
        {"type": "assign", "assignee": "team:secops"}, {"type": "label", "add": ["pci", "triage"]},
        {"type": "set_status", "status_id": "fs-tri"}, {"type": "snooze", "days": 7}])])
    case("priority wins a single-valued field, the loser is superseded", [
        _rule("wf-lo", priority=50, match=crit, actions=[{"type": "assign", "assignee": "bob"}]),
        _rule("wf-hi", priority=10, match=crit, actions=[{"type": "assign", "assignee": "alice"}])])
    case("stop_on_match", [
        _rule("wf-a", priority=1, stop_on_match=True, match=every,
              actions=[{"type": "label", "add": ["x"]}]),
        _rule("wf-b", priority=2, match=every, actions=[{"type": "label", "add": ["y"]}])])
    case("disabled rules do nothing", [_rule("wf-off", enabled=False, match=every,
                                             actions=[{"type": "label", "add": ["x"]}])])
    case("done and noop", [_rule("wf-1", match=every, actions=[
        {"type": "assign", "assignee": "bob"}, {"type": "label", "add": ["pci"], "remove": ["zz"]},
        {"type": "set_status", "status_id": "fs-rem"}])], done=[("wf-1", 0, ACCT, "S3-01")])
    case("label running state within a run", [
        _rule("wf-1", priority=1, match=every, actions=[{"type": "label", "add": ["a"]}]),
        _rule("wf-2", priority=2, match=every, actions=[{"type": "label", "add": ["a", "b"]}]),
        _rule("wf-3", priority=3, match=every, actions=[{"type": "label", "remove": ["a"]}])])
    case("snooze bounds and a passed date", [
        _rule("wf-far", priority=1, match=crit, actions=[{"type": "snooze", "until": NOW + 80 * DAY}]),
        _rule("wf-near", priority=2, match={"min_severity": "HIGH"},
              actions=[{"type": "snooze", "until": NOW + 2 * DAY}])], now=NOW + 3 * DAY)
    case("tickets and notifications", [_rule("wf-t", match=every, actions=[
        {"type": "ticket", "connector_id": "conn-jira"},
        {"type": "notify", "connector_id": "conn-slack"},
        {"type": "notify", "connector_id": "conn-off"}])],
        delivered=[("conn-jira", ACCT, "EC2-07")],
        connectors={"conn-jira": ["jira", True], "conn-off": ["jira", False]})
    case("a rule whose status was deleted", [_rule("wf-s", match=every, actions=[
        {"type": "set_status", "status_id": "fs-tri"}])],
        vs=[_view("S3-01", annotation={"status_id": "fs-tri"}), _view("EC2-07", "HIGH")],
        statuses={"fs-rem": "In remediation"})
    case("predicates read the snapshot", [
        _rule("wf-add", priority=1, match={"severities": ["CRITICAL"], "labels_none": ["x"]},
              actions=[{"type": "label", "add": ["x"]}]),
        _rule("wf-del", priority=2, match={"labels_any": ["x"]},
              actions=[{"type": "label", "remove": ["x"]}])])
    return cases


def build_fixture() -> dict:
    return {
        "constants": {"max_snooze_days": W.MAX_SNOOZE_DAYS, "max_labels": W.MAX_LABELS,
                      "ticketing_types": sorted(W.TICKETING_TYPES)},
        "closure": [{"name": n, "refused": W.closure_problem(n) is not None}
                    for n in CLOSURE_NAMES],
        "globs": [{"pattern": p, "value": v, "expected": W.glob_match(p, v)} for p, v in GLOBS],
        "matches": [{"match": W.validate_match(m, statuses=STATUSES), "view": _view(**v),
                     "expected": W.matches(W.validate_match(m, statuses=STATUSES), _view(**v))}
                    for m, v in MATCHES],
        "snooze": [{"annotation": a, "now": n, "expected": W.is_snoozed(a, now_epoch=n)}
                   for a, n in (({"snoozed_until": NOW + 10}, NOW), ({"snoozed_until": NOW}, NOW),
                                ({}, NOW), ({"snoozed_until": None}, NOW))],
        "plans": _plans(),
    }


def main() -> None:
    fx = build_fixture()
    os.makedirs(os.path.dirname(FIXTURE_PATH), exist_ok=True)
    with open(FIXTURE_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump(fx, f, indent=1, sort_keys=False)
        f.write("\n")
    print(f"wrote {FIXTURE_PATH} · {len(fx['closure'])} names · {len(fx['matches'])} matches "
          f"· {len(fx['plans'])} plans")


if __name__ == "__main__":
    main()
