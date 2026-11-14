"""Drift guard for the cross-language finding-workflow fixture (parity plan P0.5).

frontend/src/lib/__fixtures__/workflow_parity.json pins workflow.ts (SAMPLE mode: the
console's dry-run preview and status-name check) to hub/cnapp_workflow.py (the live hub).
workflow.test.ts replays it through the TS mirror; THIS test asserts the committed file
still equals what the Python produces, so a change to the engine that the mirror has not
been checked against fails here. Regenerate with: python scripts/gen_workflow_parity.py
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import gen_workflow_parity as gen                                          # noqa: E402


def _committed() -> dict:
    with open(gen.FIXTURE_PATH, encoding="utf-8") as f:
        return json.load(f)


def test_the_committed_fixture_is_what_the_engine_produces_today():
    fresh = json.loads(json.dumps(gen.build_fixture()))
    committed = _committed()
    for section in ("constants", "closure", "globs", "matches", "snooze", "plans"):
        assert committed[section] == fresh[section], (
            f"{section} drifted: hub/cnapp_workflow.py changed but the parity fixture was not "
            f"regenerated (python scripts/gen_workflow_parity.py)")


def test_the_battery_exercises_every_outcome_and_both_answers():
    fx = gen.build_fixture()
    assert {c["refused"] for c in fx["closure"]} == {True, False}
    assert {c["expected"] for c in fx["matches"]} == {True, False}
    assert {c["expected"] for c in fx["globs"]} == {True, False}
    outcomes = {e["outcome"] for c in fx["plans"] for e in c["expected"]}
    assert outcomes == {"apply", "noop", "superseded", "skip", "done"}
    types = {e["action_type"] for c in fx["plans"] for e in c["expected"]}
    assert types == {"assign", "label", "set_status", "snooze", "ticket", "notify"}
