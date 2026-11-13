"""The ASPM sample fixtures are what the hub serves (scripts/gen_aspm_samples.py --check),
and they tell the story the screen needs: every tier present where the estate allows it,
verified and unverified joins told apart, a stale repository not evaluated, and an
account with no code finding saying so rather than reading as clean."""
import importlib.util
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

pytest.importorskip("cryptography")

SAMPLE = os.path.join(ROOT, "frontend", "public", "sample")


def _gen():
    spec = importlib.util.spec_from_file_location(
        "gen_aspm_samples", os.path.join(ROOT, "scripts", "gen_aspm_samples.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load(name):
    with open(os.path.join(SAMPLE, name), encoding="utf-8") as f:
        return json.load(f)


def test_the_committed_fixtures_are_current():
    gen = _gen()
    assert gen.check(gen.build()) == [], "run python scripts/gen_aspm_samples.py"


def test_the_org_fixture_shows_both_kinds_of_evidence_and_every_outcome():
    org = _load("aspm_org.json")
    tiers = {t["tier"]: t for t in org["tiers"]}
    assert tiers["running_on_path"]["verified"] >= 1
    assert tiers["unknown"]["unverified"] >= 1 and tiers["unknown"]["no_attestation"] >= 1
    assert org["fixed_but_running_total"] >= 1
    kra = {m["id"]: m["verdict"] for m in org["kra"]["metrics"]}
    assert set(kra) == {"CODE-A", "CODE-F", "CODE-G", "CODE-B"}
    assert any(not r["fresh"] for r in org["repos"])
    assert org["trust"]["configured"] and "never fetched" in org["trust"]["source"]


def test_the_idle_account_says_no_pipeline_posted_rather_than_clean():
    idle = _load("aspm_345678901234.json")
    assert idle["findings_total"] == 0 and idle["counts"]["findings"] == 0
    kra = {m["id"]: m for m in idle["kra"]["metrics"]}
    assert kra["CODE-A"]["verdict"] == "NOT_ESTABLISHED"
