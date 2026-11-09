"""``scripts/validate_live.py --provider gcp``: the offline half.

The live half needs a sandbox project and a service-account key. Everything else is
pinned here: the refusal when no explicit credential is given (never application-default
credentials, never the network), the replay of a saved snapshot with no credential at all,
and the three things the shape report exists to flag — a record that follows an API
version the checks were not written for, a field the checks read that no record carries,
and a check that could only say WARN.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import validate_live as V                                                # noqa: E402
import _fake_gcp as F                                                    # noqa: E402
import _gcp_discovery as DISC                                            # noqa: E402
import _gcp_fieldshape as FS                                             # noqa: E402
from _egress_replay import egress_replay                                 # noqa: E402
from engine import gcp_checks as C                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402


def _snapshot(estate=None, scope=F.ORG_SCOPE) -> I.Snapshot:
    return I.collect(F.FakeAssets(estate if estate is not None else F.exposed_estate()), scope,
                     clock=lambda: F.COLLECTED_AT)


def _report(snap: I.Snapshot):
    led = FS.Ledger()
    with FS.recording(led):
        scan = C.evaluate(snap)
    return V.gcp_shape_report(snap, scan, led, DISC, FS)


# ── refusal ──────────────────────────────────────────────────────────────────────────
def test_gcp_without_an_explicit_credential_is_refused_before_any_network(capsys):
    with egress_replay() as seen:
        assert V.main(["--provider", "gcp"]) == 2
    out = capsys.readouterr().out
    assert "--gcp-scope" in out and "--gcp-key-file" in out and "application-default" in out
    assert seen == []


def test_a_scope_of_another_provider_is_refused(capsys, tmp_path):
    key = tmp_path / "k.json"
    key.write_text("{}", encoding="utf-8")
    with egress_replay() as seen:
        assert V.main(["--provider", "gcp", "--gcp-scope", "azure.sub.00000000-0000-0000-0000-000000000000",
                       "--gcp-key-file", str(key)]) == 2
    assert "not a GCP one" in capsys.readouterr().out and seen == []


def test_a_malformed_scope_is_refused(capsys):
    with egress_replay() as seen:
        assert V.main(["--provider", "gcp", "--gcp-scope", "gcp.bucket.x", "--gcp-key-file", "k"]) == 2
    assert "--gcp-scope" in capsys.readouterr().out and seen == []


# ── replay ───────────────────────────────────────────────────────────────────────────
def test_replay_runs_the_report_offline_over_a_saved_snapshot(capsys, tmp_path):
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(_snapshot().to_dict()), encoding="utf-8")
    with egress_replay() as seen:
        assert V.main(["--provider", "gcp", "--gcp-replay", str(path)]) == 0
    out = capsys.readouterr().out
    assert "replaying" in out and "VALIDATION PASSED" in out
    assert "verdicts:" in out
    # fixture rows carry no resource.version: the report says so rather than inventing one
    assert "carried no resource.version" in out
    assert seen == []


# ── what the report flags ────────────────────────────────────────────────────────────
def test_a_record_at_an_undeclared_api_version_fails_the_validation():
    snap = _snapshot()
    row = snap.rows["instances"][0]
    row["resource"]["version"] = "beta"
    row["resource"]["discoveryName"] = "Instance"
    ok, lines = _report(snap)
    assert not ok
    hit = [ln for ln in lines if ln.startswith("[FAIL]") and "compute.googleapis.com/Instance" in ln]
    assert hit and "beta" in hit[0] and "v1" in hit[0]


def test_a_declared_version_is_confirmed_and_an_alternative_is_a_note():
    snap = _snapshot()
    inst = snap.rows["instances"][0]["resource"]
    inst["version"], inst["discoveryName"] = "v1", "Instance"
    proj = snap.rows["projects"][0]["resource"]
    proj["version"], proj["discoveryName"] = "v3", "Project"
    ok, lines = _report(snap)
    assert ok
    assert any("compute.googleapis.com/Instance: 1 record(s) at v1 Instance" in ln for ln in lines)
    note = [ln for ln in lines if ln.startswith("[NOTE]") and "cloudresourcemanager.googleapis.com/Project" in ln]
    assert note and "make it the first candidate" in note[0]


def test_a_schema_name_the_mapping_does_not_list_is_a_warning():
    snap = _snapshot()
    res = snap.rows["buckets"][0]["resource"]
    res["version"], res["discoveryName"] = "v1", "BucketV2"
    ok, lines = _report(snap)
    assert ok
    assert any(ln.startswith("[WARN]") and "BucketV2" in ln for ln in lines)


def test_field_reads_present_on_no_record_are_listed():
    """A Cloud Run service in the v2 Admin API shape has no ``spec``: every read the
    checks make under ``spec.template`` is unconfirmed, and the report names them."""
    estate = F.hardened_estate()
    estate["run_services"] = [F.asset(
        "run.googleapis.com/Service",
        f"//run.googleapis.com/projects/{F.PROJECT_ID}/locations/us-central1/services/v2shape",
        {"name": "v2shape", "template": {"containers": [{"image": "gcr.io/x/y"}]}})]
    ok, lines = _report(_snapshot(estate, F.SCOPE))
    text = "\n".join(lines)
    assert "present on NO record of their type" in text
    assert "Service: data.spec " in text  # G.prop stops at the first missing key
    # and the checks that could only WARN on such a record are named too
    assert "could only say WARN" in text
    assert "GCP-RUN-" in text


def test_a_hardened_estate_confirms_every_read_or_says_which_it_could_not():
    ok, lines = _report(_snapshot(F.hardened_estate(), F.SCOPE))
    assert ok
    text = "\n".join(lines)
    assert "Families:" in text and "records:" in text
    # the hardened estate sets what it needs to PASS, so the unconfirmed list is short or empty
    assert ("every field path the checks read was present" in text
            or "present on NO record of their type" in text)


def test_gaps_and_silent_families_are_reported_not_hidden():
    snap = _snapshot(F.hardened_estate(), F.SCOPE)
    snap.gaps["buckets"] = "listing refused"
    snap.denied["buckets"] = "cloudasset.assets.listResource"
    snap.rows["dns_policies"] = []
    ok, lines = _report(snap)
    text = "\n".join(lines)
    assert "NOT EVALUATED" in text and "grant cloudasset.assets.listResource" in text
    assert "no record at all" in text and "dns_policies" in text
