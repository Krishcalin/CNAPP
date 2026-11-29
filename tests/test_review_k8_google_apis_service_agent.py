"""Review 2026-11-22, K-8: Google's own default Editor grant is not a failure.

GCP-IAM-02 fails a service account that holds a primitive or Admin role. Every project
with Compute Engine enabled has one Google-managed service agent that holds Editor because
Google grants it: the Google APIs Service Agent. Google's documentation (fetched
2026-11-29; the pages are named in ``gcp_checks_iam.GOOGLE_APIS_AGENT_SOURCE``) says:

    "all projects enabled with Compute Engine come with a Google APIs Service Agent,
    identifiable using the email: PROJECT_NUMBER@cloudservices.gserviceaccount.com"
    "By default, this service agent is automatically granted the project editor role on
    the project"

and the IAM service-agent reference lists it with "Editor (Legacy) (roles/editor)",
"Granted on the project", the only agent in that table with roles/editor.

So that binding, and no other, is INFO: roles/editor, to exactly
``<this project's number>@cloudservices.gserviceaccount.com``, on the project's own
policy. Another project's agent, a look-alike address, another role, the same agent at a
folder or organization, and the user-managed default service accounts are still FAIL. A
project record that does not state its number is WARN, never INFO.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
from engine import gcp_checks as C, gcp_checks_iam as M                  # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402
from store import aws_state                                              # noqa: E402

CID = "GCP-IAM-02"
AGENT = f"{F.PROJECT}@cloudservices.gserviceaccount.com"
OTHER_PROJECT = "111111111111"
APP = "app-sa@acme-prod.iam.gserviceaccount.com"


def _sa(email):
    return f"serviceAccount:{email}"


def _verdict(row):
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={"resource_manager_iam": [row]},
                      projects=[F.PROJECT], collected_at=F.COLLECTED_AT)
    return C.CHECKS[CID][1](I.normalize(snap)["resource_manager_iam"][0])


def _project(*bindings):
    return F.project_iam(*bindings)


# ── the one grant that is Google's ───────────────────────────────────────────

def test_the_projects_own_google_apis_service_agent_holding_editor_is_info():
    status, message = _verdict(_project(("roles/editor", _sa(AGENT))))
    assert status == "INFO"
    assert AGENT in message and "roles/editor" in message
    assert "Google APIs Service Agent" in message and "Google grants" in message


def test_the_address_is_built_from_the_records_own_project_number():
    assert M.google_apis_service_agent(F.PROJECT) == AGENT
    assert M.google_apis_service_agent("") is None
    assert M.google_apis_service_agent("acme-prod") is None, "a project id is not a number"


def test_the_info_row_is_neither_a_pass_nor_a_failed_control():
    snap = I.collect(F.FakeAssets({"resource_manager_iam": [
        _project(("roles/editor", _sa(AGENT)))]}), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    (row,) = [r for r in C.evaluate(snap).results if r.check_id == CID]
    assert row.status == "INFO" and not row.compliance
    assert not aws_state.is_not_evaluated(row), "it was evaluated: it is Google's grant"


def test_a_project_with_no_privileged_service_account_still_passes():
    assert _verdict(_project(("roles/viewer", _sa(APP))))[0] == "PASS"
    assert _verdict(_project(("roles/viewer", _sa(AGENT))))[0] == "PASS"


# ── everything else is still a failure ───────────────────────────────────────

@pytest.mark.parametrize("member, role", [
    # another project's agent
    (f"{OTHER_PROJECT}@cloudservices.gserviceaccount.com", "roles/editor"),
    # look-alike addresses
    (f"{F.PROJECT}@cloudservices.gserviceaccount.com.evil.example", "roles/editor"),
    (f"{F.PROJECT}@cloudservices.iam.gserviceaccount.com", "roles/editor"),
    (f"x{F.PROJECT}@cloudservices.gserviceaccount.com", "roles/editor"),
    (f"{F.PROJECT}x@cloudservices.gserviceaccount.com", "roles/editor"),
    (f"service-{F.PROJECT}@cloudservices.gserviceaccount.com", "roles/editor"),
    (f"{F.PROJECT}@cloudservices-gserviceaccount.com", "roles/editor"),
    (f"{F.PROJECT}@acme-prod.iam.gserviceaccount.com", "roles/editor"),
    (f"{F.PROJECT}@CloudServices.gserviceaccount.com", "roles/editor"),
    # the right agent with a role Google does not grant it by default
    (AGENT, "roles/owner"),
    (AGENT, "roles/resourcemanager.projectIamAdmin"),
    # other Google-managed agents: no page read says they are granted Editor
    (f"service-{F.PROJECT}@compute-system.iam.gserviceaccount.com", "roles/editor"),
    (f"{F.PROJECT}@cloudbuild.gserviceaccount.com", "roles/editor"),
    # the user-managed default service accounts are not service agents
    (F.DEFAULT_SA, "roles/editor"),
    (f"{F.PROJECT_ID}@appspot.gserviceaccount.com", "roles/editor"),
    # an ordinary service account
    (APP, "roles/editor"),
])
def test_anything_but_the_exact_default_grant_is_still_a_failure(member, role):
    status, message = _verdict(_project((role, _sa(member))))
    assert status == "FAIL", (member, role, message)
    assert member in message


def test_the_agent_at_a_folder_or_organization_is_a_failure():
    """Google grants it on the project. Editor over a whole organization is not that."""
    status, message = _verdict(F.org_iam(("roles/editor", _sa(AGENT))))
    assert status == "FAIL" and AGENT in message
    folder = F.asset("cloudresourcemanager.googleapis.com/Folder",
                     "//cloudresourcemanager.googleapis.com/folders/55",
                     iam=F.iam_policy(("roles/editor", _sa(AGENT))), project="",
                     ancestors=["folders/55", f"organizations/{F.ORG}"])
    assert _verdict(folder)[0] == "FAIL"


def test_a_member_that_is_not_a_service_account_gets_no_exemption():
    """GCP-IAM-02 judges service accounts. A user or group wearing the agent's address is
    another check's, and is never the INFO row here."""
    status, _message = _verdict(_project(("roles/editor", f"user:{AGENT}")))
    assert status == "PASS"
    status, _message = _verdict(_project(("roles/editor", f"deleted:serviceAccount:{AGENT}")))
    assert status == "PASS"


def test_a_failure_beside_the_default_grant_fails_and_names_both_apart():
    status, message = _verdict(_project(("roles/editor", _sa(AGENT), _sa(APP))))
    assert status == "FAIL"
    failed, _sep, noted = message.partition("Not counted")
    assert APP in failed and AGENT not in failed
    assert AGENT in noted and "Google grants" in noted


def test_the_default_grant_under_a_condition_is_still_the_default_grant():
    row = _project(("roles/editor", _sa(AGENT)))
    row["iamPolicy"]["bindings"][0]["condition"] = {"expression": "true", "title": "t"}
    assert _verdict(row)[0] == "INFO"


# ── the project number is not in the record ──────────────────────────────────

def _numberless(*bindings):
    """A project's IAM policy whose record carries no ``projects/<number>`` ancestor, so
    the record does not say which project it is."""
    return F.asset(I.PROJECT_TYPE, "//cloudresourcemanager.googleapis.com/projects/acme-prod",
                   iam=F.iam_policy(*bindings), project="",
                   ancestors=[f"organizations/{F.ORG}"])


def test_without_the_project_number_the_agent_is_not_established_never_info():
    status, message = _verdict(_numberless(("roles/editor", _sa(AGENT))))
    assert status == "WARN"
    assert "project number" in message and AGENT in message


def test_the_not_established_row_is_marked_not_evaluated():
    snap = I.collect(F.FakeAssets({"resource_manager_iam": [
        _numberless(("roles/editor", _sa(AGENT)))]}), F.SCOPE,
        clock=lambda: F.COLLECTED_AT)
    (row,) = [r for r in C.evaluate(snap).results if r.check_id == CID]
    assert row.status == "WARN" and aws_state.is_not_evaluated(row)


def test_without_the_project_number_a_look_alike_is_still_a_failure():
    for member in (f"{F.PROJECT}@cloudservices.gserviceaccount.com.evil.example",
                   f"service-{F.PROJECT}@cloudservices.gserviceaccount.com", APP):
        assert _verdict(_numberless(("roles/editor", _sa(member))))[0] == "FAIL", member


def test_without_the_project_number_a_real_failure_outranks_the_warning():
    status, message = _verdict(_numberless(("roles/editor", _sa(AGENT), _sa(APP))))
    assert status == "FAIL" and APP in message
    assert "not established" in message and AGENT in message


def test_without_the_project_number_the_agent_as_owner_is_a_failure():
    assert _verdict(_numberless(("roles/owner", _sa(AGENT))))[0] == "FAIL"


# ── the unstated policy, as before ───────────────────────────────────────────

def test_a_policy_the_record_does_not_state_is_still_a_warning():
    row = F.asset(I.PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{F.PROJECT}",
                  iam={})
    assert _verdict(row)[0] == "WARN"


def test_the_source_is_named_without_a_url_scheme():
    """The citation is text for a reader. Engine code holds no URL literal (rule 8)."""
    assert "docs.cloud.google.com" in M.GOOGLE_APIS_AGENT_SOURCE
    assert "://" not in M.GOOGLE_APIS_AGENT_SOURCE
