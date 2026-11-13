"""Code-to-cloud for Azure and GCP (P1.3): engine/cnapp_codetocloud.

An Azure finding names an ARM resource id and a GCP finding a Cloud Asset Inventory full
name; each is traced back to the azurerm_* / google_* block or ARM resource that declared
it. A wrong match proposes editing the wrong code, so: exact name first, a literal scope
that disagrees excludes, two claimants is no answer, and resource type alone NEVER
matches (the AWS matcher's T5 is not carried over).
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _iac_fixtures as F                                                  # noqa: E402
from engine import cnapp_codetocloud as X                                  # noqa: E402

SUB = "00000000-0000-0000-0000-000000000001"


def _az(rtype, name, rg="rg-prod", child=""):
    return f"/subscriptions/{SUB}/resourceGroups/{rg}/providers/{rtype}/{name}{child}"


def _sa(local, name, rg='"rg-prod"', extra=""):
    return (f'resource "azurerm_storage_account" "{local}" {{\n  name = {name}\n'
            f'  resource_group_name = {rg}\n{extra}}}\n')


def _match(files, rid, **kw):
    idx, _bad = X.build_index(files)
    return X.match_cloud_resource(rid, idx, **kw)


# ── parsing ──────────────────────────────────────────────────────────────────
def test_an_arm_resource_id():
    ref = X.parse_azure_id(_az("Microsoft.Storage/storageAccounts", "acct"))
    assert (ref.rtype, ref.name, ref.scope["resource_group"]) == \
        ("microsoft.storage/storageaccounts", "acct", "rg-prod")
    child = X.parse_azure_id(_az("Microsoft.Storage/storageAccounts", "acct",
                                 child="/blobServices/default/containers/data"))
    assert child.rtype == "microsoft.storage/storageaccounts/blobservices/containers"
    assert child.parent == ("microsoft.storage/storageaccounts", "acct")
    for bad in ("", "acct", "/subscriptions/x/resourceGroups/rg", "ow:azure:principal:p"):
        assert X.parse_azure_id(bad) is None


def test_a_cloud_asset_inventory_name():
    vm = X.parse_gcp_name("//compute.googleapis.com/projects/p1/zones/europe-west1-b/instances/vm")
    assert (vm.rtype, vm.name, vm.scope) == ("compute.googleapis.com/instances", "vm",
                                             {"project": "p1", "location": "europe-west1-b"})
    b = X.parse_gcp_name("//storage.googleapis.com/projects/_/buckets/acme-data")
    assert b.name == "acme-data" and "project" not in b.scope
    np_ = X.parse_gcp_name("//container.googleapis.com/projects/p/locations/l/clusters/c/"
                           "nodePools/np")
    assert np_.parent == ("container.googleapis.com/clusters", "c")
    sa = X.parse_gcp_name("//iam.googleapis.com/projects/p/serviceAccounts/app@p.iam.gserviceaccount.com")
    assert sa.name == "app"
    assert X.parse_gcp_name("projects/p/buckets/b") is None


# ── the tiers ────────────────────────────────────────────────────────────────
def test_t1_exact_name_and_scope_is_high():
    m = _match({"a/main.tf": _sa("data", '"acct"')}, _az("Microsoft.Storage/storageAccounts",
                                                         "acct"))
    assert (m.iac_resource.logical_id, m.confidence) == ("data", "high")
    assert m.evidence == "T1 exact name and scope"


def test_azure_names_compare_case_insensitively():
    rid = _az("microsoft.storage/storageaccounts", "ACCT", rg="RG-PROD").lower()
    assert _match({"a/main.tf": _sa("data", '"acct"')}, rid).confidence == "high"


def test_t1_with_the_scope_not_a_literal_is_medium():
    m = _match({"a/main.tf": _sa("data", '"acct"', rg="var.rg")},
               _az("Microsoft.Storage/storageAccounts", "acct"))
    assert m.confidence == "medium" and "not written as a literal" in m.evidence


def test_a_literal_scope_that_disagrees_excludes_the_block():
    assert _match({"a/main.tf": _sa("data", '"acct"', rg='"rg-dev"')},
                  _az("Microsoft.Storage/storageAccounts", "acct")) is None


def test_the_same_name_in_two_resource_groups_picks_the_one_that_agrees():
    files = {"dev/main.tf": _sa("dev", '"acct"', rg='"rg-dev"'),
             "prod/main.tf": _sa("prod", '"acct"', rg='"rg-prod"')}
    m = _match(files, _az("Microsoft.Storage/storageAccounts", "acct"))
    assert m.iac_resource.logical_id == "prod" and m.confidence == "high"


def test_two_blocks_claiming_the_name_with_no_literal_scope_is_no_answer():
    files = {"a/main.tf": _sa("one", '"acct"', rg="var.rg"),
             "b/main.tf": _sa("two", '"acct"', rg="var.rg")}
    assert _match(files, _az("Microsoft.Storage/storageAccounts", "acct")) is None


def test_type_alone_never_matches():
    """The only storage account in the repository is not therefore THE account."""
    assert _match({"a/main.tf": _sa("only", '"other"')},
                  _az("Microsoft.Storage/storageAccounts", "acct")) is None
    assert _match({"a/main.tf": _sa("only", "var.name")},
                  _az("Microsoft.Storage/storageAccounts", "acct")) is None


def test_t4_a_name_template_that_pins_the_name():
    m = _match({"a/main.tf": _sa("data", '"acme${var.env}data"')},
               _az("Microsoft.Storage/storageAccounts", "acmeproddata"))
    assert (m.confidence, m.evidence) == ("medium", "T4 name template")
    assert _match({"a/main.tf": _sa("data", '"acme${var.env}data"')},
                  _az("Microsoft.Storage/storageAccounts", "otherprod")) is None


def test_a_template_with_too_little_literal_text_does_not_match():
    assert _match({"a/main.tf": _sa("data", '"${var.prefix}-x"')},
                  _az("Microsoft.Storage/storageAccounts", "prod-x")) is None


def test_two_templates_that_both_fit_is_no_answer():
    files = {"a/main.tf": _sa("a", '"acme${var.e}"') + _sa("b", '"${var.e}data"')}
    assert _match(files, _az("Microsoft.Storage/storageAccounts", "acmedata")) is None


def test_t2_a_distinctive_tag():
    files = {"a/main.tf": _sa("a", "var.n", extra='  tags = { workload = "billing" }\n')
             + _sa("b", "var.m", extra='  tags = { workload = "search" }\n')}
    m = _match(files, _az("Microsoft.Storage/storageAccounts", "x"),
               tags={"workload": "billing", "env": "prod"})
    assert (m.iac_resource.logical_id, m.confidence) == ("a", "high")
    assert _match(files, _az("Microsoft.Storage/storageAccounts", "x"),
                  tags={"environment": "billing"}) is None


def test_a_local_literal_name_is_resolved():
    files = {"a/locals.tf": 'locals {\n  acct = "acct"\n}\n',
             "a/main.tf": _sa("data", "local.acct")}
    assert _match(files, _az("Microsoft.Storage/storageAccounts", "acct")).confidence == "high"


def test_a_child_matches_its_own_block_or_falls_back_to_its_parent():
    container = ('resource "azurerm_storage_container" "c" {\n  name = "data"\n'
                 '  storage_account_id = azurerm_storage_account.data.id\n}\n')
    rid = _az("Microsoft.Storage/storageAccounts", "acct",
              child="/blobServices/default/containers/data")
    m = _match({"a/main.tf": _sa("data", '"acct"') + container}, rid)
    assert m.iac_resource.resource_type == "azurerm_storage_container"
    m = _match({"a/main.tf": _sa("data", '"acct"')}, rid)
    assert m.iac_resource.resource_type == "azurerm_storage_account" and m.confidence == "medium"
    other = container.replace("azurerm_storage_account.data.id", '"someone-else"')
    m = _match({"a/main.tf": _sa("data", '"acct"') + other}, rid)
    assert m.iac_resource.resource_type == "azurerm_storage_account", \
        "a container of another account is not this container"


def test_an_arm_template_resource():
    rid = _az("Microsoft.Web/sites", "app-bad")
    m = _match({"arm/azuredeploy.json": F.ARM_BAD}, rid)
    assert m.iac_resource.iac_kind == "arm" and m.line > 1


def test_gcp_names_and_scope():
    tf = ('resource "google_compute_instance" "vm" {\n  name = "vm"\n  project = "p1"\n'
          '  zone = "europe-west1-b"\n}\n')
    rid = "//compute.googleapis.com/projects/p1/zones/europe-west1-b/instances/vm"
    assert _match({"g/main.tf": tf}, rid).confidence == "high"
    assert _match({"g/main.tf": tf}, rid.replace("/p1/", "/p2/")) is None
    # CAI may name a project by number where the file names it by id: not a disagreement.
    # The zone still pins it here; without the zone, the project alone cannot.
    assert _match({"g/main.tf": tf}, rid.replace("/p1/", "/123456/")).confidence == "high"
    no_zone = tf.replace('  zone = "europe-west1-b"\n', "")
    assert _match({"g/main.tf": no_zone},
                  rid.replace("/p1/", "/123456/")).confidence == "medium"
    assert _match({"g/main.tf": tf}, rid.replace("europe-west1-b", "us-east1-c")) is None
    bq = 'resource "google_bigquery_dataset" "d" {\n  dataset_id = "sales"\n}\n'
    assert _match({"g/bq.tf": bq}, "//bigquery.googleapis.com/projects/p/datasets/sales")


def test_an_unparseable_file_is_reported_not_silently_unsearched():
    out = X.plan([{"check_id": "AZ-STG-04", "status": "FAIL", "severity": "MEDIUM",
                   "affected": [_az("Microsoft.Storage/storageAccounts", "acct")]}],
                 {"a/main.tf": 'resource "azurerm_storage_account" "a" {\n'})
    assert out["unparsed_files"] == ["a/main.tf"]
    assert "could not be parsed" in out["proposals"][0]["reason"]


# ── the plan view ────────────────────────────────────────────────────────────
CATALOG = [
    {"check_id": "AZ-STG-04", "status": "FAIL", "severity": "MEDIUM", "section": "AZ-STORAGE",
     "risk": "Shared Key authorization is allowed. More.",
     "remediation_cmd": "az storage account update --allow-shared-key-access false",
     "affected": [_az("Microsoft.Storage/storageAccounts", "acct"),
                  _az("Microsoft.Storage/storageAccounts", "elsewhere")]},
    {"check_id": "AZ-ENT-08", "status": "FAIL", "severity": "CRITICAL",
     "affected": ["ow:azure:principal:p1"]},
    {"check_id": "AZ-STG-02", "status": "PASS", "severity": "MEDIUM",
     "affected": [_az("Microsoft.Storage/storageAccounts", "acct")]},
]


def test_the_plan_is_advisory_and_says_why_for_each_finding():
    out = X.plan(CATALOG, {"infra/main.tf": _sa("data", '"acct"')},
                 {"repo": "acme/infra", "ref": "main"}, scope="azure.sub." + SUB)
    assert out["counts"] == {"findings": 2, "deliverable": 0, "unmatched": 1, "advisory": 1}
    matched, unmatched = out["proposals"]
    assert matched["provenance"]["file"] == "infra/main.tf" and not matched["deliverable"]
    assert matched["patch"] is None and matched["pr"] is None
    assert "no automated source patch" in matched["reason"]
    assert matched["title"] == "Shared Key authorization is allowed"
    assert unmatched["provenance"] is None and "could not be matched" in unmatched["reason"]


def test_with_no_repository_connected_every_traceable_finding_says_so():
    out = X.plan(CATALOG, {}, scope="s")
    assert out["iac_connected"] is False and out["counts"]["findings"] == 2
    assert all("no IaC source connected" in p["reason"] for p in out["proposals"])


# ── the hub ──────────────────────────────────────────────────────────────────
def _service(payloads):
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    results = InMemoryResultStore()
    for uid, p in payloads.items():
        results.put(uid, p)
    return PlatformService(registry=AccountRegistry.open(":memory:"), results=results,
                           hub_role_arn="a", cfn_template_url="b",
                           secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
                           clock=lambda: 5000)


def test_the_hub_traces_an_azure_scope_through_the_account_twin_route():
    uid = f"azure.sub.{SUB}"
    svc = _service({uid: {"results": [], "finding_catalog": CATALOG}})
    svc.connect_iac_source(uid, repo="acme/infra", ref="main",
                           files={"infra/main.tf": _sa("data", '"acct"')})
    view = svc.code_remediations(uid)
    assert view["counts"]["advisory"] == 1 and view["vcs_opener_wired"] is False
    scoped = svc.scope_code_remediations(uid)
    assert scoped["scanned"] is True and scoped["provider"] == "azure"
    assert scoped["proposals"] == view["proposals"]


def test_an_unscanned_scope_is_not_scanned_never_an_empty_clean_view():
    svc = _service({})
    view = svc.scope_code_remediations(f"gcp.project.{123}")
    assert view["scanned"] is False and view["proposals"] == []


def test_a_proposal_from_another_cloud_cannot_be_opened_as_a_pr():
    uid = f"azure.sub.{SUB}"
    svc = _service({uid: {"results": [], "finding_catalog": CATALOG}})
    svc.connect_iac_source(uid, repo="acme/infra", files={"infra/main.tf": _sa("d", '"acct"')})
    pid = svc.code_remediations(uid)["proposals"][0]["proposal_id"]
    svc._ensure_remediation_write = lambda ws: None
    with pytest.raises(ValueError):
        svc.open_code_remediation_pr(uid, pid)


def test_the_console_sample_is_the_hubs_own_answer():
    path = os.path.join(ROOT, "frontend", "public", "sample",
                        "scope_azure.tenant.0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55"
                        "_code-remediations.json")
    view = json.load(open(path, encoding="utf-8"))
    traced = [p for p in view["proposals"] if p["provenance"]]
    assert view["scanned"] is True and traced
    assert all(p["provenance"]["confidence"] == "high" for p in traced)
    assert not any(p["deliverable"] for p in view["proposals"])
