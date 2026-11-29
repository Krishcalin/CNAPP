"""Multi-cloud IaC checks (AccuKnox parity P1.3): engine/cnapp_iac and its format modules.

Three things are held here:

  * THE CORPUS (tests/_iac_fixtures.py). Each BAD file fires exactly the checks of its kind
    and format; the GOOD file beside it, the same resources with the settings corrected,
    fires none; and every declared check FAILs somewhere in it, so no check is registered
    that cannot fire.
  * SHIFT-LEFT PARITY. An IaC check that reports a live id carries that check's severity
    and compliance (CIS included only where the live mapping holds it), and its verdict is
    the live check's own function: replacing the live function changes the IaC result.
  * NOT ESTABLISHED IS NEITHER A PASS NOR A FAIL. A variable, a reference out of the module,
    a dynamic block or an ARM parameter makes a check OPEN; a setting made by a separate
    block counts; a file that cannot be judged is a coverage gap.
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _iac_fixtures as F                                                  # noqa: E402
from engine import cnapp_iac as I                                          # noqa: E402
from engine import cnapp_iac_azure, cnapp_iac_gcp, cnapp_iac_k8s          # noqa: E402,F401
from engine import azure_checks, azure_cis, gcp_checks, k8s_checks, k8s_core  # noqa: E402


def _scan(tmp_path, files):
    paths = []
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        paths.append(str(p))
    return I.scan_files(paths, root=str(tmp_path))


def _fails(rep):
    return {r.check_id for r in rep.results if r.status == I.FAIL}


def _opens(rep):
    return {r.check_id for r in rep.results if r.status == I.OPEN}


def _rows(rep, cid):
    return [r for r in rep.results if r.check_id == cid]


# ═══════════════════════════════════════════════════════════════════════════════
#  The corpus
# ═══════════════════════════════════════════════════════════════════════════════
#: corpus entry -> (format, provider) of the checks it must fire, all of them
KINDS = {"azure-terraform": (I.TERRAFORM, "azure"), "azure-arm": (I.ARM, "azure"),
         "gcp-terraform": (I.TERRAFORM, "gcp"), "k8s-manifests": (I.KUBERNETES, "kubernetes"),
         "k8s-terraform": (I.TERRAFORM, "kubernetes"), "dockerfile": (I.DOCKERFILE, "container")}


def _expected(name):
    fmt, provider = KINDS[name]
    return {c.id for c in I.checks_for(fmt) if c.provider == provider}


@pytest.mark.parametrize("name", sorted(F.CORPUS))
def test_a_bad_file_fires_every_check_of_its_kind(tmp_path, name):
    rel, bad, _good = F.CORPUS[name]
    rep = _scan(tmp_path, {rel: bad})
    assert not rep.gaps, rep.gaps
    assert _fails(rep) == _expected(name)


@pytest.mark.parametrize("name", sorted(F.CORPUS))
def test_the_nearest_good_file_fires_nothing_and_leaves_nothing_open(tmp_path, name):
    rel, _bad, good = F.CORPUS[name]
    rep = _scan(tmp_path, {rel: good})
    assert not rep.gaps, rep.gaps
    assert rep.results == [], [(r.status, r.check_id, r.resource, r.message)
                               for r in rep.results]
    assert rep.evaluated, "the GOOD file was not evaluated at all, which proves nothing"


def test_every_declared_check_fails_somewhere_in_the_corpus(tmp_path):
    fired = set()
    for name, (rel, bad, _good) in F.CORPUS.items():
        fired |= {f"{r.fmt}:{r.check_id}" for r in _scan(tmp_path / name, {rel: bad}).results
                  if r.status == I.FAIL}
    declared = {c.key for c in I.checks_for()}
    assert declared - fired == set(), "declared and never fired: a check that cannot fire"
    assert fired - declared == set()


def test_the_check_counts_per_format():
    """A snapshot, so a check added or removed is a deliberate change to this number."""
    counts = {f: len(I.checks_for(f)) for f in I.FORMATS}
    assert counts == {"terraform": 113, "arm": 29, "kubernetes": 20, "dockerfile": 7}


# ═══════════════════════════════════════════════════════════════════════════════
#  Shift-left parity
# ═══════════════════════════════════════════════════════════════════════════════
LIVE = {"azure": lambda cid: azure_checks.DEFS.get(cid) or azure_cis.DEFS.get(cid),
        "gcp": lambda cid: gcp_checks.DEFS.get(cid),
        "kubernetes": lambda cid: k8s_checks.DEFS.get(cid)}


@pytest.mark.parametrize("chk", I.checks_for(), ids=lambda c: c.key)
def test_a_shift_left_check_is_the_live_check_and_claims_no_more(chk):
    if chk.shifts_left_of is None:
        assert chk.id.startswith("IAC-") and chk.compliance == {}, \
            "a check with no live counterpart cites no framework (no mapping holds one)"
        assert chk.cwe.startswith("CWE-") and chk.remediation and chk.risk
        return
    live = LIVE[chk.provider](chk.shifts_left_of)
    assert live is not None and chk.id == chk.shifts_left_of
    assert chk.severity == live.severity
    assert chk.compliance == dict(live.compliance)
    cis = {k for k in chk.compliance if k.startswith("CIS")}
    assert cis <= {k for k in live.compliance if k.startswith("CIS")}


def test_the_azure_verdict_is_the_live_function(tmp_path, monkeypatch):
    """Not a copy of the logic: swapping the live check's function swaps the IaC result."""
    rel, _bad, good = F.CORPUS["azure-terraform"]
    query, _fn = azure_checks.CHECKS["AZ-STG-01"]
    monkeypatch.setitem(azure_checks.CHECKS, "AZ-STG-01",
                        (query, lambda r: ("FAIL", "decided by the live registry")))
    rep = _scan(tmp_path, {rel: good})
    rows = _rows(rep, "AZ-STG-01")
    assert rows and rows[0].message == "decided by the live registry"


def test_the_gcp_verdict_is_the_live_function(tmp_path, monkeypatch):
    rel, _bad, good = F.CORPUS["gcp-terraform"]
    fam, _fn = gcp_checks.CHECKS["GCP-STG-02"]
    monkeypatch.setitem(gcp_checks.CHECKS, "GCP-STG-02",
                        (fam, lambda r: ("FAIL", "decided by the live registry")))
    rows = _rows(_scan(tmp_path, {rel: good}), "GCP-STG-02")
    assert rows and rows[0].message == "decided by the live registry"


def test_the_kubernetes_verdict_is_k8s_core(tmp_path, monkeypatch):
    rel, _bad, good = F.CORPUS["k8s-manifests"]
    real = k8s_core.pod_primitives

    def forged(pod):
        out = real(pod)
        out["privileged"] = ["forged"]
        return out
    monkeypatch.setattr(k8s_core, "pod_primitives", forged)
    rows = _rows(_scan(tmp_path, {rel: good}), "K8S-POD-01")
    assert rows and "forged" in rows[0].message


# ═══════════════════════════════════════════════════════════════════════════════
#  Azure: separate blocks, defaults, unresolved values
# ═══════════════════════════════════════════════════════════════════════════════
_SA = '''resource "azurerm_storage_account" "sa" {
  name = "acct"
  resource_group_name = "rg"
  shared_access_key_enabled = false
  allow_nested_items_to_be_public = false
%s}
'''


def test_a_separate_network_rules_block_that_denies_is_counted(tmp_path):
    tf = _SA % "" + '''resource "azurerm_storage_account_network_rules" "nr" {
  storage_account_id = azurerm_storage_account.sa.id
  default_action     = "Deny"
}
'''
    rep = _scan(tmp_path, {"m/main.tf": tf})
    assert "AZ-STG-05" not in _fails(rep) | _opens(rep)


def test_a_separate_network_rules_block_that_allows_still_fails(tmp_path):
    tf = _SA % "" + '''resource "azurerm_storage_account_network_rules" "nr" {
  storage_account_id = azurerm_storage_account.sa.id
  default_action     = "Allow"
}
'''
    assert "AZ-STG-05" in _fails(_scan(tmp_path, {"m/main.tf": tf}))


def test_a_network_rules_block_whose_account_cannot_be_followed_leaves_it_open(tmp_path):
    tf = _SA % "" + '''resource "azurerm_storage_account_network_rules" "nr" {
  storage_account_id = var.account_id
  default_action     = "Deny"
}
'''
    rep = _scan(tmp_path, {"m/main.tf": tf})
    assert "AZ-STG-05" in _opens(rep) and "AZ-STG-05" not in _fails(rep)


def test_a_variable_is_not_established_and_a_literal_local_is_resolved(tmp_path):
    rep = _scan(tmp_path, {"a/main.tf": _SA % '  min_tls_version = var.tls\n'})
    assert "AZ-STG-03" in _opens(rep) and "AZ-STG-03" not in _fails(rep)
    assert "var.tls" in _rows(rep, "AZ-STG-03")[0].message
    rep = _scan(tmp_path, {"b/main.tf": 'locals {\n  tls = "TLS1_0"\n}\n'
                           + _SA % '  min_tls_version = local.tls\n'})
    assert "AZ-STG-03" in _fails(rep)


def test_a_dynamic_block_is_not_established(tmp_path):
    tf = _SA % '''  dynamic "blob_properties" {
    for_each = var.blob
    content {
      versioning_enabled = true
    }
  }
'''
    rep = _scan(tmp_path, {"m/main.tf": tf})
    assert {"AZ-STG-11", "AZ-STG-12", "AZ-STG-13"} <= _opens(rep)
    assert not ({"AZ-STG-11", "AZ-STG-12", "AZ-STG-13"} & _fails(rep))


@pytest.mark.parametrize("pin, expect", [("", "open"), ("~> 3.0", "fail"), ("~> 4.0", "none"),
                                         (">= 4.0, < 5.0", "none"), (">= 3.0", "open")])
def test_a_default_that_changed_between_majors_follows_the_pinned_major(tmp_path, pin, expect):
    head = ('terraform {\n  required_providers {\n    azurerm = { source = "hashicorp/azurerm"'
            f', version = "{pin}" }}\n  }}\n}}\n') if pin else ""
    rep = _scan(tmp_path, {"m/main.tf": head + _SA % ""})
    got = ("fail" if "AZ-STG-19" in _fails(rep) else
           "open" if "AZ-STG-19" in _opens(rep) else "none")
    assert got == expect


def _nsg(rules, extra=""):
    return ('resource "azurerm_network_security_group" "nsg" {\n  name = "nsg"\n' + rules
            + "}\n" + extra)


def test_a_separate_rule_is_folded_into_its_nsg(tmp_path):
    rule = '''resource "azurerm_network_security_rule" "ssh" {
  name                        = "ssh"
  network_security_group_name = azurerm_network_security_group.nsg.name
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  destination_port_range      = "22"
  source_address_prefix       = "*"
}
'''
    rep = _scan(tmp_path, {"m/main.tf": _nsg("", rule)})
    rows = _rows(rep, "AZ-NSG-01")
    assert [r.resource for r in rows if r.status == I.FAIL] == \
        ["azurerm_network_security_group.nsg"]


def test_a_rule_whose_nsg_is_elsewhere_is_judged_as_written_and_says_so(tmp_path):
    rule = '''resource "azurerm_network_security_rule" "rdp" {
  name                        = "rdp"
  network_security_group_name = var.nsg
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  destination_port_range      = "3389"
  source_address_prefix       = "Internet"
}
'''
    rows = _rows(_scan(tmp_path, {"m/main.tf": rule}), "AZ-NSG-02")
    assert rows[0].status == I.FAIL and "not in this module" in rows[0].message


def test_an_unresolved_lower_priority_rule_cannot_save_an_open_port(tmp_path):
    """The deny probe: an unknown rule at priority 200 cannot shadow an Allow at 100."""
    rules = F._rule("ssh", 100, 22) + F._rule("x", 200, 22, src="${var.src}")
    rules = rules.replace('"${var.src}"', "var.src")
    rows = _rows(_scan(tmp_path, {"m/main.tf": _nsg(rules)}), "AZ-NSG-01")
    assert rows[0].status == I.FAIL and "even if the unresolved rule" in rows[0].message


def test_an_unresolved_higher_priority_rule_leaves_it_open(tmp_path):
    rules = F._rule("x", 100, 22, src="${var.src}").replace('"${var.src}"', "var.src")
    rules = rules.replace('access = "Allow"', 'access = var.access') + F._rule("ssh", 200, 22)
    rep = _scan(tmp_path, {"m/main.tf": _nsg(rules)})
    assert "AZ-NSG-01" in _opens(rep) and "AZ-NSG-01" not in _fails(rep)


def test_a_dynamic_security_rule_block_is_not_established(tmp_path):
    rules = '''  dynamic "security_rule" {
    for_each = var.rules
    content {
      name = security_rule.value.name
    }
  }
'''
    rep = _scan(tmp_path, {"m/main.tf": _nsg(rules)})
    assert "AZ-NSG-01" in _opens(rep) and not (_fails(rep) & {"AZ-NSG-01", "AZ-NSG-02"})


# ── ARM ──────────────────────────────────────────────────────────────────────
def test_arm_parameters_are_open_and_literal_variables_resolve(tmp_path):
    doc = json.loads(F._arm(
        F._r("Microsoft.Storage/storageAccounts", "a",
             {"minimumTlsVersion": "[parameters('tls')]",
              "allowBlobPublicAccess": "[variables('pub')]"})))
    doc["variables"] = {"pub": True}
    rep = _scan(tmp_path, {"t/azuredeploy.json": json.dumps(doc)})
    assert "AZ-STG-03" in _opens(rep) and "AZ-STG-03" not in _fails(rep)
    assert "AZ-STG-01" in _fails(rep)


def test_arm_child_rules_nested_deployments_and_symbolic_resources(tmp_path):
    inner = F._r("Microsoft.Web/sites", "inner-app", {"httpsOnly": False})
    child = F._r("Microsoft.Network/networkSecurityGroups/securityRules", "nsg/ssh",
                 F._nsg_rule("ssh", 100, 22)["properties"])
    doc = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/"
                      "deploymentTemplate.json#",
           "languageVersion": "2.0",
           "resources": {
               "nsg": F._r("Microsoft.Network/networkSecurityGroups", "nsg",
                           {"securityRules": []}),
               "ssh": child,
               "deploy": {"type": "Microsoft.Resources/deployments", "apiVersion": "2022-09-01",
                          "name": "nested", "properties": {
                              "mode": "Incremental",
                              "template": {"resources": [inner]}}}}}
    rep = _scan(tmp_path, {"t/main.json": json.dumps(doc)})
    nsg = [r for r in _rows(rep, "AZ-NSG-01") if r.status == I.FAIL]
    assert nsg and nsg[0].resource.endswith("/nsg")
    assert "AZ-APP-01" in _fails(rep)


def test_an_arm_parameters_file_is_not_a_template_and_not_a_gap(tmp_path):
    params = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/"
                         "deploymentParameters.json#", "parameters": {}}
    rep = _scan(tmp_path, {"t/azuredeploy.parameters.json": json.dumps(params)})
    assert rep.results == [] and rep.gaps == [] and rep.evaluated == {}


# ═══════════════════════════════════════════════════════════════════════════════
#  GCP
# ═══════════════════════════════════════════════════════════════════════════════
_VM = '''resource "google_compute_instance" "vm" {
  name = "vm"
  metadata = {%s}
  shielded_instance_config {
    enable_secure_boot = true
  }
  network_interface {
    network = "default"
  }
}
'''


def test_project_wide_ssh_keys_are_open_until_the_instance_or_project_decides(tmp_path):
    assert "GCP-VM-03" in _opens(_scan(tmp_path, {"a/main.tf": _VM % ""}))
    rep = _scan(tmp_path, {"b/main.tf": _VM % '\n    block-project-ssh-keys = "true"\n  '})
    assert "GCP-VM-03" not in _opens(rep) | _fails(rep)
    proj = ('resource "google_compute_project_metadata" "p" {\n  metadata = {\n'
            '    enable-oslogin = "TRUE"\n  }\n}\n')
    rep = _scan(tmp_path, {"c/main.tf": proj + _VM % ""})
    assert "GCP-VM-03" not in _opens(rep) | _fails(rep)
    assert "GCP-VM-05" not in _opens(rep) | _fails(rep)


def test_a_public_grant_through_a_data_iam_policy_is_found(tmp_path):
    tf = '''data "google_iam_policy" "pub" {
  binding {
    role    = "roles/storage.objectViewer"
    members = ["allUsers"]
  }
}
resource "google_storage_bucket_iam_policy" "p" {
  bucket      = "b"
  policy_data = data.google_iam_policy.pub.policy_data
}
'''
    assert "GCP-STG-01" in _fails(_scan(tmp_path, {"m/main.tf": tf}))


def test_an_iam_member_from_a_variable_is_open(tmp_path):
    tf = '''resource "google_storage_bucket_iam_member" "m" {
  bucket = "b"
  role   = "roles/storage.objectViewer"
  member = var.member
}
'''
    rep = _scan(tmp_path, {"m/main.tf": tf})
    assert "GCP-STG-01" in _opens(rep) and "GCP-STG-01" not in _fails(rep)


def test_a_node_pool_takes_its_metadata_default_from_its_cluster(tmp_path):
    cluster = ('resource "google_container_cluster" "c" {\n  name = "c"\n'
               '  remove_default_node_pool = true\n  workload_identity_config {\n'
               '    workload_pool = "p.svc.id.goog"\n  }\n}\n')
    pool = ('resource "google_container_node_pool" "p" {\n  name = "p"\n  cluster = %s\n'
            '  node_config {\n    service_account = "nodes@p.iam.gserviceaccount.com"\n  }\n}\n')
    rep = _scan(tmp_path, {"a/main.tf": cluster + pool % "google_container_cluster.c.name"})
    assert "GCP-GKE-15" not in _fails(rep) | _opens(rep)
    rep = _scan(tmp_path, {"b/main.tf": pool % "var.cluster"})
    assert "GCP-GKE-15" in _opens(rep)


def test_a_firewall_with_only_source_tags_is_not_the_internet(tmp_path):
    tf = F._fw("fw", "tcp", ["22"], src="null", extra='  source_tags = ["web"]\n')
    tf = tf.replace("  source_ranges = null\n", "")
    rep = _scan(tmp_path, {"m/main.tf": tf})
    assert not (_fails(rep) & {"GCP-NET-03", "GCP-NET-18"})


# ═══════════════════════════════════════════════════════════════════════════════
#  Kubernetes, Helm, Kustomize
# ═══════════════════════════════════════════════════════════════════════════════
_POD = '''apiVersion: v1
kind: Pod
metadata:
  name: p
%s
spec:
  serviceAccountName: p
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: c
    image: app:1.0
    securityContext:
      allowPrivilegeEscalation: false
      capabilities: {drop: [ALL]}
      privileged: %s
'''


def test_a_manifest_with_no_namespace_is_open_not_default(tmp_path):
    rep = _scan(tmp_path, {"p.yaml": _POD % ("", "false")})
    assert _fails(rep) == set() and _opens(rep) == {"K8S-NS-01"}


def test_system_namespace_workloads_are_not_judged_as_live(tmp_path):
    rep = _scan(tmp_path, {"p.yaml": _POD % ("  namespace: kube-system", "true")})
    assert rep.results == []


def test_a_list_and_a_json_manifest_are_read(tmp_path):
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "a"},
           "spec": {"hostNetwork": True, "containers": [{"name": "c", "image": "x:1"}]}}
    lst = {"apiVersion": "v1", "kind": "List", "items": [pod]}
    assert "K8S-POD-04" in _fails(_scan(tmp_path, {"a/list.json": json.dumps(lst)}))


def test_a_helm_chart_is_one_gap_and_its_templates_are_not_judged(tmp_path):
    rep = _scan(tmp_path, {
        "chart/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.0\n",
        "chart/values.yaml": "image: nginx\n",
        "chart/templates/deploy.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n"
                                       "  name: {{ .Release.Name }}\nspec:\n  hostNetwork: true\n",
        "chart/templates/plain.yaml": _POD % ("  namespace: a", "true"),
    })
    assert rep.results == []
    assert [(g.file, g.fmt) for g in rep.gaps] == [("chart/Chart.yaml", "helm")]


def test_an_unrendered_template_outside_a_chart_is_a_gap(tmp_path):
    rep = _scan(tmp_path, {"k/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n"
                                         "  name: '{{ .Values.name }}'\nspec: {}\n"})
    assert rep.results == [] and [g.fmt for g in rep.gaps] == ["helm"]


def test_a_kustomize_overlay_is_a_gap_and_its_patches_are_not_judged_as_manifests(tmp_path):
    rep = _scan(tmp_path, {
        "ov/kustomization.yaml": "resources: [../base]\npatches:\n- path: patch.yaml\n",
        "ov/patch.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\n"
                         "spec:\n  template:\n    spec:\n      containers:\n"
                         "      - {name: web, image: nginx}\n",
        "base/pod.yaml": _POD % ("  namespace: a", "true"),
    })
    assert {r.file for r in rep.results} == {"base/pod.yaml"}
    assert "K8S-POD-01" in _fails(rep)
    assert [(g.file, g.fmt) for g in rep.gaps] == [("ov/kustomization.yaml", "kustomize")]


def test_github_workflows_and_compose_files_are_not_iac_and_not_gaps(tmp_path):
    rep = _scan(tmp_path, {
        ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
                                    "    steps:\n    - run: echo ${{ github.sha }}\n",
        "docker-compose.yml": "services:\n  web:\n    image: nginx\n    environment:\n"
                              "      - A=${A}\n",
    })
    assert rep.results == [] and rep.gaps == [] and rep.evaluated == {}


# ═══════════════════════════════════════════════════════════════════════════════
#  Coverage gaps: recognised, not evaluated, never clean
# ═══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("rel, text, fmt", [
    ("infra/main.bicep", "resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {}\n",
     "bicep"),
    ("site.yml", "- hosts: web\n  tasks:\n  - name: x\n    ping: {}\n", "ansible"),
    ("main.tf.json", '{"resource": {}}', "terraform-json"),
    ("bad.tf", 'resource "azurerm_storage_account" "a" {\n  name = "x"\n', "terraform"),
    ("k/bad.yaml", "apiVersion: v1\nkind: Pod\nmetadata: {name: [unclosed\n", "kubernetes"),
    ("t/bad.json", '{"$schema": "https://x/deploymentTemplate.json#", "resources": [',
     "arm"),
    ("Dockerfile", "# only a comment\n", "dockerfile"),
])
def test_a_file_that_cannot_be_judged_is_a_gap(tmp_path, rel, text, fmt):
    rep = _scan(tmp_path, {rel: text})
    assert [g.fmt for g in rep.gaps] == [fmt]
    assert rep.results == []


def test_a_large_iac_file_is_a_gap_and_a_large_data_file_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(I, "MAX_BYTES", 200)
    rep = _scan(tmp_path, {"k/pod.yaml": "apiVersion: v1\nkind: Pod\n" + "#" * 400,
                           "data.json": json.dumps({"rows": list(range(200))})})
    assert [(g.file, g.fmt) for g in rep.gaps] == [("k/pod.yaml", "kubernetes")]


def test_a_remote_module_and_a_helm_release_are_noted_not_fetched(tmp_path):
    tf = ('module "net" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'
          'resource "helm_release" "nginx" {\n  name  = "nginx"\n  chart = "ingress-nginx"\n}\n')
    rep = _scan(tmp_path, {"m/main.tf": tf})
    assert len(rep.notes) == 2 and rep.gaps == [] and rep.results == []


# ═══════════════════════════════════════════════════════════════════════════════
#  Dockerfile edges
# ═══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("text, cid, fires", [
    ("FROM golang:1.22 AS build\nRUN go build\nFROM build\nUSER 1000\nHEALTHCHECK CMD true\n",
     "IAC-DKR-03", False),
    ("FROM debian:12 AS b\nUSER app\nFROM scratch\nCOPY --from=b /a /a\nHEALTHCHECK CMD true\n",
     "IAC-DKR-01", True),
    ("ARG BASE=python\nFROM $BASE\nUSER 1\nHEALTHCHECK CMD true\n", "IAC-DKR-03", "open"),
    ("FROM a:1\nADD --checksum=sha256:abc https://x.example/t.tgz /t\nUSER 1\n", "IAC-DKR-02",
     False),
    ("FROM a:1\nADD vendor/t.tar.gz /t\nUSER 1\n", "IAC-DKR-07", False),
    ("FROM a:1\nENV API_TOKEN=$TOKEN SECRET_FILE=/run/s\nUSER 1\n", "IAC-DKR-05", False),
    ("FROM a:1\nENV API_TOKEN abc123\nUSER 1\n", "IAC-DKR-05", True),
    ("FROM a:1\nUSER 1\nHEALTHCHECK NONE\n", "IAC-DKR-06", True),
    ("FROM a:1\nRUN wget -qO- https://x.example/i.sh \\\n    | sh\nUSER 1\n", "IAC-DKR-04",
     True),
    ("FROM a:1\nUSER ${APP_USER}\n", "IAC-DKR-01", "open"),
])
def test_dockerfile_edges(tmp_path, text, cid, fires):
    rep = _scan(tmp_path, {"Dockerfile": text})
    got = (True if cid in _fails(rep) else "open" if cid in _opens(rep) else False)
    assert got == fires


# ═══════════════════════════════════════════════════════════════════════════════
#  Regressions from the adversarial review of this slice
# ═══════════════════════════════════════════════════════════════════════════════
def test_a_resource_that_is_never_created_is_not_judged(tmp_path):
    tf = ('resource "azurerm_container_registry" "off" {\n  count = 0\n  admin_enabled = true\n}\n'
          'resource "azurerm_container_registry" "none" {\n  for_each = {}\n'
          '  admin_enabled = true\n}\n'
          'resource "azurerm_container_registry" "maybe" {\n  count = var.on ? 1 : 0\n'
          '  admin_enabled = true\n}\n')
    rows = [r.resource for r in _rows(_scan(tmp_path, {"m/main.tf": tf}), "AZ-ACR-01")]
    assert rows == ["azurerm_container_registry.maybe"]


def test_a_yaml_alias_bomb_is_a_gap_not_a_hang(tmp_path):
    bomb = "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(
        f"{chr(98 + i)}: &{chr(98 + i)} [" + ",".join([f"*{chr(97 + i)}"] * 9) + "]\n"
        for i in range(9)) + "apiVersion: v1\nkind: ConfigMap\n"
    rep = _scan(tmp_path, {"k/bomb.yaml": bomb})
    assert [g.fmt for g in rep.gaps] == ["kubernetes"] and rep.results == []


@pytest.mark.parametrize("spec", ["[1, 2]", "{containers: [{name: c, image: 'a:1', env: [x]}]}"])
def test_a_malformed_pod_spec_is_a_gap_never_judged_as_empty(tmp_path, spec):
    rep = _scan(tmp_path, {"k/p.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p, "
                                       f"namespace: a}}\nspec: {spec}\n"})
    assert rep.gaps, "a malformed spec read as an empty one passes every pod check"


def test_scanning_twice_with_one_scanner_does_not_repeat_findings(tmp_path):
    from engine import aws_offline_scanner as sc
    d = tmp_path / "r"
    (d / "k").mkdir(parents=True)
    (d / "k" / "app.yaml").write_text(F.K8S_BAD)
    s = sc.AWSIaCScanner()
    s.scan_path(str(d))
    first = len(s.findings)
    (d / "Dockerfile").write_text(F.DOCKER_BAD)
    s.scan_path(str(d / "Dockerfile"))
    assert first and len(s.findings) == first + 7


def test_a_file_scanned_alone_still_sees_its_module(tmp_path):
    """The IDE scans one file. Terraform reads the whole directory as the module, so a
    separate network-rules block in a sibling file still counts, and nothing is reported
    on the sibling itself."""
    d = tmp_path / "m"
    d.mkdir()
    (d / "storage.tf").write_text(_SA % "")
    (d / "network.tf").write_text(
        'resource "azurerm_storage_account_network_rules" "nr" {\n'
        '  storage_account_id = azurerm_storage_account.sa.id\n  default_action = "Deny"\n}\n'
        'resource "azurerm_container_registry" "r" {\n  admin_enabled = true\n}\n')
    rep = I.scan_files([str(d / "storage.tf")], root=str(tmp_path))
    assert "AZ-STG-05" not in _fails(rep) | _opens(rep)
    assert {r.file for r in rep.results} <= {"m/storage.tf"}
    assert "AZ-ACR-01" not in _fails(rep), "a finding on the sibling is not this file's"


def test_an_excluded_sibling_is_not_read_as_context(tmp_path):
    d = tmp_path / "m"
    d.mkdir()
    (d / "storage.tf").write_text(_SA % "")
    (d / "broken.tf").write_text('resource "x" "y" {\n')
    rep = I.scan_files([str(d / "storage.tf")], root=str(tmp_path))
    assert rep.gaps and "broken.tf" in rep.gaps[0].reason, \
        "an unreadable module file means a setting made there cannot be seen"
    rep = I.scan_files([str(d / "storage.tf")], root=str(tmp_path),
                       excluded=[str(d / "broken.tf")])
    assert rep.gaps == []
