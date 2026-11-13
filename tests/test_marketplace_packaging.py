"""P0.8 — the marketplace packaging parses, carries the fields each vendor's validator reads,
and bills ONE unit under ONE name everywhere.

What a marketplace validator would reject is checked here as far as it can be without the
vendor's tools: every JSON/YAML file parses; Azure's manifest, ARM template and
createUiDefinition agree with each other; Google's schema uses only the property and image
types its deployer accepts, and each property lands on a value the chart has; the chart meets
Red Hat's chart-verifier rules that read files; the UBI image meets preflight's label,
licence and non-root rules and keeps the offline install. And the billing dimension is the
same string in the AWS, Azure and Google listings and in hub/cnapp_marketplace_metering.

(Run against the real tools during the slice: `helm lint --strict` and `helm template` for
each channel, and chart-verifier 1.16.1 with every check that needs no cluster. Neither tool
is in the test image, so this file holds what they read.)
"""
import glob
import json
import os
import re
import sys

import pytest

yaml = pytest.importorskip("yaml")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from hub import cnapp_marketplace_metering as mm                         # noqa: E402

MP = os.path.join(ROOT, "deploy", "marketplace")
CHART = os.path.join(ROOT, "deploy", "helm", "overwatch-hub")


def _text(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def _yaml(*parts):
    return yaml.safe_load(_text(*parts))


def _json(*parts):
    return json.loads(_text(*parts))


class _CfnLoader(yaml.SafeLoader):
    pass


_CfnLoader.add_multi_constructor("!", lambda loader, suffix, node: None)

YAML_FILES = [
    ("listing.yaml",), ("azure", "manifest.yaml"), ("azure", "listing.yaml"),
    ("gcp", "schema.yaml"), ("gcp", "listing.yaml"), ("redhat", "listing.yaml"),
]
JSON_FILES = [("azure", "mainTemplate.json"), ("azure", "createUIDefinition.json")]


# ── 1. every packaging file parses ────────────────────────────────────────────
@pytest.mark.parametrize("parts", YAML_FILES, ids=lambda p: "/".join(p))
def test_every_marketplace_yaml_file_parses(parts):
    assert isinstance(_yaml(MP, *parts), dict)


@pytest.mark.parametrize("parts", JSON_FILES, ids=lambda p: "/".join(p))
def test_every_marketplace_json_file_parses(parts):
    assert isinstance(_json(MP, *parts), dict)


def test_the_aws_cloudformation_still_parses():
    cfn = yaml.load(_text(MP, "hub-deploy.yaml"), Loader=_CfnLoader)
    assert "HubInstance" in cfn["Resources"]


@pytest.mark.parametrize("name", ["Chart.yaml", "values.yaml"])
def test_the_chart_yaml_parses(name):
    assert isinstance(_yaml(CHART, name), dict)


def test_the_values_schema_parses_and_admits_the_default_values():
    schema = _json(CHART, "values.schema.json")
    assert schema["type"] == "object"
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(_yaml(CHART, "values.yaml"), schema)


def test_every_marketplace_folder_has_a_readme():
    for sub in ("", "azure", "gcp", "redhat"):
        text = _text(MP, sub, "README.md")
        assert "does not" in text or "not do" in text, \
            f"deploy/marketplace/{sub} README must say what the listing does NOT do"


# ── 2. one billing unit, one name, everywhere ─────────────────────────────────
def _usage_dimensions():
    aws = [d for d in _yaml(MP, "listing.yaml")["pricing"]["dimensions"]
           if d["type"] == "usage"]
    azure = _yaml(MP, "azure", "listing.yaml")["pricing"]["dimensions"]
    gcp = _yaml(MP, "gcp", "listing.yaml")["pricing"]["metrics"]
    return {"aws": aws, "azure": azure, "gcp": gcp}


def test_the_billing_dimension_is_the_same_in_every_listing_and_the_code():
    dims = _usage_dimensions()
    for market, rows in dims.items():
        assert [d["id"] for d in rows] == [mm.DIMENSION], \
            f"{market}'s listing bills {[d['id'] for d in rows]}, the code {mm.DIMENSION}"
    assert set(dims) == set(mm.MARKETPLACES)


def test_the_billing_unit_and_name_agree_across_marketplaces():
    rows = [r[0] for r in _usage_dimensions().values()]
    assert len({r["unit"] for r in rows}) == 1 and rows[0]["unit"] == "account-hour"
    assert len({r["name"] for r in rows}) == 1


def test_the_metering_code_uses_the_one_dimension_by_default():
    import inspect
    for fn in (mm.meter_hourly, mm.meter_hourly_azure, mm.meter_hourly_gcp,
               mm.azure_usage_event, mm.gcp_operation):
        assert inspect.signature(fn).parameters["dimension"].default == mm.DIMENSION


def test_red_hat_has_no_metered_dimension():
    """Red Hat Marketplace closed on 1 April 2025 and Red Hat has no ISV metering API: the
    channel bills on the vendor's contract, and nothing pretends otherwise."""
    rh = _yaml(MP, "redhat", "listing.yaml")
    assert rh["billing"]["metered"] is False
    assert "dimensions" not in json.dumps(rh) and "redhat" not in mm.MARKETPLACES
    assert rh["billing"]["sku"] in {d["id"] for d in
                                    _yaml(MP, "listing.yaml")["pricing"]["dimensions"]}


def test_the_chart_passes_exactly_the_settings_the_hub_reads():
    """The chart and settings_from_env must agree on every variable name, or a listing
    deploys and bills nothing because one side renamed a setting."""
    chart = set(re.findall(r"CNAPP_MARKETPLACE[A-Z_]*",
                           "".join(_text(t) for t in _TEMPLATES)))
    code = {n for names in mm.ENV.values() for n in names} | {mm.SELECTOR_ENV}
    assert chart == code


def test_the_chart_bills_nothing_by_default():
    v = _yaml(CHART, "values.yaml")
    assert v["marketplace"]["aws"]["productCode"] == ""
    assert v["marketplace"]["gcp"]["reportingSecret"] == ""
    az = v["global"]["azure"]
    for path in (("identity", "clientId"), ("marketplace", "planId"),
                 ("extension", "resourceId")):
        assert az[path[0]][path[1]] in ("", mm.AZURE_PLACEHOLDER)
    # ... and the hub agrees that those defaults are "no marketplace"
    env = {"CNAPP_MARKETPLACE_AZURE_RESOURCE_ID": az["extension"]["resourceId"],
           "CNAPP_MARKETPLACE_AZURE_PLAN_ID": az["marketplace"]["planId"],
           "CNAPP_MARKETPLACE_AZURE_CLIENT_ID": az["identity"]["clientId"]}
    assert not mm.settings_from_env(env).enabled


# ── 3. Azure: manifest, ARM template and createUiDefinition agree ─────────────
def test_the_azure_manifest_has_the_fields_microsoft_documents():
    m = _yaml(MP, "azure", "manifest.yaml")
    for key in ("applicationName", "publisher", "description", "version", "helmChart",
                "clusterArmTemplate", "uiDefinition", "registryServer",
                "extensionRegistrationParameters"):
        assert m.get(key) not in (None, ""), key
    assert re.fullmatch(r"\d+\.\d+\.\d+", str(m["version"])), "CNAB versions are #.#.#"
    reg = m["extensionRegistrationParameters"]
    assert reg["defaultScope"] in ("cluster", "namespace")
    if reg["defaultScope"] == "cluster":
        assert reg.get("namespace"), "namespace is required when defaultScope is cluster"
    assert os.path.isfile(os.path.join(MP, "azure", m["clusterArmTemplate"]))
    assert os.path.isfile(os.path.join(MP, "azure", m["uiDefinition"]))
    # the chart is staged next to the manifest under its own directory name
    assert os.path.basename(m["helmChart"]) == os.path.basename(CHART)
    assert m["version"] == _yaml(CHART, "Chart.yaml")["appVersion"]


def test_the_azure_arm_template_only_creates_what_microsoft_allows():
    t = _json(MP, "azure", "mainTemplate.json")
    types = {r["type"] for r in t["resources"]}
    assert types <= {"Microsoft.ContainerService/managedClusters",
                     "Microsoft.KubernetesConfiguration/extensions"}
    (ext,) = [r for r in t["resources"]
              if r["type"] == "Microsoft.KubernetesConfiguration/extensions"]
    assert ext["plan"] == {"name": "[variables('plan-name')]",
                           "publisher": "[variables('plan-publisher')]",
                           "product": "[variables('plan-offerID')]"}
    assert ext["properties"]["extensionType"] == "[variables('clusterExtensionTypeName')]"
    for var in ("plan-name", "plan-publisher", "plan-offerID", "releaseTrain",
                "clusterExtensionTypeName"):
        assert t["variables"][var] == "DONOTMODIFY", var
    # the configuration settings set chart values that exist
    values = _yaml(CHART, "values.yaml")
    for key in ext["properties"]["configurationSettings"]:
        assert _has_path(values, key), f"configurationSettings sets unknown value {key}"
    # nothing in the template can set a billing identity: the extension injects it
    assert not any("marketplace" in k or "global." in k
                   for k in ext["properties"]["configurationSettings"])


def test_the_create_ui_definition_outputs_match_the_template_parameters():
    """A deployment fails when the UI passes a parameter the template lacks, or omits
    one the template requires. Partner Center's packaging check also requires
    resourceGroup.allowExisting to be true."""
    ui = _json(MP, "azure", "createUIDefinition.json")
    t = _json(MP, "azure", "mainTemplate.json")
    assert ui["$schema"].endswith("/0.1.2-preview/CreateUIDefinition.MultiVm.json#")
    assert ui["handler"] == "Microsoft.Azure.CreateUIDef"
    assert ui["version"] == "0.1.2-preview"
    assert ui["parameters"]["config"]["basics"]["resourceGroup"]["allowExisting"] is True
    outputs = set(ui["parameters"]["outputs"])
    params = t["parameters"]
    assert outputs <= set(params), sorted(outputs - set(params))
    required = {k for k, p in params.items() if "defaultValue" not in p}
    assert required <= outputs, sorted(required - outputs)


def test_the_chart_carries_azures_image_and_metering_values():
    az = _yaml(CHART, "values.yaml")["global"]["azure"]
    assert set(az["images"]["hub"]) >= {"registry", "image", "tag"}
    assert set(az) >= {"identity", "marketplace", "extension"}


# ── 4. Google: the schema the deployer reads, and where each property lands ───
_IMAGE_TYPES = {"FULL", "REGISTRY", "REPO_WITHOUT_REGISTRY", "REPO_WITH_REGISTRY", "TAG"}
_PROPERTY_TYPES = {"NAME", "NAMESPACE", "REPORTING_SECRET", "MASKED_FIELD",
                   "GENERATED_PASSWORD", "SERVICE_ACCOUNT", "STORAGE_CLASS", "STRING",
                   "APPLICATION_UID", "ISTIO_ENABLED", "INGRESS_AVAILABLE",
                   "TLS_CERTIFICATE", "DEPLOYER_IMAGE"}


def _has_path(tree, dotted):
    node = tree
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return True


def test_the_gcp_schema_is_v2_with_the_fields_mpdev_verify_requires():
    s = _yaml(MP, "gcp", "schema.yaml")
    xg = s["x-google-marketplace"]
    assert xg["schemaVersion"] == "v2"
    assert xg["applicationApiVersion"] == "v1beta1"
    assert xg["publishedVersion"] == "$TAG" or \
        re.fullmatch(r"\d+\.\d+\.\d+", str(xg["publishedVersion"]))
    assert xg["publishedVersionMetadata"]["releaseNote"]
    assert xg["images"], "x-google-marketplace.images is required"
    assert "" in xg["images"], "the primary image has the key ''"


def test_the_gcp_schema_types_are_ones_the_deployer_accepts():
    s = _yaml(MP, "gcp", "schema.yaml")
    values = _yaml(CHART, "values.yaml")
    for image in s["x-google-marketplace"]["images"].values():
        for name, prop in image["properties"].items():
            assert prop["type"] in _IMAGE_TYPES, prop["type"]
            assert _has_path(values, name), f"image property {name} lands on no chart value"
    kinds = {}
    for name, prop in s["properties"].items():
        t = (prop.get("x-google-marketplace") or {}).get("type")
        assert t != "IMAGE", "No properties should have type IMAGE in schema v2"
        if t:
            assert t in _PROPERTY_TYPES, t
            kinds[t] = name
        if t not in ("NAME", "NAMESPACE", "DEPLOYER_IMAGE"):
            assert _has_path(values, name), f"property {name} lands on no chart value"
    assert {"NAME", "NAMESPACE", "DEPLOYER_IMAGE", "REPORTING_SECRET"} <= set(kinds)
    assert kinds["REPORTING_SECRET"] == "marketplace.gcp.reportingSecret"
    required = set(s["required"])
    assert required <= set(s["properties"])
    assert {kinds["NAME"], kinds["NAMESPACE"], kinds["REPORTING_SECRET"]} <= required


def test_the_gcp_deployer_builds_on_googles_helm_deployer():
    df = _text(MP, "gcp", "Dockerfile.deployer")
    froms = re.findall(r"^FROM\s+(\S+)", df, re.M)
    assert froms == ["gcr.io/cloud-marketplace-tools/k8s/deployer_helm/onbuild"]


# ── 5. the chart: Red Hat's file-level rules, Google's no-RBAC rule ───────────
_TEMPLATES = sorted(glob.glob(os.path.join(CHART, "templates", "**", "*.yaml"), recursive=True)
                    + glob.glob(os.path.join(CHART, "templates", "*.tpl")))


def _define(name):
    """The body of one named template in _helpers.tpl. The containers are defined there
    once and included by both layouts (P10.4: one pod, or high availability)."""
    src = _text(CHART, "templates", "_helpers.tpl")
    m = re.search(r'\{\{-? define "%s" -?\}\}(.*?)\{\{-? end -?\}\}\n\n' % re.escape(name),
                  src + "\n\n", re.S)
    assert m, name
    return m.group(1)


def test_the_chart_meets_chart_verifiers_file_rules():
    c = _yaml(CHART, "Chart.yaml")
    assert c["apiVersion"] == "v2"                                   # is-helm-v3
    assert c.get("kubeVersion")                                      # has-kubeversion
    assert c["annotations"].get("charts.openshift.io/name")          # required-annotations
    assert os.path.isfile(os.path.join(CHART, "README.md"))          # has-readme
    assert os.path.isfile(os.path.join(CHART, "templates", "NOTES.txt"))
    tests = glob.glob(os.path.join(CHART, "templates", "tests", "*.yaml"))
    assert tests and all('"helm.sh/hook": test' in _text(t) for t in tests)
    assert not os.path.isdir(os.path.join(CHART, "crds"))


@pytest.mark.parametrize("kind", ["CustomResourceDefinition", "CSIDriver", "ServiceAccount",
                                  "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"])
def test_the_chart_creates_no_crd_csi_driver_service_account_or_rbac(kind):
    """chart-verifier refuses CRDs and CSI drivers; Google's deployer refuses a chart that
    creates a ServiceAccount or RBAC. The hub needs none of them."""
    for t in _TEMPLATES:
        assert not re.search(rf"^kind:\s*{kind}\s*$", _text(t), re.M), (t, kind)


def test_the_application_resource_renders_only_where_its_crd_exists():
    src = _text(CHART, "templates", "application.yaml")
    assert '.Capabilities.APIVersions.Has "app.k8s.io/v1beta1/Application"' in src


def test_every_container_runs_the_one_hub_image():
    """images-are-certified checks every image the chart references; Google's deployer
    substitutes only the images its schema declares. One image, one helper."""
    for t in _TEMPLATES:
        for line in re.findall(r"^\s*image:\s*(.+)$", _text(t), re.M):
            assert 'include "overwatch.image"' in line, (t, line)


def test_the_chart_runs_under_the_restricted_scc():
    pod = _define("overwatch.podCommon")
    assert "runAsNonRoot: true" in pod and "RuntimeDefault" in pod
    assert "automountServiceAccountToken: false" in pod
    assert "if not $openshift" in pod, "runAsUser/fsGroup must be left to the SCC"
    hardening = _define("overwatch.containerSecurity")
    assert "allowPrivilegeEscalation: false" in hardening
    assert 'drop: ["ALL"]' in hardening and "readOnlyRootFilesystem: true" in hardening
    # every container carries the hardening, and every Deployment the pod settings
    for c in ("overwatch.hubContainer", "overwatch.workerContainer"):
        assert 'include "overwatch.containerSecurity"' in _define(c), c
    for t in _TEMPLATES:
        if re.search(r"^kind:\s*Deployment\s*$", _text(t), re.M):
            assert 'include "overwatch.podCommon"' in _text(t), t


def test_only_the_worker_gets_the_billing_settings():
    assert "CNAPP_MARKETPLACE" not in _define("overwatch.hubContainer")
    assert "CNAPP_MARKETPLACE" in _define("overwatch.workerContainer")
    # and nothing else in the chart sets one
    rest = "".join(_text(t) for t in _TEMPLATES).replace(
        _define("overwatch.workerContainer"), "")
    assert not re.search(r"name: CNAPP_MARKETPLACE", rest)


# ── 6. the UBI image: preflight's rules, and still built offline ──────────────
def _ubi():
    return _text(MP, "redhat", "Dockerfile.ubi")


def test_the_ubi_image_builds_on_ubi_from_the_offline_wheelhouse():
    df = _ubi()
    froms = re.findall(r"^FROM\s+(\S+)", df, re.M)
    assert froms and all(f == "registry.access.redhat.com/ubi9/python-312" for f in froms)
    installs = [ln for ln in df.splitlines() if "pip install" in ln and not ln.lstrip().startswith("#")]
    assert installs and all("--no-index" in ln and "--find-links" in ln for ln in installs)
    assert "wheelhouse" in df
    assert "hub.cnapp_server:create_app" in df and "--factory" in df


def test_the_ubi_image_carries_preflights_seven_labels_none_naming_red_hat():
    df = _ubi()
    labels = dict(re.findall(r'(\b[a-z][a-z0-9.\-]*)="([^"]*)"', df.split("LABEL", 1)[1]
                             .split("\nENV", 1)[0]))
    for key in ("name", "vendor", "version", "release", "summary", "description",
                "maintainer"):
        assert labels.get(key), f"HasRequiredLabel: {key}"
    for key in ("name", "vendor", "maintainer"):
        assert not re.search(r"red\s*hat", labels[key], re.I), f"HasNoProhibitedLabels: {key}"


def test_the_ubi_image_has_a_licence_and_runs_non_root_as_any_uid():
    df = _ubi()
    assert re.search(r"^COPY\s+LICENSE\s+/licenses/", df, re.M)
    users = re.findall(r"^USER\s+(\S+)", df, re.M)
    assert users and users[-1] == "1001", "RunAsNonRoot: the final USER is numeric, not root"
    assert "chgrp -R 0" in df and "chmod -R g=u" in df


def test_the_ubi_image_stays_under_preflights_layer_limit():
    df = _ubi().split("AS runtime", 1)[1]
    layers = len(re.findall(r"^(COPY|RUN|ADD)\b", df, re.M))
    assert layers < 20, layers


# ── 7. the egress is declared ─────────────────────────────────────────────────
def test_network_md_declares_every_marketplace_seam_as_opt_in():
    net = _text(ROOT, "NETWORK.md")
    rows = [ln for ln in net.splitlines() if ln.startswith("| Seam |")]
    for host in ("marketplaceapi.microsoft.com", "servicecontrol.googleapis.com",
                 "oauth2.googleapis.com", "169.254.169.254"):
        row = [r for r in rows if host in r]
        assert row, f"NETWORK.md has no seam row naming {host}"
        assert "off by default" in row[0], row[0]
