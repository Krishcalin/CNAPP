"""GCP AI checks: Vertex AI Workbench notebooks, notebook runtime templates, endpoints,
models and datasets.

Read from Cloud Asset Inventory: ``notebook_instances`` (user-managed Workbench instances
and managed runtimes), ``vertex_notebook_templates``, ``vertex_endpoints``,
``vertex_models``, ``vertex_datasets``.

A notebook is a VM with a browser shell on it that holds the data scientist's credentials
and the training data; the checks treat it as the privileged workstation it is.
"""
from __future__ import annotations

from typing import Dict, Tuple

from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord

SECTION = "GCP-AI"

_D = [
    G.define("GCP-AI-01", SECTION, "HIGH", G.BOUNDARY,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> --no-public-ip",
             "The Vertex AI Workbench instance has a public IP address. A notebook is a "
             "JupyterLab server on a VM that holds the user's Google credentials, the "
             "service account's token and whatever data was loaded for training; with a "
             "public address every port its firewall rules open is reachable from the "
             "internet, and Jupyter's own authentication is a single token. Workbench "
             "instances should sit on private addresses and be reached through the proxy "
             "or IAP.",
             "The notebook server and its credentials are reachable from the internet.",
             ("Recreate the instance with --no-public-ip (the address cannot be removed in place).",
              "Enable Private Google Access on the subnet so the notebook reaches Google APIs.",
              "Enforce compute.vmExternalIpAccess."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-02", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--metadata=notebook-disable-root=true",
             "Root access is enabled in the Workbench instance (notebook-disable-root is not "
             "true). A notebook user, or anyone who obtains the Jupyter token, can then "
             "install kernel modules, read every other user's files on the VM, and modify "
             "the metadata-server agent. Disabling root keeps a notebook compromise inside "
             "the notebook user's account.",
             "A notebook compromise is root on the VM.",
             ("Set notebook-disable-root=true in the instance metadata (recreate on older "
              "images).",
              "Grant sudo through OS Login only to administrators.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-03", SECTION, "LOW", G.INTEGRITY,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring",
             "The Workbench instance is not a Shielded VM with Secure Boot, vTPM and "
             "integrity monitoring. Notebooks run arbitrary user code by design, which is "
             "exactly the environment a persistent boot-level implant targets; Shielded VM "
             "is the one control that detects or refuses it without an agent.",
             "Boot-level compromise of the notebook VM goes undetected.",
             ("Recreate the instance with the Shielded VM options.",
              "Enforce compute.requireShieldedVm.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-04", SECTION, "LOW", G.AT_REST,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--disk-encryption=CMEK --kms-key=<KMS_KEY>",
             "The Workbench instance's disks are encrypted with a Google-managed key only. The "
             "boot and data disks hold training data, credentials and model artefacts; a "
             "customer-managed key lets the organization revoke access to them and audit "
             "every use, which regulated training data requires.",
             "The notebook's data cannot be revoked or audited through a key the organization holds.",
             ("Create a key and grant the Compute Engine service agent the encrypter/decrypter role.",
              "Recreate the instance with --disk-encryption=CMEK --kms-key=<KMS_KEY>.",
              "Scope to notebooks that process regulated data."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-05", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> --service-account=<DEDICATED_SA>",
             "The Workbench instance runs as the Compute Engine default service account. "
             "Everything the notebook's code calls, and anyone who reaches its metadata "
             "server, holds roles/editor on the project. A dedicated account with access to "
             "the datasets and the model registry it needs, and nothing else, is what keeps a "
             "notebook compromise from becoming a project compromise.",
             "A compromised notebook is a project editor.",
             ("Create a dedicated service account for the team's notebooks.",
              "Recreate the instance with --service-account=<DEDICATED_SA>.",
              "Remove roles/editor from the default account once nothing depends on it."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-06", SECTION, "LOW", G.BOUNDARY,
             "gcloud ai notebook-runtime-templates create --no-enable-internet-access ...",
             "The Colab Enterprise notebook runtime template enables internet access from the "
             "runtime. Code in a notebook can then exfiltrate loaded data to any host and "
             "pull packages from any index; with internet access off the runtime reaches "
             "Google APIs through Private Google Access and nothing else.",
             "Notebook code can send data anywhere on the internet.",
             ("Create a template with internet access disabled and Private Google Access on "
              "the subnet.",
              "Mirror required packages in Artifact Registry.",
              "Migrate runtimes to the new template."),
             "vertex_notebook_templates", "list Vertex AI notebook runtime templates"),
    G.define("GCP-AI-07", SECTION, "LOW", G.AT_REST,
             "gcloud ai endpoints create --encryption-kms-key-name=<KMS_KEY> ...",
             "The Vertex AI endpoint, model or dataset has no customer-managed encryption "
             "key. Model weights, training data and prediction logs are then encrypted with "
             "Google-managed keys only; a CMEK gives the organization revocation and audit "
             "over the AI assets that increasingly hold its most sensitive derived data.",
             "AI assets cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the resource's region and grant the Vertex AI service agent "
              "the encrypter/decrypter role.",
              "Recreate the resource with --encryption-kms-key-name=<KMS_KEY>.",
              "Scope to assets trained on or serving regulated data."),
             "vertex_endpoints", "list Vertex AI endpoints"),
    G.define("GCP-AI-08", SECTION, "LOW", G.PATCHING,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--metadata=notebook-upgrade-schedule='0 2 * * SUN'",
             "The user-managed Workbench instance has no upgrade schedule "
             "(notebook-upgrade-schedule is unset). The notebook image carries JupyterLab, "
             "the kernels, CUDA and the OS, and Google ships patched images on its own "
             "cadence; without a schedule the instance runs the image it was created with "
             "until someone upgrades it by hand, so every JupyterLab and kernel "
             "vulnerability published since is live on a VM that holds the data scientist's "
             "credentials and the training data. Prisma Cloud and Prowler both flag it.",
             "The notebook runs an unpatched JupyterLab image indefinitely.",
             ("Set a weekly schedule: gcloud notebooks instances update <INSTANCE> "
              "--location=<ZONE> --metadata=notebook-upgrade-schedule='0 2 * * SUN'.",
              "Keep the data disk separate from the boot disk so an upgrade keeps the work.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-09", SECTION, "LOW", G.CONFIG,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--metadata=idle-timeout-seconds=3600",
             "The user-managed Workbench instance has no idle shutdown "
             "(idle-timeout-seconds is unset or 0). An idle notebook is a running VM with a "
             "live service-account token on its metadata server, the user's cached "
             "credentials in the home directory and the dataset still on disk, reachable "
             "through the proxy for as long as it runs; one left on over a weekend is a "
             "weekend in which a stolen Jupyter token or a proxy session works. Idle shutdown "
             "ends the exposure when the person stops using it, and the cost with it.",
             "A forgotten notebook keeps its credentials and data live around the clock.",
             ("Set it: gcloud notebooks instances update <INSTANCE> --location=<ZONE> "
              "--metadata=idle-timeout-seconds=3600.",
              "Apply the same through the team's notebook template.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-10", SECTION, "MEDIUM", G.AUTHZ,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--metadata=proxy-mode=mail,proxy-user-mail=<USER>",
             "The user-managed Workbench instance's JupyterLab is in project-editors access "
             "mode (proxy-mode=project_editors), so every principal holding roles/editor or "
             "roles/owner on the project can open the notebook through the proxy, run code as "
             "the notebook's service account and read whatever the data scientist loaded. "
             "Editor is the role the default service accounts and most engineers hold; the "
             "notebook becomes a shared shell on a privileged identity. Single-user mode "
             "(proxy-mode=mail) binds the proxy to one Google identity.",
             "Every project editor can run code in the notebook as its service account.",
             ("Access mode cannot be changed in place: recreate the instance with "
              "--metadata=proxy-mode=mail,proxy-user-mail=<USER>.",
              "Migrate the data disk to the new instance.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-11", SECTION, "LOW", G.AT_REST,
             "gcloud ai models upload --encryption-kms-key-name=<KMS_KEY> ...",
             "The Vertex AI model has no customer-managed encryption key. Model weights are "
             "the distilled form of the training data and of the organization's investment "
             "in it, and a model exported or copied from the registry carries both; a CMEK "
             "lets the organization revoke access to every stored copy and see each "
             "decryption in the KMS audit log, which is the only revocation available once "
             "the artefact exists in Google's storage. CloudSploit carries this check.",
             "Model weights cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the model's region and grant the Vertex AI service agent the "
              "encrypter/decrypter role.",
              "Re-upload the model with --encryption-kms-key-name=<KMS_KEY> and delete the "
              "unencrypted version.",
              "Scope to models trained on regulated data."),
             "vertex_models", "list Vertex AI models"),
    G.define("GCP-AI-12", SECTION, "LOW", G.AT_REST,
             "gcloud ai datasets create --encryption-kms-key-name=<KMS_KEY> ...",
             "The Vertex AI dataset has no customer-managed encryption key. A managed dataset "
             "is a copy of the training data held in Vertex AI's own storage, outside the "
             "bucket or table it was imported from and outside whatever CMEK protected it "
             "there; without its own key it is encrypted with Google-managed keys only, and "
             "the organization has no way to revoke access to it or to audit who read it. "
             "CloudSploit and Checkov (CKV_GCP_92) carry this check.",
             "A copy of the training data cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the dataset's region and grant the Vertex AI service agent the "
              "encrypter/decrypter role.",
              "Recreate the dataset with --encryption-kms-key-name=<KMS_KEY> and re-import.",
              "Scope to datasets holding regulated data."),
             "vertex_datasets", "list Vertex AI datasets"),
    G.define("GCP-AI-13", SECTION, "LOW", G.LEAST_FUNC,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--metadata=notebook-disable-terminal=true",
             "The user-managed Workbench instance allows the JupyterLab terminal "
             "(notebook-disable-terminal is not true). The terminal is a shell on the VM as "
             "the notebook user, with the service account's token on the metadata server and "
             "gcloud installed; from it the user, or anyone holding the Jupyter session, "
             "installs tools, reads other users' files on the VM and uses the account against "
             "the project in ways a notebook cell would make visible. Prowler flags it; "
             "disabling the terminal keeps the instance to running notebooks.",
             "Anyone with the notebook session has an interactive shell on the VM.",
             ("Set notebook-disable-terminal=true in the instance metadata.",
              "Grant shell access through OS Login to administrators only.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-14", SECTION, "LOW", G.LEAST_FUNC,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--metadata=notebook-disable-downloads=true",
             "The user-managed Workbench instance allows file downloads from JupyterLab "
             "(notebook-disable-downloads is not true). The notebook holds the training data "
             "and whatever the user pulled from BigQuery and Cloud Storage; the download "
             "button moves it to a laptop outside every control the project has (VPC Service "
             "Controls, DLP, audit logs on the source). Prowler flags it; disabling downloads "
             "keeps the data on the instance, where it is governed.",
             "Loaded training data can be taken off the platform through the browser.",
             ("Set notebook-disable-downloads=true in the instance metadata.",
              "Provide a governed export path (a reviewed bucket) for results that must leave.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-15", SECTION, "LOW", G.LEAST_FUNC,
             "gcloud services disable generativelanguage.googleapis.com --project=<PROJECT>",
             "The Generative Language API (the Gemini Developer API) is enabled on the "
             "project. It is the consumer-grade path to Gemini: API-key authenticated, "
             "outside Vertex AI's CMEK, VPC Service Controls, data-residency and access-"
             "transparency controls, and governed by different data-use terms. Code in the "
             "project can then send prompts, documents and customer data to it with an API "
             "key and no IAM identity, which is the shadow-AI path the organization's AI "
             "governance does not see. Prowler flags it; Vertex AI's Gemini endpoints serve "
             "the same models under the project's controls.",
             "Data can be sent to Gemini through an API-key path outside the organization's AI controls.",
             ("Confirm nothing uses it, then disable it: gcloud services disable "
              "generativelanguage.googleapis.com --project=<PROJECT>.",
              "Move workloads to Vertex AI (aiplatform.googleapis.com) under IAM, CMEK and "
              "VPC Service Controls.",
              "Restrict it with the organization policy serviceuser.services."),
             "enabled_services", "list enabled APIs"),
]
DEFS = {d.id: d for d in _D}


def _is_user_managed(rec: AssetRecord) -> bool:
    return rec.asset_type == "notebooks.googleapis.com/Instance"


def _nb_public_ip(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime (no public address)"
    v = G.prop(rec, "noPublicIp")
    if v is None:
        return "FAIL", "noPublicIp not set (public address by default)"
    return ("PASS", "no public IP") if v else ("FAIL", "public IP address")


def _nb_root(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime"
    v = (G.prop(rec, "metadata") or {}).get("notebook-disable-root")
    return ("PASS", "root disabled") if G.truthy(v) else ("FAIL", "root access enabled")


def _nb_shielded(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime"
    cfg = G.prop(rec, "shieldedInstanceConfig")
    if not cfg:
        return "FAIL", "not a Shielded VM"
    missing = [k for k in ("enableSecureBoot", "enableVtpm", "enableIntegrityMonitoring")
               if not cfg.get(k)]
    return ("FAIL", "Shielded VM options off: " + ", ".join(missing)) if missing else \
        ("PASS", "Shielded VM")


def _nb_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if str(G.prop(rec, "diskEncryption") or "") == "CMEK" and G.prop(rec, "kmsKey"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _nb_sa(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime"
    sa = G.prop(rec, "serviceAccount")
    if not sa:
        return "FAIL", "no service account set (default compute account)"
    if G.is_default_service_account(str(sa)):
        return "FAIL", f"runs as default service account {sa}"
    return "PASS", f"dedicated service account {sa}"


def _template_internet(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "networkSpec", "enableInternetAccess")
    if v is None:
        return "WARN", "networkSpec.enableInternetAccess not stated"
    return ("FAIL", "internet access enabled") if v else ("PASS", "no internet access")


def _vertex_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "encryptionSpec", "kmsKeyName"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _nb_metadata(rec: AssetRecord) -> dict:
    md = G.prop(rec, "metadata")
    return md if isinstance(md, dict) else {}


def _nb_upgrade_schedule(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime (upgrades managed by Google)"
    if str(_nb_metadata(rec).get("notebook-upgrade-schedule") or "").strip():
        return "PASS", "upgrade schedule set"
    return "FAIL", "no upgrade schedule"


def _nb_idle_shutdown(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime (idle shutdown managed by the runtime)"
    v = str(_nb_metadata(rec).get("idle-timeout-seconds") or "").strip()
    if not v:
        return "FAIL", "no idle shutdown"
    try:
        n = int(v)
    except ValueError:
        return "WARN", f"idle-timeout-seconds unreadable ({v!r})"
    return ("FAIL", "idle shutdown off (0)") if n <= 0 else ("PASS", f"idle shutdown after {n}s")


def _nb_access_mode(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime (single-user by design)"
    mode = str(_nb_metadata(rec).get("proxy-mode") or "").strip().lower()
    if not mode:
        return "WARN", "proxy-mode not stated (the platform default applies)"
    if mode == "project_editors":
        return "FAIL", "access mode project_editors"
    if mode == "mail":
        return "PASS", "single-user access mode"
    return "PASS", f"access mode {mode} (access follows the service account's IAM)"


def _nb_terminal(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime"
    if G.truthy(_nb_metadata(rec).get("notebook-disable-terminal")):
        return "PASS", "terminal disabled"
    return "FAIL", "JupyterLab terminal enabled"


def _nb_downloads(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime"
    if G.truthy(_nb_metadata(rec).get("notebook-disable-downloads")):
        return "PASS", "file downloads disabled"
    return "FAIL", "file downloads enabled"


GENERATIVE_LANGUAGE_API = "generativelanguage.googleapis.com"


def _gemini_api(rec: AssetRecord) -> Tuple[str, str]:
    name = str(G.prop(rec, "name") or rec.id)
    if not name.endswith(GENERATIVE_LANGUAGE_API):
        return "PASS", "other service"
    state = str(G.prop(rec, "state") or "")
    if not state:
        return "WARN", "state not stated"
    return ("FAIL", "Generative Language API enabled") if state == "ENABLED" else \
        ("PASS", f"Generative Language API {state}")


CHECKS: Dict[str, tuple] = {
    "GCP-AI-01": ("notebook_instances", _nb_public_ip),
    "GCP-AI-02": ("notebook_instances", _nb_root),
    "GCP-AI-03": ("notebook_instances", _nb_shielded),
    "GCP-AI-04": ("notebook_instances", _nb_cmek),
    "GCP-AI-05": ("notebook_instances", _nb_sa),
    "GCP-AI-06": ("vertex_notebook_templates", _template_internet),
    "GCP-AI-07": ("vertex_endpoints", _vertex_cmek),
    "GCP-AI-08": ("notebook_instances", _nb_upgrade_schedule),
    "GCP-AI-09": ("notebook_instances", _nb_idle_shutdown),
    "GCP-AI-10": ("notebook_instances", _nb_access_mode),
    "GCP-AI-11": ("vertex_models", _vertex_cmek),
    "GCP-AI-12": ("vertex_datasets", _vertex_cmek),
    "GCP-AI-13": ("notebook_instances", _nb_terminal),
    "GCP-AI-14": ("notebook_instances", _nb_downloads),
    "GCP-AI-15": ("enabled_services", _gemini_api),
}
PROJECT_CHECKS: Dict[str, tuple] = {}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
