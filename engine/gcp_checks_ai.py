"""GCP AI checks: Vertex AI Workbench notebooks, notebook runtime templates, endpoints,
models and datasets, Vector Search and the feature stores.

Read from Cloud Asset Inventory: ``notebook_instances`` (Workbench instances and managed
runtimes), ``vertex_notebook_templates``, ``vertex_endpoints``, ``vertex_models``,
``vertex_datasets``, ``vertex_index_endpoints``, ``vertex_indexes``,
``vertex_feature_stores``.

A notebook is a VM with a browser shell on it that holds the data scientist's credentials
and the training data; the checks treat it as the privileged workstation it is.

TWO SHAPES OF ONE ASSET TYPE. ``notebooks.googleapis.com/Instance`` is the user-managed
notebook in the v1 API (``noPublicIp``, ``serviceAccount``, ``metadata`` at the top) and the
Workbench instance in the v2 API, which Cloud Asset Inventory now documents for the type:
the VM's settings live under ``gceSetup`` (``disablePublicIp``, ``serviceAccounts[]``,
``shieldedInstanceConfig``, ``bootDisk``, ``metadata``). A check that probes the v1 fields on
a v2 record finds nothing and FAILED every modern Workbench instance whatever its settings,
so the record's own shape decides which fields are read (``_is_v2``), never one shape
probed on the other's record.

Vector Search and the feature stores are read as configuration only: no vector, feature
value or query is read (D8), and the Vector Search messages say so.

The AI blast radius (an endpoint's or a notebook's service account reaching a project
administrator or a classified store) is decided on the access graph: ``GCP-AI-21`` and
``GCP-AI-22`` in ``engine/gcp_graph``.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from engine import gcp_common as G
from engine.gcp_checks_serverless import secret_env_names
from engine.gcp_inventory import AssetRecord

SECTION = "GCP-AI"

_D = [
    G.define("GCP-AI-01", SECTION, "HIGH", G.BOUNDARY,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> --no-public-ip",
             "The Vertex AI Workbench instance has a public IP address. A notebook is a "
             "JupyterLab server on a VM that holds the user's Google credentials, the "
             "service account's token and whatever data was loaded for training. With a "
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
             "A notebook compromise gives root on the VM.",
             ("Set notebook-disable-root=true in the instance metadata (recreate on older "
              "images).",
              "Grant sudo through OS Login only to administrators.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-03", SECTION, "LOW", G.INTEGRITY,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring",
             "The Workbench instance is not a Shielded VM with Secure Boot, vTPM and "
             "integrity monitoring. Notebooks run arbitrary user code by design. That is "
             "exactly the environment a persistent boot-level implant targets. Shielded VM "
             "is the one control that detects or refuses it without an agent.",
             "Boot-level compromise of the notebook VM is not detected.",
             ("Recreate the instance with the Shielded VM options.",
              "Enforce compute.requireShieldedVm.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-04", SECTION, "LOW", G.AT_REST,
             "gcloud notebooks instances create <INSTANCE> --location=<ZONE> "
             "--disk-encryption=CMEK --kms-key=<KMS_KEY>",
             "The Workbench instance's disks are encrypted with a Google-managed key only. The "
             "boot and data disks hold training data, credentials and model artefacts. A "
             "customer-managed key lets the organization revoke access to them and audit "
             "every use. Regulated training data requires this.",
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
             "A compromised notebook has project editor rights.",
             ("Create a dedicated service account for the team's notebooks.",
              "Recreate the instance with --service-account=<DEDICATED_SA>.",
              "Remove roles/editor from the default account once nothing depends on it."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-06", SECTION, "LOW", G.BOUNDARY,
             "gcloud ai notebook-runtime-templates create --no-enable-internet-access ...",
             "The Colab Enterprise notebook runtime template enables internet access from the "
             "runtime. Code in a notebook can then exfiltrate loaded data to any host and "
             "pull packages from any index. With internet access off the runtime reaches "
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
             "Google-managed keys only. A CMEK lets the organization revoke access to and "
             "audit the AI assets, which more and more hold its most sensitive derived data.",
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
             "the kernels, CUDA and the OS. Google releases patched images on its own "
             "timetable. Without a schedule the instance runs the image it was created with "
             "until someone upgrades it by hand. Every JupyterLab and kernel vulnerability "
             "published since then is present on a VM that holds the data scientist's "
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
             "valid service-account token on its metadata server, the user's cached "
             "credentials in the home directory and the dataset still on disk. It is reachable "
             "through the proxy for as long as it runs. If it is left on over a weekend, a "
             "stolen Jupyter token or a proxy session works for that whole weekend. Idle "
             "shutdown ends the exposure, and the cost, when the person stops using it.",
             "A forgotten notebook keeps its credentials and data available all day and all night.",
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
             "Editor is the role the default service accounts and most engineers hold. The "
             "notebook becomes a shell they all share on a privileged identity. Single-user mode "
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
             "a compact form of the training data and of the organization's investment "
             "in it. A model exported or copied from the registry contains both. A CMEK "
             "lets the organization revoke access to every stored copy and see each "
             "decryption in the KMS audit log. That is the only revocation available once "
             "the artefact exists in Google's storage. CloudSploit has this check.",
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
             "there. Without its own key it is encrypted with Google-managed keys only, and "
             "the organization has no way to revoke access to it or to audit who read it. "
             "CloudSploit and Checkov (CKV_GCP_92) have this check.",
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
             "gcloud installed. From it the user, or anyone holding the Jupyter session, "
             "installs tools, reads other users' files on the VM and uses the account against "
             "the project in ways a notebook cell would make visible. Prowler flags it. "
             "Disabling the terminal limits the instance to running notebooks.",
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
             "and whatever the user loaded from BigQuery and Cloud Storage. The download "
             "button moves it to a laptop outside every control the project has (VPC Service "
             "Controls, DLP, audit logs on the source). Prowler flags it. Disabling downloads "
             "keeps the data on the instance, where it is governed.",
             "Loaded training data can be taken off the platform through the browser.",
             ("Set notebook-disable-downloads=true in the instance metadata.",
              "Provide a governed export path (a reviewed bucket) for results that must leave.",
              "Re-run the scan."),
             "notebook_instances", "list Workbench instances"),
    G.define("GCP-AI-15", SECTION, "LOW", G.LEAST_FUNC,
             "gcloud services disable generativelanguage.googleapis.com --project=<PROJECT>",
             "The Generative Language API (the Gemini Developer API) is enabled on the "
             "project. It is the consumer-grade path to Gemini. It authenticates with an API "
             "key. It is outside Vertex AI's CMEK, VPC Service Controls, data-residency and "
             "access-transparency controls, and different data-use terms apply to it. Code in "
             "the project can then send prompts, documents and customer data to it with an API "
             "key and no IAM identity. This is the shadow-AI path that the organization's AI "
             "governance does not see. Prowler flags it. Vertex AI's Gemini endpoints serve "
             "the same models under the project's controls.",
             "Data can be sent to Gemini through an API-key path outside the organization's AI controls.",
             ("Confirm nothing uses it, then disable it: gcloud services disable "
              "generativelanguage.googleapis.com --project=<PROJECT>.",
              "Move workloads to Vertex AI (aiplatform.googleapis.com) under IAM, CMEK and "
              "VPC Service Controls.",
              "Restrict it with the organization policy serviceuser.services."),
             "enabled_services", "list enabled APIs"),
]
_D += [
    G.define("GCP-AI-16", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud ai endpoints create --region=<REGION> --display-name=<NAME> "
             "--network=projects/<PROJECT_NUMBER>/global/networks/<NETWORK>",
             "The Vertex AI endpoint is served on the public endpoint: it is peered to no VPC "
             "network and has no Private Service Connect. IAM still decides who may call "
             "predict, but a stolen token or service-account key for anyone holding "
             "aiplatform.endpoints.predict works from any network. Only one credential then "
             "stands between the internet and the model, with whatever it was trained on and "
             "whatever tools it controls. A private endpoint limits callers to the network "
             "the organization controls.",
             "A leaked credential can query the model from anywhere.",
             ("Create a private endpoint (VPC peering or Private Service Connect) and "
              "redeploy the model to it. The network cannot be changed on an existing "
              "endpoint.",
              "Restrict aiplatform.googleapis.com with VPC Service Controls.",
              "Move clients to the private endpoint and delete the public one."),
             "vertex_endpoints", "list Vertex AI endpoints"),
    G.define("GCP-AI-17", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud ai endpoints deploy-model <ENDPOINT> --region=<REGION> --model=<MODEL> "
             "--display-name=<NAME> --service-account=<DEDICATED_SA>",
             "A model deployed on the Vertex AI endpoint runs as the Compute Engine default "
             "service account, or names no service account at all. A custom serving container "
             "runs arbitrary code with that identity's token on its metadata server. The "
             "default account holds roles/editor on the project unless an organization policy "
             "stopped the grant. An unnamed account is a Google-managed service agent "
             "whose project-wide grants are Google's to define and are not decided here. A "
             "dedicated account scoped to the model's own artefacts is what limits the harm "
             "from a poisoned model or a hijacked tool call.",
             "Code in the serving container acts with a broad or unknown project identity.",
             ("Create a dedicated service account for the model with read access to its own "
              "artefacts only.",
              "Redeploy the model with --service-account=<DEDICATED_SA> and undeploy the old "
              "deployment.",
              "Re-run the scan."),
             "vertex_endpoints", "list Vertex AI endpoints"),
    G.define("GCP-AI-18", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud ai index-endpoints create --region=<REGION> --display-name=<NAME> "
             "--network=projects/<PROJECT_NUMBER>/global/networks/<NETWORK>",
             "The Vector Search index endpoint has its public endpoint enabled, so the "
             "nearest-neighbour API over the RAG application's corpus answers on a public "
             "domain. Anyone holding a credential with aiplatform.indexEndpoints.findNeighbors "
             "queries the vectors, and the documents' identifiers and restricts they return, "
             "from any network. This check reads the endpoint's configuration only. The "
             "vectors are not read.",
             "The retrieval corpus can be queried from any network.",
             ("Create a private index endpoint (VPC peering or Private Service Connect).",
              "Deploy the index to it and undeploy it from the public endpoint.",
              "Restrict aiplatform.googleapis.com with VPC Service Controls."),
             "vertex_index_endpoints", "list Vector Search index endpoints"),
    G.define("GCP-AI-19", SECTION, "LOW", G.AT_REST,
             "gcloud ai feature-online-stores create <STORE> --region=<REGION> "
             "--encryption-kms-key-name=<KMS_KEY>",
             "The Vertex AI feature store has no customer-managed encryption key. Feature "
             "values are the derived customer data a model is served from (aggregates, "
             "embeddings, profile attributes) held in Vertex AI's own storage. Without a CMEK "
             "they are encrypted with Google-managed keys only, and the organization cannot "
             "revoke access to them or audit their decryption.",
             "Served feature data cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the store's region and grant the Vertex AI service agent the "
              "encrypter/decrypter role.",
              "Create a new store with the key and migrate the feature views to it.",
              "Scope to stores serving regulated data."),
             "vertex_feature_stores", "list Vertex AI feature stores"),
    G.define("GCP-AI-20", SECTION, "LOW", G.AT_REST,
             "gcloud ai indexes create --region=<REGION> --display-name=<NAME> "
             "--metadata-file=<FILE> --encryption-kms-key-name=<KMS_KEY>",
             "The Vector Search index has no customer-managed encryption key. The index holds "
             "the embeddings of the corpus a RAG application answers from. The documents can "
             "be partly rebuilt from them. Without a CMEK they are encrypted with "
             "Google-managed keys only, with no revocation and no audit of their use that the "
             "organization controls. This check reads the index's configuration. The vectors "
             "are not read.",
             "The corpus's embeddings cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the index's region and grant the Vertex AI service agent the "
              "encrypter/decrypter role.",
              "Rebuild the index with the key and redeploy it.",
              "Scope to indexes built from regulated documents."),
             "vertex_indexes", "list Vector Search indexes"),
    # Agents (aiplatform v1 ReasoningEngine, dialogflow v3 Agent). gcloud has no command
    # group for Agent Engine or for Dialogflow CX, so each fix names the gcloud step that
    # exists and the API field the change is made through.
    G.define("GCP-AI-23", SECTION, "LOW", G.AT_REST,
             "gcloud kms keys create <KEY> --keyring=<KEYRING> --location=<REGION> "
             "--purpose=encryption, then recreate the agent with encryptionSpec.kmsKeyName "
             "set to that key (CreateReasoningEngine)",
             "The Vertex AI Agent Engine agent has no customer-managed encryption key. The "
             "ReasoningEngine's encryptionSpec, when set, protects the agent and all its "
             "sub-resources (its sessions and memories among them) with a key the "
             "organization holds. Without it they are encrypted with Google-managed keys only, "
             "so the organization cannot revoke access to them or audit their decryption. This "
             "check reads the agent's configuration. No session or memory is read.",
             "An agent's stored conversations cannot be revoked or audited through a key the "
             "organization holds.",
             ("Create a key in the agent's region and grant the Vertex AI service agent the "
              "encrypter/decrypter role on it.",
              "Recreate the agent with encryptionSpec.kmsKeyName set to the key, and move its "
              "traffic to the new agent.",
              "Re-run the scan."),
             "vertex_agent_engines", "list Vertex AI Agent Engine agents"),
    G.define("GCP-AI-24", SECTION, "MEDIUM", G.CRED_ROTATION,
             "gcloud secrets create <SECRET> --data-file=-, then move the variable from "
             "spec.deploymentSpec.env to spec.deploymentSpec.secretEnv (UpdateReasoningEngine)",
             "The Vertex AI Agent Engine agent sets an environment variable whose name says it "
             "is a secret (a key, token, password or credential) with a literal value. The "
             "deployment spec, with every variable's value, is returned to anyone who can read "
             "the agent, and it is exported by Cloud Asset Inventory. An agent's tools run with "
             "that credential, and a prompt injection that reaches a tool can use it. "
             "secretEnv reads the value from Secret Manager instead, which keeps it out of "
             "configuration and audits every read. This check matches the variable NAME only "
             "and never records the value.",
             "A credential the agent uses is readable by everyone who can view its "
             "configuration.",
             ("Create the secret in Secret Manager and grant the AI Platform service agent "
              "roles/secretmanager.secretAccessor on it.",
              "Update the agent so the variable is in secretEnv (secretRef to the secret) and "
              "not in env, then rotate the exposed credential.",
              "Re-run the scan."),
             "vertex_agent_engines", "list Vertex AI Agent Engine agents"),
    G.define("GCP-AI-25", SECTION, "MEDIUM", G.CONFIG,
             "gcloud logging buckets update _Default --location=global "
             "--retention-days=<DAYS>, then set the agent's securitySettings to a "
             "SecuritySettings with redaction and retention (agents.patch, "
             "updateMask=securitySettings)",
             "The Dialogflow CX agent writes conversations to logs (Cloud Logging, or "
             "Dialogflow interaction logging) and names no security settings. Google's "
             "security settings are what control how data is redacted in Cloud Logging and in "
             "the conversation history, and how long it is kept. Without them, what end users "
             "type (account numbers, addresses, health details) is logged as it was said, "
             "under the log bucket's own retention, and is readable by everyone who can read "
             "those logs. The check also reads each intent and form parameter's redact flag, "
             "and its entity type's, and says how many are redacted and which are not; the "
             "verdict rests on the security settings.",
             "End users' conversations are kept in logs with no agent-level redaction or "
             "retention policy.",
             ("Create a SecuritySettings in the agent's location with a redaction strategy "
              "(Sensitive Data Protection templates) and a retention window.",
              "Set it on the agent (Agent settings, Security; or agents.patch with "
              "updateMask=securitySettings).",
              "If the logs are not needed, turn Cloud Logging and interaction logging off."),
             "dialogflow_agents", "list Dialogflow CX agents"),
]
DEFS = {d.id: d for d in _D}


def _is_user_managed(rec: AssetRecord) -> bool:
    return rec.asset_type == "notebooks.googleapis.com/Instance"


def _is_v2(rec: AssetRecord) -> bool:
    """A Workbench instance in the v2 API's shape: its VM settings are under ``gceSetup``."""
    return _is_user_managed(rec) and isinstance(rec.data, dict) and "gceSetup" in rec.data


def _gce(rec: AssetRecord, *path: str):
    return G.prop(rec, "gceSetup", *path)


def _nb_public_ip(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime (no public address)"
    if _is_v2(rec):
        v = _gce(rec, "disablePublicIp")
        if v is None:
            return "FAIL", "gceSetup.disablePublicIp not set (public address by default)"
        return ("PASS", "no public IP") if v else ("FAIL", "public IP address")
    v = G.prop(rec, "noPublicIp")
    if v is None:
        return "FAIL", "noPublicIp not set (public address by default)"
    return ("PASS", "no public IP") if v else ("FAIL", "public IP address")


def _nb_root(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime"
    v = _nb_metadata(rec).get("notebook-disable-root")
    return ("PASS", "root disabled") if G.truthy(v) else ("FAIL", "root access enabled")


def _nb_shielded(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime"
    cfg = _gce(rec, "shieldedInstanceConfig") if _is_v2(rec) else \
        G.prop(rec, "shieldedInstanceConfig")
    if not cfg:
        return "FAIL", "not a Shielded VM"
    missing = [k for k in ("enableSecureBoot", "enableVtpm", "enableIntegrityMonitoring")
               if not cfg.get(k)]
    return ("FAIL", "Shielded VM options off: " + ", ".join(missing)) if missing else \
        ("PASS", "Shielded VM")


def _nb_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if _is_v2(rec):
        disks = [_gce(rec, "bootDisk") or {}] + list(_gce(rec, "dataDisks") or [])
        plain = [i for i, d in enumerate(disks)
                 if not (str(d.get("diskEncryption") or "") == "CMEK" and d.get("kmsKey"))]
        if not plain:
            return "PASS", "customer-managed key on the boot and data disks"
        return "FAIL", ("Google-managed encryption only on the "
                        + ("boot disk" if 0 in plain else f"{len(plain)} data disk(s)"))
    if str(G.prop(rec, "diskEncryption") or "") == "CMEK" and G.prop(rec, "kmsKey"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _nb_sa(rec: AssetRecord) -> Tuple[str, str]:
    if not _is_user_managed(rec):
        return "PASS", "managed runtime"
    if _is_v2(rec):
        emails = [str(a.get("email") or "") for a in _gce(rec, "serviceAccounts") or []]
        emails = [e for e in emails if e]
        if not emails:
            return "FAIL", "no service account set (default compute account)"
        default = [e for e in emails if G.is_default_service_account(e)]
        if default:
            return "FAIL", f"runs as default service account {default[0]}"
        return "PASS", f"dedicated service account {emails[0]}"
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
    md = _gce(rec, "metadata") if _is_v2(rec) else G.prop(rec, "metadata")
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
    if _is_v2(rec) and not str(_nb_metadata(rec).get("proxy-mode") or "").strip():
        # A Workbench instance's owner is set by instanceOwners, which the API takes on
        # create and never returns: who may open it is not in the record.
        return "WARN", ("access mode not stated (a Workbench instance's owners are input-only "
                        "and are not returned by the API)")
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


#: Every Vector Search message says the vectors were not read (D8).
VECTORS_NOT_READ = "configuration only; the vectors are not read"


def _private_network(rec: AssetRecord) -> Optional[str]:
    """How an endpoint is reached privately: VPC peering (``network``) or Private Service
    Connect; None when it is not."""
    if G.prop(rec, "network"):
        return "VPC peering"
    if G.prop(rec, "privateServiceConnectConfig", "enablePrivateServiceConnect") is True or \
            G.prop(rec, "enablePrivateServiceConnect") is True:
        return "Private Service Connect"
    return None


def _endpoint_public(rec: AssetRecord) -> Tuple[str, str]:
    how = _private_network(rec)
    if how:
        return "PASS", f"private endpoint ({how})"
    # The API documents the absence: with neither a network nor Private Service Connect the
    # endpoint is served on the public endpoint.
    dedicated = " (dedicated public endpoint)" if G.prop(rec, "dedicatedEndpointEnabled") else ""
    return "FAIL", f"served on the public endpoint{dedicated}"


def _endpoint_identity(rec: AssetRecord) -> Tuple[str, str]:
    models = G.prop(rec, "deployedModels") or []
    if not models:
        return "PASS", "no model is deployed"
    default, unset = [], []
    for m in models:
        sa = str(m.get("serviceAccount") or "")
        label = str(m.get("displayName") or m.get("id") or "?")
        if not sa:
            unset.append(label)
        elif G.is_default_service_account(sa):
            default.append(f"{label} ({sa})")
    if default:
        return "FAIL", "deployed model(s) run as the default compute account: " + ", ".join(default)
    if unset:
        return "WARN", ("deployed model(s) " + ", ".join(unset) + " name no service account: "
                        "they run as a Google-managed service agent whose grants are not decided")
    return "PASS", "every deployed model runs as a dedicated service account"


def _index_endpoint_public(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "publicEndpointEnabled") is True:
        domain = G.prop(rec, "publicEndpointDomainName")
        return "FAIL", (f"public endpoint enabled{f' ({domain})' if domain else ''}; "
                        f"{VECTORS_NOT_READ}")
    how = _private_network(rec)
    if how:
        return "PASS", f"private endpoint ({how}); {VECTORS_NOT_READ}"
    if G.prop(rec, "publicEndpointEnabled") is False:
        return "PASS", f"no public endpoint; {VECTORS_NOT_READ}"
    return "WARN", (f"the record states neither a public endpoint nor a VPC network or Private "
                    f"Service Connect; {VECTORS_NOT_READ}")


def _index_cmek(rec: AssetRecord) -> Tuple[str, str]:
    status, msg = _vertex_cmek(rec)
    return status, f"{msg}; {VECTORS_NOT_READ}"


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


def _agent_secret_env(rec: AssetRecord) -> Tuple[str, str]:
    """aiplatform v1 ReasoningEngineSpecDeploymentSpec.env: {name, value} pairs; a secret
    held through Secret Manager is in secretEnv, never here. Names only."""
    env = G.prop(rec, "spec", "deploymentSpec", "env") or []
    literal = {str(e.get("name")): e.get("value") for e in env if isinstance(e, dict)}
    names = secret_env_names(literal)
    if names:
        return "FAIL", "literal values in secret-named variables: " + ", ".join(names)
    if not G.prop(rec, "spec", "deploymentSpec"):
        return "PASS", "no deployment spec, so no environment variable is set"
    return "PASS", "no secret-named variable holds a literal value"


_CX_NAME = re.compile(r"^//dialogflow\.googleapis\.com/projects/([^/]+)/locations/([^/]+)"
                      r"/agents/([^/]+)$")

#: The declared reads of the snapshot being judged (engine/gcp_reads), bound by
#: ``gcp_checks.evaluate``: GCP-AI-25 reads an agent's parameters from them.
_READS: Dict[str, Optional[dict]] = {"value": None}


def bind(snap) -> None:
    """Called by ``gcp_checks.evaluate`` before the checks run."""
    _READS["value"] = getattr(snap, "reads", None)


def cx_agent(rec: AssetRecord) -> Optional[Tuple[str, str, str]]:
    """(project, location, agent) of a Dialogflow CX agent record, or None."""
    m = _CX_NAME.match(rec.id)
    return (m.group(1), m.group(2), m.group(3)) if m else None


def cx_logging_on(rec: AssetRecord) -> List[str]:
    """dialogflow v3 Agent: advancedSettings.loggingSettings.enableStackdriverLogging
    ("Enables Google Cloud Logging") and enableInteractionLogging ("Enables DF Interaction
    logging"), and the deprecated top-level enableStackdriverLogging. A boolean left false
    is omitted from the record (proto3 JSON), so an absent flag is off."""
    logging = G.prop(rec, "advancedSettings", "loggingSettings") or {}
    return [n for n, v in (("Cloud Logging", logging.get("enableStackdriverLogging")
                            or G.prop(rec, "enableStackdriverLogging")),
                           ("interaction logging", logging.get("enableInteractionLogging")))
            if v is True]


def _cx_rows(name: str, key: str) -> Tuple[Optional[list], str]:
    rows = (_READS["value"] or {}).get(name)
    if rows is None:
        return None, ("not read: the session has no API read source (grant "
                      "roles/dialogflow.reader and scan through the hub)")
    row = next((r for r in rows if r.get("target") == key), None)
    if row is None or "items" not in row:
        return None, f"could not be read: {(row or {}).get('gap') or 'no answer recorded'}"
    return list(row["items"] or ()), ""


def _cx_redaction(rec: AssetRecord) -> str:
    """What the agent's intent and form parameters redact, from engine/gcp_reads'
    dialogflow_* reads. Google: "the parameter content is subject to redaction if either
    parameter level redaction or entity type level redaction is enabled". A system entity
    type (projects/-/...) has no redact flag of its own."""
    got = cx_agent(rec)
    if not got:
        return "per-parameter redaction not read: the agent's name is not one the read accepts"
    project, location, agent = got
    from engine.cnapp_endpoints import DIALOGFLOW_REGIONS
    if location != "global" and location not in DIALOGFLOW_REGIONS:
        return (f"per-parameter redaction not read: the agent is in {location}, a location "
                f"Google's Dialogflow region list does not name, so no host is registered "
                f"for it")
    key = f"{project}/{location}/{agent}"
    lists = {}
    for name in ("dialogflow_intents", "dialogflow_entity_types", "dialogflow_flows"):
        items, why = _cx_rows(name, key)
        if items is None:
            return f"per-parameter redaction {why}"
        lists[name] = items
    redacting = {str(e.get("name") or "").rsplit("/", 1)[-1]
                 for e in lists["dialogflow_entity_types"] if e.get("redact") is True}
    params = []                     # (where, parameter, redacted, its entity type)
    for it in lists["dialogflow_intents"]:
        for p in it.get("parameters") or ():
            params.append((f"intent {it.get('displayName') or it.get('name')}", p.get("id"),
                           p.get("redact") is True, p.get("entityType")))
    unread = 0
    for flow in lists["dialogflow_flows"]:
        fid = str(flow.get("name") or "").rsplit("/", 1)[-1]
        pages, _why = _cx_rows("dialogflow_pages", f"{key}/{fid}")
        if pages is None:
            unread += 1
            continue
        for pg in pages:
            for p in (pg.get("form") or {}).get("parameters") or ():
                params.append((f"page {pg.get('displayName') or pg.get('name')}",
                               p.get("displayName"), p.get("redact") is True,
                               p.get("entityType")))
    open_ = [f"{n} ({where})" for where, n, red, et in params
             if not red and not (str(et or "").startswith("projects/")
                                 and not str(et).startswith("projects/-/")
                                 and str(et).rsplit("/", 1)[-1] in redacting)]
    gap = (f"; the pages of {unread} of {len(lists['dialogflow_flows'])} flows could not be "
           f"read, so their form parameters are not counted" if unread else "")
    if not params:
        return f"the agent has no intent or form parameters{gap}"
    shown = ", ".join(open_[:5]) + (f" and {len(open_) - 5} more" if len(open_) > 5 else "")
    return (f"{len(params) - len(open_)} of {len(params)} intent and form parameters are "
            f"redacted (by the parameter or its entity type)"
            + (f"; not redacted: {shown}" if open_ else "") + gap)


def _cx_consent(rec: AssetRecord) -> str:
    """advancedSettings.loggingSettings.enableConsentBasedRedaction: "if true, a pre-defined
    session parameter $session.params.conversation-redaction will be used to determine if
    the utterance should be redacted". Omitted when false (proto3 JSON)."""
    logging = G.prop(rec, "advancedSettings", "loggingSettings") or {}
    if logging.get("enableConsentBasedRedaction") is True:
        return ("consent-based redaction is on: the session parameter "
                "$session.params.conversation-redaction decides, per conversation, whether "
                "what the user types is redacted")
    return "consent-based redaction is off"


def _cx_logging_unprotected(rec: AssetRecord) -> Tuple[str, str]:
    """Logging on (``cx_logging_on``) and no securitySettings, the agent's
    SecuritySettings, is the FAIL. The parameters' redaction and consent-based redaction
    are stated beside the verdict."""
    on = cx_logging_on(rec)
    settings = str(G.prop(rec, "securitySettings") or "").strip()
    if not on:
        return "PASS", "conversations are not logged"
    if settings:
        return "PASS", (f"{' and '.join(on)} on, with security settings "
                        f"{settings.rsplit('/', 1)[-1]}; {_cx_redaction(rec)}; "
                        f"{_cx_consent(rec)}")
    return "FAIL", (f"{' and '.join(on)} on, and no security settings (redaction, retention) "
                    f"are named; {_cx_redaction(rec)}; {_cx_consent(rec)}")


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
    "GCP-AI-16": ("vertex_endpoints", _endpoint_public),
    "GCP-AI-17": ("vertex_endpoints", _endpoint_identity),
    "GCP-AI-18": ("vertex_index_endpoints", _index_endpoint_public),
    "GCP-AI-19": ("vertex_feature_stores", _vertex_cmek),
    "GCP-AI-20": ("vertex_indexes", _index_cmek),
    "GCP-AI-23": ("vertex_agent_engines", _vertex_cmek),
    "GCP-AI-24": ("vertex_agent_engines", _agent_secret_env),
    "GCP-AI-25": ("dialogflow_agents", _cx_logging_unprotected),
}
PROJECT_CHECKS: Dict[str, tuple] = {}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
