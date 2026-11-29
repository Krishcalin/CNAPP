# NETWORK.md — MonitorCloud egress inventory (zero-telemetry)

**MonitorCloud makes ZERO telemetry, analytics or crash-reporting calls, and ZERO calls back to
the vendor.** No data about your estate ever leaves. The codebase holds no Sentry, PostHog,
Mixpanel, Segment, Datadog or usage beacon. `tests/test_zero_telemetry.py` enforces this: CI
fails as soon as such a call is added. The test reads the source without running it. It sees
static imports, dynamic imports of a constant name, socket calls made through asyncio or an
event loop, and hosts written as literals or built from fixed parts (f-strings, concatenation,
`urlunsplit`). The test is a check on the source, not a sandbox. It cannot see a name that is
computed at run time. Code review is the control for that case.

There is ONE INGRESS seam that the operator must turn on. It is off by default. It is the
"update signatures" button. With `CNAPP_VULNDB_LIVE_FETCH=1`, a connected hub may pull PUBLIC
vulnerability feeds over HTTPS to refresh its signature DB. The matching feeds are CISA KEV,
FIRST.org EPSS and OSV. The enrichment feeds are NVD recent CVEs and the MITRE CWE catalogue.
They fill a missing CVSS and resolve weakness names. This is INGRESS of public data, not
telemetry: no estate data is sent. Only a superadmin can use it, and it does nothing unless it
is explicitly enabled. Air-gapped and offline hubs leave it off and keep the
signed-bundle-only path.

Every outbound connection made by MonitorCloud is in exactly one of three classes:

1. **AWS APIs (boto3).** This is the scan itself, which only reads configuration. It goes to
   the AWS accounts you onboard and to the hub's own AWS. In an air-gapped deployment these
   are reached **only through VPC endpoints** (no public internet).
2. **The cloud APIs of the other providers you connect** (Azure today). These calls go
   through each provider's official SDK, only for a connection you create, and only to the
   hosts in the generated table below. Each SDK is imported only by its own provider's
   modules (D15). Its client is built in one factory that pins the sovereign endpoint.
3. **Injected seams that the operator configures and turns on.** Each is a callable you
   supply (or enable). It points at **your own** resources. It is **off/`None` by default**.

## Egress table

| Class | What | Where (file:line) | Destination | Default | Air-gapped hub |
|-------|------|-------------------|-------------|---------|----------------|
| AWS | The scan (describe/list/get + read-only CloudTrail `LookupEvents` + CloudWatch Logs Insights) | `aws_live_scanner.py` (lazy `import boto3`), `trail_reader`/`flow_read` seams | AWS service endpoints **in each account's own partition**: a GovCloud account is assumed on `sts.us-gov-west-1.amazonaws.com` / `sts.us-gov-east-1.amazonaws.com` and scanned in its own region; a China one on `sts.<region>.amazonaws.com.cn` (`engine/aws_partition.py`). Global services (IAM, Organizations, Route 53, CloudFront, the Account API, WAF's CLOUDFRONT scope) are asked at their control plane's home **in the same partition** (`aws_partition.GLOBAL_HOME`: us-east-1, us-gov-west-1, cn-north-1 / cn-northwest-1), and a service the partition does not offer (`aws_partition.NOT_OFFERED`, e.g. CloudFront in GovCloud) is never called: its checks report "not offered in partition". No partition is reached unless `CNAPP_AWS_PARTITIONS` gives the hub an identity there | on (the product) | **via VPC endpoints only** |
| Azure | The scan: a token from Entra ID, then read-only Azure Resource Graph queries and read-only Microsoft Graph reads of the directory | `providers/azure_client.py` (the only file that builds an Azure SDK client) | the connection's environment: its login, Resource Manager and Microsoft Graph hosts (table below) | only for an Azure connection you create | reach those three hosts, or leave Azure unconnected |
| Seam | Outbound connector notifications over HTTPS (Jira / ServiceDesk Plus / ServiceNow / Freshservice / ConnectWise / GitHub Issues / Slack / Microsoft Teams / PagerDuty / Splunk / Sentinel / Sumo Logic / Elastic / webhook), plus the opt-in ticket-status read-back (`config.status_sync`, read-only GETs, hourly). Sent when a connector routing rule matches, and also by a finding-workflow rule's `ticket` / `notify` action (`hub/cnapp_workflow`): a second trigger for the same egress, never a new destination | `cnapp_connectors.default_http_post` (`cnapp_connectors.py`) | operator's ticketing/SIEM host; GitHub's `api.github.com` unless an Enterprise `api_url` is set; for Sentinel also the Entra token authority of the connection's sovereign cloud (`engine/cnapp_endpoints`: `login.microsoftonline.com` / `.us` / `.chinacloudapi.cn`) | **connectors `enabled=0`** | unused (leave disabled), or an internal tracker/SIEM listed in `CNAPP_CONNECTOR_PRIVATE_HOSTS` |
| Seam | **Inbound code-scanner pull** (SonarQube / Snyk / Semgrep; AccuKnox parity P1.9, D31): read-only GETs of the operator's OWN findings (`api/components/show`, `api/issues/search`, opt-in `api/hotspots/search`; Snyk REST `orgs/{org}/projects/{id}` and `orgs/{org}/issues`; Semgrep `api/v1/deployments`, `api/v1/deployments/{slug}/projects/{name}` and `api/v1/deployments/{slug}/findings`). INGRESS of findings only: nothing about the estate is sent, and an inbound connector is refused by every outbound path (rules, digests, dispatch) | `hub/cnapp_scanner_pull.py` through `cnapp_connectors.default_http_post` (`cnapp_connectors.py`): no new egress file, the same SSRF guard, a 16 MB cap per response | SonarQube Server: the operator's `base_url`; SonarQube Cloud: `sonarcloud.io`; Snyk: the region's API host and no other (`api.snyk.io`, `api.us.snyk.io`, `api.eu.snyk.io`, `api.au.snyk.io`); Semgrep: `semgrep.dev` and no other; never a URL the operator types | **connectors `enabled=0`**; reached only when an admin creates AND enables a `sonarqube` / `snyk` / `semgrep` connector with its own token (stored as a secret ref) | unused (upload the scanner's SARIF instead), or an internal SonarQube Server listed in `CNAPP_CONNECTOR_PRIVATE_HOSTS` |
| Seam | **SCM integration** (P1.5 / P1.6, `hub/cnapp_scm.py`): start the customer's OWN pipeline (GitHub `workflow_dispatch` / `repository_dispatch`, the GitLab pipeline trigger API, Bitbucket "Run a pipeline"), then decorate the pull request (a GitHub check run with annotations, a GitLab commit status, a Bitbucket build status, one summary comment updated in place). Reads: the GitHub App's own `GET /app` and `GET /repos/{r}/installation`, an installation token for one repository, the pull request's changed-file list (to place annotations), and the binding test's project / repository read. **No repository contents are read and no code is cloned.** Inbound: the providers' webhooks to `/api/scm/{provider}/webhook`, verified before they are parsed | `cnapp_connectors.default_http_post` (`cnapp_connectors.py`), the same seam: HTTPS only, the SSRF guard on every host, no cross-host redirect | `api.github.com`, `gitlab.com`, `api.bitbucket.org`, each only once a workspace creates a connection for that provider; or the GitHub Enterprise Server / GitLab self-managed `api_url` the connection names | **no connection, no egress** | unused, or an internal GitHub Enterprise Server / GitLab listed in `CNAPP_CONNECTOR_PRIVATE_HOSTS` |
| Seam | Email connector (SMTP) | `cnapp_connectors.default_smtp_send` (`cnapp_connectors.py`) | operator's SMTP relay (implicit TLS, or STARTTLS that the server must advertise; plaintext refused) | **connectors `enabled=0`** | internal relay listed in `CNAPP_CONNECTOR_PRIVATE_HOSTS` |
| Seam | Syslog / QRadar connectors (RFC 5425 syslog over TLS; CEF, LEEF or JSON) | `cnapp_connectors.default_syslog_send` (`cnapp_connectors.py`) | operator's syslog collector, TCP 6514 by default (plaintext refused) | **connectors `enabled=0`** | internal collector listed in `CNAPP_CONNECTOR_PRIVATE_HOSTS` |
| AWS | **Agentless EBS side-scan** (`--side-scan`): the EBS direct APIs (`ListSnapshotBlocks`, `GetSnapshotBlock`) read a snapshot of each target's root volume, block by block, on demand; in `--side-scan-snapshot-mode create` also `ec2:CreateSnapshot` / `DeleteSnapshot` of a snapshot the scan tags and owns | `aws_sidescan_ebs.LiveSnapshotScan` / `LazySnapshotImage` (`aws_sidescan_ebs.py`) | the scanned account's `ebs.<region>.amazonaws.com` and EC2 endpoints | **opt-in** (`--side-scan` + the `CnappSideScanReadOnly` grant; create mode also `CnappSideScanSnapshotOps`) | via the `com.amazonaws.<region>.ebs` and EC2 VPC endpoints |
| Seam | Kubernetes API reads for KSPM/KIEM (Layer B) | `aws_kube.default_k8s_get` (`aws_kube.py`) | operator's EKS API endpoint | **opt-in** | unused, or in-VPC EKS |
| Seam | Container-image layer fetch (agentless image side-scan) | `aws_sidescan_image.fetch_ecr_layers` (injected `http_get`) | operator's ECR | **opt-in** | in-VPC ECR endpoint |
| Seam | ECR **registry** layer-blob GET (Slice-5 Tier-B; the shipped default `http_get`) | `aws_layer_fetch.http_get` (`aws_layer_fetch.py`) | operator's ECR (presigned S3 URL) | **opt-in** (`--side-scan-images` + `CnappImageLayerPull` grant) | in-VPC S3/ECR endpoint |
| Seam | **Non-AWS OCI registry** pull (GHCR / Docker Hub / Harbor / ACR / Google Artifact Registry / Quay / JFrog Artifactory / Sonatype Nexus / Mirantis MSR (DTR) — token exchange + optional `/v2/_catalog` + tag list + manifest + layer blob) | `aws_layer_fetch.registry_request` / `registry_blob_get` (`aws_layer_fetch.py`); pure adapters `aws_registry_oci.py` + `aws_registry_connectors.py` + `aws_registry_kinds.py` | operator's registry host (config) + its auth realm/blob-store (learned at runtime) | **opt-in** (a `CNAPP_REGISTRIES` connector, `enabled` + a `secretsmanager://`\|`ssm://` cred ref) | in-VPC / self-hosted registry |
| Seam | Lambda artifact fetch (function zip + layer zips → `LMB-07`) | `aws_sidescan_lambda.fetch_lambda_artifact` (injected `http_get`; the shipped default is `aws_layer_fetch.http_get`, the same allowlisted egress the ECR layer pull uses — no new seam) | operator's AWS (presigned S3 URL) | **opt-in** (`--side-scan-lambda`) | in-VPC S3 endpoint |
| Seam | **Single sign-on** (OpenID Connect discovery document, JWKS, token endpoint) | `cnapp_sso.default_http` (`cnapp_sso.py`), which sends through `aws_layer_fetch.registry_request` — no new egress file | the customer's identity provider: the issuer a superadmin configured, and the JWKS / token hosts that issuer's own discovery document names | **does nothing** until a superadmin enables a provider | an internal IdP (Keycloak, ADFS, Okta behind a proxy), its host named in `CNAPP_SSO_PRIVATE_HOSTS` |
| Seam | Grounded copilot LLM | `PlatformService(copilot_llm=…)` (`cnapp_service.py`) | operator's LLM endpoint | **`None` → offline extractive** | unused, or in-VPC model |
| Seam | AWS Marketplace metering (optional) | `cnapp_marketplace_metering` → `marketplacemetering:MeterUsage` | AWS (metering) | **opt-in, off by default** | unused (use a contract/private-offer SKU) |
| Seam | **Azure Marketplace** metering (optional; Kubernetes application on AKS) | `cnapp_marketplace_metering.meter_hourly_azure` → `providers/azure_client.MarketplaceMeteringClient` | `169.254.169.254` (the node's Instance Metadata Service: a token for the extension's OWN managed identity, named by client id) then `marketplaceapi.microsoft.com` (`POST /api/usageEvent`). Commercial cloud only, as Microsoft supports it | **opt-in, off by default** (only when the Azure cluster extension injects plan id + resource id + identity, and no other marketplace is configured) | unused (use a contract/private-offer SKU) |
| Seam | **Google Cloud Marketplace** usage reporting (optional; Kubernetes app on GKE) | `cnapp_marketplace_metering.meter_hourly_gcp` → `providers/gcp_client.MarketplaceReporter` | `oauth2.googleapis.com` (the reporting key's token endpoint, pinned) then `servicecontrol.googleapis.com` (`services.check` / `services.report`) | **opt-in, off by default** (only when the Marketplace reporting Secret and service name are present, and no other marketplace is configured) | unused (use a contract/private-offer SKU) |
| Data | OSV / EPSS / KEV vulnerability bundle | `--vuln-db <path>` / injected `vuln_bundle` (`aws_live_scanner.py`, `cnapp_service.py`) | **local file — NEVER internet-fetched** | `None` → enrichment empty (honest) | mounted read-only from disk; build + sign with `scripts/overwatch_vulndb.py`, verify in-boundary via `--vuln-db-pubkey` |
| Build-host | vuln-feed fetch (OSV/EPSS/KEV) | `scripts/build_vulndb_bundle.sh` (**bash `curl`**) | osv-vulnerabilities GCS · FIRST.org EPSS · CISA KEV | **build host ONLY — never in the runtime** | run once on a connected host; carry the signed bundle across the air-gap |
| Dev-host | Google API **discovery documents** (the schema oracle `tests/test_gcp_field_shapes.py` resolves the GCP checks' field reads against) | `tests/_gcp_discovery_refresh.py` (stdlib `urllib`, test tooling under `tests/`, outside the shipped tree) | `www.googleapis.com` (the directory) + `<api>.googleapis.com/$discovery/rest` | **developer host ONLY — never in the runtime, never in a test** (`tests/conftest.py` refuses the network) | the condensed trees are vendored in `tests/gcp_discovery/`; nothing to fetch |
| Dev-host | Azure schemas for the audit-log rule pack's field reads (`tests/test_cloud_audit_rules.py`): the Activity Log REST specification and Microsoft Graph's CSDL | `tests/_azure_schemas_refresh.py` (stdlib `urllib`, test tooling under `tests/`, outside the shipped tree) | `raw.githubusercontent.com` (azure-rest-api-specs, pinned commit) + `graph.microsoft.com/{v1.0,beta}/$metadata` | **developer host ONLY — never in the runtime, never in a test** | the condensed trees are vendored in `tests/azure_schemas/`; nothing to fetch |
| Dev-host | Azure Resource Manager specifications for the Azure checks' property reads (`tests/test_azure_field_shapes.py`): the resource definitions of every Resource Graph type the checks read | `tests/_azure_arm_refresh.py` (stdlib `urllib`, test tooling under `tests/`, outside the shipped tree) | `raw.githubusercontent.com` (azure-rest-api-specs, pinned commit) | **developer host ONLY — never in the runtime, never in a test** | the condensed definitions are vendored in `tests/azure_schemas/arm.json`; nothing to fetch |
| Dev-host | Kubernetes' own bootstrap RBAC bindings, the source of the table of grants Kubernetes ships (`engine/k8s_rbac_defaults.json`, which the Kubernetes RBAC checks read) | `tests/_k8s_bootstrap_rbac_refresh.py` (stdlib `urllib`, test tooling under `tests/`, outside the shipped tree) | `raw.githubusercontent.com` (kubernetes/kubernetes, pinned release tags) | **developer host ONLY — never in the runtime, never in a test** | the files are vendored as fetched in `tests/k8s_bootstrap_rbac/`, and the table built from them ships in `engine/`; nothing to fetch |
| Dev-host | Google's IAM roles and permissions reference, for the permissions each predefined role holds that grant a capability (the deny layer of `engine/gcp_graph`) | `tests/_gcp_role_permissions_refresh.py` (stdlib `urllib`, test tooling under `tests/`, outside the shipped tree) | `cloud.google.com` (`/iam/docs/roles-permissions/<service>`) | **developer host ONLY — never in the runtime, never in a test** | the table is generated into `engine/gcp_role_permissions.py`; nothing to fetch |
| Seam | **Live vuln-signature fetch** (the "update signatures" button) | `aws_vulnfeed_fetch.http_get` (`aws_vulnfeed_fetch.py`) | `www.cisa.gov` (KEV), `epss.empiricalsecurity.com` (EPSS), `osv-vulnerabilities.storage.googleapis.com` (OSV), `services.nvd.nist.gov` (NVD CVE API 2.0), `cwe.mitre.org` (MITRE CWE), or operator mirrors | **opt-in** (`CNAPP_VULNDB_LIVE_FETCH=1`, superadmin-gated); public INGRESS only | **leave disabled** (use the signed offline bundle) |
| Seam | **Live threat intelligence** (the Threat Intel screen's "Update now"; D33) | `aws_vulnfeed_fetch.http_get` and `http_post_json` (`aws_vulnfeed_fetch.py`), called by `cnapp_threatfeed_fetch.py` | the operator's own: each MISP feed URL in `CNAPP_THREATINTEL_MISP_FEEDS` (`<url>/manifest.json`, `<url>/<event uuid>.json`) and `CNAPP_THREATINTEL_OPENCTI_URL` (`/graphql`, bearer token). No host is built in | **opt-in** (`CNAPP_THREATINTEL_LIVE_FETCH=1` and at least one source; refresh is superadmin-gated or on the operator's timer); INGRESS only: fixed queries, nothing about the estate is sent | **leave disabled** (the curated pack, or a signed operator feed via `CNAPP_THREAT_INTEL`) |
| Plane B | **overwatch-scan runner → your hub**: one POST per normalised SARIF/CycloneDX document, and, when the hub started the pipeline (`OW_SCM_RUN`, P1.5), one completion record after the last | `cnapp_scan_runner._default_post` (`engine/cnapp_scan_runner.py`; runs in the **customer's** CI from `deploy/scan-runner`, never in the hub) | your hub's `/api/accounts/{id}/ingest` and `/api/accounts/{id}/scm/runs/{run}/complete` (HTTPS only, TLS verified, no redirect followed) | only when you run the runner with `--hub-url` | the hub's internal address (`--hub-ca-file` for a private CA) |
| Plane B (tool) | the runner's **engines'** own egress | Trivy's vulnerability database download; Trivy and Syft pulling an image given with `--image` | `mirror.gcr.io` / `ghcr.io` (trivy-db) or your `--trivy-db-repository` mirror; your registry | in the customer's CI, when the runner runs | `--offline` (with a populated Trivy cache, `--trivy-cache-dir`) and `--image-archive` remove both |
| Plane B | **overwatchctl → your hub**: the platform CLI's requests (scans, findings export, SBOM, policies and rules, ingest) | `cnapp_ctl._default_request` (`engine/cnapp_ctl.py`; runs where **you** run it, a laptop or a CI job, never in the hub) | your hub's `/api/...` routes, the ones `cnapp_ctl.ROUTES` names (HTTPS only, TLS verified, no redirect followed, a size cap and a deadline) | only when you run it; there is no default host | the hub's internal address (`--ca-file` for a private CA) |
| Plane B (CI) | the **CI wrappers** around the runner (`deploy/ci/`, `.github/actions/overwatch-scan`; P1.2): **none of their own**. Each starts the runner and passes its exit code through; `tests/test_ci_wrappers.py` fails on any URL but a documentation placeholder, and on any downloader, in a wrapper | your CI platform pulling the runner image, pinned by digest, from your registry; the CodeBuild buildspec logs in to ECR for that pull (password on stdin) | your registry | when your pipeline runs | a registry inside your network |
| Plane B | **cloud audit-log forwarders → your hub** (AccuKnox parity P7.1): Azure Activity Log / Key Vault `AuditEvent` / Entra sign-in and audit records, and Google Cloud Audit Logs entries, in windowed batches | `deploy/cloud-audit/azure/forwarder.py` (an Azure Container Apps job) and `deploy/cloud-audit/gcp/forward.sh` (a Cloud Run job): **customer-side reference recipes, never in the hub** | your hub's `/api/scopes/{uid}/cloud-audit`; the forwarder itself reads your Event Hubs namespace or Pub/Sub subscription inside your cloud | only when you deploy a forwarder | the hub is reached at its internal address; **no new hub egress** (the hub only receives) |
| Plane B | **in-cluster runner → your hub**: one POST per cluster, node and image batch | `cnapp_cluster_runner._default_post` (`engine/cnapp_cluster_runner.py`; runs in the **customer's cluster** from `deploy/helm/overwatch-cluster-runner`, never in the hub) | your hub's `/api/scopes/k8s.cluster.<uid>/k8s-runner` (HTTPS only, TLS verified, no redirect followed) | only when you install the chart with `hub.url` | the hub's address in the chart's NetworkPolicy (`networkPolicy.hubCIDRs`) |
| Plane B (in-cluster) | **the in-cluster runner's connections to your own Services, from inside the cluster**: a TLS handshake per Service port (plus one per legacy version and weak suite family) and two documented GETs per AI inference server | `cnapp_cluster_runner._default_tls_probe`, `cnapp_cluster_runner._default_http_get`; the API reads go through `aws_kube`'s GET-only transport | the ClusterIPs (or a headless Service's pod IP) of Services whose every endpoint is a pod or node of the same cluster; never an ExternalName, an external IP, a load balancer, loopback, link-local or a metadata address | `tls.enabled` / `ai.enabled` (both on in the chart) | `tls.enabled=false`, `ai.enabled=false`; the NetworkPolicy confines the pod to `networkPolicy.clusterCIDRs` |

## Multi-cloud endpoints

These are the hosts that the Azure, GCP, Oracle Cloud, Alibaba Cloud and Kubernetes
providers reach, or will reach, in each sovereign environment. The table is generated from
`engine/cnapp_endpoints.py`. A connection can name only an environment listed here.

<!-- BEGIN cnapp_endpoints (scripts/gen_network_endpoints.py --update; do not edit) -->
**Called today** names the roles a shipped provider plugin reaches when one of
your connections is scanned; every other host is what its provider will reach once
that part ships, listed now so egress can be planned. Each host is read from the
provider's official SDK; `<region>` is the region a call targets.

| Provider | Environment | Partition | Token | Inventory | Directory | Called today | Note |
|----------|-------------|-----------|-------|-----------|-----------|--------------|------|
| azure | public | commercial | `login.microsoftonline.com` | `management.azure.com` | `graph.microsoft.com` | token, inventory, directory |  |
| azure | usgov | us-gov | `login.microsoftonline.us` | `management.usgovcloudapi.net` | `graph.microsoft.us`<br>`dod-graph.microsoft.us` | token, inventory, directory | GCC High tenants use graph.microsoft.us and DoD tenants dod-graph.microsoft.us. |
| azure | china | china | `login.chinacloudapi.cn` | `management.chinacloudapi.cn` | `microsoftgraph.chinacloudapi.cn` | token, inventory, directory | Operated by 21Vianet. |
| gcp | public | commercial | `sts.googleapis.com`<br>`iamcredentials.googleapis.com` | `cloudasset.googleapis.com`<br>`orgpolicy.googleapis.com`<br>`accessapproval.googleapis.com`<br>`iam.googleapis.com`<br>`dialogflow.googleapis.com`<br>`us-central1-dialogflow.googleapis.com`<br>`northamerica-northeast1-dialogflow.googleapis.com`<br>`us-east1-dialogflow.googleapis.com`<br>`us-west1-dialogflow.googleapis.com`<br>`us-dialogflow.googleapis.com`<br>`europe-west1-dialogflow.googleapis.com`<br>`europe-west2-dialogflow.googleapis.com`<br>`europe-west3-dialogflow.googleapis.com`<br>`europe-west4-dialogflow.googleapis.com`<br>`europe-west6-dialogflow.googleapis.com`<br>`australia-southeast1-dialogflow.googleapis.com`<br>`asia-northeast1-dialogflow.googleapis.com`<br>`asia-south1-dialogflow.googleapis.com`<br>`asia-southeast1-dialogflow.googleapis.com`<br>`asia-southeast2-dialogflow.googleapis.com` | `admin.googleapis.com` | token, inventory, directory | IAM policy is read through Cloud Asset Inventory. iamcredentials is reached only when the connection impersonates a service account. orgpolicy and accessapproval answer the declared reads of engine/gcp_reads (the effective organization policy, Access Approval settings), and iam the IAM deny policies (granted on an organization only). dialogflow answers a global Dialogflow CX agent's intents, entity types, flows and pages, and <region>-dialogflow a regional agent's, read only for an agent that logs. admin is the Workspace directory, reached only when a connection opts in with a Workspace customer id and an admin subject. |
| oracle | oc1 | commercial | `auth.<region>.oraclecloud.com` | `query.<region>.oci.oraclecloud.com`<br>`iaas.<region>.oraclecloud.com`<br>`objectstorage.<region>.oraclecloud.com`<br>`dns.<region>.oci.oraclecloud.com`<br>`cloudguard-cp-api.<region>.oci.oraclecloud.com` | `identity.<region>.oci.oraclecloud.com` | directory, inventory | Only instance-principal connections reach the auth host; an API key signs each request and exchanges no token. |
| oracle | oc2 | us-gov | `auth.<region>.oraclegovcloud.com` | `query.<region>.oci.oraclegovcloud.com`<br>`iaas.<region>.oraclegovcloud.com`<br>`objectstorage.<region>.oraclegovcloud.com`<br>`dns.<region>.oci.oraclegovcloud.com`<br>`cloudguard-cp-api.<region>.oci.oraclegovcloud.com` | `identity.<region>.oci.oraclegovcloud.com` | directory, inventory | Only instance-principal connections reach the auth host; an API key signs each request and exchanges no token. |
| oracle | oc3 | us-gov | `auth.<region>.oraclegovcloud.com` | `query.<region>.oci.oraclegovcloud.com`<br>`iaas.<region>.oraclegovcloud.com`<br>`objectstorage.<region>.oraclegovcloud.com`<br>`dns.<region>.oci.oraclegovcloud.com`<br>`cloudguard-cp-api.<region>.oci.oraclegovcloud.com` | `identity.<region>.oci.oraclegovcloud.com` | directory, inventory | Only instance-principal connections reach the auth host; an API key signs each request and exchanges no token. |
| oracle | oc4 | uk-gov | `auth.<region>.oraclegovcloud.uk` | `query.<region>.oci.oraclegovcloud.uk`<br>`iaas.<region>.oraclegovcloud.uk`<br>`objectstorage.<region>.oraclegovcloud.uk`<br>`dns.<region>.oci.oraclegovcloud.uk`<br>`cloudguard-cp-api.<region>.oci.oraclegovcloud.uk` | `identity.<region>.oci.oraclegovcloud.uk` | directory, inventory | Only instance-principal connections reach the auth host; an API key signs each request and exchanges no token. |
| alibaba | international | commercial | `sts.aliyuncs.com`<br>`sts.<region>.aliyuncs.com` | `resourcecenter.aliyuncs.com` | `ram.aliyuncs.com` | token, directory | STS is called on the region a connection names (never a mainland China region), to assume the scanner role; RAM answers on one central host. sts.aliyuncs.com is where the SDK sends the regions its own endpoint map lists; the hub names the regional host itself and does not call it. Resource Center is not read yet. |
| alibaba | china | china | `sts.aliyuncs.com`<br>`sts.<region>.aliyuncs.com` | `resourcecenter.aliyuncs.com` | `ram.aliyuncs.com` | — | The same API domain as the international site. The China site is a separate account system, so it is a separate partition. A China-site connection can be stored and is refused when a session is opened. |
| kubernetes | default | — | — | — | — | — | The cluster's own API server, taken from the connection. There is no fixed host. |
<!-- END cnapp_endpoints -->

## Security guarantees (pinned by `tests/test_zero_telemetry.py`)

- **Connector egress (`default_http_post`)**: **HTTPS-only** (a non-`https` URL raises).
  Cloud-metadata hosts are blocked (`_is_blocked_host` rejects `169.254.169.254`,
  `metadata.google.internal`, link-local). There are **no cross-host redirects**
  (`_NoCrossHost`). The sink is hardened against SSRF, and the operator chooses where it
  points.
- **Email and syslog egress (`default_smtp_send`, `default_syslog_send`)**: the same host
  guard as above. **TLS is mandatory and verified** (TLS 1.2 minimum). An operator CA bundle
  may replace the system store for an internal collector, but it can never disable
  verification. SMTP credentials are sent only after the TLS upgrade. A server that does not
  advertise STARTTLS is refused. The hub does not talk to it in plaintext.
- **Kubernetes egress (`default_k8s_get`)**: TLS is **pinned to the cluster's own CA**
  (`ssl.create_default_context(cadata=…)`). It is a **read-only GET**. It fails open (returns
  `None`) on any error.
- **ECR registry layer GET (`aws_layer_fetch.http_get`)**: **HTTPS-only** and
  **`*.amazonaws.com`-only** (the presigned ECR/S3 layer host). TLS is verified against the
  system trust store. There is a hard **byte cap** for each layer, and a **timeout**. Anything
  outside these limits raises `LayerFetchError`, so the caller fails CLOSED on the image
  (never a partial rootfs). It is off unless **both** `--side-scan-images` and the opt-in
  `CnappImageLayerPull` grant are present.
- **Non-AWS OCI registry pull (`aws_layer_fetch.registry_request` / `registry_blob_get`)**:
  the SAME hardened primitive, made general for GHCR/Docker Hub/Harbor/ACR and (P0.7) Google
  Artifact Registry, Quay, JFrog Artifactory, Sonatype Nexus and Mirantis MSR/DTR.
  - It is **HTTPS-only**, TLS-verified and byte-capped, and a short read fails closed.
  - Each call has its own **host allowlist**. The list is built ONLY from the registry host
    the operator configured and the auth realm host read from the `WWW-Authenticate`
    challenge. It is **never "any https"**.
  - For the five named kinds the realm is **pinned** to the registry's own hostname (plus any
    `config.realm_hosts` the operator names). A challenge that names any other realm is
    refused before the credential is built.
  - Catalog and tag listings follow `Link` pages only on the registry's own host.
  - A `/v2/…/blobs/…` GET may 3xx to the registry's own blob store. That host cannot be known
    in advance, exactly like ECR's presigned-S3 redirect. The redirect is followed ONLY to an
    HTTPS host that is **not** an SSRF target. IMDS, cloud-metadata, loopback, link-local and
    any private, reserved or unspecified address are refused (`_is_ssrf_target`).
  - In that check, an IPv6 literal is judged by its own address AND by every IPv4 address it
    embeds: mapped, compatible, NAT64, 6to4, Teredo.
  - In that check, an all-numeric host is followed only as a canonical dotted quad that is
    globally routable. Every other numeric spelling that the resolver's `inet_aton` accepts is refused
    and is not decoded: integer, hex, octal, and short forms such as `127.1` or
    `169.254.43518`. So no difference between parsers can open this path again.
  - The `Authorization` header is removed on any cross-host hop.
  - There is **no hardcoded registry host** in the egress file.
  - The pull adapters (`aws_registry_oci`, `aws_registry_connectors`, and the kind table
    `aws_registry_kinds`) are **pure**. They take these seams by injection and hold no
    network primitive.
  - It is off unless a `CNAPP_REGISTRIES` connector is configured and `enabled`, and an admin
    triggers the scan.
- **Single sign-on (`cnapp_sso.default_http`)**: the hub fetches the identity provider's
  discovery document and JWKS, and posts to its token endpoint. It does nothing else. It is
  **HTTPS-only**, TLS verified, byte-capped (256 KiB) and has a timeout. Each call has a
  **one-host allowlist** (`aws_layer_fetch.registry_request`). A 3xx to any other host is not
  followed, so the token request and its client secret cannot be redirected to another host.
  Before any packet is sent, the host must pass the connector seam's SSRF guard
  (`cnapp_connectors._is_blocked_host`, which judges every literal encoding and every
  resolved address). A private-network IdP is refused unless its exact host name is in
  **`CNAPP_SSO_PRIVATE_HOSTS`**. A host listed only in `CNAPP_CONNECTOR_PRIVATE_HOSTS` does
  not count. Loopback, link-local and metadata addresses are refused even then. No IdP host
  is written in the code. The issuer comes from configuration, and the other two hosts come
  from that issuer's discovery document. One risk remains, and it is the connector seam's
  risk: a name resolved for the check may resolve differently for the connection (DNS
  rebinding). TLS verification against the name makes this risk smaller. The browser's
  callback URL carries the authorization code and state, so a proxy's access log will hold
  them. The code is useless without the PKCE verifier. The verifier is derived from an
  HttpOnly cookie that the log never sees. The state is single-use.
- **Marketplace metering (AWS / Azure / Google Cloud)**: at most ONE marketplace, and none
  by default. `cnapp_marketplace_metering.settings_from_env` enables one only when that
  marketplace's billing identity is complete and no other marketplace's identity is present.
  The worker then also needs an injected client factory and a metering store (three gates).
  A usage record carries the marketplace's own identifiers, the hour, the dimension
  `accounts_under_mgmt` and a count. It carries nothing about the estate. Azure's token comes
  from IMDS for the managed identity that the cluster extension names. A client id is
  required, so the node's ambient identity is never used. Google's reporting key must name
  Google's token endpoint. Neither client follows a redirect. Each delivered hour is recorded
  and not sent again. Red Hat OpenShift has no metering path at all (no Red Hat ISV metering
  API exists).
- **Network primitives** (`urllib.request`, `ssl`, `socket`, `http.client`, …) may be
  imported by **only four files**: `aws_kube.py`, `cnapp_connectors.py`, `aws_layer_fetch.py`
  and `aws_vulnfeed_fetch.py`. Batch 6's non-AWS registry egress reuses `aws_layer_fetch.py`,
  so the allowlist did NOT grow. `aws_vulnfeed_fetch.py` is D14's opt-in public vuln-feed
  fetch. Every other module is stdlib/boto3 only. `urllib.parse` only encodes URL strings.
  It is not network I/O and is used freely.
- **Plane B, the overwatch-scan runner** (`engine/cnapp_scan_runner.py`, P1.1/P1.4) is one
  of two other files that hold primitives. It is not one of the hub's four. It is a process
  the customer runs in their own CI (`deploy/scan-runner`), and nothing the hub runs may
  import it. Section H of `tests/test_zero_telemetry.py` holds it to exactly two acts in
  exactly two functions:
  - `subprocess` only in `_default_exec`. It runs the pinned engines with argument lists and
    `shell=False`. The hub token and dedup salt are removed from the engines' environment.
    Each engine's own update check and telemetry are switched off.
  - `urllib.request`/`ssl` only in `_default_post`. It sends one POST per document to the
    operator's hub. It is HTTPS only. Anything else is refused before any engine runs. TLS
    is verified against the system store or the operator's CA file. **No redirect is
    followed.** The bearer token is in the `Authorization` header and nowhere else.

  Secret values never leave the runner. Documents carry a preview, a length, an entropy and a
  salted HMAC. On ingest the hub removes snippets and rebuilds secret-scanner results again
  (`aws_ingest.redact_sarif_for_ingest`). The engines' own egress is listed in the table
  above. `--offline` and `--image-archive` remove it. See `deploy/scan-runner/README.md`.
- **Plane B, overwatchctl** (`engine/cnapp_ctl.py`, P10.2) is the second such file. It is the
  operator's CLI over their own hub's API. It runs on their machine or in their CI, and
  nothing the hub runs may import it. Section H holds it to ONE act in ONE function:
  `urllib.request`/`ssl` only in `_default_request`. That function is HTTPS only.
  Anything else is refused before anything is sent. TLS is verified against the
  system store or `--ca-file`, and is never switched off. **No redirect is followed.** There
  is a timeout for each operation and a deadline for the whole request. An answer over the
  size cap is refused whole. It starts no process. The credential (a proxy token or a local
  sign-in session, docs/DECISIONS.md D26) goes in one header and nowhere else. The hub URL
  has no default: it comes from `--hub-url`, `OW_HUB_URL` or the config file. See
  `docs/OVERWATCHCTL.md`.
- **Plane B, the in-cluster runner** (`engine/cnapp_cluster_runner.py`, P2.4/P5.7) is the
  third Plane B process. The customer installs it in their own cluster
  (`deploy/helm/overwatch-cluster-runner`). It pushes inbound, and nothing the hub runs may
  import it. **It opens connections to your own Services, from inside your cluster.** That
  is what a TLS posture check is. Section H holds it to three functions:
  - `socket`/`ssl` in `_default_tls_probe`: a handshake and nothing after it. No application
    data is ever written.
  - `http.client`/`ssl` in `_default_http_get`: a GET with no body to a path that an
    inference server documents, `server.version_path` or `server.list_path`. It never sends
    a prompt and never follows a redirect.
  - `urllib.request`/`ssl` in `_default_post`: the hub, HTTPS only, no redirect.

  A probe target must be an address the cluster itself assigned. A Service is probed only
  when every endpoint behind it is a pod or node the API lists. ExternalName Services,
  external IPs, loopback, link-local and metadata addresses are refused before any packet
  (`engine/k8s_probe`). Its Kubernetes reads use `aws_kube`'s GET-only, CA-pinned transport,
  and its RBAC is exactly those reads. The node scan (opt-in) has no network reads at all
  beyond the hub. See `deploy/helm/overwatch-cluster-runner/README.md`.
- **Cloud SDKs** other than boto3/botocore carry their own HTTP stack, so each is an egress
  the primitive check cannot see. **D15** admits the official Azure, Google Cloud, Oracle
  Cloud and Alibaba SDKs **only inside that provider's own modules**
  (`providers/azure_*`, `gcp_*`, `oracle_*`, `ali_*`), and never in `engine/`, `hub/` or
  `store/`. The Kubernetes client and other clouds' SDKs are refused completely. Ambient
  credential chains (`DefaultAzureCredential`, `google.auth.default`, …) are banned
  everywhere. `test_cloud_sdk_imports_are_confined`, `test_cloud_sdk_map_is_pinned` and
  `test_no_ambient_cloud_credentials` enforce all three. A new package is a D15 amendment.
  No provider module exists yet, so today no non-AWS SDK is imported anywhere. Each
  provider's endpoints join this file when its collector is added.
- **Signed vuln-feed provenance (offline)**: the feed is built and signed on a *connected*
  host (`scripts/overwatch_vulndb.py`, a **vendored pure-stdlib Ed25519**: no `cryptography`
  wheel, no new runtime dependency). It is **verified inside the air-gap** with only the
  public key (`--vuln-db-pubkey`). The internet fetch is `curl` in a **bash** script, so no
  shipped `.py` gains a network primitive. The runtime's egress surface is provably
  unchanged. When a pubkey is configured, a feed that is unsigned, tampered or has an
  unresolvable key is **rejected fail-closed**. The runtime never fetches. It only loads (and
  optionally verifies) a local file.

## Air-gapped posture

An air-gapped hub runs with **no public-internet egress**. AWS is reached through VPC
endpoints. The vuln bundle is mounted from disk. Dependencies are installed from a
pre-downloaded wheelhouse (`scripts/build_offline_bundle.sh`, `--no-index`). The console is
served from the prebuilt SPA. All optional seams stay at their safe defaults, so the hub
makes no outbound connection. See [`docs/AIRGAP_RUNBOOK.md`](docs/AIRGAP_RUNBOOK.md).
