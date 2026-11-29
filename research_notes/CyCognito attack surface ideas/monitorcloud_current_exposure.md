# MonitorCloud's current external attack surface and internet-exposure capabilities (codebase study, main branch, 2026-11-24)

Scope: a read of the repository at `C:\KRISHNENDU\PROJECTS\CNAPP\CNAPP` (main, clean, HEAD 7df88e3). Every claim cites a file in that repository (paths are repo-relative; line numbers are as read on 2026-11-24). No web sources were used. "Not found" means a targeted grep of the code and docs found nothing.

## 1. What does engine/aws_easm.py do, and what do the EXPOSURE section and related AWS checks cover?

### Takeaway
`aws_easm` is not a scanner. It is a pure, boto3-free post-processor (248 lines) that reads the security graph the AWS scan already built, takes every out-edge of the `internet` node, and joins each internet-facing asset to the config-validated attack paths that start at it. It makes no network or AWS calls. The internet exposure itself is decided earlier, inside the cloud, from configuration: a four-gate L3/L4 oracle for ENIs (public IP, IGW route, security group, NACL), an L7 resolver for ALB/NLB/classic ELB/CloudFront/API Gateway v1/v2/AppSync/Lambda URLs, Access Analyzer for public buckets, and a Route 53 dangling-record check that can draw a confirmed `CAN_TAKEOVER` edge.

### Cited Findings
**aws_easm.py (the EASM module)**
- The module describes itself as "the outside-in view", but "validated" explicitly does NOT mean actively exploited: "MonitorCloud is agentless and read-only, so it never sends a packet at a target". Validation means "proven end-to-end by EFFECTIVE CONFIGURATION": the four-gate oracle plus the exploitability gate in `aws_correlate.enumerate_paths` — [engine/aws_easm.py:1-16](engine/aws_easm.py)
- It is "Pure and boto3-free. It consumes the serialized graph + attack-path dicts that already live in every scan payload; it issues no AWS calls." The scanner runs it at scan time to fire EASM-01. The hub runs it again on demand for the API. `frontend/src/lib/easm.ts` mirrors it for sample mode — [engine/aws_easm.py:18-23](engine/aws_easm.py); [frontend/src/lib/easm.ts:1-12](frontend/src/lib/easm.ts)
- **Input:** a rehydrated `SecurityGraph` plus the list of `AttackPath.to_dict()`. **Output:** `{"assets": [...], "counts": {...}}`, with assets sorted worst-first by severity, then max path score, then id. A graph with no `internet` node returns an empty surface that is still well-formed — [engine/aws_easm.py:212-242](engine/aws_easm.py)
- **Surface edge kinds:** `EXPOSED_TO`, `CAN_TAKEOVER`, `SHARED_IMAGE`, `SHARED_SECRET` and `CAN_ASSUME`. Only `EXPOSED_TO` is walked as a path hop. The other four are surface context: dangling-DNS takeover, a public image or secret, a role the internet can assume — [engine/aws_easm.py:31-49](engine/aws_easm.py)
- **Per-asset record:** id, kind, label and region; an exposure block (edge_kind, basis, address family, ports, ip_kind, stable, authoritative, LB scheme, auth_posture, and sensitive_services parsed from port ranges against `SENSITIVE_PORTS`); reachability (conditioned or unconditional); `validated_exploit_path`; and path stats (count, max_score, worst_severity, reaches_admin, reaches_crown, kev, active_threat) — [engine/aws_easm.py:132-185](engine/aws_easm.py)
- **Asset severity:** taken from the worst path when paths exist. Otherwise a dangling-DNS takeover is HIGH, an exposed sensitive port is HIGH, a plain `EXPOSED_TO` is MEDIUM, and shared-image/secret/assumable context is LOW — [engine/aws_easm.py:111-129](engine/aws_easm.py)
- **SENSITIVE_PORTS** lists 25 ports, including SSH 22, Telnet 23, FTP 21, RDP 3389, SMB 445, the major databases, Redis, Memcached, Elasticsearch, etcd 2379, Docker 2375/2376, VNC, Kubernetes API 6443 and Kubelet 10250 — [engine/aws_exposure.py:37-45](engine/aws_exposure.py)
- **EASM-01 (CRITICAL)** fires once per surface asset that anchors an UNCONDITIONED path to a crown jewel or admin capability, tagged KEV or active threat where applicable. It is emitted in the CORRELATE section — [engine/aws_live_scanner.py:22545-22566](engine/aws_live_scanner.py); severity at [engine/aws_live_scanner.py:911](engine/aws_live_scanner.py)
- When the frozen path engine hits `PER_PAIR_CAP` or `TOP_N`, a caveat says that "the choke points' counts and EASM-01 cover only the listed paths" — [engine/aws_live_scanner.py:22523-22543](engine/aws_live_scanner.py)
- Test coverage: `tests/test_easm.py` has 19 test functions, and `tests/test_exposure.py` has 60 — counted by `grep -c "def test"`.

**The exposure oracle (aws_exposure.py, cnapp_exposure.py)**
- An EC2 ENI is internet-reachable only when ALL FOUR gates pass:
  1. a public IPv4 (auto-assigned or EIP) or a global IPv6;
  2. an ACTIVE default route to a real `igw-` (NAT, egress-only IGW and blackhole routes are rejected);
  3. a security group opening the port to 0.0.0.0/0 or ::/0;
  4. a stateless NACL allowing both the inbound port and the outbound ephemeral return.

  The file states this rule avoids "the industry's #1 false positive" — [engine/aws_exposure.py:1-28](engine/aws_exposure.py)
- Only a whole-internet CIDR counts as public. "Narrower public ranges (split-CIDR) are deliberately deferred and fail closed" — [engine/aws_exposure.py:67-72](engine/aws_exposure.py)
- `cnapp_exposure` is the provider-neutral gate contract (F10). Something is reachable only if every gate is OPEN. An UNKNOWN gate fails closed but is listed in `undetermined`, so the caller can report "not evaluated". Ports narrow gate by gate. It is used by AWS, Azure and GCP — [engine/cnapp_exposure.py:1-56](engine/cnapp_exposure.py)

**The AWS EXPOSURE section and L7 fronts**
- `_check_exposure` starts at [engine/aws_live_scanner.py:18581](engine/aws_live_scanner.py). It emits:
  - EXPOSURE-01 (HIGH, sensitive port exposed);
  - EXPOSURE-02 (MEDIUM, a service exposed);
  - ATTACK-01 (CRITICAL, Internet → EXPOSED_TO → EC2 → instance profile → role);
  - FARGATE-02 (HIGH, a Fargate task with a public IP).

  Sources: [docs/claude/aws-live-scanner.md:35-56](docs/claude/aws-live-scanner.md), and the check-ID scan of the function.
- `_build_l7_exposure` resolves internet-facing L7 fronts into graph nodes with `EXPOSED_TO` edges and `TARGETS` edges to backends — [engine/aws_live_scanner.py:18944-18981](engine/aws_live_scanner.py). The `EXPOSED_TO` `basis` values written by the scanner are:
  - `l7-elbv2` (ALB/NLB; GWLB is excluded; an ALB with OIDC/Cognito listener authentication is a conditional entry) — [:19031-19117](engine/aws_live_scanner.py), edge at :19096
  - `l7-classic-elb` — :19224
  - `l7-cloudfront` — :19285
  - `l7-apigateway` (conditioned when auth is set) — :19364
  - `l7-apigatewayv2` — :19455
  - `l7-appsync` — :19642
  - `l7-lambda-url` (AuthType NONE is an anonymous entry) — :19692
  - `access-analyzer` (public S3 confirmed by IAM Access Analyzer) — :20429
  - `cloudtrail-bucket-policy` — :5626
  - `static-credential` (an admin-capable IAM user holding a stale, active access key is modelled as an internet entry, IDENTITY-01) — :19739
- EXPOSURE-03 (MEDIUM) flags an internet-facing L7 front. A denied elbv2 describe is recorded as INFO with `_l7_read_error`, so no phantom PASS is produced — [engine/aws_live_scanner.py:19040, 19108-19113](engine/aws_live_scanner.py)
- **VPC Flow Log overlay** (opt-in, in the EXPOSURE section):
  - FLOW-01 recommends scoping down a 0.0.0.0/0 rule to the /24 sources actually observed;
  - FLOW-02 lists world-open ports with zero accepted flows;
  - FLOW-03 lists the top blocked-inbound talkers as a "recon signal".

  These add `observed=True`, `ObservedCidr` and `OBSERVED_FLOW` facts to the graph — [engine/aws_live_scanner.py:18515-18575](engine/aws_live_scanner.py)
- Public sharing is drawn as surface context: `SHARED_IMAGE` for public or cross-account ECR images (:6907-6913) and `SHARED_SECRET` for public or cross-account secrets (:10782-10789) — [engine/aws_live_scanner.py](engine/aws_live_scanner.py)

**Route 53, dangling DNS and subdomain takeover**
- **R53-06** is "dangling DNS records / subdomain-takeover risk". It lists every public hosted zone and every alias or CNAME record, and classifies the targets:
  - S3 website and Elastic Beanstalk targets that no longer exist are CONFIRMED takeovers: FAIL, a `DanglingDNSRecord` node, and an `internet -CAN_TAKEOVER->` edge;
  - CloudFront, ELB and API Gateway targets only WARN, because the target "can be cross-account";
  - a target in another AWS partition is NOT EVALUATED.

  The check is described as "Read-only: describe/list + a head_bucket existence probe only". The probe is an AWS S3 API call, not an outside-in DNS or HTTP lookup — [engine/aws_live_scanner.py:8446-8556](engine/aws_live_scanner.py); per-service classifiers `_dangling_s3/_beanstalk/_cloudfront/_elb` at :8558, :8588, :8624, :8661
- Wildcard records are skipped (`*` and `\052`). Only Route 53-hosted public zones are covered — [engine/aws_live_scanner.py:8480-8483](engine/aws_live_scanner.py)
- Other ROUTE53 checks: R53-01 (query logging), R53-02 and R53-03 (DNSSEC), R53-04 (health checks), R53-05 (DNS Firewall) — `_check_route53`, [engine/aws_live_scanner.py:8275-8445](engine/aws_live_scanner.py)

**Edge, API front-door and certificate posture (AWS)**
- **CloudFront:** CFN-01 HTTPS enforcement, CFN-02 minimum TLS, CFN-03 WAF, CFN-04 logging, CFN-05 HTTP to the origin, CFN-06 origin TLS — [engine/aws_live_scanner.py:8119-8274](engine/aws_live_scanner.py)
- **ELBv2:** ELB-01 access logs, ELB-02 HTTP→HTTPS, ELB-03 TLS policy, ELB-04 deletion protection, ELB-05 invalid headers, ELB-07 desync mitigation, ELB-08 orphaned load balancer. **WAF-06** (HIGH) flags an internet-facing load balancer without a Web ACL — [engine/aws_live_scanner.py:12118-12245, 11281-11356](engine/aws_live_scanner.py)
- **API Gateway:**
  - APIGW-01/02/03/04/06/07 cover logging, WAF, cache encryption, tracing, throttling and custom-domain TLS;
  - APIGW-05 (HIGH) is an internet-facing REST API with an unauthenticated route (also used for AppSync);
  - APIGW-08 is API-key-only authentication;
  - AGW2-01..03 cover HTTP/WebSocket APIs.

  Sources: [engine/aws_live_scanner.py:11989-12117, 17071-17144, 19377-19384, 22489](engine/aws_live_scanner.py), with severity notes at :631
- **ACM:** ACM-01 is expiry (FAIL when expired, WARN at 30 days or fewer). ACM-02 key strength, ACM-03 unused, ACM-04 failed or revoked, ACM-05 imported or not auto-renewing — [engine/aws_live_scanner.py:12658-12749, 12698-12707](engine/aws_live_scanner.py). This reads ACM's own records; it does not observe served certificates. IAM server certificates (`list_server_certificates`): not found in engine code.
- **Public-resource configuration checks** in other sections (risk text from `aws_finding_detail.FINDING_DETAIL`):
  - S3-01 and S3-09 (public access block, public policy), S3-10 (external-account principal), EXTACCESS-01..03 (Access Analyzer);
  - RDS-02, RS-02, DOCDB-07, NEP-06 (publicly accessible databases);
  - EKS-01 (public API endpoint), EC2-05 (public IP), EC2-08 (public IP + IMDSv1 + role), VPC-01 (high-risk port open);
  - LMB-01 and LMB-08 (public Lambda policy or URL), SQS-02 and GLC-01 (wildcard principal);
  - AMI-01 and EBS-04 (public AMI or snapshot), LSAIL-01 (Lightsail open ports), EMR-01 (EMR block-public-access), CLB-01 (plaintext internet-facing classic ELB).

  Source: [engine/aws_finding_detail.py](engine/aws_finding_detail.py) and `CHECK_SEVERITY` in [engine/aws_live_scanner.py](engine/aws_live_scanner.py). A keyword scan of risk and remediation text for "public / internet / 0.0.0.0/0 / anonymous / takeover" matched 131 of the 603 check IDs. That is an upper bound and includes loose matches.

### Inferences
- MonitorCloud's "EASM" is inside-out. It is derived from configuration and graph reachability, with no outside-in discovery. It answers "what does our configuration expose, and does it chain to something valuable?" It does not answer "what does the internet see?" That is the main conceptual difference from a CyCognito-style product.
- The surface is bounded by what the AWS reads enumerate: resources in onboarded accounts. Assets outside onboarded accounts, such as other DNS providers, third-party hosting and unknown accounts, are structurally invisible.
- The four-gate oracle plus `cnapp_exposure`'s "unknown fails closed but is listed" rule is a differentiator worth keeping in any CyCognito-inspired work. An outside-in finding could corroborate a configuration verdict, but should not replace it.

### Gaps
- I did not run a scan or the tests, so the behaviour above is read from code and docstrings. I did not read the CloudFront, ELB and API-GW dangling classifiers line by line (only their dispatch and docstring).
- I did not exhaustively confirm the "131 checks" keyword list. Treat it as an approximation.

## 2. What does the hub serve for external surface and APIs, and how does exposure feed attack paths and the console?

### Takeaway
The hub serves `GET /accounts/{id}/external-surface` and `GET /org/external-surface`. Both recompute `aws_easm.build_surface` from the stored `graph_full` and `attack_paths`, with zero cloud calls. It also serves an API inventory (`/accounts/{id}/apis`, `/scopes/{uid}/apis`, `/org/apis`) built on a provider-neutral shape, `cnapp_api_inventory`, with OpenAPI spec binding. Exposure enters attack paths through the `internet` node and `EXPOSED_TO` edges, which the frozen `aws_correlate` and the neutral `cnapp_correlate` traverse. The console has "Attack Surface", "Attack Surface asset detail", "APIs" and "Threat Intel" screens.

### Cited Findings
- `GET /accounts/{account_id}/external-surface` requires the auditor role. It returns 404 when the account has no scan, and an empty inventory when the scan found nothing internet-facing — [hub/cnapp_api.py:855-863](hub/cnapp_api.py)
- `get_external_surface` rehydrates `SecurityGraph.from_dict(graph_full)` and calls `aws_easm.build_surface(g, attack_paths)` ("read-only, zero AWS calls") — [hub/cnapp_service.py:1888-1904](hub/cnapp_service.py)
- `GET /org/external-surface` gives the "fleet EASM" view. It merges per-account surfaces, tags each asset with its account and re-aggregates the counts. It iterates `_ws_accounts(..., onboarding_status="active")`, i.e. the AWS accounts registry — [hub/cnapp_api.py:946-950](hub/cnapp_api.py); [hub/cnapp_service.py:1906-1921](hub/cnapp_service.py). By contrast, `_ws_scopes` is documented as "The workspace's non-AWS scopes" — [hub/cnapp_service.py:931-934](hub/cnapp_service.py)
- The external surface is also exposed to the copilot or other tool lookups as an `external_surface` key, at account and org level — [hub/cnapp_service.py:2237, 2252](hub/cnapp_service.py)
- **API inventory routes:**
  - `GET /accounts/{account_id}/apis` returns 404 when nothing was scanned and no spec was ingested;
  - `GET /scopes/{scope_uid}/apis` returns `scanned:false` for an unscanned scope, "never one with no APIs";
  - `GET /org/apis` is capped at 500 entries and declared.

  Sources: [hub/cnapp_api.py:865-872, 952-956, 1414-1418](hub/cnapp_api.py); [hub/cnapp_service.py:1924-2012](hub/cnapp_service.py)
- `cnapp_api_inventory` is "every API surface a scan read, in one shape (parity plan P6.1)":
  - AWS reads it through API Gateway, AppSync and Lambda function URLs; Azure through API Management in Resource Graph; GCP through Cloud Run, HTTP Cloud Functions and API Gateway in Cloud Asset Inventory.
  - Properties: exposure, auth, throttling, WAF, TLS, access logging, backends, routes.
  - Rule: "NOT ESTABLISHED IS NOT FALSE".
  - Issue codes: unauthenticated, api_key_only, no_throttling, no_waf, weak_tls, no_access_logging.

  Sources: [engine/cnapp_api_inventory.py:1-56](engine/cnapp_api_inventory.py); callers [engine/aws_apisec.py](engine/aws_apisec.py), [engine/azure_apis.py](engine/azure_apis.py), [engine/gcp_apis.py](engine/gcp_apis.py)
- Kubernetes Ingress and Gateway API objects are explicitly NOT read. Every inventory that could include a cluster carries `KUBERNETES_NOT_READ` ("reading them is a new grant on the overwatch-reader ClusterRole") — [engine/cnapp_api_inventory.py:57-66](engine/cnapp_api_inventory.py)
- OpenAPI spec ingest (P6.2) stores a reduced spec and binds it to an inventory entry by host and base path; ambiguous matches are reported, never guessed. It then judges spec posture. The judged specs carry `servers` URLs — [hub/cnapp_service.py:1941-1993, 2017-2035](hub/cnapp_service.py)
- **Attack-path feed:** `enumerate_paths` is a bounded DFS from `internet` to crown-jewel or admin sinks — [docs/claude/aws-live-scanner.md:96-103](docs/claude/aws-live-scanner.md). The EASM join key is that every path's `edges[0]` is `[internet, <asset>, "EXPOSED_TO"]` — [engine/aws_easm.py:97-108](engine/aws_easm.py). Azure and GCP build the same `internet -EXPOSED_TO->` edges and run paths on `cnapp_correlate` — [engine/azure_graph.py:1-31](engine/azure_graph.py); [engine/gcp_graph.py:1-25](engine/gcp_graph.py)
- **Console:**
  - Routes `/attack-surface`, `/attack-surface/asset`, `/apis` and `/threat-intel` — [frontend/src/App.tsx:100-118](frontend/src/App.tsx); nav entries "Attack Surface", "APIs" and "Threat Intel" — [frontend/src/lib/nav.ts:80, 87, 133](frontend/src/lib/nav.ts)
  - The Attack Surface screen calls `api.orgExternalSurface()` for the org scope, otherwise `api.externalSurface(scope)`, which hits `/accounts/{id}/external-surface` — [frontend/src/routes/AttackSurface.tsx:143-146](frontend/src/routes/AttackSurface.tsx); [frontend/src/api/client.ts:1300-1316](frontend/src/api/client.ts)
  - Its empty state reads "No internet-facing assets in scope — nothing is externally reachable." — [frontend/src/routes/AttackSurface.tsx:230](frontend/src/routes/AttackSurface.tsx)
  - The org sample mode iterates `SAMPLE_ACCOUNTS` (AWS sample accounts) — [frontend/src/api/client.ts:1310-1316](frontend/src/api/client.ts)

### Inferences
- The external surface is a view over an existing graph, not a separate data store. Nothing in it records when an asset first appeared or last changed. Change tracking (section 4) runs at the finding level, not per surface asset.
- The empty-state wording "nothing is externally reachable" could be read as a clean verdict when the surface is merely empty because reads failed. I did not verify whether the screen also shows the scan's coverage caveats next to it. That matters under the "never a false clean" rule.

### Gaps
- I did not check whether `/accounts/{id}/external-surface` passes the route walk in `tests/test_api_v2.py`, or whether a `/scopes/{uid}/external-surface` twin is required. No `/scopes/{uid}/external-surface` route was found by grep.

## 3. What exposure coverage exists for Azure, Google Cloud and Kubernetes, and is there a multi-cloud external surface view?

### Takeaway
Azure and GCP both have real, configuration-derived exposure oracles on the shared `cnapp_exposure` contract, feeding toxic attack paths. Azure covers public IP, both NSGs, load balancer, application gateway and anonymous blob. GCP covers external IP, hierarchical and VPC firewalls, Cloud Run and Functions, GKE, Cloud SQL, public buckets and datasets, and allUsers. Kubernetes has no internet-exposure model: Services, Ingress and Gateway objects are not read. The EASM screen and fleet view are AWS-account-based. The roadmap lists "Feed each provider's public endpoints into" `aws_easm` as planned P2 work, so a multi-cloud external surface view is not built (as an explicit feature).

### Cited Findings
**Azure**
- `azure_graph` draws internet → NIC → VM → managed identity → subscription Owner. Exposure gates are the public IP, the subnet NSG and the NIC NSG, and both NSGs must admit the port. With no NSG, a Standard public IP admits nothing and a Basic one admits everything — [engine/azure_graph.py:1-31](engine/azure_graph.py)
- Public fronts are modelled: `AzureLoadBalancer` (backend pools, inbound NAT rules) and `AzureApplicationGateway` (public listeners routed to backend pools), with a per-NIC `NicExposure` of direct and front verdicts — [engine/azure_graph.py:598-606, 702-703, 767-780, 880-891](engine/azure_graph.py)
- Anonymous-read blob containers are drawn as `internet -EXPOSED_TO-> container` from three gates (`azure_public_data`). This gives AZ-STG-06 (HIGH) and AZ-PATH-08 (CRITICAL when classified) — [engine/azure_graph.py:26-27, 1175-1183](engine/azure_graph.py); [docs/claude/multicloud-azure.md:60-61](docs/claude/multicloud-azure.md)
- Toxic paths found: AZ-PATH-01, 02, 03, 04, 06, 07, 08 (grep of `engine/azure_graph.py`). A VM whose exposure is undetermined is a WARN on every path, never omitted — [docs/claude/multicloud-azure.md:69](docs/claude/multicloud-azure.md)
- Azure network-category checks: AZ-NSG-01 (HIGH), AZ-PIP-01 (CRITICAL), AZ-STG-05, AZ-KV-03, AZ-AKS-02 (AKS API server public with no authorized IP ranges) — [engine/azure_checks.py](engine/azure_checks.py) (`_def(..., _NETWORK` entries; AKS-02 at :228-231). API Management is in the API inventory with AZ-APIM-01 (weak TLS) and AZ-APIM-02 (old management API versions) — [engine/azure_apis.py:1-25](engine/azure_apis.py)
- The roadmap's remaining Azure exposure work: "Exposure across L7, PaaS, Private Endpoint, Network Security Perimeter and UDR" — [docs/MULTICLOUD_ROADMAP.md:512](docs/MULTICLOUD_ROADMAP.md)

**Google Cloud**
- `gcp_graph` draws `internet -EXPOSED_TO->`:
  - Compute instances, per interface and per address family, through hierarchical policies → network policies → VPC rules in enforcement order, with deny winning ties;
  - Cloud Run and Cloud Functions with a public invoker and open ingress;
  - GKE control planes that are public with no authorized networks;
  - public buckets and BigQuery datasets (org-policy public access prevention is honoured);
  - Cloud SQL with a public address and an authorized network covering the whole internet;
  - `GcpAnyUser` for allUsers and allAuthenticatedUsers.

  Source: [engine/gcp_graph.py:1-62](engine/gcp_graph.py)
- Toxic paths GCP-PATH-01..08 (grep of `engine/gcp_graph.py`). `gcp_checks_network.py` holds 43 distinct GCP-NET IDs, including TLS policy on external load balancers and Cloud Armor (attachment, Adaptive Protection) — [engine/gcp_checks_network.py:1-2, 282-336](engine/gcp_checks_network.py)
- Known GCP gaps: load balancer backends are not in Cloud Asset Inventory, "so a load balancer never exposes an instance here" — [docs/claude/multicloud-gcp.md:163](docs/claude/multicloud-gcp.md). The full oracle (hierarchical policies, load balancers, Cloud Armor, IAP, Private Service Connect) is listed as future work — [docs/MULTICLOUD_ROADMAP.md:834](docs/MULTICLOUD_ROADMAP.md). An ingress admitting only Cloud Load Balancing is "not established" — [engine/gcp_apis.py:22-25](engine/gcp_apis.py)

**Kubernetes**
- The cluster reader lists only namespaces, pods, serviceaccounts, networkpolicies, the four RBAC kinds and validatingwebhookconfigurations — `k8s_source.RESOURCES`, [engine/k8s_source.py:59](engine/k8s_source.py). Services, Ingress and Gateway are not among them, and `cnapp_api_inventory.KUBERNETES_NOT_READ` says so — [engine/cnapp_api_inventory.py:57-66](engine/cnapp_api_inventory.py)
- Kubernetes exposure-adjacent checks are pod-level: hostNetwork and hostPort (K8S-POD-11), plus a missing default-deny NetworkPolicy — [engine/k8s_checks.py:300-305, 361-366, 423, 969](engine/k8s_checks.py). No `internet`/`EXPOSED_TO` usage found in `engine/k8s_*.py`.
- The in-cluster runner (Plane B, D32) does TLS posture probes of in-cluster Services at ClusterIPs only. "An external IP, a load balancer's address and a NodePort are never probed" — [engine/k8s_probe.py](engine/k8s_probe.py) docstring; [docs/DECISIONS.md:1184-1223](docs/DECISIONS.md)
- For EKS, the AWS side covers EKS-01 (public API endpoint), and pods are drawn on the AWS graph through IRSA (KSPM/KIEM) — [docs/claude/aws-live-scanner.md:441](docs/claude/aws-live-scanner.md)

**Multi-cloud surface view**
- The roadmap §6.6 sets the disposition for `aws_easm` as "**Feed** each provider's public endpoints into it — P2" — [docs/MULTICLOUD_ROADMAP.md:1434](docs/MULTICLOUD_ROADMAP.md)
- The AccuKnox parity plan rates "API inventory and authentication posture" as partial ("◐ AWS API Gateway authentication (`aws_apisec`), L7 exposure, EASM", P6.1), and lists P6.1 as multi-cloud API inventory from configuration (API Gateway, APIM, Apigee, Kong, Istio, NGINX ingress) — [docs/ACCUKNOX_PARITY_PLAN.md:201, 552](docs/ACCUKNOX_PARITY_PLAN.md)
- The cross-cloud stitcher treats a federation trust that admits any subject as an internet exposure — [docs/claude/multicloud-crosscloud.md:15-17](docs/claude/multicloud-crosscloud.md)

### Inferences
- `serialize_scanner` writes `graph_full` for every provider's scan ([hub/cnapp_service.py:341-371](hub/cnapp_service.py)). Every `/accounts/{id}` route is documented as a twin of `/scopes/{uid}` once `{id}` is a non-AWS scope uid ([hub/cnapp_service.py:1009-1015](hub/cnapp_service.py)). So `/accounts/{scope_uid}/external-surface` would probably run `aws_easm` over an Azure or GCP graph, since those also use an `internet` node and `EXPOSED_TO`. I found no test or doc asserting this: `tests/test_easm.py` is the only EASM test file, and the org view and sample mode are AWS-only. Treat per-scope non-AWS EASM as unverified, and the fleet view as AWS-only.
- Kubernetes is the largest exposure blind spot. Covering Ingress, LoadBalancer Services and Gateway API would need a new RBAC grant, which is a product decision, plus a new node kind (CLAUDE.md rule 15).

### Gaps
- I did not verify which Azure PaaS services (App Service, Functions, SQL, Cosmos, Front Door) feed `EXPOSED_TO` versus only configuration checks. `azure_checks.py` has 7 `publicNetworkAccess` mentions; I did not trace them into the graph. Front Door: "not found" in `azure_graph.py`, except as a roadmap mention in `cnapp_exposure.py:9`.

## 4. Is there outside-in scanning, certificate monitoring, subdomain/dangling DNS detection, threat-intel matching, leaked-secret detection, or change detection on exposure?

### Takeaway
There is no outside-in scanning of any kind: no port scanning, no internet-wide DNS or subdomain enumeration, no certificate-transparency lookups, no HTTP fingerprinting, and no third-party attack-surface data (Shodan, Censys and similar: not found). The nearest equivalents are:
- configuration-derived dangling DNS (Route 53 only);
- certificate inventory posture (ACM, AWS-side);
- in-cluster TLS probes (Plane B, ClusterIPs only);
- offline or opt-in threat-intel IOC matching against graph identifiers;
- leaked-credential ingest from operator-supplied breach data (no network calls);
- finding-level drift digests from scheduled scans.

### Cited Findings
- **Outside-in scanning:** `aws_easm` "never sends a packet at a target" — [engine/aws_easm.py:7-9](engine/aws_easm.py). No `nmap`, Shodan, Censys or crt.sh references were found in `docs/DECISIONS.md`, `docs/MULTICLOUD_ROADMAP.md` or `docs/ACCUKNOX_PARITY_PLAN.md` (grep). The egress allowlist is four files: `aws_kube.py`, `cnapp_connectors.py`, `aws_layer_fetch.py` and `aws_vulnfeed_fetch.py`. None of them is a scanner — [tests/test_zero_telemetry.py:92-93](tests/test_zero_telemetry.py)
- **Subdomain and dangling DNS:** R53-06 covers Route 53 public zones only, with confirmed takeovers for S3 website and Beanstalk and WARN for CloudFront, ELB and API-GW (section 1) — [engine/aws_live_scanner.py:8446-8556](engine/aws_live_scanner.py). No subdomain discovery beyond records in onboarded hosted zones (not found). No dangling-DNS equivalent for Azure DNS or Cloud DNS was found in `engine/azure_*` or `engine/gcp_*` (grep for "dangling" and "takeover" returned only AWS hits).
- **Certificates:**
  - ACM-01..05 (expiry at 30 days, key strength, failed or revoked, imported) — [engine/aws_live_scanner.py:12658-12749](engine/aws_live_scanner.py);
  - edge TLS policy checks: CFN-02 and CFN-06, ELB-03, APIGW-07, GCP SSL policies, AZ-APIM-01;
  - in-cluster TLS posture through the Plane B runner, with `certificate_facts` reducing a DER cert and "the certificate itself never leaves the runner" — [engine/k8s_probe.py](engine/k8s_probe.py) docstring.

  No external certificate monitoring (CT logs, served-cert scanning of public endpoints) was found.
- **Threat intel:**
  - `aws_threatintel` is an offline CVE → actors/campaigns/ransomware map plus IOC lists (domains, CIDRs, hashes). It is "pure stdlib... NO network primitive"; the default pack is `engine/threat_intel_default.json`, and an operator feed may be Ed25519-signed — [engine/aws_threatintel.py](engine/aws_threatintel.py) docstring.
  - Live MISP and OpenCTI pulls are opt-in under D33 (`CNAPP_THREATINTEL_LIVE_FETCH=1` plus operator-named sources; the fetch goes through `aws_vulnfeed_fetch`'s guarded primitives) — [engine/cnapp_threatfeed_fetch.py](engine/cnapp_threatfeed_fetch.py); [docs/DECISIONS.md:1227-1290](docs/DECISIONS.md).
  - IOC matching joins feed domains and hashes to identifiers already in the graph (`domain`, `dns`, `DomainName`, `name`, `fqdn`, image digests): "No new data is collected" — [hub/cnapp_service.py:4721-4741](hub/cnapp_service.py). Network-log ingest (Squid) matches hosts against feed CIDRs and domains — [hub/cnapp_service.py:6935-6952](hub/cnapp_service.py).
- **Leaked secrets and credentials:**
  - `aws_ingest_credexp` is a "vendor-neutral breach-corpus normaliser", wired to CREDEXP-00..03. It is explicit that "THIS MODULE MAKES NO NETWORK CALLS... the operator runs the query, and hands the result here", because querying a breach service would send the org's people (PII) to a third party. Credential material never enters the product (salted digests) — [engine/aws_ingest_credexp.py](engine/aws_ingest_credexp.py) docstring; [docs/claude/repository-map.md:64](docs/claude/repository-map.md)
  - `aws_secrets` covers where secrets live in AWS, never their values. It does name-keyword and regex scans of configuration surfaces — [engine/aws_secrets.py](engine/aws_secrets.py) docstring.
  - Verifying that a secret is live "is an active call, and stays off unless D20 says otherwise" — [docs/ACCUKNOX_PARITY_PLAN.md:488](docs/ACCUKNOX_PARITY_PLAN.md)
  - Secrets in code is planned as P4 ("Ingest from the owner's Secrets-Scanner repo, or port it") — [docs/MULTICLOUD_ROADMAP.md](docs/MULTICLOUD_ROADMAP.md) §6.6 table.
- **Change detection:**
  - "CTEM — continuous scheduled scanning + drift digests". Per-account schedules run hourly, daily, weekly or at an interval.
  - Each scan folds into the lifecycle store (new, resolved, reopened, mutated, posture delta, MTTR).
  - One drift digest per scan or per day goes out through connectors.

  Sources: [docs/claude/hub-and-console.md:205-240](docs/claude/hub-and-console.md); [hub/cnapp_connectors.py:3665-3725](hub/cnapp_connectors.py)
- The digest's `newly_exposed` field is the list of NEW FINDINGS (any check), with `newly_on_path` the subset on an attack path. It is not a diff of the external surface asset list — [hub/cnapp_connectors.py:3694-3719](hub/cnapp_connectors.py)
- **Pen-test ingest:** `aws_ingest_pentest` reads garak `eval` rows and a generic format onto the graph (the D4 alternative to red teaming) — [engine/aws_ingest_pentest.py:1-30, 72, 120](engine/aws_ingest_pentest.py). Commercial scanner ingest covers code scanners (SonarQube, Snyk API; SARIF from others) — [engine/cnapp_scanner_ingest.py](engine/cnapp_scanner_ingest.py) docstring. No DAST or EASM-vendor result ingest was found.

### Inferences
- A diff of the external surface (new internet-facing asset, newly opened port, new public DNS record, asset no longer exposed) could be built from two stored `graph_full` snapshots with no new egress. It does not exist today.
- Threat-intel matching is limited to identifiers MonitorCloud already holds. Without outside-in data, it cannot learn what attackers see (open services, banners, exposed versions).

### Gaps
- I did not check whether `aws_ingest_pentest.parse_generic` could take network or DAST pen-test results (e.g. Nuclei or ZAP JSON). The docstring frames it as an AI red-team results lane.

## 5. Which product rules constrain new attack-surface work?

### Takeaway
The charter is read-only, configuration-derived and zero-telemetry. The hub's egress is pinned to four files, and growing that list is a recorded decision. No engine code may carry a URL literal (an allowlisted-hosts check), and no test may reach the network. Active probing is out of scope for AI (D4) and is recommended, but not yet recorded, as a general D-entry (roadmap decision #16, which engineering may not decide). DAST and active testing (D20) are only a recommendation, and only for customer-operated Plane B runners against registered targets. Outside-in CyCognito-style scanning from the hub would therefore cross several recorded or pending lines. Ingest of customer-run results, and Plane B-style runners, are the in-charter seams.

### Cited Findings
- **CLAUDE.md rules:**
  - "Read-only on the customer's cloud... A write is a decision recorded in docs/DECISIONS.md first (D11)";
  - "Never a false clean... A denied, throttled, failed or unread check is NOT EVALUATED, never PASS";
  - "Zero telemetry. No URL literal in engine code. No test may reach the network";
  - "Cloud SDKs are confined (D15)";
  - "A new module needs a real caller in the same slice";
  - "A new node kind goes in four places";
  - "Not engineering's to decide: docs/DECISIONS.md D11–D13 and roadmap decisions #2, #3, #16".

  Source: [CLAUDE.md](CLAUDE.md), "Rules for every change" 1, 2, 7, 8, 9, 15, 17.
- **D11:** the rule actually kept is "MonitorCloud mutates only resources it created. It never mutates a customer's". Auto-fix governance is built and execution is withheld — [docs/DECISIONS.md:448-496](docs/DECISIONS.md)
- **D12:** the egress allowlist is pinned (`test_d12_the_egress_allowlist_is_pinned`), and "growing it is now a decision that has to be written down here first". D14 added `aws_vulnfeed_fetch.py` as the fourth file — [docs/DECISIONS.md:498-521](docs/DECISIONS.md); [tests/test_zero_telemetry.py:92-93](tests/test_zero_telemetry.py)
- **Zero-telemetry tripwire:**
  - It fails on telemetry SDKs, on network primitives (`socket`, `ssl`, `http.client`, `urllib.request`, `requests`, `httpx` and others) outside `EGRESS_ALLOWLIST`, and on hardcoded hosts outside `_ALLOWED_HOSTS`;
  - Plane B processes (`cnapp_scan_runner.py`, `cnapp_ctl.py`, `cnapp_cluster_runner.py`) are held to declared primitives inside declared functions (Section H).

  Source: [tests/test_zero_telemetry.py:1-22, 80-130, 430-505](tests/test_zero_telemetry.py)
- **D4 and declared non-goals:** there is no active adversarial probing of models or agents, "Not behind a flag, not opt-in, not 'in a sandbox account'". The reasons are cost, indistinguishability from an attack in the customer's telemetry, and tripping provider detections. The stated alternative is "toxic flow + graph-proven exploitability + pen-test ingest" — [docs/DECISIONS.md:147-181, 339-371](docs/DECISIONS.md)
- **Roadmap decision #16:** "New D-entry: no active probing of customer estates, in general — **Yes.** D4 today covers AI red-teaming only" — [docs/MULTICLOUD_ROADMAP.md:1600](docs/MULTICLOUD_ROADMAP.md). The roadmap frames this as "a deliberate position against simulation-based competitors" ("proven from configuration, without touching your estate") — [docs/MULTICLOUD_ROADMAP.md:1469](docs/MULTICLOUD_ROADMAP.md). F2 plans to record the D-entries for #1 and #16 — [docs/MULTICLOUD_ROADMAP.md:367](docs/MULTICLOUD_ROADMAP.md). No such general D-entry was found in `docs/DECISIONS.md` (grep for "active probing" matches only the AI non-goal at :351).
- **D20 (parity plan, a recommendation):** DAST and AI red teaming "yes, but only customer-operated, against targets the customer registers, never from the hub". It runs in the Plane B runner with the customer's credentials, under a workspace allowlist of target URLs, with results through `aws_ingest_pentest`. "D4's concerns stand for any hub-initiated probe" — [docs/ACCUKNOX_PARITY_PLAN.md:388-399](docs/ACCUKNOX_PARITY_PLAN.md). DAST (ZAP, Burp, Nuclei) is ✗ and "⛔ adjacent to D4 (active testing)", behind D20 at P1.11; API DAST is behind D20 at P6.4 — [docs/ACCUKNOX_PARITY_PLAN.md:189, 204, 495, 555](docs/ACCUKNOX_PARITY_PLAN.md). D20 does not appear in `docs/DECISIONS.md` (grep).
- **D32 (taken):** the in-cluster runner may open connections only to cluster-assigned addresses, never to external IPs, load balancers or NodePorts. "It pushes inbound, the hub gains no egress" — [docs/DECISIONS.md:1184-1223](docs/DECISIONS.md)
- **D33 (taken):** live threat-intel pulls are opt-in. They go only to operator-named hosts, through the existing seam, and "A question goes out; nothing about the estate does" — [docs/DECISIONS.md:1227-1290](docs/DECISIONS.md)
- **credexp precedent:** a breach-service query "sends acme.com's people to a third party", so the operator runs it and MonitorCloud ingests the result. Adding a fourth egress file "would widen the tripwire that is MonitorCloud's most load-bearing claim" — [engine/aws_ingest_credexp.py](engine/aws_ingest_credexp.py) docstring
- **D16:** sovereignty is per connection, and egress hosts per environment are registered in `cnapp_endpoints` (which generates NETWORK.md) — [docs/DECISIONS.md:654](docs/DECISIONS.md); [engine/cnapp_endpoints.py](engine/cnapp_endpoints.py) docstring
- **D13:** inbound connectors are vendor-neutral (field names in alias tables), which is relevant to ingesting any EASM vendor's output — [docs/DECISIONS.md:523](docs/DECISIONS.md); [engine/cnapp_scanner_ingest.py](engine/cnapp_scanner_ingest.py) docstring

### Inferences
- **Hub-initiated outside-in scanning** (port scans, banner grabs, HTTP crawling of the customer's public IPs and domains) would need:
  - a new egress file (a D12-class decision);
  - URL or host configuration only, never literals;
  - a resolution of roadmap #16, which as currently recommended would forbid it.

  It is not engineering's call under CLAUDE.md rule 17.
- **Passive outside-in data** (CT logs, passive DNS, Shodan or Censys lookups) is "a question goes out" egress, like D33. It still sends the customer's domains or IPs to a third party, which is exactly the PII and estate-disclosure concern raised in `aws_ingest_credexp`. A D33-style decision (opt-in, operator-named sources, through `aws_vulnfeed_fetch`'s guarded primitives) would be the precedent.
- **The in-charter options today:**
  1. Ingest outside-in results the customer produces (an EASM-vendor export, Nuclei or ZAP JSON) through a vendor-neutral lane (D13), joined to the graph the way pen-test and credexp ingest are.
  2. Derive more from configuration: Azure and GCP endpoints into `aws_easm` (roadmap P2), Azure DNS and Cloud DNS dangling records, a surface-diff over stored graphs, Kubernetes Ingress and LoadBalancer reads (needs a new RBAC grant).
  3. A Plane B runner that the customer operates against registered targets, if D20 is accepted.

### Gaps
- I did not verify whether `tests/test_decisions.py` already has a guard covering general (non-AI) probing. The docstrings and docs cite only the model, agent and guardrail call ban and the read-shaped permission ledger.
- I did not read NETWORK.md in full for an existing statement on scanning.
