# MonitorCloud — AccuKnox Parity Plan

*Draft v0.1 · 10 Nov 2026 · for the product owner*

**What this is.** A capability-by-capability comparison of the AccuKnox platform (docs
v3.7) with MonitorCloud as it stands on `main` @ `d1ebd8c`. It also gives a sequenced plan
to implement every AccuKnox capability MonitorCloud lacks.

**What this is not.** A decision. About a third of AccuKnox's platform sits on the far
side of lines this product has drawn on purpose. Implementing "all of it" means
reopening those decisions, and they are the owner's to reopen.

- `docs/AI_CNAPP_ROADMAP.md` records several of those lines in its skip list.
- `docs/DECISIONS.md` records the rest as D2, D4 and D11.

So this plan does three things:
1. names the decisions it reopens;
2. recommends an answer to each;
3. builds every reopened capability as a separately packaged, opt-in plane, so the
   agentless core keeps every promise it makes today.

---

## 1. The headline

**AccuKnox is an agent-first platform with an agentless shell. MonitorCloud is the
reverse.**

AccuKnox's centre of gravity is KubeArmor, its CNCF eBPF/LSM runtime enforcer. Its
differentiators all hang off a privileged in-cluster agent:
- process whitelisting;
- inline blocking;
- auto-discovered least-permissive policies;
- micro-segmentation;
- the AgentZ agent sandbox;
- the prompt firewall.

Its ASPM largely orchestrates third-party engines: SonarQube, Checkmarx, Opengrep, Trivy,
Checkov, ZAP, Burp and Nuclei.

MonitorCloud's centre of gravity is the graph:
- effective permissions;
- attack paths and choke points across accounts and clouds;
- coverage honesty;
- metrics that refuse to claim what they did not measure.

All of it runs agentless and zero-telemetry. On posture, identity, attack-path analysis,
AI posture depth and compliance rigour, **MonitorCloud is already at or ahead of parity**.
The gaps cluster in four places:

| Gap cluster | Size | Why it is a gap |
|---|---|---|
| **Runtime protection (CWPP agent)** | Very large | The owned-sensor SKU exists only as a hub-side contract. Its image is `REPLACE_ME/overwatch-ebpf-sensor`. There is no kernel engine, no enforcement and no policy discovery. |
| **ASPM breadth** | Large | No native SAST, secrets-in-code or DAST, and no CI plugins beyond GitHub Actions. The IaC scanner is AWS-only, and there is no SCM integration. |
| **AI runtime controls** | Large | The prompt firewall / AI gateway, red teaming, the agent sandbox and endpoint shadow AI are all declined by recorded decisions. |
| **Integration & platform surface** | Medium | No SSO, no ServiceNow/QRadar/Sentinel/syslog, no DOCX/PDF reports, and AWS is the only marketplace. |

**Recommendation in one line:** close the in-charter gaps first (≈ 6 months, ~4
engineers). Then build the enforcement plane on KubeArmor rather than writing a kernel
engine (≈ 6–9 months, ~3 engineers including one with kernel/eBPF depth), and only after
the owner reopens D11/D17. Keep the honesty differentiator: every enforcement feature
ships default-audit, with its coverage stated.

---

## 2. How this was produced, and how far to trust it

**AccuKnox sources:**
- the documentation site `help.accuknox.com`, including the navigation tree and the
  v3.4 and v3.7 release notes;
- the integrations index;
- the use-case pages for ASPM, CDR, Prompt Firewall, AgentZ, ModelArmor, red teaming,
  shadow AI, hardening and network segmentation;
- the KubeArmor policy specification (`docs.kubearmor.io`);
- five AccuKnox PDFs: two CNAPP feature sheets, the Capabilities deck, and the CWPP and
  CDR one-pagers.

The marketing site `accuknox.com` returned **HTTP 403** to automated fetches, so its
solution pages could not be read directly. Search-engine summaries of them were used
only where the docs corroborate them.

**Confidence:**
- Everything below is AccuKnox's own description. None of it was tested.
- Where two AccuKnox sources conflict, the conflict is noted.
- Some feature-sheet items were marked "Roadmap: Jan/Mar 2025" in 2024 material. They
  count as shipped only where the v3.4/v3.7 docs show them.

**MonitorCloud sources:**
- the module docstrings of all 179 engine modules plus the hub, provider and store
  modules;
- `CLAUDE.md`, `docs/DECISIONS.md` and `docs/AI_CNAPP_ROADMAP.md`;
- the deploy artifacts and the console route list;
- the 2026-11-09 review report, all 94 of whose findings are fixed on `main`.

**Where AccuKnox's claims are thinner than its marketing.** These are worth knowing
before matching them feature for feature:
- **KnoxGuard (admission).** The docs say Kyverno is the only engine. Privileged-pod
  denial is the "only security posture rule currently supported". CVE thresholds are
  "not yet available".
- **Hardening library.** It is fourteen one-line policy cards. No MITRE/STIG/NIST policy
  library with a count was found.
- **KubeArmor network rules.** These are protocol-level only: TCP, UDP and ICMP, with no
  ports or IPs in the published spec. DNS egress rules are claimed for v3.5/v3.6.
- **ModelArmor.** It is described inconsistently. One page claims pickle/PyTorch/Keras
  scanning; another describes no file-format scanner at all.
- **CDR.** It has "40+ rules per cloud", sourced from cloud audit logs only. Its
  auto-remediation covers public buckets and public IPs, run through the customer's
  GitHub Actions or Jenkins.
- **ASPM.** It names Opengrep and SonarQube for SAST, and Trivy, Checkmarx, Sonatype and
  Snyk for SCA. Its DAST is ZAP, Burp and Nuclei. The quality is the underlying tool's.

---

## 3. Capability matrix

**Legend:**
- ✅ at or above parity;
- ◐ partial;
- ✗ missing;
- ⛔ declined by a recorded decision.

The "Plan" column points at the slices in §6.

### A. Cloud security posture (CSPM) and multi-cloud

| AccuKnox capability | MonitorCloud today | Plan |
|---|---|---|
| Agentless CSPM: AWS, Azure, GCP, Oracle | ✅ AWS (591 checks), Azure (CIS 6.0.0 complete, attack paths), GCP (373 checks, CIS 5.0.0, toxic paths) · ✗ OCI | P8.1 (already Phase 5 of `MULTICLOUD_ROADMAP`) |
| Org/tenant-level onboarding (AWS Org, Azure Org, GCP impersonation) | ✅ AWS Org/StackSet, Azure admin consent, GCP org/folder scope | — |
| AWS GovCloud | ◐ partitions in `cnapp_endpoints` (D16); onboarding not exercised | P0.9 |
| Asset inventory, asset rule engine | ✅ inventory, WQL, saved queries as controls | P0.5 (rules) |
| Misconfiguration drift | ✅ lifecycle store: NEW/RESOLVED/REOPENED/MUTATED (v2 fingerprint) | — |
| Terraform-based onboarding | ✅ AWS scanner-role module, Azure modules | — |
| Attack paths | ✅ well ahead of AccuKnox: gated-multiplicative scoring, choke points, estate-wide, cross-account, cross-cloud | — |

### B. Identity (CIEM, NHI)

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| CIEM: over-provisioned access, unused identities | ✅ effective permissions (identity ∩ boundary ∩ SCP ∩ RCP), SLAD/Access Analyzer right-sizing, least-privilege generation, NHI posture, leaked-credential join, Entra ID checks | — |
| Agent identities (AI) | ✅ AgentCore identities, agency/HITL, toxic flow | — |

### C. Kubernetes (KSPM, KIEM, admission)

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| Cluster misconfiguration scan, CIS K8s benchmark | ✅ 31 `K8S-` checks, CIS K8s mapping, EKS KSPM | — |
| KIEM: RBAC graph, excessive permissions, unused service accounts | ✅ escalation primitives → `KubeAdminCapability`, workload identity → cloud | P0.11 (unused-SA) |
| In-cluster scanner (Helm job): node scan, running-image SBOM | ✗ MonitorCloud reads the API remotely | P2.4 |
| K8TLS (TLS/certificate posture of in-cluster endpoints) | ✗ | P2.4 |
| Admission controller (KnoxGuard on Kyverno), PSA | ◐ decision engine `aws_admission` + webhook contract; image is a placeholder | P4 |
| Workload hardening / runtime application hardening | ✗ needs the runtime plane | P3 |
| Network micro-segmentation (discovered NetworkPolicy) | ◐ static SG micro-seg + flow-log scope-down (AWS); segmentation derived from attack paths; no K8s NetworkPolicy discovery | P3.7 |
| OpenShift, Rancher, Nutanix, Spectro Cloud, GKE Autopilot onboarding | ◐ generic connector works; no distro-specific guidance | P2.5 |

### D. Agentless workload and VM security

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| Agentless VM vulnerability and malware scan | ✅ EBS side-scan, live from the SIDESCAN section (existing snapshot by default, create-and-delete opt-in), userspace ext4/xfs/LVM, Berkeley DB rpmdb (AL2, RHEL 7/8), OSV matching, malware scan, Windows via SSM · not yet validated against a real account | P2.1, P2.1b |
| VM CIS/STIG benchmarking (AccuKnox "RAT") | ◐ CIS AL2: 35 of 287 decided, 199 blocked on `DissectExtractor` | P2.2 |
| Container image / registry scanning (9+ registries) | ✅ ECR native + own SBOM; GHCR, Docker Hub, Harbor, ACR, generic v2 · ✗ named GAR, Quay, JFrog, Nexus, DTR; no regex scan patterns | P0.7 |
| Lambda / serverless | ✅ Lambda artifact side-scan; Cloud Run/Functions checks | — |
| Azure / GCP disk scanning | ✗ AWS only | P2.3 |

### E. Runtime workload protection (CWPP, agent-based)

| AccuKnox (KubeArmor) | MonitorCloud | Plan |
|---|---|---|
| eBPF sensor: process, file, network telemetry | ◐ ingest contract (`aws_sensor`), runtime rule pack, third-party EDR/Falco ingest (`aws_edr`) · **✗ no sensor** | P3.1–3.2 |
| LSM inline enforcement: Allow/Audit/Block; process whitelisting; file and capability control | ⛔ skip list ("eBPF/LSM enforcement, block mode") | D17 → P3.3 |
| Auto-discovered least-permissive policies (audit → block) | ✗ | P3.4 |
| Hardening policy templates (SA token, FIM, package managers, /tmp noexec, …) | ✗ | P3.5 |
| Inline mitigation of unpatched CVEs ("compensatory controls") | ✗ (MonitorCloud knows which CVEs are reachable; it cannot act on them) | P3.6, **the differentiator** |
| FIM, cryptominer and Log4Shell defense, blocking package managers | ✗ | P3.8 |
| VM / bare metal (systemd), Windows nodes, Fargate (BlueLock), edge/IoT/5G | ✗ | P3.9–3.10, P9 |
| Runtime-verified vulnerability prioritisation | ◐ code reachability (`aws_reachability`) without a runtime signal | P3.8 |
| Enforcement continues if the control plane is down | n/a | P3.11 |

### F. Application security (ASPM)

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| SAST (Opengrep, SonarQube) | ✗ native · ◐ SARIF ingest | P1.1 |
| SCA, license | ✅ 7 lockfile parsers, SemVer/PEP 440/Gem comparators, license policy, VEX | — |
| Secrets in code, IaC, images, ConfigMaps | ◐ on-disk secrets (side-scan), SSM/Secrets Manager posture · ✗ secrets in repos | P1.4 |
| IaC: Terraform, Helm, K8s manifests, CloudFormation, CDK, Ansible, ARM, Dockerfile | ◐ AWS Terraform and CloudFormation only (100+ checks) | P1.3 |
| Container scan in CI | ✅ GitHub Action (Trivy → CycloneDX → hub), image-assurance gate | P1.2 |
| DAST (ZAP, Burp, Nuclei), authenticated | ✗ · ⛔ adjacent to D4 (active testing) | D20 → P1.11 |
| CI/CD plugins: Jenkins, GitLab, Azure DevOps, Bitbucket, CircleCI, CodePipeline, Cloud Build, Harness, Bamboo | ✅ `deploy/ci/`: GitLab component, Jenkins library, Azure DevOps template, Bitbucket Pipe, CircleCI orb, CodeBuild/CodePipeline, Cloud Build, Harness, plus the GitHub Action, all around the same runner; conformance-tested, none run on its real platform · ✗ Bamboo · ⛔ marketplace listings (D26) | P1.2 |
| Native SCM app (GitHub, GitLab, Bitbucket; per-branch scan config) | ✅ `hub/cnapp_scm.py`: a webhook starts the customer's own pipeline, with per-branch rules on the binding; the hub clones nothing; exercised against a fake provider only · ⛔ a published MonitorCloud app (D29: each workspace registers its own) · ✗ Bitbucket Data Center, a console screen | P1.5 |
| PR decoration, quality gates, IDE extension (planned at AccuKnox) | ✅ status checks, one summary comment updated in place and GitHub line annotations, the verdict from `aws_guardrail` (an incomplete scan is never a pass) · ✗ IDE (D26) | P1.6, P10.1 |
| Pipeline auditor (GitHub Actions misconfiguration) | ✗ | P1.7 |
| Code-to-cloud / code-to-runtime | ✅ code-to-cloud T1–T5 matcher, closed-loop PR remediation · ◐ no commit → image → workload provenance | P1.8 |
| Commercial scanner connectors (SonarQube, Checkmarx, Veracode, Snyk, Fortify) | ◐ SARIF/CycloneDX/SPDX ingest only | P1.9 |

### G. API security

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| API inventory and authentication posture | ◐ AWS API Gateway authentication (`aws_apisec`), L7 exposure, EASM | P6.1 |
| API Sec Proxy; Istio, Nginx, Kong and F5 traffic integration; spec generation from traffic | ✗ (needs a data-plane tap) | D19 → P6.3 |
| API rate-limit posture | ✗ | P6.1 |
| API DAST | ✗ | D20 → P6.4 |

### H. Supply chain and xBOM

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| SBOM (CycloneDX/SPDX), running-image SBOM (K8s) | ✅ ingest, snapshots, diff, license, VEX, estate SBOM coverage · ✗ running-image SBOM | P2.4 |
| xBOM projects, compare | ◐ SBOM diff per subject · ✗ project-level compare | P10.3 |
| AIBOM | ⛔ xBOM skip (D3 reversed for CBOM only); ✅ CBOM | D3b → P5.2 |

### I. Data security (DSPM)

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| DSPM (separate product in the docs) | ✅ tag-based DSPM over 12 store kinds, opt-in content sampling, sharing and cross-account flows, data-movement lineage, data perimeter | P5.1 (Azure/GCP content) |

### J. AI security

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| AI-SPM: Bedrock, SageMaker, AgentCore | ✅ deep: guardrail grading, AgentCore, agency, toxic flow, tool poisoning, MCP provenance, memory poisoning, vector stores, AI logging, LLMjacking rules, AI evidence pack | — |
| AI-SPM: Azure AI Foundry/OpenAI, Copilot Studio, Vertex/Gemini; on-prem Ollama/vLLM/Triton | ◐ GCP AI (15 checks), Azure AZ-AI-01 · ✗ Copilot Studio, on-prem inference | P5.1 |
| Model scanning (ModelArmor) | ◐ opt-in model-artifact scan (D10, FLOW-00 shape) · ✗ CI path, formats beyond pickle | P5.3 |
| Prompt firewall / AI gateway (proxy, SDK, browser plugin) | ⛔ skip list + D2 ("prompt text never enters the graph") | D19 → P5.4 |
| AI red teaming (prompt injection, jailbreak, hallucination probes) | ⛔ D4 ("no, and out of scope") · ✅ pen-test/garak result ingest | D20 → P5.5 |
| AgentZ: zero-trust agent sandbox (default-deny, egress control, per-action permission) | ⛔ skip list ("agent runtime sandboxing", "per-tool-call enforcement") | D17 + D19 → P5.6 |
| Shadow AI: cloud, Kubernetes, endpoints, browser | ✅ cloud (in-account) · ✗ Kubernetes · ⛔ endpoints/browser (skip list) | P5.7; endpoints D22 |
| AI frameworks: OWASP LLM, NIST AI RMF, ISO 42001, MITRE ATLAS, EU AI Act | ✅ in the crosswalk; EU AI Act tiering refused on honesty grounds | — |

### K. Detection and response (CDR, SIEM)

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| CDR from cloud audit logs, 40+ rules per cloud | ✅ AWS CloudTrail rule pack, GuardDuty/ASFF/SCC ingest, reachability-ranked incidents, forensics timeline, UEBA-lite, SIEM-style correlation, threat intel · ◐ Azure Activity Log / Entra sign-in and GCP audit-log rule packs | P7.1 |
| Auto-remediation (public bucket, public IP) via the customer's GitHub Actions or Jenkins | ◐ remediation-as-code, PR remediation, apply governance (`aws_remediate_apply`); execution withheld (D11) | P7.2 (in-charter path), D21 → P7.3 |
| AccuKnox SIEM product, FortiGate log ingestion | ✗ (MonitorCloud forwards to the customer's SIEM by design) | P7.4 (ingest adapters only) |

### L. Compliance and GRC

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| 33–45+ frameworks incl. DISA STIG, RBI MD-ITF | ✅ 5 native + 34 crosswalk-derived; CIS AWS Foundations 7.0.0, DB, Compute, Storage, EUC, AL2, Azure 6.0.0, GCP 5.0.0, K8s; custom frameworks; CISA ZTMM; AI frameworks · ✗ DISA STIG, RBI MD-ITF, several regional regulations | P0.9 |
| Compliance reports (PDF/CSV/JSON/DOCX, scheduled) | ◐ HTML/JSON/SARIF/ASFF, signed evidence bundles · ✗ DOCX/PDF, scheduled delivery | P0.6 |

### M. Workflow, remediation and integrations

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| Ticketing: Jira Cloud/Server, ServiceNow, Freshservice, ConnectWise, ServiceDesk Plus, GitHub Issues; bidirectional sync; custom field mapping | ◐ Jira, ServiceDesk Plus; one-way | P0.1 |
| Notification: Slack, email, webhook (+ Teams expected) | ◐ Slack, webhook, PagerDuty · ✗ email, Teams | P0.1 |
| SIEM: Splunk (app), QRadar, Sentinel, Sumo Logic, rsyslog, CloudWatch | ◐ Splunk HEC, webhook · ✗ QRadar, Sentinel, Sumo, syslog/CEF | P0.2 |
| Rules engine ("IFTTT for findings"), custom finding statuses | ◐ connector routing rules, correlation rules, custom controls · ✗ general workflow rules, custom statuses | P0.5 |
| Ask Ada AI copilot | ✅ grounded-RAG copilot (abstains), agentic copilot over read-only tools, MCP server | — |
| MCP server | ✅ local read-only MCP server (D6) | — |

### N. Platform, tenancy and deployment

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| SaaS (US/EU/ME/IN), on-prem Helm, air-gapped | ◐ self-hosted, air-gapped, Docker; no Helm chart for the hub; no SaaS | P10.4; SaaS is D23 |
| Multi-tenancy (soft/hard isolation), MSSP | ✅ workspaces, workspace RBAC, metering, MSSP · ◐ no hard isolation (dedicated DB per tenant) | P10.5 |
| SSO: SAML, Entra, Okta, Auth0 | ✗ local accounts + TOTP | P0.3 |
| Groups-based visibility, labels, tags, projects | ◐ workspaces, applications, projects · ✗ intra-workspace visibility groups | P0.4 |
| Marketplaces: AWS, Azure, Oracle, Red Hat | ◐ AWS only | P0.8 |
| CLI (`knoxctl`), IDE extension | ◐ scanner CLIs · ✗ platform CLI, IDE | P10.1–10.2 |
| Customisable dashboards, smart export | ◐ category dashboards, reports | P10.3 |

### O. Edge, IoT and 5G

| AccuKnox | MonitorCloud | Plan |
|---|---|---|
| IoT/edge workload protection; 5G (ORAN, 5GC, private 5G) | ✗ | P9, only after P3 and only on demand |

---

## 4. The architecture that makes "all of it" possible without breaking the core

Three planes. The first is today's product, unchanged. The second and third are new,
separately packaged and opt-in.

**Plane A: the agentless core (unchanged).**
- Read-only of config across AWS, Azure, GCP and Kubernetes.
- The hub never egresses except to customer-configured endpoints (connectors, SIEM).
- It "mutates only what it created" (D11).
- Every invariant test stays green: golden parity, zero telemetry, call surface,
  unreached modules.

**Plane B: customer-side scan runners (new; in-charter).** Containers the customer runs:
- in CI (ASPM, IaC, secrets, DAST if D20 allows);
- as an in-cluster CronJob (node scan, running-image SBOM, TLS posture, cluster AI
  discovery);
- as a scheduled job (repository scans).

Rules for Plane B:
- **Results push inbound** to the hub on the existing `ingest` RBAC tier, exactly like
  today's GitHub Action.
- **The hub gains no egress** and no new data.
- **Engines are pinned, open-source and checksum-verified.** The R-89 lesson applies:
  never pipe a mutable script into `sh`.

`overwatchctl` (P10.2, `engine/cnapp_ctl.py`) is the second Plane B process and follows
the same rules: the operator runs it against their own hub, every call is inbound to an
existing route under the caller's own RBAC, and the hub imports nothing from it (Section H).
It is a client of the whole API rather than of the `ingest` tier alone, so it presents
whatever credential the deployment accepts; that the hub mints no API token for it is D26.

**Plane C: the enforcement plane (new; opt-in SKU; behind owner decisions).** Signed
artifacts that run in the customer's environment and *act*:
- the runtime sensor and enforcer (KubeArmor-based);
- the admission controller;
- the AI gateway / prompt firewall;
- the agent sandbox policies;
- the remediation executor.

Rules for Plane C:
- **Default mode is Audit** everywhere. Blocking is a per-policy, per-namespace promotion
  that someone approves and that is logged.
- **Telemetry is inbound only, metadata only.** Prompt and payload content never reaches
  the hub (§5, D19).
- **It is a separate product.** It has a separate entitlement (the existing
  `owned-sensor` workspace entitlement is the pattern), a separate IAM/RBAC footprint and
  separate release artefacts.
- **The core never depends on it.** A customer who never installs Plane C sees no
  change.

The charter sentence changes from "MonitorCloud never mutates a customer resource" to:

> **"The MonitorCloud core never mutates a customer resource. The opt-in Enforce plane
> acts only under policies the customer approved, in Audit until promoted."**

That sentence is the owner's to approve (D17).

---

## 5. Decisions this plan needs (new D17–D23)

Each one reopens a recorded line. Each gives a recommendation, not a fait accompli.

### D17 · Ship an enforcement plane at all?

**Reopens:** the skip-list rows "eBPF/LSM enforcement, block mode, admission webhooks"
and "Agent runtime sandboxing".

**What changes:**
- **Pricing becomes per-workload.** Agents scale with nodes; the core prices per account.
- **It loses the cleanest air-gap story.** It can still ship offline, as KubeArmor
  does.
- **It adds a privileged agent to the customer's attack surface.**

**What it buys:** parity with AccuKnox's core differentiator, and prevention, which the
skip list conceded outright ("if a buyer's requirement is prevention, we are not the
product").

**Recommendation: yes, as a separate SKU.** Default-audit. The pitch is attack-path-driven
compensating controls (P3.6): runtime policy that severs the exact path the graph proved,
not a generic block list.

### D18 · Build or adopt the kernel engine?

**Recommendation: adopt KubeArmor (Apache-2.0, CNCF), with Tetragon as the fallback.**

- **Why not build:** writing and maintaining an eBPF + LSM (AppArmor/SELinux/BPF-LSM)
  enforcer across kernel versions is a multi-year, specialist undertaking, and it is
  AccuKnox's own moat. MonitorCloud's moat is the graph.
- **What MonitorCloud adds:**
  - the policy brain: discovery, attack-path derivation, the approval workflow;
  - packaging and signing;
  - the telemetry relay into the existing `aws_sensor` contract;
  - fusion onto the graph.
- **Before committing:** do a licence and supply-chain review of the KubeArmor
  distribution, and confirm upstream release cadence and kernel support (≥ 4.18, BPF-LSM
  ≥ 5.7).

### D19 · Do prompts, or API payloads, ever pass through something MonitorCloud ships?

**Reopens:** D2 ("No") and the skip-list row "Inline prompt firewall / LLM gateway".

**Recommendation: a customer-side gateway, yes. The hub never sees content.**
- Build on an existing open proxy, LiteLLM, with open detectors in the llm-guard style.
- Only verdict metadata leaves the gateway, to the customer's own hub: policy id,
  category, risk score, a salted hash of the prompt, model and caller identity.
- Enforce this with a new zero-telemetry Section H, mirroring D2's Section F.
- The same rule governs API-traffic discovery (G).

### D20 · Active testing: DAST and AI red teaming?

**Decided (the owner, 2026-11-25): No. D4 stands.** See `docs/DECISIONS.md` D20. What
follows below is the recommendation as it was written.

**Reopens:** D4 ("No, and out of scope").

**Recommendation: yes, but only customer-operated, against targets the customer
registers, never from the hub.**
- It runs in the Plane B runner and uses the customer's own credentials.
- An allowlist of target URLs lives in the workspace, and a request outside it is
  refused.
- Results flow through the existing `aws_ingest_pentest` lane.
- D4's concerns stand for any hub-initiated probe. Those concerns: inference cost,
  indistinguishability from LLMjacking, and tripping GuardDuty.

### D21 · Does MonitorCloud ever execute a remediation?

**Reopens:** D11 ("governance built, execution withheld").

**Recommendation: two tiers.**
- **Tier 1, in-charter, now.** MonitorCloud generates the fix and *dispatches* it to the
  customer's own pipeline (GitHub Actions / Jenkins `workflow_dispatch`), where it runs
  with the customer's credentials. That is exactly AccuKnox's CDR remediation model, and
  it keeps MonitorCloud credential-free.
- **Tier 2, a direct executor.** This is `aws_remediate_apply` with the separate
  remediator role. It ships only with a dated owner approval, per D11's own text.

### D22 · Endpoints and browsers (shadow AI on laptops, browser plugins)?

**Recommendation: no. Partner instead.**
- It is a different buyer (end-user computing).
- It breaks agentless.
- AccuKnox needs its "Omni" endpoint agent for it.
- The reachable cloud and Kubernetes half is P5.7.

### D23 · Offer MonitorCloud as SaaS?

AccuKnox sells SaaS in four regions. MonitorCloud is self-hosted and air-gapped by design,
and zero telemetry is its wedge.

**Recommendation: no multi-tenant SaaS.** Offer a managed single-tenant deployment for
customers who want hosting (the MSSP path already exists).

### D3b · Reverse the xBOM skip for AIBOM too?

**Recommendation: yes, narrowly.**
- Emit a CycloneDX ML-BOM from models already inventoried (registries, endpoints,
  AgentCore) and their lineage.
- Regulators are starting to ask for it: EU AI Act technical documentation and
  ISO 42001.

---

## 6. The plan

**Effort key:** in engineer-weeks (ew), for one engineer fluent in this repository.
- S ≤ 2 ew
- M 3–6 ew
- L 7–12 ew
- XL > 12 ew

**Rules for every slice:** each one follows the repo's rigour loop:
1. scope;
2. failing tests;
3. build;
4. read-only adversarial review;
5. fix;
6. merge.

It also keeps the standing gates green:
- golden parity;
- zero telemetry, including the stronger R-59 tripwire;
- the call-surface/role parity tests (any new AWS read is named in CFN + Terraform);
- unreached modules;
- the suite ratchet;
- the console checks.

### Phase P0 · Integration and platform parity
*In-charter, no decisions · ~10 weeks · 2 eng*

| # | Slice | Effort | Notes / acceptance |
|---|---|---|---|
| P0.1 | **Connectors:** ServiceNow, Freshservice, ConnectWise, GitHub Issues, Microsoft Teams, email (SMTP) | M | Reuse `cnapp_connectors` render → `request_for` → `interpret_response`. Bidirectional status sync is a scheduled read of the operator's ticket API on the existing connector egress (D12 reasoning). Add Jira custom-field mapping. A sync may *annotate* a finding, but must never resolve it: resolve stays coverage-gated. |
| P0.2 | **SIEM:** syslog/CEF over TLS, QRadar (LEEF), Microsoft Sentinel (Logs Ingestion API), Sumo Logic, Elastic | M | Same connector seam. A test pins that every event shape round-trips. |
| P0.3 | **SSO:** OIDC (Okta, Entra, Auth0, Google) and SAML 2.0; group → workspace-role mapping; optional SCIM | L | The IdP is the customer's, so it works air-gapped against an internal IdP. It fails closed. Local accounts remain for break-glass, with the R-03 throttle. |
| P0.4 | **Visibility groups inside a workspace** (by account, scope, tag or label) | M | AccuKnox v3.7 "groups control visibility, roles control actions". Extends `account_gate` / `scope_gate`. Cross-group probes must 404, so extend the route-walk test. |
| P0.5 | **Finding workflow rules engine** (if X then assign, label, ticket, notify, snooze until) and custom finding statuses | M | It may never *close* or *resolve* a finding: the doctrine and the review's R-04. Waivers stay approver-bound. |
| P0.6 | **Reports:** DOCX and PDF renderers, scheduled delivery, templates (posture, vulnerability summary, compliance mapping, pipeline security) | M | Pure renderers. Delivery goes through connectors. Signed evidence bundles stay the audit artefact. |
| P0.7 | **Registries:** named GAR, Quay, JFrog, Nexus and DTR adapters over the existing OCI Bearer dance; regex include/exclude patterns | S | Reuse `aws_registry_oci` + `aws_layer_fetch` (per-call host allowlist). |
| P0.8 | **Marketplaces:** Azure, GCP, Red Hat listings | M | Packaging and metering only. |
| P0.9 | **Compliance:** DISA STIG (AWS, K8s and RHEL where decidable from config), RBI MD-ITF, GovCloud onboarding | M | Native mapping only where a check genuinely decides the control; otherwise crosswalk with provenance. Never cite a control number not verified against source, per the CIS discipline. |
| P0.10 | **Follow-ups from the 2026-11-09 review** | M | Unbounded path searches in the Azure/GCP CDR/KIEM engines, connector `resolve_stale` false-open, the validation cadence plateau, npm v1 lockfile recursion, cross-region marker exclusion. These are listed in the review's agent reports. |
| P0.11 | **KIEM:** unused service accounts and RoleBindings (from audit-log activity where readable) | S | WARN "not established" where audit logs are unreadable. |

### Phase P1 · ASPM: the Plane B scan runner
*In-charter except P1.11 · ~14 weeks · 2–3 eng*

| # | Slice | Effort | Notes / acceptance |
|---|---|---|---|
| P1.1 | **`overwatch-scan` runner image.** Orchestrates pinned OSS engines: Opengrep (SAST), Gitleaks (secrets), Trivy (SCA, container, IaC), Checkov or KICS (IaC breadth), Syft (SBOM). Normalises to SARIF/CycloneDX and pushes to `/ingest`. | L | **Licence review first.** The Semgrep community rules carry a non-commercial licence. Use Opengrep with permissively licensed or own rules. Engines are pinned by version and sha256, and the image builds offline. Results dedup through `aws_ingest`. Ingest is gated on an active, bound account (R-57). |
| P1.2 | **CI integrations:** GitLab CI component, Jenkins shared library, Azure DevOps task, Bitbucket Pipe, CircleCI orb, CodeBuild/CodePipeline, Cloud Build, Harness; extend the GitHub Action to the full runner | M | Each is a thin wrapper. A conformance test runs each template's command line against a fake hub. |
| P1.3 | **Multi-cloud IaC:** Terraform `azurerm`/`google`/`kubernetes`/`helm`; ARM/Bicep; Kubernetes manifests; Helm; Kustomize; Dockerfile; Ansible | L | Map engine rule ids to MonitorCloud check ids where they mean the same control. Extend code-to-cloud (`aws_codetocloud`) to Azure resource ids and GCP full names, so an Azure or GCP finding maps back to its IaC. |
| P1.4 | **Secrets in repositories, images, ConfigMaps and IaC** | M | Detection only. Verifying a secret is live is an active call, and stays off unless D20 says otherwise. Preview-only redaction, as in the side-scan secrets. |
| P1.5 | **SCM integration:** GitHub App, GitLab and Bitbucket apps, with read-only scopes; per-branch scan configuration | L | Recommended shape: the app *triggers* the customer's runner and does not clone into the hub. The hub's egress set is unchanged and code never lands in the hub. |
| P1.6 | **PR decoration and quality gates:** annotated PR comments and status checks | M | Gate verdicts come from `aws_guardrail`: an unavailable gate follows its strictest mode, and degraded allow is exit 2 (D5). |
| P1.7 | **Pipeline auditor** (CI/CD configuration posture): `pull_request_target` misuse, unpinned third-party actions, script injection via `${{ github.event.* }}`, over-broad `GITHUB_TOKEN`, self-hosted runner exposure; the GitLab and Jenkins equivalents | M | Pure static analysis of workflow YAML. In-charter and high value. Run it on MonitorCloud's own `.github/` first. |
| P1.8 | **ASPM dashboard and code → image → workload provenance** (SLSA / in-toto attestation ingest, image digest joins) | M | Lets a SAST finding rank by whether its image is running and on an attack path. That is what MonitorCloud is uniquely able to do. |
| P1.9 | **Commercial scanner connectors:** SonarQube, Checkmarx, Veracode, Snyk, Fortify (API pull or SARIF) | M | Vendor-neutral, per D13. |
| P1.10 | **ASPM reports and SLA** for code findings (reusing `aws_sla`, `aws_kra`) | S | |
| P1.11 | **DAST:** ZAP baseline/full scans plus authenticated scans, and Nuclei with pinned templates, run in the runner against registered targets only | M | **Behind D20.** A target outside the workspace allowlist is refused before any packet. Results go through the pen-test ingest lane. |

### Phase P2 · Agentless depth and the in-cluster runner
*In-charter · ~10 weeks · 2 eng*

| # | Slice | Effort | Notes / acceptance |
|---|---|---|---|
| P2.1 | **Finish `DissectExtractor`:** ext4, xfs, LVM and GPT/MBR read in userspace over the EBS block plane | L | **Highest-leverage single slice in this plan.** It turns the side-scan into real host package inventory, on-disk secrets and malware. It never false-cleans: an unreadable filesystem is NOT EVALUATED. |
| P2.2 | **Host CIS/STIG from snapshots:** sshd, sysctl, auditd, PAM and file modes | L | Unblocks the 199 CIS AL2 rows waiting on P2.1. Add Ubuntu and RHEL benchmarks with the same "decided / blocked" mapping discipline. |
| P2.3 | **Azure managed-disk and GCP persistent-disk side-scan** | L | Same provenance-guarded pattern: "mutates only what it created". New read/snapshot permissions are named in the role templates and the call surface. |
| P2.4 | **In-cluster runner (Helm CronJob):** node package and CIS scan, running-image SBOM, TLS/certificate posture of in-cluster services (a K8TLS equivalent), AI inference server discovery (Ollama, vLLM, Triton) | L | It pushes inbound. Read-only RBAC in `deploy/kubernetes` stays exact, enforced by the existing test. TLS probing is a connection to the customer's own services from inside their cluster, which is stated plainly. |
| P2.5 | **Distribution onboarding:** OpenShift (SCCs, routes), Rancher, Tanzu, GKE Autopilot, Windows nodes | M | |

### Phase P3 · The runtime plane
*Behind D17/D18 · ~22 weeks · 3 eng, one with eBPF/kernel depth*

| # | Slice | Effort | Notes / acceptance |
|---|---|---|---|
| P3.1 | **Distribution:** a signed, pinned KubeArmor build; Helm chart; offline bundle; image signing (cosign) and verification | M | It replaces the `REPLACE_ME` image in `deploy/sensor/`. Kernel support matrix published. |
| P3.2 | **Telemetry relay** from KubeArmor logs and alerts to the existing `aws_sensor` contract; a time-partitioned event store with volume controls (node-side aggregation, sampling, retention) | L | Inbound only. Detections fold into the CDR incident spine unchanged. |
| P3.3 | **Policy manager:** workspace-scoped CRUD, versions, diff, GitOps export, staged rollout by namespace/label, Audit → Block promotion with approver and audit trail | L | Nothing blocks without a recorded approval, and every block is reversible in one action. |
| P3.4 | **Behaviour discovery:** least-permissive process, file and network proposals from observed telemetry, with stability detection before a policy is offered | L | Either adopt KubeArmor's discovery engine or implement it as a pure module over the event store. The policy proposal states the observation window it rests on. |
| P3.5 | **Hardening library:** SA-token protection, FIM, package managers, /tmp noexec, admin and discovery tools, log deletion, ICMP, capabilities, cryptominers, shells in containers, Vault/Conjur mounts | M | Each template is mapped to ATT&CK/D3FEND (`aws_mitre`) and, where verifiable, to STIG/NIST. |
| P3.6 | **Attack-path-driven compensating controls, the differentiator.** For each choke point and each reachable, exploitable CVE on a ranked path, propose the narrowest runtime policy that severs it. Examples: block shell exec in the internet-exposed pod whose role reaches admin; deny egress beyond observed peers; protect the IRSA token where the role reaches crown data. | L | Extends `aws_segmentation` (segmentation from attack paths). A severed path must disappear from the re-ranked path list in a synthetic-estate test. |
| P3.7 | **Kubernetes network micro-segmentation:** NetworkPolicy (and Cilium/Calico) proposals from observed flows plus attack paths | M | Approval workflow as in P3.3. |
| P3.8 | **Runtime detections and signals:** FIM, cryptomining, package-manager use in production, Log4Shell-style exploitation; runtime-loaded packages fed to `aws_reachability` | M | |
| P3.9 | **VM and bare metal:** systemd packaging, host policies | M | |
| P3.10 | **Serverless containers:** sidecar mode for Fargate and Azure Container Apps | L | Later; AccuKnox's BlueLock equivalent. |
| P3.11 | **Agent hardening and lifecycle:** least privilege, signed self-update channel with offline bundles, kill switch, documented fail-open/fail-closed per policy, enforcement continues while the hub is unreachable | M | An adversarial review of the agent itself is a release gate. A privileged agent is attack surface. |

### Phase P4 · Admission and prevention
*Behind D17 · ~6 weeks · 1–2 eng*

| # | Slice | Effort | Notes / acceptance |
|---|---|---|---|
| P4.1 | Ship the admission webhook image for the existing `aws_admission` engine, **or** emit Kyverno/Gatekeeper policy packs (GitOps) | M | Recommended: the policy packs first, because customers already run Kyverno and AccuKnox itself delegates to it. The own webhook is optional. |
| P4.2 | **Image assurance at admit:** signature (cosign/Notary), registry allowlist, CVE threshold from `aws_image_assurance`, SBOM presence | M | This goes beyond KnoxGuard, which has no CVE threshold yet. |
| P4.3 | **PSA posture and recommendations** per namespace | S | |

### Phase P5 · AI security breadth and AI runtime
*P5.1–5.3 in-charter; P5.4–5.7 behind D19, D20, D17 and D22 · ~14 weeks · 2 eng*

| # | Slice | Effort | Notes / acceptance |
|---|---|---|---|
| P5.1 | **AI-SPM parity on Azure and GCP:** AI Foundry, Azure OpenAI, ML workspaces, Copilot Studio / Power Platform, Vertex / Gemini depth, vector databases; plus Azure Blob and GCS content-classification DSPM in the FLOW-00 shape | L | Reuses the guardrail grading and toxic-flow machinery with each provider's vocabulary. |
| P5.2 | **AIBOM** (CycloneDX ML-BOM): models, endpoints, agents and lineage from registries | M | **Behind D3b.** |
| P5.3 | **Model scanning breadth:** pickle, PyTorch, Keras, TF SavedModel, ONNX, safetensors (header) and GGUF; a CI path through the runner | M | It extends the opt-in `aws_modelartifact` (D10). Each format's detector is fixture-tested against benign and malicious samples. |
| P5.4 | **AI gateway / prompt firewall,** customer-side: a LiteLLM proxy plus open detectors (prompt injection, PII, secrets, toxicity, banned topics, token limits); Block / Sanitize / Monitor; verdict-only telemetry | L | **Behind D19.** Section H of the zero-telemetry test proves no prompt or response text can reach the hub. Default is Monitor. |
| P5.5 | **AI red-team runner** (garak, PyRIT) against registered model endpoints, scheduled; results to the pen-test lane; OWASP LLM / ATLAS mapping | M | **Behind D20.** Inference cost and the CloudTrail footprint are stated in the UI before any run. |
| P5.6 | **Agent sandbox profiles:** runtime-plane policies for agent workloads (default-deny egress, process allowlist, no secret files), plus MCP tool-call authorisation through the gateway | L | **Behind D17 and D19.** Sequence-aware authorisation is computed from the graph first. Enforcement through the gateway comes second. |
| P5.7 | **Shadow AI in clusters** through the in-cluster runner (P2.4) | S | Endpoints and browsers are D22 (recommended: partner). |

### Phase P6 · API security
*In-charter except P6.3 and P6.4 · ~8 weeks · 1–2 eng*

| # | Slice | Effort | Notes / acceptance |
|---|---|---|---|
| P6.1 | **Multi-cloud API inventory and posture from configuration:** API Gateway, APIM, Apigee, Kong, Istio, NGINX ingress; authentication, rate limits, WAF attachment, TLS | M | Extends `aws_apisec` and L7 exposure, and feeds attack paths. |
| P6.2 | **OpenAPI spec ingest and spec posture:** auth schemes, sensitive parameters, deprecated endpoints still routed | M | |
| P6.3 | **Traffic-derived discovery:** from gateway access logs read by a customer-side runner, or from the runtime plane's HTTP parsing | L | **Behind D19.** Only paths and methods leave the customer's runner. Bodies and parameter values never do. |
| P6.4 | **API DAST** through the P1.11 machinery | S | **Behind D20.** |

### Phase P7 · Detection and response
*~8 weeks · 2 eng*

| # | Slice | Effort | Notes / acceptance |
|---|---|---|---|
| P7.1 | **Azure Activity Log / Entra sign-in and GCP Cloud Audit Log rule packs** through a customer-side forwarder that pushes inbound | L | Parity with the CloudTrail pack. Detections use the F12 `cnapp_signals` contract. |
| P7.2 | **Tier-1 response:** dispatch a generated fix to the customer's own pipeline (GitHub Actions / Jenkins `workflow_dispatch`); track the run, then verify by rescan | M | In-charter (D21 tier 1). MonitorCloud never holds write credentials. A finding resolves only when a rescan observes the fix, never on pipeline success. |
| P7.3 | **Tier-2 direct executor:** enable `aws_remediate_apply` with the separate remediator role, the allow-list, before/after capture, rollback and the kill switch | M | **Behind D21.** It needs the dated owner approval D11 asks for. |
| P7.4 | **Ingest adapters:** firewall and proxy logs (FortiGate, Palo Alto) as detection sources | M | Detections only. No SIEM product. |

### Phase P8 · Multi-cloud breadth
*Already planned in `docs/MULTICLOUD_ROADMAP.md`*

- **P8.1 Oracle Cloud** (that roadmap's Phase 5). AccuKnox supports Oracle.
- **P8.2 Alibaba International.**

No change to that plan's order. It is listed here only so the matrix closes.

### Phase P9 · Edge, IoT and 5G
*Behind D17 and customer demand · ~8 weeks · 1–2 eng*

- ARM64 sensor builds.
- A store-and-forward relay for intermittent links.
- Lightweight host policies.
- 5G core (ORAN, 5GC) workload profiles, only with a design partner.

### Phase P10 · Product surface
*~8 weeks · 1–2 eng, parallel to anything*

| # | Slice | Effort |
|---|---|---|
| P10.1 | IDE extension (VS Code first; JetBrains later) over the hub API with a user token | M |
| P10.2 | Platform CLI (`overwatchctl`: scans, policies, SBOM, findings export) | M |
| P10.3 | Customisable dashboards, xBOM projects and compare | M |
| P10.4 | Helm chart for the hub itself (AccuKnox's on-prem install is Helm) | M |
| P10.5 | Hard tenant isolation (dedicated database per workspace) for MSSP and enterprise | L |

---

## 7. Sequencing and resourcing

**Two parallel tracks.** Track 1 needs no decision and can start tomorrow. Track 2 starts
only when D17 and D18 are answered.

```
Month        1    2    3    4    5    6    7    8    9   10   11   12   13   14
Track 1  ┃ P0 integrations & platform ┃
(in-     ┃         P1 ASPM runner + CI + IaC + SCM + pipeline auditor        ┃
charter) ┃              P2 DissectExtractor → host CIS/STIG → Azure/GCP disks → in-cluster runner ┃
         ┃                        P5.1–5.3 AI-SPM breadth ┃ P6.1–6.2 API ┃ P7.1–7.2 CDR ┃
Track 2  ┃ decide D17/D18 ┃ P3.1–3.2 sensor + relay ┃ P3.3–3.6 policy brain ┃ P3.7–3.11 ┃
(Enforce)┃                                        ┃ P4 admission ┃ P5.4–5.6 AI runtime (D19/D20) ┃ P9 edge (demand) ┃
P10 runs alongside whenever capacity allows.
```

**Order of value within Track 1:**
1. **P2.1 `DissectExtractor`.** It unblocks agentless host vulnerability, malware and
   CIS, the single biggest honest gap.
2. **P0.3 SSO and P0.1/P0.2 integrations.** These are the RFP checkboxes that lose deals
   before the technical bake-off starts.
3. **P1.1 + P1.2 + P1.7 runner, CI and pipeline auditor.** This is ASPM parity, plus the
   pipeline auditor, which AccuKnox only partially has.
4. **P5.1 AI-SPM on Azure and GCP.** It extends a lead MonitorCloud already has.

**Rough totals:**
- Track 1 ≈ 95–120 engineer-weeks.
- Track 2 ≈ 80–100 engineer-weeks.
- With ~4 engineers on Track 1 and ~3 on Track 2, plus 0.5 FE across both, full parity
  lands in **about 12–15 months**.
- Track 1 alone gives every capability that doesn't need an agent in **about 6–7
  months**.

---

## 8. Where MonitorCloud should not copy AccuKnox

These are capabilities where MonitorCloud's current answer is stronger, or where matching
the marketing would cost honesty.

- **Attack-path depth.** Keep leading here, and sell it:
  - effective permissions through boundaries, SCPs and RCPs;
  - gated-multiplicative scoring;
  - choke points with minimal cut;
  - estate-wide, cross-account and cross-cloud paths.

  AccuKnox's docs barely name attack paths.
- **"Our scan tells you what it did not look at."** The coverage ledger, NOT EVALUATED
  markers (now enforced by a ratchet), a withheld grade below 90% coverage, and KRA
  intervals. AccuKnox's material shows nothing comparable. Every Plane B and Plane C
  feature must inherit this, so that a sensor that is not reporting is never a clean
  workload.
- **Do not auto-close findings** from a rules engine, a ticket sync or a pipeline result.
  Resolution stays coverage-gated: verified by rescan, never by assertion.
- **Do not claim EU AI Act risk tiers**, guardrail *efficacy* or a "zero-day
  neutralisation" percentage. The AI roadmap's refusal list still applies.
- **Do not ship a hardening "library" of titles.** Each template ships with its
  enforcement semantics, its test, and its ATT&CK/D3FEND mapping, or it does not ship.
- **Zero telemetry and air-gap** stay enforced by tests, not by policy. Plane B and
  Plane C must pass the same tripwire, extended with Section H.

---

## 9. Risks

| Risk | Mitigation |
|---|---|
| A privileged agent becomes the customer's biggest new attack surface | Adopt a CNCF engine with an upstream security process; sign everything; least privilege; adversarial review of the agent as a release gate (P3.11) |
| Kernel diversity and BPF-LSM availability | Publish the support matrix; degrade to Audit/visibility with the gap stated (AccuKnox does the same) |
| OSS rule licensing in ASPM (Semgrep rules) | Licence review before P1.1; permissive or own rules only |
| Enforcement causes an outage | Default Audit; per-namespace staged promotion; one-action rollback; kill switch; nothing blocks without an approver |
| Pricing shift to per-workload confuses the core offer | Separate SKU and entitlement; the core price is unchanged |
| Scope dilution: the graph and the honesty, which are the moat, get starved | Track 1 runs ahead; every new plane feeds the graph rather than standing beside it |

---

## 10. Sources

**AccuKnox documentation and materials** (fetched 10 Nov 2026):
- help.accuknox.com:
  - [docs home and navigation](https://help.accuknox.com/introduction/home)
  - [release notes v3.4](https://help.accuknox.com/getting-started/3.4-release/), v3.7
  - [integrations](https://help.accuknox.com/integrations/)
  - [runtime security architecture](https://help.accuknox.com/getting-started/runtime-sec-arch/)
  - [ASPM overview](https://help.accuknox.com/how-to/aspm-overview), [ASPM FAQ](https://help.accuknox.com/faqs/aspm/)
  - [AI security FAQ](https://help.accuknox.com/faqs/ai-security/), [prompt firewall](https://help.accuknox.com/use-cases/prompt-firewall-overview/)
  - [deployment FAQ](https://help.accuknox.com/faqs/deployment/)
  - use-case pages: CDR, AgentZ, ModelArmor, red teaming, shadow AI, hardening, network segmentation, KnoxGuard
- [KubeArmor policy specification](https://docs.kubearmor.io/kubearmor/documentation/security_policy_specification) and [kubearmor.io](https://kubearmor.io/)
- AccuKnox PDFs:
  - [CNAPP Features](https://accuknox.com/wp-content/uploads/AccuKnox_CNAPP_Features.pdf)
  - [CNAPP Security Features](https://accuknox.com/wp-content/uploads/CNAPP-Security-Features.pdf)
  - [Capabilities](https://accuknox.com/wp-content/uploads/AccuKnox_Capabilities.pdf)
  - [CWPP one-pager](https://accuknox.com/wp-content/uploads/CWPP-1-Pager.pdf)
  - [CDR one-pager](https://dev.accuknox.com/wp-content/uploads/CDR-1-Pager.pdf)
- [accuknox.com](https://accuknox.com/) marketing pages (`/platform`, `/platform/cnapp`, `/solutions/*`): HTTP 403 to automated fetches. Used only through corroborated search summaries.

**MonitorCloud:**
- `main` @ `d1ebd8c`: module docstrings; `CLAUDE.md`; `docs/DECISIONS.md`;
  `docs/AI_CNAPP_ROADMAP.md`; `docs/MULTICLOUD_ROADMAP.md`;
  `docs/reviews/2026-11-09-adversarial-review.md`.
- `deploy/sensor/` and `deploy/admission/`, whose images are placeholders.

## 11. Progress

*Living section. "Merged" means merged into `feat/accuknox-parity`, the integration branch
for this plan. That branch is itself merged into `main` (pull requests #20 and #21), so
everything listed as merged is on `main`. Each merged slice has its own entry, with what
it refuses to do, under "Unreleased — AccuKnox parity" in `CHANGELOG.md`.*

**Track 1 (inside the current charter).**

| Phase | Merged | In progress | Not started |
|---|---|---|---|
| P0 | P0.1, P0.2, P0.3 (OIDC), P0.4, P0.5, P0.6, P0.7, P0.8, P0.9 (with the engine and global services partition-aware), P0.10, P0.11 | — | — |
| P1 | P1.1, P1.2, P1.3, P1.4, P1.5 and P1.6 (through each workspace's own app or token; D29), P1.7, P1.8 (key-signed attestations; keyless held on D30), P1.9 (SARIF for all five; API pull for SonarQube and Snyk), P1.10 | — | — |
| P2 | P2.1 (with the live snapshot opener and the Amazon Linux 2 rpmdb), P2.2 (CIS Amazon Linux 2 from the snapshot), P2.4 (the in-cluster runner; run in one real cluster on 2026-11-29: see below) | — | P2.3, P2.5 |
| P5 | P5.1, P5.3 (with MART-04 on the new reader and the runner's `model-scan` engine), P5.7 (with P2.4) | — | — |
| P6 | P6.1, P6.2 | — | — |
| P7 | P7.1 (Azure Activity Log, Entra and Google Cloud Audit Logs rule packs, each as wide as the CloudTrail pack), P7.4 | — | — |
| P10 | P10.2, P10.4 (on P0.8's chart) | — | P10.3, P10.5 |

**P2.4 in a real cluster (2026-11-29).** `deploy/cluster-runner/smoke.sh` ran the runner in
k3s v1.31.4+k3s1 (one node, containerd 1.7.23, the `rancher/k3s` image pinned by digest in the
script, inside Docker), against a hub started from the same checkout. Nothing else was run:
no kubeadm, EKS, AKS, GKE or OpenShift cluster, no other Kubernetes version, no CRI-O or
Docker runtime, and no cluster of more than one node.

- **Exercised:** the chart installed unchanged (values only) with the image by digest; the
  cluster runner admitted under Pod Security `restricted` with the chart's NetworkPolicy
  in place; its five API reads, which the API server's audit log shows are exactly its
  ClusterRole, all allowed, none a write, and none by the node scan's service account; the
  ClusterRole as the API server holds it (`get` and `list` only), and the API server's
  `no` to the runner's service account creating or deleting pods, updating nodes, or
  creating or getting secrets; a
  complete run stored by the hub and read back on `GET /scopes/{uid}/k8s-runner`; TLS
  probing of the cluster's own Services; the node scan's read of containerd's content store
  into running-image inventories, served as CycloneDX; a hub scan of the cluster carrying
  the runner's checks; a wrong token (HTTP 403) and an unreachable hub, each a failed Job
  with exit code 2 and no cluster report in the hub.
- **Not exercised:** node packages and node CIS produced no verdict. The node's
  `os-release` names no distribution, and the kubelet's files were outside the mounts the
  run used (`/etc`, `/lib` and the content store), so every one of those checks was NOT
  EVALUATED with its reason. Whether the NetworkPolicy blocks other traffic was not
  tested: the run shows only that it lets the runner reach the hub and the API server. The
  chart's default `nodeScan.hostDirs`,
  `nodeScan.hostFiles` and `nodeScan.contentStore` (kubeadm's) were not used. No AI
  inference server was running, so discovery found none and probed none. CVE matching did
  not run (the hub held no vulnerability bundle). The hub's token check was the smoke
  launcher's, standing in for the operator's identity proxy (D26).
- **Run it again:** `deploy/cluster-runner/smoke.sh`, and the `cluster-runner-smoke`
  workflow when the runner changes. The workflow has not run on GitHub yet: the script has
  run on a Windows host with Docker Desktop only.

Follow-ups merged beside the slices: the scanner engine builds every ARN in the scan's
partition; a workflow ticket is a row of the connector's delivery ledger, so a finding is
never ticketed twice.

**Held for a decision (docs/DECISIONS.md and §5).**

| Slice | Waits on |
|---|---|
| P0.3 SAML 2.0 | D24: an XML-signature library, or stay OIDC-only |
| P1.11, P6.4 | D20: active testing |
| P3, P4, P9 | D17 (and D18 for P3) |
| P5.4 | D19 |
| P5.5 | D20 |
| P5.6 | D17 |
| P6.3 | D19 |
| P7.2 | D21, tier 1: the plan calls it in-charter; held until D21 itself is answered |
| P7.3 | D21, tier 2, with the dated owner approval D11 asks for |
| P5.2 AIBOM | D3b |
| Shipping the AGPL `dissect` readers | D25 (stdlib readers shipped meanwhile) |
| P10.1 IDE extension; unattended `overwatchctl` in local-auth hubs | D26: the hub mints no API token |
| Publishing the runner image and the CI wrappers under a MonitorCloud name | D27, taken 2026-11-23 (yes): waits on a release owner, a signing key, the redistribution review and a publisher identity; every wrapper takes the operator's own image by digest meanwhile and after |
| Verifying keyless (Sigstore / Fulcio) build attestations for P1.8 | D30 (configured keys only meanwhile; a keyless bundle is recorded and stated UNVERIFIED) |
| Publishing a MonitorCloud GitHub App, or GitLab / Bitbucket apps | **Declined**: D29, taken 2026-11-23 (no). Each workspace registers its own app or token |

**Sequenced elsewhere.** P8 (Oracle, then Alibaba International) follows
`docs/MULTICLOUD_ROADMAP.md`, whose order this plan does not change: it starts when that
roadmap's GCP phase closes.
