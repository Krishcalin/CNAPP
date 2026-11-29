# Cloud attack surface management: how EASM and CNAPP vendors combine outside-in and inside-out views (as of November 2026)

Research notes. Every finding carries a source. "Vendor claim" marks a vendor's own marketing statement that no independent source confirmed. Some findings come from search-engine summaries of the cited page rather than a full read. Those are marked "(search summary)" and should be checked before anyone quotes them. CyCognito is out of scope except as a point of comparison.

## 1. How do EASM vendors handle cloud assets? (Cortex Xpanse, Defender EASM, Censys, Tenable, Rapid7, CrowdStrike, Mandiant, IONIX, runZero)

### Takeaway
Most EASM vendors add cloud context in one of two ways:
- **Read-only cloud connectors** (Censys, Mandiant, Rapid7, runZero). These import IPs, hostnames, domains and buckets as seeds or as "known" assets.
- **A CNAPP sister product** (Xpanse with Prisma/Cortex Cloud, Defender EASM with Defender CSPM, IONIX with Wiz or Prisma). This splits external assets into "managed" and "unmanaged/shadow".

In pure EASM, cloud context mostly serves to attribute and tag. It does not feed identity or attack-path reasoning. That reasoning lives on the CNAPP side.

### Cited Findings

**Palo Alto Networks Cortex Xpanse**
- Xpanse ingests cloud resources from Prisma Cloud for AWS, GCP, Azure and Alibaba Cloud. It labels Xpanse-discovered assets "Managed Prisma Cloud" or "Unmanaged Prisma Cloud", and the Unmanaged Cloud dashboard appears only after the integration is configured. — [Xpanse docs: Ingest Cloud Resources from Prisma Cloud](https://docs-cortex.paloaltonetworks.com/r/Cortex-XPANSE/2/Cortex-Xpanse-Expander-User-Guide/Ingest-Cloud-Resources-from-Prisma-Cloud); [Xpanse docs: Cloud Inventory](https://docs-cortex.paloaltonetworks.com/r/Cortex-XPANSE/2/Cortex-Xpanse-Expander-User-Guide/Cloud-Inventory) (search summary)
- The Prisma Cloud and Xpanse "unmanaged cloud" integration was announced in April 2021 (dated). — [PANW blog: Manage your Unmanaged Cloud with Prisma Cloud and Cortex Xpanse](https://www.paloaltonetworks.com/blog/prisma-cloud/manage-unmanaged-cloud-prisma-cloud-and-cortex-xpanse) (search summary)
- Prisma Cloud "Cloud Discovery and Exposure Management (CDEM)" uses Xpanse technology to find cloud assets that Prisma Cloud does not manage, with workflows to onboard them. — [PANW: Cloud Discovery & Exposure Management](https://paloaltonetworks.com/prisma/cloud/cloud-discovery-exposure-management) (search summary; vendor page)
- Xpanse standard scans: a global IPv4 scan at least twice a week, and daily scans of known customer assets and cloud ranges. — [Xpanse docs: Scanning activity](https://cortex-docs.paloaltonetworks.com/r/1/Cortex-Xpanse/Scanning-activity) (search summary)
- PANW has a tech brief on a Palo Alto Networks + IONIX pairing that "correlates cloud security posture management findings with external attack surface intelligence". — [PANW tech brief: Palo Alto Networks and IONIX](https://www.paloaltonetworks.com/resources/techbriefs/palo-alto-networks-and-ionix) (search summary; vendor claim)

**Microsoft Defender EASM**
- Defender EASM "applies Microsoft's crawling technology to discover assets that are related to your known online infrastructure, and actively scans these assets to discover new connections over time". It also offers "visibility into third-party attack surfaces". — [Microsoft Learn: EASM in Defender for Cloud](https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-easm) (ms.date 2024-07-03, updated 2026-06-17)
- Discovery starts from known seed entities and recurses. Pricing is per asset per day. — [Microsoft Learn: Defender EASM overview](https://learn.microsoft.com/azure/external-attack-surface-management/overview); [Azure product page](https://azure.microsoft.com/en-us/products/defender-external-attack-surface-management/) (search summary)
- Dashboard "attack surface priorities" span critical CVEs, links to compromised infrastructure, deprecated technology, best-practice violations and compliance issues. The SSL section flags expired certificates, weak ciphers and SHA-1/MD5 signatures. Domain findings include expiring registrations and misconfigured DNS. Insights unconfirmed by EASM are flagged "Potential". — [Microsoft Learn: Understanding dashboards](https://learn.microsoft.com/da-dk/azure/external-attack-surface-management/understanding-dashboards); [Microsoft Learn training module](https://learn.microsoft.com/en-in/training/modules/discover-external-assets-vulnerabilities/4-analyze-attack-surface-dashboards) (search summary)
- A Security Copilot plugin exists for Defender EASM. — [Microsoft Learn: EASM Copilot](https://learn.microsoft.com/en-us/azure/external-attack-surface-management/easm-copilot) (search summary)

**Censys ASM**
- Cloud connectors for AWS, Azure and GCP import seeds (IPs, domain names, CIDRs, ASNs) and cloud assets (object storage buckets). — [Censys docs: Cloud Connectors](https://docs.censys.com/docs/asm-cloud-connectors) (search summary)
- The storage-bucket inventory documents GCP and S3 buckets. Its sources are "Cloud Connector" and "Censys Scan", the latter being Censys's method for finding potentially unknown buckets. Marketing also mentions Azure blobs, so docs and marketing differ on Azure. — [Censys docs: Storage Buckets](https://docs.censys.com/docs/asm-storage-bucket-assets) (search summary)
- The AWS connector refreshes as often as every four hours. The GCP connector needs the Cloud Asset API and org/project IDs. — [Censys docs: AWS Hosted Cloud Connector](https://docs.censys.com/docs/asm-aws-cloud-connector); [GCP connector](https://docs.censys.com/docs/asm-gcp-cloud-connector) (search summary)
- The May 2021 launch (dated) has three parts:
  - Connectors import publicly reachable cloud assets and tag them with cloud account and service.
  - Discovery and attribution "mine our industry-leading Internet scan data" for cloud assets outside monitoring.
  - Detections include exposed databases, unneeded exposed RDP and end-of-life software. Censys scans run "twice daily" on the "top 100 ports" (as of 2021). — [Censys blog: cloud security announcement](https://censys.com/blog/censys-cloud-security-announcement/)
- An open-source "Unified Cloud Connector" is published on PyPI. — [PyPI: censys-cloud-connectors](https://pypi.org/project/censys-cloud-connectors/3.0.1b6) (search summary)

**Tenable**
- Tenable One Connectors ingest third-party data, including cloud security tools and external-focused partners such as Outpost24 and RiskRecon. Tenable claimed 300+ integrations in July 2025. — [Tenable press release: 300 integrations](https://www.tenable.com/press-releases/tenable-one-surpasses-300-integrations-delivering-the-security-industrys-most-open-exposure-management-platform); [Tenable blog: Tenable One Connectors](https://www.tenable.com/blog/a-unified-approach-to-exposure-management-introducing-tenable-one-connectors) (search summary)
- On the CNAPP side, Tenable Cloud Security added (Feb 2, 2026) "outside-in probing of your cloud environments' attack surface". It is an external reachability analysis that tests whether an endpoint is "actually accessible from the internet". Results can be filtered by resource type (EC2, S3, databases), port and host IP. — [Tenable blog: What's new in Tenable Cloud Security](https://www.tenable.com/blog/whats-new-in-tenable-cloud-security-multi-cloud-risk-analysis-attack-surface-assessments)
- I found no source documenting a dedicated cloud connector for Tenable Attack Surface Management itself.

**Rapid7 Surface Command**
- Surface Command combines EASM with CAASM. Its external view covers IPs, domains, network services and certificates, discovered from domain and IP seeds by an External Asset Engine. — [Rapid7 docs: External attack surface](https://docs.rapid7.com/surface-command/manage-external-assets/); [Rapid7 Surface Command solution brief](https://rapid7.com/globalassets/_pdfs/product-and-service-briefs/rapid7-solution-brief-surface-command.pdf) (search summary)
- Rapid7 is adding "dynamic EASM discovery" because static seed lists fail when "cloud workloads spin up and down daily". — [Rapid7 blog: Dynamic EASM Discovery](https://careers.rapid7.com/blogs/Rapid7-Blogs/dynamic-easm-discovery-continuous-discovery-for-a-changing-attack-surface) (search summary)
- Connectors are API-based and ingest asset, identity, vulnerability and cloud data (AWS, Azure, GCP), scheduled per connector. — [Rapid7 docs: Surface Command connectors](https://docs.rapid7.com/surface-command/connectors/) (search summary)
- The Command Platform launched on Aug 5, 2024. — [Rapid7 press release](https://www.rapid7.com/about/press-releases/rapid7-launches-command-platform-unified-attack-defense-and-response-platform/)
- A March 2026 post adds beta AI-platform connectors (OpenAI, Anthropic). — [Rapid7 blog: AI-powered connectors](https://rapid7.com/blog/post/pt-accelerate-attack-surface-discovery-with-new-ai-powered-connectors) (search summary)

**CrowdStrike Falcon Surface (now in Falcon Exposure Management)**
- Falcon Surface offers an outside-in view of known and unknown internet-facing assets from a "proprietary real-time engine" that scans the internet. Risk ranking uses CVE score, geolocation, attack history, asset type and manual edits. — [CrowdStrike Falcon Surface data sheet](https://www.crowdstrike.com/en-us/resources/data-sheets/falcon-surface/); [Falcon Exposure Management EASM page](https://www.crowdstrike.com/platform/exposure-management/easm/) (search summary)
- Falcon Surface materials name cloud workloads, user credentials and S3 buckets among tracked exposure types. — [Falcon Surface datasheet PDF](https://assets.crowdstrike.com/is/content/crowdstrikeinc/CrowdStrike-Falcon-Surface-datasheetpdf) (search summary)
- Falcon Exposure Management's "business discovery" maps subsidiaries and acquisition activity. — [Falcon Exposure Management data sheet](https://assets.crowdstrike.com/is/content/crowdstrikeinc/FalconExposureManagement-DataSheetpdf) (search summary)
- Vendor claims: 75% reduction in external attack surface risk, and 98% fewer critical vulnerabilities. — [Falcon Surface data sheet](https://www.crowdstrike.com/en-us/resources/data-sheets/falcon-surface/) (search summary)

**Mandiant ASM (Google)**
- Uses APIs to retrieve assets from AWS, Azure, Akamai DNS Edge, Cloudflare, GoDaddy, GitHub and Google Cloud. — [Google Cloud blog: Mandiant ASM now works with Google Cloud](https://cloud.google.com/blog/products/identity-security/mandiants-attack-surface-management-now-works-with-google-cloud) (search summary)
- Downstream integrations include Chronicle/Google SecOps (ASM issues ingested as alerts, status synced back), Cortex XSOAR, Splunk, ServiceNow, Jira and Slack/Teams webhooks. — [Google SecOps docs: Mandiant ASM integration](https://docs.cloud.google.com/chronicle/docs/soar/marketplace-integrations/mandiant-asm); [Mandiant ASM data sheet](https://services.google.com/fh/files/misc/attack-surface-management-ds-en.pdf) (search summary)
- Pricing is based on employee count, with a base fee. — [Google Cloud: Mandiant ASM product page](https://cloud.google.com/security/products/attack-surface-management) (search summary; my full fetch of this page came back truncated)

**IONIX**
- The Cloud Exposure Validator integrates with Wiz to "confirm real-world attack paths" using "non-intrusive exploit testing". IONIX joined the Wiz Integration Network in June 2025. — [IONIX blog: Announcing IONIX + Wiz](https://www.ionix.io/blog/announcing-ionix-wiz-bridging-the-gap-between-security-validation-and-cloud-security/) (search summary; vendor claim)
- Wiz's integration page says IONIX reclassifies Wiz findings by confirmed exploitability. Its example is a Wiz attack path to sensitive data escalated to high risk after IONIX validation. — [Wiz integrations: IONIX](https://www.wiz.io/integrations/ionix) (search summary)
- "Connective Intelligence" is an ML-based map of dependencies between assets across clouds. IONIX claims 50% more assets and up to 97% alert reduction. — [IONIX: Connective Intelligence video](https://www.ionix.io/resources/video/ionix-connective-intelligence/); [IONIX cloud security operations FAQ](https://www.ionix.io/solutions/cloud-security-operations/) (search summary; vendor claims)
- IONIX's own FAQ says validation targets external exposures only. "Internal misconfigurations not exposed to the internet are not prioritized." — [IONIX FAQ](https://www.ionix.io/solutions/cloud-security-operations/) (search summary)

**runZero**
- Assets imported from AWS, Azure and GCP arrive with their external IPs and hostnames. runZero-hosted or self-hosted Explorers scan external perimeters. — [runZero docs: Exposure management](https://help.runzero.com/docs/exposure-management/) (search summary)
- runZero positions itself against attribution-based EASM such as Censys and Shodan. It links internal and external data by fingerprinting, which reveals internal assets accidentally exposed. — [runZero: Total attack surface visibility](https://www.runzero.com/platform/total-attack-surface-visibility/) (search summary; vendor claim)
- runZero's blog says AWS, Azure and GCP rate-limit or filter outbound scan traffic, and recommends DigitalOcean for self-hosted external Explorers. — [runZero blog: How to scan your external attack surface](https://www.runzero.com/blog/external-scanning/) (search summary)

### Inferences
- Cloud connectors appear in almost every EASM product. Their main jobs are (a) seeding discovery with known IPs and domains, and (b) splitting "known/managed" from "unknown/shadow". "Unmanaged cloud" (an internet asset attributed to the org with no connected account) is the recurring headline feature. A CNAPP holding the inside-out inventory could compute the reverse view: internet-observed assets minus inventoried assets.
- No EASM vendor I found documents identity, entitlement or data-sensitivity reasoning from cloud connector data. That gap is where CNAPPs differentiate (see section 2).

### Gaps
- Tenable ASM's own cloud-connector behaviour is not documented in what I found.
- For Mandiant ASM, the current packaging under the "Google Threat Intelligence" brand and the full feature list are not stated, because the product page fetch was truncated.
- For CrowdStrike Falcon Surface, I found no document on cloud-specific depth (does it attribute IPs to cloud accounts or resources?).
- Rapid7: I found no source linking Project Sonar data to Surface Command's external discovery.

## 2. How do CNAPP vendors add an external/attacker view, and what can they do that pure EASM cannot?

### Takeaway
Between mid-2025 and 2026, every major CNAPP added an outside-in layer on top of graph-based internal reachability. The approaches are:
- **Wiz ASM**: launched Nov 2025, auto-recon Jul 2026, AI "Red Agent" preview Apr 2026 then GA.
- **Cortex Cloud ASM**: Xpanse engine, Jun 2025, plus external probe validation, Jul 2025.
- **Upwind**: Exposure Validation Engine Oct 2025, then ASM with the Red agent Jun 2026.
- **Tenable Cloud Security**: external reachability scanner, Feb 2026.
- **Orca**: Web & API Exposure Posture, Oct 2025.
- **Microsoft**: Defender EASM data inside Defender CSPM.
- **Sysdig**: Advanced Network Exposure with port scans.

What they claim pure EASM cannot do is tie a validated external exposure to the specific cloud resource, its permissions and identity, its data, and the onward attack path. Several also invert the problem: they compute internal "effective exposure" from network configuration first, then confirm it from outside.

### Cited Findings

**Wiz**
- Wiz ASM was launched Nov 3, 2025.
  - It continuously discovers domains, IPs and API endpoints, using the agentless scanner's cloud network analysis to detect "shadow exposures". "Customers don't need to configure anything."
  - It "exploits vulnerabilities and misconfigurations" to confirm which are truly exploitable, and validates exposure of sensitive data and secrets.
  - Examples: RCE via default credentials on CI/CD systems, cloud and AI keys in public JavaScript, and public buckets holding AI training data.
  - It uses Security Graph context to map attack paths and rank by business impact.
  - It names the responsible infrastructure, application, business unit and the developer who introduced the risk in code.
  - No scanning-safety statements are given. — [Wiz blog: Introducing Wiz ASM](https://wiz.io/blog/introducing-wiz-asm)
- The auto-recon update was published Jul 8, 2026.
  - It finds subdomains automatically, "using your owned root domains as seeds".
  - It covers cloud, on-prem and SaaS. "Custom Targets" let users add IPs, domains and ranges for "legacy or isolated systems".
  - Newly detected assets are scanned to "validate actual exposure and risk", using rules from public exploits and Wiz Research.
  - Inputs include cloud network configuration (to calculate "effective exposure"), API endpoints, Runtime Sensor telemetry and imported scanner assets. — [Wiz blog: Wiz ASM for any environment](https://wiz.io/blog/wiz-asm-auto-recon)
- The Wiz Red Agent entered public preview on Apr 22, 2026 for Wiz ASM Advanced customers and is now GA (GA date not stated).
  - It is an AI attacker that chains multi-step attacks against web apps and APIs.
  - It includes a Web API Crawler that uses client-side code analysis to surface shadow and undocumented APIs.
  - Vendor claims: it runs on Claude Opus models and scans over 150,000 production web apps and APIs weekly. — [Wiz blog: Introducing the Wiz Red Agent](https://wiz.io/blog/introducing-the-wiz-red-agent); [Wiz blog: Red Agent is GA](https://wiz.io/blog/wiz-red-agent-is-ga); [Wiz blog: Red Agent and Claude Opus](https://www.wiz.io/blog/red-agent-claude-opus) (search summary)

**Palo Alto Networks Cortex Cloud**
- Cortex Cloud ASM was described on Jun 24, 2025.
  - "AI-driven attribution" matches internet scan results to domain registrations, DNS and SSL certificates.
  - The unmanaged inventory covers VMs, buckets, databases, load balancers, serverless functions, identity services and APIs across AWS, Azure and GCP.
  - Scanning covers all 65,535 ports with 800+ built-in rules.
  - Findings carry IP, port, certificate metadata, DNS and cloud ownership. They are linked to internal CNAPP context (misconfigurations, entitlements) and to "potential lateral movement paths". Example: internet-exposed VMs with access to an AI training datastore.
  - It also verifies exposures found by Cortex Cloud's network analysis engine.
  - Vendor claim: "the first CNAPP to deliver ASM capabilities". The same blog argues that CNAPPs "only protect the cloud environments they're connected to". — [PANW blog: Cloud Attack Surface Management: See What Other CNAPPs Miss](https://www.paloaltonetworks.com/blog/cloud-security/closing-cloud-gap-attack-surface-management/)
- External Probe Validation was announced Jul 21, 2025. The Cloud Network Analyzer "traces the route across gateways, route tables, load balancers, security groups and subnets", and outside-in ASM probing "verifies which cloud assets are externally exposed". Remediation examples: remove security group rules, patch Jenkins, runtime protection via Cortex XDR with Web Application and API Security. — [PANW blog: See What Attackers Can Reach in Your Cloud](https://www.paloaltonetworks.com/blog/?p=342198)

**Microsoft Defender for Cloud (Defender CSPM)**
- The Defender EASM integration is included in Defender CSPM at no extra EASM licence. It provides:
  - discovery of internet-facing cloud resources via an outside-in scan
  - "attack path analysis which finds all exploitable paths starting from internet exposed IPs"
  - Cloud Security Explorer queries correlating exposed IPs with all Defender for Cloud data. — [Microsoft Learn: EASM in Defender for Cloud](https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-easm)
- Defender CSPM does not include the full EASM solution. — [Microsoft Learn: concept-easm](https://learn.microsoft.com/azure/defender-for-cloud/concept-easm) (search summary)
- Internet Exposure Analysis (ms.date 2026-04-20) combines control-plane configuration (public IPs, load balancers) with network-path reachability (routing, security and firewall rules).
  - It covers VMs, scale sets, databases (Azure SQL/PG/MySQL/Cosmos, RDS, Cloud SQL), storage (Azure Storage, S3, GCS), AI (Azure OpenAI, AI Services, Cognitive Search), AKS/EKS/GKE and APIM.
  - The EASM integration assesses exposure "by attempting to contact them from an external source and seeing if they respond". — [Microsoft Learn: Internet exposure analysis](https://learn.microsoft.com/en-us/azure/defender-for-cloud/internet-exposure-analysis)
- Two newer features (same page):
  - **Trusted Exposure (Preview)**: an Azure Policy defines trusted CIDRs/IPs. A VM exposed only to them is treated as not internet-facing, attack paths are suppressed and recommendations are deprioritised.
  - **Internet Exposure Width**: tags VMs as "wide" or "narrow" exposure. This is reflected in attack path titles ("Widely internet exposed virtual machines has high permissions to storage account") and is queryable. — [Microsoft Learn: Internet exposure analysis](https://learn.microsoft.com/en-us/azure/defender-for-cloud/internet-exposure-analysis)

**Upwind**
- An External Exposure Dashboard (Sep 2024) highlights internet-exposed resources and attack paths to critical assets. — [Upwind: External Exposure Dashboard](https://www.upwind.io/feed/easily-identify-internet-exposed-resources-with-upwinds-external-exposure-dashboard) (search summary)
- The Exposure Validation Engine for CSPM (Oct 30, 2025) probes from external vantage points for reachability and exploitability. Vendor claim: 90% fewer false positives than traditional CSPM. — [TechIntelPro: Upwind launches dynamic exposure validation engine](https://techintelpro.com/news/cybersecurity/cloud-security/upwind-launches-dynamic-exposure-validation-engine-for-cspm) (search summary; trade press relaying vendor claim)
- Upwind ASM was announced Jun 22, 2026.
  - It combines "attacker-perspective discovery" with runtime intelligence.
  - The "Red" agent checks whether a risk is "reachable, relevant, and potentially exploitable". "Teams can review each validation step" and see "what evidence was collected".
  - Playbooks provide "repeatable validation workflows".
  - Attack Path Visualization maps "identities, permissions, workloads, applications, and sensitive resources".
  - Planned validation targets are "APIs, AI services, identities". — [Upwind blog: Upwind ASM](https://www.upwind.io/feed/upwind-asm-attack-surface-management-exploitability)
- API ASM (Aug 13, 2026) puts API findings in the same dashboard as cloud exposure findings, with on-demand API scans. — [Upwind blog: API security ASM](https://www.upwind.io/feed/blog-api-security-attack-surface-management) (search summary)

**Orca Security**
- The Web & API Exposure Posture Framework (Oct 7, 2025) evaluates internet-facing endpoints "exactly as attackers and third-party security rating services do".
  - An external scanner discovers web and API assets in the cloud environment and sends HTTP GET requests.
  - It checks seven areas: domain/subdomain ownership and takeover, TLS/certificate hygiene, exposed services and APIs, insecure configurations such as weak auth, data and secret leaks, missing security headers, and threat-reputation signals.
  - Enrichment uses Whois and VirusTotal. — [Orca blog: Web & API Exposure Posture](https://orca.security/resources/blog/web-api-exposure-posture/)
- Orca's API security datasheet tracks managed and unmanaged API assets: applications, domains, subdomains and endpoints. — [Orca API Security datasheet](https://orca.security/wp-content/uploads/2025/05/Orca-API-Security-Digital.pdf) (search summary)
- I found no Orca product labelled "EASM". (absence noted from search)

**Sysdig**
- Advanced Network Exposure (ANE) evaluates the configuration of cloud resources, then validates it with network port scans against real reachability.
  - It shows an interactive path diagram from the internet to the resource, the specific exposure paths, and the contributing resources (for example security group plus Internet Gateway).
  - It covers AWS, Azure, GCP and IBM Cloud. — [Sysdig docs: Advanced Network Exposure](https://docs.sysdig.com/en/docs/sysdig-secure/advanced-network-exposure/); [ANE use cases](https://docs.sysdig.com/en/docs/sysdig-secure/advanced-network-exposure/advanced-network-exposure-use-cases/) (search summary)
- Sysdig's Cloud Attack Graph claims "the industry's first real-time attack path analysis" (vendor claim). — [Sysdig press release](https://www.sysdig.com/press-releases/sysdig-adds-real-time-cloud-attack-graph-to-its-industry-leading-cnapp) (search summary)

**Tenable Cloud Security**: see section 1 (external reachability scanner, Feb 2026).

### Inferences
- The CNAPP pattern converging across Microsoft, PANW, Sysdig, Tenable and Upwind has three steps:
  1. Compute effective exposure from the graph (routes, security groups/NSGs, load balancers, firewalls).
  2. Confirm it with an outside-in probe.
  3. Use the confirmed exposure as the entry node of attack paths into identity, permissions and data.

  Microsoft's "Exposure Width" and "Trusted Exposure" refine step 1 and are cheap to build from read-only configuration.
- What CNAPPs say EASM cannot do: map an exposed IP to the owning resource, account and code owner (Wiz); link it to entitlements and lateral-movement paths (PANW, Upwind); query it against the whole cloud graph (Microsoft). The reverse is also true. CNAPPs without outside-in discovery miss assets in unconnected accounts, which is PANW's core argument.
- Wiz and Upwind's newest launches (Red Agent, Red) move the frontier from "is it reachable" to "is it exploitable", using AI agents with reviewable evidence trails. These are vendor-described and not independently evaluated.
- Relevance to MonitorCloud (inference only): the purely configuration-based half (effective exposure, exposure width, trusted CIDRs, dangling DNS from Route53 reads, a managed-vs-observed diff) fits a read-only scanner. Any outside-in probing sends traffic to customer assets. It would need its own decision record under the project's read-only and no-network-in-engine rules.

### Gaps
- Upwind ASM's discovery technique and validation safeguards are not stated in the launch post.
- Wiz's GA date for the Red Agent is not stated in what I read.
- The Orca exposure scanner's packaging and pricing are not stated.
- I found no independent (non-vendor) evaluation comparing CNAPP-native ASM with dedicated EASM.

## 3. Specific features worth noting (dangling DNS, buckets, ports, certs, leaked credentials, API discovery, login and admin panels, fingerprinting, change detection, M&A discovery, validation, CTEM)

### Takeaway
Individual features are spread unevenly across vendors. The best-documented items are:
- dangling DNS (Wiz, Route53, since 2022; Orca takeover checks)
- exposed buckets (Censys, CrowdStrike, Wiz, Microsoft)
- full-port scanning (Cortex 65,535 ports; Censys top-100 as of 2021)
- certificate hygiene (Defender EASM, Orca)
- API discovery (Wiz Web API Crawler, Orca, Upwind)
- subsidiary mapping (CrowdStrike)
- validation of exploitability (Xpanse tests, Mandiant active checks, Wiz, Upwind, IONIX)

Login and admin-panel detection, and leaked-credential monitoring, were thinly documented in the sources I found.

### Cited Findings
- **Dangling DNS / subdomain takeover**:
  - Wiz Dangling Domain Detection (Dec 20, 2022) checks every Route 53 record daily. It flags a CNAME to an AWS resource with no S3 bucket, and a CNAME to an S3 bucket not owned by the org. Other providers were "coming soon" (as of 2022). It "works out of the box" with no domain list required. — [Wiz blog: Dangling Domain Detection](https://www.wiz.io/blog/wiz-introduces-dangling-domain-detection-to-help-you-prevent-subdomain-takeovers)
  - Orca's framework checks "ownership and takeover risks for domains and subdomains". — [Orca blog](https://orca.security/resources/blog/web-api-exposure-posture/)
  - Defender EASM flags expiring domain registrations (re-registration risk for phishing). — [Microsoft Learn: dashboards](https://learn.microsoft.com/da-dk/azure/external-attack-surface-management/understanding-dashboards) (search summary)
- **Exposed storage buckets**:
  - Censys connector plus a Censys scan for unknown buckets. — [Censys docs: Storage Buckets](https://docs.censys.com/docs/asm-storage-bucket-assets) (search summary)
  - Wiz: public buckets with AI training data. — [Wiz ASM blog](https://wiz.io/blog/introducing-wiz-asm)
  - Microsoft: S3, Azure Storage and GCS assessed for internet exposure. — [Microsoft Learn: Internet exposure analysis](https://learn.microsoft.com/en-us/azure/defender-for-cloud/internet-exposure-analysis)
  - CrowdStrike: S3 buckets named. — [Falcon Surface datasheet](https://assets.crowdstrike.com/is/content/crowdstrikeinc/CrowdStrike-Falcon-Surface-datasheetpdf) (search summary)
- **Exposed management ports / services**:
  - Censys flags exposed databases and unneeded RDP. — [Censys blog](https://censys.com/blog/censys-cloud-security-announcement/)
  - Cortex Cloud scans all 65,535 ports. — [PANW blog](https://www.paloaltonetworks.com/blog/cloud-security/closing-cloud-gap-attack-surface-management/)
  - Sysdig ANE validates with port scans. — [Sysdig docs](https://docs.sysdig.com/en/docs/sysdig-secure/advanced-network-exposure/) (search summary)
- **Certificate monitoring**:
  - Defender EASM: expired certificates, weak ciphers, SHA-1/MD5. — [Microsoft Learn: dashboards](https://learn.microsoft.com/da-dk/azure/external-attack-surface-management/understanding-dashboards) (search summary)
  - Orca: TLS/certificate hygiene. — [Orca blog](https://orca.security/resources/blog/web-api-exposure-posture/)
  - Cortex: certificate metadata, and attribution via SSL certificates. — [PANW blog](https://www.paloaltonetworks.com/blog/cloud-security/closing-cloud-gap-attack-surface-management/)
  - Rapid7: certificates in the external view. — [Rapid7 docs](https://docs.rapid7.com/surface-command/manage-external-assets/) (search summary)
- **Leaked credentials / secrets**:
  - Wiz: cloud and AI keys in public JavaScript, and validation of secrets exposure. — [Wiz ASM blog](https://wiz.io/blog/introducing-wiz-asm)
  - Orca: "data and secret leaks". — [Orca blog](https://orca.security/resources/blog/web-api-exposure-posture/)
  - CrowdStrike: "user credentials" as an exposure type. — [Falcon Surface datasheet](https://assets.crowdstrike.com/is/content/crowdstrikeinc/CrowdStrike-Falcon-Surface-datasheetpdf) (search summary)
- **API discovery from outside**:
  - Wiz Web API Crawler (client-side code analysis, shadow APIs). — [Wiz Red Agent blog](https://wiz.io/blog/introducing-the-wiz-red-agent) (search summary)
  - Orca: managed and unmanaged API tracking. — [Orca API datasheet](https://orca.security/wp-content/uploads/2025/05/Orca-API-Security-Digital.pdf) (search summary)
  - Upwind API ASM (Aug 2026). — [Upwind blog](https://www.upwind.io/feed/blog-api-security-attack-surface-management) (search summary)
  - Cortex: APIs in the unmanaged inventory. — [PANW blog](https://www.paloaltonetworks.com/blog/cloud-security/closing-cloud-gap-attack-surface-management/)
- **Default credentials / weak auth**:
  - Wiz cites RCE via default credentials on CI/CD. — [Wiz ASM blog](https://wiz.io/blog/introducing-wiz-asm)
  - Orca checks "weak authentication". — [Orca blog](https://orca.security/resources/blog/web-api-exposure-posture/)
  - Wiz Red Agent example: a chatbot accepting dummy Bearer tokens. — [Wiz Red Agent blog](https://wiz.io/blog/introducing-the-wiz-red-agent) (search summary)
- **Technology fingerprinting / deprecated tech**:
  - Defender EASM "deprecated technology", and CVEs inferred from web components. — [Microsoft Learn: dashboards](https://learn.microsoft.com/da-dk/azure/external-attack-surface-management/understanding-dashboards) (search summary)
  - Censys: end-of-life software. — [Censys blog](https://censys.com/blog/censys-cloud-security-announcement/)
  - Xpanse: tests map to service classification ("an Apache test runs only against Apache services"). — [Xpanse docs: Attack surface tests](https://cortex-docs.paloaltonetworks.com/cortex-xpanse/attack-surface-testing/attack-surface-tests)
  - runZero: fingerprinting links internal and external assets. — [runZero](https://www.runzero.com/platform/total-attack-surface-visibility/) (search summary)
- **Security headers / web hygiene**: Orca checks missing security headers. — [Orca blog](https://orca.security/resources/blog/web-api-exposure-posture/)
- **M&A / subsidiary discovery**:
  - CrowdStrike "business discovery" maps subsidiaries and acquisitions. — [Falcon Exposure Management data sheet](https://assets.crowdstrike.com/is/content/crowdstrikeinc/FalconExposureManagement-DataSheetpdf) (search summary)
  - Defender EASM: "visibility into third-party attack surfaces". — [Microsoft Learn](https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-easm)
  - Wiz ASM's auto-recon post does not mention subsidiaries. — [Wiz blog](https://wiz.io/blog/wiz-asm-auto-recon)
- **Change detection / new-exposure alerting**:
  - Wiz describes a "dynamic view" from continuous discovery but no explicit change alerts. — [Wiz auto-recon blog](https://wiz.io/blog/wiz-asm-auto-recon)
  - Mandiant ASM pushes issues to SecOps, Slack/Teams and Jira. — [Mandiant ASM data sheet](https://services.google.com/fh/files/misc/attack-surface-management-ds-en.pdf) (search summary)
  - Rapid7's "dynamic EASM discovery" targets daily cloud churn. — [Rapid7 blog](https://careers.rapid7.com/blogs/Rapid7-Blogs/dynamic-easm-discovery-continuous-discovery-for-a-changing-attack-surface) (search summary)
- **Exposure-scope tuning**: Microsoft Trusted Exposure (trusted CIDRs) and Exposure Width (wide/narrow). — [Microsoft Learn](https://learn.microsoft.com/en-us/azure/defender-for-cloud/internet-exposure-analysis)
- **Ownership attribution down to the developer**: Wiz names the business unit and the code author. — [Wiz ASM blog](https://wiz.io/blog/introducing-wiz-asm)
- **CTEM / analyst framing**:
  - Gartner's first Magic Quadrant for Exposure Assessment Platforms (published 10 Nov 2025 per Gartner; Tenable cites a different date) names Tenable, Qualys and Rapid7 among the Leaders. EAPs are described as the foundation for CTEM. — [Gartner abstract](https://www.gartner.com/en/documents/7159430); [Tenable press release](https://www.tenable.com/press-releases/tenable-named-a-leader-in-the-2025-gartner-magic-quadrant-for-exposure-assessment); [Qualys blog](https://blog.qualys.com/product-tech/2025/11/24/from-vision-to-value-gartner-identifies-qualys-as-2025-magic-quadrant-leader-in-exposure-assessment-platforms) (search summary; vendor-announced placements)
  - GigaOm ASM Radar v5 (Feb 2026, 32 vendors) names Leaders including Armis, CyCognito, Palo Alto Networks, Qualys and Tenable. A secondary write-up says 13 of 32 reached Leader. Themes named: the shift to exposure management and CTEM, exploitability validation, AI asset classification, and seedless graph discovery (CyCognito). That write-up does not mention cloud integration or CNAPP explicitly. — [HackerNoon: GigaOm 2026 ASM Radar](https://hackernoon.com/gigaoms-2026-attack-surface-management-radar-the-vendors-that-stood-out?source=rss); [Bishop Fox: 2026 GigaOm Radar](https://bishopfox.com/resources/gigaom-asm-2026-report) (secondary source)
  - The 2025 GigaOm ASM Radar Leaders announced by vendors include Armis, Qualys, Check Point/Cyberint, Hadrian, FireCompass, NetSPI, Palo Alto Networks and Rapid7. — [FireCompass](https://firecompass.com/gigaom-attack-surface-managementasm-radar-2025-top-leaders/); [Check Point PR](https://www.checkpoint.com/press-releases/check-point-software-emerges-as-a-leader-in-attack-surface-management-after-acquiring-cyberint-according-to-latest-gigaom-radar-report/) (search summary; vendor-announced)
  - CrowdStrike claims a Leader placement in the Forrester ASM Wave Q3 2024. — [CrowdStrike EASM page](https://www.crowdstrike.com/platform/exposure-management/easm/) (search summary; vendor claim)

### Inferences
- Three features are both distinctive and buildable from read-only cloud data: Microsoft's exposure width and trusted CIDRs, Wiz-style dangling DNS from DNS-zone reads, and a managed-vs-observed (shadow) diff.
- The 2025–2026 "frontier" features all involve active, attacker-like interaction:
  - Wiz ASM exploit validation and Red Agent (Nov 2025 to 2026)
  - Upwind Red (Jun 2026)
  - Upwind API ASM (Aug 2026)
  - Tenable external probing (Feb 2026)
  - PANW External Probe Validation (Jul 2025)

### Gaps
- I found no documented login-page or admin-panel detection feature from any of the named vendors.
- Change-detection specifics are not stated for most vendors (for example "new open port" alerts and their thresholds).
- Leaked credentials from the dark web and paste sites in a cloud context are not documented by the CNAPP vendors. CrowdStrike's "user credentials" mention has no detail.
- Full Gartner and GigaOm vendor lists are paywalled. Placements above are vendor-announced.

## 4. Where does each vendor draw the line between active testing and passive data, and what do they say about safety and legality?

### Takeaway
Palo Alto Networks (Xpanse) is the most explicit. Standard scans are "CFAA-compliant": no fuzzing, no auth testing, no DoS, no packet manipulation, no pentest. A separate opt-in "Attack Surface Testing" tier is labelled by intrusiveness and "typically not CFAA compliant". Mandiant uses "benign payloads". IONIX says "non-intrusive exploit testing". Wiz, Upwind, Orca and Tenable describe validation or exploitation but publish no safety statement in their launch posts.

### Cited Findings
- **Xpanse standard scans** are CFAA-compliant: no fuzzing of network services, authentication testing, DDoS testing, packet manipulation or penetration testing. Customers can allowlist Xpanse scan ranges or drop their traffic. — [Xpanse docs: Scanning activity](https://cortex-docs.paloaltonetworks.com/r/1/Cortex-Xpanse/Scanning-activity) (search summary)
- **Xpanse Attack Surface Testing** is opt-in:
  - Tests run only against "approved set of targets" and the services you selected. Each test maps to a service classification. Scans are external only, with requests spread over time.
  - Tests are labelled by intrusiveness, are "typically not CFAA compliant" and "may attempt more extensive fuzzing to confirm or deny the presence of a CVE". — [Xpanse docs: Attack surface tests](https://cortex-docs.paloaltonetworks.com/cortex-xpanse/attack-surface-testing/attack-surface-tests)
  - With customer approval it runs "benign exploits". Results can raise alerts and affect incident risk scores. — [Xpanse docs: Attack Surface Testing (Expander)](https://cortex-docs.paloaltonetworks.com/r/Cortex-XPANSE/2/Cortex-Xpanse-Expander-User-Guide/Attack-Surface-Testing) (search summary)
- **Cortex Cloud ASM** describes a "CFAA-compliant engine that avoids intrusive behavior" with "purpose-built payloads rather than penetration testing" and "protocol-validated techniques". — [PANW blog](https://www.paloaltonetworks.com/blog/cloud-security/closing-cloud-gap-attack-surface-management/)
- **Mandiant ASM** "active checks" are "benign payloads or scripts designed from Mandiant IOCs and frontline intelligence" that validate susceptibility, with a browsable library (for example MOVEit checks). — [Google Cloud blog: Mandiant ASM](https://cloud.google.com/blog/products/identity-security/mandiants-attack-surface-management-now-works-with-google-cloud) (search summary)
- **Microsoft Defender EASM** "actively scans" discovered assets. Within CSPM, exposure is assessed "by attempting to contact them from an external source and seeing if they respond". Findings it cannot confirm are labelled "Potential". — [Microsoft Learn: concept-easm](https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-easm); [Microsoft Learn: Internet exposure analysis](https://learn.microsoft.com/en-us/azure/defender-for-cloud/internet-exposure-analysis); [Microsoft Learn: dashboards](https://learn.microsoft.com/da-dk/azure/external-attack-surface-management/understanding-dashboards) (search summary for the last)
- **Wiz ASM** "exploits vulnerabilities and misconfigurations" to confirm exploitability, and the Red Agent chains multi-step attacks. The launch posts carry no safety, rate-limit or scope-control statement. — [Wiz ASM blog](https://wiz.io/blog/introducing-wiz-asm); [Wiz auto-recon blog](https://wiz.io/blog/wiz-asm-auto-recon)
- **Upwind Red** offers reviewable validation steps and evidence. Its safeguards are not described. — [Upwind ASM blog](https://www.upwind.io/feed/upwind-asm-attack-surface-management-exploitability)
- **Orca** uses HTTP GET requests. No safety statement. — [Orca blog](https://orca.security/resources/blog/web-api-exposure-posture/)
- **Tenable Cloud Security** does external reachability probing. It states no safety measures and no probe origin. — [Tenable blog](https://www.tenable.com/blog/whats-new-in-tenable-cloud-security-multi-cloud-risk-analysis-attack-surface-assessments)
- **Sysdig ANE** validates configuration with network port scans. — [Sysdig docs](https://docs.sysdig.com/en/docs/sysdig-secure/advanced-network-exposure/) (search summary)
- **IONIX** describes "non-intrusive exploit testing". — [IONIX + Wiz blog](https://www.ionix.io/blog/announcing-ionix-wiz-bridging-the-gap-between-security-validation-and-cloud-security/) (search summary; vendor claim)
- **Censys** uses passive-style internet-wide scan data (twice daily, top 100 ports, as of 2021) plus connector data. — [Censys blog](https://censys.com/blog/censys-cloud-security-announcement/)
- **Operational constraint**: AWS, Azure and GCP rate-limit or filter outbound scan traffic from their own networks, which affects scan quality from cloud-hosted scanners. — [runZero blog](https://www.runzero.com/blog/external-scanning/) (search summary)

### Inferences
- The industry's de facto line has two tiers:
  - **Tier 1 (always on)**: internet-wide or targeted non-intrusive scanning, meaning port and service banners, TLS and HTTP GET.
  - **Tier 2 (opt-in, scoped to approved targets, labelled by intrusiveness)**: exploit or payload validation.

  PANW documents this split most clearly. The newer AI-agent validators (Wiz Red Agent, Upwind Red) sit in tier 2 but publish less about guardrails.
- A configuration-only "reachability" verdict (Microsoft's control-plane and network-path analysis, Sysdig's configuration step, PANW's Cloud Network Analyzer) needs no traffic to the customer's assets. It is the step that fits a read-only CNAPP without a new legal or safety posture.

### Gaps
- No vendor in scope published a legal opinion or customer-authorisation contract terms for active testing in the sources found. Only PANW references the CFAA.
- I found no vendor documentation of Wiz, Upwind or Tenable scanner source IP ranges, rate limits or opt-out mechanisms.
- I found no CrowdStrike, Censys (current), Rapid7 or runZero statements on the safety or legality of their external scanning.
