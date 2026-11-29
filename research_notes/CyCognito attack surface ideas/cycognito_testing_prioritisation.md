# CyCognito: testing, prioritisation, remediation and platform features (as of November 2026)

Scope note: this covers what CyCognito does after discovery. Nearly all product facts come from CyCognito's own pages, datasheets, blog and press releases, so treat them as **vendor claims** unless marked otherwise. Independent material is limited to user reviews (G2, PeerSpot, Gartner Peer Insights, via the AWS Marketplace aggregation) and an SC Media review that I could only read through a search snippet (403 on direct fetch). Research date: 2026-11-24.

## 1. What testing does CyCognito run against discovered assets, and how does it describe safety?

### Takeaway
CyCognito runs continuous, unauthenticated, black-box, payload-based "active security testing", now branded **Adversarial Exposure Validation (AEV)**. CyCognito says it has 100,000+ deterministic test modules across 30+ categories: DAST/OWASP, injection, authentication bypass, data exposure, misconfigured controls, exposed remote access and weak encryption. Since June 2026 it has added an agentic **Continuous AI Pentesting** layer (Project Kineto). Only that layer can test behind a login, using credentials the customer supplies. CyCognito describes testing as "low and slow", distributed across a large node network, free of brute force, and never changing state.

### Cited Findings
**Test families and counts (vendor claims)**
- The 2026 platform page says it "sends real payloads to every exposed asset" to confirm exploitability. It cites 100,000+ testing modules across 30+ threat categories, including OWASP weaknesses, injection and authentication bypass, over web, API, cloud and network surfaces. — [CyCognito platform page](https://www.cycognito.com/platform/)
- The Continuous Validation page cites "more than 100,000 security tests across more than 30 exposure categories". Listed categories: "OWASP application weaknesses, authentication bypass, exposed data, injection vulnerabilities, orphaned assets, misconfigured security controls". It covers "web, cloud, network, and AI surfaces" and validates controls such as WAF, API security and CSPM. — [Continuous Security Validation page](https://www.cycognito.com/platform/active-security-testing.php)
- The Exploit Intelligence page says "100,000+ active tests across 35+ threat categories". This conflicts with "30+" on the other pages. — [Exploit Intelligence](https://www.cycognito.com/platform/exploit-intelligence.php)
- CyCognito's llms.txt describes Continuous Validation as "Adversarial Exposure Validation (AEV) and AutoPT, running 100,000+ active tests daily". — [cycognito.com/llms.txt](https://cycognito.com/llms.txt)
- The 2023 datasheet gave a lower figure: "Test for over 25,000 attacks… including extensive dynamic application security tests (DAST)" and "validated coverage of 90% of the OWASP Top 10". Its listed test examples:
  - remote code injection, XSS and CSRF ("XSRF")
  - authentication bypass
  - SSO/CAPTCHA detection and WAF detection
  - data exposure detection
  - application misconfigurations (sensitive information disclosure)
  - identification of internal business applications
  - weak JavaScript libraries
  - exposed remote desktop services (RDP, VNC)
  - weak encryption

  — [Active Security Testing datasheet (Aug/Oct 2023, PDF)](https://www.cycognito.com/documents/datasheets/CyCognito-DS-Active-Security-Testing-Oct2023.pdf)
- Payloads are matched to asset context. The 2023 datasheet says: "DAST payloads are only applied to web applications. Joomla and Wordpress vulnerability and misconfiguration tests run on CMS environments. Some tests are run on all assets, for example, data exposure." The same datasheet says new tests are "added frequently with a focus on short turnaround time for newly published zero days." — [Active Security Testing datasheet](https://www.cycognito.com/documents/datasheets/CyCognito-DS-Active-Security-Testing-Oct2023.pdf)
- The 2024 Prioritization datasheet says testing on all assets includes "DAST for web apps, data exposure tests, compliance violation tests and more". Each result carries issue type and category, business impact, "exploitation complexity and method", "detection complexity and potential impact" and "remediation effort". — [Prioritization and Remediation datasheet (Mar 2024, PDF)](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- The 2023 datasheet sets this against version-based scanning: "Vulnerability scanning stops at web server CVEs. Active testing will uncover advanced risk, including exposed sensitive data." Its worked example goes from an Apache CVE to "Permits SQL Injection", "Lacks SSO & CAPTCHA" and "Exposes Sensitive Data". — [Active Security Testing datasheet](https://www.cycognito.com/documents/datasheets/CyCognito-DS-Active-Security-Testing-Oct2023.pdf)
- The 2023 datasheet claims ">90% accuracy in identifying risk exposures" and "automated evidence collection for all test results". — [Active Security Testing datasheet](https://www.cycognito.com/documents/datasheets/CyCognito-DS-Active-Security-Testing-Oct2023.pdf)

**Web app, API and DAST**
- The AppSec solution page says: "Run safe, unauthenticated black box DAST to catch runtime issues without disrupting users or affecting live traffic." It covers "web apps, APIs, exposed endpoints, authentication surfaces". It can "identify exposed apps that collect or process PII and rank related findings higher". TLS is mentioned only as a signal for WAF detection ("inspects HTTP behavior, headers, TLS and routing to detect WAF presence and vendor"). — [AppSec solution page](https://www.cycognito.com/solutions/appsec.php)

**Authentication and credential testing**
- The deterministic tests are unauthenticated. The 2023 datasheet says: "CyCognito tests are unauthenticated (also called non-credentialed); at no time do CyCognito active tests modify or compromise a customer asset." — [Active Security Testing datasheet](https://www.cycognito.com/documents/datasheets/CyCognito-DS-Active-Security-Testing-Oct2023.pdf)
- "Default credentials" is listed among the non-CVE issues the platform finds. — [CyCognito platform page](https://www.cycognito.com/platform/)
- Continuous AI Pentesting accepts credentials "to test authenticated areas and the functionality behind a login". Such tests "run only on the assets and with the accounts you designate". Continuous testing is unauthenticated by default. — [Continuous AI Pentesting page](https://www.cycognito.com/platform/ai-powered-pentesting.php)

**Continuous AI Pentesting (agentic layer, 2026)**
- Announced on 16 June 2026 as Continuous AI Pentesting (internally "Project Kineto"). It is built on the **Target Graph™**, which connects AI pentesting agents to three modules:
  - Exposure Assessment: footprint, owners, business and technology-stack context.
  - Exposure Validation: 100,000+ deterministic tests run continuously.
  - Threat Intelligence: vulnerability history, attacker playbooks and statistical models.

  The release says it is "now running with select design partners", which is not stated as general availability. Risk scenarios the AI finds can be promoted into Exposure Validation. CEO Rob Gurzeev: "AI pentesting today is typically limited to the top 1% of priority assets." Example findings: an unauthenticated production CRM with 3 million rows exposed through an MCP server, and a publicly readable RAG index. — [CyCognito press release, 16 Jun 2026](https://www.cycognito.com/news/press-releases/cycognito-extends-its-exposure-management-platform-with-continuous-ai-pentesting-across-every-exposed-asset.php)
- Syndicated copies of the same announcement carry a 22 July 2026 date. — [eWeek](https://www.eweek.com/press-release/cycognito-brings-always-on-ai-pentesting/); [CIO.com](https://www.cio.com/article/4199552/cycognito-brings-always-on-ai-pentesting-to-external-attack-surface-management.html)
- What it covers:
  - Surfaces: "web applications, APIs, cloud infrastructure, VPN gateways, OT/IT systems, and AI services".
  - AI targets: "MCP servers, LLM and inference endpoints, chatbots… agent frameworks".
  - AI-specific classes: "prompt injection, agent hijacking through connected tools, unauthenticated access".
  - Reasoning about "attack paths, chained vulnerabilities, and business-logic flaws", with findings combined into "a single proven attack path".

  Each finding comes with "the request and response, the payload, steps to reproduce, and a fix". — [Continuous AI Pentesting page](https://www.cycognito.com/platform/ai-powered-pentesting.php)

**Safety (vendor claims)**
- "Every test is validated for safety before deployment, no brute force, no state changes, no disruption to production." The FAQ describes "unauthenticated black-box techniques designed not to disrupt live traffic, modify data, or require downtime." — [Continuous Security Validation page](https://www.cycognito.com/platform/active-security-testing.php)
- Testing is "architected as 'low and slow'", with no impact "or need for complex scheduling". Payloads are delivered from "over 60,000 nodes spread over 100 countries… from multiple IP addresses, regions and types, to obfuscate the interaction. Whitelisting, input and configuration are not required." Both load ("bandwidth") and depth (number of interactions) are monitored. Each test is "rigorously evaluate[d]… prior to deployment to ensure minimum impact." — [Active Security Testing datasheet](https://www.cycognito.com/documents/datasheets/CyCognito-DS-Active-Security-Testing-Oct2023.pdf)
- AI pentesting safety: "You have full control over the scope of what gets tested and the plan, which you approve before each run". It uses "a combination of soft and hard guardrails", and "the full sequence of actions is transparently logged for audit." — [Continuous AI Pentesting page](https://www.cycognito.com/platform/ai-powered-pentesting.php)

**Cadence**
- For ASM and AEV the customer chooses monthly, bi-weekly, weekly or daily. AI pentesting is "always-on". — [Pricing page](https://www.cycognito.com/platform/pricing.php)
- "Daily scanning is the highest available cadence." — [Prioritization page](https://www.cycognito.com/platform/prioritization.php)
- The 2024 datasheet says tests run "at the cadence of your choice". The 2023 datasheet says "Automated active testing delivered continuously". — [Prioritization datasheet](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf); [Active Security Testing datasheet](https://www.cycognito.com/documents/datasheets/CyCognito-DS-Active-Security-Testing-Oct2023.pdf)
- A press release headline claims "Over Five Billion External Asset Tests". I saw only the search listing for it and did not read the release. — [PR Newswire](https://prnewswire.com/news-releases/attack-surface-management-leader-cycognito-delivers-over-five-billion-external-asset-tests-302014080.html)

### Inferences
- The counts reported here are 25,000 (2023), 100,000+ (2026) and 30+ or 35+ categories. They are not comparable figures and probably count different things ("attacks" in 2023 against "modules" or "scenarios" in 2026).
- Testing in tiers fits the evidence: broad, safe, unauthenticated deterministic tests run on every asset, and a narrower authenticated, plan-approved AI-agent layer sits on top. CyCognito also uses the deterministic layer to retest fixes.
- Testing from many IPs to "obfuscate the interaction", with no whitelisting needed, is deliberately attacker-like. It also means customer WAFs and IPS see the tests as external traffic. CyCognito does not discuss how customers tell its tests apart from real attacks.

### Gaps
- No public list of tests or catalogue of check IDs. No dedicated TLS or certificate test list was found (TLS appears only in the 2023 "weak encryption" bullet and in WAF detection).
- Whether credential-stuffing or default-credential tests run against login forms in the deterministic layer is not stated beyond "default credentials" being a finding type. The pages say "no brute force".
- No third-party validation of the ">90% accuracy" claim or the safety claims.
- GA status of Continuous AI Pentesting as of November 2026: not stated (June 2026: "select design partners"; the navigation labels it "New").

## 2. How does it score and rank issues, and how does it reduce alert volume?

### Takeaway
Each asset starts at a security score of 100. Deductions are made for asset **discoverability**, asset **attractiveness** and issue severity, and severity already reflects test results, threat intelligence (including CISA KEV and dark-web intelligence) and business context. Scores map to A–F grades, and groups of assets get a tunable weighted-average group grade. In 2026 the inputs are described as validated exploitability, exploit intelligence (attacker activity, MITRE ATT&CK), deployed controls and attack-path reachability. The exact formula and weights are not published.

### Cited Findings
- Prioritisation pipeline (2024 datasheet), in six stages:
  1. External asset inventory.
  2. Asset business context: organisational structure across geography, subsidiary and brand; "certainty scores tied to all ownership information, with evidence"; services, ports and environment.
  3. Security test results.
  4. Threat intelligence: "compared to… CISA Known Exploited Vulnerabilities (KEV) and dark web threat intelligence… reflected in the final score".
  5. Risk context: discoverability and attractiveness.
  6. Scores and grades from a "proprietary enhanced severity scoring engine".

  — [Prioritization and Remediation datasheet (Mar 2024)](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- The 2024 datasheet defines the two risk-context measures as follows. Asset Discoverability is "How easily an attacker can find the asset and identify its relation to your organization". Asset Attractiveness is "How attractive an asset may be to an attacker based on running services, exposure, business context and more". Its example: two assets with the same severe issues can rank differently, because an RDP-exposed asset is more appealing to attackers. The UI shows discoverability and attractiveness on a scale with levels such as "Moderate" and "Extreme". — [Prioritization datasheet](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- Scoring arithmetic as the datasheet describes it: "Assets start with a perfect score (100), which is then reduced based on calculated risk values." Worked example: 100 − discoverability 5 − attractiveness 7 − issue severity 13 = 75, grade B. — [Prioritization datasheet](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- Grade bands:

  | Grade | Score | Meaning |
  |---|---|---|
  | A | 100 | No risk |
  | A | 90–99 | Very low risk |
  | B | 70–89 | Low risk |
  | C | 40–69 | Medium risk |
  | D | 15–39 | High risk |
  | F | 0–14 | Critical, immediate risk |
  | N/A | – | Inactive asset, no effect on the attack surface |

  — [Prioritization datasheet](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- Groups of assets, such as organisations or subsidiaries, are scored as "a weighted average of individual asset scores". Users can set group scoring to be "strict (emphasis is on the worst-performing asset) or lenient". — [Prioritization datasheet](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- 2026 prioritisation inputs: "validated findings, asset classification, exploit intelligence, attractiveness, discoverability, and business context". The FAQ adds active test results, threat intelligence and "real-world attacker activity". The page sets this against CVSS, which "measure[s] theoretical severity in isolation". The aim is to rank "what is truly urgent, not just what scores highest". — [Prioritization page](https://www.cycognito.com/platform/prioritization.php)
- llms.txt says Risk Prioritization ranks by "validation results, exploit intelligence, business context, and attack-path reachability, not CVSS alone". — [llms.txt](https://cycognito.com/llms.txt)
- Exploit Intelligence features:
  - Threat Advisories, which combine exploit validation with a "proprietary attractiveness and discoverability risk model".
  - Attacker Intelligence, with first-party attacker data enriched with MITRE ATT&CK mappings.
  - Risk Validation, which "accounts for your deployed controls to confirm what is genuinely exploitable".
  - Emerging Threats: "When a critical CVE drops, CyCognito automatically maps it to your assets", showing which assets are protected and which need remediation.

  — [Exploit Intelligence](https://www.cycognito.com/platform/exploit-intelligence.php)
- Alert-reduction slogans (vendor claims, unquantified and inconsistent):
  - "the 0.1% that matter most" — [platform page](https://www.cycognito.com/platform/)
  - "The 0.01% That Matters" — [Prioritization page](https://www.cycognito.com/platform/prioritization.php)
  - "address the 2% of your issues that cause 95% of risk" — [Prioritization datasheet 2024](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- The 2024 datasheet says "each issue is validated automatically to ensure low false positives". — [Prioritization datasheet](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- New in-app features in February 2026:
  - Assets and issues found in the last 7 days are highlighted, with the number of days since each was added.
  - The removal date now shows on Removed Issue Details.

  — [Feb 2026 platform enhancements blog](https://www.cycognito.com/blog/whats-new-in-cycognito-february-2026-platform-enhancements/)
- One independent review (seen only through a search snippet) notes that the A–F grade "isn't an average of all assets". — [SC Media SW Labs review](https://www.scworld.com/product-test/sw-labs-review-cycognito-platform)

### Inferences
- The model is additive and deduction-based. Attacker-centric context (discoverability, attractiveness) is subtracted alongside issue severity, so the same CVE scores worse on a findable, attractive asset. That is the core of CyCognito's "attacker's perspective" message.
- "Alert reduction" comes from validation (only issues confirmed by a payload), context-weighted ranking and grade buckets. No deduplication or root-cause grouping mechanism is documented.

### Gaps
- Exact weights, the issue-severity formula, and whether EPSS is used: not stated. The Exploit Intelligence page names neither KEV nor EPSS, although the 2024 datasheet names KEV.
- Issue grouping or clustering (for example, one root cause across many assets): not described on any page I read.
- Whether "attack-path reachability" is a computed graph or a marketing phrase: not stated. The term "Exposure Path" does not appear on the AI pentesting page.

## 3. What remediation features exist?

### Takeaway
Remediation features cover per-issue step-by-step guidance with an effort estimate, automatic owner attribution (including subsidiaries and third parties), ticket push to ServiceNow, Jira, Zendesk and Splunk, a remediation-planning dashboard that targets a chosen grade, and automatic retesting to verify fixes. No SLA management is documented. Reviewers say the remediation guidance is thin.

### Cited Findings
- "Step-by-step guidance is tailored to each issue." "Every issue is automatically linked to the right team." Routing reaches internal teams, subsidiaries and third parties. Findings "can be pushed automatically into existing ticket queues with owner context and remediation detail attached". — [Remediation Acceleration page](https://www.cycognito.com/platform/remediation-acceleration.php)
- Fix verification: "A closed ticket does not mean closed risk. CyCognito runs automated retesting to confirm every fix held." The page also claims, without a source, that "Over 25 percent of issues marked resolved leave the risk open". — [Remediation Acceleration page](https://www.cycognito.com/platform/remediation-acceleration.php)
- The 2024 datasheet says CyCognito provides "remediation instructions, attribution information, and an estimate of effort". "Issues that are remediated are automatically retested to validate success." — [Prioritization datasheet](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- Remediation Planning dashboard: the user picks a target grade and filters such as severity, organisation, location, environment, platform, tags, hosting type and issue confidence. The output is "a specific list of assets with issues to remediate, the organization that owns it and instructions". A screenshot shows a projected grade ("D to A"), issues and assets in remediation scope, and "graphical remediation progress tracking" (assets by grade over time). — [Prioritization datasheet](https://cycognito.com/documents/datasheets/CyCognito-DS-Prioritization-and-Remediation-Mar2024.pdf)
- Integrations named on the platform page: Armis, Palo Alto Networks, Tenable, Wiz, Axonius, CrowdStrike, Cobalt, JupiterOne, ServiceNow, Splunk, Zendesk and Jira. — [platform page](https://www.cycognito.com/platform/)
- The AppSec page adds CMDB/CAASM, WAF, IAM, API gateways, SIEM and XDR. — [AppSec page](https://www.cycognito.com/solutions/appsec.php)
- Cloudflare and Wiz cloud connectors left beta in February 2026. — [Feb 2026 blog](https://www.cycognito.com/blog/whats-new-in-cycognito-february-2026-platform-enhancements/)
- Results are delivered through the UI and a RESTful API. — [Active Security Testing datasheet](https://www.cycognito.com/documents/datasheets/CyCognito-DS-Active-Security-Testing-Oct2023.pdf)
- The **CyCognito MCP Server** (beta) was announced in a blog post dated 14 September 2026. It is a read-only MCP server for AI clients (Claude, Cursor and ChatGPT are named), built on CyQL, the platform query language. It offers search across assets and issues, evidence, archived issues, and translation of free text into CyQL. It logs every request and respects user privileges. Use cases include morning triage, attribution questions and comparing discovered assets against the CMDB. Write access is on the roadmap. It is enabled by the customer success manager, in the EU and US environments. — [CyCognito blog: MCP server](https://www.cycognito.com/blog/introducing-the-cycognito-mcp-server-full-exposure-context-on-demand/)

### Inferences
- Remediation is built around ownership attribution and retest validation more than around workflow orchestration. That fits an outside-in product with no agents.

### Gaps
- SLA definition and tracking, MTTR dashboards, and bi-directional ticket status sync: not stated on any page I read.
- Whether retest is triggered on ticket closure or only on the next scheduled cycle: not stated. The remediation page mentions periodic retesting.

## 4. Product modules, editions and recent launches (2024–2026)

### Takeaway
As of late 2026 the platform is sold as four modules that can be bought separately:
- **Attack Surface Management (ASM)**
- **Adversarial Exposure Validation (AEV)** (also called Automated Security Testing or Continuous Validation)
- **Exploit Intelligence (EI)**
- **Continuous AI Pentesting (AI PT)**

They are positioned as "Preemptive Exposure Management" with CTEM as the organising loop. 2026 launches: MCP Server Exposure Management (January), the February UX updates, Continuous AI Pentesting (June, design partners) and the CyCognito MCP Server (September, beta).

### Cited Findings
- Pricing units and editions:
  - ASM is priced by total external asset volume.
  - AEV and EI are priced by the number of active IPs and web applications.
  - The AI PT pricing unit is not stated.
  - Quote bands: up to 5,000; 5,001–25,000; 25,001–100,000; 100,001+ assets.
  - No named editions or public prices.
  - Support includes 24x7 coverage and QBRs.

  — [Pricing page](https://www.cycognito.com/platform/pricing.php)
- Positioning: the headline is "Preemptive Exposure Management", and CTEM is what "ties the platform together". Stages: Discovery → Assessment → Prioritization → Validation → Remediation. The page cites GigaOm 2026 ASM Radar "Leader and Outperformer" and Gartner Peer Insights 4.7/5. — [platform page](https://www.cycognito.com/platform/)
- Solutions:
  - Technical: External Exposure Management, CTEM, Security Test Automation (AutoPT), AI Risk Management, CAASM, Vulnerability Management (UVM), Cloud Security (CNAPP, as outside-in testing that complements a CNAPP), AppSec.
  - Business: Validate Security Controls, M&A Risk, Subsidiary Risk, Reduce Exposure, Supply Chain Risk, Governance & Compliance.

  — [llms.txt](https://cycognito.com/llms.txt)
- **MCP Server Exposure Management** was announced on 15 January 2026. It discovers externally reachable MCP servers and brings them into inventory and exposure workflows, including reachability and configuration drift. — [Security Senses (press syndication)](https://cdn2.securitysenses.com/posts/cycognito-introduces-mcp-server-exposure-management-secure-ai-integration-layers-across); [CyCognito blog](https://www.cycognito.com/blog/introducing-discovery-of-externally-reachable-mcp-services)
- February 2026 enhancements:
  - a new Homepage (beta) that consolidates posture metrics
  - CyCognito Academy
  - table improvements
  - highlighting of new assets and issues
  - Emerging Threats coverage of n8n, React Server Components, Telnet authentication bypass and other recent CVEs

  — [Feb 2026 blog](https://www.cycognito.com/blog/whats-new-in-cycognito-february-2026-platform-enhancements/)
- The December 2025 momentum release (vendor claims) reports:
  - GigaOm ASM Radar Leader
  - partnerships with Picus Security (EASM in the Picus Platform), DeepSeas (MSSP), Wiz, Armis and NCC Group
  - CEO claim of "thirty to fifty percent more risk" than competitors in head-to-heads

  — [CyCognito press release, 16 Dec 2025](https://www.cycognito.com/news/press-releases/cycognito-accelerates-2025-momentum-with-enterprise-customer-growth-expanded-partnerships-and-innovation-leadership.php)

### Inferences
- The product has moved from an EASM label to an "exposure management" or AEV label with an agentic pentest add-on. This follows Gartner's 2025–26 framing of CTEM and AEV.

### Gaps
- No public release notes beyond monthly blog posts. I did not read the 2024 or 2025 monthly posts.
- The GigaOm 2026 report itself was not read, so the placement is vendor-reported.
- Reporting and compliance mapping details (which frameworks, export formats) are not stated beyond "evidence and reporting mapped to security frameworks".

## 5. How do customers and reviewers describe strengths and weaknesses?

### Takeaway
Reviewers praise zero-input discovery, coverage of hidden assets, ease of onboarding and prioritisation. Recurring complaints are false positives or alert volume, slow support when disputing them, thin remediation guidance, and price for small and mid-sized companies. The review sample is small: 5 to 6 reviews on G2 and PeerSpot, and 39 ratings on Gartner.

### Cited Findings
- AWS Marketplace aggregates 6 external reviews (G2 and PeerSpot) with an average of 4.2.
  - False positives and alerts: "We get a bunch of issues that are not really issues" (Shay F., G2, January 2025); "it creates too many alerts" (Aayat A., G2, August 2024).
  - Remediation guidance: "the remediation steps are not in detail and we need to manually address the issues" (Vinay Kumar E., G2, January 2025).
  - Price: "somewhat expensive, particularly for small to medium businesses" (PeerSpot reviewer, July 2026).
  - Missing features: no "native compliance questionnaire management and vendor scorecard tracking", according to the same reviewer.
  - Likes: "You just sign up and go!" and discovery of "hidden or unregistered" assets.

  — [AWS Marketplace reviews page](https://aws.amazon.com/marketplace/reviews/reviews-list/B09JSN6CSF)
- PeerSpot gives 3.5/5 from a single review (IT Specialist, 3 July 2026). The reviewer reports:
  - an external surface 30–50% larger than previously known
  - MTTR down by more than 60%
  - a false-positive rate under 5%

  The con: "When false positives occur… frustrating delays in customer support." — [PeerSpot pros and cons](https://www.peerspot.com/products/cycognito-pros-and-cons)
- Gartner Peer Insights shows 4.7 from 39 ratings. One user mentions occasional slowness, with the API and reporting used as workarounds. This is from a search snippet only, because Gartner returned 403. — [Gartner Peer Insights](https://www.gartner.com/reviews/market/external-attack-surface-management/vendor/cycognito/product/cycognito-platform)
- G2 shows about 4.3 from 5 reviews, from a search snippet (G2 returned 403). — [G2](https://www.g2.com/products/cycognito/reviews)
- SC Media (search snippet) says pricing is an annual subscription based on the number of internet-exposed assets with volume tiers, and that the entry level may be too expensive for SMBs. — [SC Media SW Labs review](https://www.scworld.com/product-test/sw-labs-review-cycognito-platform)
- A customer testimonial on the vendor page cites "approximately 140 criticals" remediated in a year (vendor-selected). — [Exploit Intelligence](https://www.cycognito.com/platform/exploit-intelligence.php)

### Inferences
- The vendor claims ">90% accuracy" and "low false positives", while independent reviewers repeatedly complain about false positives. The disagreement is consistent across sources, though the samples are small.

### Gaps
- No Forrester or Frost & Sullivan evaluation was read. I could not fetch the Gartner and G2 pages directly. No independent benchmark of test accuracy or safety exists in what I found.
