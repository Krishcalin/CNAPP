# CyCognito: External Attack Surface Discovery and Attribution

Research date: 2026-11-24. Nearly every source here is CyCognito's own marketing, blog or datasheets. Unless a line says otherwise, read every capability statement as **the vendor's claim**. The only outside sources are GigaOm's Radar text (as quoted in CyCognito's own blog posts), AWS Marketplace review snippets, a G2 review snippet, a 2019 vendor research blog, and competitor (IONIX) marketing. Quotes were taken from the fetched page text.

Source-access caveat: three CyCognito PDFs could not be text-extracted here. They are the "Discovery and Contextualization" datasheet (2023 Q2), the "Discover & Contextualize" solution brief, and "solution-brief-security-testing.pdf" (the PDFs use embedded font encodings, and no PDF library was available). Claims attributed to them below come from search-engine excerpts of those PDFs and are marked **[excerpt-only]**. Verify them against the PDFs before quoting them as definitive.

---

## Q1. What input does discovery start from, and how does CyCognito describe business mapping and subsidiary discovery?

### Takeaway
CyCognito sells discovery as "seedless" or "zero-input": it starts from the organization's name (and its "public footprint"), with no IP ranges, domains or asset lists. It first builds a graph of the organization's business structure (subsidiaries, brands, business units, acquisitions, third parties), then attributes internet assets to the nodes of that graph. Optional "Cloud Connectors" (AWS, Azure, GCP, Cloudflare) add seeds from the customer's own accounts.

### Cited Findings
- **Starting input: the organization's name.** The discovery page says discovery "Starts from your organization's name. No IP ranges, no asset lists, no scoping needed." Its FAQ says discovery "begins with an organization's name" and that "No agent installation, credentials, or internal network access is required" (vendor claim). — [CyCognito Discovery page](https://www.cycognito.com/discovery)
- The platform discovery page says it "does not rely on a pre-supplied list of IP ranges, domains, or assets" and needs "no seed data, no IP lists, and no manual setup" (vendor claim). — [CyCognito platform/discovery.php](https://cycognito.com/platform/discovery.php)
- CyCognito's llms.txt describes "Seedless Discovery" as "Black-box discovery that starts from an organization's name and public footprint", with "no asset lists, agents, or network access required" (vendor claim). — [cycognito.com/llms.txt](https://cycognito.com/llms.txt)
- The AWS Marketplace listing also says discovery "begins from your organization's name and public footprint." This text sits in the listing's "AI Insights" section, which is likely AWS-generated summary text rather than CyCognito's own copy. — [AWS Marketplace listing](https://aws.amazon.com/marketplace/pp/B09JSN6CSF)
- **How the business-mapping step works (2024 vendor blog):**
  - The process "starts with a single data point – the name of your organization", then uses AI to map related entities and assets.
  - The attack surface is "represented as a graph data model including business entities" plus related IT and cybersecurity entities.
  - The figure caption reads "Acme Corporation, its subsidiaries and their assets after being mapped by AI."
  - — [CyCognito blog, "AI at CyCognito", Tim Matthews, 2024-05-01](https://www.cycognito.com/blog/?p=805)
- **Organizational graph:** the platform discovery page names a "proprietary organizational graph model, which maps relationships between entities", and "relationship graph nodes connecting it [an asset] to your organizational structure" (vendor claim). — [CyCognito platform/discovery.php](https://cycognito.com/platform/discovery.php)
- **Org mapping comes before asset discovery** [excerpt-only]: the 2023 Q2 datasheet describes "progressive organizational reconnaissance" that "automatically reveals scope and structure for asset discovery." — [DS Discovery and Contextualization 2023Q2 (PDF)](https://cycognito.com/documents/datasheets/DS-CyCognito_Discovery_and_Contextualization_2023Q2_v1.pdf)
- [excerpt-only] The Platform Overview datasheet says the graph model covers "your organization and its subsidiaries and business units". A search excerpt of the same datasheet lists subsidiaries, business units, partners and cloud services as the scope of reconnaissance. — [CyCognito Platform Overview (PDF)](https://cycognito.com/documents/datasheets/CyCognito_Platform_Overview.pdf)
- [excerpt-only] A solution brief says the algorithms interpret OSINT findings to "map the organization and determine which subsidiary or business unit owns the asset." It also says ML/NLP is used to "scrape web pages, read pdfs, and more." — [solution-brief-security-testing.pdf](https://cycognito.com/documents/briefs/solution-brief-security-testing.pdf)
- **Subsidiary use case:**
  - "Map and discover all your subsidiaries' assets automatically", "even uncovering assets they didn't know existed", with visibility into the organization's "legal entities, brands, and subsidiaries."
  - Needs "no deployment or configuration to monitor subsidiaries' attack surface continuously" (vendor claim).
  - — [CyCognito Monitor Subsidiary Risk](https://www.cycognito.com/use-cases/monitor-subsidiary-risk.php)
- Every asset is "automatically attributed to the right subsidiary, brand, or business unit." Findings are linked to "the right subsidiary, business unit, or acquisition" (vendor claim). — [CyCognito Discovery page](https://www.cycognito.com/discovery)
- A customer testimonial says CyCognito "was the only platform to offer a full inventory of all our subsidiaries", and that it found an acquired company the CIO did not know about (customer quote hosted by the vendor). — [CyCognito Platform page](https://www.cycognito.com/platform/)
- **Seed-based vs. seedless (vendor framing):**
  - Early EASM tools "could only find what you already suspected existed", while seedless discovery "begins with no prior information."
  - The post gives "an M&A-acquired subsidiary's infrastructure" as an example of what seed-based tools miss.
  - — [CyCognito blog, "EASM Promised Visibility — But Did It Deliver?", Graham Rance, 2025-05-12](https://www.cycognito.com/blog/external-attack-surface-management-promised-visibility-but-did-it-deliver/)
- **Analyst view (GigaOm, quoted on CyCognito's blog, 2024 Radar):** "The platform requires zero configuration and input from the user, offering an exceptionally thorough discovery process." — [CyCognito blog on GigaOm Radar 2024, 2024-03-18](https://www.cycognito.com/blog/cycognito-recognized-as-leader-in-the-gigaom-radar-for-attack-surface-management-2024/)
- **Competitor framing (IONIX marketing, biased):** IONIX describes CyCognito as using "seedless algorithmic attribution, inferring asset ownership from internet-visible signals." It contrasts this with its own "organizational entity mapping" done before scanning. — [IONIX vs CyCognito (competitor page)](https://www.ionix.io/writing-center/ionix-vs-cycognito-which-easm-platform-validates-external-exposures/)

### Inferences
- The model has two stages. Stage one is entity discovery: the organization, then its subsidiaries, brands and acquisitions, mined from public text such as web pages and PDFs using NLP. Stage two is asset discovery and attribution against those entities. Each stage feeds the other ("progressive"). The sources describe this at concept level only.
- IONIX's description of CyCognito as attribution "inferred from internet-visible signals" agrees with CyCognito's own account. The difference between the two vendors is marketing emphasis, not a contradiction about method.

### Gaps
- Not stated: which corporate-registry, financial or M&A data sources feed entity (subsidiary) discovery, and whether the customer can add or remove subsidiaries by hand.
- Not stated: whether a customer can supply seeds (domains, IP ranges) besides the cloud connectors. The marketing stresses "no input" but says nothing about whether manual seeding exists.
- No CyCognito patents were found in the searches run. A direct Google Patents search by assignee was not done.

---

## Q2. Which asset types does it discover, and how does it handle AWS, Azure, Google Cloud and CDNs?

### Takeaway
Current pages list:
- domains, subdomains/FQDNs, IP addresses and certificates;
- web applications (including pages inside them) and APIs;
- cloud infrastructure (AWS, Azure, GCP), SaaS and on-prem systems with external exposure;
- subsidiary, acquired and third-party systems;
- orphaned or decommissioned assets;
- AI endpoints: chatbots, MCP servers, LLM endpoints and agents.

Cloud assets are found two ways. One is outside-in seedless discovery, which the vendor says works "without relying on cloud provider APIs". The other is an optional Cloud Connector (AWS, Azure, GCP; Cloudflare DNS/CDN added 2025-05) that pulls assets from the customer's accounts and uses them as **seeds** for further outside-in discovery.

### Cited Findings
- **Asset types (discovery page FAQ):** web applications, cloud infrastructure on AWS, Azure and GCP, SaaS, APIs, on-prem systems with external exposure, subsidiary and acquired-company infrastructure, third-party systems, "orphaned or decommissioned assets still reachable from the internet", and "AI service endpoints" (vendor claim). — [CyCognito Discovery page](https://www.cycognito.com/discovery); [platform/discovery.php](https://cycognito.com/platform/discovery.php)
- **AI exposure categories:** "AI chatbots, MCP servers, LLM endpoints, and AI agents", with "Dozens of detection modules" dedicated to AI exposure (vendor claim). — [CyCognito Discovery page](https://www.cycognito.com/discovery)
- llms.txt lists coverage as "web apps, APIs, cloud, SaaS, on-prem, subsidiaries, third parties, and AI service endpoints", plus "AI service endpoints, exposed models, and shadow AI infrastructure." — [cycognito.com/llms.txt](https://cycognito.com/llms.txt)
- The AWS Marketplace listing says "Assets include domains, IP addresses, and cloud services tied to your organization" ("AI Insights" section, likely AWS-generated). — [AWS Marketplace listing](https://aws.amazon.com/marketplace/pp/B09JSN6CSF)
- **Per-asset record fields:** asset type, technology fingerprint, "DNS and certificate state", business-purpose classification, PII indicators, related assets, Discoverability/Attractiveness scores, threat-advisory tags, and ownership attribution (vendor claim). — [CyCognito Exposure Context](https://www.cycognito.com/platform/contextualization.php)
- **Web-application depth (2023-10):** the "PROBE" discovery engine was upgraded to "catalog up to 5x more pages inside web applications", claimed to give "2x more visibility" into the web-app attack surface. The same release added identification of over 150 WAFs and flagging of apps without WAF protection (vendor claims reported by trade press). — [Help Net Security, 2023-10-25](https://www.helpnetsecurity.com/2023/10/25/cycognito-easm/)
- **Cloud Connector (dated November 2023):**
  - "Automatic, continuous coverage of all cloud assets, now available for AWS, Azure, and GCP."
  - "CyCognito connects directly to an unlimited number of Amazon's AWS, Microsoft Azure, or Google's GCP cloud environments."
  - It maintains "visibility of ephemeral cloud assets and ensuring these assets are actively tested" (vendor claim).
  - The page does not state the permissions required or the data fields ingested.
  - — [CyCognito Cloud Connector datasheet page](https://cycognito.com/resources/datasheets/cycognito-cloud-connector) (PDF: [Datasheet_Cloud-Connector_November-2023.pdf](https://cycognito.com/documents/datasheets/Datasheet_Cloud-Connector_November-2023.pdf))
- [excerpt-only, from search snippet of the Cloud Connector datasheet] Ingested "external IPs and domains are automatically incorporated into the discovery, contextualization, and attribution process", with a setup wizard and "no installation, no deployment required." — [Datasheet_Cloud-Connector_November-2023.pdf](https://cycognito.com/documents/datasheets/Datasheet_Cloud-Connector_November-2023.pdf)
- The October 2023 release described the connector as a "secure and reliable way to Amazon Web Services (AWS), Microsoft Azure and Google Cloud Platform", "identifying and classifying cloud assets." — [Help Net Security, 2023-10-25](https://www.helpnetsecurity.com/2023/10/25/cycognito-easm/)
- **Cloudflare connector (CDN/DNS, 2025-05-27):**
  - Adds "Cloudflare CDN support" to the Cloud Connectors and lets the platform "access and analyze all DNS records managed within" a Cloudflare account. DNS records hold "the organization's FQDNs, CNAMES, and resolved IP addresses."
  - "Once assets from DNS records are fetched, CyCognito performs discovery of additional related assets." Cloud Connectors in general "use the discovered cloud assets as seeds for further asset discovery."
  - Setup is a "connection token in your Cloudflare account". Token scopes are not stated.
  - The connector "will regularly fetch assets", and the console shows the date and count of the latest sync.
  - — [CyCognito blog, "CyCognito Integrates with Cloudflare for Direct Access to DNS", 2025-05-27](https://www.cycognito.com/blog/cycognito-integrates-with-cloudflare-for-direct-access-to-dns/)
- **Seedless cloud discovery without APIs (Wiz partnership release):** CyCognito "uses seedless discovery to automatically identify cloud assets across sanctioned, unsanctioned, and subsidiary environments—without relying on cloud provider APIs" (vendor claim). — [CyCognito press release: joins Wiz Integrations (WIN)](https://www.cycognito.com/news/press-releases/cycognito-joins-wiz-integrations-win-platform.php)
- Cloud risk is positioned as "External validation that augments CNAPP coverage with outside-in testing." The 2026 GigaOm post mentions "bidirectional integrations (including Armis and Wiz)" that connect external exposure to internal context. — [cycognito.com/llms.txt](https://cycognito.com/llms.txt); [CyCognito blog, GigaOm 2026, 2026-03-02](https://www.cycognito.com/blog/cycognito-named-a-leader-and-outperformer-in-the-2026-gigaom-radar-for-asm/)
- The vendor names "forgotten S3 buckets hosting sensitive data" as an example of hidden exposure. It does not say how such buckets are attributed. — [CyCognito blog, 2025-05-12](https://www.cycognito.com/blog/external-attack-surface-management-promised-visibility-but-did-it-deliver/)

### Inferences
- Cloud handling is hybrid. The outside-in graph catches cloud assets reachable through DNS, certificates or web links. The connectors catch assets only visible from inside the account, such as unreferenced public IPs and ephemeral hosts, and feed them back as seeds. The sources do not state this division explicitly; it is implied by the "seeds for further discovery" language.
- Assets on shared cloud or CDN IP space (for example CloudFront or Cloudflare edges) are a known attribution hazard for any IP-centric method. CyCognito publishes nothing on how it avoids attributing shared CDN or cloud IPs to a customer. The 2025 Cloudflare connector is the only CDN-specific mechanism found.

### Gaps
- Not stated: which cloud APIs or permissions the AWS, Azure and GCP connectors use, whether access is read-only, and which resource types (EC2 public IPs, ELBs, S3, Route 53 zones and so on) they enumerate.
- Not stated: how CDN-fronted origins are attributed or de-duplicated, or how shared hosting and CDN IPs are kept out of the inventory.
- Not stated as a distinct asset type on current pages: login pages, cloud storage buckets as first-class objects, or certificates as standalone inventory objects ("DNS and certificate state" appears only as a field).

---

## Q3. How does it attribute an asset to an owner, how does it express confidence or evidence, and how does it find shadow IT?

### Takeaway
Attribution uses a graph data model with NLP/ML. The vendor says this is Bayesian ML, which treats links between entities and assets as **hypotheses with confidence scores**, confirmed once they pass a threshold the customer can tune. The signals are public: DNS, TLS certificate chains, WHOIS, ASN. Lower-confidence hypotheses are reviewed by CyCognito analysts [excerpt-only]. Each asset carries a **discovery path / attribution chain**, the "evidence trail", that explains why it belongs to the organization. The glossary pairs this with a "confidence rating". The vendor claims about 95% of assets get attributed to an owner [excerpt-only]. Shadow IT is defined as whatever this outside-in process finds that internal inventories do not hold.

### Cited Findings
- **Signals and method:**
  - Assets are attributed using "signals including DNS records, TLS certificate chains, WHOIS data, and ASN relationships."
  - Reconnaissance uses "automated DNS analysis, certificate transparency logs, web crawling, port scanning" and "relationship graph modeling to attribute externally reachable assets."
  - "Each asset relationship is backed by specific evidence that teams can review and verify directly in the platform" (vendor claim).
  - — [CyCognito platform/discovery.php](https://cycognito.com/platform/discovery.php)
- "CyCognito's proprietary attribution model connects each asset to the right team, subsidiary, or third-party relationship" and "uses NLP, machine learning, and a graph data model to map assets to the correct organizational entity." Also: "Public signals including DNS, TLS certificates, WHOIS, and ASN data support those attributions. Every relationship is backed by reviewable evidence" (vendor claim). — [CyCognito Exposure Context](https://www.cycognito.com/platform/contextualization.php)
- **Hypotheses, confidence and a tunable threshold (2024):**
  - Connections between entities get confidence scores; "They are treated as hypotheses rather than facts."
  - Connections are "created as hypotheses and then confirmed when a confidence threshold is reached."
  - "A customer can tune its attack surface confidence threshold."
  - Bayesian ML is described as combining "statistical inference with machine learning."
  - — [CyCognito blog, "AI at CyCognito", 2024-05-01](https://www.cycognito.com/blog/?p=805)
- **Analyst review** [excerpt-only]: the 2023 Q2 datasheet describes "organizational hypotheses" as logical statements about discoverable relationships between asset-inventory objects. "high probability hypotheses are accepted automatically and lower probability reviewed by CyCognito analysts." — [DS Discovery and Contextualization 2023Q2 (PDF)](https://cycognito.com/documents/datasheets/DS-CyCognito_Discovery_and_Contextualization_2023Q2_v1.pdf)
- **Glossary definition:** attribution is "The process of tracking, identifying, and assigning assets to the party that manages them." "Automatic attribution will continuously credit virtually all assets to one or more organizations, brands, missions, or teams with an evidence trail and confidence rating on an ongoing basis" (vendor claim). An asset can thus map to more than one owner. — [CyCognito Glossary: automatic attribution](https://www.cycognito.com/glossary/term/automatic-attribution)
- **Per-asset evidence record:** the discovery path, the attribution chain, service/technology fingerprints, exposure classification, and the connected relationship-graph nodes. Every finding includes "a full trace: how it was found, why it belongs to your org, and who owns it" (vendor claim). — [CyCognito Discovery page](https://www.cycognito.com/discovery)
- **Discovery path as explanation (2024):**
  - "The discovery path tells a story of how the asset was discovered, so the customer can understand why it's related." It answers "Why is this asset in my attack surface?"
  - The example figure shows "Acme Corporation subsidiary ownership, domain ownership, and IP address attribution", which implies an org → subsidiary → domain → IP chain.
  - The path "utilizes complex graph algorithms."
  - — [CyCognito blog, "Explaining Explainability", Dima Potekhin, 2024-04-02](https://www.cycognito.com/blog/explaining-explainability/)
- [excerpt-only] Evidence is "included for every step; links, URL patterns, headers, banners." — [DS Discovery and Contextualization 2023Q2 (PDF)](https://cycognito.com/documents/datasheets/DS-CyCognito_Discovery_and_Contextualization_2023Q2_v1.pdf)
- The subsidiary page says evidence "includes an exact path of discovery, ownership, and critical issue remediation steps", used when working with subsidiaries on fixes. — [CyCognito Monitor Subsidiary Risk](https://www.cycognito.com/use-cases/monitor-subsidiary-risk.php)
- **The 95% figure** [excerpt-only]: a solution brief claims "automated asset attribution using machine learning to attribute about 95% of assets to their organizational owner", including across subsidiaries and partners, shown in an organizational map. The brief cites "tested and validated accuracy" without publishing test data. — [solution-brief-security-testing.pdf](https://cycognito.com/documents/briefs/solution-brief-security-testing.pdf)
  - Do not confuse this with a separate 2019 "95%" figure: the share of unknown/unmanaged assets missed by scanners and pentesters (see Q5).
- **The 2026 positioning** is a "graph-based model with evidence-based attribution" that "normalizes and resolves entity data", with "over 160 context elements per asset, spanning technical details, security signals, and ownership" (vendor claim). — [CyCognito blog, GigaOm 2026, 2026-03-02](https://www.cycognito.com/blog/cycognito-named-a-leader-and-outperformer-in-the-2026-gigaom-radar-for-asm/)
- **Analyst view (GigaOm 2024, as quoted by the vendor):** CyCognito "effectively maps assets to organizations–a challenging feat, especially for large enterprises" and "boasts a high rate of asset owner attribution." The vendor's post reproduces no weaknesses. — [CyCognito blog on GigaOm 2024](https://www.cycognito.com/blog/cycognito-recognized-as-leader-in-the-gigaom-radar-for-attack-surface-management-2024/)
- **Misattribution risk (vendor's own glossary, via search excerpt):** false positives "can occur easily when assets are incorrectly attributed", so there should be "a facility for vetting these and excluding them from future assessments." — [CyCognito Glossary: false positive](https://cycognito.com/glossary/false-positive.php) (seen as a search excerpt; not fetched in full)
- **User reviews (independent, but thin):**
  - A G2 reviewer named false positives as the main dislike ("issues that are not really issues") and cited slow support. — [G2 review](https://g2.com/products/cycognito/reviews/cycognito-review-8655720)
  - An AWS Marketplace reviewer rated "asset attribution and relationship mapping" as particularly strong. Another reported slow support on false positives. — [AWS Marketplace reviews](https://aws.amazon.com/marketplace/reviews/reviews-list/B09JSN6CSF)
  - These come from search snippets. The review pages were not fetched in full.
- **Competitor case study (IONIX marketing, biased):** a Fortune 500 insurer that switched said "With CyCognito's recognition of network addresses, we get a tremendous amount of false positives." — [IONIX case study](https://www.ionix.io/resources/review/fortune500-insurance-company)
- **Shadow IT and forgotten assets:** the vendor frames seedless discovery as finding "everything tied to your business—even assets your IT or GRC teams don't know exist", including "Subsidiaries, third-party dependencies, shadow environments", with each asset "mapped to its organizational owner—at scale and with evidence." — [CyCognito blog, 2025-05-12](https://www.cycognito.com/blog/external-attack-surface-management-promised-visibility-but-did-it-deliver/)
  - The platform page claims "keeps running reconnaissance to uncover blind spots" including "shadow AI, forgotten assets." — [CyCognito Platform](https://www.cycognito.com/platform/)

### Inferences
- The confidence model is a threshold on a per-link score in the graph: a link is a hypothesis until confirmed. An asset's attribution therefore rests on a chain of confirmed links (org → subsidiary → domain → IP/host). The "discovery path" is how that chain is shown to the user. The sources state the mechanism at this level and no deeper.
- Two sources sit side by side without contradiction: the 2023 datasheet mentions analyst review of low-probability hypotheses, while the 2024 blog stresses customer-tunable thresholds. Current pages mention neither analysts nor how the confidence rating is displayed, so the current role of human analysts is unknown.
- "Shadow IT" is not a separate detector. It is the residue of outside-in discovery measured against what the customer already knows.

### Gaps
- Not stated: the scale or format of the confidence score (numeric, bands?), the default threshold, or whether per-asset confidence is shown in the UI or exported via API.
- Not stated: the weighting of the individual signals (WHOIS, certificate SANs, DNS, ASN, page content, favicons and so on), or how privacy-redacted WHOIS is handled.
- Not stated: the workflow for a customer to reject an asset ("not ours") and whether rejections feed back into the model. The glossary hints at an exclusion facility.
- No independent measurement of attribution precision or recall was found. The ~95% figure is the vendor's own and comes from a PDF read only as an excerpt.
- Gartner Peer Insights reviews were not retrieved.

---

## Q4. How does it classify assets (business context, environment, purpose), and how often does it re-discover?

### Takeaway
Each asset is enriched with:
- owner (team, subsidiary or third party);
- business function or purpose (including ecommerce and PII-handling flags);
- technology fingerprint, and DNS and certificate state;
- related assets;
- "Discoverability" and "Attractiveness" scores;
- threat-advisory tags.

The vendor says over 160 context elements per asset (2026). Discovery is described as continuous, with daily refresh the highest frequency available. No environment (prod/staging/dev) classification is documented.

### Cited Findings
- **Classification fields:**
  - "Enhance your asset inventory with external context classified by business and technical purpose." It "captures what each asset does, what technology it runs, what data it handles."
  - "Business purpose, PII exposure, ecommerce functions all classified automatically, across every asset."
  - "Discoverability, how easy it is for an attacker to find it, and Attractiveness, how compelling it is to exploit."
  - Assets affected by in-the-wild exploited advisories are tagged.
  - (Vendor claims.) — [CyCognito Exposure Context](https://www.cycognito.com/platform/contextualization.php)
- The platform "Auto-attributes each asset to its owner, the business function it serves, and the data it holds" and "fingerprints the tech stack it runs" (vendor claim). — [CyCognito Platform](https://www.cycognito.com/platform/)
- llms.txt lists the "Exposure Context" layers as "Business purpose, technology fingerprints, PII exposure, ownership attribution, and in-the-wild threat signals." — [cycognito.com/llms.txt](https://cycognito.com/llms.txt)
- "Over 160 context elements per asset, spanning technical details, security signals, and ownership" (vendor claim, 2026). — [CyCognito blog, GigaOm 2026](https://www.cycognito.com/blog/cycognito-named-a-leader-and-outperformer-in-the-2026-gigaom-radar-for-asm/)
- The 2024 blog says assets are mapped with "the type of asset, underlying technology, related applications." — [CyCognito blog, "AI at CyCognito", 2024-05-01](https://www.cycognito.com/blog/?p=805)
- The 2019 research post describes fingerprinting assets by "visual elements, keywords, code fragments, and deployed software." — [CyCognito blog, 2019-11-19](https://www.cycognito.com/blog/cybersecurity-research-report-organizations-are-blind-to-attacker-exposed-assets/)
- **Re-discovery cadence:**
  - "Continuous discovery cadence" with "daily discovery refreshes". Daily is "the highest frequency available" and applies to critical assets or segments.
  - New assets are identified "without waiting for a scheduled batch cycle" (vendor claim).
  - — [CyCognito Discovery page](https://www.cycognito.com/discovery); [platform/discovery.php](https://cycognito.com/platform/discovery.php)
- The AWS Marketplace listing says the same: "continuous discovery, refreshing your inventory rather than using scheduled batch cycles", "Daily scanning is the highest frequency available" ("AI Insights" section). — [AWS Marketplace listing](https://aws.amazon.com/marketplace/pp/B09JSN6CSF)
- Attribution is described as running "on an ongoing basis." — [CyCognito Glossary: automatic attribution](https://www.cycognito.com/glossary/term/automatic-attribution)
- The Cloudflare connector "will regularly fetch assets". New assets appear "upon your next data update", and the UI shows the last sync date and count. — [CyCognito blog, 2025-05-27](https://www.cycognito.com/blog/cycognito-integrates-with-cloudflare-for-direct-access-to-dns/)
- **Rationale for continuous discovery (vendor):** attack surfaces "fluctuate by +/- 10 percent monthly." — [CyCognito blog, 2024-05-01](https://www.cycognito.com/blog/?p=805)
  - The Summer 2023 State of External Exposure Management report put the average monthly fluctuation at "just over 10%" (search excerpt). — [CyCognito State of External Exposure Management report page](https://cycognito.com/resources/reports/cycognito-state-of-external-exposure-management/)
- **Pricing unit** (relevant to how inventory is counted): AWS Marketplace lists "CyCognito ASM 250" at $30,000 for 12 months, covering "up to 250 assets." — [AWS Marketplace listing](https://aws.amazon.com/marketplace/pp/B09JSN6CSF)

### Inferences
- "Daily is the highest frequency available ... for critical assets or segments" implies that cadence is tiered, with less critical assets refreshed less often. The sources do not state the default cadence.

### Gaps
- Not stated: any environment classification (production, staging, dev/test).
- Not stated: the full taxonomy of business-purpose classes, or how "asset type" values are enumerated.
- Not stated: the default re-discovery cadence, or how stale or decommissioned assets are aged out of the inventory.

---

## Q5. Published figures (assets found vs. known inventory) and their sources

### Takeaway
Every figure is vendor-produced. The headline numbers are:
- "30% more external assets than they know about" (current site);
- "nearly 30%" of a Fortune 500's attack surface unknown (one proof-of-value, 2025);
- "as many as 75%" of IT assets unknown (2019, aggregated platform data);
- ~95% of assets attributed to an owner (solution brief, excerpt-only).

None comes with independent methodology.

### Cited Findings
- "Most organizations have 30% more external assets than they know about" is given as a general claim with no stated methodology. The same page claims "20× Broader Coverage", also without methodology. — [CyCognito Discovery page](https://www.cycognito.com/discovery); [platform/discovery.php](https://cycognito.com/platform/discovery.php)
- In a proof-of-value with a Fortune 500 firm, "nearly 30% of the organization's attack surface was unknown to internal teams" (vendor anecdote, single customer). — [CyCognito blog, 2025-05-12](https://www.cycognito.com/blog/external-attack-surface-management-promised-visibility-but-did-it-deliver/)
- **2019 research figures (dated, from aggregated CyCognito platform data across "hundreds of organizations"):**
  - "Organizations are unaware of as many as 75% of their IT assets."
  - "82% of these hidden assets impact the organization's cybersecurity posture." These are assets managed by cloud providers, partners or subsidiaries.
  - "95% of these 'unknown' and 'unmanaged' assets" were blind spots not found by vulnerability scanners or pentesters.
  - Pentests cover "typically just 1% or 2%" of the ecosystem.
  - The platform analyzes "approximately 3.5 billion" internet-exposed assets using a "nation-state-scale botnet."
  - — [CyCognito blog, Alex Zaslavsky, 2019-11-19](https://www.cycognito.com/blog/cybersecurity-research-report-organizations-are-blind-to-attacker-exposed-assets/)
- [excerpt-only] "About 95% of assets" are attributed to their organizational owner. — [solution-brief-security-testing.pdf](https://cycognito.com/documents/briefs/solution-brief-security-testing.pdf)
- [excerpt-only] The 2023 Q2 datasheet claims many organizations have less than 30% of their known attack-surface assets attributed to an owner. This is a claim about customers' own inventories, not CyCognito's output. — [DS Discovery and Contextualization 2023Q2 (PDF)](https://cycognito.com/documents/datasheets/DS-CyCognito_Discovery_and_Contextualization_2023Q2_v1.pdf)
- The reconnaissance infrastructure is "Attacker-style reconnaissance running across 60,000 nodes" (current site). — [platform/discovery.php](https://cycognito.com/platform/discovery.php)
- **Scale anecdotes:**
  - "the average attack surface size for an enterprise is 50,000 assets." Manual discovery is estimated at "at least one hour per asset", or 5,000 hours for a 5,000-asset surface. — [CyCognito blog, 2024-05-01](https://www.cycognito.com/blog/?p=805)
  - Customer Ströer: "more than 100 subsidiaries" and about 40,000 external assets. — [CyCognito Monitor Subsidiary Risk](https://www.cycognito.com/use-cases/monitor-subsidiary-risk.php)
- **2024 State of External Exposure Management report:** drawn from "over 39 million" anonymized data points (search excerpt; this report's figures are mostly about vulnerabilities, not discovery). — [CyCognito SoEEM 2024 report page](https://cycognito.com/resources/reports/cycognito-state-of-external-exposure-management-2024)
- **Analyst positioning** (vendor-reported):
  - GigaOm Radar for ASM: Leader and Fast Mover in 2024 (22 vendors); Leader in 2025; Leader and Outperformer in 2026 (32 vendors).
  - GigaOm analyst Chris Ray: CyCognito focuses "on accurate asset discovery and contextualized risk assessment."
  - — [CyCognito blog, GigaOm 2026](https://www.cycognito.com/blog/cycognito-named-a-leader-and-outperformer-in-the-2026-gigaom-radar-for-asm/); [CyCognito blog, GigaOm 2024](https://www.cycognito.com/blog/cycognito-recognized-as-leader-in-the-gigaom-radar-for-attack-surface-management-2024/)
- Gartner Peer Insights rating: 4.7/5 for EASM (vendor-reported). — [cycognito.com/llms.txt](https://cycognito.com/llms.txt)

### Inferences
- The figures drift over time: 75% unknown (2019), then about 30% more (2025–2026). This most likely reflects a change in marketing framing and in the denominator, not a measured trend. The two figures are not comparable: one is "unknown share of IT assets", the other is "more than known".

### Gaps
- No independent or third-party test of discovery completeness or attribution accuracy was found. The full GigaOm reports were not read; only CyCognito's excerpts were.
- No published per-customer before/after inventory counts beyond the single anonymous Fortune 500 proof-of-value and the Ströer anecdote.
- The SC Media / Security Weekly Labs 2021 review was blocked (HTTP 403). A search excerpt indicates it noted that third-party assets "aren't necessarily false positives". — [SC World review](https://www.scworld.com/product-test/sw-labs-review-cycognito-platform) (not read in full)
