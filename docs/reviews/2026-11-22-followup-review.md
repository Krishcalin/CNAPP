# Follow-up review of the code merged after the 2026-11-22 review

Reviewed: `main` at `b50d6a6`, the range `f8c7154..b50d6a6`: the fixes for the 2026-11-22
review (`d7c3d95`, `57e727a`) and the features merged after it (live threat-intel feeds, the
CVE page, per-hop path proof, the NIST CSF map, the Pen Test Planner, SBOM documents, the
Findings page, the CloudRisk Score and the risk trend, and the console screens reworked in
the same range).

Five read-only reviewers, one surface each. Every finding was reproduced by running the
code (or is marked *read only*). The critical and high ones were run again, and their code
read, before anything was changed. Regression tests are in
`tests/test_review_2026_11_22_followup.py` and in the console's own test files.

Status: **fixed**, **partly fixed** or **open** (not changed; the reason is given).

48 findings: 1 critical, 7 high, 20 medium, 20 low (where a reviewer gave a range, the
lower severity). All 48 fixed: the last seven (PP-4, PP-7, CSF-6, PT-5, SB-4, RT-2, CR-2)
in a second pass, with sources where a fact was needed.

## Critical and high

| Id | Sev | Finding | Status |
|---|---|---|---|
| CR-1 | CRITICAL | A scan whose posture grade was withheld (it read almost nothing) scored CloudRisk 0, band A: `cloud_risk` never read `posture_coverage`. | fixed: such an account is listed as not scored, with the scan's own caveat, and is kept out of the estate figure. Withheld scans no longer feed the hygiene trend. |
| RF-1 | HIGH | I-1 was incomplete: another workspace's secret, or the hub's own, could still be named as a `credential_ref` in its ARN form, or with a trailing space. | fixed: only a plain secret name in the characters botocore's model allows is accepted; names are compared case-folded and without leading slashes. |
| RF-2 | HIGH | I-7 was incomplete: an admin on an issued password could still create admins, reset colleagues' passwords and disable users through the user-admin routes. | fixed: those routes refuse until the password is changed. |
| TF-1 | HIGH | An OpenCTI page of null nodes with `hasNextPage` made the pager loop for ever, and threat-intel refreshes stopped for good. | fixed: the pager stops on a page with no new node, a repeated cursor, or past its page budget, and says why. |
| PP-1 | HIGH | A hop no proof rule covers, or whose edge lists an unreadable layer, was graded "established"; the proof route also served Azure and Google Cloud scopes. | fixed: such a hop is "unverified", and the route refuses a non-AWS scope (400). |
| CSF-1 | HIGH | NOT EVALUATED rows counted as failing findings and could turn a CSF subcategory to Failing. | fixed: one rule (`findingsView.isFinding`) for the CSF map and the planner. |
| PT-1 | HIGH | The Pen Test Planner built plays from NOT EVALUATED and PASS rows. | fixed: same rule. |
| SB-1 | HIGH | Two versions of one package collapsed into one SBOM component, and the export said the fixed version was affected. | fixed: a further version is kept under its own key, with its own CVEs. |

## Medium

| Id | Finding | Status |
|---|---|---|
| TF-2 | A partial pull replaced the source's last good pull and the row read green. | fixed: the last full pull is kept and the row reads stale; a first, partial pull reads "partial". |
| TF-3 | One malformed MISP event or manifest entry failed the whole source. | fixed: it is counted as one failed event. |
| TF-4 | The CVE page named actors the source never tied to that CVE (an attribute's tag hoisted to the event; OpenCTI `related-to`). | fixed: attribute tags stay with their CVE; only `targets` and `exploits` relationships name an actor. |
| TF-5 | "Last refreshed just now" when every source had failed; a refresh already running was reported as done. | fixed |
| PP-2 | An API whose routes could not be read was shown as two proven hops. | fixed: "unverified". |
| PP-3 | The IRSA claim stated a trust check that did not happen. | fixed |
| CSF-2 | AWS could never show "Passing" in the CSF map. | fixed: the account compliance API names the passed controls (`passed_controls`); the stored payload is unchanged. |
| CSF-3 | One account's pass hid another's "not established". | fixed: a roll-up passes only when every part passed. |
| CSF-4 | "22 of 106 assessed" with no scan at all. | fixed: the header counts what has a verdict or a finding. |
| PT-2 | Two ATT&CK labels disagreed with `mitre/attack_map.json`, and "Detection Coverage" was listed as a tactic. | fixed: the two ids are dropped, the heading says so, and a test checks every id against the repo's ATT&CK data. |
| SB-2 | A component whose identity equalled another's bom-ref was dropped from the export. | fixed |
| FD-1 | In the organization view a finding linked to another account's path. | fixed: links are keyed by account. |
| FD-2 | "On none of the ranked attack paths" over a cut list. | fixed: "not known". |
| FD-3 | Path links dropped `?scope=`. | fixed |
| RT-1 | A withheld scan drew a fall to zero criticals in the risk trend. | fixed: left out, and said. |
| RF-3 | The secret-namespace test hardcoded the default prefix. | fixed: the configured and the writer's prefixes count, and connector secrets are refused. |
| RF-4 | A cut image layer left no trace, so a partial filesystem passed the gate. | fixed: counted as a dropped layer (fail closed). |
| SC-1, SC-2 | Toxic Risks ignored unscanned accounts and a cut cross-account list. | fixed |
| SC-3 | Cloud Assets showed another account's LOW finding in place of this one's CRITICAL. | fixed: every match, own account only. |

## Low

| Id | Finding | Status |
|---|---|---|
| TF-6 | A MISP feed and the OpenCTI platform with one name shared a slot. | fixed |
| TF-7 | Any auditor saw the hub's file path for the threat-intel pull. | fixed: superadmin only. |
| PP-4 | Data-store reads other than S3 have no proof rule, and a test says only the AI execution role lacks one. | fixed: a rule for identity-policy reads of every other store kind (a secret's own resource policy is read too), with a test per kind. |
| PP-5 | Re-check commands named no region. | fixed: from the ARN when it states one; otherwise the hop says where to run it. |
| PP-6 | An EKS access entry was said to give cluster-admin when its policy may be namespace-scoped. | fixed |
| PP-7 | A dual-stack ENI's IPv6 exposure overwrites its IPv4 one in the graph. | fixed in the scanner: one edge per interface; with two families `ports` is their union and `ports_by_family` keeps each. A one-family edge is unchanged (the goldens did not move). |
| CSF-5 | The CSF crosswalk's sourcing was overstated. | fixed (the comment). |
| CSF-6 | Two pieces of CSF text have no source. | fixed: the sentence is reworded, and the six function definitions are NIST's own, verbatim, from CSWP 29 section 2 (pp. 8-9, https://doi.org/10.6028/NIST.CSWP.29), cited beside them. Four had been paraphrased. |
| CSF-7 | Unscanned scopes were dropped without being named. | fixed |
| PT-3 | The planner names 19 tools; 11 appear nowhere else in the repo. | fixed (owner's decision: remove them). The planner lists only tools the repo names elsewhere; four plays now name none and say why. A test checks it. |
| PT-4 | The planner's tiles double-counted a finding under two plays. | fixed |
| PT-5 | No play matches a non-AWS scope. | fixed: the sections of the other clouds are mapped onto the plays worded for any cloud (object store, data store, workload vulnerability, Kubernetes, network, function, AI, detection); the identity plays, worded for AWS, are not. A play shows only the tools the repository sources for its findings' clouds (Prowler for Azure and Google Cloud, by the CIS benchmark docs). |
| SB-3 | The export cut a description without a marker. | fixed. The lower-casing of hashes is pinned as deliberate and is unchanged. |
| SB-4 | A CycloneDX 1.6 lifecycle given by name is dropped. | fixed, read from the 1.6 schema (cited in the code): a lifecycle is a pre-defined `phase` or a custom `{name, description}`; both are read, and an item the schema does not allow is counted. |
| FD-4 | Three headlines were cut at "e.g." / "i.e.". | fixed |
| RT-2 | The trend's latest scan per account ignores region. | fixed: the hub sends each trend row's region. An account whose latest scans each covered a different single region has no established total (a one-region scan also counts the global checks), so it is left out of the day and the graph says so. |
| CR-2 | The estate score is published from the scanned subset. | fixed: the band follows the posture grade's rule; under 90% of active accounts scored it is withheld and the number is served with the reason. `docs/RISK_MODEL.md` §6 says so. |
| RF-5 | K8S-TLS-06 exempted every `kube-*` namespace. | fixed |
| SC-4 | Toxic Risks links dropped `?scope=`. | fixed |
| SC-5 | A detector that sent no request count was stored as 1. | fixed: 0, shown as "not recorded". |

## Checked and found sound

Threat feeds: no tenant can name a feed, URL or credential; https-only fetches with a
per-call allowlist re-checked on redirect; the OpenCTI token is never returned; no URL
literal in engine code. Path proof: rules never borrowed across clouds; output is
deterministic. CSF: every subcategory id comes from `compliance/crosswalk.json`. Pen Test
Planner: nothing is executed. SBOM: snapshots are account-scoped; malformed input is a 400.
CloudRisk: workspace isolation holds. The 2026-11-22 fixes A-1, A-2, A-5, A-7, I-2, I-4, I-8,
I-9, B-1, B-2, B-3, K-1 (RBAC-02), K-6, K-9, K-10, K-11, K-12 and C-1 to C-21 held up.
