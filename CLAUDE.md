# CLAUDE.md -- MonitorCloud CNAPP

## What this is

MonitorCloud is a Cloud-Native Application Protection Platform. Its north star is
toxic-combination attack paths over one security graph.

- **Live scanner** (`engine/aws_live_scanner.py`): 606 severity-mapped checks across 103 sections.
- **Other providers**: Azure, Google Cloud and Kubernetes plugins under `providers/`.
- **Hub** (`hub/`): the hosted API, workspaces, connectors. **Console** (`frontend/`): React SPA.
- **IaC scanner** (`engine/aws_offline_scanner.py`): static Terraform and CloudFormation checks.

Layers: hub → providers → engine → store. No provider imports another (`tests/test_layering.py`).
The plan of record for multi-cloud work is `docs/MULTICLOUD_ROADMAP.md`.

## Rules for every change

1. **Read-only on the customer's cloud.** Only describe/get/list calls. A write is a decision
   recorded in `docs/DECISIONS.md` first (D11).
2. **Never a false clean.** A denied, throttled, failed or unread check is NOT EVALUATED, never
   PASS. WARN means the record does not state the fact. An unscanned scope is `scanned: false`,
   never an empty estate and never a score of 100.
3. **Never invent a fact.** Read the model (botocore, the vendored discovery documents), not
   memory. Cite no CIS number the mapping does not hold. FedRAMP High is not claimed.
4. **AWS is provider zero.** Do not port `aws_live_scanner.py`. Build neutral `engine/cnapp_*`
   modules beside it, and move AWS onto one only behind a differential test.
5. **`tests/test_aws_golden_parity.py` must stay green**, and so must
   `tests/test_cloud_golden_parity.py` for the other clouds. Run `--update` only for an
   intended output change, and say why in the commit. Never regenerate to make a refactor pass.
6. **`engine/aws_correlate.py` is byte-frozen.**
7. **Cloud SDKs are confined (D15).** A provider's SDK is imported only by
   `providers/<prefix>*.py`. No ambient credential chains. The `kubernetes` client is refused.
8. **Zero telemetry.** No URL literal in engine code. No test may reach the network.
9. **A new module needs a real caller in the same slice** (`tests/test_unreached_modules.py`).
10. **Scans go through the provider registry.** A scope with no plugin is never scanned as AWS.
11. **Never across workspaces.** A new `/connections` or `/scopes` route must pass the route
    walk in `tests/test_api_v2.py`.
12. **Sovereignty is per connection (D16).** Never assume the hub belongs to one partition.
13. **Generated files are regenerated, never hand-edited:** the `docs/CIS_*_BENCHMARK.md` files,
    `tests/call_surface_baseline.py`, NETWORK.md's multi-cloud block, the scope samples under
    `frontend/public/sample/`, and `engine/aws_finding_detail.py`.
14. **A new AWS read needs a grant in both** `deploy/cnapp-scanner-role.yaml` and
    `deploy/terraform/scanner-role/main.tf`, then `python scripts/gen_call_surface.py --update`.
15. **A new node kind goes in four places:** `cnapp_kinds`, `frontend/src/lib/nodes.ts`,
    `explorer.ts` and `tests/test_console_node_parity.KNOWN_KINDS`.
16. **Console:** a withheld figure shows its reason, never a dash. A cut list says so
    (`lib/cap.ts`). There is no Node on the host: use a `node:22-alpine` container over a copy
    of `frontend/`.
17. **Not engineering's to decide:** `docs/DECISIONS.md` D11–D13 and roadmap decisions #2, #3, #16.
18. The primary branch is `main`.
19. **A check that cannot run fails the build.** AWS calls and the tests' fake AWS responses
    use botocore's own names, and every scanner method that emits a finding is reached by a
    scan (`tests/test_aws_api_names.py`). Every declared Azure, Google Cloud, Kubernetes,
    Oracle and Alibaba check is dispatched or emitted by a named module, and every function
    in those modules is called by production code (`tests/test_provider_check_wiring.py`).

## Commands

```bash
python -m pytest tests/ -q -p no:randomly        # no cloud credentials needed
python -m pytest tests/ -q -p no:randomly -n auto   # the same, in parallel (pytest-xdist)
python tests/test_suite_ratchet.py --update      # after ADDING test functions
python tests/test_aws_golden_parity.py --update  # after an INTENDED AWS output change only
python tests/test_cloud_golden_parity.py --update # after an INTENDED Azure/GCP/K8s/Oracle/Alibaba output change only
python scripts/gen_scope_samples.py              # console samples for non-AWS scopes
python scripts/gen_network_endpoints.py --update # after changing engine/cnapp_endpoints.py
npm ci && npm test && npm run lint && npm run build   # console, inside node:22-alpine
```

## Published figures

`tests/test_published_figures.py` reads these lines. Keep them true.

- **103 sections**: ORGANIZATIONS, IAM, S3, VPC, LOGGING, CLOUDWATCH, KMS, EC2, AMI, ECR, BACKUP, RDS, GLACIER, SNS, SQS, CLOUDFRONT, ROUTE53, BEDROCK, BEDROCK_AGENTS, AGENTCORE, LAMBDA, EKS, ECS, SECRETS, WAF, ELASTICACHE, OPENSEARCH, DYNAMODB, STEPFUNCTIONS, APIGATEWAY, ELB, EBS, REDSHIFT, EFS, ACM, SAGEMAKER, COGNITO, APIGATEWAYV2, IAMPRIVESC, EXPOSURE, COGNITO_IDENTITY, SIDESCAN, WINVULN, AMAZONLINUX, VULN, THREAT, DATA, DATA_MOVEMENT, AI_THREAT, AI_LOGGING, SHADOW_AI, VECTORSTORE, IOT, EMR, CODEBUILD, DOCDB, NEPTUNE, MEMORYDB, TIMESTREAM, IMAGEBUILDER, TRANSFER, NETWORKFIREWALL, LIGHTSAIL, PRIVATECA, QUICKSIGHT, IDENTITYCENTER, GLUE, S3TABLES, VPCLATTICE, CODEARTIFACT, DIRECTORYSERVICE, PROMETHEUS, XRAY, LAKEFORMATION, WORKSPACESWEB, STORAGEGATEWAY, PAYMENTCRYPTO, MANAGEDBLOCKCHAIN, WORKMAIL, SITEWISE, IOTMANAGEDINT, MAILMANAGER, CODEGURUPROFILER, VERIFIEDPERMISSIONS, CLOUDHSM, CLOUDWAN, MANAGEDGRAFANA, AURORADSQL, FLEETWISE, CLOUDFORMATION, FIREWALLMANAGER, ECRPUBLIC, MULTIPARTYAPPROVAL, WICKR, MEDIAPACKAGE, APPRUNNER, BATCH, BEANSTALK, DRS, WORKSPACES, APPSTREAM, NHI, CORRELATE
- **Three lockstep maps** (a check_id lands in all three when actionable): `CHECK_SEVERITY` (606 entries), `COMPLIANCE_MAP` (606), `REMEDIATION_MAP` (606). All three maps now hold the same 606 keys, so every check carries a compliance mapping, a one-line remediation and a full `aws_finding_detail.FINDING_DETAIL` write-up. "Actionable" is NOT the same as "proven to fail": `docs/CHECK_FIRING.md` records that the suite drives 548 of them to a FAIL, 58 are advisory by design (they report only WARN/INFO/PASS; `scripts/check_firing.py` declares each with its reason), 0 others never fail, and 0 are never observed at all — measured by recording `_add` across a real run, because it cannot be read off the source. COMPLIANCE_MAP NIST values stay inside a FROZEN 42-control universe (`compliance/crosswalk.json`), asserted by `tests/test_compliance_crosswalk.py`

## Read before you work on...

| Area | File |
|---|---|
| Where a module lives and what it does | `docs/claude/repository-map.md` |
| The AWS live scanner, its checks, CIS benchmarks, CLI | `docs/claude/aws-live-scanner.md` |
| The IaC scanner | `docs/claude/iac-scanner.md` |
| The hub, connectors, scheduling, the console, the Overview dashboard, registries, the AI dashboard | `docs/claude/hub-and-console.md` |
| Scores, KRAs, scorecards, the guardrail gate | `docs/claude/governance.md` |
| Shared engines, scopes, platform, compliance crosswalk | `docs/claude/multicloud-foundation.md` |
| Azure (how to add a check, paths, CIS, onboarding) | `docs/claude/multicloud-azure.md` |
| Google Cloud (how to add a check, graph, reads, onboarding) | `docs/claude/multicloud-gcp.md` |
| Kubernetes (connector, checks, KIEM, adapters, running-image CVEs on paths) | `docs/claude/multicloud-kubernetes.md` |
| The cross-cloud stitcher and its console screen | `docs/claude/multicloud-crosscloud.md` |
| Oracle Cloud (first slice: Identity reads, two checks, the API-key client) | `docs/claude/multicloud-oracle.md` |
| Alibaba Cloud (first slice: RAM user reads, two checks, the assumed-role client, `ali_*` modules) | `docs/claude/multicloud-alibaba.md` |
| What the test suite covers | `docs/claude/tests.md` |
