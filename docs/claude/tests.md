# Tests

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs.

## Tests

```bash
pip install -r requirements-dev.txt              # boto3 is required even offline; use a venv
python -m pytest tests/ -q -p no:randomly        # about 18,900 tests (174 skip, 1 xfail), no AWS credentials needed
python -m pytest tests/ -q -p no:randomly -n auto   # in parallel: about 21 minutes on 8 cores

python tests/test_suite_ratchet.py --update      # after ADDING test functions: raise the floors
python tests/test_aws_golden_parity.py --update  # after an INTENDED AWS output change only
```

Two `--update` commands are part of the workflow. Run each one only on purpose:
- **The suite ratchet.** `test_suite_ratchet` fails when a test module has no floor. It also fails
  when a floor is lower than the number of tests that now exist.
- **The golden harness.** `test_aws_golden_parity` fails when any AWS report byte changes. Never regenerate the
  goldens to make a refactor pass. A refactor that changes a golden has changed AWS behaviour.

Tests use `unittest.mock` to simulate boto3 responses. Whole-estate scans use `tests/_fake_aws.py`.

Guards that keep a check from looking tested while it cannot run (the MCP-06 lesson):
- `tests/test_aws_api_names.py`: every AWS call in the `aws_*` engine modules and every AWS
  response a test fakes uses botocore's names, and every `AWSLiveScanner` method that emits
  a finding is reachable from `run` or from production code. Non-AWS names that share an
  operation's name are listed with their reason.
- `tests/test_remediation_cli.py`: every `aws ...` command in remediation text and finding
  steps exists in the AWS CLI with those arguments, read from the CLI's own tables
  (`awscli`, a test-only dependency pinned to the release that requires our botocore).
  Quoted values are not read for flags; `logs tail` is listed as a CLI version 2 command.
- `tests/test_cloud_golden_parity.py`: byte-for-byte golden outputs for Azure, Google Cloud,
  Kubernetes, Oracle and Alibaba, from each cloud's exposed fake estate. Alibaba's holds no
  graph yet (`GRAPHLESS`, which fails once one appears). Fake ids use a stable hash,
  never Python's salted `hash()`. The Google Cloud estate is built and scanned with
  `time.time` frozen to `COLLECTED_AT`, because its fixtures date ages from the wall clock.
- `tests/test_azure_field_shapes.py`: every property the Azure checks read resolves against
  the Resource Manager specifications (`tests/azure_schemas/arm.json`, from
  `tests/_azure_arm_refresh.py`), the twin of `tests/test_gcp_field_shapes.py`.
  - It covers a Resource Graph record's `properties`, and every Resource Manager read's
    items, at that read's own api-version.
  - Every Microsoft Graph directory read's rows are covered too (`GRAPH_ROOTS`, Graph's own
    entities with navigation properties).
  - A static sweep checks the resource and Entra modules' literal keys.
  - `KNOWN_DIVERGENCES` holds each read the specification does not declare, with why.
- `tests/test_decisions.py`, D4 at the REST layer: no string in `providers/` or `hub/` names an
  inference path (Azure OpenAI, Vertex AI and Agent Engine, PAI-EAS, OCI Generative AI). Each
  path is taken from the vendor's own definition.
- `tests/test_provider_check_wiring.py`: every declared Azure, Google Cloud, Kubernetes,
  Oracle and Alibaba check is a dispatch-table key or under a named emitter, and every
  function in those modules is called by production code or listed as test-only with what
  production uses instead.
- `tests/test_alibaba.py`: the Alibaba Cloud first slice. The reads' RAM actions, both
  checks, every gap (refused, throttled, failed, partial, over the cap), each connection
  that must be refused before a client is built (the China site, a mainland region, the
  unsupported sign-ins, the wrong role, an ExternalId in clear or minted for another
  account), the session's AssumeRole and account check, the hub's scan, and that only
  `providers/ali_client.py` imports the SDK. Two client tests run only where the SDK is
  installed.
- `tests/test_aws_patch.py`: the patch compliance slice of the AWS scan. A refused,
  throttled, failed or capped read is a stated gap, an instance Systems Manager does
  not hold is UNMANAGED, and the hub serves the scanned payload unchanged.
Coverage includes:
- Data structures, risk scoring, compliance/remediation maps
- _add() method auto-population of severity/compliance
- IAM, S3, Lambda, EKS, DynamoDB, ElastiCache check logic
- API Gateway, ELB, EBS, Redshift, EFS, ACM check logic
- SageMaker, Cognito, API Gateway v2 (HTTP APIs) check logic
- IAM privilege-escalation engine (action-level path evaluation, policy parsing)
- Workflow outputs: SARIF structure, ASFF fields, --fail-on gating, baseline diff
- IAM privesc resource scoping (account-wide vs resource-scoped, service filtering)
- JSON report with new fields
- **Phase 5**: effective-permissions eval-order truth table + SCP/boundary scenarios;
  state lifecycle (coverage-gated resolve, MUTATED, REOPENED, idempotency), waiver
  suppression + expiry re-gating, MTTR/trend; CIEM dormancy/right-sizing/down-rank;
  end-to-end ceiling edge-pruning; and a regression test per adversarial-verify defect
- **Phase 7**: remediation-plan prioritization (reuses minimal_cut, first-cover
  headline), fix-key selection + codegen determinism, code-to-cloud TF/CFN parse +
  tiered matcher with false-match regressions (empty-type, non-distinctive tag,
  brace-in-string bleed, `${…}` truncation), Neptune loader fail-closed terminal
  detection, and the remediation wiring + default-path invariant
- **Phase 6**: dpkg/rpm/apk version-comparison matrices + OSV affected-range matching;
  inventory parsers + rpm-header struct decode; secrets FP/FN + exfil-safety; EBS
  plan/delta-zeroing/checksum/sparse-reassembly/provenance-cleanup; Postgres dialect
  (URL parse, qmark→pyformat, upsert, row-shim); Neptune CSV/openCypher + round-trip;
  the ATTACK-02-from-agentless pillar; and a regression per adversarial-verify defect
- **Finding detail** (`test_finding_detail.py`): 100%-coverage of actionable checks,
  well-formed risk/impact/≥3-steps, unescaped (no HTML entities), the `finding_catalog`
  dedup/severity-rank/count/distinct builder, light-theme HTML + CLI fallback, and the
  content-accuracy regressions (invalid-CLI-token denylist, backup-before-notebook-delete,
  distinct-vs-finding-count)
- **Workspace status** (`test_workspace_status.py`, review A-3): walks the route table.
  Every write refuses (423) in a suspended workspace and every route in an archived one,
  for a member, a platform administrator and one with no workspace selected. Also the
  scheduler's `held` list, a queued job that fails with the reason and stores nothing,
  and each delivery that sends nothing. A route that belongs to no workspace must be
  named in `PLATFORM_ROUTES`; a read-only POST in `cnapp_api.READ_ONLY_POSTS`.
- **Onboarding claims** (`test_onboarding_claims.py`, review A-6): pending until
  validated, two workspaces claiming one id, the take-over and what it clears, expiry and
  renewal, release, the cross-workspace 404s, and the v59 → v60 migration on SQLite with
  the Postgres twin checked statement by statement (a real Postgres when
  `CNAPP_TEST_POSTGRES_URL` is set). The `/claims` routes are in the `test_api_v2.py`
  walk.
