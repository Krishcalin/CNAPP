# Tests

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs.

## Tests

```bash
pip install -r requirements-dev.txt              # boto3 is required even offline; use a venv
python -m pytest tests/ -q -p no:randomly        # 12,500 tests (11 skip, 1 xfail), no AWS credentials needed

python tests/test_suite_ratchet.py --update      # after ADDING test functions: raise the floors
python tests/test_aws_golden_parity.py --update  # after an INTENDED AWS output change only
```

Two `--update` commands are part of the workflow. Run each one only on purpose:
- **The suite ratchet.** `test_suite_ratchet` fails when a test module has no floor. It also fails
  when a floor is lower than the number of tests that now exist.
- **The golden harness.** `test_aws_golden_parity` fails when any AWS report byte changes. Never regenerate the
  goldens to make a refactor pass. A refactor that changes a golden has changed AWS behaviour.

Tests use `unittest.mock` to simulate boto3 responses. Whole-estate scans use `tests/_fake_aws.py`.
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
