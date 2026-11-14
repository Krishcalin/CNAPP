"""Phase-4 Slice-2 · B5 — the Terraform scanner-role module stays byte-equivalent (in
effect) to the CloudFormation deploy/cnapp-scanner-role.yaml. Parses the CFN (authoritative)
and asserts the TF grants the SAME managed policies + inline extras + ExternalId trust, and
keeps every write/data action opt-in. Structural (no terraform binary needed)."""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

yaml = pytest.importorskip("yaml")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CFN = os.path.join(ROOT, "deploy", "cnapp-scanner-role.yaml")
TF_MAIN = os.path.join(ROOT, "deploy", "terraform", "scanner-role", "main.tf")
TF_VARS = os.path.join(ROOT, "deploy", "terraform", "scanner-role", "variables.tf")


class _CfnLoader(yaml.SafeLoader):
    pass


def _scalar(loader, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_CfnLoader.add_multi_constructor("!", lambda l, s, n: _scalar(l, n))


def _cfn_props():
    with open(CFN, encoding="utf-8") as f:
        return yaml.load(f, Loader=_CfnLoader)["Resources"]["CnappScannerRole"]["Properties"]


def _cfn_extras_actions():
    actions = []
    for pol in _cfn_props().get("Policies", []):
        for s in pol["PolicyDocument"]["Statement"]:
            act = s["Action"]
            actions += act if isinstance(act, list) else [act]
    return actions


def _cfn_policy_actions(policy_name):
    """One CFN inline policy's actions, by PolicyName."""
    for pol in _cfn_props().get("Policies", []):
        if pol["PolicyName"] == policy_name:
            out = []
            for s in pol["PolicyDocument"]["Statement"]:
                act = s["Action"]
                out += act if isinstance(act, list) else [act]
            return set(out)
    raise AssertionError(f"no CFN inline policy named {policy_name}")


#: CFN PolicyName -> the Terraform aws_iam_policy_document that must mirror it.
#: Two documents rather than one because an inline policy caps at 10,240 characters
#: and the full call surface renders past 9,300 in a single document.
_ALWAYS_ON_POLICIES = {
    "CnappScannerReadOnlyExtras": "extras",
    "CnappScannerServiceReads": "service_reads",
}


def _tf():
    return open(TF_MAIN, encoding="utf-8").read()


# ── parity: identity + trust ─────────────────────────────────────────────────
def test_tf_role_identity_matches_cfn():
    tf = _tf()
    props = _cfn_props()
    assert '"CnappScannerRole"' in tf
    assert f"max_session_duration = {props['MaxSessionDuration']}" in tf
    assert '"cnapp:managed"' in tf and '"true"' in tf


def test_tf_trust_is_hub_role_under_externalid():
    tf = _tf()
    assert "sts:AssumeRole" in tf
    assert "sts:ExternalId" in tf and "var.external_id" in tf
    assert "var.hub_role_arn" in tf                 # hub role, never account-root
    assert ":root" not in tf


# ── parity: managed policies (read-only, never ReadOnlyAccess) ────────────────
_TF_PARTITION = "arn:${data.aws_partition.current.partition}:"
_CFN_PARTITION = "arn:${AWS::Partition}:"


def test_tf_managed_policies_match_cfn():
    tf = _tf()
    mp = [str(m) for m in _cfn_props()["ManagedPolicyArns"]]
    # both name the SAME two AWS-managed policies, each in the deploying account's own
    # partition (P0.9: the same template serves commercial, GovCloud and China)
    assert mp == [_CFN_PARTITION + "iam::aws:policy/SecurityAudit",
                  _CFN_PARTITION + "iam::aws:policy/job-function/ViewOnlyAccess"]
    assert _TF_PARTITION + "iam::aws:policy/SecurityAudit" in tf
    assert _TF_PARTITION + "iam::aws:policy/job-function/ViewOnlyAccess" in tf
    assert "policy/ReadOnlyAccess" not in tf        # workload DATA reads — never


# ── parity: partition awareness (P0.9, GovCloud onboarding) ──────────────────
def _cfn_text_after_parameters():
    """The template minus its Parameters block, whose HubRoleArn Default is a
    placeholder the operator replaces (the onboarding link fills in the real one)."""
    text = open(CFN, encoding="utf-8").read()
    return text[text.index("\nResources:"):]


def test_no_literal_partition_in_either_template():
    """A literal commercial ARN deploys in GovCloud and then grants nothing: the managed
    policy attachment fails, or an opt-in Resource matches no GovCloud resource and the
    opt-in silently does nothing. Commented opt-in blocks count too: an operator
    uncomments them as written."""
    assert "arn:aws:" not in _cfn_text_after_parameters()
    assert "arn:aws:" not in _tf()
    assert 'data "aws_partition" "current"' in _tf()


def test_hub_role_pattern_accepts_exactly_the_three_served_partitions():
    params = yaml.load(open(CFN, encoding="utf-8"), Loader=_CfnLoader)["Parameters"]
    cfn_pat = re.compile(params["HubRoleArn"]["AllowedPattern"])
    tf_pat = re.compile(re.search(r'regex\("([^"]+)", var\.hub_role_arn\)',
                                  open(TF_VARS, encoding="utf-8").read()).group(1))
    for arn, ok in (("arn:aws:iam::123456789012:role/CnappHubRole", True),
                    ("arn:aws-us-gov:iam::123456789012:role/CnappHubRole", True),
                    ("arn:aws-cn:iam::123456789012:role/CnappHubRole", True),
                    ("arn:aws-iso:iam::123456789012:role/CnappHubRole", False),
                    ("arn:aws-us-gov:iam::1234:role/CnappHubRole", False)):
        assert bool(cfn_pat.match(arn)) is ok, arn
        assert bool(tf_pat.match(arn)) is ok, arn


def test_tf_refuses_a_hub_role_from_another_partition_at_plan_time():
    block = _tf_block("scanner")
    assert "precondition" in block
    assert 'startswith(var.hub_role_arn, "arn:${data.aws_partition.current.partition}:")' \
        in block


_ACTION_RE = re.compile(r'"([a-z][a-z0-9-]*:[A-Za-z0-9*]+)"')
#: A statement's Condition map. Its keys are quoted and shaped like actions
#: ("ec2:CreateAction"), so they are removed before actions are collected; one level of
#: nesting is all a Condition here ever has ({ Operator = { key = value } }).
_CONDITION_RE = re.compile(r"Condition\s*=\s*\{[^{}]*\{[^{}]*\}[^{}]*\}")


def _without_conditions(block):
    return _CONDITION_RE.sub("", block)


def _tf_always_on():
    return _tf().split("# ── OPT-IN")[0]


def _tf_block(resource_name):
    """The text of one `resource ... "<name>" { ... }` block (brace-balanced)."""
    tf = _tf()
    start = tf.index(f'"{resource_name}"')
    depth, i = 0, tf.index("{", start)
    for j in range(i, len(tf)):
        depth += tf[j] == "{"
        depth -= tf[j] == "}"
        if depth == 0:
            return tf[start:j + 1]
    return tf[start:]


# ── parity: each always-on inline policy matches its CFN twin EXACTLY ─────────
@pytest.mark.parametrize("policy_name,tf_doc", sorted(_ALWAYS_ON_POLICIES.items()))
def test_tf_always_on_policy_matches_cfn_exactly(policy_name, tf_doc):
    # scope to the named policy-document block, so the trust condition
    # (sts:ExternalId) + tag (cnapp:managed) aren't mistaken for actions; assert
    # set-equality so a dropped OR added action fails. Compared per POLICY rather
    # than as one pooled set: pooling would let an action move between the two
    # documents unnoticed, and which document an action lives in is what keeps each
    # under the 10,240-character inline limit.
    tf_actions = set(_ACTION_RE.findall(_tf_block(tf_doc)))
    cfn_actions = _cfn_policy_actions(policy_name)
    assert tf_actions == cfn_actions, (
        f"{policy_name} drift: TF-only={sorted(tf_actions - cfn_actions)}, "
        f"CFN-only={sorted(cfn_actions - tf_actions)}")


def test_every_cfn_always_on_policy_has_a_terraform_twin():
    """A new inline policy in the CFN with no TF mirror is a Terraform deployment
    that silently grants less than the CloudFormation one."""
    names = {p["PolicyName"] for p in _cfn_props().get("Policies", [])}
    assert names == set(_ALWAYS_ON_POLICIES), (
        f"CFN inline policies {sorted(names)} do not match the mirrored set "
        f"{sorted(_ALWAYS_ON_POLICIES)}")


# ── parity: the four opt-in policies match the CFN's (commented) opt-in blocks ─
# Canonical action sets — the single source of truth the TF resources AND the CFN comment
# blocks must both contain (the CFN keeps these commented-out, so they're compared as text).
_OPTIN = {
    # read-only key (pre-existing snapshots): the default side-scan mode; NO write actions.
    "sidescan_read": ["ebs:ListSnapshotBlocks", "ebs:ListChangedBlocks", "ebs:GetSnapshotBlock",
                      "ec2:DescribeSnapshots"],
    # create-mode superset: the read actions PLUS the snapshot-lifecycle writes.
    "sidescan": ["ebs:ListSnapshotBlocks", "ebs:ListChangedBlocks", "ebs:GetSnapshotBlock",
                 "ec2:DescribeSnapshots", "ec2:CreateSnapshot", "ec2:CreateTags",
                 "ec2:CopySnapshot", "ec2:ModifySnapshotAttribute", "ec2:DeleteSnapshot"],
    "flowlog_insights": ["logs:StartQuery", "logs:GetQueryResults", "logs:StopQuery"],
    "dspm_surfaces": ["kinesis:ListStreams", "kinesis:DescribeStreamSummary",
                      "kinesis:ListTagsForStream", "memorydb:DescribeClusters", "memorydb:ListTags",
                      "fsx:DescribeFileSystems", "timestream:ListDatabases",
                      "timestream:ListTables", "timestream:ListTagsForResource"],
    "cdr_forensics": ["cloudtrail:LookupEvents", "securityhub:GetFindings",
                      "guardduty:ListDetectors", "guardduty:GetDetector",
                      "guardduty:ListFindings", "guardduty:GetFindings"],
    "image_layer_pull": ["ecr:GetAuthorizationToken", "ecr:BatchGetImage",
                         "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
}


# CFN opt-in comment blocks are keyed by PolicyName; actions there are UNQUOTED YAML flow,
# so the CFN side is compared by block-scoped substring membership + a foreign-action guard
# (together == set-equality) rather than the quoted-action regex used on the TF side.
_CFN_POLICYNAME = {
    "sidescan_read": "CnappSideScanReadOnly",
    "sidescan": "CnappSideScanSnapshotOps",
    "flowlog_insights": "CnappFlowLogInsights",
    "dspm_surfaces": "CnappDspmSurfaces",
    "cdr_forensics": "CnappCdrForensicsRead",
    "image_layer_pull": "CnappImageLayerPull",
}


def _cfn_optin_block(policy_name):
    """The commented CFN block text for one opt-in PolicyName (bounded at the next
    PolicyName / the Outputs section) so checks are block-scoped, not whole-file."""
    text = open(CFN, encoding="utf-8").read()
    start = text.index(f"PolicyName: {policy_name}")
    rest = text[start + len(f"PolicyName: {policy_name}"):]
    ends = [i for i in (rest.find("PolicyName:"), rest.find("Outputs:")) if i >= 0]
    return rest[:min(ends)] if ends else rest


def test_tf_optin_blocks_match_cfn():
    # TF side: exact set-equality (quoted actions -> _ACTION_RE). CFN side: substring
    # membership (actions are UNQUOTED YAML flow, and explanatory prose between blocks
    # mentions other actions, so a per-block foreign-action guard is not reliable).
    cfn_text = open(CFN, encoding="utf-8").read()
    for res, actions in _OPTIN.items():
        block = _tf_block(res)                          # the count-gated TF resource
        tf_actions = set(_ACTION_RE.findall(_without_conditions(block)))
        assert tf_actions == set(actions), (
            f"opt-in {res} TF drift: TF-only={tf_actions - set(actions)}, "
            f"expected-only={set(actions) - tf_actions}")
        for a in actions:                              # …and the CFN comment carries the same actions
            assert a in cfn_text, f"opt-in {res}: CFN comment missing {a!r} (drift vs TF)"


def test_tf_sidescan_read_is_pure_read_no_writes():
    # the DEFAULT side-scan mode (pre-existing snapshots) must be provably write-free: the
    # read-only grant carries ONLY EBS-direct reads + DescribeSnapshots, never a snapshot write.
    block = _tf_block("sidescan_read")
    for write in ("CreateSnapshot", "CopySnapshot", "ModifySnapshotAttribute",
                  "DeleteSnapshot", "CreateTags"):
        assert write not in block, f"read-only side-scan grant must not include {write}"
    assert "CnappSideScanReadOnly" in block and "var.enable_sidescan_read" in _tf()
    # the CFN comment carries the same read-only PolicyName
    assert "CnappSideScanReadOnly" in open(CFN, encoding="utf-8").read()


def test_tf_image_layer_pull_is_repo_and_tag_scoped():
    # the byte-read grant MUST stay scoped to ECR repos AND gated on the cnapp:imagescan tag,
    # in BOTH the TF resource and the CFN comment — broadening the resource or dropping the tag
    # (a real least-privilege regression) now fails CI.
    for text, where, arn in ((_tf_block("image_layer_pull"), "TF", _TF_PARTITION),
                             (_cfn_optin_block("CnappImageLayerPull"), "CFN", _CFN_PARTITION)):
        assert arn + "ecr:*:*:repository/*" in text, f"{where}: layer-pull must be repo-scoped"
        assert "aws:ResourceTag/cnapp:imagescan" in text, f"{where}: layer-pull must be tag-scoped"


def test_tf_eks_access_entry_matches_cfn_intent():
    tf = _tf()
    assert "aws_eks_access_entry" in tf and "aws_eks_access_policy_association" in tf
    assert "AmazonEKSViewPolicy" in tf                  # the read-only cluster-view policy
    assert "var.enable_eks_kspm" in tf                  # gated
    # the CFN documents the same EKS view-policy onboarding
    assert "AmazonEKSViewPolicy" in open(CFN, encoding="utf-8").read()


# ── isolation: every write/data action is opt-in (count/for_each gated) ───────
def test_tf_default_role_has_no_write_or_data_actions():
    tf = _tf()
    # the always-on section (up to the first opt-in resource), with comment lines stripped
    # so an explanatory comment ("never grant s3:GetObject") isn't mistaken for a grant
    always_on = "\n".join(ln for ln in tf.split("# ── OPT-IN")[0].splitlines()
                          if not ln.lstrip().startswith("#"))
    for forbidden in ("CreateSnapshot", "DeleteSnapshot", "ModifySnapshotAttribute",
                      "CopySnapshot", "GetObject", "StartQuery", "LookupEvents",
                      "GetDownloadUrlForLayer", "BatchGetImage"):
        assert forbidden not in always_on, f"default TF role must not grant {forbidden}"
    # and each opt-in policy is guarded by a default-false toggle
    for res, var in (("sidescan_read", "enable_sidescan_read"),
                     ("sidescan", "enable_sidescan"),
                     ("flowlog_insights", "enable_flowlog_insights"),
                     ("dspm_surfaces", "enable_dspm_surfaces"),
                     ("cdr_forensics", "enable_cdr_forensics"),
                     ("image_layer_pull", "enable_image_layer_pull")):
        assert re.search(rf'resource "aws_iam_role_policy" "{res}"\s*{{\s*\n\s*count\s*=\s*var\.{var}',
                         tf), f"{res} must be count-gated by var.{var}"
    vars_src = open(TF_VARS, encoding="utf-8").read()
    for var in ("enable_sidescan_read", "enable_sidescan", "enable_flowlog_insights",
                "enable_dspm_surfaces", "enable_cdr_forensics", "enable_eks_kspm",
                "enable_image_layer_pull"):
        assert re.search(rf'variable "{var}"[\s\S]*?default\s*=\s*false', vars_src), \
            f"{var} must default to false"
