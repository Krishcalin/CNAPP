"""The scripted estates the golden AWS parity harness scans (tests/test_aws_golden_parity.py).

Responses are in botocore's own shapes (``{(service, OperationName): response}``), so the
scanner sees what boto3 would hand it. Every operation not scripted here answers with the
model's empty output (tests/_fake_aws.py).

  * ``empty``   — an account with nothing in it: every "no such resource" path, which
                  is most of the 591 checks' INFO/PASS branches.
  * ``exposed`` — a small account with the canonical toxic combination: an internet-
                  reachable instance (public IP + 0.0.0.0/0:22 + IGW route + allow-all
                  NACL) whose instance-profile role can iam:AttachRolePolicy (→ admin),
                  an admin user with an old access key and no MFA, and a public bucket.
                  It drives the graph, EXPOSURE, ATTACK-01 and CORRELATE.
  * ``patched`` — five instances for the patch compliance slice (engine/aws_patch): a
                  compliant one, a Linux and a Windows one with missing patches, a
                  managed node with no patch state, and one Systems Manager does not hold.

Change these and the golden outputs change with them — regenerate deliberately with
``python tests/test_aws_golden_parity.py --update`` and say why in the commit.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from _fake_aws import ClientErrorSpec

ACCT = "123456789012"
#: The frozen "now" every golden scan runs at. Dates below are fixed relative to it, so an
#: age-based message ("key is 380 days old") reads the same on every day the suite runs.
NOW = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)


def _dt(y, m, d):
    return datetime(y, m, d, tzinfo=timezone.utc)


_IDENTITY = {("sts", "GetCallerIdentity"): {
    "Account": ACCT, "Arn": f"arn:aws:iam::{ACCT}:user/golden", "UserId": "AIDAGOLDEN"}}

_ADMIN_DOC = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
_ESCALATE_DOC = {"Version": "2012-10-17",
                 "Statement": [{"Effect": "Allow", "Action": "iam:AttachRolePolicy",
                                "Resource": "*"}]}
_EC2_TRUST = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                             "Action": "sts:AssumeRole"}]}
_PROFILE_ARN = f"arn:aws:iam::{ACCT}:instance-profile/app"

_ALICE = {"Path": "/", "UserName": "alice", "UserId": "AIDAALICE",
          "Arn": f"arn:aws:iam::{ACCT}:user/alice", "CreateDate": _dt(2024, 1, 1)}
_APP_ROLE = {
    "Path": "/", "RoleName": "app-role", "RoleId": "AROAAPPROLE",
    "Arn": f"arn:aws:iam::{ACCT}:role/app-role", "CreateDate": _dt(2024, 1, 1),
    "AssumeRolePolicyDocument": _EC2_TRUST,
    "InstanceProfileList": [{"Path": "/", "InstanceProfileName": "app",
                             "InstanceProfileId": "AIPAAPP", "Arn": _PROFILE_ARN,
                             "CreateDate": _dt(2024, 1, 1), "Roles": []}],
    "RolePolicyList": [{"PolicyName": "escalate", "PolicyDocument": _ESCALATE_DOC}],
    "AttachedManagedPolicies": [], "Tags": [], "RoleLastUsed": {}}

_SSH_OPEN = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [],
             "UserIdGroupPairs": [], "PrefixListIds": []}
_ALL_OUT = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [],
            "UserIdGroupPairs": [], "PrefixListIds": []}


def _nacl_entry(rule, action, egress):
    return {"RuleNumber": rule, "Protocol": "-1", "RuleAction": action, "Egress": egress,
            "CidrBlock": "0.0.0.0/0"}


_EXPOSED = {
    # ── IAM ──
    ("iam", "GetAccountAuthorizationDetails"): {
        "UserDetailList": [dict(_ALICE, UserPolicyList=[
            {"PolicyName": "admin-inline", "PolicyDocument": _ADMIN_DOC}],
            GroupList=[], AttachedManagedPolicies=[], Tags=[])],
        "GroupDetailList": [], "RoleDetailList": [_APP_ROLE], "Policies": [],
        "IsTruncated": False},
    ("iam", "ListUsers"): {"Users": [_ALICE], "IsTruncated": False},
    ("iam", "ListRoles"): {"Roles": [{k: v for k, v in _APP_ROLE.items()
                                      if k not in ("InstanceProfileList", "RolePolicyList",
                                                   "AttachedManagedPolicies")}],
                           "IsTruncated": False},
    ("iam", "ListAccessKeys"): {"AccessKeyMetadata": [
        {"UserName": "alice", "AccessKeyId": "AKIAGOLDEN0000000001", "Status": "Active",
         "CreateDate": _dt(2024, 12, 31)}], "IsTruncated": False},
    ("iam", "GetAccountPasswordPolicy"): ClientErrorSpec("NoSuchEntity"),
    # ── network: one public subnet, IGW default route, default allow-all NACL ──
    ("ec2", "DescribeRegions"): {"Regions": [{"RegionName": "us-east-1",
                                              "Endpoint": "ec2.us-east-1.amazonaws.com",
                                              "OptInStatus": "opt-in-not-required"}]},
    ("ec2", "DescribeVpcs"): {"Vpcs": [{"VpcId": "vpc-1", "IsDefault": False,
                                        "CidrBlock": "10.0.0.0/16", "State": "available"}]},
    ("ec2", "DescribeSubnets"): {"Subnets": [{"SubnetId": "subnet-1", "VpcId": "vpc-1",
                                              "CidrBlock": "10.0.1.0/24",
                                              "AvailabilityZone": "us-east-1a",
                                              "MapPublicIpOnLaunch": True}]},
    ("ec2", "DescribeInternetGateways"): {"InternetGateways": [
        {"InternetGatewayId": "igw-1", "Attachments": [{"VpcId": "vpc-1",
                                                        "State": "available"}]}]},
    ("ec2", "DescribeRouteTables"): {"RouteTables": [{
        "RouteTableId": "rtb-1", "VpcId": "vpc-1",
        "Associations": [{"Main": True, "RouteTableId": "rtb-1",
                          "AssociationState": {"State": "associated"}}],
        "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local",
                    "State": "active"},
                   {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1",
                    "State": "active"}]}]},
    ("ec2", "DescribeNetworkAcls"): {"NetworkAcls": [{
        "NetworkAclId": "acl-1", "VpcId": "vpc-1", "IsDefault": True,
        "Associations": [{"SubnetId": "subnet-1", "NetworkAclId": "acl-1"}],
        "Entries": [_nacl_entry(100, "allow", False), _nacl_entry(100, "allow", True),
                    _nacl_entry(32767, "deny", False), _nacl_entry(32767, "deny", True)]}]},
    ("ec2", "DescribeSecurityGroups"): {"SecurityGroups": [{
        "GroupId": "sg-open", "GroupName": "open-ssh", "VpcId": "vpc-1", "OwnerId": ACCT,
        "Description": "ssh from anywhere", "IpPermissions": [_SSH_OPEN],
        "IpPermissionsEgress": [_ALL_OUT]}]},
    ("ec2", "DescribeNetworkInterfaces"): {"NetworkInterfaces": [{
        "NetworkInterfaceId": "eni-1", "SubnetId": "subnet-1", "VpcId": "vpc-1",
        "InterfaceType": "interface", "PrivateIpAddress": "10.0.1.10",
        "Association": {"PublicIp": "52.0.0.1", "IpOwnerId": "amazon"},
        "Ipv6Addresses": [], "Groups": [{"GroupId": "sg-open", "GroupName": "open-ssh"}],
        "Attachment": {"InstanceId": "i-1", "Status": "attached"}, "Status": "in-use"}]},
    ("ec2", "DescribeInstances"): {"Reservations": [{"Instances": [{
        "InstanceId": "i-1", "VpcId": "vpc-1", "SubnetId": "subnet-1", "ImageId": "ami-1",
        "State": {"Name": "running"}, "PublicIpAddress": "52.0.0.1",
        "PrivateIpAddress": "10.0.1.10", "LaunchTime": _dt(2025, 6, 1),
        "IamInstanceProfile": {"Arn": _PROFILE_ARN, "Id": "AIPAAPP"},
        "MetadataOptions": {"HttpTokens": "optional", "HttpEndpoint": "enabled",
                            "HttpPutResponseHopLimit": 1},
        "NetworkInterfaces": [{"NetworkInterfaceId": "eni-1"}],
        "SecurityGroups": [{"GroupId": "sg-open", "GroupName": "open-ssh"}],
        "Tags": [{"Key": "Name", "Value": "web"}]}]}]},
    # ── S3: one public bucket, no block-public-access, no default encryption ──
    ("s3", "ListBuckets"): {"Buckets": [{"Name": "golden-public-data",
                                         "CreationDate": _dt(2024, 3, 1)}],
                            "Owner": {"ID": "golden-owner"}},
    ("s3", "GetBucketLocation"): {"LocationConstraint": None},
    ("s3", "GetPublicAccessBlock"): ClientErrorSpec("NoSuchPublicAccessBlockConfiguration"),
    ("s3control", "GetPublicAccessBlock"): ClientErrorSpec(
        "NoSuchPublicAccessBlockConfiguration"),
    ("s3", "GetBucketPolicyStatus"): {"PolicyStatus": {"IsPublic": True}},
    ("s3", "GetBucketPolicy"): {"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::golden-public-data/*"}]})},
    ("s3", "GetBucketEncryption"): ClientErrorSpec(
        "ServerSideEncryptionConfigurationNotFoundError"),
}

# ── patched: four instances, to drive the patch compliance slice (engine/aws_patch) ──
# One compliant, one Linux and one Windows instance with missing patches of different
# severities, one running instance Systems Manager does not hold, and one managed node
# that has never reported a patch state. Nothing here is internet-facing.
def _patch_instance(iid, name, env, **extra):
    return {"InstanceId": iid, "ImageId": "ami-1", "State": {"Name": "running"},
            "PrivateIpAddress": "10.0.1.20", "LaunchTime": _dt(2025, 6, 1),
            "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled",
                                "HttpPutResponseHopLimit": 1},
            "PlatformDetails": "Linux/UNIX",
            "Tags": [{"Key": "Name", "Value": name}, {"Key": "Environment", "Value": env}],
            **extra}


def _ssm_node(iid, platform_type, platform_name, version, ping="Online"):
    return {"InstanceId": iid, "PingStatus": ping, "ResourceType": "EC2Instance",
            "PlatformType": platform_type, "PlatformName": platform_name,
            "PlatformVersion": version, "ComputerName": f"{iid}.internal",
            "LastPingDateTime": _dt(2026, 1, 15)}


def _patch_state(iid, group, *, missing=0, failed=0, pending=0, critical=0, security=0):
    return {"InstanceId": iid, "PatchGroup": group,
            "BaselineId": "pb-0123456789abcdef0", "Operation": "Scan",
            "OperationStartTime": _dt(2026, 1, 14), "OperationEndTime": _dt(2026, 1, 14),
            "InstalledCount": 40, "MissingCount": missing, "FailedCount": failed,
            "InstalledPendingRebootCount": pending,
            "CriticalNonCompliantCount": critical, "SecurityNonCompliantCount": security,
            "OtherNonCompliantCount": 0}


def _patch_row(kb, title, classification, severity, state, cves=""):
    return {"Title": title, "KBId": kb, "Classification": classification,
            "Severity": severity, "State": state, "CVEIds": cves,
            "InstalledTime": _dt(2025, 12, 1) if state.startswith("INSTALLED")
            else _dt(1970, 1, 1)}


_PATCH_STATES = {
    "i-0a000001": _patch_state("i-0a000001", "al2-prod"),
    "i-0a000002": _patch_state("i-0a000002", "al2-prod", missing=3, failed=1, pending=1,
                               critical=1, security=2),
    "i-0a000003": _patch_state("i-0a000003", "win-dev", missing=2, critical=1, security=1),
}
_PATCH_ROWS = {
    "i-0a000002": [
        _patch_row("kernel.x86_64", "kernel.x86_64:0:5.10.230-223.885.amzn2", "Security",
                   "Critical", "MISSING", "CVE-2025-0001,CVE-2025-0002"),
        _patch_row("openssl.x86_64", "openssl.x86_64:1:1.0.2k-24.amzn2.0.14", "Security",
                   "Important", "MISSING", "CVE-2025-0003"),
        _patch_row("curl.x86_64", "curl.x86_64:0:8.3.0-1.amzn2.0.8", "Security",
                   "Medium", "FAILED"),
        _patch_row("tzdata.noarch", "tzdata.noarch:0:2025b-1.amzn2", "Bugfix",
                   "Unspecified", "MISSING"),
        _patch_row("bash.x86_64", "bash.x86_64:0:4.2.46-34.amzn2", "Bugfix",
                   "Low", "INSTALLED"),
    ],
    "i-0a000003": [
        _patch_row("KB5050001", "2026-01 Cumulative Update for Windows Server 2022",
                   "SecurityUpdates", "Critical", "MISSING", "CVE-2026-0010"),
        _patch_row("KB5050002", "2026-01 Servicing Stack Update", "Updates", "Low",
                   "MISSING"),
        _patch_row("KB5040001", "2025-12 Cumulative Update for Windows Server 2022",
                   "SecurityUpdates", "Critical", "INSTALLED", "CVE-2025-0020"),
    ],
}

_PATCHED = {
    ("iam", "GetAccountPasswordPolicy"): ClientErrorSpec("NoSuchEntity"),
    ("ec2", "DescribeInstances"): {"Reservations": [{"Instances": [
        _patch_instance("i-0a000001", "cache-01", "Production"),
        _patch_instance("i-0a000002", "web-01", "Production"),
        _patch_instance("i-0a000003", "build-win", "Development", Platform="Windows",
                        PlatformDetails="Windows"),
        _patch_instance("i-0a000004", "scratch-01", "Sandbox"),
        _patch_instance("i-0a000005", "batch-01", "Staging"),
    ]}]},
    ("ssm", "DescribeInstanceInformation"): {"InstanceInformationList": [
        _ssm_node("i-0a000001", "Linux", "Amazon Linux", "2"),
        _ssm_node("i-0a000002", "Linux", "Amazon Linux", "2"),
        _ssm_node("i-0a000003", "Windows", "Microsoft Windows Server 2022 Datacenter",
                  "10.0.20348"),
        _ssm_node("i-0a000005", "Linux", "Ubuntu", "22.04"),
    ]},
    ("ssm", "DescribeInstancePatchStates"): lambda region, InstanceIds=(), **_kw: {
        "InstancePatchStates": [_PATCH_STATES[i] for i in InstanceIds if i in _PATCH_STATES]},
    ("ssm", "DescribeInstancePatches"): lambda region, InstanceId="", **_kw: {
        "Patches": list(_PATCH_ROWS.get(InstanceId, []))},
}

ESTATES = {
    # An empty account has no password policy, which AWS answers with NoSuchEntity. The
    # model's empty output (no PasswordPolicy key) is an answer AWS never gives, and the
    # IAM section crashed on it here, which left an unregistered "IAM" FAIL in every
    # recording of the suite (docs/CHECK_FIRING.md).
    "empty": {**_IDENTITY,
              ("iam", "GetAccountPasswordPolicy"): ClientErrorSpec("NoSuchEntity")},
    "exposed": {**_IDENTITY, **_EXPOSED},
    "patched": {**_IDENTITY, **_PATCHED},
}
