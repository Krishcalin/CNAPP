#!/usr/bin/env python3
"""aws_partition.py — which AWS partition an account, a region or an ARN lives in, and what
that decides (P0.9 of docs/ACCUKNOX_PARITY_PLAN.md: GovCloud onboarding).

WHY THIS IS A MODULE. An AWS partition is a hard sovereignty boundary, not a region list:
an IAM principal in ``aws`` cannot assume a role in ``aws-us-gov``, a GovCloud account's ARNs
read ``arn:aws-us-gov:``, its console is a different host, and its STS answers only on its
own regional endpoints. The hub used to write ``arn:aws:`` and ``console.aws.amazon.com``
wherever it needed one, so a GovCloud account could be "onboarded" into a role ARN that
cannot exist and a Launch-Stack link that opens the commercial console.

D16 (docs/DECISIONS.md) is the rule this serves: ONE hub serves commercial, US Gov and
China tenants, and sovereignty is per CONNECTION. So nothing here says which partition the
hub is in. Every answer is derived from the account's own region or ARN, and
``sovereign()`` ties each partition to the neutral sovereign boundary
``engine/cnapp_endpoints.PARTITIONS`` already names for the other clouds.

WHAT IS NOT SUPPORTED, AND SAYS SO. The isolated partitions (``aws-iso*``) and the AWS
European Sovereign Cloud (``aws-eusc``) are air-gapped or legally separate from any hub
that can also reach the commercial partition; a hub that serves them has to run inside
them. ``partition_for_region`` raises ``UnsupportedPartition`` for their regions rather
than guess ``aws``, because guessing is exactly the defect this module exists to remove.

Hosts are bare (no scheme): nothing here connects to anything, and the zero-telemetry guard
reads a URL literal in shipped code as an egress host.

Pure: stdlib only, no I/O, no boto3.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Tuple

from engine import cnapp_endpoints

__all__ = [
    "AwsPartition", "PARTITIONS", "COMMERCIAL", "GOVCLOUD", "CHINA",
    "UnsupportedPartition", "partition_for_region", "partition_of_arn", "get",
    "role_arn", "sts_host", "sts_endpoint", "home_region", "sovereign",
    "WAF_CLOUDFRONT", "GLOBAL_HOME", "NOT_OFFERED", "UNCERTAIN", "ServiceNotOffered",
    "client_region", "offered", "uncertain",
]

COMMERCIAL, GOVCLOUD, CHINA = "aws", "aws-us-gov", "aws-cn"


class UnsupportedPartition(ValueError):
    """A region or ARN in a partition this hub does not serve (or cannot recognise)."""


@dataclass(frozen=True)
class AwsPartition:
    id: str                       # the ARN partition: arn:<id>:...
    sovereign: str                # cnapp_endpoints.PARTITIONS name
    console_host: str             # the AWS Management Console for this partition
    dns_suffix: str               # what regional service hosts end in
    default_region: str           # where a call goes when the account names none
    regions: Tuple[str, ...]      # () = every region no other partition claims

    def __post_init__(self):
        if self.sovereign not in cnapp_endpoints.PARTITIONS:
            raise ValueError(f"{self.id}: unknown sovereign partition {self.sovereign!r}")


#: The three partitions this hub serves. Region lists for the two sovereign partitions are
#: complete as of 2026-11 (AWS GovCloud (US): us-gov-west-1, us-gov-east-1; China:
#: cn-north-1 Beijing, cn-northwest-1 Ningxia).
PARTITIONS: Dict[str, AwsPartition] = {
    COMMERCIAL: AwsPartition(COMMERCIAL, "commercial", "console.aws.amazon.com",
                             "amazonaws.com", "us-east-1", ()),
    GOVCLOUD: AwsPartition(GOVCLOUD, "us-gov", "console.amazonaws-us-gov.com",
                           "amazonaws.com", "us-gov-west-1",
                           ("us-gov-west-1", "us-gov-east-1")),
    CHINA: AwsPartition(CHINA, "china", "console.amazonaws.cn",
                        "amazonaws.com.cn", "cn-north-1", ("cn-north-1", "cn-northwest-1")),
}

#: Region prefixes of partitions a connected hub cannot serve.
_UNSERVED = (("us-iso", "the AWS isolated (ISO) partitions"),
             ("eu-isoe", "the AWS isolated (ISO-E) partition"),
             ("eusc-", "the AWS European Sovereign Cloud"))
_REGION = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
_ARN = re.compile(r"^arn:([a-z0-9-]+):")


def get(partition: str) -> AwsPartition:
    try:
        return PARTITIONS[partition]
    except KeyError:
        raise UnsupportedPartition(f"AWS partition {partition!r} is not served by this hub; "
                                   f"supported: {sorted(PARTITIONS)}") from None


def partition_for_region(region: str) -> str:
    """The ARN partition ``region`` belongs to. Raises for a malformed region or one in a
    partition this hub does not serve, rather than defaulting to commercial."""
    r = str(region or "").strip()
    for prefix, what in _UNSERVED:
        if r.startswith(prefix):
            raise UnsupportedPartition(
                f"{r} is in {what}, which a hub outside it cannot reach; run a hub inside it")
    if not _REGION.match(r):
        raise UnsupportedPartition(f"{r!r} is not an AWS region name")
    for p in PARTITIONS.values():
        if r in p.regions:
            return p.id
    if r.startswith(("us-gov-", "cn-")):
        # a sovereign-looking region the table does not list: refuse rather than let it
        # fall through to commercial, which would be the wrong partition for certain
        raise UnsupportedPartition(f"{r} is not a known {'GovCloud' if r.startswith('us-gov-') else 'China'} region")
    return COMMERCIAL


def partition_of_arn(arn: str) -> str:
    """The partition an ARN names. Raises for anything that is not an ARN of a served
    partition."""
    m = _ARN.match(str(arn or ""))
    if not m:
        raise UnsupportedPartition(f"not an ARN: {str(arn)[:60]!r}")
    return get(m.group(1)).id


def role_arn(account_id: str, role_name: str, partition: str = COMMERCIAL) -> str:
    """``arn:<partition>:iam::<account>:role/<name>`` — IAM is global within a partition."""
    return f"arn:{get(partition).id}:iam::{account_id}:role/{role_name}"


def sts_host(region: str) -> str:
    """The REGIONAL STS host for ``region``. GovCloud and China have no global STS
    endpoint, and a sovereign call must never be resolved onto a commercial host."""
    p = get(partition_for_region(region))
    return f"sts.{region}.{p.dns_suffix}"


def sts_endpoint(region: str) -> str:
    """``sts_host`` as the endpoint URL botocore takes."""
    return "https://" + sts_host(region)


def home_region(partition: str, regions: Optional[Iterable[str]] = None) -> str:
    """The first of ``regions`` (an account's enabled regions) that lies in ``partition``,
    else the partition's default. Never a region of another partition."""
    p = get(partition)
    for r in regions or ():
        try:
            if partition_for_region(r) == p.id:
                return r
        except UnsupportedPartition:
            continue
    return p.default_region


def sovereign(partition: str) -> str:
    """The neutral sovereign boundary (``cnapp_endpoints.PARTITIONS``) of an AWS partition."""
    return get(partition).sovereign


# ── P0.9c: global services, per partition ─────────────────────────────────────────────
# A GLOBAL AWS service has one control plane per partition, and the scanner used to pin
# every such client to us-east-1. us-east-1 is in the commercial partition: from GovCloud
# or China those reads went to a commercial endpoint with sovereign credentials and were
# refused, and the refusal surfaced as "not a member of an AWS Organization", "the
# support role is ABSENT" or a silent empty Route 53. The tables below say where each
# global control plane answers in each partition, and which services a partition does not
# offer at all, so the scan builds its client in the right place or says it cannot.
#
# WHERE THE NUMBERS COME FROM. The pinned botocore (requirements*.txt) ships the data:
# ``botocore/data/endpoints.json``, ``partitions[<p>].services[<endpointPrefix>]``. A
# global service names a ``partitionEndpoint`` whose ``credentialScope.region`` is the
# region it signs in; that region is the value here. A service absent from a partition's
# block there is not offered by it. tests/test_govcloud_scan.py re-derives every row from
# the installed botocore, so a botocore upgrade that moves one fails the build instead of
# moving the scan. Each row was also checked against AWS documentation; where the two
# disagree the row is in ``UNCERTAIN`` and the scan ATTEMPTS the call inside the partition
# (failing closed: a refusal is a stated gap, never a skipped check reported clean).

#: Not a service: WAFv2 with ``Scope=CLOUDFRONT``. Its web ACLs are read from the region
#: CloudFront's control plane lives in, and a partition without CloudFront has none.
WAF_CLOUDFRONT = "wafv2:CLOUDFRONT"

#: service -> partition -> the region its client is built in. None: not offered (the
#: reason is in NOT_OFFERED). A partition missing from a row (the air-gapped ones this hub
#: does not serve) is answered with the scan's own region, where the SDK resolves that
#: partition's own global endpoint — never a commercial one.
GLOBAL_HOME: Dict[str, Dict[str, Optional[str]]] = {
    #                 commercial               GovCloud                 China
    "account":       {COMMERCIAL: "us-east-1", GOVCLOUD: None,
                      CHINA: "cn-northwest-1"},
    "cloudfront":    {COMMERCIAL: "us-east-1", GOVCLOUD: None,
                      CHINA: "cn-northwest-1"},
    "iam":           {COMMERCIAL: "us-east-1", GOVCLOUD: "us-gov-west-1",
                      CHINA: "cn-north-1"},
    "organizations": {COMMERCIAL: "us-east-1", GOVCLOUD: "us-gov-west-1",
                      CHINA: "cn-northwest-1"},
    "route53":       {COMMERCIAL: "us-east-1", GOVCLOUD: "us-gov-west-1",
                      CHINA: "cn-northwest-1"},
    "route53domains": {COMMERCIAL: "us-east-1", GOVCLOUD: None, CHINA: None},
    WAF_CLOUDFRONT:  {COMMERCIAL: "us-east-1", GOVCLOUD: None,
                      CHINA: "cn-northwest-1"},
}

#: (service, partition) -> why the partition does not offer it. Every None in GLOBAL_HOME
#: has a row here, and so does a REGIONAL service a partition lacks entirely (ECR Public),
#: whose client the scan would otherwise build in its own region against a host that
#: does not exist and whose section would then say nothing at all.
NOT_OFFERED: Dict[Tuple[str, str], str] = {
    ("account", GOVCLOUD):
        "botocore lists no Account Management endpoint in aws-us-gov, and the AWS GovCloud "
        "(US) User Guide documents the service nowhere",
    ("cloudfront", GOVCLOUD):
        "CloudFront is not available in AWS GovCloud (US); a distribution in front of a "
        "GovCloud origin is created in a standard (commercial) account, which this scan "
        "cannot read",
    ("route53domains", GOVCLOUD):
        "Route 53 domain registration is offered only in us-east-1 of the commercial "
        "partition; a domain this account serves is registered outside this partition",
    ("route53domains", CHINA):
        "Route 53 in the China Regions cannot register domains; a domain this account "
        "serves is registered elsewhere",
    (WAF_CLOUDFRONT, GOVCLOUD):
        "WAFv2's CLOUDFRONT scope needs CloudFront, which AWS GovCloud (US) does not "
        "offer; AWS WAF there protects regional resources",
    ("ecr-public", GOVCLOUD):
        "Amazon ECR Public is offered only in the commercial partition (us-east-1, us-west-2)",
    ("ecr-public", CHINA):
        "Amazon ECR Public is offered only in the commercial partition (us-east-1, us-west-2)",
}

#: The regions whose Amazon ECR Public control plane the scan reads, per partition. ECR
#: Public answers in exactly two commercial regions (botocore's endpoints data and the AWS
#: General Reference endpoint table agree); neither source says every repository is
#: listed from one of them, and the service's quotas are stated per Region, so both are
#: read. Before this the client was built in the SCAN's region: outside these two the
#: host does not exist, and a scan run from eu-west-1 reported no public repositories.
ECR_PUBLIC_REGIONS: Dict[str, Tuple[str, ...]] = {COMMERCIAL: ("us-east-1", "us-west-2")}

#: (service, partition) -> where the data and the documentation disagree. The scan
#: attempts these inside the partition and reports a refusal as a gap.
UNCERTAIN: Dict[Tuple[str, str], str] = {
    (WAF_CLOUDFRONT, CHINA):
        "AWS documentation disagrees on whether CLOUDFRONT-scope web ACLs exist in the "
        "China Regions (its China user guide says AWS WAF is supported at a regional level "
        "only; its China WAFv2 and CloudFront guides describe CloudFront web ACLs), and "
        "botocore carries no scope data; the read is attempted in cn-northwest-1",
}


class ServiceNotOffered(LookupError):
    """A service the scan's partition does not offer. Its checks are a stated gap — an
    INFO and a coverage-ledger note — never a PASS and never an error."""

    def __init__(self, service: str, partition: str, why: str):
        self.service, self.partition, self.why = service, partition, why
        super().__init__(f"{service} is not offered in partition {partition}: {why}")


def offered(service: str, partition: str) -> bool:
    """False only where ``partition`` is known not to offer ``service``. An unknown
    partition or service is offered: the scan attempts it and reports a refusal."""
    return (service, partition) not in NOT_OFFERED


def uncertain(service: str, partition: str) -> Optional[str]:
    """Why the data and the documentation disagree about ``service`` here, or None."""
    return UNCERTAIN.get((service, partition))


def client_region(service: str, partition: str) -> Optional[str]:
    """The region to build ``service``'s client in, for a scan in ``partition``.

    A global service's partition home (``GLOBAL_HOME``); None for a regional service, or
    for a partition the table does not hold, meaning "the scan's own region" — which is
    in the scan's partition by construction. Raises ``ServiceNotOffered`` where the
    partition does not offer the service, BEFORE any client is built."""
    if not offered(service, partition):
        raise ServiceNotOffered(service, partition, NOT_OFFERED[(service, partition)])
    return GLOBAL_HOME.get(service, {}).get(partition)
