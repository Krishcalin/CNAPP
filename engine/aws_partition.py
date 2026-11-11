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
