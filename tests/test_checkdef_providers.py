"""F6 of docs/MULTICLOUD_ROADMAP.md — aws_checkdef declares checks for every cloud.

A declaration names its provider and is validated by that provider's rules: an id prefix
(so ids never collide across clouds), a runnable CLI of that cloud, and a READ grammar for
its permissions that refuses the data-plane reads the charter routes through separate
opt-in identities. Every projection and merge defaults to AWS, so a check registered for
another cloud can never appear in an AWS report.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_checkdef as C

_RISK = ("A storage account that allows shared-key access can be read by anyone holding "
         "one of its two account keys, which any principal with listKeys can fetch; the "
         "keys bypass Entra ID, RBAC and Conditional Access entirely, so the identity "
         "controls a reviewer checks first do not apply to this access path at all.")
_COMPLIANCE = {"PCI-DSS": "8.2.1", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2"}


def _azure(**over):
    kw = dict(
        id="AZ-STG-01", section="AZ_STORAGE", severity="HIGH", compliance=_COMPLIANCE,
        remediation="az storage account update --name <ACCOUNT> --allow-shared-key-access false",
        risk=_RISK, impact="Data readable without an identity.",
        steps=("Disable shared key access.", "Confirm no client still uses an account key."),
        permissions=(C.Perm("Microsoft.Storage/storageAccounts/read",
                            "read allowSharedKeyAccess on each storage account",
                            provider="azure"),),
        provider="azure")
    kw.update(over)
    return C.CheckDef(**kw)


@pytest.fixture
def isolated_registry():
    """Register into a clean registry and put every real registration back afterwards —
    the reset() docstring records what an un-restored clear did to the rest of a run."""
    saved = C.reset()
    try:
        yield
    finally:
        C.REGISTRY.clear()
        C.REGISTRY.update(saved)


def test_an_azure_check_validates():
    d = _azure()
    assert d.provider == "azure" and d.permissions[0].provider == "azure"


@pytest.mark.parametrize("over,needle", [
    ({"id": "STG-01"}, "starts with 'AZ-'"),
    ({"remediation": "aws s3api put-bucket-policy ..."}, "runnable az CLI"),
    ({"permissions": ()}, "must declare the read permissions"),
    ({"permissions": (C.Perm("s3:GetBucketPolicy", "read the bucket policy for this check"),)},
     "declares ['aws'] permissions"),
    ({"provider": "nimbus"}, "not one of"),
])
def test_a_malformed_non_aws_check_cannot_be_constructed(over, needle):
    with pytest.raises(ValueError) as e:
        _azure(**over)
    assert needle in str(e.value)


def test_an_aws_check_may_not_borrow_another_providers_prefix():
    with pytest.raises(ValueError) as e:
        C.CheckDef(id="AZ-01", section="S3", severity="HIGH", compliance=_COMPLIANCE,
                   remediation="aws s3api ...", risk=_RISK, impact="x", steps=("a", "b"))
    assert "borrow" in str(e.value)


def test_aws_checks_keep_their_old_rules():
    """No provider argument = AWS, exactly as before: permissions optional, aws CLI."""
    d = C.CheckDef(id="S3-99", section="S3", severity="LOW", compliance=_COMPLIANCE,
                   remediation="aws s3api get-bucket-acl --bucket b", risk=_RISK,
                   impact="x", steps=("a", "b"))
    assert d.provider == "aws" and d.permissions == ()


@pytest.mark.parametrize("provider,ok,refused", [
    ("aws", "s3:GetBucketPolicy", "s3:PutBucketPolicy"),
    ("azure", "Microsoft.Storage/storageAccounts/read",
     "Microsoft.Storage/storageAccounts/listKeys/action"),
    ("azure", "Microsoft.Compute/virtualMachines/read", "Microsoft.Compute/virtualMachines/write"),
    ("azure", "Policy.Read.All", "Policy.ReadWrite.ConditionalAccess"),
    ("azure", "RoleManagement.Read.Directory", "RoleManagement.ReadWrite.Directory"),
    ("azure", "Application.Read.All", "Application.ReadWrite.All"),
    ("gcp", "compute.instances.list", "compute.instances.setMetadata"),
    ("gcp", "resourcemanager.projects.getIamPolicy", "storage.objects.get"),
    ("gcp", "bigquery.datasets.get", "bigquery.tables.getData"),
    ("gcp", "secretmanager.secrets.list", "secretmanager.versions.access"),
    ("oracle", "inspect instances", "read objects"),
    ("oracle", "read buckets", "manage buckets"),
    ("oracle", "read vaults", "read secret-bundles"),
    ("alibaba", "ecs:DescribeInstances", "ecs:DeleteInstance"),
    ("alibaba", "oss:GetBucketAcl", "oss:GetObject"),
    ("alibaba", "ram:ListUsers", "kms:GetSecretValue"),
    ("kubernetes", "list pods", "list secrets"),
    ("kubernetes", "get clusterrolebindings", "get nodes/proxy"),
    ("kubernetes", "list serviceaccounts", "create pods"),
])
def test_each_providers_read_grammar(provider, ok, refused):
    why = "the read this check needs, and what declining it costs"
    assert C.Perm(ok, why, provider=provider).action == ok
    with pytest.raises(ValueError):
        C.Perm(refused, why, provider=provider)


def test_a_non_aws_check_never_reaches_the_aws_maps(isolated_registry):
    aws = C.CheckDef(id="S3-98", section="S3", severity="LOW", compliance=_COMPLIANCE,
                     remediation="aws s3api get-bucket-acl --bucket b", risk=_RISK,
                     impact="x", steps=("a", "b"))
    C.register(aws, _azure())
    assert set(C.severities()) == {"S3-98"}, "the default projection is AWS-only"
    assert set(C.severities("azure")) == {"AZ-STG-01"}
    sev, comp, rem, det, req = {}, {}, {}, {}, {}
    C.merge_maps(sev, comp, rem)
    C.merge_detail(det)
    C.merge_requirements(req, lambda a, w: (a, w))
    for m in (sev, comp, rem, det):
        assert "AZ-STG-01" not in m and "S3-98" in m
    assert "AZ-STG-01" not in req
    assert set(C.for_provider("azure")) == {"AZ-STG-01"}


def test_ids_are_unique_across_providers(isolated_registry):
    C.register(_azure())
    with pytest.raises(ValueError):
        C.register(_azure(remediation="az storage account show --name x"))


def test_the_live_aws_registrations_are_unchanged_by_the_generalisation():
    """The AWS projection is exactly the AWS registrations. Another cloud's checks (Azure's,
    since Phase 1) are in the registry too, under their own prefix, and never in it."""
    aws = {cid for cid, d in C.REGISTRY.items() if d.provider == "aws"}
    assert set(C.severities()) == aws and len(aws) >= 100
    others = set(C.REGISTRY) - aws
    assert all(cid.startswith(("AZ-", "GCP-", "OCI-", "ALI-", "K8S-")) for cid in others)
