"""Foundation slice 2 (docs/MULTICLOUD_ROADMAP.md F3 + F5): provider-neutral ids
(engine/cnapp_ref.py), the provider plugin contract + registry (engine/cnapp_provider.py),
the AWS plugin (providers/aws_plugin.py), and the hub's dispatch through it.

The ratchets the roadmap names for these work packages:
  * F3 — ``provider_of`` is total and unambiguous over every golden graph id;
  * F5 — golden parity via the plugin: scanning through the plugin and through the hub's
    default runner produces exactly the golden hub projection.
"""
import json
import os
import sys
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import cnapp_provider as P
from engine import cnapp_ref as R


# ── F3: node ids ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize("node_id,provider", [
    ("arn:aws:iam::123456789012:role/app", "aws"),
    ("arn:aws-us-gov:s3:::bucket", "aws"),
    ("eni-1", "aws"), ("sg/sg-open", "aws"), ("service:ec2.amazonaws.com", "aws"),
    ("capability:admin:123456789012", "aws"),
    ("acct:111111111111:principal:*", "aws"),
    ("123456789012.dkr.ecr.us-east-1.amazonaws.com/api@sha256:beef", "aws"),
    ("internet", R.SHARED), ("CVE-2021-44228", R.SHARED), ("GHSA-jfh8-c2jp-5v3q", R.SHARED),
    ("/subscriptions/0b1f6471-1bf0-4dda-aec3-111122223333/resourcegroups/rg", "azure"),
    ("entra:72f988bf-86f1-41af-91ab-2d7cd011db47:abc", "azure"),
    ("//compute.googleapis.com/projects/123/zones/z/instances/i", "gcp"),
    ("ocid1.instance.oc1.iad.anuwcljr", "oracle"),
    ("acs:ram::1234567890123456:role/admin", "alibaba"),
    ("k8s:sa:arn:aws:eks:us-east-1:123456789012:cluster/prod:prod:app", "kubernetes"),
    ("capability:k8s-admin:arn:aws:eks:us-east-1:123456789012:cluster/prod", "kubernetes"),
    ("ow:gcp:project/123:admin", "gcp"),
    ("ow:k8s:cluster-admin:6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b", "kubernetes"),
    ("ow:federation:subject:https://token.actions.githubusercontent.com:exact:"
     "repo:acme/app:ref:refs/heads/main", R.SHARED),
])
def test_provider_of(node_id, provider):
    assert R.provider_of(node_id) == provider


@pytest.mark.parametrize("bad", ["", None, "ow:nimbus:x"])
def test_provider_of_refuses_non_ids(bad):
    with pytest.raises(ValueError):
        R.provider_of(bad)


def test_provider_of_is_total_over_every_golden_graph_id():
    """F3's ratchet: every node id the AWS scanner really emits classifies, and none of
    them is claimed by another provider."""
    seen = 0
    for estate in sorted(os.listdir(os.path.join(HERE, "golden"))):
        if estate == "clouds":                     # the other clouds: the test below
            continue
        g = json.load(open(os.path.join(HERE, "golden", estate, "graph.json"), encoding="utf-8"))
        for n in g["nodes"]:
            assert R.provider_of(n["id"]) in ("aws", R.SHARED), n["id"]
            seen += 1
    assert seen > 5, "the golden graphs are nearly empty — the ratchet would be vacuous"


def test_provider_of_puts_every_cloud_golden_node_in_its_own_cloud():
    """The same ratchet over the other clouds' goldens (tests/golden/clouds): a node is
    its own cloud's or shared, never the AWS default. This found ``ow:k8s:`` classified
    as AWS."""
    folder = os.path.join(HERE, "golden", "clouds")
    names = sorted(f for f in os.listdir(folder) if f.endswith(".serialized.json"))
    assert len(names) >= 4, names
    no_graph_yet = {"alibaba"}      # its first slice builds no graph; the golden says null
    walked = 0
    for f in names:
        cloud = f.split(".")[0]
        with open(os.path.join(folder, f), encoding="utf-8") as fh:
            graph = json.load(fh)["graph_full"]
        if cloud in no_graph_yet:
            assert graph is None, f"{f} has a graph now: take {cloud} out of no_graph_yet"
            continue
        nodes = graph["nodes"]
        walked += 1
        assert len(nodes) > 5, f"{f}: the graph is nearly empty"
        for n in nodes:
            assert R.provider_of(n["id"]) in (cloud, R.SHARED), (f, n["id"])
    assert walked >= 4, names


# ── F3: scope uids ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("provider,kind,native,uid", [
    ("aws", "account", "123456789012", "123456789012"),
    ("azure", "sub", "0b1f6471-1bf0-4dda-aec3-111122223333",
     "azure.sub.0b1f6471-1bf0-4dda-aec3-111122223333"),
    ("gcp", "project", "123456789", "gcp.project.123456789"),
    ("oracle", "tenancy", "ocid1.tenancy.oc1..aaaa", "oracle.tenancy.ocid1.tenancy.oc1..aaaa"),
    ("alibaba", "account", "1234567890123456", "ali.account.1234567890123456"),
    ("kubernetes", "cluster", "4f1c-uid", "k8s.cluster.4f1c-uid"),
])
def test_scope_uid_round_trip(provider, kind, native, uid):
    assert R.scope_uid(provider, kind, native) == uid
    assert R.parse_scope_uid(uid) == R.ScopeRef(provider, kind, native)
    assert R.provider_of_scope(uid) == provider and R.is_scope_uid(uid)


@pytest.mark.parametrize("uid", ["", "12345", "azure.vm.x", "gcp.project.", "nimbus.x.y",
                                 "azure.sub.has space", "gcp", "1234567890123"])
def test_malformed_scope_uids_are_refused(uid):
    assert not R.is_scope_uid(uid)
    with pytest.raises(ValueError):
        R.parse_scope_uid(uid)


def test_scope_uid_refuses_a_wrong_kind_or_provider():
    with pytest.raises(ValueError):
        R.scope_uid("aws", "account", "12345")
    with pytest.raises(ValueError):
        R.scope_uid("gcp", "subscription", "1")
    with pytest.raises(ValueError):
        R.scope_uid("nimbus", "account", "1")


# ── F5: the registry ──────────────────────────────────────────────────────────
class _Stub:
    def __init__(self, name):
        self.name = name
        self.calls = []

    def scan(self, session, request):
        self.calls.append(request)
        return "scanned-by-" + self.name


def test_registry_dispatches_by_scope():
    reg = P.ProviderRegistry([_Stub("aws"), _Stub("gcp")])
    assert reg.names() == ("aws", "gcp")
    assert reg.for_scope("123456789012").name == "aws"
    assert reg.for_scope("gcp.project.42").name == "gcp"


def test_a_scope_with_no_plugin_is_refused_not_scanned_as_aws():
    """Scanning an Azure subscription with the AWS engine would report an empty, clean
    AWS account — the false clean this product exists to refuse."""
    reg = P.ProviderRegistry([_Stub("aws")])
    with pytest.raises(P.UnknownProvider):
        reg.for_scope("azure.sub.0b1f6471-1bf0-4dda-aec3-111122223333")
    with pytest.raises(ValueError):
        reg.for_scope("not-a-scope")


@pytest.mark.parametrize("bad", [_Stub("nimbus"), types.SimpleNamespace(name="aws")])
def test_registry_refuses_a_malformed_plugin(bad):
    with pytest.raises(ValueError):
        P.ProviderRegistry([bad])


def test_registry_refuses_two_plugins_for_one_provider():
    with pytest.raises(ValueError):
        P.ProviderRegistry([_Stub("aws"), _Stub("aws")])


# ── F5: the hub dispatches through the registry ──────────────────────────────
def test_the_hub_registry_holds_the_aws_plugin():
    from hub import cnapp_service
    from providers import (ali_plugin, aws_plugin, azure_plugin, gcp_plugin, k8s_plugin,
                           oracle_plugin)
    reg = cnapp_service.provider_registry()
    assert reg.names() == ("alibaba", "aws", "azure", "gcp", "kubernetes", "oracle")
    assert reg.get("aws") is aws_plugin.PROVIDER
    assert reg.get("alibaba") is ali_plugin.PROVIDER
    assert reg.get("azure") is azure_plugin.PROVIDER
    assert reg.get("gcp") is gcp_plugin.PROVIDER
    assert reg.get("kubernetes") is k8s_plugin.PROVIDER
    assert reg.get("oracle") is oracle_plugin.PROVIDER


def test_default_runner_refuses_a_scope_with_no_plugin(monkeypatch):
    from hub import cnapp_service
    # Every provider has a plugin now (Alibaba Cloud gained one in its first slice), so the
    # refusal is proven on a hub whose registry lacks one.
    full = cnapp_service.provider_registry()
    monkeypatch.setattr(cnapp_service, "_PROVIDERS", P.ProviderRegistry(
        [full.get(n) for n in full.names() if n != "alibaba"]))
    spec = cnapp_service.ScanSpec(scope_uid="ali.account.1234567890123456")
    with pytest.raises(P.UnknownProvider):
        cnapp_service.default_scan_runner(object(), spec)


def test_the_worker_scans_the_jobs_account_as_its_scope():
    from test_cnapp_worker import _active, _runner, _svc, ACCT
    from hub.cnapp_worker import run_scan_job
    seen = []

    def runner(session, spec):
        seen.append(spec)
        return _runner(session, spec)
    svc, reg = _svc(scan_runner=runner)
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    assert run_scan_job(svc, reg.get_scan_job(jid))["status"] == "done"
    assert seen and seen[0].scope_uid == ACCT


# ── F5's ratchet: golden parity THROUGH the plugin ───────────────────────────
def _hub_projection(sc):
    from hub import cnapp_service
    return json.dumps(cnapp_service.serialize_scanner(sc), indent=1, sort_keys=True,
                      default=str) + "\n"


@pytest.mark.parametrize("via", ["plugin", "hub_runner"])
def test_scanning_through_the_plugin_matches_the_golden(via):
    import contextlib
    import io
    from _fake_aws import FakeSession
    from _golden_estate import ACCT, ESTATES
    from test_aws_golden_parity import _golden, frozen_clock
    from hub import cnapp_service
    from providers import aws_plugin
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        session = FakeSession(ESTATES["exposed"])
        if via == "plugin":
            sc = aws_plugin.PROVIDER.scan(session, P.ScanRequest(
                scope_uid=ACCT, region="us-east-1", all_regions=False))
        else:
            sc = cnapp_service.default_scan_runner(session, cnapp_service.ScanSpec(
                region="us-east-1", all_regions=False, scope_uid=ACCT))
        live = _hub_projection(sc)
    assert live == _golden("exposed", "hub.serialized.json"), \
        f"scanning via the {via} changed the AWS output"
