"""engine/azure_arm and providers/azure_client.ArmReadSource — the Resource Manager reads
Resource Graph cannot answer (CIS Microsoft Azure Foundations checks, Phase 1).

What is pinned:
  * the collector runs each read once per subscription, or per parent resource; a parent
    family with a gap makes the read a gap, never "nothing configured";
  * one parent's failed read is that parent's gap and the read says how many it missed;
    all of them failing is a gap; a refusal names its action; past the cap, none is read;
  * tenant-wide reads run only where the scan covers the tenant;
  * the production reader sends GET only, and only the declared reads: an undeclared
    suffix or api-version, a path not under a subscription, or a tenant path with anything
    added is refused before a request exists; an odd resource name is that resource's gap.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
from engine import azure_arm as A, azure_inventory as I                  # noqa: E402

_KV = "Microsoft.KeyVault/vaults"


def _snap(estate=None, **rg):
    return I.collect(F.FakeResourceGraph(estate or {}, **rg), F.SCOPE)


def test_every_read_is_a_declared_read_action_with_a_unique_name():
    from engine import aws_checkdef as D
    assert not set(A.READS) & set(I.QUERIES)          # the snapshot keys cannot collide
    for r in A.READS.values():
        D.Perm(r.action, "validated as an Azure read by aws_checkdef's grammar",
               provider="azure")
        names = list(A.READS)
        # a parent is a subscription, the tenant, a Resource Graph family, or a read
        # declared EARLIER (it has run) whose items' type the read names
        assert (r.parent in (A.SUBSCRIPTION, A.TENANT) or r.parent in I.QUERIES
                or (r.parent in A.READS and r.parent_kind
                    and names.index(r.parent) < names.index(r.name))), r.name
        assert r.suffix.startswith("/")
    assert A.ALLOWED and not A.ALLOWED & A.TENANT_PATHS


def test_subscription_reads_run_once_per_visible_subscription():
    other = "11111111-2222-4333-8444-555555555555"
    snap = _snap(subscriptions=(F.SUB, other))
    arm = F.FakeArm({"locks": {F.sub_id(): [F.lock(F.sub_id())]}})
    A.collect(arm, snap)
    rows = A.by_parent(snap, "locks")
    assert set(rows) == {F.sub_id().lower(), f"/subscriptions/{other}"}
    assert rows[F.sub_id().lower()]["items"][0]["properties"]["level"] == "CanNotDelete"
    assert rows[f"/subscriptions/{other}"]["items"] == []
    assert "locks" not in snap.gaps and snap.collected_at > 0


def test_a_per_resource_read_runs_for_the_parents_it_applies_to_only():
    snap = _snap({"storage": [F.storage("blobby"), F.storage("files", kind="FileStorage")]})
    arm = F.FakeArm()
    A.collect(arm, snap)
    blob = {c for c in arm.calls if c.startswith("blob_service:")}
    files = {c for c in arm.calls if c.startswith("file_service:")}
    assert blob == {f"blob_service:{F.rid(F.STORAGE_T, 'blobby').lower()}"}   # no blob service
    assert len(files) == 2                     # StorageV2 and FileStorage both serve files


def test_a_parent_family_with_a_gap_makes_its_reads_a_gap():
    snap = _snap({"keyvault": [F.vault("kv")]}, deny={"keyvault"})
    A.collect(F.FakeArm(), snap)
    for name in ("keyvault_keys", "keyvault_secrets", "keyvault_diagnostics"):
        assert "its parents were not listed" in snap.gaps[name]
        assert snap.arm[name] == []


def test_one_parents_refusal_is_its_own_gap_and_the_read_says_how_many():
    snap = _snap({"keyvault": [F.vault("kv-a"), F.vault("kv-b")]})
    bad = F.rid(_KV, "kv-b").lower()
    A.collect(F.FakeArm(deny={f"keyvault_keys:{bad}"}), snap)
    rows = A.by_parent(snap, "keyvault_keys")
    assert "gap" in rows[bad] and "items" in rows[F.rid(_KV, "kv-a").lower()]
    assert snap.partial["keyvault_keys"] == \
        "the Key Vault keys (metadata) of 1 of 2 key vaults could not be read"
    assert "keyvault_keys" not in snap.gaps
    assert snap.denied["keyvault_keys"] == "Microsoft.KeyVault/vaults/keys/read"


@pytest.mark.parametrize("mode", ["deny", "throttle", "unavailable"])
def test_every_parent_failing_is_a_gap(mode):
    snap = _snap({"keyvault": [F.vault("kv")]})
    A.collect(F.FakeArm(**{mode: {"keyvault_keys"}}), snap)
    assert "of none of the 1 key vaults could be read" in snap.gaps["keyvault_keys"]
    assert ("keyvault_keys" in snap.denied) is (mode == "deny")


def test_past_the_cap_none_is_read_rather_than_some():
    snap = _snap({"keyvault": [F.vault(f"kv-{i}") for i in range(3)]})
    arm = F.FakeArm()
    A.collect(arm, snap, max_targets=2)
    assert "exceed the limit of 2" in snap.gaps["keyvault_keys"]
    assert not [c for c in arm.calls if c.startswith("keyvault_keys:")]


def test_no_visible_subscription_is_a_gap_for_every_subscription_read():
    snap = _snap(subscriptions=())
    A.collect(F.FakeArm(), snap)
    assert all(n in snap.gaps for n, r in A.READS.items() if r.parent == A.SUBSCRIPTION)


def test_tenant_reads_run_only_where_the_scan_covers_the_tenant():
    snap = _snap()
    arm = F.FakeArm(F.exposed_arm())
    A.collect(arm, snap)
    assert "subscription_policy" not in snap.arm and not \
        [c for c in arm.calls if c.startswith("subscription_policy")]
    A.collect(arm, snap, tenant=True)
    row = A.by_parent(snap, "subscription_policy")[A.TENANT]
    assert row["item"]["properties"]["blockSubscriptionsLeavingTenant"] is True


def test_the_snapshot_round_trips_the_reads():
    snap = _snap({"keyvault": [F.vault("kv")]})
    A.collect(F.FakeArm(F.exposed_arm()), snap)
    back = I.Snapshot.from_dict(snap.to_dict())
    assert back.arm == snap.arm and back.partial == snap.partial
    assert back.collected_at == snap.collected_at


# ── the production reader ────────────────────────────────────────────────────
class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        return self._body


class _Bucket:
    def acquire(self):
        return 0.0


def _reader(environment="public"):
    pytest.importorskip("azure.identity")
    from providers import azure_client as C
    return C, C.ArmReadSource(object(), environment, allowed=A.ALLOWED,
                              tenant_paths=A.TENANT_PATHS, bucket=_Bucket())


_DIAG = A.READS["sub_diagnostics"]


def test_a_declared_read_builds_its_url_on_the_environments_host():
    C, src = _reader("usgov")
    url = src.url(f"/subscriptions/{F.SUB}{_DIAG.suffix}", _DIAG.api_version)
    assert url == (f"https://management.usgovcloudapi.net/subscriptions/{F.SUB}"
                   f"/providers/Microsoft.Insights/diagnosticSettings"
                   f"?api-version={_DIAG.api_version}")
    pol = A.READS["subscription_policy"]
    assert src.url(pol.suffix, pol.api_version).startswith(
        "https://management.usgovcloudapi.net/providers/Microsoft.Subscription/policies/default")


@pytest.mark.parametrize("path, version", [
    (f"/subscriptions/{F.SUB}/providers/Microsoft.Storage/storageAccounts/a/listKeys",
     "2023-01-01"),                                                 # not declared
    (f"/subscriptions/{F.SUB}{_DIAG.suffix}", "2099-01-01"),        # wrong api-version
    (_DIAG.suffix, _DIAG.api_version),                              # not under a subscription
    ("/subscriptions/not-a-guid" + _DIAG.suffix, _DIAG.api_version),
    ("/providers/Microsoft.Subscription/policies/default/extra", "2021-10-01"),
    (f"/subscriptions/{F.SUB}{_DIAG.suffix}", "2021-05-01-preview&x=1"),
])
def test_an_undeclared_read_is_refused_before_a_request_exists(path, version):
    C, src = _reader()
    with pytest.raises(C.AzureClientError):
        src.url(path, version)


def test_an_odd_resource_name_is_that_resources_gap_not_an_abort():
    C, src = _reader()
    with pytest.raises(C.ReadUnavailable, match="will put in a URL"):
        src.url(f"/subscriptions/{F.SUB}/resourceGroups/rg/providers/{_KV}/kv one/keys",
                "2023-07-01")


def test_a_listing_follows_next_pages_on_the_same_host_only(monkeypatch):
    C, src = _reader()
    sent = []
    nxt = (f"https://management.azure.com/subscriptions/{F.SUB}/providers/Microsoft.Insights/"
           f"diagnosticSettings?api-version={_DIAG.api_version}&$skiptoken=2")
    pages = iter([{"value": [{"name": "a"}], "nextLink": nxt},
                  {"value": [{"name": "b"}]}])

    def answer(req):
        sent.append(req.method)
        return _Resp(200, next(pages))
    monkeypatch.setattr(src._client, "send_request", answer)
    assert src.get(f"/subscriptions/{F.SUB}{_DIAG.suffix}", _DIAG.api_version,
                   listing=True) == [{"name": "a"}, {"name": "b"}]
    assert sent == ["GET", "GET"]
    monkeypatch.setattr(src._client, "send_request", lambda req: _Resp(200, {
        "value": [], "nextLink": "https://management.example.invalid/n"}))
    with pytest.raises(C.AzureClientError, match="another host"):
        src.get(f"/subscriptions/{F.SUB}{_DIAG.suffix}", _DIAG.api_version, listing=True)
    # A next page is the same read with a token; any other path is a read never declared.
    monkeypatch.setattr(src._client, "send_request", lambda req: _Resp(200, {
        "value": [], "nextLink": f"https://management.azure.com/subscriptions/{F.SUB}/"
                                 f"providers/Microsoft.Storage/storageAccounts"}))
    with pytest.raises(C.AzureClientError, match="another path"):
        src.get(f"/subscriptions/{F.SUB}{_DIAG.suffix}", _DIAG.api_version, listing=True)


@pytest.mark.parametrize("path", [
    f"/subscriptions/{F.SUB}/keys",                                    # not under a vault
    f"/subscriptions/{F.SUB}/resourceGroups/rg/providers/Microsoft.ContainerService/"
    f"managedClusters/c/keys",
    f"/subscriptions/{F.SUB}/resourceGroups/rg/providers/Microsoft.KeyVault/managedHSMs/h/keys",
    f"/subscriptions/{F.SUB}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v/x/keys",
    f"/subscriptions/{F.SUB}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/s"
    f"/providers/Microsoft.Authorization/locks",                       # a subscription suffix
])
def test_a_declared_suffix_is_refused_under_a_parent_it_was_not_declared_for(path):
    C, src = _reader()
    version = "2023-07-01" if path.endswith("/keys") else A.READS["locks"].api_version
    with pytest.raises(C.AzureClientError, match="not a declared read"):
        src.url(path, version)


def test_a_truncated_subscription_listing_runs_no_subscription_read():
    """Reading the subscriptions a truncated listing did return would report a subset of
    the estate's Defender plans and diagnostic settings as the whole."""
    other = "11111111-2222-4333-8444-555555555555"
    snap = I.collect(F.FakeResourceGraph({}, subscriptions=(F.SUB, other),
                                         truncate={"subscriptions"}), "azure.mg.mg-root")
    arm = F.FakeArm()
    A.collect(arm, snap)
    for name, r in A.READS.items():
        if r.parent == A.SUBSCRIPTION:
            assert "subscriptions are not known" in snap.gaps[name], name
    assert not [c for c in arm.calls if c.split(":", 1)[0] in ("defender_pricings", "locks")]


def test_one_object_is_returned_as_it_is(monkeypatch):
    C, src = _reader()
    blob = A.READS["blob_service"]
    monkeypatch.setattr(src._client, "send_request",
                        lambda req: _Resp(200, {"properties": {"isVersioningEnabled": True}}))
    path = f"/subscriptions/{F.SUB}/resourceGroups/rg/providers/{F.STORAGE_T}/s{blob.suffix}"
    assert src.get(path, blob.api_version, listing=False) == \
        {"properties": {"isVersioningEnabled": True}}


@pytest.mark.parametrize("status, kind", [(403, "ReadDenied"), (401, "ReadDenied"),
                                          (429, "ReadThrottled"), (404, "ReadUnavailable"),
                                          (500, "ReadUnavailable")])
def test_errors_leave_as_collection_outcomes_naming_the_reads_action(status, kind, monkeypatch):
    C, src = _reader()
    monkeypatch.setattr(src._client, "send_request",
                        lambda req: _Resp(status, {"error": {"code": "X"}}))
    keys = A.READS["keyvault_keys"]
    path = f"/subscriptions/{F.SUB}/resourceGroups/rg/providers/{_KV}/kv{keys.suffix}"
    with pytest.raises(getattr(C, kind)) as e:
        src.get(path, keys.api_version, listing=True)
    if kind == "ReadDenied":
        assert e.value.action == keys.action
