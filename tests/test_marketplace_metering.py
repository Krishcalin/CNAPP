"""Phase-4 Slice-2 · B7 — the optional Marketplace usage emitter reads the Slice-1
accounts-under-management ledger and calls MeterUsage with the right quantity (boto3 client
injected; no AWS, no telemetry)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_marketplace_metering as mm
from hub.cnapp_metering import MeteringStore
from hub.cnapp_registry import AccountRegistry


class _FakeMP:
    def __init__(self):
        self.calls = []

    def meter_usage(self, **kw):
        self.calls.append(kw)
        return {"MeteringRecordId": f"rec-{len(self.calls)}"}


def _metering():
    reg = AccountRegistry.open(":memory:")
    m = MeteringStore(reg._be)
    # two workspaces, 3 active accounts this period (billable = accounts under management)
    for ws, acct in (("ws-a", "a1"), ("ws-a", "a2"), ("ws-b", "b1")):
        m.record(ws, "account.active", event_key=f"{acct}:2023-11", now_epoch=1_700_000_000,
                 account_id=acct)
    # a non-billable observability event must NOT count
    m.record("ws-a", "scan.completed", event_key="job-1", now_epoch=1_700_000_000)
    return m


def test_accounts_under_management_counts_active_only():
    assert mm.accounts_under_management(_metering(), period="2023-11") == 3
    assert mm.accounts_under_management(_metering(), period="2099-01") == 0


def test_meter_hourly_calls_meterusage_with_quantity():
    mp = _FakeMP()
    out = mm.meter_hourly(_metering(), product_code="prod-abc", now_epoch=1_700_000_000,
                          mp_client=mp, period="2023-11")
    assert out["quantity"] == 3 and out["metering_record_id"] == "rec-1"
    assert mp.calls[0]["ProductCode"] == "prod-abc"
    assert mp.calls[0]["UsageDimension"] == "accounts_under_mgmt"
    assert mp.calls[0]["UsageQuantity"] == 3


def test_meter_hourly_swallows_duplicate_as_noop():
    # a within-hour re-run raises DuplicateRequestException — the documented idempotent no-op
    class _DupMP:
        def meter_usage(self, **kw):
            raise type("DuplicateRequestException", (Exception,), {})("duplicate")
    out = mm.meter_hourly(_metering(), product_code="p", now_epoch=1_700_000_000,
                          mp_client=_DupMP(), period="2023-11")
    assert out["duplicate"] is True and out["metering_record_id"] is None


def test_meter_hourly_reraises_other_errors():
    import pytest
    class _BoomMP:
        def meter_usage(self, **kw):
            raise RuntimeError("throttled")
    with pytest.raises(RuntimeError):
        mm.meter_hourly(_metering(), product_code="p", now_epoch=1_700_000_000,
                        mp_client=_BoomMP(), period="2023-11")


# ══════════════════════════════════════════════════════════════════════════════
# The wiring — and, mostly, that it stays OFF
# ══════════════════════════════════════════════════════════════════════════════
# This emitter was complete, tested and documented in deploy/marketplace/ while no
# code path could reach it, so a metered listing would have billed nothing. The
# worker is the only hourly process in the product and is now its caller. Almost
# every test below asserts the emitter does NOT fire, because for the deployments
# this product targets — air-gapped, contract SKU, private offer — an unexpected
# call to an AWS billing endpoint is disqualifying, and "off by default" is a claim
# that has to be tested rather than commented.
class _Svc:
    """Only the attributes meter_marketplace_usage reads."""
    def __init__(self, *, code="", factory=None, metering=None, now=1_700_000_000):
        self.marketplace_product_code = code
        self.marketplace_client = factory
        self.metering = metering
        self.clock = lambda: now


def test_the_emitter_is_off_without_a_product_code():
    from hub import cnapp_worker
    mp = _FakeMP()
    out = cnapp_worker.meter_marketplace_usage(
        _Svc(code="", factory=lambda: mp, metering=_metering()))
    assert out is None
    assert mp.calls == [], "MeterUsage was called on an unmetered deployment"


def test_the_emitter_is_off_without_a_client_factory():
    from hub import cnapp_worker
    assert cnapp_worker.meter_marketplace_usage(
        _Svc(code="prod-abc", factory=None, metering=_metering())) is None


def test_the_emitter_is_off_without_a_metering_store():
    from hub import cnapp_worker
    mp = _FakeMP()
    assert cnapp_worker.meter_marketplace_usage(
        _Svc(code="prod-abc", factory=lambda: mp, metering=None)) is None
    assert mp.calls == []


def test_all_three_gates_open_emits_once():
    from hub import cnapp_worker
    mp = _FakeMP()
    out = cnapp_worker.meter_marketplace_usage(
        _Svc(code="prod-abc", factory=lambda: mp, metering=_metering()))
    assert out and out["quantity"] == 3
    assert len(mp.calls) == 1 and mp.calls[0]["ProductCode"] == "prod-abc"


def test_a_metering_failure_never_propagates():
    """FAIL-OPEN, matching the per-scan metering block in run_scan_job. An operator
    whose scans stop because a billing endpoint was unreachable has lost the product
    in order to protect the invoice. The error is returned and logged, not raised."""
    from hub import cnapp_worker

    class _BoomMP:
        def meter_usage(self, **kw):
            raise RuntimeError("throttled")

    logged = []
    out = cnapp_worker.meter_marketplace_usage(
        _Svc(code="p", factory=lambda: _BoomMP(), metering=_metering()),
        log=logged.append)
    assert out and "throttled" in out["error"]
    assert logged and "FAILED" in logged[0]


def test_the_client_factory_is_not_called_when_the_emitter_is_off():
    """The factory is a factory precisely so that 'off' constructs no boto3 client
    and resolves no hostname. A truthy product code is the only thing that may cause
    it to be invoked."""
    from hub import cnapp_worker
    called = []

    def factory():
        called.append(1)
        return _FakeMP()

    cnapp_worker.meter_marketplace_usage(
        _Svc(code="", factory=factory, metering=_metering()))
    assert called == [], "a client was constructed on an unmetered deployment"


def test_the_worker_loop_meters_once_per_hour_not_once_per_tick():
    """MeterUsage is hourly; the tick interval is typically five minutes. AWS
    de-duplicates within the hour so over-calling would not over-bill, but it would
    burn twelve API calls an hour for one record."""
    from hub import cnapp_worker
    mp = _FakeMP()
    clk = {"t": 1_700_000_000}

    class _LoopSvc(_Svc):
        def __init__(self):
            super().__init__(code="prod-abc", factory=lambda: mp,
                             metering=_metering())
            self.clock = lambda: clk["t"]

        def schedule_due_scans(self):
            return []

        def pending_jobs(self):
            return []

    svc = _LoopSvc()
    totals = cnapp_worker.run_forever(svc, ticks=4, sleep=lambda s: None,
                                      log=lambda m: None)
    assert len(mp.calls) == 1, "metered %d times in one hour" % len(mp.calls)
    assert totals["metered"] == 1

    clk["t"] += 3600                                  # next hour
    cnapp_worker.run_forever(svc, ticks=2, sleep=lambda s: None,
                             log=lambda m: None)
    assert len(mp.calls) == 2


def test_an_unmetered_worker_loop_reports_no_metering():
    from hub import cnapp_worker

    class _Plain(_Svc):
        def __init__(self):
            super().__init__()

        def schedule_due_scans(self):
            return []

        def pending_jobs(self):
            return []

    totals = cnapp_worker.run_forever(_Plain(), ticks=3, sleep=lambda s: None,
                                      log=lambda m: None)
    assert totals["metered"] == 0


def test_the_server_builds_no_client_factory_without_the_env_var(monkeypatch):
    """The decision to be a metered listing is made in one place. Unset means the
    factory itself is None, so boto3 is never imported for this purpose."""
    from hub import cnapp_server
    monkeypatch.delenv("CNAPP_MARKETPLACE_PRODUCT_CODE", raising=False)
    assert cnapp_server._marketplace_client_factory() is None
    monkeypatch.setenv("CNAPP_MARKETPLACE_PRODUCT_CODE", "prod-abc")
    assert callable(cnapp_server._marketplace_client_factory())


# ── marketplace artifacts parse + carry the right security posture ────────────
def test_marketplace_artifacts_valid():
    import pytest
    yaml = pytest.importorskip("yaml")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    mp = os.path.join(root, "deploy", "marketplace")
    listing = yaml.safe_load(open(os.path.join(mp, "listing.yaml"), encoding="utf-8"))
    assert listing["product"]["type"] == "container"          # self-hosted, air-gappable
    dims = {d["id"] for d in listing["pricing"]["dimensions"]}
    assert "accounts_under_mgmt" in dims                       # tied to the backend metering
    assert "annual_committed_accounts" in dims                 # the air-gap (no-egress) SKU

    class _L(yaml.SafeLoader):
        pass
    _L.add_multi_constructor("!", lambda l, s, n: None)        # ignore CFN !Sub/!Ref tags
    cfn = yaml.load(open(os.path.join(mp, "hub-deploy.yaml"), encoding="utf-8"), Loader=_L)
    inst = cfn["Resources"]["HubInstance"]["Properties"]
    assert inst["MetadataOptions"]["HttpTokens"] == "required"     # IMDSv2, no v1
    assert inst["BlockDeviceMappings"][0]["Ebs"]["Encrypted"] is True   # encrypted state


# ══════════════════════════════════════════════════════════════════════════════
# P0.8 — one billing unit, exactly one marketplace, and no double-bill on restart
# ══════════════════════════════════════════════════════════════════════════════
# The product is now packaged for AWS, Azure and Google Cloud marketplaces. All
# three bill the SAME unit (an account or scope under management, per hour), the
# worker emits to exactly ONE of them, and each keeps the three-gate, default-off,
# fail-open discipline the AWS emitter had. Every test below that is not about the
# shape of a request is about NOT emitting.
NOW = 1_700_000_000                       # 2023-11-14T22:13:20Z


def _rec(m, ws, metric, key):
    m.record(ws, metric, event_key=key, now_epoch=NOW, account_id=key.split(":")[0])


def test_the_billing_unit_is_one_constant():
    assert mm.DIMENSION == "accounts_under_mgmt"
    assert set(mm.MARKETPLACES) == {"aws", "azure", "gcp"}


def test_scopes_under_management_are_billed_too():
    """An Azure subscription or a GCP project under management is billed like an AWS
    account. Before P0.8 only account.active counted, so an Azure listing whose buyer
    connected Azure subscriptions would have billed zero."""
    m = _metering()
    _rec(m, "ws-a", "scope.active", "azure.sub.0000-sub-1:2023-11")
    assert mm.accounts_under_management(m, period="2023-11") == 4


def test_an_account_moved_between_workspaces_is_billed_once():
    """The billable unit is the account, not the (workspace, account) pair: an MSSP
    that moves an account to another tenant mid-month has not doubled it."""
    m = _metering()
    _rec(m, "ws-b", "account.active", "a1:2023-11")          # a1 already active in ws-a
    assert mm.accounts_under_management(m, period="2023-11") == 3


def test_the_ledger_rows_never_count_as_usage():
    m = _metering()
    m.record(mm.LEDGER_WORKSPACE, mm.LEDGER_METRIC, event_key="aws:x:2023-11-14T22",
             now_epoch=NOW)
    assert mm.accounts_under_management(m, period="2023-11") == 3


# ── settings: exactly one marketplace, or none ────────────────────────────────
_AZ = {"CNAPP_MARKETPLACE_AZURE_RESOURCE_ID":
       "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.ContainerService/"
       "managedClusters/c1/providers/Microsoft.KubernetesConfiguration/extensions/overwatch",
       "CNAPP_MARKETPLACE_AZURE_PLAN_ID": "accounts-metered",
       "CNAPP_MARKETPLACE_AZURE_CLIENT_ID": "11111111-2222-3333-4444-555555555555"}
_GCP = {"CNAPP_MARKETPLACE_GCP_SERVICE_NAME": "overwatch.endpoints.example.cloud.goog",
        "CNAPP_MARKETPLACE_GCP_SECRET_DIR": "/var/run/overwatch/reporting"}


def _gcp_reader(path):
    assert path.endswith("consumer-id")
    return "project:pr-123\n"


def test_no_settings_means_no_marketplace():
    st = mm.settings_from_env({})
    assert st.marketplace == "" and not st.problem and not st.enabled


def test_the_aws_product_code_alone_still_selects_aws():
    st = mm.settings_from_env({"CNAPP_MARKETPLACE_PRODUCT_CODE": "prod-abc"})
    assert st.marketplace == "aws" and st.enabled
    assert st.billing == {"product_code": "prod-abc"}


def test_azure_and_gcp_settings_select_their_marketplace():
    az = mm.settings_from_env(dict(_AZ))
    assert az.marketplace == "azure" and az.enabled and not az.problem
    assert az.billing["plan_id"] == "accounts-metered"
    g = mm.settings_from_env(dict(_GCP), read_text=_gcp_reader)
    assert g.marketplace == "gcp" and g.enabled
    assert g.billing["consumer_id"] == "project:pr-123"


@pytest.mark.parametrize("env", [
    dict(_AZ, CNAPP_MARKETPLACE_PRODUCT_CODE="prod-abc"),
    dict(_AZ, **_GCP),
    dict(_GCP, CNAPP_MARKETPLACE_PRODUCT_CODE="prod-abc"),
    dict(_AZ, CNAPP_MARKETPLACE="gcp"),
    dict(CNAPP_MARKETPLACE="oracle"),
    dict(CNAPP_MARKETPLACE="azure"),                                      # selector, no identity
    {k: v for k, v in _AZ.items() if k != "CNAPP_MARKETPLACE_AZURE_PLAN_ID"},
    dict(_AZ, CNAPP_MARKETPLACE_AZURE_RESOURCE_ID="not-an-arm-id"),
    dict(_AZ, CNAPP_MARKETPLACE_AZURE_CLIENT_ID="not-a-guid"),
    dict(_AZ, CNAPP_MARKETPLACE_AZURE_PLAN_ID="DONOTMODIFY"),             # Azure's placeholder
    dict(_GCP, CNAPP_MARKETPLACE_GCP_SERVICE_NAME="https://evil.example/x"),
])
def test_an_ambiguous_or_incomplete_setting_turns_metering_off(env):
    """A hub configured for two marketplaces would bill one customer twice; a half
    configured one would bill a plan nobody named. Either way it emits nothing and says
    why, rather than guessing."""
    st = mm.settings_from_env(env, read_text=_gcp_reader)
    assert not st.enabled and st.problem


def test_an_unreadable_gcp_reporting_secret_turns_metering_off():
    def boom(path):
        raise OSError("no such file")
    st = mm.settings_from_env(dict(_GCP), read_text=boom)
    assert not st.enabled and "consumer-id" in st.problem


# ── Azure: one usageEvent per hour, a duplicate is the documented no-op ───────
class _FakeAzure:
    def __init__(self, answers=None):
        self.events, self.answers = [], list(answers or [])

    def post_usage_event(self, event):
        self.events.append(event)
        if self.answers:
            return self.answers.pop(0)
        return 200, dict(event, usageEventId="evt-1", status="Accepted")


_RESOURCE = _AZ["CNAPP_MARKETPLACE_AZURE_RESOURCE_ID"]


def test_azure_usage_event_has_microsofts_fields():
    az = _FakeAzure()
    out = mm.meter_hourly_azure(_metering(), resource_uri=_RESOURCE,
                                plan_id="accounts-metered", now_epoch=NOW, client=az)
    assert az.events == [{"resourceUri": _RESOURCE, "quantity": 3.0,
                          "dimension": "accounts_under_mgmt",
                          "effectiveStartTime": "2023-11-14T22:00:00",
                          "planId": "accounts-metered"}]
    assert out["quantity"] == 3 and out["usage_event_id"] == "evt-1"
    assert out["duplicate"] is False


def test_azure_409_duplicate_is_a_no_op():
    dup = (409, {"code": "Conflict", "message": "This usage event already exist.",
                 "additionalInfo": {"acceptedMessage": {"usageEventId": "evt-0",
                                                        "status": "Duplicate"}}})
    out = mm.meter_hourly_azure(_metering(), resource_uri=_RESOURCE,
                                plan_id="p", now_epoch=NOW, client=_FakeAzure([dup]))
    assert out["duplicate"] is True and out["usage_event_id"] == "evt-0"


@pytest.mark.parametrize("answer", [
    (400, {"code": "BadArgument", "message": "Event has expired."}),
    (403, {"code": "Forbidden"}),
    (200, {"status": "ResourceNotFound"}),
    (409, {"code": "Conflict", "additionalInfo": {"acceptedMessage": {"status": "Expired"}}}),
])
def test_azure_refusals_raise_for_the_worker_to_report(answer):
    with pytest.raises(mm.MarketplaceError):
        mm.meter_hourly_azure(_metering(), resource_uri=_RESOURCE,
                              plan_id="p", now_epoch=NOW, client=_FakeAzure([answer]))


def test_azure_zero_quantity_sends_nothing():
    empty = MeteringStore(AccountRegistry.open(":memory:")._be)
    az = _FakeAzure()
    out = mm.meter_hourly_azure(empty, resource_uri=_RESOURCE,
                                plan_id="p", now_epoch=NOW, client=az)
    assert az.events == [] and out["quantity"] == 0 and out["skipped"]


# ── Google Cloud: services.check, then services.report for the hour just ended ──
class _FakeServiceControl:
    def __init__(self, check=None, report=None):
        self.calls = []
        self._check, self._report = check or {}, report or {}

    def check(self, service_name, operation):
        self.calls.append(("check", service_name, operation))
        return self._check

    def report(self, service_name, operations):
        self.calls.append(("report", service_name, operations))
        return self._report


_SVC = _GCP["CNAPP_MARKETPLACE_GCP_SERVICE_NAME"]


def test_gcp_reports_the_hour_just_ended_after_a_clean_check():
    sc = _FakeServiceControl()
    out = mm.meter_hourly_gcp(_metering(), service_name=_SVC, consumer_id="project:pr-123",
                              now_epoch=NOW, client=sc)
    assert [c[0] for c in sc.calls] == ["check", "report"]
    op = sc.calls[1][2][0]
    assert sc.calls[0][2]["operationId"] == op["operationId"]       # same id on both
    assert op["consumerId"] == "project:pr-123"
    assert op["startTime"] == "2023-11-14T21:00:00Z" and op["endTime"] == "2023-11-14T22:00:00Z"
    assert op["metricValueSets"] == [{"metricName": _SVC + "/accounts_under_mgmt",
                                      "metricValues": [{"int64Value": "3"}]}]
    assert out["quantity"] == 3 and out["operation_id"] == op["operationId"]


def test_gcp_operation_id_is_deterministic_per_hour():
    """A retry of the same hour carries the same operationId (UUIDv5, as Google's
    Operation reference recommends for deduplication); the next hour does not."""
    import uuid
    a, b, c = _FakeServiceControl(), _FakeServiceControl(), _FakeServiceControl()
    for sc, t in ((a, NOW), (b, NOW + 60), (c, NOW + 3600)):
        mm.meter_hourly_gcp(_metering(), service_name=_SVC, consumer_id="project:pr-123",
                            now_epoch=t, client=sc)
    ids = [sc.calls[1][2][0]["operationId"] for sc in (a, b, c)]
    assert ids[0] == ids[1] != ids[2]
    assert uuid.UUID(ids[0]).version == 5


def test_gcp_check_errors_stop_the_report():
    sc = _FakeServiceControl(check={"checkErrors": [{"code": "BILLING_DISABLED"}]})
    with pytest.raises(mm.MarketplaceError, match="BILLING_DISABLED"):
        mm.meter_hourly_gcp(_metering(), service_name=_SVC, consumer_id="project:pr-1",
                            now_epoch=NOW, client=sc)
    assert [c[0] for c in sc.calls] == ["check"]


def test_gcp_report_errors_raise():
    sc = _FakeServiceControl(report={"reportErrors": [{"operationId": "x",
                                                       "status": {"code": 7}}]})
    with pytest.raises(mm.MarketplaceError):
        mm.meter_hourly_gcp(_metering(), service_name=_SVC, consumer_id="project:pr-1",
                            now_epoch=NOW, client=sc)


# ── the worker: three gates per marketplace, a persisted hour, fail-open ──────
class _MpSvc:
    """The attributes meter_marketplace_usage reads, for the generalised path."""
    def __init__(self, settings, *, factory=None, metering=None, now=NOW):
        self.marketplace_settings = settings
        self.marketplace_product_code = ""
        self.marketplace_client = factory
        self.metering = metering
        self.clock = lambda: now

    def schedule_due_scans(self):
        return []

    def pending_jobs(self):
        return []


def _settings(marketplace):
    if marketplace == "aws":
        return mm.settings_from_env({"CNAPP_MARKETPLACE_PRODUCT_CODE": "prod-abc"})
    if marketplace == "azure":
        return mm.settings_from_env(dict(_AZ))
    return mm.settings_from_env(dict(_GCP), read_text=_gcp_reader)


def _client(marketplace):
    return {"aws": _FakeMP, "azure": _FakeAzure, "gcp": _FakeServiceControl}[marketplace]()


def _sent(client):
    return client.events if isinstance(client, _FakeAzure) else client.calls


@pytest.mark.parametrize("marketplace", ["aws", "azure", "gcp"])
def test_each_marketplace_is_off_without_its_client_factory(marketplace):
    from hub import cnapp_worker
    assert cnapp_worker.meter_marketplace_usage(
        _MpSvc(_settings(marketplace), factory=None, metering=_metering())) is None


@pytest.mark.parametrize("marketplace", ["aws", "azure", "gcp"])
def test_each_marketplace_is_off_without_a_metering_store(marketplace):
    from hub import cnapp_worker
    called = []
    out = cnapp_worker.meter_marketplace_usage(
        _MpSvc(_settings(marketplace), factory=lambda: called.append(1), metering=None))
    assert out is None and called == []


@pytest.mark.parametrize("marketplace", ["aws", "azure", "gcp"])
def test_all_gates_open_emits_once_to_that_marketplace_only(marketplace):
    from hub import cnapp_worker
    client = _client(marketplace)
    out = cnapp_worker.meter_marketplace_usage(
        _MpSvc(_settings(marketplace), factory=lambda: client, metering=_metering()))
    assert out and not out.get("error") and out["marketplace"] == marketplace
    assert out["quantity"] == 3 and len(_sent(client)) >= 1


def test_a_misconfigured_marketplace_never_builds_a_client():
    from hub import cnapp_worker
    called = []
    bad = mm.settings_from_env(dict(_AZ, CNAPP_MARKETPLACE_PRODUCT_CODE="prod-abc"))
    out = cnapp_worker.meter_marketplace_usage(
        _MpSvc(bad, factory=lambda: called.append(1), metering=_metering()))
    assert called == [] and out and "error" in out
    assert "more than one" in out["error"]


@pytest.mark.parametrize("marketplace", ["aws", "azure", "gcp"])
def test_a_restarted_worker_does_not_bill_the_same_hour_again(marketplace):
    """The in-process hour cache dies with the process. The ledger row does not: a
    worker restarted inside the hour finds the hour already emitted and sends nothing.
    (Each marketplace also de-duplicates the hour itself; this is the guard that does
    not depend on it, which matters for Google, whose report de-duplication by
    operationId is stated only in its billing agent's source.)"""
    from hub import cnapp_worker
    metering = _metering()
    first, second = _client(marketplace), _client(marketplace)
    svc = _MpSvc(_settings(marketplace), factory=lambda: first, metering=metering)
    cnapp_worker.run_forever(svc, ticks=2, sleep=lambda s: None, log=lambda m: None)
    sent_once = len(_sent(first))
    assert sent_once >= 1
    # the process dies; a new one starts ten minutes later in the same hour
    restarted = _MpSvc(_settings(marketplace), factory=lambda: second, metering=metering,
                       now=NOW + 600)
    totals = cnapp_worker.run_forever(restarted, ticks=2, sleep=lambda s: None,
                                      log=lambda m: None)
    assert _sent(second) == [], "the restarted worker billed the same hour again"
    assert totals["metered"] == 0
    # ... and the next hour is billed normally
    nxt = _client(marketplace)
    later = _MpSvc(_settings(marketplace), factory=lambda: nxt, metering=metering,
                   now=NOW + 3600)
    cnapp_worker.run_forever(later, ticks=1, sleep=lambda s: None, log=lambda m: None)
    assert len(_sent(nxt)) == sent_once


def test_a_failed_emission_is_retried_within_the_hour():
    """Only a delivered (or marketplace-duplicate) emission is recorded; a refusal
    leaves the hour open for the next attempt."""
    from hub import cnapp_worker
    metering = _metering()
    bad = _FakeAzure([(503, {"code": "ServiceUnavailable"})])
    out = cnapp_worker.meter_marketplace_usage(
        _MpSvc(_settings("azure"), factory=lambda: bad, metering=metering))
    assert out and "error" in out
    good = _FakeAzure()
    out = cnapp_worker.meter_marketplace_usage(
        _MpSvc(_settings("azure"), factory=lambda: good, metering=metering, now=NOW + 300))
    assert out and not out.get("error") and len(good.events) == 1


def test_an_unreadable_ledger_emits_nothing():
    """If the hub cannot tell whether this hour was billed, it does not bill it."""
    from hub import cnapp_worker

    class _Blind:
        def billable_units(self, *a, **k):
            return 3

        def usage_rollup_all(self, period=None):
            return []

        def has_event(self, *a, **k):
            raise RuntimeError("database is locked")

        def record(self, *a, **k):
            raise AssertionError("recorded without emitting")

    client = _FakeAzure()
    out = cnapp_worker.meter_marketplace_usage(
        _MpSvc(_settings("azure"), factory=lambda: client, metering=_Blind()))
    assert client.events == [] and out and "error" in out


def test_the_marketplace_billing_identity_is_the_hubs_not_a_tenants():
    """One hub is one marketplace purchase: every workspace's accounts bill to the
    plan the marketplace injected, and nothing a tenant controls reaches the event."""
    from hub import cnapp_worker
    client = _FakeAzure()
    cnapp_worker.meter_marketplace_usage(
        _MpSvc(_settings("azure"), factory=lambda: client, metering=_metering()))
    (event,) = client.events
    assert event["planId"] == "accounts-metered" and event["resourceUri"] == _RESOURCE


# ── scopes under management are metered when their scan completes ─────────────
def _bare_service(metering, scopes=None):
    from hub.cnapp_service import PlatformService
    svc = PlatformService.__new__(PlatformService)
    svc.metering, svc.workspaces, svc.scopes = metering, None, scopes
    svc.clock = lambda: NOW
    return svc


def test_meter_scope_completed_records_scope_active_in_the_scopes_workspace():
    m = MeteringStore(AccountRegistry.open(":memory:")._be)

    class _Scopes:
        def workspace_of_scope(self, uid):
            return "ws-tenant"

    svc = _bare_service(m, _Scopes())
    svc.meter_scope_completed("azure.sub.0000-sub-1", "job-9")
    svc.meter_scope_completed("azure.sub.0000-sub-1", "job-10")       # same month: once
    rows = m.usage_summary("ws-tenant", period="2023-11")
    assert {r["metric"]: r["event_count"] for r in rows} == {
        "scope.active": 1, "scope.scan_completed": 2}
    assert mm.accounts_under_management(m, period="2023-11") == 1


def test_an_aws_scope_is_never_metered_as_a_scope():
    """AWS accounts are metered as account.active by the AWS scan path; counting the
    same account again as a scope would double-bill it."""
    m = MeteringStore(AccountRegistry.open(":memory:")._be)
    _bare_service(m).meter_scope_completed("123456789012", "job-1")
    assert mm.accounts_under_management(m, period="2023-11") == 0


def _scope_job_svc(monkeypatch, *, scan_fails=False, meter_fails=False):
    """The least of a PlatformService run_scope_job touches, with a stub plugin."""
    from hub import cnapp_worker

    class _Plugin:
        def scan(self, session, req):
            if scan_fails:
                raise RuntimeError("the cloud said no")
            return object()

    class _Registry:
        def for_scope(self, uid):
            return _Plugin()

    monkeypatch.setattr(cnapp_worker, "provider_registry", lambda: _Registry())
    monkeypatch.setattr(cnapp_worker, "serialize_scanner",
                        lambda sc: {"summary": {"FAIL": 0}, "coverage": {"complete": True}})

    class _Store:
        def get_scope(self, uid):
            return {"scope_uid": uid, "connection_id": "c1"}

        def connection_for_scan(self, cid):
            return {"connection_id": cid, "status": "active"}

        def set_connection_health(self, *a, **k):
            pass

        def finish_scan(self, job_id, status, **k):
            return {"job_id": job_id, "status": status}

        def heartbeat_scan(self, job_id, now):
            return True

    class _Svc:
        scopes = _Store()
        metering = MeteringStore(AccountRegistry.open(":memory:")._be)
        clock = staticmethod(lambda: NOW)
        metered = []

        class results:                                # noqa: N801
            @staticmethod
            def put(key, payload):
                pass

            @staticmethod
            def get_latest(key):
                return None

        def scope_session_factory(self, plugin, conn, uid):
            return object()

        def meter_scope_completed(self, uid, job_id):
            if meter_fails:
                raise RuntimeError("metering store is down")
            self.metered.append((uid, job_id))

    return _Svc()


def test_the_worker_meters_a_completed_scope_scan(monkeypatch):
    from hub import cnapp_worker
    svc = _scope_job_svc(monkeypatch)
    out = cnapp_worker.run_scope_job(svc, {"job_id": "j1", "scope_uid": "azure.sub.0000-sub-1"})
    assert out["status"] == "done"
    assert svc.metered == [("azure.sub.0000-sub-1", "j1")]


def test_a_failed_scope_scan_is_not_metered(monkeypatch):
    from hub import cnapp_worker
    svc = _scope_job_svc(monkeypatch, scan_fails=True)
    out = cnapp_worker.run_scope_job(svc, {"job_id": "j1", "scope_uid": "azure.sub.0000-sub-1"})
    assert out["status"] == "error" and svc.metered == []


def test_a_scope_metering_failure_never_fails_the_scan(monkeypatch):
    from hub import cnapp_worker
    svc = _scope_job_svc(monkeypatch, meter_fails=True)
    out = cnapp_worker.run_scope_job(svc, {"job_id": "j1", "scope_uid": "azure.sub.0000-sub-1"})
    assert out["status"] == "done"


# ── the server decides once, from the environment ─────────────────────────────
def test_the_server_builds_an_azure_factory_only_for_a_complete_azure_setting(monkeypatch):
    from hub import cnapp_server
    for k in list(_AZ) + list(_GCP) + ["CNAPP_MARKETPLACE_PRODUCT_CODE", "CNAPP_MARKETPLACE"]:
        monkeypatch.delenv(k, raising=False)
    assert cnapp_server._marketplace_client_factory() is None
    for k, v in _AZ.items():
        monkeypatch.setenv(k, v)
    assert callable(cnapp_server._marketplace_client_factory())
    monkeypatch.setenv("CNAPP_MARKETPLACE_PRODUCT_CODE", "prod-abc")      # now ambiguous
    assert cnapp_server._marketplace_client_factory() is None
    assert "more than one" in cnapp_server._marketplace_settings().problem
