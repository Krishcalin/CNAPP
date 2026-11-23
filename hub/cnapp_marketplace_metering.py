#!/usr/bin/env python3
"""cnapp_marketplace_metering.py — OPTIONAL marketplace usage emitter (AWS, Azure, Google Cloud).

Bills the Slice-1 metering signal — *accounts and scopes under management* — to exactly ONE
cloud marketplace, hourly:

  * **AWS Marketplace** — ``marketplacemetering:MeterUsage`` (the container/AMI self-hosted
    metering call), through an injected boto3 client.
  * **Azure Marketplace** — the Marketplace Metering Service ``usageEvent`` for a Kubernetes
    application's custom meter, through an injected client
    (``providers/azure_client.MarketplaceMeteringClient``).
  * **Google Cloud Marketplace** — Service Control ``services.check`` then ``services.report``
    for a Kubernetes app's usage metric, through an injected client
    (``providers/gcp_client.MarketplaceReporter``).

Red Hat has no metering here: Red Hat Marketplace closed on 1 April 2025 and Red Hat offers
no usage-metering API for third-party software, so an OpenShift install bills on the
vendor's own contract (``deploy/marketplace/redhat/README.md``).

THE BILLING UNIT IS ONE CONSTANT. ``DIMENSION`` is the AWS usage dimension, the Azure custom
meter id and the Google metric id; ``tests/test_marketplace_packaging.py`` holds the three
listings and this module to it. The quantity is the number of distinct accounts and scopes
that were under management (scanned) in the current billing month, reported every hour, so
each hour bills that many account-hours.

OPT-IN, EXACTLY ONE, OFF BY DEFAULT. ``settings_from_env`` decides which marketplace a hub
bills, from the billing identity each marketplace injects: an AWS product code, an Azure
extension resource id + plan id + managed-identity client id, a Google service name + the
mounted reporting secret. None of them set is the default and means no marketplace. More
than one set, an unknown selector, or an incomplete identity also means no marketplace, with
a ``problem`` the worker logs: a hub that might bill one customer twice, or bill a plan
nobody named, bills nothing and says why.

ONE EMISSION PER HOUR, ACROSS RESTARTS. ``emit_hourly`` records each delivered hour in the
metering ledger (``usage_events``, under ``LEDGER_WORKSPACE`` / ``LEDGER_METRIC``) and checks
it before sending, so a worker restarted inside an hour does not send that hour again. Each
marketplace de-duplicates the hour as well — AWS ``DuplicateRequestException``, Azure HTTP
409 with status ``Duplicate``, Google a deterministic (UUIDv5) ``operationId`` — and that is
the backstop when two workers race inside the same second. A ledger that cannot be read
means the hour is not sent: when the hub cannot tell whether it billed, it does not bill.

This module makes no network call and imports no SDK: every client is injected. The egress
each client makes is listed in NETWORK.md as an opt-in seam that is off by default.
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Dict, Mapping, Optional

from store.aws_state import make_scan_ts

#: The billable dimension. AWS usage dimension, Azure custom-meter id, Google metric id.
DIMENSION = "accounts_under_mgmt"
#: The marketplaces this hub can bill. Red Hat is deliberately absent (no metering API).
MARKETPLACES = ("aws", "azure", "gcp")
#: The metering events that make an account or scope "under management" for a month.
BILLABLE_METRICS = ("account.active", "scope.active")
#: Where a delivered hour is recorded. Not a workspace: no tenant's usage view shows it,
#: and it is never a billable metric, so it cannot change a quantity.
LEDGER_WORKSPACE = "__marketplace_ledger__"
LEDGER_METRIC = "marketplace.emitted"

#: Azure's own placeholder for a value the cluster extension injects at deploy time.
AZURE_PLACEHOLDER = "DONOTMODIFY"
_ARM_EXTENSION_ID = re.compile(
    r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/[^/]+/[^/]+/[^/]+"
    r"(/providers/Microsoft\.KubernetesConfiguration/extensions/[^/]+)?$", re.I)
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{12}$")
#: A Service Control service name is a DNS name (``<product>.endpoints.<project>.cloud.goog``).
SERVICE_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
#: The namespace the Google operation ids are derived in (a fixed, arbitrary UUID).
_GCP_OPERATION_NS = uuid.UUID("5b0c5d4e-8a37-4c1f-9c55-0e3f6d0b7a21")

#: The environment each marketplace's billing identity is read from.
ENV = {
    "aws": ("CNAPP_MARKETPLACE_PRODUCT_CODE",),
    "azure": ("CNAPP_MARKETPLACE_AZURE_RESOURCE_ID", "CNAPP_MARKETPLACE_AZURE_PLAN_ID",
              "CNAPP_MARKETPLACE_AZURE_CLIENT_ID"),
    "gcp": ("CNAPP_MARKETPLACE_GCP_SERVICE_NAME", "CNAPP_MARKETPLACE_GCP_SECRET_DIR"),
}
SELECTOR_ENV = "CNAPP_MARKETPLACE"


class MarketplaceError(RuntimeError):
    """A marketplace refused or could not take a usage record. The worker reports it and
    carries on: billing never stops scanning."""


@dataclass(frozen=True)
class Settings:
    """Which marketplace this hub bills, and the identity it bills under.

    ``marketplace`` is ``""`` when metering is off — the default, and the outcome of any
    ambiguous or incomplete configuration (``problem`` then says why)."""
    marketplace: str = ""
    billing: Dict[str, str] = field(default_factory=dict)
    problem: str = ""

    @property
    def enabled(self) -> bool:
        return bool(self.marketplace) and not self.problem


def _off(problem: str) -> Settings:
    return Settings("", {}, f"marketplace metering is off: {problem}")


def settings_from_env(environ: Mapping[str, str], *,
                      read_text: Optional[Callable[[str], str]] = None) -> Settings:
    """Decide which ONE marketplace this hub bills. Pure apart from ``read_text``, which
    reads the Google reporting secret's ``consumer-id`` file (the consumer id is not a
    secret: Google says it is passed verbatim to Service Control)."""
    def val(name: str) -> str:
        return str(environ.get(name) or "").strip()

    configured = [m for m in MARKETPLACES if any(val(n) for n in ENV[m])]
    selector = val(SELECTOR_ENV).lower()
    if selector and selector not in MARKETPLACES:
        return _off(f"{SELECTOR_ENV}={selector!r} is not one of {list(MARKETPLACES)}")
    if len(configured) > 1:
        return _off(f"billing settings for more than one marketplace are present "
                    f"({', '.join(configured)}); a hub bills exactly one")
    if selector and configured and configured != [selector]:
        return _off(f"{SELECTOR_ENV}={selector} but the billing settings present are "
                    f"for {configured[0]}")
    chosen = selector or (configured[0] if configured else "")
    if not chosen:
        return Settings()
    missing = [n for n in ENV[chosen] if not val(n)]
    if missing:
        return _off(f"{chosen} needs {', '.join(missing)}")

    if chosen == "aws":
        return Settings("aws", {"product_code": val("CNAPP_MARKETPLACE_PRODUCT_CODE")})

    if chosen == "azure":
        rid = val("CNAPP_MARKETPLACE_AZURE_RESOURCE_ID")
        plan = val("CNAPP_MARKETPLACE_AZURE_PLAN_ID")
        cid = val("CNAPP_MARKETPLACE_AZURE_CLIENT_ID")
        if AZURE_PLACEHOLDER in (rid, plan, cid):
            return _off("an Azure value still holds the DONOTMODIFY placeholder: the "
                        "cluster extension did not inject the billing identity")
        if not _ARM_EXTENSION_ID.match(rid):
            return _off("CNAPP_MARKETPLACE_AZURE_RESOURCE_ID is not an Azure Resource "
                        "Manager resource id")
        if not _GUID.match(cid):
            return _off("CNAPP_MARKETPLACE_AZURE_CLIENT_ID is not a managed-identity "
                        "client id (a GUID)")
        return Settings("azure", {"resource_uri": rid, "plan_id": plan, "client_id": cid})

    service = val("CNAPP_MARKETPLACE_GCP_SERVICE_NAME")
    secret_dir = val("CNAPP_MARKETPLACE_GCP_SECRET_DIR")
    if not SERVICE_NAME.match(service):
        return _off("CNAPP_MARKETPLACE_GCP_SERVICE_NAME is not a Service Control service "
                    "name")
    if read_text is None:
        return _off("the Google reporting secret's consumer-id could not be read")
    try:
        consumer = (read_text(secret_dir.rstrip("/") + "/consumer-id") or "").strip()
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                                   # noqa: BLE001
        return _off(f"the Google reporting secret's consumer-id could not be read "
                    f"({type(e).__name__})")
    if not consumer:
        return _off("the Google reporting secret's consumer-id is empty")
    return Settings("gcp", {"service_name": service, "consumer_id": consumer,
                            "secret_dir": secret_dir})


# ── the quantity ─────────────────────────────────────────────────────────────
def accounts_under_management(metering, *, period: Optional[str] = None) -> int:
    """The billable quantity for a month: the distinct accounts and scopes that were under
    management (``account.active`` / ``scope.active``) across every workspace — the MSSP
    operator's aggregate. An account counted in two workspaces in one month (moved between
    tenants) is one account. Reads the Slice-1 ledger only; no network call."""
    return int(metering.billable_units(BILLABLE_METRICS, period=period))


def _hour_start(epoch: int) -> int:
    return int(epoch) - int(epoch) % 3600


def _iso(epoch: int, *, z: bool = False) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S" + ("Z" if z else ""), time.gmtime(int(epoch)))


def _month(epoch: int) -> str:
    return make_scan_ts(int(epoch)).iso[:7]


# ── AWS ──────────────────────────────────────────────────────────────────────
def meter_hourly(metering, *, product_code: str, now_epoch: int, mp_client,
                 dimension: str = DIMENSION,
                 period: Optional[str] = None) -> dict:
    """Emit ONE hourly ``MeterUsage`` record for the current period's accounts under
    management. ``mp_client`` is a boto3 ``marketplacemetering`` client (injected so this is
    testable offline). AWS Marketplace hour-buckets ``MeterUsage`` and rejects a duplicate
    submission in the same hour (``DuplicateRequestException``), so a re-run within the hour
    is a safe no-op."""
    ts = make_scan_ts(int(now_epoch))
    period = period or ts.iso[:7]
    qty = accounts_under_management(metering, period=period)
    try:
        resp = mp_client.meter_usage(
            ProductCode=product_code,
            Timestamp=ts.epoch,
            UsageDimension=dimension,
            UsageQuantity=qty)
    except Exception as e:  # noqa: BLE001
        # AWS rejects a duplicate in the same hour with DuplicateRequestException — that IS
        # the intended idempotent no-op, so swallow it (identified by name to stay
        # decoupled from botocore's exception hierarchy).
        if type(e).__name__ == "DuplicateRequestException" or "DuplicateRequest" in str(e):
            return {"quantity": qty, "dimension": dimension, "period": period,
                    "metering_record_id": None, "duplicate": True}
        raise
    return {"quantity": qty, "dimension": dimension, "period": period,
            "metering_record_id": resp.get("MeteringRecordId"), "duplicate": False}


# ── Azure ────────────────────────────────────────────────────────────────────
def azure_usage_event(quantity: int, *, resource_uri: str, plan_id: str,
                      hour_start_epoch: int, dimension: str = DIMENSION) -> dict:
    """The Marketplace Metering Service usage event, with Microsoft's field names
    (``resourceUri`` is the ARM id of the Kubernetes application instance; the time is the
    UTC hour, in the format Microsoft's reference shows)."""
    return {"resourceUri": resource_uri, "quantity": float(quantity), "dimension": dimension,
            "effectiveStartTime": _iso(hour_start_epoch), "planId": plan_id}


def meter_hourly_azure(metering, *, resource_uri: str, plan_id: str, now_epoch: int,
                       client, dimension: str = DIMENSION) -> dict:
    """Emit ONE Azure usage event for the current UTC hour. ``client.post_usage_event``
    returns ``(status, body)``. Microsoft accepts one event per resource, dimension and
    hour and answers a second with HTTP 409 whose ``acceptedMessage.status`` is
    ``Duplicate``: that is the idempotent no-op. Any other answer raises
    ``MarketplaceError``. A zero quantity is not sent (it would bill nothing)."""
    start = _hour_start(now_epoch)
    period = _month(start)
    qty = accounts_under_management(metering, period=period)
    base = {"quantity": qty, "dimension": dimension, "period": period,
            "hour": _iso(start, z=True)}
    if qty <= 0:
        return dict(base, skipped="zero quantity: nothing to bill", duplicate=False)
    status, body = client.post_usage_event(azure_usage_event(
        qty, resource_uri=resource_uri, plan_id=plan_id, hour_start_epoch=start,
        dimension=dimension))
    body = body if isinstance(body, dict) else {}
    if status == 200 and body.get("status") == "Accepted":
        return dict(base, usage_event_id=body.get("usageEventId"), duplicate=False)
    accepted = ((body.get("additionalInfo") or {}).get("acceptedMessage") or {})
    if status == 409 and accepted.get("status") == "Duplicate":
        return dict(base, usage_event_id=accepted.get("usageEventId"), duplicate=True)
    raise MarketplaceError(
        "Azure Marketplace did not accept the usage event: HTTP %s %s %s" % (
            status, body.get("code") or body.get("status") or accepted.get("status") or "",
            str(body.get("message") or "")[:160]))


# ── Google Cloud ─────────────────────────────────────────────────────────────
def gcp_operation(quantity: int, *, service_name: str, consumer_id: str, start_epoch: int,
                  end_epoch: int, dimension: str = DIMENSION) -> dict:
    """A Service Control ``Operation`` carrying one hour of usage. The ``operationId`` is a
    UUIDv5 of (service, consumer, metric, hour) — what Google's Operation reference
    recommends when "an idempotent id is desirable for deduplication" — so a retry of the
    same hour carries the same id. The metric name is ``<service>/<metric id>``, as
    Google's billing agent (ubbagent) builds it."""
    op_id = str(uuid.uuid5(_GCP_OPERATION_NS,
                           f"{service_name}|{consumer_id}|{dimension}|{int(start_epoch)}"))
    return {"operationId": op_id, "operationName": "MonitorCloud hourly usage report",
            "consumerId": consumer_id,
            "startTime": _iso(start_epoch, z=True), "endTime": _iso(end_epoch, z=True),
            "metricValueSets": [{"metricName": f"{service_name}/{dimension}",
                                 "metricValues": [{"int64Value": str(int(quantity))}]}]}


def _gcp_window(now_epoch: int):
    """The hour that has just ended: Service Control takes an interval, and a report for
    an interval still running would claim usage that has not happened yet."""
    end = _hour_start(now_epoch)
    return end - 3600, end


def meter_hourly_gcp(metering, *, service_name: str, consumer_id: str, now_epoch: int,
                     client, dimension: str = DIMENSION) -> dict:
    """Report the hour that has just ended to Google Cloud Marketplace: ``services.check``
    first (Google's usage-reporting guide: report only when ``checkErrors`` is empty), then
    ``services.report`` with the same operation. Errors raise ``MarketplaceError``."""
    start, end = _gcp_window(now_epoch)
    period = _month(start)
    qty = accounts_under_management(metering, period=period)
    op = gcp_operation(qty, service_name=service_name, consumer_id=consumer_id,
                       start_epoch=start, end_epoch=end, dimension=dimension)
    checked = client.check(service_name, op) or {}
    errors = checked.get("checkErrors") or []
    if errors:
        raise MarketplaceError("Service Control check refused the consumer: " + ", ".join(
            sorted({str(e.get("code") or "?") for e in errors if isinstance(e, dict)})))
    reported = client.report(service_name, [op]) or {}
    if reported.get("reportErrors"):
        raise MarketplaceError("Service Control rejected the usage report: %s" % (
            str(reported.get("reportErrors"))[:200],))
    return {"quantity": qty, "dimension": dimension, "period": period,
            "hour": _iso(start, z=True), "operation_id": op["operationId"],
            "duplicate": False}


# ── one emission per hour, whichever marketplace ─────────────────────────────
def _bucket(marketplace: str, now_epoch: int) -> int:
    """The start of the hour an emission at ``now_epoch`` bills."""
    if marketplace == "gcp":
        return _gcp_window(now_epoch)[0]
    return _hour_start(now_epoch)


def ledger_key(marketplace: str, bucket_start: int, dimension: str = DIMENSION) -> str:
    return f"{marketplace}:{dimension}:{_iso(bucket_start)[:13]}"


def emit_hourly(metering, settings: Settings, *, now_epoch: int,
                client_factory: Callable[[], object]) -> dict:
    """Emit this hour's usage to the ONE configured marketplace, unless the ledger shows
    the hour was already delivered. The client is built only after the ledger says the hour
    is open, and the hour is recorded only once the marketplace has accepted it (or said it
    already had it). Raises on a refusal or an unreadable ledger; the worker reports it."""
    if not settings.enabled or settings.marketplace not in MARKETPLACES:
        raise MarketplaceError(settings.problem or "no marketplace is configured")
    mp, billing = settings.marketplace, settings.billing
    bucket = _bucket(mp, now_epoch)
    key = ledger_key(mp, bucket)
    if metering.has_event(LEDGER_WORKSPACE, LEDGER_METRIC, key):
        return {"marketplace": mp, "dimension": DIMENSION, "hour": _iso(bucket, z=True),
                "quantity": None, "duplicate": True,
                "skipped": "this hour was already emitted (ledger)"}
    client = client_factory()
    if mp == "aws":
        out = meter_hourly(metering, product_code=billing["product_code"],
                           now_epoch=now_epoch, mp_client=client)
    elif mp == "azure":
        out = meter_hourly_azure(metering, resource_uri=billing["resource_uri"],
                                 plan_id=billing["plan_id"], now_epoch=now_epoch,
                                 client=client)
    else:
        out = meter_hourly_gcp(metering, service_name=billing["service_name"],
                               consumer_id=billing["consumer_id"], now_epoch=now_epoch,
                               client=client)
    out = dict(out, marketplace=mp)
    if not out.get("skipped"):
        metering.record(LEDGER_WORKSPACE, LEDGER_METRIC, event_key=key, now_epoch=bucket,
                        quantity=int(out.get("quantity") or 0),
                        meta={k: out.get(k) for k in ("metering_record_id", "usage_event_id",
                                                      "operation_id", "duplicate")
                              if out.get(k) is not None})
    return out
