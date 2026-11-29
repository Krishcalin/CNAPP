#!/usr/bin/env python3
"""
cnapp_worker.py — async scan-job execution for the hosted CNAPP (Phase 8).

Drains queued scan jobs off the request path. For each job it: assumes the spoke
role, PRE-VALIDATES the credentials with sts:GetCallerIdentity, runs the unchanged
engine, and persists the serialized result — while trapping two failure modes that
would otherwise kill a long-lived worker:

  1. The engine calls ``sys.exit(2)`` on a credential/connect failure
     (aws_live_scanner.py run()); we catch ``SystemExit`` and convert it to a
     FAILED job instead of terminating the worker process.
  2. A pre-validation failure (revoked role, wrong account) is turned into a FAILED
     job + a 'denied' onboarding status, so the engine is never even invoked.

One AWSLiveScanner per job — the engine is stateful (mutates self.region, caches
clients on the session) and NOT safe to share across concurrent jobs.

Pure/offline-testable: the worker takes a PlatformService whose collaborators are
injected; a test drives it with a fake scan_runner + session_factory.
"""

from __future__ import annotations

import contextlib
import dataclasses
import threading
from typing import Callable, List, NamedTuple, Optional, Set

from engine import aws_partition, cnapp_provider
from hub import cnapp_onboarding, cnapp_registry, cnapp_validate
from hub.cnapp_service import ScanSpec, net_index_block, provider_registry, serialize_scanner


def _net_index(sc) -> dict:
    """The scan's address index, stored beside it for firewall / proxy log ingest (P7.4).
    Best-effort: an index that cannot be built leaves the scan exactly as it was, and an
    ingest against it says the scan carries no index."""
    try:
        return net_index_block(sc)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:                                 # noqa: BLE001
        return {}


def _scope_fields(svc, scope_uid: str) -> dict:
    """Contract v2's provider fields (provider, environment, scope_uid, scope_path),
    stored with the scan so the payload says which scope it describes. From the hub's
    records (``PlatformService.scope_fields``); a service without the method stores none."""
    fn = getattr(svc, "scope_fields", None)
    return fn(scope_uid) if callable(fn) else {}


def _surface_history(svc, scope_uid: str, scan_id: str) -> None:
    """Fold the scan just stored into the scope's surface history (attack surface
    feature 4). Best-effort, like the lifecycle store: a history error never fails a
    scan, and the digest then carries no surface changes for it."""
    record = getattr(svc, "record_surface_history", None)
    if not callable(record):
        return
    try:
        record(scope_uid, scan_id=scan_id)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:                                 # noqa: BLE001
        pass


def _collection_switches(svc, spec: ScanSpec) -> ScanSpec:
    """Federation facts and Identity Center are ON by default since contract v2. The
    hub's off switches (CNAPP_AWS_FEDERATION_FACTS=0, CNAPP_AWS_IDENTITY_CENTER=0) are the
    operator's: when the hub says off, the scan is off, whatever the spec defaulted to."""
    if not getattr(svc, "aws_federation_facts", True) and spec.federation_facts:
        spec = dataclasses.replace(spec, federation_facts=False)
    if not getattr(svc, "aws_identity_center", True) and spec.identity_center:
        spec = dataclasses.replace(spec, identity_center=False)
    return spec


#: The hub_health component a refusal of the hub's own AWS call is recorded against.
HUB_ASSUME_ROLE = "aws.assume_role"
#: How many other active accounts the worker tries, at most, to confirm that the hub's
#: own identity still works before it believes one account's refusal (review R-54).
CONTROL_PROBES = 2
#: How many denied accounts one tick re-validates, at most.
REVALIDATE_PER_TICK = 50


class PartitionNotConfigured(ValueError):
    """The hub has no identity in the AWS partition an account lives in (P0.9, D16).

    Deliberately NOT a refusal (``_is_refusal`` does not know its name): it is the hub's
    configuration, and nothing about it tells us anything about the customer's trust, so
    the job fails and the account's onboarding status is left alone."""


def _account_partition(acct: dict) -> str:
    """An account's AWS partition: its role ARN's, else its first enabled region's, else
    commercial — every account onboarded before P0.9. A bare role NAME (which
    ``assume_role_session`` accepts) carries no partition, so the regions decide."""
    if str(acct.get("role_arn") or "").startswith("arn:"):
        return aws_partition.partition_of_arn(acct["role_arn"])
    for r in acct.get("enabled_regions") or []:
        try:
            return aws_partition.partition_for_region(r)
        except aws_partition.UnsupportedPartition:
            continue
    return aws_partition.COMMERCIAL


def _fallback_role_arn(account_id: str, acct: dict, role_name: str) -> str:
    """The role ARN of an account the registry stored none for, in ITS partition."""
    return aws_partition.role_arn(account_id, role_name, _account_partition(acct))


def _account_region(acct: dict, region: str) -> str:
    """``region`` when it is in the account's partition (always so for a commercial
    account and a commercial default, which keeps every existing call unchanged); else the
    account's own home region, because a GovCloud or China role is reachable only through
    its own partition's endpoints."""
    partition = _account_partition(acct)
    try:
        if aws_partition.partition_for_region(region) == partition:
            return region
    except aws_partition.UnsupportedPartition:
        pass
    return aws_partition.home_region(partition, acct.get("enabled_regions"))


#: Error codes that mean AWS ANSWERED AND SAID NO. Only these justify marking a
#: customer's account 'denied'; see `_is_refusal`.
_REFUSAL_CODES = frozenset({
    "AccessDenied", "AccessDeniedException", "AuthFailure", "NotAuthorized",
    "UnauthorizedOperation", "UnauthorizedAccess",
})


def _is_refusal(exc) -> bool:
    """True only when AWS answered and refused us.

    DENIAL IS THE EXCEPTION, NOT THE DEFAULT, and the asymmetry is the whole reason
    this function exists. `run_scan_job` used to pass `deny=True` for ANY exception
    out of `session_factory` or the credential pre-check, so a throttle, a DNS blip
    or an STS timeout set the account to 'denied' — and `trigger_scan` enqueues only
    ACTIVE accounts, so that account was never scanned again until somebody
    re-onboarded it. A single bad minute could silently stop monitoring an estate.

    The two mistakes do not cost the same:

      * a transient failure wrongly DENIED removes the account from every future
        scan, quietly, and nothing in the product ever revisits it;
      * a genuine refusal wrongly RETRIED simply fails again on the next tick, in
        the open, with the job record saying why.

    So anything unrecognised is treated as transient. A botocore `ClientError`
    carries its code in `response["Error"]["Code"]`; without one, the exception's
    own type name is tried, which keeps this working when boto3 is absent (the
    import is optional — see `aws_live_scanner`).
    """
    code = ""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = str((response.get("Error") or {}).get("Code") or "")
    return (code or type(exc).__name__) in _REFUSAL_CODES


class _Outcome(NamedTuple):
    """What building and checking one account's session established.

    ``kind`` is ``ok``, ``mismatch`` (the session landed in another account: a fact
    about the customer's configuration), ``refused`` (AWS answered no, which reads the
    same whether the customer's trust policy or the hub's own policy said it) or
    ``transient`` (nothing was learned)."""
    kind: str
    reason: str = ""
    code: str = ""
    observed: str = ""
    session: object = None


def _pre_validate(session, account_id: str) -> _Outcome:
    """Confirm the assumed session actually points at ``account_id``. Fails CLOSED: an
    empty or unknown observed account is a failure, never a pass.

    THE FAILURES ARE NOT THE SAME FACT. A session that authenticates into the WRONG
    account is a statement about the customer's configuration (``mismatch``). An STS
    call that could not complete says nothing about them at all (``transient``). A
    refused one (``refused``) may be either side's policy: a VPC endpoint policy on the
    hub's STS endpoint refuses every account's check at once.
    """
    try:
        sts = session.client("sts")
        observed = str((sts.get_caller_identity() or {}).get("Account", "") or "")
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                           # noqa: BLE001
        return _Outcome("refused" if _is_refusal(e) else "transient",
                        f"credential check failed: {type(e).__name__}: {e}",
                        cnapp_validate._error_code(e))
    if observed != account_id:
        return _Outcome("mismatch", f"assumed session is account {observed or '<unknown>'}, "
                        f"expected {account_id}", "AccountMismatch", observed)
    return _Outcome("ok", observed=observed, session=session)


def _open_verified(svc, account_id: str) -> _Outcome:
    """Assume ``account_id``'s role and confirm the session's identity. Never raises for
    an AWS failure; the outcome says what was learned."""
    try:
        session = svc.session_factory(account_id)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                            # noqa: BLE001
        return _Outcome("refused" if _is_refusal(e) else "transient",
                        f"could not assume role: {type(e).__name__}: {e}",
                        cnapp_validate._error_code(e))
    return _pre_validate(session, account_id)


class _Refusal(NamedTuple):
    account_id: str
    reason: str
    code: str


@dataclasses.dataclass
class Refusals:
    """One drain's evidence about AWS refusing the hub (review R-54).

    ``verified``: accounts whose session the hub built and verified in this drain, so
    proof that the hub's own identity can assume roles. ``refused``: accounts whose
    refusal is not yet believed. ``settled``: what ``_settle_refusals`` decided."""
    verified: Set[str] = dataclasses.field(default_factory=set)
    refused: List[_Refusal] = dataclasses.field(default_factory=list)
    settled: Optional[dict] = None


def _record_connection(svc, account_id: str, acct: dict, out: _Outcome, now: int) -> None:
    """Write what the worker learned about a connection into ``connection_health``, the
    table ``health_due`` schedules re-validation from. A denial is recorded as
    unauthorized, so its next check backs off on ``cnapp_validate.cadence``; best-effort,
    because bookkeeping must never fail the job or the tick."""
    record = getattr(svc.registry, "record_health", None)
    if not callable(record):
        return
    health = {"ok": cnapp_validate.ConnectionHealth.HEALTHY,
              "transient": cnapp_validate.ConnectionHealth.VALIDATING}.get(
        out.kind, cnapp_validate.ConnectionHealth.UNAUTHORIZED)
    role_arn = (acct or {}).get("role_arn") or _fallback_role_arn(
        account_id, acct or {}, cnapp_onboarding.ROLE_NAME)
    detail = out.reason or "the scan worker assumed the role and confirmed the account"
    # The region the connection lives in, as validation records it (P0.9c): a GovCloud
    # account's row used to say us-east-1, a region its role cannot be reached from.
    try:
        region = _account_region(acct or {}, "us-east-1")
    except aws_partition.UnsupportedPartition:
        region = "us-east-1"
    result = cnapp_validate.ValidationResult(
        expected_account_id=account_id, role_arn=role_arn, region=region,
        org_mode=False, observed_account_id=out.observed or None, health=health,
        ok=out.kind == "ok", summary=detail,
        checks=[cnapp_validate.CheckResult(
            "assume_role", "ok" if out.kind == "ok" else "fail", detail,
            error_code=out.code or None)])
    try:
        record(account_id, role_arn, result, now, region=region)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:                                 # noqa: BLE001
        pass


def _record_hub(svc, *, ok: bool, detail: str) -> Optional[dict]:
    record = getattr(svc.registry, "record_hub_health", None)
    if not callable(record):
        return None
    try:
        return record(HUB_ASSUME_ROLE, ok=ok, detail=detail, now_epoch=svc.clock())
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:                                 # noqa: BLE001
        return None


def _deny(svc, account_id: str, out: _Outcome) -> bool:
    """Deny an account that is still active, and give it a re-validation date."""
    acct = svc.registry.get_account(account_id)
    if not acct or acct.get("onboarding_status") != "active":
        return False
    now = svc.clock()
    svc.registry.set_onboarding_status(account_id, "denied", now)
    _record_connection(svc, account_id, acct, out, now)
    return True


def _probe_control(svc, exclude: Set[str]):
    """Try to build and verify a session for an active account outside ``exclude``, the
    most recently scanned first. Returns ``(account_id or None, [what each try found])``."""
    try:
        accounts = svc.registry.list_accounts(onboarding_status="active")
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:                                 # noqa: BLE001
        return None, []
    candidates = sorted((a for a in accounts if a["account_id"] not in exclude),
                        key=lambda a: (-(a.get("last_scan_at") or 0), a["account_id"]))
    probed = []
    for a in candidates[:CONTROL_PROBES]:
        out = _open_verified(svc, a["account_id"])
        probed.append({"account_id": a["account_id"], "outcome": out.kind})
        if out.kind == "ok":
            return a["account_id"], probed
    return None, probed


def _settle_refusals(svc, ledger: Refusals) -> Optional[dict]:
    """Decide whose fault this drain's refusals were (review R-54).

    THE RULE. ``AccessDenied`` on ``sts:AssumeRole`` is byte-identical whether the
    customer's trust policy refused the hub or the hub's own identity policy (or an SCP
    over the hub, or its STS endpoint policy) refused the call. So one account's refusal
    is believed only against a CONTROL: a second, independent account whose session the
    hub built and verified, in this drain or by a probe now. That proves the hub's own
    side works at the same moment, and the refusal is the account's. Without a control,
    because every account tried was refused or there is no other account, the refusal
    is presumed to be the hub's: no account is denied, the jobs have already failed, the
    problem is recorded in ``hub_health``, and the accounts stay active, so the scheduler
    tries them again on a later tick after the failed-scan backoff.

    The asymmetry is the one ``_is_refusal`` states: an account wrongly denied stops being
    scanned, while a refusal wrongly retried fails again in the open. A denial made here
    is also not final: it writes a ``connection_health`` row, and ``revalidate_denied``
    retries it on the backoff, so an account denied by a hub fault the control could not
    see (a hub policy that excludes only some accounts) comes back by itself."""
    if not ledger.refused:
        if ledger.verified:
            cur = (svc.registry.hub_health(HUB_ASSUME_ROLE)
                   if callable(getattr(svc.registry, "hub_health", None)) else [])
            if cur and cur[0].get("status") == "failing":
                _record_hub(svc, ok=True, detail="the hub assumed and verified a role again")
        return None
    refused = {r.account_id for r in ledger.refused}
    control = next(iter(sorted(ledger.verified - refused)), None)
    probed: list = []
    if control is None:
        control, probed = _probe_control(svc, refused)
    if control is None:
        tried = len(refused) + len(probed)
        detail = (f"AWS refused the hub for every account it tried ({tried}), so the hub's "
                  f"own identity could not be confirmed. This is presumed to be a fault on the "
                  f"hub side. Check the hub role's identity policy, any SCP over the hub "
                  f"account and the STS endpoint policy. No account was denied. Each is "
                  f"retried on a later tick.")
        return {"hub_fault": True, "refused": sorted(refused), "denied": [],
                "control": None, "probed": probed,
                "hub_health": _record_hub(svc, ok=False, detail=detail)}
    denied = [r.account_id for r in ledger.refused
              if _deny(svc, r.account_id, _Outcome("refused", r.reason, r.code))]
    _record_hub(svc, ok=True, detail=f"the hub's identity was confirmed against {control}")
    return {"hub_fault": False, "refused": sorted(refused), "denied": denied,
            "control": control, "probed": probed}


def _persist_sidescan_sboms(svc, account_id: str, sc) -> None:
    """Persist each DETECTED workload SBOM (``sc.sidescan_sboms``) through the same ingest ->
    snapshot lane the registry path uses. Best-effort per SBOM: a persistence error on one
    workload never fails the job or stops the others."""
    for _sbom in getattr(sc, "sidescan_sboms", None) or []:
        try:
            svc.ingest_document(account_id, doc=_sbom["doc"],
                                source_tool=_sbom.get("source") or "sidescan",
                                target_resource=_sbom["node_id"])
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            pass


def _claim_validated(svc, subject: str) -> None:
    """The hub just reached this account or root scope with the trust its workspace
    deployed: that is the proof an onboarding claim waits for (review 2026-11-22, A-6).
    Bookkeeping, so a failure here never fails the validation or the scan that proved it;
    the claim is brought up to date the next time it is read."""
    note = getattr(svc, "claim_validated", None)
    if not callable(note):
        return
    try:
        note(subject)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:                                 # noqa: BLE001
        pass


def _workspace_hold(svc, scope_key: str) -> Optional[str]:
    """Why this account's or scope's workspace takes no scan (it is suspended or
    archived), or None. A service without the method (a test double) holds nothing."""
    block = getattr(svc, "scope_block", None)
    why = block(scope_key) if callable(block) else None
    return f"not scanned: {why}" if why else None


def _holds_job(svc, job_id: str, lost: Optional[threading.Event]) -> bool:
    """True while this worker still owns ``job_id``: its lease has not been seen to fail,
    and renewing it now succeeds (the job is still ``running``).

    Called immediately before each thing a finished scan writes outside the job row (the
    stored result, the lifecycle fold, SBOM snapshots, notifications). A successful
    renewal moves the job's heartbeat to now, so a reaper on a consistent clock cannot fail
    it for another full lease, far longer than any of those writes. A registry with no
    lease (a test double) holds every job.

    A renewal that RAISES cannot confirm the job is still ours, so it counts as lost:
    storing a result the platform may have handed to another worker is the worse mistake.
    The job is then reaped after its lease and the account scheduled again."""
    if lost is not None and lost.is_set():
        return False
    beat = getattr(svc.registry, "heartbeat", None)
    if not callable(beat):
        return True
    try:
        return beat(job_id, svc.clock()) is not False
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:                                 # noqa: BLE001
        return False


def run_scan_job(svc, job: dict, *, spec: ScanSpec = None,
                 lease: Optional[threading.Event] = None,
                 refusals: Optional[Refusals] = None) -> dict:
    """Execute one scan job end-to-end and persist its outcome. Returns the terminal
    job record. Never raises for an expected AWS/engine failure — those become a
    FAILED job. ``job`` is a scan_jobs row dict ({job_id, account_id, ...}).

    A WORKER THAT HAS LOST ITS JOB WRITES NOTHING (review R-30). When the reaper fails a
    job whose heartbeats stopped landing (a DB partition, a frozen pod, a skewed clock),
    the account is scheduled again and another worker scans it. The first worker used to
    finish anyway: it stored its older payload as "latest", folded it into the lifecycle as
    the newest scan (resolving what the second scan had found), notified, flipped the
    failed job back to ``done`` and stamped ``last_scan_at``. Now every such write is
    preceded by ``_holds_job``, and the terminal record only finishes a RUNNING job.
    ``lease`` is the flag ``_lease`` sets when a renewal finds the job gone.

    A REFUSAL IS NOT BELIEVED ON ITS OWN (review R-54). AWS refusing the hub fails the
    job, but whether the account is denied is decided by ``_settle_refusals`` against a
    second account: once per drain when ``refusals`` is the drain's ledger, or right
    here when the job runs alone."""
    spec = spec or ScanSpec()
    account_id = job["account_id"]
    job_id = job["job_id"]
    # The job's account IS the scope, and the scope is what picks the provider plugin
    # (cnapp_service.default_scan_runner -> cnapp_provider.ProviderRegistry.for_scope).
    if spec.scope_uid is None:
        spec = dataclasses.replace(spec, scope_uid=account_id)
    # A non-AWS provider matches its OS inventory against the hub's vulnerability bundle
    # itself (GCP, engine/gcp_osvuln), so the bundle rides on the spec. The AWS engine
    # takes its bundle through its own arguments, and its spec stays byte-identical.
    if spec.vuln_bundle is None and spec.scope_uid and callable(getattr(svc, "_vuln_bundle", None)):
        from engine import cnapp_ref
        if cnapp_ref.provider_of_scope(spec.scope_uid) != "aws":
            spec = dataclasses.replace(spec, vuln_bundle=svc._vuln_bundle())
    spec = _collection_switches(svc, spec)
    now = svc.clock()
    if job.get("status") != "running":           # claimed jobs are already running
        if svc.registry.record_scan_job(account_id, job_id, "running", now_epoch=now,
                                        started_at=now) is False:
            # Not queued any more: another worker claimed it, or it already ended.
            return svc.registry.get_scan_job(job_id)

    def lost() -> dict:
        """The job is no longer ours: report what the platform recorded, change nothing."""
        return svc.registry.get_scan_job(job_id)

    def fail(reason: str, *, deny: Optional[_Outcome] = None,
             refused: Optional[_Outcome] = None) -> dict:
        end = svc.clock()
        applied = svc.registry.record_scan_job(account_id, job_id, "error", now_epoch=end,
                                               finished_at=end, error=reason[:500])
        # A job the reaper already failed is another worker's account now: what this
        # worker saw does not change the account's onboarding status.
        if applied is not False:
            if deny is not None:
                _deny(svc, account_id, deny)
            elif refused is not None:
                ledger = refusals if refusals is not None else Refusals()
                ledger.refused.append(_Refusal(account_id, refused.reason, refused.code))
                if refusals is None:                  # alone: settle against a probe now
                    ledger.settled = _guarded(lambda: _settle_refusals(svc, ledger))
        return svc.registry.get_scan_job(job_id)

    # 0. re-check the account is still active (it may have been disabled/denied
    #    between enqueue and execution). A non-deny abort — a transient disable
    #    must not itself flip the account to 'denied'.
    acct = svc.registry.get_account(account_id)
    if not acct or acct.get("onboarding_status") != "active":
        status = acct.get("onboarding_status") if acct else "missing"
        return fail(f"account no longer active (status={status}) — skipping scan")

    # 0'. A SUSPENDED OR ARCHIVED WORKSPACE IS NOT SCANNED (review 2026-11-22, A-3). The
    #     scheduler does not queue for one, so this is a job queued before the status
    #     changed. It ends as a FAILED job that says why, never as a scan that ran and
    #     found nothing, and it says nothing about the customer's trust.
    held = _workspace_hold(svc, account_id)
    if held:
        return fail(held)

    # 0a. A SOVEREIGN ACCOUNT IS SCANNED FROM ITS OWN PARTITION (P0.9). The default spec
    #     says us-east-1, which a GovCloud session cannot call; its home region is used
    #     instead. A commercial account's spec is untouched, so its scan is byte-identical.
    if spec.scope_uid == account_id:
        try:
            home = _account_region(acct, spec.region)
        except aws_partition.UnsupportedPartition as e:
            return fail(f"hub cannot scan this account's partition: {e}")
        if home != spec.region:
            spec = dataclasses.replace(spec, region=home)

    # 0b. OUR CONFIGURATION IS NOT THE CUSTOMER'S FAULT. `session_factory` is
    #     Optional and defaults to None, and hub/cnapp_server.py build_service()
    #     did not set it — so the call below raised TypeError, the handler treated
    #     it as an assume-role failure, and `deny=True` set the account to 'denied'.
    #     'denied' means "we asked AWS and were refused", and it also drops the
    #     account out of `trigger_scan`'s ACTIVE set: one misconfigured worker run
    #     permanently stopped scanning every account it touched. A hub that cannot
    #     build a session has learned nothing about the customer's trust policy, so
    #     the job fails and the onboarding status is left exactly as it was.
    if not callable(getattr(svc, "session_factory", None)):
        return fail("hub misconfigured: no session_factory is wired, so no role "
                    "can be assumed. The account's onboarding status is unchanged")

    # 1-2. build the assumed-role session and confirm its identity before the
    #      (expensive) scan. A throttle or a network blip is our problem or nobody's and
    #      denies nothing; a session in the WRONG account is the customer's configuration
    #      and denies; an AWS refusal is believed only against a second account (R-54).
    out = _open_verified(svc, account_id)
    if out.kind == "mismatch":
        return fail(out.reason, deny=out)
    if out.kind == "refused":
        return fail(out.reason, refused=out)
    if out.kind != "ok":
        return fail(out.reason)
    if refusals is not None:
        refusals.verified.add(account_id)
    session = out.session

    # 3. run the engine, trapping its sys.exit(2) (but never KeyboardInterrupt)
    try:
        sc = svc.scan_runner(session, spec)
    except SystemExit as e:
        return fail(f"engine exit {getattr(e, 'code', '?')} (credential/connect failure)")
    except KeyboardInterrupt:
        raise
    except Exception as e:                            # noqa: BLE001
        return fail(f"scan error: {type(e).__name__}: {e}")

    # 4. persist results + stamp the account's last_scan_at (terminal 'done').
    #    Capture the PREVIOUS payload first (for the digest's compliance delta) before
    #    results.put overwrites it. Only while the job is still ours (R-30).
    if not _holds_job(svc, job_id, lease):
        return lost()
    try:
        prev_payload = svc.results.get_latest(account_id) if getattr(svc, "state", None) else None
        payload = {**serialize_scanner(sc), **_net_index(sc),
                   **_scope_fields(svc, account_id)}
        svc.results.put(account_id, payload)
        _request_estate(svc, account_id)
        findings = payload.get("summary", {}).get("FAIL", 0)
        _surface_history(svc, account_id, job_id)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                            # noqa: BLE001
        return fail(f"result persistence error: {type(e).__name__}: {e}")

    # 4.5 best-effort: fold this scan into the lifecycle store (drift / trend / MTTR).
    #     After the expensive AWS work; wrapped so a state error never fails a 'done' job.
    drift = None
    became_reachable: list = []
    scan_epoch = svc.clock()
    if getattr(svc, "state", None) is not None:
        if not _holds_job(svc, job_id, lease):
            return lost()
        try:
            drift = svc.record_lifecycle(account_id, payload, scan_id=job_id, scan_epoch=scan_epoch)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            drift = None
        # 4.6 re-rank ingested CVEs against the FRESH graph_full; capture the
        #     newly-reachable delta for the drift digest. Best-effort / fail-open.
        try:
            became_reachable = svc.refresh_vuln_reachability(account_id).get("became_reachable", [])
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            became_reachable = []

    # 4.7 best-effort: persist any registry-pulled image SBOMs (Slice-5 Tier B) as durable
    #     snapshots so diff / license / VEX apply. Read-only (works off the pulled SBOM +
    #     stored graph); a persistence error must NEVER fail a 'done' job. 4.7 and 4.8
    #     write snapshots, so they too run only while the job is still ours.
    if (getattr(svc, "state", None) is not None
            and (getattr(sc, "registry_sboms", None) or getattr(sc, "sidescan_sboms", None))
            and not _holds_job(svc, job_id, lease)):
        return lost()
    if getattr(svc, "state", None) is not None and getattr(sc, "registry_sboms", None):
        for _sbom in sc.registry_sboms:
            try:
                svc.ingest_document(account_id, doc=_sbom["doc"],
                                    source_tool="ecr-sidescan", target_resource=_sbom["node_id"])
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:                             # noqa: BLE001
                pass

    # 4.8 best-effort: persist DETECTED workload SBOMs from the agentless side-scan of
    #     running EC2/EBS instances + Lambda artifacts (SBOM detection). Same ingest ->
    #     snapshot lane as the registry path; a persistence error never fails a done job.
    if getattr(svc, "state", None) is not None and getattr(sc, "sidescan_sboms", None):
        _persist_sidescan_sboms(svc, account_id, sc)

    # 5. best-effort: fire enabled connectors — the per-finding queue AND (if we have a
    #    drift dict) one drift-digest per scan. A dead/slow receiver or any notify error
    #    must NEVER fail a completed job, so each is wrapped + swallowed.
    if getattr(svc, "connectors", None) is not None:
        if not _holds_job(svc, job_id, lease):
            return lost()
        try:
            svc.notify_account(account_id)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            pass
        if drift is not None:
            try:
                svc.notify_digest(account_id, drift, scan_id=job_id, scan_epoch=scan_epoch,
                                  prev_payload=prev_payload, became_reachable=became_reachable)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:                         # noqa: BLE001
                pass

    # 5.5 best-effort: the finding workflow (parity plan P0.5). Annotations and
    #     rule-driven tickets/notifications only; it never resolves anything, and a rule
    #     error must never fail a completed job. Idempotent per (rule, action, finding).
    if getattr(svc, "workflow", None) is not None:
        if not _holds_job(svc, job_id, lease):
            return lost()
        try:
            svc.run_workflow(account_id, scan_id=job_id)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            pass

    end = svc.clock()
    if svc.registry.record_scan_job(account_id, job_id, "done", now_epoch=end,
                                    finished_at=end, findings_count=findings) is False:
        return lost()                                 # reaped while finishing: not a scan
    # 6. best-effort: meter the completed scan (billable account.active gauge). Wrapped +
    #    swallowed like the connector block — metering must NEVER fail a completed job.
    if getattr(svc, "metering", None) is not None:
        try:
            resources = len((payload.get("graph_full") or {}).get("nodes", []))
            svc.meter_scan_completed(account_id, job_id, findings=findings, resources=resources)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            pass
    return svc.registry.get_scan_job(job_id)


@contextlib.contextmanager
def _lease(beat: Callable[[], object], every: Optional[float] = None):
    """Renew a claimed job's lease every ``every`` seconds while the block runs, from a
    daemon thread, because a scan is one long blocking call. The reaper
    (``cnapp_registry.reap_stale``) fails a job whose renewals stopped.

    Yields a ``threading.Event`` that is SET once a renewal reports the job is no longer
    running (``beat()`` returned False: the reaper failed it). Renewal stops then, and the
    job's runner checks the flag before it writes anything (review R-30); a lost lease used
    to be swallowed here, so a reaped worker carried on as if nothing had happened. A
    renewal that RAISES (a dropped connection) says nothing about the job and is still
    swallowed: a heartbeat must never fail the scan it is keeping alive."""
    every = cnapp_registry.HEARTBEAT_SECONDS if every is None else every
    stop = threading.Event()
    lost = threading.Event()

    def renew():
        while not stop.wait(every):
            try:
                if beat() is False:
                    lost.set()
                    return
            except Exception:                         # noqa: BLE001
                pass
    t = threading.Thread(target=renew, name="overwatch-lease", daemon=True)
    t.start()
    try:
        yield lost
    finally:
        stop.set()
        t.join(timeout=5)


def _request_estate(svc, key: str) -> None:
    """A scope's graph was just stored: ask for its workspace's estate to be recomputed.
    This only WARMS the materialised estate (a request computes a cold one itself), so a
    failure here must never fail the scan that has already been stored."""
    try:
        svc.request_estate(key)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:                                 # noqa: BLE001
        pass


def run_scope_job(svc, job: dict) -> dict:
    """Scan one non-AWS scope through its provider plugin and record the outcome on the
    job and on the connection. Returns the terminal job record. Like ``run_scan_job``, an
    expected failure becomes a failed job, never an exception.

    WHAT EACH FAILURE DOES TO THE CONNECTION. A token for another tenant
    (``IdentityMismatch``) marks it denied: the trust is wrong. An error the plugin
    classifies as ``unauthorized`` marks its health unauthorized. Anything else, a
    throttle included, marks it degraded and never denied. A scan that completes marks
    it active and healthy, or degraded when the scan's coverage was incomplete."""
    job_id, scope_uid = job["job_id"], job["scope_uid"]
    store = svc.scopes
    conn = None

    def fail(reason: str, *, health: Optional[str] = None,
             status: Optional[str] = None) -> dict:
        if conn is not None and health:
            store.set_connection_health(conn["connection_id"], health=health,
                                        detail=reason, status=status, now=svc.clock())
        return store.finish_scan(job_id, "error", now=svc.clock(), error=reason)

    scope = store.get_scope(scope_uid)
    if scope is None:
        return fail("the scope no longer exists")
    conn = store.connection_for_scan(scope["connection_id"])
    if conn is None:
        return fail("the scope's connection no longer exists")
    if conn["status"] == "disabled":
        return fail("the scope's connection is disabled")
    held = _workspace_hold(svc, scope_uid)        # as in run_scan_job (A-3)
    if held:
        return fail(held)
    try:
        plugin = provider_registry().for_scope(scope_uid)
    except cnapp_provider.UnknownProvider as e:
        return fail(str(e))

    def health_of(e: BaseException) -> str:
        cls = getattr(plugin, "classify_error", lambda _e: "transient")(e)
        return "unauthorized" if cls == "unauthorized" else "degraded"

    try:
        session = svc.scope_session_factory(plugin, conn, scope_uid)
    except cnapp_provider.IdentityMismatch as e:
        return fail(str(e), health="unauthorized", status="denied")
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                            # noqa: BLE001
        return fail(f"could not open a session: {type(e).__name__}: {e}", health=health_of(e))
    # A non-AWS plugin matches its OS inventory against the hub's vulnerability bundle
    # itself (GCP, engine/gcp_osvuln), so the bundle rides on the request: this queue is
    # the only path a scope scan takes, and without it the own match never runs. A bundle
    # the hub cannot load is the hub's fault, not the connection's: the scan runs without
    # it, and the CVE checks say "not established" rather than the job failing.
    bundle = None
    if callable(getattr(svc, "_vuln_bundle", None)):
        try:
            bundle = svc._vuln_bundle()
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            bundle = None
    # A Kubernetes cluster's pushed audit activity (P0.11 follow-up) rides the request the
    # same way. Unreadable is the hub's fault: the scan runs without it, as with no feed.
    k8s_activity = None
    if callable(getattr(svc, "k8s_audit_activity", None)):
        try:
            from engine import cnapp_ref
            if cnapp_ref.provider_of_scope(scope_uid) == "kubernetes":
                k8s_activity = svc.k8s_audit_activity(scope_uid)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            k8s_activity = None
    # What the cluster's in-cluster runner pushed (P2.4) rides the request too. Unlike the
    # audit feed, a store the hub cannot read is NOT treated as "no runner": reports may be
    # there, so every runner check becomes a stated gap rather than "not established".
    k8s_runner_facts = None
    if callable(getattr(svc, "k8s_runner_facts", None)):
        from engine import cnapp_ref, k8s_runner
        if cnapp_ref.provider_of_scope(scope_uid) == "kubernetes":
            try:
                k8s_runner_facts = svc.k8s_runner_facts(scope_uid)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as e:                    # noqa: BLE001
                k8s_runner_facts = k8s_runner.RunnerFacts(
                    state="read", now=svc.clock(),
                    cluster_gap=f"the hub could not read the runner's reports "
                                f"({type(e).__name__})")
    try:
        image_vulns = None
        if (k8s_runner_facts is not None
                and callable(getattr(svc, "registry_image_vulns", None))):
            try:
                image_vulns = svc.registry_image_vulns(scope_uid)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:                         # noqa: BLE001
                image_vulns = None                    # the runner's own reads still count
        sc = plugin.scan(session, cnapp_provider.ScanRequest(scope_uid=scope_uid,
                                                             vuln_bundle=bundle,
                                                             k8s_activity=k8s_activity,
                                                             k8s_runner=k8s_runner_facts,
                                                             image_vulns=image_vulns))
        payload = {**serialize_scanner(sc), **_net_index(sc),
                   **_scope_fields(svc, scope_uid)}
        if not store.heartbeat_scan(job_id, svc.clock()):   # reaped mid-scan: write nothing (R-30)
            return store.get_scan(job_id)
        prev_payload = svc.results.get_latest(scope_uid)    # for the drift digest
        svc.results.put(scope_uid, payload)
        _request_estate(svc, scope_uid)
        _surface_history(svc, scope_uid, job_id)
        # The lifecycle store (trend, new and resolved findings), as after an AWS scan. A
        # failure here never fails a scan that is already stored.
        scope_drift = None
        scan_epoch = int(svc.clock())
        if callable(getattr(svc, "record_scope_lifecycle", None)):
            try:
                scope_drift = svc.record_scope_lifecycle(scope_uid, payload, scan_id=job_id,
                                                         scan_epoch=scan_epoch)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:                         # noqa: BLE001
                scope_drift = None
        # One drift digest per scan through the opted-in connectors, as after an AWS scan
        # (the digest is built from the shared lifecycle store). A notify error never
        # fails a scan that is already stored.
        if (scope_drift is not None and getattr(svc, "connectors", None) is not None
                and callable(getattr(svc, "notify_digest", None))):
            try:
                svc.notify_digest(scope_uid, scope_drift, scan_id=job_id,
                                  scan_epoch=scan_epoch, prev_payload=prev_payload)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:                         # noqa: BLE001
                pass
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                            # noqa: BLE001
        return fail(f"scan error: {type(e).__name__}: {e}", health=health_of(e))
    coverage = payload.get("coverage") or {}
    blind = len(coverage.get("not_evaluated") or {})
    store.set_connection_health(
        conn["connection_id"], status="active",
        health="healthy" if coverage.get("complete", True) else "degraded",
        detail=None if coverage.get("complete", True)
        else f"{blind} check(s) not evaluated; see the scan's coverage", now=svc.clock())
    if conn.get("root_scope_uid"):
        _claim_validated(svc, conn["root_scope_uid"])  # a finished scan is the proof (A-6)
    # The finding workflow (parity plan P0.5), best-effort, as after an AWS scan, and only
    # while the job is still this worker's (R-30).
    if (getattr(svc, "workflow", None) is not None
            and store.heartbeat_scan(job_id, svc.clock())):
        try:
            svc.run_workflow(scope_uid, scan_id=job_id)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            pass
    # Best-effort, like run_scan_job's metering block: the scope was under management
    # this month (the billable scope.active gauge). A metering failure never fails a scan.
    if getattr(svc, "metering", None) is not None and \
            callable(getattr(svc, "meter_scope_completed", None)):
        try:
            svc.meter_scope_completed(scope_uid, job_id)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:                             # noqa: BLE001
            pass
    return store.finish_scan(job_id, "done", now=svc.clock(),
                             findings_count=payload.get("summary", {}).get("FAIL", 0))


def drain_once(svc, *, spec: ScanSpec = None, limit: int = 100,
               refusals: Optional[Refusals] = None) -> list:
    """Run queued jobs until both queues are empty or ``limit`` have run: AWS scan jobs
    first, then scans of other clouds' scopes. Each job is CLAIMED atomically before it
    runs, so any number of worker processes may drain one Postgres queue at once without
    two of them scanning the same scope, and each runs under a lease its worker renews
    (``_lease``). Single-threaded within a process, so it stays deterministic to test; a
    hub scales scanning by running more worker processes (SQLite: one).

    The AWS refusals of the whole drain are settled together at the end
    (``_settle_refusals``), so the accounts the drain DID reach are the control that
    tells a refused account apart from a refusing hub; the decision lands on
    ``refusals.settled`` when the caller passes the ledger."""
    ledger = refusals if refusals is not None else Refusals()
    done = []
    while len(done) < limit:
        job = svc.claim_next_job()
        if job is not None:
            with _lease(lambda: svc.registry.heartbeat(job["job_id"], svc.clock())) as lost:
                done.append(run_scan_job(svc, job, spec=spec, lease=lost, refusals=ledger))
            continue
        scan = svc.claim_next_scope_scan()
        if scan is None:
            break
        with _lease(lambda: svc.scopes.heartbeat_scan(scan["job_id"], svc.clock())):
            done.append(run_scope_job(svc, scan))
    ledger.settled = _guarded(lambda: _settle_refusals(svc, ledger))
    return done


def _guarded(step: Callable[[], Optional[dict]]) -> Optional[dict]:
    """Run a bookkeeping step of the tick. A failure there must not cost the tick its
    scans, and it fails safe: an account that could not be denied stays active."""
    try:
        return step()
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                            # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}"}


def revalidate_denied(svc, *, limit: int = REVALIDATE_PER_TICK) -> dict:
    """Re-validate the denied accounts whose connection is due (``health_due``), plus
    any denied account with no connection row yet (denied before v33). A session the
    hub can build and verify again makes the account ``active``; anything else records
    the attempt, which pushes the next one out on ``cnapp_validate.cadence``.

    WHY. ``denied`` used to be permanent: it drops the account from ``scans_due`` and
    ``trigger_scan``, and nothing ever looked at it again, so each account needed a
    human ``POST /accounts/{id}/validate`` (review R-54). This never denies anything; it
    can only bring an account back, so a refusal it sees cannot do more harm."""
    reg = svc.registry
    if not callable(getattr(svc, "session_factory", None)) \
            or not callable(getattr(reg, "health_due", None)):
        return {"restored": [], "still_denied": [],
                "skipped": "no session_factory is wired, so no role can be assumed"}
    due = [r["account"] for r in reg.health_due(svc.clock(), onboarding_status="denied")]
    if callable(getattr(reg, "denied_without_health", None)):
        due += reg.denied_without_health()
    restored, still = [], []
    for aid in dict.fromkeys(due):
        if len(restored) + len(still) >= limit:
            break
        acct = reg.get_account(aid)
        if not acct or acct.get("onboarding_status") != "denied":
            continue
        if _workspace_hold(svc, aid):
            continue                  # no call is made for a suspended workspace (A-3)
        # A-6: an expired or released onboarding claim is validated only after its
        # workspace onboards again, never by the hub on its own.
        allowed = getattr(svc, "claim_allows_validation", None)
        if callable(allowed) and allowed(aid):
            continue
        out = _open_verified(svc, aid)
        _record_connection(svc, aid, acct, out, svc.clock())
        if out.kind == "ok":
            reg.set_onboarding_status(aid, "active", svc.clock())
            _claim_validated(svc, aid)
            restored.append(aid)
        else:
            still.append(aid)
    return {"restored": restored, "still_denied": still}


def scheduler_tick(svc, *, spec: ScanSpec = None, limit: int = 100,
                   enqueue: bool = True) -> dict:
    """One continuous-scanning tick: enqueue every account whose cadence is due, then
    drain the queue. Driven by an external cron (k8s CronJob / systemd timer) or
    ``POST /scans/schedule-tick``. Deterministic under the injected clock, so a test
    drives it directly. Lapsed leases are reaped FIRST: a dead worker's job becomes a
    failed scan, so its account is no longer blocked and is scheduled again once the
    usual retry backoff for a failed scan has passed. ``enqueue=False`` (``--drain-only``)
    reaps and drains but schedules nothing, for a worker beside another scheduler.

    The scheduler also re-validates the denied accounts that are due
    (``revalidate_denied``) before it schedules, so one brought back is scanned in the
    same tick, and reports how the drain's AWS refusals were settled (``refusals``)."""
    reaped = svc.reap_stale_jobs()
    reaped_estates = svc.estate_store.reap(svc.clock())
    revalidated = _guarded(lambda: revalidate_denied(svc)) if enqueue else None
    # What is due and was not queued because its workspace is suspended or archived,
    # read BEFORE queueing so it is the same due set the two calls below see (A-3).
    held = (_guarded(svc.scans_held_by_workspace)
            if enqueue and callable(getattr(svc, "scans_held_by_workspace", None)) else [])
    enqueued = svc.schedule_due_scans() if enqueue else []
    # Non-AWS scopes with a cadence (schema v52), queued beside the accounts and drained
    # by the same pass.
    # A failure here must not cost the tick its scans; _guarded returns it as a dict.
    scoped = _guarded(svc.schedule_due_scope_scans) if enqueue else []
    enqueued_scopes = scoped if isinstance(scoped, list) else []
    ledger = Refusals()
    ran = drain_once(svc, spec=spec, limit=limit, refusals=ledger)
    # After the scans: recompute the estates they changed, under a lease each, so the
    # estate pages find them warm (hub/cnapp_estate).
    estates = svc.run_estate_jobs(lease=_lease)
    return {"reaped": reaped, "reaped_estates": reaped_estates, "enqueued": enqueued,
            "enqueued_scopes": enqueued_scopes,
            "scope_schedule_error": scoped.get("error") if isinstance(scoped, dict) else None,
            "ran": ran, "estates": estates, "held": held,
            "revalidated": revalidated, "refusals": ledger.settled}


def sync_tickets(svc, *, log=None) -> Optional[dict]:
    """Hourly read-back of ticket state from the operators' trackers (AccuKnox parity
    P0.1). Only connectors that opted in (``config.status_sync``) are read, so a hub with
    none does nothing at all. Fail-open like metering: a tracker outage must never stop
    scanning. The result annotates findings and never resolves one."""
    if getattr(svc, "connectors", None) is None:
        return None
    try:
        out = svc.sync_ticket_status()
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                                # noqa: BLE001
        if log:
            log("ticket status sync FAILED: %s: %s" % (type(e).__name__, e))
        return {"error": "%s: %s" % (type(e).__name__, e)}
    if log and out.get("connectors"):
        log("ticket status: %d synced, %d errors across %d connector(s)"
            % (out.get("synced", 0), out.get("errors", 0), out.get("connectors", 0)))
    return out


def pull_code_scanners(svc, *, log=None) -> Optional[dict]:
    """Pull findings from the operators' code scanners (AccuKnox parity P1.9): every due
    binding of every enabled SonarQube / Snyk connector. Each binding carries its own
    interval (``pull_interval_minutes``, default an hour), so calling this on every tick is
    safe. Fail-open like ticket sync: a scanner outage, a refused token or a bug here must
    never stop scanning, and a binding that fails is recorded as failed, never as clean."""
    if (getattr(svc, "connectors", None) is None or getattr(svc, "state", None) is None
            or getattr(svc, "pull_scanner_connectors", None) is None):
        return None
    try:
        out = svc.pull_scanner_connectors()
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                                # noqa: BLE001
        if log:
            log("code-scanner pull FAILED: %s: %s" % (type(e).__name__, e))
        return {"error": "%s: %s" % (type(e).__name__, e)}
    if log and out.get("bindings"):
        log("code scanners: %d binding(s) pulled (%d complete, %d partial, %d failed), "
            "%d issue(s) imported, %d resolved"
            % (out.get("bindings", 0), out.get("complete", 0), out.get("partial", 0),
               out.get("failed", 0), out.get("imported", 0), out.get("resolved", 0)))
    return out


#: Registry scans per tick: one image pull and scan can take minutes, so a tick scans at
#: most one due registry and the rest wait their turn (the longest-waiting first).
REGISTRY_SCANS_PER_TICK = 1


def scan_registries(svc, *, log=None) -> Optional[dict]:
    """Scan the registries whose ``scan_interval_hours`` has passed (v57). Fail-open like the
    code-scanner pull: a registry outage or a bug here must never stop the account scans, and
    a scan that fell short is stored as incomplete or failed, never as completed."""
    if getattr(svc, "scan_due_registries", None) is None:
        return None
    try:
        done = svc.scan_due_registries(limit=REGISTRY_SCANS_PER_TICK, log=log)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                                # noqa: BLE001
        if log:
            log("registry scan FAILED: %s: %s" % (type(e).__name__, e))
        return {"error": "%s: %s" % (type(e).__name__, e)}
    return {"scanned": done}


def sweep_scm_runs(svc, *, log=None) -> Optional[dict]:
    """Every tick (AccuKnox parity P1.6): an SCM run whose pipeline never reported within
    its binding's timeout is closed as TIMEOUT and its pull request decorated with that
    verdict, which is never a pass; delivery-ledger rows past retention are dropped. A
    hub with no database behind its registry does nothing. Fail-open like metering: an
    SCM provider outage must never stop scanning."""
    if getattr(getattr(svc, "registry", None), "_be", None) is None:
        return None
    try:
        out = svc.scm.sweep()
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                                # noqa: BLE001
        if log:
            log("SCM sweep FAILED: %s: %s" % (type(e).__name__, e))
        return {"error": "%s: %s" % (type(e).__name__, e)}
    if log and out.get("timed_out"):
        log("SCM: %d run(s) timed out with no result from the pipeline" % out["timed_out"])
    return out


def deliver_scheduled_reports(svc, *, log=None) -> Optional[dict]:
    """Hourly pass over the report schedules (AccuKnox parity P0.6). Each schedule's
    calendar window is claimed once, so a restart or a second worker never mails the same
    report twice; a failed send is retried on the next pass. Fail-open like metering."""
    if getattr(svc, "connectors", None) is None:
        return None
    try:
        out = svc.run_report_schedules()
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                                # noqa: BLE001
        if log:
            log("scheduled reports FAILED: %s: %s" % (type(e).__name__, e))
        return {"error": "%s: %s" % (type(e).__name__, e)}
    if log and out.get("due"):
        log("scheduled reports: %d sent, %d failed, %d skipped"
            % (out.get("sent", 0), out.get("failed", 0), out.get("skipped", 0)))
    return out


def _marketplace_settings(svc, mm):
    """The ONE marketplace this deployment bills, as ``cnapp_server`` decided it from the
    environment. A service built before P0.8 carries only ``marketplace_product_code``,
    which still means AWS."""
    st = getattr(svc, "marketplace_settings", None)
    if isinstance(st, mm.Settings):
        return st
    code = getattr(svc, "marketplace_product_code", "") or ""
    return mm.Settings("aws", {"product_code": code}) if code else mm.Settings()


def meter_marketplace_usage(svc, *, now_epoch: Optional[int] = None,
                            log=None) -> Optional[dict]:
    """Emit this hour's usage to the ONE marketplace this deployment is a metered listing
    on (AWS ``MeterUsage``, an Azure Marketplace usage event, or a Google Cloud Service
    Control report). Returns ``None`` when it is not a metered listing — the default.

    WHY THE WORKER OWNS THIS. ``cnapp_marketplace_metering`` says in its own
    docstring that "the caller schedules it hourly", and nothing scheduled it: the
    emitter was complete, tested and documented in ``deploy/marketplace/`` while no
    code path could reach it, so a metered listing would have billed nothing. The
    worker is the only hourly process in the product, so it is the caller the module
    was written for.

    THREE GATES, ALL OFF BY DEFAULT, for every marketplace. The marketplace's billing
    identity (an AWS product code; an Azure extension resource id, plan id and
    managed-identity client id; a Google service name and reporting secret), an injected
    client factory, and a metering store. Missing any one and this returns None without
    importing a cloud SDK or resolving a hostname — an air-gapped or contract-SKU install
    therefore cannot emit by accident, which is what NETWORK.md promises when it lists
    these seams as unused. A billing identity that is ambiguous (two marketplaces) or
    incomplete is reported as an error and never builds a client.

    ONE EMISSION PER HOUR, ACROSS RESTARTS: ``emit_hourly`` checks and records the hour
    in the metering ledger, so a restarted worker does not bill the hour again.

    FAIL-OPEN, like the per-scan metering block in ``run_scan_job``. A billing call
    must never break scanning: an operator whose scans stop because a metering
    endpoint was unreachable has lost the product to protect the invoice. The
    exception is reported through ``log`` so a silent failure is still a visible one.
    """
    from hub import cnapp_marketplace_metering as mm

    st = _marketplace_settings(svc, mm)
    if st.problem:
        if log:
            log(st.problem)
        return {"error": st.problem, "config": True}
    factory = getattr(svc, "marketplace_client", None)
    metering = getattr(svc, "metering", None)
    if not st.enabled or factory is None or metering is None:
        return None

    now = int(now_epoch if now_epoch is not None else svc.clock())
    try:
        return mm.emit_hourly(metering, st, now_epoch=now, client_factory=factory)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:                                # noqa: BLE001
        if log:
            log("marketplace metering FAILED (%s): %s: %s"
                % (st.marketplace, type(e).__name__, e))
        return {"error": "%s: %s" % (type(e).__name__, e), "marketplace": st.marketplace}


def _hour_of(epoch: int) -> int:
    return int(epoch) // 3600


def make_session_factory(registry, secret_reader, *, role_name: str = "CnappScannerRole",
                         region: str = "us-east-1", base_sessions=None,
                         ambient_partition: str = aws_partition.COMMERCIAL):
    """Production session factory: (account_id) -> boto3.Session assumed into the
    spoke role, resolving the ExternalId from the secret store at call time.
    Imported by the API wiring, not by tests.

    PER-CONNECTION SOVEREIGNTY (P0.9, D16). The account's own partition picks the region
    the AssumeRole goes to and the hub identity that makes it:

    * an account in ``ambient_partition`` (commercial, unless the hub itself runs in
      GovCloud) is assumed exactly as before, from the hub's ambient credentials;
    * any other partition needs ``base_sessions[partition]`` — a boto3-Session-shaped
      object, or a zero-argument callable returning a FRESH one per scan, so no token is
      held across scans or shared between partitions. With none configured the factory
      raises ``PartitionNotConfigured`` before any call: ambient commercial credentials
      sent to GovCloud STS would be refused, and a refusal can deny the account."""
    from engine import aws_live_scanner as als
    sessions = dict(base_sessions or {})

    def factory(account_id: str):
        acct = registry.get_account(account_id) or {}
        role_arn = acct.get("role_arn") or _fallback_role_arn(account_id, acct, role_name)
        partition = _account_partition(dict(acct, role_arn=role_arn))
        r = _account_region(acct, region) if acct else region
        base = sessions.get(partition)
        if base is None and partition != ambient_partition:
            raise PartitionNotConfigured(
                f"no hub identity is configured for AWS partition {partition} "
                f"(account {account_id}); the account's status is unchanged")
        if callable(base) and not hasattr(base, "client"):
            base = base()
        external_id = cnapp_onboarding.resolve_external_id(
            acct.get("external_id_ref"), secret_reader=secret_reader, region=r)
        kwargs = {"external_id": external_id, "region": r}
        if base is not None:
            kwargs["base_session"] = base
        return als.assume_role_session(account_id, role_arn, **kwargs)
    return factory


# ── the process ─────────────────────────────────────────────────────────────
def run_forever(svc, *, spec: ScanSpec = None, interval: int = 300,
                limit: int = 100, ticks: Optional[int] = None,
                sleep=None, log=print, drain_only: bool = False) -> dict:
    """Tick, sleep, repeat. ``ticks`` bounds the loop so a test can drive it, and
    ``sleep`` is injected for the same reason — an unbounded loop with a real
    ``time.sleep`` is not testable, and an untested worker loop is how this module
    came to have no caller at all.

    ``drain_only`` is ``--drain-only``: each tick reaps and drains but schedules nothing.
    The loop used to ignore the flag, so every ``--interval`` replica was a scheduler
    (review R-31). Several schedulers are safe now (the v32 index refuses a second
    outstanding job), but an operator who asked for one scheduler gets one.

    A tick that raises does NOT kill the worker: the whole point of this process is
    to outlive individual failures, and ``run_scan_job`` already converts expected
    AWS/engine failures into FAILED jobs. Anything that escapes it is unexpected, so
    it is reported and the loop continues to the next tick.
    """
    import time

    sleep = sleep or time.sleep
    totals = {"ticks": 0, "enqueued": 0, "ran": 0, "errors": 0, "metered": 0}
    n = 0
    metered_hour = None
    synced_hour = None
    while ticks is None or n < ticks:
        n += 1
        try:
            out = scheduler_tick(svc, spec=spec, limit=limit, enqueue=not drain_only)
            scopes_queued = len(out.get("enqueued_scopes") or [])
            totals["enqueued"] += len(out["enqueued"]) + scopes_queued
            totals["ran"] += len(out["ran"])
            log("tick %d: enqueued %d, ran %d%s"
                % (n, len(out["enqueued"]), len(out["ran"]),
                   ", %d scope scan(s) scheduled" % scopes_queued if scopes_queued else ""))
            if (out.get("refusals") or {}).get("hub_fault"):
                log("tick %d: AWS refused the hub for every account it tried; presumed "
                    "the hub's own fault, no account denied (see hub_health)" % n)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as e:                        # noqa: BLE001
            totals["errors"] += 1
            log("tick %d FAILED: %s: %s" % (n, type(e).__name__, e))
        # SCM runs time out in minutes, so the sweep runs every tick (P1.6).
        sweep_scm_runs(svc, log=log)
        # Marketplace metering is HOURLY while the tick interval is typically five
        # minutes, so it is rate-limited here rather than called every tick. This local
        # hour check only saves pointless calls: the correctness guarantee across a
        # worker restart, which resets it, is the ledger row emit_hourly checks, and
        # behind that each marketplace's own de-duplication of the hour.
        #
        # A delivered hour, an hour the ledger already holds, and a configuration
        # problem all close the hour here. A FAILED emission does not: it is retried
        # on the next tick, still inside the hour the marketplace will accept.
        now = int(svc.clock())
        if _hour_of(now) != metered_hour:
            emitted = meter_marketplace_usage(svc, now_epoch=now, log=log)
            if emitted is not None and (not emitted.get("error") or emitted.get("config")):
                metered_hour = _hour_of(now)
            if emitted is not None and not emitted.get("error"):
                if emitted.get("skipped"):
                    log("marketplace %s: %s" % (emitted.get("marketplace"),
                                                emitted.get("skipped")))
                else:
                    totals["metered"] += 1
                    log("metered %s to %s: quantity %s%s"
                        % (emitted.get("dimension"), emitted.get("marketplace", "aws"),
                           emitted.get("quantity"),
                           " (duplicate hour, no-op)" if emitted.get("duplicate")
                           else ""))
        # Ticket status read-back, also hourly: trackers rate-limit, and a ticket's state
        # does not need minute-level freshness to annotate a finding.
        if _hour_of(now) != synced_hour:
            sync_tickets(svc, log=log)
            deliver_scheduled_reports(svc, log=log)
            synced_hour = _hour_of(now)
        # Code-scanner pulls (P1.9) are offered every tick: each binding keeps its own
        # interval (an hour by default), so a due binding is not held to the top of the hour
        # and nothing is re-read before its interval.
        pull_code_scanners(svc, log=log)
        # Registry scans (v57): each registry keeps its own interval, so a due one is taken
        # every tick, one at a time; a drain-only replica schedules nothing.
        if not drain_only:
            scan_registries(svc, log=log)
        totals["ticks"] = n
        if ticks is None or n < ticks:
            sleep(interval)
    return totals


def main(argv=None) -> int:
    """``python -m hub.cnapp_worker`` — drain the hosted scan queue.

    WHY THIS EXISTS. ``POST /scans`` and ``POST /scans/schedule-tick`` both only
    ENQUEUE: ``trigger_scan``'s docstring says outright "(The worker drains the
    queue; this never blocks on a scan.)". Nothing drained it. A hosted deployment
    accepted scan requests, recorded them ``queued``, and never ran one — and with
    no ``__main__`` this module could not be started either, so the documented async
    scan path was unreachable from both ends.

    The service comes from ``cnapp_server.build_service()``, the same construction
    the API uses, so the worker and the API cannot disagree about the database, the
    secret store, or which role is assumed.
    """
    import argparse

    from hub import cnapp_server

    p = argparse.ArgumentParser(
        prog="python -m hub.cnapp_worker",
        description="Drain the hosted MonitorCloud scan-job queue.")
    p.add_argument("--interval", type=int, default=0, metavar="SECONDS",
                   help="Run continuously, sleeping this long between ticks. "
                        "Default 0 = one tick and exit, for a cron/CronJob.")
    p.add_argument("--limit", type=int, default=100,
                   help="Maximum jobs to run per tick (default 100).")
    p.add_argument("--drain-only", action="store_true",
                   help="Run jobs already queued, without queueing accounts whose "
                        "scan is due. Use this when another system does the scheduling.")
    args = p.parse_args(argv)

    try:
        svc = cnapp_server.build_service()
    except Exception as e:                            # noqa: BLE001
        # A worker that cannot build its service has scanned nothing. Say so and
        # exit non-zero rather than looking like a clean run with no due accounts.
        print("worker could not start: %s: %s" % (type(e).__name__, e))
        return 1

    if args.interval > 0:
        totals = run_forever(svc, interval=args.interval, limit=args.limit,
                             drain_only=args.drain_only)
        print("stopped after %(ticks)d tick(s): enqueued %(enqueued)d, "
              "ran %(ran)d, %(errors)d failed tick(s)" % totals)
        return 0

    ledger = Refusals()
    if args.drain_only:
        ran = drain_once(svc, limit=args.limit, refusals=ledger)
        enqueued = []
    else:
        out = scheduler_tick(svc, limit=args.limit)
        enqueued, ran = out["enqueued"], out["ran"]
        ledger.settled = out.get("refusals")
    if (ledger.settled or {}).get("hub_fault"):
        print("AWS refused the hub for every account it tried; presumed the hub's own "
              "fault, no account denied (see hub_health)")

    # A cron/CronJob deployment gets one tick per invocation, so the hour-rate-limit
    # in run_forever has nothing to do here: the cron schedule IS the cadence, and
    # the ledger hour (backed by each marketplace's own hour de-duplication) makes a
    # cron that fires more often than hourly a no-op rather than an over-bill.
    # Returns None and costs nothing unless this is a metered listing.
    metered = meter_marketplace_usage(svc, log=print)
    if metered and metered.get("skipped"):
        metered = None
    # Code-scanner pulls (P1.9): each binding's own interval gates it, so a cron that fires
    # every few minutes pulls each binding at most once per interval.
    pull_code_scanners(svc, log=print)

    # Per-status counts, because "ran 12" hides twelve failures.
    by_status = {}
    for job in ran:
        by_status[job.get("status", "?")] = by_status.get(job.get("status", "?"), 0) + 1
    print("enqueued %d, ran %d%s%s" % (
        len(enqueued), len(ran),
        (" (" + ", ".join("%s %d" % kv for kv in sorted(by_status.items())) + ")")
        if by_status else "",
        (", metered %s" % metered.get("quantity"))
        if metered and not metered.get("error") else ""))
    return 0


if __name__ == "__main__":                            # pragma: no cover
    raise SystemExit(main())
