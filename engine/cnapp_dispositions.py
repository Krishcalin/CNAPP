#!/usr/bin/env python3
"""cnapp_dispositions.py: what each AWS-first capability establishes on another cloud
(docs/MULTICLOUD_ROADMAP.md section 6.6, module disposition, first half).

Four capabilities were built for AWS: machine-identity posture (``aws_nhi``), unused
access (``aws_unused``), ownership attribution (``aws_ownership``) and end-of-life
signals (``aws_engine_eol``). On an Azure tenant, a Google Cloud organization or a
Kubernetes cluster none of those modules runs. Without a statement, a scope's screens
would simply show nothing for them, and nothing reads as "nothing wrong".

This module is that statement, as data. For each capability and each provider it says
one of three things:

* ``covered``           the provider's own checks decide the capability's questions;
* ``partial``           some of its questions are decided by the checks named, and
                        ``missing`` says which are not, and what would decide them;
* ``not_established``   no check decides it here. ``missing`` says why.

``for_scope`` turns the table into rows for one scan: for each capability, the checks
that speak to it, how many of them ran, how many found something, and what is still not
established. A capability whose checks did not run in this scan is said to be not
evaluated; it is never reported as clean.

Every check id named here must exist in its provider's catalogue
(tests/test_cnapp_dispositions.py), so the table cannot cite a check that was renamed
or never built. Pure: no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

COVERED, PARTIAL, NOT_ESTABLISHED = "covered", "partial", "not_established"

#: capability -> what it is called on a screen
MODULES: Dict[str, str] = {
    "machine_identity": "Machine identity posture",
    "unused_access": "Unused access",
    "ownership": "Ownership attribution",
    "end_of_life": "End-of-life software",
}

#: the providers a statement is owed for (a provider with a plugin today)
PROVIDERS: Tuple[str, ...] = ("azure", "gcp", "kubernetes")


@dataclass(frozen=True)
class Disposition:
    module: str
    provider: str
    state: str
    #: the provider's checks that decide (part of) the capability
    checks: Tuple[str, ...] = ()
    #: what those checks establish, in one sentence
    establishes: str = ""
    #: what is NOT established here, and what would establish it
    missing: str = ""


def _d(module, provider, state, checks=(), establishes="", missing=""):
    return Disposition(module, provider, state, tuple(checks), establishes, missing)


TABLE: Tuple[Disposition, ...] = (
    # ── machine identity posture ──
    _d("machine_identity", "gcp", PARTIAL,
       ("GCP-IAM-07", "GCP-IAM-08", "GCP-IAM-27", "GCP-IAM-28", "GCP-PATH-05"),
       "Service accounts that hold a user-managed key, keys older than 90 days, a "
       "privileged account with a key, an account with more than one key, and a workload "
       "identity provider that accepts anyone.",
       "Whether a service account has an owner is not judged: no check reads an owner "
       "label. Whether a key is still used is not read."),
    _d("machine_identity", "azure", PARTIAL,
       ("AZ-ENT-07", "AZ-ENT-08", "AZ-PATH-06"),
       "App registrations with a client secret valid for more than a year, a service "
       "principal that can make itself Global Administrator, and a federated credential "
       "that accepts tokens for unreviewed code.",
       "Whether an application or a managed identity has an owner is not judged as "
       "posture. Certificate credentials and their age are not judged. Read only where "
       "the directory is read (the connection's root scope)."),
    _d("machine_identity", "kubernetes", PARTIAL,
       ("K8S-KIEM-01", "K8S-KIEM-02", "K8S-WI-01"),
       "Service accounts that hold an escalation primitive or can reach cluster-admin, "
       "and those annotated to act as a cloud identity.",
       "The age and the rotation of long-lived service account token Secrets are not "
       "read: the reader role does not list Secrets."),
    # ── unused access ──
    _d("unused_access", "gcp", PARTIAL,
       ("GCP-IAM-21", "GCP-IAM-22"),
       "A disabled service account that still holds roles, and an enabled one that "
       "holds none.",
       "When a principal or a permission was last used is not read (it needs Google's "
       "activity or recommender data, which Cloud Asset Inventory does not hold). No "
       "identity is called inactive, and no attack path is ranked lower for it."),
    _d("unused_access", "azure", NOT_ESTABLISHED, (),
       "",
       "Sign-in activity is not read, so no identity is called unused and no attack "
       "path is ranked lower for it. Reading it needs a Microsoft Graph permission the "
       "connection does not ask for."),
    _d("unused_access", "kubernetes", PARTIAL,
       ("K8S-KIEM-03", "K8S-KIEM-04", "K8S-KIEM-05"),
       "Bindings whose subject does not exist, and bindings and service accounts that "
       "neither a pod nor the audit log shows in use.",
       "Without an audit-log feed, use is proven only from running pods and the rest is "
       "reported as not established."),
    # ── ownership ──
    _d("ownership", "gcp", NOT_ESTABLISHED, (), "",
       "Findings are attributed to applications by account, tag or pinned resource for "
       "AWS accounts only. A Google Cloud scope's findings carry no owner yet."),
    _d("ownership", "azure", NOT_ESTABLISHED, (), "",
       "Findings are attributed to applications by account, tag or pinned resource for "
       "AWS accounts only. An Azure scope's findings carry no owner yet."),
    _d("ownership", "kubernetes", NOT_ESTABLISHED, (), "",
       "Findings are attributed to applications by account, tag or pinned resource for "
       "AWS accounts only. A cluster's findings carry no owner yet."),
    # ── end of life ──
    _d("end_of_life", "gcp", PARTIAL,
       ("GCP-COMPOSER-06", "GCP-DATAPROC-07", "GCP-GAE-03", "GCP-REDIS-03"),
       "Cloud Composer 1 environments, Dataproc 1.x images, App Engine runtimes that are "
       "no longer supported, and Redis below version 6.",
       "Cloud SQL, GKE and other managed engine versions are not judged against an "
       "end-of-life date: no dated end-of-life data for them is included."),
    _d("end_of_life", "azure", NOT_ESTABLISHED, (), "",
       "No Azure check judges a managed database, runtime or cluster version against "
       "an end-of-life date: no dated end-of-life data for Azure is included."),
    _d("end_of_life", "kubernetes", NOT_ESTABLISHED, (), "",
       "The cluster's Kubernetes version is recorded and is not judged against an "
       "end-of-life date: no dated end-of-life data for it is included."),
)

_BY_KEY: Dict[Tuple[str, str], Disposition] = {(d.module, d.provider): d for d in TABLE}


def disposition(module: str, provider: str) -> Optional[Disposition]:
    return _BY_KEY.get((module, provider))


def for_scope(provider: str, results: Optional[Iterable[Mapping]]) -> List[dict]:
    """One row per capability for a scan of ``provider``. ``results`` are the scan's
    result rows (``check_id`` and ``status``). An AWS scope gets no rows: there the
    capabilities are the AWS modules themselves, and their findings say what they found.

    Each row keeps three things apart: what the named checks found (``failing``), whether
    they ran at all (``evaluated`` of ``checks``), and what is not established whatever
    they found (``missing``)."""
    if provider not in PROVIDERS:
        return []
    by_check: Dict[str, List[str]] = {}
    for r in results or ():
        cid = str((r or {}).get("check_id") or "")
        if cid:
            by_check.setdefault(cid, []).append(str((r or {}).get("status") or ""))
    rows = []
    for module, label in MODULES.items():
        d = _BY_KEY[(module, provider)]
        ran = [c for c in d.checks
               if any(s in ("PASS", "FAIL", "WARN") for s in by_check.get(c, ()))]
        failing = [c for c in d.checks if any(s in ("FAIL", "WARN") for s in by_check.get(c, ()))]
        state = d.state
        note = ""
        if d.checks and not ran:
            # the checks exist and none of them reached a verdict in this scan
            state = NOT_ESTABLISHED
            note = ("None of the checks that decide this reached a verdict in this scan "
                    "(they were not evaluated, or had nothing to judge).")
        rows.append({"module": module, "label": label, "state": state,
                     "checks": list(d.checks), "evaluated": ran, "failing": failing,
                     "establishes": d.establishes if ran else "",
                     "missing": (note + " " + d.missing).strip() if note else d.missing})
    return rows
