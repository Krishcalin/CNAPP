#!/usr/bin/env python3
"""k8s_unused.py — the Kubernetes service accounts and bindings nobody uses, and the
bindings to accounts nobody has (AccuKnox parity plan, P0.11: the KIEM half of "unused
access"; ``aws_unused`` is the AWS half).

THE KUBERNETES API DOES NOT SAY WHEN AN IDENTITY WAS LAST USED. A ServiceAccount carries no
last-use time, and a binding none. What can be read, and what each proves:

  * the pods. A pod names the account it runs as, so an account any pod names (in any
    phase: a finished Job's pod ran as it) is in use, whatever a log says;
  * an API-server audit log, when one is supplied as an ``AuditActivity``: a request
    authenticated as the account or impersonating it, a token issued for it (the kubelet
    asks for one for every pod that mounts the account's token, and again while the pod
    runs), and the binding the RBAC authorizer credited with allowing a request (its
    ``authorization.k8s.io/reason`` annotation). ``activity_from_events`` reads those from
    ``audit.k8s.io/v1`` events, whatever carried them.

NO AUDIT LOG IS READ YET, so the generic connector's scan proves use from pods and says "not
established" for the rest. The connector holds a cluster token, and the Kubernetes API does
not serve the audit log. An EKS cluster's log is in CloudWatch Logs (the
``kube-apiserver-audit`` streams of ``/aws/eks/<cluster>/cluster``, which the Logs Insights
runner ``aws_flowlog.default_flow_read`` could query behind an opt-in ``logs:StartQuery``
grant), but that is a read of the AWS account, not of the cluster, and joining it to the
cluster's scope is a later slice. A self-managed cluster's log is a file or an audit webhook
on its control plane. The ``kubernetes.io/legacy-token-last-used`` label (Kubernetes 1.29
and later) dates a legacy token Secret's last use, but it is on a Secret, and whoever can
list Secrets reads their values: the reader role in ``deploy/kubernetes`` never grants that.

THREE ANSWERS, NEVER TWO. In use (a pod names it, or a log shows it used) is PASS. Unused
is FAIL only when a log its producer vouches is COMPLETE observed at least ``UNUSED_DAYS``
of the identity's life and shows no use, and the message states that window. Everything
else is WARN "not established", saying what would establish it: no log, a log that could
not be read, one read in part, another cluster's, one too short, an identity younger than
the threshold, or one whose creation time is not stated. A log that was not read is never
"no activity", which is how a false "unused" is made.

WHAT A COMPLETE LOG IS. A producer marks a log ``read`` only when every request the API
server served in the window is in it. An audit policy that drops requests (many drop
``get``/``list``/``watch`` to save volume, and EKS's drops some high-volume component reads)
makes the log ``partial`` for whoever makes those requests, and a partial log proves use,
never disuse.

DANGLING BINDINGS need no log. A binding that names a ServiceAccount that does not exist,
or the service accounts of a namespace that does not exist, grants nothing today, and grants
everything its role holds to whoever next creates an account of that name: ``create
serviceaccounts`` in that namespace is enough (``create namespaces`` when the namespace is
gone). A user or a group has no API object (the authenticator, not the API, says who they
are), so a binding to one is never called dangling.

As in the other KIEM checks, the system namespaces' accounts and Kubernetes' own reconciled
bindings are components, not findings. Each namespace's ``default`` account is never called
unused: an unused default account is what CIS 5.1.5 asks for, and Kubernetes recreates it.

Pure: no I/O.
"""
from __future__ import annotations

import calendar
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Tuple

from engine import k8s_core as K
from engine import k8s_kiem, k8s_rbac_defaults
from engine.k8s_source import Collection

Row = Tuple[str, str, str]            # (status, resource, message)

#: The shortest observed stretch of an identity's life over which no use is called unused:
#: the window IAM Access Analyzer's unused access and this product's CIEM use (aws_unused).
UNUSED_DAYS = 90
_DAY = 86400

#: How much of the window a producer read: all of it, part of it, or none of it.
AUDIT_READ, AUDIT_PARTIAL, AUDIT_UNREAD = "read", "partial", "unread"
_STATES = (AUDIT_READ, AUDIT_PARTIAL, AUDIT_UNREAD)


@dataclass(frozen=True)
class AuditActivity:
    """What one cluster's API-server audit log says about its identities over a window.

      * ``state``: ``read`` (every request served between ``start`` and ``end`` is in the
        log the producer read), ``partial`` (some of it: use it shows stands, an absence
        proves nothing; ``reason`` says what is missing) or ``unread`` (none: ``reason``
        says why, and ``denied`` names the grant when one was refused);
      * ``start``/``end``: epoch seconds. ``start`` is the earliest moment the log is known
        to cover, so a retention period or a recently enabled log narrows it;
      * ``service_accounts``: ``(namespace, name)`` -> the last time, inside the window, a
        request was made as the account or a token was issued for it;
      * ``bindings``: ``(kind, namespace or None, name)`` -> the last time, inside the
        window, the RBAC authorizer credited the binding with allowing a request;
      * ``source``: what was read, in words, for the messages."""
    cluster_uid: str
    state: str
    start: int = 0
    end: int = 0
    source: str = ""
    service_accounts: Mapping[Tuple[str, str], int] = field(default_factory=dict)
    bindings: Mapping[Tuple[str, Optional[str], str], int] = field(default_factory=dict)
    reason: str = ""
    denied: Optional[str] = None


# ── time ─────────────────────────────────────────────────────────────────────
_RFC3339 = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?"
                      r"(Z|[+-]\d{2}:\d{2})?$", re.IGNORECASE)


def _epoch(value) -> Optional[int]:
    """An RFC 3339 time (what Kubernetes writes, ``2026-11-10T08:00:00.123456Z``) as epoch
    seconds, or None when it is not one."""
    m = _RFC3339.match(str(value or "").strip())
    if not m:
        return None
    try:
        base = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None
    zone = (m.group(2) or "Z").upper()
    if zone == "Z":
        return base
    sign = 1 if zone[0] == "+" else -1
    return base - sign * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)


def _iso(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))


# ── what an audit log says ───────────────────────────────────────────────────
#: How the RBAC authorizer names the binding that allowed a request: ``ClusterRoleBinding
#: "x" of ClusterRole "y" to User "z"``; a RoleBinding is named ``"x/<namespace>"``.
_ALLOWED_BY = re.compile(r'^RBAC: allowed by (ClusterRoleBinding|RoleBinding) "([^"]+)"')
_REASON = "authorization.k8s.io/reason"


def activity_from_events(cluster_uid: str, events, *, start: int, end: int,
                         complete: bool, source: str, reason: str = "") -> AuditActivity:
    """An ``AuditActivity`` from ``audit.k8s.io/v1`` events, however they arrived (a
    CloudWatch Logs query, an audit webhook, a log file). Only events inside ``start`` to
    ``end`` count. ``complete`` is the producer's word that every request in the window is
    among ``events``; without it the result is ``partial``. What counts as use:

      * of an account: a request made as it (``system:serviceaccount:<ns>:<name>``), or as
        anyone impersonating it; and a TokenRequest for it (``create`` on
        ``serviceaccounts/token``) that was not refused;
      * of a binding: the RBAC authorizer naming it as the binding that allowed a request."""
    sas: Dict[Tuple[str, str], int] = {}
    bindings: Dict[Tuple[str, Optional[str], str], int] = {}

    def note(seen: dict, key, t: int) -> None:
        if t > seen.get(key, -1):
            seen[key] = t

    for ev in events or ():
        if not isinstance(ev, dict):
            continue
        t = _epoch(ev.get("requestReceivedTimestamp") or ev.get("stageTimestamp"))
        if t is None or not (int(start) <= t <= int(end)):
            continue
        for who in (ev.get("user"), ev.get("impersonatedUser")):
            account = K.service_account_user(str((who or {}).get("username") or ""))
            if account:
                note(sas, account, t)
        obj = ev.get("objectRef") or {}
        code = (ev.get("responseStatus") or {}).get("code")
        if (obj.get("resource") == "serviceaccounts" and obj.get("subresource") == "token"
                and ev.get("verb") == "create" and obj.get("namespace") and obj.get("name")
                and not (isinstance(code, int) and code >= 400)):
            note(sas, (str(obj["namespace"]), str(obj["name"])), t)
        m = _ALLOWED_BY.match(str((ev.get("annotations") or {}).get(_REASON) or ""))
        if m:
            kind, ref = m.groups()
            if kind == "RoleBinding":
                name, _, ns = ref.rpartition("/")
                if name and ns:
                    note(bindings, ("RoleBinding", ns, name), t)
            else:
                note(bindings, ("ClusterRoleBinding", None, ref), t)
    return AuditActivity(cluster_uid=cluster_uid,
                         state=AUDIT_READ if complete else AUDIT_PARTIAL,
                         start=int(start), end=int(end), source=source,
                         service_accounts=sas, bindings=bindings, reason=reason)


def _basis(activity: Optional[AuditActivity],
           uid: str) -> Tuple[Optional[AuditActivity], str]:
    """The log, when it can be evidence about this cluster, and otherwise why it cannot."""
    a = activity
    if a is None:
        return None, "MonitorCloud reads no API-server audit log for this cluster yet"
    if str(a.cluster_uid or "").lower() != str(uid or "").lower():
        return None, (f"the audit activity supplied is another cluster's ({a.cluster_uid}), "
                      f"not this one's")
    if a.state not in _STATES:
        return None, f"the audit activity is in no known state ({a.state!r})"
    if a.state == AUDIT_UNREAD:
        return None, f"the audit log {a.reason or 'could not be read'}"
    if int(a.end) <= int(a.start):
        return None, "the audit log's window is empty"
    return a, ""


def _source(a: AuditActivity) -> str:
    return a.source or "the audit log"


def _seen(a: Optional[AuditActivity], seen: Mapping, key, meta: dict) -> Optional[int]:
    """When the log shows ``key`` used, if that is evidence about THIS identity: inside the
    log's window, and not before the identity was created. Kubernetes keys use by name,
    and an account deleted and recreated under its old name has its predecessor's history
    in the log; that is not its own use."""
    if a is None:
        return None
    t = seen.get(key)
    if t is None or not (int(a.start) <= int(t) <= int(a.end)):
        return None
    created = _epoch(meta.get("creationTimestamp"))
    return None if created is not None and int(t) < created else int(t)


def _partial(a: AuditActivity) -> str:
    return (f"{_source(a)} was read only in part "
            f"({a.reason or 'its source did not say it is complete'})")


def ledger_gap(activity: Optional[AuditActivity],
               uid: str) -> Optional[Tuple[str, Optional[str]]]:
    """What the coverage ledger records for a log that was configured and not read whole:
    ``(why, refused grant or None)``. None when the log was read whole, or when none was
    configured: then nothing was attempted, and the rows themselves say "not established"
    (as for an OpenID issuer the caller did not read)."""
    if activity is None:
        return None
    a, why = _basis(activity, uid)
    if a is None:
        refused = activity.denied if activity.state == AUDIT_UNREAD else None
        return f"{why}: unused service accounts and bindings NOT established", refused
    if a.state == AUDIT_PARTIAL:
        return f"{_partial(a)}: unused service accounts and bindings NOT established", None
    return None


def _establish(days: int) -> str:
    return (f"An API-server audit log covering at least {days} days would establish it (on "
            f"EKS the control-plane audit log in CloudWatch Logs; elsewhere the API server's "
            f"audit log or audit webhook); the Kubernetes API records no last use")


def _judge(nid: str, label: str, known: str, absence: str, meta: dict,
           a: Optional[AuditActivity], why: str, days: int) -> Row:
    """FAIL "unused", or WARN "not established", for an identity no evidence shows used.
    ``known`` is what is settled without a log ("no pod runs as it"), or empty;
    ``absence`` what the log does not show."""
    lead = f"{known}, and " if known else ""
    if a is None:
        settled = f"{known}; " if known else ""
        return ("WARN", nid, f"{label}: {settled}whether it is used is NOT established: "
                             f"{why}. {_establish(days)}")
    src = _source(a)
    if a.state != AUDIT_READ:
        return ("WARN", nid, f"{label}: {lead}{src} shows {absence}, but {_partial(a)}; a "
                             f"partial log proves use, never disuse, so whether it is used "
                             f"is NOT established")
    created = _epoch(meta.get("creationTimestamp"))
    if created is None:
        return ("WARN", nid, f"{label}: {lead}{src} shows {absence} between "
                             f"{_iso(a.start)} and {_iso(a.end)}, but its creation time is "
                             f"not stated, so how much of its life the log observed, and "
                             f"whether it is unused, is NOT established")
    lo = max(int(a.start), created)
    span = int(a.end) - lo
    n = max(span, 0) // _DAY
    if span < days * _DAY:
        if created > int(a.start):
            how = (f"it was created {_iso(created)}, so the log observed only {n} days of "
                   f"its life")
        else:
            how = f"that is only {n} days"
        return ("WARN", nid, f"{label}: {lead}{src} shows {absence} between "
                             f"{_iso(a.start)} and {_iso(a.end)}, but {how}; {days} are "
                             f"needed to call it unused, so that is NOT established")
    since = ", since it was created" if created > int(a.start) else ""
    return ("FAIL", nid, f"{label} is unused: {lead}{src} shows {absence} between "
                         f"{_iso(lo)} and {_iso(a.end)} ({n} days{since})")


def _obj_id(uid: str, kind: str, ns: Optional[str], name: str) -> str:
    return f"k8s:{uid}:{ns or '_'}:{kind}:{name}"


def _cluster_id(uid: str) -> str:
    return _obj_id(uid, "Cluster", None, uid)


def _not_read(uid: str, *names: str) -> List[Row]:
    return [("INFO", _cluster_id(uid), f"NOT EVALUATED — the {' and '.join(names)} read did "
                                      f"not complete")]


# ── K8S-KIEM-03: service accounts nobody uses ───────────────────────────────
def unused_service_accounts(col: Collection, uid: str,
                            activity: Optional[AuditActivity] = None, *,
                            days: int = UNUSED_DAYS) -> List[Row]:
    """One row per service account outside the system namespaces (each namespace's
    ``default`` aside): PASS in use, FAIL unused, WARN not established."""
    accounts, pods = col.get("serviceaccounts"), col.get("pods")
    if accounts is None or pods is None:
        return _not_read(uid, "service-account", "pod")
    by_account: Dict[Tuple[str, str], List[str]] = {}
    for p in pods:
        meta = p.get("metadata") or {}
        by_account.setdefault((meta.get("namespace"), K.pod_service_account(p)), []).append(
            str(meta.get("name") or "?"))
    a, why = _basis(activity, uid)
    rows: List[Row] = []
    for sa in sorted(accounts, key=lambda s: (str((s.get("metadata") or {}).get("namespace")),
                                              str((s.get("metadata") or {}).get("name")))):
        meta = sa.get("metadata") or {}
        ns, name = meta.get("namespace"), meta.get("name")
        if not ns or not name or name == "default" or K.is_system_namespace(ns):
            continue
        nid, label = _obj_id(uid, "ServiceAccount", ns, name), f"ServiceAccount {ns}/{name}"
        running = sorted(by_account.get((ns, name), ()))
        if running:
            more = f" (and {len(running) - 1} more)" if len(running) > 1 else ""
            rows.append(("PASS", nid, f"{label} is in use: pod {running[0]} runs as it{more}"))
            continue
        seen = _seen(a, a.service_accounts if a is not None else {}, (ns, name), meta)
        if seen is not None:
            rows.append(("PASS", nid, f"{label} is in use: {_source(a)} shows it used at "
                                      f"{_iso(seen)}"))
            continue
        rows.append(_judge(nid, label, "no pod runs as it",
                           "no request made as it and no token issued for it", meta, a, why,
                           days))
    return rows or [("INFO", _cluster_id(uid), "No service account outside the system "
                     "namespaces, besides each namespace's default, to judge")]


# ── K8S-KIEM-04: bindings to accounts that do not exist ─────────────────────
_UNDECIDABLE = object()


def _absent(subject: dict, binding_ns: Optional[str], accounts, namespaces):
    """What of ``subject`` does not exist, as a phrase; None when it exists; _UNDECIDABLE
    for a user or group (no API object) or a system component. RBAC reads a ServiceAccount
    subject with no namespace in a RoleBinding as the binding's own namespace."""
    kind, name = subject.get("kind"), str(subject.get("name") or "")
    if kind == "Group" and name.startswith(K.SA_GROUP_PREFIX):
        ns = name[len(K.SA_GROUP_PREFIX):]
        if not ns or K.is_system_namespace(ns):
            return _UNDECIDABLE
        return None if ns in namespaces else \
            f"the service accounts of namespace {ns} (no such namespace exists)"
    if kind == "ServiceAccount":
        account = (subject.get("namespace") or binding_ns, name) if name else None
    elif kind == "User":
        account = K.service_account_user(name)
    else:
        return _UNDECIDABLE
    if not account or not account[0] or K.is_system_namespace(account[0]):
        return _UNDECIDABLE
    if account in accounts:
        return None
    ns, acct = account
    return f"ServiceAccount {ns}/{acct}" + (
        "" if ns in namespaces else " (its namespace does not exist either)")


def _role_power(binding: dict, binding_ns: Optional[str], crs: dict, roles: dict) -> str:
    """The role a binding grants, and whether it is (or reaches) cluster-admin."""
    ref = binding.get("roleRef") or {}
    kind, name = ref.get("kind") or "Role", ref.get("name") or "?"
    rules = crs.get(name) if kind == "ClusterRole" else roles.get((binding_ns, name))
    if rules is None:
        return f"{kind} {name}, which does not exist either"
    if K._rules_full_admin(rules) or (kind == "ClusterRole" and name == "cluster-admin"):
        return f"{kind} {name}, which is " + (
            "full control of the namespace" if binding_ns else "cluster-admin")
    held = [label for label, verbs, targets, *_c in k8s_kiem.PRIMITIVES
            if any(K.rule_grants(r, verbs, g, res) for r in rules for g, res in targets)]
    if not held:
        return f"{kind} {name}"
    reach = ("holds escalation primitives in the namespace" if binding_ns
             else "can reach cluster-admin")
    return f"{kind} {name}, which {reach} ({', '.join(held)})"


def _rules_by_name(objs) -> Dict:
    return {(o.get("metadata") or {}).get("name"): (o.get("rules") or []) for o in objs or []}


def dangling_bindings(col: Collection, uid: str) -> List[Row]:
    """One FAIL per operator binding that names an account (or a namespace's accounts)
    that does not exist; PASS when every one it could judge exists; INFO when no operator
    binding names an account at all."""
    need = ("serviceaccounts", "namespaces", "clusterroles", "clusterrolebindings", "roles",
            "rolebindings")
    if any(col.get(n) is None for n in need):
        return _not_read(uid, "service-account, namespace", "RBAC")
    accounts = {((s.get("metadata") or {}).get("namespace"), (s.get("metadata") or {}).get("name"))
                for s in col.get("serviceaccounts")}
    namespaces = {(n.get("metadata") or {}).get("name") for n in col.get("namespaces")}
    crs = _rules_by_name(col.get("clusterroles"))
    roles = {((r.get("metadata") or {}).get("namespace"), (r.get("metadata") or {}).get("name")):
             (r.get("rules") or []) for r in col.get("roles")}
    rows: List[Row] = []
    judged = 0
    for kind, objs in (("ClusterRoleBinding", col.get("clusterrolebindings")),
                       ("RoleBinding", col.get("rolebindings"))):
        for b in K.operator_bindings(objs):
            meta = b.get("metadata") or {}
            bns = meta.get("namespace") if kind == "RoleBinding" else None
            missing = []
            for s in b.get("subjects") or []:
                what = _absent(s or {}, bns, accounts, namespaces)
                if what is _UNDECIDABLE:
                    continue
                judged += 1
                if what:
                    missing.append(what)
            if not missing:
                continue
            name = meta.get("name") or "?"
            label = f"{kind} {bns}/{name}" if bns else f"{kind} {name}"
            scope = f"in namespace {bns}" if bns else "cluster-wide"
            rows.append(("FAIL", _obj_id(uid, kind, bns, name),
                         f"{label} binds {_role_power(b, bns, crs, roles)}, {scope}, to an "
                         f"identity that does not exist: {'; '.join(missing)}. An identity "
                         f"created under that name receives the grant"))
    if rows:
        return rows
    if not judged:
        return [("INFO", _cluster_id(uid), "No operator binding names a service account, or "
                 "a namespace's service accounts")]
    return [("PASS", _cluster_id(uid), "Every service account an operator binding names "
             "exists, as does every namespace whose service accounts one names")]


# ── K8S-KIEM-05: bindings nobody uses ───────────────────────────────────────
def unused_bindings(col: Collection, uid: str, activity: Optional[AuditActivity] = None, *,
                    days: int = UNUSED_DAYS) -> List[Row]:
    """Each binding that grants somebody other than Kubernetes and the system namespaces'
    accounts: PASS when the log shows the RBAC authorizer credited it, FAIL when a complete
    log long enough shows it never did, WARN otherwise. With no usable log at all, one WARN
    for the cluster: nothing about any binding is settled, and one row per binding would
    repeat that.

    Kubernetes' own grants are read from the table of what it ships
    (``k8s_rbac_defaults``), never from the bootstrap label or a ``system:`` name:
    ``system:backdoor`` is judged, and so is a subject added to a built-in binding
    (adversarial review 2026-11-22, K-4 and K-1). The log credits a binding, not the
    subject that used it, so a built-in binding with a subject added is never PASS on the
    log's word: its own subject may have made every request."""
    if col.get("clusterrolebindings") is None or col.get("rolebindings") is None:
        return _not_read(uid, "RBAC")
    judged = []
    for kind, objs in (("ClusterRoleBinding", col.get("clusterrolebindings")),
                       ("RoleBinding", col.get("rolebindings"))):
        for b in objs or []:
            meta = b.get("metadata") or {}
            bns = meta.get("namespace") if kind == "RoleBinding" else None
            own, added = [], []
            for s in b.get("subjects") or []:
                shipped = k8s_rbac_defaults.is_shipped(b, s or {}, kind == "ClusterRoleBinding")
                (own if shipped else added).append(s or {})
            others = [s for s in (dict(s, namespace=s.get("namespace") or bns)
                                  if s.get("kind") == "ServiceAccount" else s for s in added)
                      if not K.is_system_account(s)]
            if others:
                judged.append((kind, bns, meta, own, others))
    if not judged:
        return [("INFO", _cluster_id(uid), "No operator binding names a subject outside the "
                 "system components")]
    a, why = _basis(activity, uid)
    if a is None:
        return [("WARN", _cluster_id(uid), f"Which of the {len(judged)} operator bindings "
                 f"are unused is NOT established: {why}. {_establish(days)}")]
    rows: List[Row] = []
    for kind, bns, meta, own, others in judged:
        name = meta.get("name") or "?"
        nid = _obj_id(uid, kind, bns, name)
        label = f"{kind} {bns}/{name}" if bns else f"{kind} {name}"
        seen = _seen(a, a.bindings, (kind, bns, name), meta)
        if seen is not None and own:
            rows.append(("WARN", nid, f"{label}: {_source(a)} shows it allowed a request at "
                                      f"{_iso(seen)}, but it also binds what Kubernetes ships "
                                      f"on it ({', '.join(K.subject_label(s) for s in own)}) and "
                                      f"the log credits the binding, not the subject, so "
                                      f"whether {', '.join(K.subject_label(s) for s in others)} "
                                      f"used it is NOT established"))
            continue
        if seen is not None:
            rows.append(("PASS", nid, f"{label} is in use: {_source(a)} shows it allowed a "
                                      f"request at {_iso(seen)}"))
            continue
        rows.append(_judge(nid, label, "", "no request the RBAC authorizer allowed through it",
                           meta, a, why, days))
    return rows
