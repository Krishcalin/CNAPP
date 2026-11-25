#!/usr/bin/env python3
"""azure_public_data.py — Azure data the internet can read without a credential (Phase 1,
Azure path #8, of docs/MULTICLOUD_ROADMAP.md; §6.1 "Top attack paths").

The roadmap gives path #8 three forms. This module holds the one that needs no credential
at all: a blob container that serves anonymous reads. The other two are elsewhere:

  * an AI services (Foundry) account with key authentication and public network access
    needs its key, so it is a posture finding (AZ-AI-01 in ``engine/azure_checks``)
    rather than an anonymous path;
  * SQL with ``AllowAllWindowsAzureIps`` and SQL authentication needs the server's
    firewall rules, which are not in Resource Graph. It is the next form to build.

THREE GATES, ON cnapp_exposure
------------------------------
An anonymous request reads a container only when every gate admits it:

  * ``anonymous-access`` (the account): ``allowBlobPublicAccess`` is not false. Its
    absence is OPEN because Azure documents it that way: an account permits anonymous
    access when the property is null or true, and Microsoft's remediation script for
    anonymous access treats null as "not disallowed". Accounts created since Azure made
    false the default carry an explicit false, so a null is an older account.
  * ``network`` (the account): the storage firewall applies to anonymous requests too.
    ``publicNetworkAccess: Disabled`` is CLOSED. A firewall whose default action is Deny
    is CLOSED to the internet: it admits only the networks it lists, which is narrower
    than the internet and not modelled (as with NSG sources). ``SecuredByPerimeter``, and
    a rule set the snapshot does not carry, are UNKNOWN.
  * ``container``: an access level of Blob or Container is OPEN. None is CLOSED, and so is
    its absence, which Azure documents as private to the account owner.

A FileStorage account has no blob service, so it has nothing to serve.

READ ONLY WHERE IT CAN MATTER. Containers are not in Resource Graph. They are listed per
account through Resource Manager (``Microsoft.Storage/storageAccounts/blobServices/
containers/read``, which Reader carries). An account that a gate already closes cannot
serve an anonymous read whatever its containers say, so its containers are never read. On
an estate whose accounts disallow anonymous access, Azure's default now, this costs no
call at all.

STATIC WEBSITES ARE THE EXCEPTION. The ``$web`` container is served anonymously by the
account's static-website endpoint whatever its access level and whatever
``allowBlobPublicAccess`` says; only the firewall applies. Whether hosting is on is a
data-plane setting this scan does not read, so a ``$web`` container in an open account is a
WARN, never a PASS. A classified account closed only by its anonymous-access setting is
listed for this reason; an unclassified one is not, and the PASS says so.

THE CROWN. A public container is AZ-STG-06 (HIGH) whatever it holds, because many are
public on purpose. It is the toxic path AZ-PATH-08 (CRITICAL, in ``engine/azure_graph``)
when its account is tagged as holding classified data, by the tag vocabulary AWS's tag
DSPM uses (``aws_deepplane.is_crown_jewel_by_tags``). Purview and Defender sensitivity
labels are not read yet, so an untagged account's container is never called classified.

NEVER FALSE-CLEAN. A gate that is UNKNOWN, or an account whose containers could not be
read, is a WARN naming why, never a silent omission. If no account that needed reading was
read, the check is NOT EVALUATED.

Pure: no SDK, no I/O. The source is injected.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Protocol, Tuple

from engine import aws_checkdef as D
from engine import aws_deepplane, cnapp_exposure as X
from engine.azure_inventory import QUERIES, ResourceRecord, Snapshot, normalize
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable

#: Listing one storage account's blob containers needs this action (Reader carries it).
CONTAINERS_ACTION = "Microsoft.Storage/storageAccounts/blobServices/containers/read"
#: The snapshot's name for the container listing, in ``gaps`` and ``denied``.
READ = "blob_containers"
#: More accounts than this to read one by one makes the read a gap, never a partial answer.
MAX_ACCOUNT_READS = 1000
#: What each anonymous access level lets anyone on the internet do.
LEVELS = {"blob": "read any blob whose name it knows",
          "container": "list the container and read every blob in it"}

_PUBLIC_DATA = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id="AZ-STG-06", section="AZ-STORAGE", severity="HIGH", compliance=_PUBLIC_DATA,
        remediation="az storage account update --name <ACCOUNT> --resource-group <RG> "
                    "--allow-blob-public-access false",
        risk="A blob container allows anonymous reads from the whole internet. Its access "
             "level is Blob (anyone who knows or guesses a blob's name can read it) or "
             "Container (anyone can also list every blob in it). The account does not "
             "disallow anonymous access, and the account's firewall allows every network. "
             "No credential, token or signature is involved, so nothing in Entra ID, RBAC "
             "or the sign-in logs records who read it. AZ-STG-01 says an account permits "
             "this. This check says a container is actually doing it.",
        impact="Anyone on the internet can read the container's data without a credential.",
        steps=("Confirm whether the container is meant to be public. A static website is "
               "served from the $web container's own endpoint and is not affected.",
               "Set the container's access level to Private, or disallow anonymous access "
               "on the whole account (az storage account update "
               "--allow-blob-public-access false), which overrides every container in it.",
               "Re-scan and confirm AZ-STG-06 passes."),
        permissions=(
            D.Perm(QUERIES["storage"].action, "read each storage account's anonymous-access "
                   "and firewall settings", provider="azure"),
            D.Perm(CONTAINERS_ACTION, "list each storage account's blob containers and "
                   "their access level", provider="azure")),
        provider="azure"),
)}
D.register(*DEFS.values())


class BlobContainerSource(Protocol):
    """Lists one storage account's blob containers through Resource Manager (they are not
    in Resource Graph), each as ``{id, name, publicAccess}``. ``providers/azure_client``
    has the real one; it raises the ``cnapp_collect`` outcomes on a refusal or a throttle."""

    def list(self, subscription_id: str, resource_group: str,
             account_name: str) -> List[dict]: ...


def _low(x) -> str:
    return str(x or "").lower()


# ── the gates ────────────────────────────────────────────────────────────────
def _network_gate(props: Mapping) -> X.Gate:
    pna = _low(props.get("publicNetworkAccess"))
    if pna == "disabled":
        return X.Gate("network", X.CLOSED, detail="public network access is disabled")
    if pna not in ("", "enabled"):
        return X.Gate("network", X.UNKNOWN,
                      detail=f"public network access is {props.get('publicNetworkAccess')}, "
                             f"which this check does not model")
    acls = props.get("networkAcls")
    if not isinstance(acls, Mapping):
        return X.Gate("network", X.UNKNOWN,
                      detail="the account's network rule set is not in the snapshot")
    action = _low(acls.get("defaultAction"))
    if action == "deny":
        return X.Gate("network", X.CLOSED,
                      detail="the firewall admits only the networks it lists")
    if action == "allow":
        return X.Gate("network", X.OPEN, detail="the firewall admits every network")
    return X.Gate("network", X.UNKNOWN, detail="the firewall's default action is not reported")


def account_gates(acct: ResourceRecord) -> List[X.Gate]:
    """The gates one storage account sets for every container in it."""
    if _low(acct.kind) == "filestorage":
        return [X.Gate("blob-service", X.CLOSED,
                       detail="a FileStorage account has no blob service")]
    props = acct.properties or {}
    anon = props.get("allowBlobPublicAccess")
    if anon is False:
        gate = X.Gate("anonymous-access", X.CLOSED,
                      detail="the account disallows anonymous access")
    else:
        gate = X.Gate("anonymous-access", X.OPEN,
                      detail="allowBlobPublicAccess is true" if anon is True else
                      "allowBlobPublicAccess is not set, which Azure documents as "
                      "permitting anonymous access")
    return [gate, _network_gate(props)]


def container_gate(container: Mapping) -> X.Gate:
    level = _low(container.get("publicAccess"))
    if level in LEVELS:
        return X.Gate("container", X.OPEN,
                      detail=f"its access level is {container.get('publicAccess')}")
    if level in ("", "none"):
        return X.Gate("container", X.CLOSED, detail="the container is private")
    return X.Gate("container", X.UNKNOWN,
                  detail=f"its access level {container.get('publicAccess')!r} is not one "
                         f"Azure documents")


#: A static website is served from this container by the account's web endpoint,
#: anonymously, whatever the container's access level or ``allowBlobPublicAccess`` says;
#: only the firewall applies. Whether static-website hosting is on is a data-plane setting
#: (the blob service's properties), which this scan does not read.
STATIC_WEBSITE = "$web"
_STATIC_WHY = ("a static website serves this container anonymously whenever static-website "
               "hosting is on, whatever its access level or the account's anonymous-access "
               "setting, and that setting is not read")


def _closed(acct: ResourceRecord) -> set:
    return {g.name for g in account_gates(acct) if g.outcome == X.CLOSED}


def needs_containers(acct: ResourceRecord) -> bool:
    """Whether the account's containers decide anything: no account gate is CLOSED. A
    classified account closed only by its anonymous-access setting is read too, because
    its ``$web`` container would still be served anonymously by a static website."""
    closed = _closed(acct)
    return not closed or (closed == {"anonymous-access"} and crown(acct) is not None)


def crown(acct: ResourceRecord) -> Optional[dict]:
    """The account's classification, from its tags, or None when nothing marks it as
    holding classified data. The tags are taken in name order, so the tag a finding
    names does not depend on the order Resource Graph returned them in."""
    tags = [{"Key": str(k), "Value": str(v)} for k, v in sorted((acct.tags or {}).items())]
    return aws_deepplane.is_crown_jewel_by_tags(tags)


def _subscription(acct: ResourceRecord) -> str:
    return acct.scope_uid.rsplit(".", 1)[-1]


# ── the collection ───────────────────────────────────────────────────────────
def collect_blob_containers(source: BlobContainerSource, snap: Snapshot) -> None:
    """List the containers of each storage account whose containers decide anything, and
    record them on ``snap.blob_containers``. A failed read is that account's ``gap``;
    any failure is also named in ``snap.gaps``, so the scan's coverage is not complete.
    Does nothing when the storage listing itself had a gap: there is nothing to
    enumerate, and that gap is already recorded."""
    if "storage" in snap.gaps:
        return
    todo = [a for a in normalize(snap).get("storage", []) if needs_containers(a)]
    if len(todo) > MAX_ACCOUNT_READS:
        snap.gaps[READ] = (f"{len(todo)} storage accounts to read one by one, more than "
                           f"the {MAX_ACCOUNT_READS} a scan reads; none was read")
        return
    failed = 0
    for acct in todo:
        entry: dict = {"account_id": acct.id}
        try:
            entry["containers"] = [
                {"id": str(c.get("id") or ""), "name": str(c.get("name") or ""),
                 "publicAccess": c.get("publicAccess")}
                for c in source.list(_subscription(acct), acct.resource_group, acct.name)]
        except ReadDenied as e:
            entry["gap"] = f"its containers could not be read ({e})"
            snap.denied[READ] = getattr(e, "action", "") or CONTAINERS_ACTION
        except ReadThrottled as e:
            entry["gap"] = f"reading its containers was throttled ({e})"
        except ReadUnavailable as e:
            entry["gap"] = f"its containers could not be listed ({e})"
        failed += "gap" in entry
        snap.calls += 1
        snap.blob_containers.append(entry)
    if failed:
        snap.gaps[READ] = (f"the containers of {failed} of {len(todo)} storage account(s) "
                           f"could not be read")


# ── the assessment ───────────────────────────────────────────────────────────
@dataclass(frozen=True)
class PublicContainer:
    """A container anonymous requests from the internet can read."""
    id: str                          # the container's resource id, as Resource Manager gave it
    name: str
    account: ResourceRecord
    level: str                       # Blob | Container
    crown: Optional[dict]            # the account's classification, or None


@dataclass
class Assessment:
    public: List[PublicContainer] = field(default_factory=list)
    #: resource id (a container, or an account whose containers were not read) -> (why its
    #: exposure could not be determined, its account, the container's name or None)
    undetermined: Dict[str, Tuple[str, ResourceRecord, Optional[str]]] = \
        field(default_factory=dict)
    #: why nothing could be evaluated at all, and the refused action when that is why
    not_evaluated: Optional[str] = None
    denied: Optional[str] = None
    #: why the read is incomplete when it is only partly so (some accounts unread), and
    #: the refused action behind it, for the coverage ledger
    partial: Optional[str] = None
    partial_denied: Optional[str] = None
    partial_scope: Optional[str] = None
    accounts: int = 0
    #: accounts not listed because only their anonymous-access setting closes them: a
    #: static website on one would still be served anonymously (``static_caveat``)
    static_unlisted: int = 0

    @property
    def static_caveat(self) -> str:
        n = self.static_unlisted
        return (f" ({n} account(s) that disallow anonymous access were not listed; a static "
                f"website's $web container is served anonymously regardless, and static-"
                f"website hosting is not read)") if n else ""


def assess(snap: Snapshot) -> Assessment:
    """Which containers the internet can read anonymously, from the storage listing and
    the containers ``collect_blob_containers`` recorded."""
    accounts = normalize(snap).get("storage", [])
    if "storage" in snap.gaps:
        return Assessment(not_evaluated=f"storage: {snap.gaps['storage']}",
                          denied=snap.denied.get("storage"))
    todo = [a for a in accounts if needs_containers(a)]
    read = {_low(e.get("account_id")): e for e in snap.blob_containers}
    if todo and not any("containers" in read.get(_low(a.id), {}) for a in todo):
        why = snap.gaps.get(READ) or (f"the blob containers of {len(todo)} storage "
                                      f"account(s) were not read")
        return Assessment(not_evaluated=f"{READ}: {why}", denied=snap.denied.get(READ),
                          accounts=len(accounts))
    out = Assessment(accounts=len(accounts))
    out.static_unlisted = sum(1 for a in accounts
                              if _closed(a) == {"anonymous-access"} and not needs_containers(a))
    unread = 0
    for acct in todo:
        entry = read.get(_low(acct.id))
        if entry is None or "gap" in entry:
            unread += 1
            out.undetermined[_low(acct.id)] = (
                entry["gap"] if entry else "its containers were not read", acct, None)
            continue
        gates = account_gates(acct)
        for c in entry.get("containers") or []:
            verdict = X.evaluate(gates + [container_gate(c)])
            if verdict.reachable:
                out.public.append(PublicContainer(
                    id=c["id"], name=c["name"], account=acct,
                    level=str(c.get("publicAccess")), crown=crown(acct)))
            elif c["name"] == STATIC_WEBSITE and not (_closed(acct) - {"anonymous-access"}):
                out.undetermined[_low(c["id"])] = (_STATIC_WHY, acct, c["name"])
            elif verdict.blocking_gate is None and verdict.undetermined:
                why = "; ".join(g.detail for g in gates + [container_gate(c)]
                                if g.outcome == X.UNKNOWN)
                out.undetermined[_low(c["id"])] = (why, acct, c["name"])
    if unread:
        out.partial_scope = f"the containers of {unread} of {len(todo)} storage account(s)"
        out.partial = f"{READ}: {out.partial_scope} could not be read"
        out.partial_denied = snap.denied.get(READ)
    return out


def where(account: ResourceRecord, container: Optional[str]) -> str:
    return (f"container {container} in storage account {account.name}" if container
            else f"storage account {account.name}")


def describe(pc: PublicContainer) -> str:
    return (f"Container {pc.name} in storage account {pc.account.name} serves anonymous "
            f"reads to the internet: its access level is {pc.level}, so anyone can "
            f"{LEVELS[_low(pc.level)]}")


def undetermined_rows(check: str, a: Assessment, only_crowns: bool = False):
    """A WARN per container or account whose exposure could not be determined."""
    return [("WARN", check, rid,
             f"NOT EVALUATED — whether {where(acct, name)} serves anonymous reads could not "
             f"be determined: {why}")
            for rid, (why, acct, name) in sorted(a.undetermined.items())
            if not only_crowns or crown(acct)]


def rows(a: Assessment, scope_uid: str) -> List[Tuple[str, str, str, str]]:
    """AZ-STG-06: FAIL per public container, WARN per container or account whose exposure
    could not be determined, else PASS / INFO; NOT EVALUATED when nothing could be."""
    if a.not_evaluated:
        return [("INFO", "AZ-STG-06", scope_uid, f"NOT EVALUATED — {a.not_evaluated}")]
    out = [("FAIL", "AZ-STG-06", _low(pc.id), describe(pc)) for pc in a.public]
    out += undetermined_rows("AZ-STG-06", a)
    if out:
        return out
    if not a.accounts:
        return [("INFO", "AZ-STG-06", scope_uid, "No storage accounts in scope")]
    return [("PASS", "AZ-STG-06", scope_uid,
             f"No blob container is readable anonymously from the internet{a.static_caveat}")]
