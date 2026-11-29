#!/usr/bin/env python3
"""azure_cis.py — the CIS Microsoft Azure Foundations checks (Phase 1, Azure A, of
docs/MULTICLOUD_ROADMAP.md; the catalogue and every recommendation's verdict are in
``engine/azure_cis_map.py``).

Each check here OWNS one recommendation of the pinned edition and cites it as
``CIS-AZURE``; ``tests/test_azure_cis_map.py`` holds the two together, so a check cannot
cite a number the mapping does not give it and a covered recommendation cannot lack its
check. The checks that predate the mapping (``engine/azure_checks``, ``engine/azure_entra``)
cite their numbers the same way.

WHAT THEY READ. Resource Graph families (``engine/azure_inventory.QUERIES``) and the
Resource Manager reads Resource Graph cannot answer (``engine/azure_arm.READS``):
diagnostic settings, Defender plans and contacts, locks, Key Vault key and secret
metadata, storage service properties. One check, ``AZ-VM-01``, also reads the Entra
directory, and so is evaluated only where the directory is (a connection's root scope),
like the identity-plane paths.

THE SAME THREE RULES AS EVERY AZURE CHECK
  * a read with a gap makes the check NOT EVALUATED, with the cause in the ledger;
  * nothing in a family is INFO, never PASS;
  * an unreported property is a WARN unless Azure documents what its absence means, and
    one resource whose own read failed is a WARN on that resource, never a PASS.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from engine import aws_checkdef as D
from engine import azure_arm as A
from engine import azure_cis_map as M
from engine import azure_graph, azure_public_data
from engine.azure_directory import DirectorySnapshot, group_members
from engine.azure_inventory import QUERIES, ResourceRecord, Snapshot, normalize

# ── compliance: the controls the equivalent AWS checks already carry ─────────
_PUBLIC_DATA = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}
_IN_TRANSIT = {"PCI-DSS": "4.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-8"}
_STRONG_TLS = {"PCI-DSS": "4.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-8(1)"}
_NETWORK = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_WAF = {"PCI-DSS": "6.6", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7(8)"}
_DOS = {"PCI-DSS": "1.3.1", "HIPAA": "164.308(a)(7)", "SOC2": "A1.2", "NIST": "SC-5"}
_SHARED_CRED = {"PCI-DSS": "8.2.2", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2"}
_CRED_AGE = {"PCI-DSS": "8.3.9", "HIPAA": "164.308(a)(5)(ii)(D)", "SOC2": "CC6.1",
             "NIST": "IA-5(1)"}
_MFA = {"PCI-DSS": "8.3.1", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2(1)"}
_RECOVERY = {"PCI-DSS": "12.10.1", "HIPAA": "164.308(a)(7)", "SOC2": "A1.2", "NIST": "CP-9"}
_CHANGE = {"PCI-DSS": "6.5.1", "HIPAA": "164.308(a)(7)", "SOC2": "CC8.1", "NIST": "CM-5"}
_LEAST_PRIV = {"PCI-DSS": "7.2.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6"}
_PRIV_ACCOUNTS = {"PCI-DSS": "7.2.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3",
                  "NIST": "AC-6(5)"}
_KEYS = {"PCI-DSS": "3.6.4", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1", "NIST": "SC-12"}
_CMK = {"PCI-DSS": "3.6.4", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1", "NIST": "SC-12(1)"}
_LOGGING = {"PCI-DSS": "10.1", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-2"}
_LOG_FLOW = {"PCI-DSS": "10.2", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-12"}
_LOG_RETAIN = {"PCI-DSS": "10.5.1", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-9"}
_ALERTING = {"PCI-DSS": "10.4.1", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-6"}
_MONITORING = {"PCI-DSS": "11.5", "HIPAA": "164.312(b)", "SOC2": "CC7.3", "NIST": "SI-4"}
_VULN = {"PCI-DSS": "6.3.3", "HIPAA": "164.308(a)(1)(ii)(A)", "SOC2": "CC7.1", "NIST": "RA-5"}
_PATCH = {"PCI-DSS": "6.3.3", "HIPAA": "164.308(a)(1)(ii)(A)", "SOC2": "CC7.1", "NIST": "SI-2"}
_INTEGRITY = {"PCI-DSS": "11.5.2", "HIPAA": "164.312(c)(1)", "SOC2": "CC7.1", "NIST": "SI-7"}
_BASELINE = {"PCI-DSS": "2.2.1", "HIPAA": "164.308(a)(1)(ii)(B)", "SOC2": "CC7.1",
             "NIST": "CM-6"}
_INVENTORY = {"PCI-DSS": "12.5.1", "HIPAA": "164.308(a)(1)(ii)(A)", "SOC2": "CC6.1",
              "NIST": "CM-8"}


def _perm(name: str, why: str) -> D.Perm:
    if name in QUERIES:
        return D.Perm(QUERIES[name].action, why, provider="azure")
    return D.Perm(A.READS[name].action, why, provider="azure")


def _def(cid, section, severity, compliance, remediation, risk, impact, steps, reads):
    """``reads``: (snapshot name, why) pairs. The CIS number comes from the mapping, so a
    check cannot cite one the mapping does not give it."""
    number = M.homes().get(cid)
    comp = dict(compliance, **({"CIS-AZURE": number} if number else {}))
    return D.CheckDef(id=cid, section=section, severity=severity, compliance=comp,
                      remediation=remediation, risk=risk, impact=impact, steps=tuple(steps),
                      permissions=tuple(_perm(n, why) for n, why in reads), provider="azure")


_SUB_PERM = ("storage", "list the storage accounts the check reads")
_DIRECTORY = (D.Perm("AuditLog.Read.All", "read which users have registered an MFA method, "
                     "to judge who may sign in to a VM", provider="azure"),
              D.Perm("GroupMember.Read.All", "read the members of groups holding a VM "
                     "sign-in role, to follow the role to the users in them", provider="azure"))


# ════════════════════════════════════════════════════════════════════════════
# declarations
# ════════════════════════════════════════════════════════════════════════════
_STG = "AZ-STORAGE"
_ACCT = "az storage account update --name <ACCOUNT> --resource-group <RG>"
_BLOB = "az storage account blob-service-properties update --account-name <ACCOUNT> --resource-group <RG>"
_FILE = "az storage account file-service-properties update --account-name <ACCOUNT> --resource-group <RG>"

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    # ── 9 Storage ───────────────────────────────────────────────────────────
    _def("AZ-STG-07", _STG, "MEDIUM", _NETWORK, f"{_ACCT} --public-network-access Disabled",
         "The storage account's public network access is not disabled. Its public "
         "endpoints exist on the internet, and only the firewall's rules judge each request "
         "to them. A firewall exception, a trusted-service bypass or an IP rule added for a "
         "contractor lets traffic from anywhere reach the account. With public access "
         "disabled, only private endpoints reach it, whatever the rules say.",
         "The account is reachable from the internet, subject only to its firewall rules.",
         ["Create private endpoints for every client network that uses the account.",
          "Set publicNetworkAccess to Disabled.",
          "Re-scan and confirm AZ-STG-07 passes."],
         [("storage", "read each storage account's public network access setting")]),
    _def("AZ-STG-08", _STG, "MEDIUM", _RECOVERY, f"{_FILE} --enable-delete-retention true "
         "--delete-retention-days 14",
         "Soft delete is off for the account's file shares. A deleted share is lost at "
         "once, with every file in it. Ransomware operators delete shares, and so does a "
         "careless script. Without a retention window, the only thing to restore from is a "
         "separate backup. Azure Backup for Files itself relies on soft delete to "
         "protect its snapshots.",
         "A deleted file share cannot be recovered.",
         ["Turn on soft delete for file shares with a retention period that covers your "
          "detection window (Microsoft suggests at least 7 days).",
          "Re-scan and confirm AZ-STG-08 passes."],
         [("storage", "list the storage accounts whose services it reads"),
          ("file_service", "read each account's file service properties")]),
    _def("AZ-STG-09", _STG, "MEDIUM", _STRONG_TLS, f"{_FILE} --versions SMB3.1.1",
         "The file service accepts SMB versions older than 3.1.1. SMB 2.1 has no encryption "
         "at all. SMB 3.0 lacks the pre-authentication integrity that stops a "
         "man-in-the-middle (an attacker on the network path) from downgrading the dialect. "
         "A client that negotiates these versions sends file contents and session keys that "
         "can be read or changed on the path. With no versions set, the service accepts "
         "every version.",
         "File traffic can be negotiated down to an unencrypted or downgradable dialect.",
         ["Confirm every client supports SMB 3.1.1 (Windows 10 / Server 2016 and later, "
          "current Linux kernels).",
          "Restrict the file service's SMB protocol versions to SMB3.1.1.",
          "Re-scan and confirm AZ-STG-09 passes."],
         [("storage", "list the storage accounts whose services it reads"),
          ("file_service", "read each account's SMB protocol settings")]),
    _def("AZ-STG-10", _STG, "MEDIUM", _STRONG_TLS, f"{_FILE} --channel-encryption AES-256-GCM",
         "SMB channel encryption accepts ciphers weaker than AES-256-GCM. With nothing set, "
         "the service also negotiates AES-128-CCM and AES-128-GCM. A client, or a "
         "downgrade on the path, can then choose one of them. AES-256-GCM is the strongest "
         "cipher SMB 3.1.1 offers. It is the one the benchmark requires for data in transit "
         "to file shares.",
         "File traffic can be protected by a weaker cipher than the account could require.",
         ["Restrict SMB channel encryption to AES-256-GCM.",
          "Re-scan and confirm AZ-STG-10 passes."],
         [("storage", "list the storage accounts whose services it reads"),
          ("file_service", "read each account's SMB channel encryption settings")]),
    _def("AZ-STG-11", _STG, "MEDIUM", _RECOVERY, f"{_BLOB} --enable-delete-retention true "
         "--delete-retention-days 14",
         "Blob soft delete is off. A deleted or overwritten blob cannot be recovered from "
         "the moment the request completes. An attacker with a data-plane write credential "
         "uses exactly this to destroy data. An accidental lifecycle rule or a bad sync job "
         "does the same by mistake. With a retention window, both cases end in a restore "
         "instead of a loss.",
         "Deleted or overwritten blobs cannot be recovered.",
         ["Turn on blob soft delete with a retention period that covers your detection "
          "window.",
          "Re-scan and confirm AZ-STG-11 passes."],
         [("storage", "list the storage accounts whose services it reads"),
          ("blob_service", "read each account's blob service properties")]),
    _def("AZ-STG-12", _STG, "MEDIUM", _RECOVERY, f"{_BLOB} --enable-container-delete-retention "
         "true --container-delete-retention-days 14",
         "Container soft delete is off. Deleting a container removes every blob in it at "
         "once, and blob soft delete does not bring them back. Blob-level retention protects "
         "blobs, not the container that holds them. One call by a compromised identity, or "
         "one mistaken script, removes the whole container with no restore.",
         "A deleted container and everything in it cannot be recovered.",
         ["Turn on container soft delete with a retention period that covers your detection "
          "window.",
          "Re-scan and confirm AZ-STG-12 passes."],
         [("storage", "list the storage accounts whose services it reads"),
          ("blob_service", "read each account's container delete retention policy")]),
    _def("AZ-STG-13", _STG, "LOW", _RECOVERY, f"{_BLOB} --enable-versioning true",
         "Blob versioning is off, so overwriting a blob replaces its previous contents "
         "permanently. Soft delete covers deletion only. An attacker may encrypt blobs in "
         "place, or an application bug may write bad data over good data. In both cases "
         "there is no earlier version to return to. Versioning keeps each earlier state as "
         "a version that can be recovered.",
         "An overwritten blob's earlier contents cannot be recovered.",
         ["Turn on blob versioning, and add a lifecycle rule that expires old versions to "
          "limit the cost.",
          "Re-scan and confirm AZ-STG-13 passes."],
         [("storage", "list the storage accounts whose services it reads"),
          ("blob_service", "read whether each account versions its blobs")]),
    _def("AZ-STG-14", _STG, "LOW", _CRED_AGE, f"{_ACCT} --key-exp-days 90",
         "The account has no key expiration policy. Nothing records how long its access "
         "keys may live, and Azure never flags a key that has lived longer than that. "
         "Account keys are full-control credentials that never expire on their own. Without "
         "a policy, a key copied into a script years ago is as valid today as on the day it "
         "was created, and nothing in Azure says it is overdue.",
         "Old account keys are never flagged for rotation.",
         ["Set a key expiration period on the account (90 days is the usual choice).",
          "Rotate both keys, then re-scan and confirm AZ-STG-14 passes."],
         [("storage", "read each storage account's key policy")]),
    _def("AZ-STG-15", _STG, "MEDIUM", _CRED_AGE,
         "az storage account keys renew --account-name <ACCOUNT> --resource-group <RG> --key key1",
         "An access key has not been regenerated in more than 90 days while Shared Key "
         "authorization is allowed. Account keys grant full control of every service in "
         "the account and bypass data-plane RBAC. The longer a key lives, the more copies of "
         "it exist in pipelines, laptops and old configuration. Any one of those copies "
         "works until the key is regenerated.",
         "An old, widely copied account key still grants full control of the account.",
         ["Move clients to Entra ID authorization, or to the other key, before rotating.",
          "Regenerate the old key and update the clients that still need it.",
          "Re-scan and confirm AZ-STG-15 passes."],
         [("storage", "read when each storage account's keys were created")]),
    _def("AZ-STG-16", _STG, "LOW", _NETWORK,
         "az network private-endpoint create --name <PE> --resource-group <RG> --vnet-name "
         "<VNET> --subnet <SUBNET> --private-connection-resource-id <ACCOUNT_ID> --group-id blob "
         "--connection-name <PE>",
         "The account has no approved private endpoint, so every client reaches it over its "
         "public endpoint. Traffic then leaves the virtual network. Public access cannot be "
         "disabled on the account without cutting off its clients. Network isolation "
         "depends on a firewall rule list, and such lists tend to gain exceptions over time.",
         "The account cannot be isolated from the internet without breaking its clients.",
         ["Create a private endpoint for each storage service the clients use, with its "
          "private DNS zone.",
          "Move clients to the private endpoint, then consider disabling public access.",
          "Re-scan and confirm AZ-STG-16 passes."],
         [("storage", "read each storage account's private endpoint connections")]),
    _def("AZ-STG-17", _STG, "LOW", _SHARED_CRED, f"{_ACCT} --default-to-oauth-authentication true",
         "The Azure portal defaults to Shared Key when someone opens the account's data. "
         "Browsing the data in the portal then uses the account key without any warning, "
         "and every such read and write is recorded against the key, not the person. "
         "Defaulting to Entra authorization makes the portal use the signed-in user's own "
         "data-plane role. That role is audited and can be removed.",
         "Portal data access uses the account key and cannot be traced to a person.",
         ["Grant the people who browse data a data-plane role (Storage Blob Data Reader or "
          "similar).",
          "Set defaultToOAuthAuthentication to true.",
          "Re-scan and confirm AZ-STG-17 passes."],
         [("storage", "read each storage account's portal authorization default")]),
    _def("AZ-STG-18", _STG, "LOW", _NETWORK, f"{_ACCT} --bypass AzureServices",
         "The storage firewall does not let trusted Microsoft services through. This looks "
         "safer, but it is not. Azure Backup, Defender for Storage, Event Grid and diagnostic "
         "logging then cannot reach the account, so operators open the firewall to all "
         "networks to make them work. The trusted-services exception admits only those "
         "services, authenticated as themselves.",
         "Backup, logging and Defender cannot reach the account through its firewall.",
         ["Add AzureServices to the network rule set's bypass list.",
          "Re-scan and confirm AZ-STG-18 passes."],
         [("storage", "read each storage account's firewall bypass list")]),
    _def("AZ-STG-19", _STG, "MEDIUM", _PUBLIC_DATA, f"{_ACCT} --allow-cross-tenant-replication false",
         "Object replication to accounts in other Entra tenants is allowed. Anyone who can "
         "write a replication policy on the account can then copy its blobs, continuously, "
         "into a storage account in a tenant the organisation does not control. This uses an "
         "Azure-native feature, and the data does not pass through anything the organisation "
         "watches.",
         "Data can be replicated continuously to another organisation's tenant.",
         ["Confirm no replication policy targets an account in another tenant.",
          "Set allowCrossTenantReplication to false.",
          "Re-scan and confirm AZ-STG-19 passes."],
         [("storage", "read whether each storage account allows cross-tenant replication")]),
    _def("AZ-STG-20", _STG, "LOW", _CHANGE,
         "az lock create --name <LOCK> --lock-type CanNotDelete --resource-group <RG> "
         "--resource <ACCOUNT> --resource-type Microsoft.Storage/storageAccounts",
         "No delete lock covers the storage account. Anyone with Contributor on it can "
         "delete the whole account, and every container, share, queue and table in it, in "
         "one call. Soft delete does not cover deleting the account itself. A CanNotDelete "
         "lock at the account, its resource group or its subscription makes that call fail "
         "until someone with lock rights removes the lock first.",
         "One call deletes the account and everything in it.",
         ["Add a CanNotDelete lock to the account (or its resource group).",
          "Restrict who can remove locks (see AZ-RBAC-03).",
          "Re-scan and confirm AZ-STG-20 passes."],
         [("storage", "list the storage accounts whose services it reads"),
          ("locks", "read the resource locks in each subscription")]),
    _def("AZ-STG-21", _STG, "MEDIUM", _RECOVERY, f"{_ACCT} --sku Standard_GZRS",
         "A storage account tagged as holding classified data is not geo-redundant, so all "
         "its copies are in one region. A regional outage makes the data unavailable for "
         "as long as the outage lasts. A regional disaster loses the data. Geo-redundant "
         "storage keeps an asynchronous copy in the paired region, and Microsoft can fail "
         "over to it.",
         "Classified data is held in a single region.",
         ["Change the account's redundancy to GRS, RA-GRS, GZRS or RA-GZRS (a live "
          "migration for most account kinds).",
          "Re-scan and confirm AZ-STG-21 passes."],
         [("storage", "read each storage account's redundancy and tags")]),
)}


# ════════════════════════════════════════════════════════════════════════════
# evaluation
# ════════════════════════════════════════════════════════════════════════════
_Row = Tuple[str, str, str]          # (status, resource, message)


@dataclass
class Ctx:
    snap: Snapshot
    inv: Mapping[str, List[ResourceRecord]]
    directory: Optional[DirectorySnapshot]

    @property
    def scope(self) -> str:
        return self.snap.scope_uid

    def arm(self, name: str, parent: str):
        """(the read's answer for ``parent``, why it is missing). Both None when the
        parent was not read because the read does not apply to it."""
        row = A.by_parent(self.snap, name).get(str(parent).lower())
        if row is None:
            return None, None
        if "gap" in row:
            return None, str(row["gap"])
        return row.get("items" if A.READS[name].listing else "item"), None

    def subscriptions(self) -> List[str]:
        return list(self.snap.subscriptions)


def _low(v) -> str:
    return str(v or "").lower()


def _prop(r: ResourceRecord, *path):
    v = r.properties
    for p in path:
        if not isinstance(v, Mapping) or p not in v:
            return None
        v = v[p]
    return v


def _get(d, *path):
    v = d
    for p in path:
        if not isinstance(v, Mapping) or p not in v:
            return None
        v = v[p]
    return v


def _sub_of(resource_id: str) -> str:
    parts = _low(resource_id).split("/")
    return parts[2] if len(parts) > 2 and parts[1] == "subscriptions" else ""


def _unstated(prop: str) -> str:
    return f"NOT EVALUATED — Resource Graph did not report {prop} for this resource"


def _each(ctx: Ctx, family: str, fn, *, applies: str = "") -> List[_Row]:
    """``fn(ctx, record)`` -> (status, message) or None (the check does not apply to it)."""
    recs = ctx.inv.get(family, [])
    if not recs:
        return [("INFO", ctx.scope, f"No {QUERIES[family].noun} in scope")]
    out = []
    for r in recs:
        got = fn(ctx, r)
        if got is not None:
            out.append((got[0], r.id, f"{got[1]} | {r.name}"))
    return out or [("INFO", ctx.scope, f"No {applies or QUERIES[family].noun} the check "
                                       f"applies to")]


def _each_sub(ctx: Ctx, fn) -> List[_Row]:
    """``fn(ctx, subscription id)`` -> (status, message) or None."""
    out = []
    for sub in ctx.subscriptions():
        got = fn(ctx, sub)
        if got is not None:
            out.append((got[0], f"/subscriptions/{sub}", got[1]))
    return out or [("INFO", ctx.scope, "No subscription is visible in scope")]


def _service(ctx: Ctx, read: str, r: ResourceRecord):
    """A storage account's service properties (blob or file) and why they are missing."""
    item, gap = ctx.arm(read, r.id)
    if gap:
        return None, f"NOT EVALUATED — {gap}"
    if item is None:
        return None, None
    return (item.get("properties") or {}), None


def _on_service(read: str, judge):
    def fn(ctx, r):
        props, why = _service(ctx, read, r)
        if why:
            return "WARN", why
        if props is None:
            return None
        return judge(props)
    return fn


# ── 9 Storage ───────────────────────────────────────────────────────────────
def _stg_pna(ctx, r):
    v = _prop(r, "publicNetworkAccess")
    if _low(v) == "disabled":
        return "PASS", "Public network access is disabled"
    if _low(v) not in ("", "enabled"):
        return "WARN", (f"NOT EVALUATED — public network access is {v}, which this check "
                        f"does not model")
    # Absent: the account's public endpoint is governed by its firewall alone (enabled).
    return "FAIL", "Public network access is not disabled (unset means enabled)"


def _retention(props, key, what):
    pol = props.get(key) or {}
    if pol.get("enabled") is True:
        return "PASS", f"{what} soft delete is on ({pol.get('days', '?')} days)"
    return "FAIL", f"{what} soft delete is off"


def _smb_versions(props):
    v = _get(props, "protocolSettings", "smb", "versions")
    if not v:
        return "FAIL", "Every SMB version is accepted (no versions are set)"
    allowed = {x.strip().upper() for x in str(v).split(";") if x.strip()}
    old = sorted(x for x in allowed if x in ("SMB2.1", "SMB3.0"))
    if old:
        return "FAIL", f"SMB versions older than 3.1.1 are accepted: {', '.join(old)}"
    return "PASS", f"Only {', '.join(sorted(allowed))} is accepted"


def _smb_channel(props):
    v = _get(props, "protocolSettings", "smb", "channelEncryption")
    if not v:
        return "FAIL", "Every SMB channel cipher is accepted (none is set)"
    allowed = {x.strip().upper() for x in str(v).split(";") if x.strip()}
    weak = sorted(x for x in allowed if x != "AES-256-GCM")
    if weak:
        return "FAIL", f"SMB channel encryption accepts {', '.join(weak)}"
    return "PASS", "SMB channel encryption is AES-256-GCM only"


def _shared_key_off(r) -> bool:
    return _prop(r, "allowSharedKeyAccess") is False


def _stg_key_policy(ctx, r):
    if _shared_key_off(r):
        return "PASS", "Shared Key authorization is disabled, so the keys authorize nothing"
    days = _prop(r, "keyPolicy", "keyExpirationPeriodInDays")
    if isinstance(days, int) and days > 0:
        return "PASS", f"Access keys are due for rotation every {days} days"
    return "FAIL", "No key expiration policy is set"


_KEY_MAX_DAYS = 90


def _parse(ts) -> Optional[datetime]:
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _stg_key_age(ctx, r):
    if _shared_key_off(r):
        return "PASS", "Shared Key authorization is disabled, so the keys authorize nothing"
    if not ctx.snap.collected_at:
        return "WARN", "NOT EVALUATED — the snapshot does not record when it was collected"
    created = _prop(r, "keyCreationTime") or {}
    now = datetime.fromtimestamp(ctx.snap.collected_at, tz=timezone.utc)
    old, unknown = [], []
    for key in ("key1", "key2"):
        t = _parse(created.get(key)) if created.get(key) else None
        if t is None:
            unknown.append(key)
        elif (now - t).days > _KEY_MAX_DAYS:
            old.append(f"{key} ({(now - t).days} days)")
    if old:
        return "FAIL", f"Not regenerated in more than {_KEY_MAX_DAYS} days: {', '.join(old)}"
    if unknown:
        # Azure records keyCreationTime only from 2019 on: a key with none has never been
        # regenerated since then, or was not reported.
        return "WARN", (f"NOT EVALUATED — Azure did not report when {', '.join(unknown)} "
                        f"was created (never regenerated since 2019, or not reported)")
    return "PASS", f"Both keys were regenerated within {_KEY_MAX_DAYS} days"


def _approved_endpoints(r) -> List[dict]:
    return [c for c in _prop(r, "privateEndpointConnections") or []
            if _low(_get(c, "properties", "privateLinkServiceConnectionState", "status"))
            == "approved"]


def _private_endpoint(what):
    def fn(ctx, r):
        n = len(_approved_endpoints(r))
        if n:
            return "PASS", f"{n} approved private endpoint(s)"
        return "FAIL", f"The {what} has no approved private endpoint"
    return fn


def _stg_oauth(ctx, r):
    if _prop(r, "defaultToOAuthAuthentication") is True:
        return "PASS", "The portal defaults to Entra authorization"
    # Azure documents false as the default.
    return "FAIL", "The portal defaults to Shared Key (unset means false)"


def _stg_bypass(ctx, r):
    acls = _prop(r, "networkAcls")
    if acls is None:
        return "WARN", _unstated("networkAcls")
    bypass = {x.strip().lower() for x in str(acls.get("bypass") or "").split(",")}
    if "azureservices" in bypass:
        return "PASS", "Trusted Microsoft services may pass the firewall"
    return "FAIL", f"Trusted Microsoft services are not exempt (bypass: {acls.get('bypass') or 'None'})"


def _stg_cross_tenant(ctx, r):
    v = _prop(r, "allowCrossTenantReplication")
    if v is False:
        return "PASS", "Cross-tenant replication is disallowed"
    if v is True:
        return "FAIL", "Cross-tenant replication is allowed"
    # Azure changed the default to false for accounts created from December 2023; for an
    # older account the absence meant allowed. Not reported is therefore not decided.
    return "WARN", _unstated("allowCrossTenantReplication")


def _covering_locks(ctx: Ctx, resource_id: str):
    """(the locks that cover ``resource_id``, why they could not be read)."""
    sub = _sub_of(resource_id)
    items, gap = ctx.arm("locks", f"/subscriptions/{sub}")
    if gap:
        return None, gap
    rid = _low(resource_id)
    out = []
    for lock in items or []:
        scope = _low(lock.get("id")).split("/providers/microsoft.authorization/locks/")[0]
        if scope and (rid == scope or rid.startswith(scope + "/")):
            out.append(lock)
    return out, None


def _stg_lock(ctx, r):
    locks, gap = _covering_locks(ctx, r.id)
    if gap:
        return "WARN", f"NOT EVALUATED — the subscription's locks could not be read ({gap})"
    levels = {_low(_get(lk, "properties", "level")) for lk in locks}
    if levels & {"cannotdelete", "readonly"}:
        return "PASS", "A delete lock covers the account"
    return "FAIL", "No CanNotDelete or ReadOnly lock covers the account"


_GEO = ("grs", "ragrs", "gzrs", "ragzrs")


def _stg_geo(ctx, r):
    if azure_public_data.crown(r) is None:
        return None
    sku = _low((r.sku or {}).get("name"))
    if not sku:
        return "WARN", "NOT EVALUATED — Resource Graph did not report the account's SKU"
    if sku.rsplit("_", 1)[-1] in _GEO:
        return "PASS", f"The classified account is geo-redundant ({r.sku.get('name')})"
    return "FAIL", f"The classified account is held in one region ({r.sku.get('name')})"


def _stg_versioning(ctx, r):
    props, why = _service(ctx, "blob_service", r)
    if why:
        return "WARN", why
    if props is None:
        return None
    if props.get("isVersioningEnabled") is True:
        return "PASS", "Blob versioning is on"
    if _prop(r, "isHnsEnabled") is True:
        # Versioning came late, and with limits, to hierarchical-namespace (Data Lake)
        # accounts; off there is not decided as a misconfiguration.
        return "WARN", ("NOT EVALUATED — blob versioning is off on a hierarchical-namespace "
                        "account, where its availability differs")
    return "FAIL", "Blob versioning is off"


#: check id -> (the snapshot reads it needs, its evaluation)
CHECKS: Dict[str, Tuple[Tuple[str, ...], Callable[[Ctx], List[_Row]]]] = {
    "AZ-STG-07": (("storage",), lambda c: _each(c, "storage", _stg_pna)),
    "AZ-STG-08": (("storage", "file_service"), lambda c: _each(
        c, "storage", _on_service("file_service", lambda p: _retention(
            p, "shareDeleteRetentionPolicy", "File share")), applies="accounts with a file service")),
    "AZ-STG-09": (("storage", "file_service"), lambda c: _each(
        c, "storage", _on_service("file_service", _smb_versions),
        applies="accounts with a file service")),
    "AZ-STG-10": (("storage", "file_service"), lambda c: _each(
        c, "storage", _on_service("file_service", _smb_channel),
        applies="accounts with a file service")),
    "AZ-STG-11": (("storage", "blob_service"), lambda c: _each(
        c, "storage", _on_service("blob_service", lambda p: _retention(
            p, "deleteRetentionPolicy", "Blob")), applies="accounts with a blob service")),
    "AZ-STG-12": (("storage", "blob_service"), lambda c: _each(
        c, "storage", _on_service("blob_service", lambda p: _retention(
            p, "containerDeleteRetentionPolicy", "Container")),
        applies="accounts with a blob service")),
    "AZ-STG-13": (("storage", "blob_service"), lambda c: _each(
        c, "storage", _stg_versioning, applies="accounts with a blob service")),
    "AZ-STG-14": (("storage",), lambda c: _each(c, "storage", _stg_key_policy)),
    "AZ-STG-15": (("storage",), lambda c: _each(c, "storage", _stg_key_age)),
    "AZ-STG-16": (("storage",), lambda c: _each(c, "storage", _private_endpoint("account"))),
    "AZ-STG-17": (("storage",), lambda c: _each(c, "storage", _stg_oauth)),
    "AZ-STG-18": (("storage",), lambda c: _each(c, "storage", _stg_bypass)),
    "AZ-STG-19": (("storage",), lambda c: _each(c, "storage", _stg_cross_tenant)),
    "AZ-STG-20": (("storage", "locks"), lambda c: _each(c, "storage", _stg_lock)),
    "AZ-STG-21": (("storage",), lambda c: _each(c, "storage", _stg_geo,
                                                applies="storage accounts tagged as "
                                                        "holding classified data")),
}


# ════════════════════════════════════════════════════════════════════════════
# 7 Networking, 8.4 Bastion, 8.5 DDoS
# ════════════════════════════════════════════════════════════════════════════
_NET = "AZ-NETWORK"
_NSG_RULE = ("az network nsg rule update --resource-group <RG> --nsg-name <NSG> --name <RULE> "
             "--source-address-prefixes <TRUSTED_CIDR>")


def _nsg_def(cid, severity, what, ports_text, risk, impact):
    return _def(cid, _NET, severity, _NETWORK, _NSG_RULE, risk, impact,
                [f"Replace the any/Internet source on the rules that admit {what} with the "
                 f"specific ranges that need it, or remove them.",
                 "Check the effective rules on each network interface the NSG covers.",
                 f"Re-scan and confirm {cid} passes."],
                [("nsg", f"read each network security group's rules for {ports_text}")])


def _agw_def(cid, severity, compliance, remediation, risk, impact, steps):
    return _def(cid, "AZ-APPGATEWAY", severity, compliance, remediation, risk, impact, steps,
                [("app_gateway", "read each application gateway's configuration")])


DEFS.update({d.id: d for d in (
    _nsg_def("AZ-NSG-02", "HIGH", "RDP", "RDP (3389)",
             "A network security group allows inbound RDP (3389) from any source. RDP is "
             "scanned continuously across the whole internet, and ransomware operators use "
             "it very often. Brute force against weak passwords, credential stuffing with "
             "leaked passwords, and the protocol's own history of remote code execution "
             "flaws can each turn an exposed port on any VM behind this NSG into remote "
             "access.",
             "Remote desktop on the VMs is reachable from the internet."),
    _nsg_def("AZ-NSG-03", "MEDIUM", "UDP", "UDP ports",
             "A network security group allows inbound UDP from the whole internet. UDP "
             "services (DNS, NTP, SNMP, memcached, SSDP, CLDAP) answer unauthenticated "
             "packets with larger ones. An exposed service can therefore be used as an "
             "amplification source in DDoS attacks on other people. It is also probed for "
             "its own vulnerabilities. UDP has no connection state for the NSG to rely on.",
             "UDP services on the VMs are reachable, and usable for amplification, from the "
             "internet."),
    _nsg_def("AZ-NSG-04", "LOW", "HTTP or HTTPS", "HTTP (80) and HTTPS (443)",
             "A network security group allows HTTP (80) or HTTPS (443) directly to the VMs "
             "from the whole internet. A web workload served this way has no web application "
             "firewall, no TLS termination policy and no DDoS layer in front of it. Any "
             "unpatched framework on it can be attacked with a single request. The benchmark "
             "asks for such traffic to arrive through a front door or application gateway "
             "instead.",
             "Web servers on the VMs are reachable from the internet with no protection in "
             "front of them."),
    _def("AZ-NET-01", _NET, "LOW", _LOG_RETAIN,
         "az network watcher flow-log update --location <REGION> --name <FLOW_LOG> --retention 90",
         "An NSG flow log keeps its records for fewer than 90 days. Flow logs are the only "
         "record of which addresses talked to which. An intrusion is typically found "
         "weeks or months after it began. If the records are deleted before then, the "
         "investigation cannot say where an attacker came from or what they reached.",
         "Network evidence is deleted before most intrusions are discovered.",
         ["Set the flow log's retention to 90 days or more (0 keeps the records forever).",
          "Re-scan and confirm AZ-NET-01 passes."],
         [("flow_logs", "read each flow log's retention policy")]),
    _def("AZ-NET-02", _NET, "LOW", _MONITORING,
         "az network watcher configure --resource-group NetworkWatcherRG --locations <REGION> "
         "--enabled true",
         "A region that holds virtual networks has no Network Watcher. Flow logs, "
         "connection troubleshooting, packet capture and the topology view are all "
         "unavailable there. When something goes wrong on the network in that region, "
         "there is no Azure tooling to see what happened. Flow logs cannot be turned on "
         "until a watcher exists.",
         "Network diagnostics and flow logging are unavailable in the region.",
         ["Enable Network Watcher in the region (Azure creates it in NetworkWatcherRG).",
          "Re-scan and confirm AZ-NET-02 passes."],
         [("vnet", "read where the virtual networks are"),
          ("network_watcher", "read where Network Watcher is enabled")]),
    _def("AZ-NET-03", _NET, "LOW", _LOG_RETAIN,
         "az network watcher flow-log update --location <REGION> --name <FLOW_LOG> --retention 90",
         "A virtual network flow log keeps its records for fewer than 90 days. VNet flow "
         "logs replace NSG flow logs as the record of which addresses talked to which. An "
         "intrusion is usually found long after it began. If the records are gone by then, "
         "the investigation has no network evidence.",
         "Network evidence is deleted before most intrusions are discovered.",
         ["Set the flow log's retention to 90 days or more (0 keeps the records forever).",
          "Re-scan and confirm AZ-NET-03 passes."],
         [("flow_logs", "read each flow log's retention policy")]),
    _def("AZ-NET-04", _NET, "MEDIUM", _SHARED_CRED,
         "az network vnet-gateway update --resource-group <RG> --name <GATEWAY> "
         "--vpn-auth-type AAD",
         "The gateway's point-to-site VPN accepts certificate or RADIUS authentication. A "
         "client certificate is a long-lived file. It works from any device it is copied "
         "to, and Conditional Access and MFA do not cover it. Entra ID authentication puts "
         "each VPN sign-in through the same identity controls as every other sign-in.",
         "A copied client certificate gives access to the private network from anywhere.",
         ["Configure Entra ID authentication on the point-to-site configuration and move "
          "clients to the Azure VPN Client.",
          "Remove the certificate and RADIUS authentication types, and revoke the client "
          "certificates.",
          "Re-scan and confirm AZ-NET-04 passes."],
         [("vpn_gateway", "read each VPN gateway's point-to-site authentication types")]),
    _def("AZ-NET-05", _NET, "MEDIUM", _NETWORK,
         "az network vnet subnet update --resource-group <RG> --vnet-name <VNET> --name <SUBNET> "
         "--network-security-group <NSG>",
         "A subnet has no network security group, so nothing filters traffic into it at the "
         "subnet level. Any resource placed there is open to everything its own interface "
         "allows. A VM with a Basic public IP or no NIC-level NSG is reachable on every "
         "port. A subnet NSG is the control that still protects a resource when that "
         "resource is misconfigured.",
         "Resources placed in the subnet have no subnet-level filtering.",
         ["Associate an NSG with the subnet that allows only the traffic its workloads need.",
          "Re-scan and confirm AZ-NET-05 passes."],
         [("vnet", "read each virtual network's subnets and their NSGs")]),
    _def("AZ-NET-06", _NET, "LOW", _NETWORK,
         "az network bastion create --name <BASTION> --resource-group <RG> --vnet-name <VNET> "
         "--public-ip-address <PIP> --location <REGION>",
         "A subscription with virtual machines has no Azure Bastion host, so administrators "
         "reach those VMs some other way. In practice this means SSH or RDP open to the "
         "internet, or a jump box with a public IP. Bastion gives browser and native-client "
         "access over TLS from the portal without exposing any management port.",
         "VM administration likely depends on exposed management ports.",
         ["Deploy Azure Bastion into the virtual network (or a peered hub) the VMs use.",
          "Close the SSH and RDP rules that admitted administrators from the internet.",
          "Re-scan and confirm AZ-NET-06 passes."],
         [("vm", "read which subscriptions hold virtual machines"),
          ("bastion", "read where Bastion hosts are deployed")]),
    _def("AZ-NET-07", _NET, "LOW", _DOS,
         "az network vnet update --resource-group <RG> --name <VNET> --ddos-protection true "
         "--ddos-protection-plan <PLAN_ID>",
         "The virtual network has no DDoS Network Protection. The free infrastructure "
         "protection Azure gives every public IP is tuned to protect Azure itself, not each "
         "application. An attack smaller than Azure's thresholds can still take a "
         "workload offline. Network Protection adapts thresholds per public IP and includes "
         "cost protection and rapid response.",
         "Public workloads in the network can be taken offline by volumetric attacks.",
         ["Create (or reuse) a DDoS protection plan and enable it on the virtual network.",
          "Re-scan and confirm AZ-NET-07 passes."],
         [("vnet", "read whether each virtual network has DDoS protection")]),
    _def("AZ-AGW-01", "AZ-APPGATEWAY", "MEDIUM", _WAF,
             "az network application-gateway update --resource-group <RG> --name <GATEWAY> "
             "--sku WAF_v2 --set firewallPolicy.id=<WAF_POLICY_ID>",
             "The application gateway runs no web application firewall, so requests reach "
             "the backends exactly as clients send them. SQL injection, cross-site "
             "scripting, path traversal and known framework exploits all pass through. The "
             "gateway terminates TLS for them and forwards the attack to the application in "
             "plain HTTP.",
             "Web attacks reach the applications behind the gateway without any filtering.",
             ["Move the gateway to the WAF_v2 tier and associate a WAF policy in Prevention "
              "mode with the OWASP core rule set.",
              "Re-scan and confirm AZ-AGW-01 passes."],
             [("app_gateway", "read each application gateway's tier and WAF policy link"),
              ("waf_policy", "read whether the linked WAF policy is itself enabled")]),
    _agw_def("AZ-AGW-02", "MEDIUM", _STRONG_TLS,
             "az network application-gateway ssl-policy set --resource-group <RG> "
             "--gateway-name <GATEWAY> --policy-type Predefined --name AppGwSslPolicy20220101",
             "The application gateway's TLS policy accepts TLS 1.0 or 1.1. Clients that "
             "negotiate those versions are exposed to downgrade and padding-oracle attacks. "
             "Every client's TLS session ends at the gateway, so its policy sets the "
             "minimum for every application behind it.",
             "Client connections to the gateway can be negotiated down to weak TLS.",
             ["Set the gateway's SSL policy to AppGwSslPolicy20220101 (or a custom policy "
              "with a minimum of TLSv1_2).",
              "Re-scan and confirm AZ-AGW-02 passes."]),
    _agw_def("AZ-AGW-03", "LOW", _IN_TRANSIT,
             "az network application-gateway update --resource-group <RG> --name <GATEWAY> "
             "--http2 Enabled",
             "The application gateway does not serve HTTP/2. The benchmark asks for it for "
             "two reasons. Clients that cannot negotiate HTTP/2 fall back to HTTP/1.1, where "
             "request smuggling between the gateway and the backend has a long history. "
             "Also, HTTP/2's binary framing removes the header ambiguities those attacks "
             "rely on at the client edge.",
             "Clients can use only HTTP/1.1 at the gateway.",
             ["Enable HTTP/2 on the gateway.",
              "Re-scan and confirm AZ-AGW-03 passes."]),
    _def("AZ-WAF-01", "AZ-APPGATEWAY", "MEDIUM", _WAF,
         "az network application-gateway waf-policy update --resource-group <RG> --name <POLICY> "
         "--set policySettings.requestBodyCheck=true",
         "The WAF policy does not inspect request bodies, so its rules see only the URL and "
         "headers. A POST or PUT carrying SQL injection or a deserialisation payload in its "
         "body passes unchecked. Most attacks on APIs and forms are in the body. The "
         "firewall then protects the parts of the request that attackers need least.",
         "Attacks in request bodies pass the web application firewall.",
         ["Turn on request body inspection in the policy settings (and set a body size limit "
          "that fits the applications).",
          "Re-scan and confirm AZ-WAF-01 passes."],
         [("waf_policy", "read each WAF policy's settings")]),
    _def("AZ-WAF-02", "AZ-APPGATEWAY", "LOW", _WAF,
         "az network application-gateway waf-policy managed-rule rule-set add --resource-group "
         "<RG> --policy-name <POLICY> --type Microsoft_BotManagerRuleSet --version 1.0",
         "The WAF policy runs no bot protection rule set. Credential stuffing, scraping and "
         "vulnerability scanning come almost entirely from known bad bots. Without the bot "
         "manager rule set, the firewall cannot tell them from customers. They are judged "
         "only by the generic attack signatures they are built to avoid.",
         "Known malicious bots reach the applications as ordinary clients.",
         ["Add the Microsoft_BotManagerRuleSet managed rule set to the policy.",
          "Re-scan and confirm AZ-WAF-02 passes."],
         [("waf_policy", "read each WAF policy's managed rule sets")]),
)})


def nsg_check(r: ResourceRecord, proto: str, ports: Optional[Sequence[int]], label: str):
    """Whether an NSG admits ``ports`` (every port of ``proto`` when None) from the whole
    internet, judged by the access graph's priority-ordered evaluation: an Allow shadowed
    by a higher-priority Deny opens nothing. Names the rules that do."""
    rules = _prop(r, "securityRules")
    if rules is None:
        return "WARN", _unstated("securityRules")
    # Each address family on its own: a rule whose source is ::/0 matches only IPv6, so a
    # Deny for one family must never shadow an any-source Allow for the other.
    allowed = sorted({rng for family in (4, 6)
                      for rng in (azure_graph.nsg_inbound(r, family=family) or {}).get(proto, [])})
    if ports is None:
        open_ports = [f"{lo}-{hi}" if lo != hi else str(lo) for lo, hi in allowed]
    else:
        open_ports = [str(p) for p in ports if any(lo <= p <= hi for lo, hi in allowed)]
    if not open_ports:
        return "PASS", f"No inbound rule opens {label} to the internet"
    names = []
    for rule in rules:
        p = (rule or {}).get("properties") or {}
        if _low(p.get("direction")) != "inbound" or _low(p.get("access")) != "allow" or \
                _low(p.get("protocol") or "*") not in ("*", proto):
            continue
        sources = [p.get("sourceAddressPrefix")] + list(p.get("sourceAddressPrefixes") or [])
        if not azure_graph.internet_sources(sources):
            continue
        if ports is not None:
            # Only a rule whose own ports include one being reported is a cause. Every
            # any-source Allow rule was named, so SSH was "opened by" the HTTPS rule.
            spans = [azure_graph._ports(x) for x in
                     [p.get("destinationPortRange")] + list(p.get("destinationPortRanges") or [])]
            mine = [int(x) for x in open_ports]
            if not any(sp and sp[0] <= q <= sp[1] for sp in spans for q in mine):
                continue
        names.append(str(rule.get("name", "?")))
    shown = ", ".join(open_ports[:8])
    return "FAIL", (f"{label} open to the internet ({proto}/{shown})"
                    + (f" by {', '.join(names[:8])}" if names else ""))


def _flow_target(fl: ResourceRecord) -> str:
    return _low(_prop(fl, "targetResourceId"))


def _is_nsg_target(t: str) -> bool:
    return "/microsoft.network/networksecuritygroups/" in t


def _flow_retention(want_nsg: bool):
    def fn(ctx, fl):
        if _is_nsg_target(_flow_target(fl)) != want_nsg:
            return None
        if _prop(fl, "enabled") is False:
            return "FAIL", "The flow log is disabled"
        pol = _prop(fl, "retentionPolicy")
        if not isinstance(pol, dict):
            # Not reported is not "no retention policy": the module's rule is that an
            # unreported property is a WARN (adversarial review 2026-11-22).
            return "WARN", _unstated("retentionPolicy")
        days = pol.get("days")
        if pol.get("enabled") is not True or days == 0:
            # Azure keeps the records with no retention policy, and 0 means forever.
            return "PASS", "Flow log records are kept indefinitely"
        if not isinstance(days, int):
            return "WARN", _unstated("retentionPolicy.days")
        if days >= 90:
            return "PASS", f"Flow log records are kept {days} days"
        return "FAIL", f"Flow log records are kept only {days} days"
    return fn


def _net_watcher(ctx):
    watched = {(_sub_of(w.id), _low(w.location)) for w in ctx.inv.get("network_watcher", [])}
    regions = sorted({(_sub_of(v.id), _low(v.location)) for v in ctx.inv.get("vnet", [])
                      if v.location})
    if not regions:
        return [("INFO", ctx.scope, "No virtual networks in scope")]
    return [("PASS" if (sub, loc) in watched else "FAIL",
             f"/subscriptions/{sub}/providers/Microsoft.Network/locations/{loc}",
             f"Network Watcher is {'enabled' if (sub, loc) in watched else 'not enabled'} "
             f"in {loc}, where the subscription has virtual networks")
            for sub, loc in regions]


def _vpn_p2s(ctx, r):
    if _low(_prop(r, "gatewayType")) != "vpn":
        return None
    cfg = _prop(r, "vpnClientConfiguration")
    if not cfg:
        return None                               # no point-to-site configuration
    types = [str(t) for t in cfg.get("vpnAuthenticationTypes") or []]
    if not types:
        return "WARN", _unstated("vpnClientConfiguration.vpnAuthenticationTypes")
    other = [t for t in types if t.lower() != "aad"]
    if other:
        return "FAIL", f"Point-to-site VPN accepts {', '.join(other)} authentication"
    return "PASS", "Point-to-site VPN accepts Entra ID authentication only"


#: Subnets Azure does not allow an NSG on.
_NO_NSG_SUBNETS = {"gatewaysubnet", "azurefirewallsubnet", "azurefirewallmanagementsubnet",
                   "routeserversubnet"}


def _subnets(ctx):
    out = []
    for v in ctx.inv.get("vnet", []):
        for sn in _prop(v, "subnets") or []:
            name = str(sn.get("name") or str(sn.get("id", "?")).rsplit("/", 1)[-1])
            if name.lower() in _NO_NSG_SUBNETS:
                continue
            nsg = _get(sn, "properties", "networkSecurityGroup", "id")
            text = (f"The subnet has NSG {str(nsg).rsplit('/', 1)[-1]}" if nsg
                    else "The subnet has no network security group")
            out.append(("PASS" if nsg else "FAIL",
                        str(sn.get("id") or f"{v.id}/subnets/{name}"),
                        f"{text} | {v.name}/{name}"))
    return out or [("INFO", ctx.scope, "No subnets in scope that may carry an NSG")]


def _bastion(ctx):
    with_vms = sorted({_sub_of(v.id) for v in ctx.inv.get("vm", [])})
    if not with_vms:
        return [("INFO", ctx.scope, "No virtual machines in scope")]
    hosts = {_sub_of(b.id) for b in ctx.inv.get("bastion", [])}
    return [("PASS" if s in hosts else "FAIL", f"/subscriptions/{s}",
             "An Azure Bastion host is deployed in the subscription" if s in hosts else
             "The subscription has virtual machines and no Azure Bastion host (one in a "
             "peered hub subscription is not visible to this check)")
            for s in with_vms]


def _ddos(ctx, v):
    if _prop(v, "enableDdosProtection") is True:
        return "PASS", "DDoS Network Protection is enabled"
    return "FAIL", "DDoS Network Protection is not enabled"


def _agw_waf(ctx, r):
    tier = _low(_prop(r, "sku", "tier"))
    if not tier:
        return "WARN", _unstated("sku.tier")
    policy_id = _low(_prop(r, "firewallPolicy", "id"))
    on = _prop(r, "webApplicationFirewallConfiguration", "enabled") is True
    if tier.startswith("waf") and policy_id:
        # A linked policy runs only if its own state is Enabled: a Disabled one inspects
        # nothing, whatever the gateway's tier.
        policy = next((p for p in ctx.inv.get("waf_policy", []) if _low(p.id) == policy_id),
                      None)
        if policy is None:
            return "WARN", ("NOT EVALUATED — the gateway's WAF policy is not in the snapshot "
                            f"({policy_id.rsplit('/', 1)[-1]})")
        state = _low(_prop(policy, "policySettings", "state"))
        if state == "disabled":
            return "FAIL", f"The gateway's WAF policy {policy.name} is disabled"
        if not state:
            return "WARN", _unstated("policySettings.state") + f" | {policy.name}"
        on = True
    if tier.startswith("waf") and on:
        return "PASS", f"A web application firewall is enabled ({_prop(r, 'sku', 'tier')})"
    if tier.startswith("waf"):
        return "FAIL", "The WAF tier is in use but no firewall policy or configuration is on"
    return "FAIL", f"The gateway's tier ({_prop(r, 'sku', 'tier')}) runs no web application firewall"


#: Predefined application gateway SSL policies and their minimum protocol.
_AGW_POLICIES = {"appgwsslpolicy20150501": "TLSv1_0", "appgwsslpolicy20170401": "TLSv1_1",
                 "appgwsslpolicy20170401s": "TLSv1_2", "appgwsslpolicy20220101": "TLSv1_2",
                 "appgwsslpolicy20220101s": "TLSv1_2"}


def _tls_floor(pol: Mapping) -> Optional[str]:
    """The minimum protocol an application gateway SSL policy accepts, or None when the
    policy does not say. Predefined policies by name, custom ones by minProtocolVersion, and
    the legacy shape (disabledSslProtocols only) by what it leaves enabled."""
    kind = _low(pol.get("policyType"))
    if kind == "predefined":
        return _AGW_POLICIES.get(_low(pol.get("policyName")))
    if pol.get("minProtocolVersion"):
        return str(pol["minProtocolVersion"])
    disabled = {_low(p) for p in pol.get("disabledSslProtocols") or []}
    if not kind and disabled:
        for v, name in (("tlsv1_0", "TLSv1_0"), ("tlsv1_1", "TLSv1_1")):
            if v not in disabled:
                return name
        return "TLSv1_2"
    return None


def _agw_tls(ctx, r):
    """The gateway's own policy, and every SSL profile a listener uses: a profile replaces
    the gateway policy for the listeners bound to it, so a weak profile is a weak listener."""
    listeners = _prop(r, "httpListeners") or []
    used = {_low(_get(lst, "properties", "sslProfile", "id")) for lst in listeners} - {""}
    policies = []
    if not listeners or any(not _get(lst, "properties", "sslProfile", "id") for lst in listeners):
        pol = _prop(r, "sslPolicy")
        if not pol:
            # No policy of its own: the gateway runs its predefined default, which changed
            # with the API version (2015-05-01 before 2023-02-01, 2022-01-01 after) and is
            # reported read-only as defaultPredefinedSslPolicy.
            default = _prop(r, "defaultPredefinedSslPolicy")
            pol = {"policyType": "Predefined", "policyName": default} if default else None
        policies.append(("the gateway's SSL policy", pol))
    listed = set()
    for prof in _prop(r, "sslProfiles") or []:
        if _low(prof.get("id")) in used:
            listed.add(_low(prof.get("id")))
            policies.append((f"SSL profile {prof.get('name', '?')}",
                             _get(prof, "properties", "sslPolicy")))
    # A listener names a profile the record does not carry: its policy was not read. It
    # used to be dropped, which left no policy at all and `min()` of nothing raised out of
    # the whole scope's evaluation (adversarial review 2026-11-22).
    for pid in sorted(used - listed):
        policies.append((f"SSL profile {pid.rsplit('/', 1)[-1] or '?'}", None))
    weak, unknown, floors = [], [], []
    for what, pol in policies:
        floor = _tls_floor(pol) if pol else None
        if floor is None:
            unknown.append(what)
        elif str(floor).upper() in ("TLSV1_0", "TLSV1_1"):
            weak.append(f"{what} accepts {floor}")
        else:
            floors.append(str(floor))
    if weak:
        return "FAIL", "; ".join(weak)
    if unknown:
        return "WARN", (f"NOT EVALUATED — the minimum protocol of {', '.join(unknown)} is not "
                        f"reported")
    if not floors:
        return "WARN", "NOT EVALUATED — the gateway reports no SSL policy and no listener"
    return "PASS", f"Every SSL policy in use has a minimum of {min(floors)} or later"


def _agw_http2(ctx, r):
    if _prop(r, "enableHttp2") is True:
        return "PASS", "HTTP/2 is enabled"
    return "FAIL", "HTTP/2 is not enabled (unset means disabled)"


def _waf_off(r):
    if _low(_prop(r, "policySettings", "state")) == "disabled":
        return "FAIL", "The WAF policy is disabled, so it inspects nothing"
    return None


def _waf_body(ctx, r):
    off = _waf_off(r)
    if off:
        return off
    v = _prop(r, "policySettings", "requestBodyCheck")
    if v is True:
        return "PASS", "Request bodies are inspected"
    if v is False:
        return "FAIL", "Request bodies are not inspected"
    return "WARN", _unstated("policySettings.requestBodyCheck")


def _waf_bots(ctx, r):
    off = _waf_off(r)
    if off:
        return off
    sets = _prop(r, "managedRules", "managedRuleSets")
    if sets is None:
        return "WARN", _unstated("managedRules.managedRuleSets")
    if any(_low(s.get("ruleSetType")) == "microsoft_botmanagerruleset" for s in sets):
        return "PASS", "The bot manager rule set is enabled"
    return "FAIL", "No bot manager rule set is in the policy"


CHECKS.update({
    "AZ-NSG-02": (("nsg",), lambda c: _each(c, "nsg", lambda _c, r: nsg_check(
        r, "tcp", (3389,), "RDP"))),
    "AZ-NSG-03": (("nsg",), lambda c: _each(c, "nsg", lambda _c, r: nsg_check(
        r, "udp", None, "UDP"))),
    "AZ-NSG-04": (("nsg",), lambda c: _each(c, "nsg", lambda _c, r: nsg_check(
        r, "tcp", (80, 443), "HTTP/HTTPS"))),
    "AZ-NET-01": (("flow_logs",), lambda c: _each(c, "flow_logs", _flow_retention(True),
                                                  applies="NSG flow logs")),
    "AZ-NET-02": (("vnet", "network_watcher"), _net_watcher),
    "AZ-NET-03": (("flow_logs",), lambda c: _each(c, "flow_logs", _flow_retention(False),
                                                  applies="virtual network flow logs")),
    "AZ-NET-04": (("vpn_gateway",), lambda c: _each(c, "vpn_gateway", _vpn_p2s,
                                                    applies="point-to-site VPN gateways")),
    "AZ-NET-05": (("vnet",), _subnets),
    "AZ-NET-06": (("vm", "bastion"), _bastion),
    "AZ-NET-07": (("vnet",), lambda c: _each(c, "vnet", _ddos)),
    "AZ-AGW-01": (("app_gateway", "waf_policy"), lambda c: _each(c, "app_gateway", _agw_waf)),
    "AZ-AGW-02": (("app_gateway",), lambda c: _each(c, "app_gateway", _agw_tls)),
    "AZ-AGW-03": (("app_gateway",), lambda c: _each(c, "app_gateway", _agw_http2)),
    "AZ-WAF-01": (("waf_policy",), lambda c: _each(c, "waf_policy", _waf_body)),
    "AZ-WAF-02": (("waf_policy",), lambda c: _each(c, "waf_policy", _waf_bots)),
})


# ════════════════════════════════════════════════════════════════════════════
# 5 Azure RBAC and subscription governance
# ════════════════════════════════════════════════════════════════════════════
_RBAC = "AZ-RBAC"
_ROLES = ("role_assignments", "read the subscription's role assignments")
_DEFS_READ = ("role_definitions", "read the custom role definitions")

DEFS.update({d.id: d for d in (
    _def("AZ-RBAC-01", _RBAC, "HIGH", _PRIV_ACCOUNTS,
         "az role assignment delete --assignee <PRINCIPAL_ID> --role \"User Access "
         "Administrator\" --scope <SCOPE>",
         "A principal holds User Access Administrator. The role can write role assignments, "
         "so its holder can grant anyone, itself included, Owner wherever the assignment "
         "reaches. At root scope ('/') it is what a Global Administrator receives by "
         "turning on elevated access. It then covers every subscription and management "
         "group in the tenant until somebody removes it.",
         "The holder can make itself Owner of everything the assignment covers.",
         ["Confirm why the assignment exists; an elevated-access assignment at root scope "
          "should be removed as soon as the task that needed it is done.",
          "Remove the assignment, or replace it with a narrower role assignment-writer "
          "condition (Role Based Access Control Administrator with conditions).",
          "Re-scan and confirm AZ-RBAC-01 passes."],
         [_ROLES]),
    _def("AZ-RBAC-02", _RBAC, "HIGH", _LEAST_PRIV,
         "az role definition delete --name <ROLE_NAME>",
         "A custom role grants every action ('*') and is assignable at subscription scope or "
         "above. That is Owner under another name, unless its notActions remove "
         "role-assignment writes. Even then it is Contributor, which can delete anything and "
         "read every key. Because it has neither name, reviews and alerts that look for the "
         "built-in roles miss it, and whoever holds it is an administrator nobody listed.",
         "Holders of the role are unlisted subscription owners.",
         ["Find who holds the role (az role assignment list --role <ROLE_NAME> --all).",
          "Replace it with built-in roles, or narrow its actions to what the holders use.",
          "Delete the role, then re-scan and confirm AZ-RBAC-02 passes."],
         [_DEFS_READ]),
    _def("AZ-RBAC-03", _RBAC, "LOW", _CHANGE,
         "az role definition create --role-definition @lock-admin-role.json",
         "No custom role exists for administering resource locks. Either the only people who "
         "can remove a lock are Owners and User Access Administrators, or the lock is "
         "managed by roles far broader than the task. With a dedicated lock-admin role, "
         "lock removal can be granted on its own, audited, and kept from the people the "
         "locks protect against.",
         "Removing a lock needs, or is done with, a far broader role than the task.",
         ["Create a custom role granting Microsoft.Authorization/locks/* (and */read), "
          "assignable at the subscription.",
          "Assign it to the people who manage locks, and re-scan to confirm AZ-RBAC-03 "
          "passes."],
         [_DEFS_READ]),
    _def("AZ-RBAC-05", _RBAC, "MEDIUM", _PRIV_ACCOUNTS,
         "az role assignment create --assignee <PRINCIPAL_ID> --role Owner --scope "
         "/subscriptions/<SUBSCRIPTION_ID>",
         "The subscription has fewer than two or more than three owners. With one owner, "
         "losing that account (a departure, a lockout, a compromise) leaves nobody able to "
         "manage access. With many owners, each additional owner is another identity whose "
         "compromise gives away the whole subscription, and ownership no longer means "
         "accountability.",
         "Subscription ownership either depends on one account or is held by too many.",
         ["List the owners (az role assignment list --role Owner --scope "
          "/subscriptions/<SUBSCRIPTION_ID>).",
          "Add or remove owners until there are two or three, using groups or PIM "
          "eligibility for everyone else who occasionally needs it.",
          "Re-scan and confirm AZ-RBAC-05 passes."],
         [_ROLES]),
)})


_UAA = azure_graph.USER_ACCESS_ADMIN
_OWNER = azure_graph.OWNER


def _role_guid(ra: ResourceRecord) -> str:
    return _low(_prop(ra, "roleDefinitionId")).rsplit("/", 1)[-1]


def _ra_scope(ra: ResourceRecord) -> str:
    return _low(_prop(ra, "scope")).rstrip("/") or "/"


def _no_assignments(ctx):
    return [("INFO", ctx.scope, "No role assignments in scope")]


def _uaa(ctx):
    if not ctx.inv.get("role_assignments"):
        return _no_assignments(ctx)
    held = [ra for ra in ctx.inv.get("role_assignments", []) if _role_guid(ra) == _UAA]
    if not held:
        return [("PASS", ctx.scope, "No User Access Administrator assignment is visible (one "
                                    "at root scope is listed only to an identity that can "
                                    "read at '/')")]
    return [("FAIL", ra.id, f"{_prop(ra, 'principalType') or 'A principal'} "
                            f"{_prop(ra, 'principalId')} holds User Access Administrator at "
                            f"{_ra_scope(ra)}")
            for ra in held]


def _custom_roles(ctx) -> List[ResourceRecord]:
    return [d for d in ctx.inv.get("role_definitions", [])
            if _low(_prop(d, "type")) == "customrole"]


def _actions(d: ResourceRecord) -> List[str]:
    return [_low(a) for p in _prop(d, "permissions") or [] for a in p.get("actions") or []]


def _broad_scope(scope: str) -> bool:
    s = _low(scope).rstrip("/")
    return s == "" or (s.startswith("/subscriptions/") and s.count("/") == 2) or \
        s.startswith("/providers/microsoft.management/managementgroups/")


def _custom_owner(ctx):
    roles = _custom_roles(ctx)
    if not roles:
        return [("INFO", ctx.scope, "No custom role definitions in scope")]
    out = []
    for d in roles:
        name = _prop(d, "roleName") or d.name
        broad = [s for s in _prop(d, "assignableScopes") or [] if _broad_scope(s)]
        if "*" in _actions(d) and broad:
            # azure_graph decides whether the role still writes role assignments once its
            # notActions are applied: Owner-equivalent, or a Contributor clone.
            owner = azure_graph._role_grants(
                d, (azure_graph._ASSIGN_ROLES,)) is not False
            kind = "Owner" if owner else "Contributor (role-assignment writes excluded)"
            out.append(("FAIL", d.id, f"Custom role {name} grants every action at "
                                      f"{', '.join(broad[:3])}: an unlisted {kind}"))
        else:
            out.append(("PASS", d.id, f"Custom role {name} does not grant every action at "
                                      f"subscription scope or above"))
    return out


def _grants_locks(d: ResourceRecord) -> bool:
    acts = set(_actions(d))
    return bool(acts & {"*", "microsoft.authorization/*", "microsoft.authorization/locks/*"}) \
        or {"microsoft.authorization/locks/write", "microsoft.authorization/locks/delete"} <= acts


def _lock_role(ctx):
    if not ctx.inv.get("role_definitions"):
        return [("INFO", ctx.scope, "No role definitions in scope")]
    roles = [d for d in _custom_roles(ctx) if _grants_locks(d)
             and "*" not in _actions(d) and "microsoft.authorization/*" not in _actions(d)]
    out = []
    for sub in ctx.subscriptions():
        anc = ctx.snap.ancestors.get(sub, [])
        here = [d for d in roles if any(azure_graph._covers(s, sub, anc)
                                        for s in _prop(d, "assignableScopes") or [])]
        out.append(("PASS" if here else "FAIL", f"/subscriptions/{sub}",
                    f"Custom lock-administration role(s): "
                    f"{', '.join(str(_prop(d, 'roleName') or d.name) for d in here[:3])}"
                    if here else "No custom role is dedicated to administering resource locks"))
    return out or [("INFO", ctx.scope, "No subscription is visible in scope")]


def _eligible_owners(ctx, sub) -> str:
    """The PIM-eligible Owners of a subscription, beside the active count and never added
    to it (an eligible role is held only once activated), or why they are not known."""
    if "rbac_eligibility" not in ctx.snap.arm:
        return "; PIM-eligible Owners were not read"
    items, why = ctx.arm("rbac_eligibility", f"/subscriptions/{sub}")
    if why:
        return f"; PIM-eligible Owners could not be read ({why})"
    anc = ctx.snap.ancestors.get(sub, [])
    k = len({_low((e.get("properties") or {}).get("principalId")) for e in items or ()
             if _low((e.get("properties") or {}).get("roleDefinitionId")).rsplit("/", 1)[-1]
             == _OWNER and azure_graph._covers((e.get("properties") or {}).get("scope"), sub,
                                               anc)})
    return f"; {k} more are PIM-eligible for Owner, counted apart" if k else \
        "; none is PIM-eligible for Owner"


def _owners(ctx):
    if not ctx.inv.get("role_assignments"):
        return _no_assignments(ctx)
    out = []
    for sub in ctx.subscriptions():
        anc = ctx.snap.ancestors.get(sub, [])
        owners = [(_low(_prop(ra, "principalId")), _low(_ra_scope(ra)).rstrip("/"))
                  for ra in ctx.inv.get("role_assignments", [])
                  if _role_guid(ra) == _OWNER and azure_graph._covers(_ra_scope(ra), sub, anc)]
        # Every assignment that covers the subscription counts: at it, at a management
        # group above it, or at the tenant root. Counting only the first passed a
        # subscription with ten owners and told one with nine inherited owners to add
        # more (quality review 2026-11-20, #69).
        direct = {pid for pid, scope in owners if scope == f"/subscriptions/{_low(sub)}"}
        inherited = {pid for pid, _scope in owners} - direct
        n = len(direct) + len(inherited)
        verdict = "PASS" if 2 <= n <= 3 else "FAIL"
        out.append((verdict, f"/subscriptions/{sub}",
                    f"{n} principal(s) hold Owner at the subscription (the benchmark asks for "
                    f"two or three; a group counts once)"
                    + (f": {len(direct)} assigned at the subscription and {len(inherited)} "
                       f"inherited from a management group or the tenant root"
                       if inherited else "") + _eligible_owners(ctx, sub)))
    return out or [("INFO", ctx.scope, "No subscription is visible in scope")]


CHECKS.update({
    "AZ-RBAC-01": (("role_assignments",), _uaa),
    "AZ-RBAC-02": (("role_definitions",), _custom_owner),
    "AZ-RBAC-03": (("role_definitions",), _lock_role),
    "AZ-RBAC-05": (("role_assignments",), _owners),
})


# ════════════════════════════════════════════════════════════════════════════
# 8.3 Key Vault
# ════════════════════════════════════════════════════════════════════════════
_KV = "AZ-KEYVAULT"


def _expiry_def(cid, what, model):
    verb = "key" if what == "keys" else "secret"
    return _def(cid, _KV, "MEDIUM", _KEYS,
                f"az keyvault {verb} set-attributes --vault-name <VAULT> --name <NAME> "
                f"--expires <YYYY-MM-DDTHH:MM:SSZ>",
                f"An enabled {verb} in a vault using the {model} permission model has no "
                f"expiration date, so it is valid forever. Anything that ever read it "
                f"(an old deployment, a leaked log line, a former employee's script) holds a "
                f"credential that never stops working. Nothing in the vault ever prompts "
                f"anyone to rotate it. An expiry date makes Azure refuse it after that date "
                f"and makes a rotation necessary.",
                f"Vault {what} never expire, and nobody is prompted to rotate them.",
                [f"Set an expiration date on every enabled {verb}, after confirming the "
                 f"applications that use it will receive the rotated value.",
                 f"Use Event Grid's near-expiry events to start rotation.",
                 f"Re-scan and confirm {cid} passes."],
                [("keyvault", "list the vaults and their permission models"),
                 (f"keyvault_{what}", f"read each vault's {what} metadata (never the values)")])


DEFS.update({d.id: d for d in (
    _expiry_def("AZ-KV-04", "keys", "Azure RBAC"),
    _expiry_def("AZ-KV-05", "keys", "access-policy"),
    _expiry_def("AZ-KV-06", "secrets", "Azure RBAC"),
    _expiry_def("AZ-KV-07", "secrets", "access-policy"),
    _def("AZ-KV-08", _KV, "MEDIUM", _NETWORK,
         "az keyvault update --name <VAULT> --resource-group <RG> --public-network-access Disabled",
         "The vault's public network access is not disabled, so its endpoint is on the "
         "internet and only its firewall rules decide who may connect. A vault holds the "
         "keys and secrets that everything else depends on. An IP-rule exception or an Allow "
         "default action exposes it to password-spraying identities and to any leaked token "
         "from anywhere.",
         "The vault is reachable from the internet, subject only to its firewall.",
         ["Create private endpoints for the networks that use the vault.",
          "Set publicNetworkAccess to Disabled.",
          "Re-scan and confirm AZ-KV-08 passes."],
         [("keyvault", "read each vault's public network access setting")]),
    _def("AZ-KV-09", _KV, "LOW", _NETWORK,
         "az network private-endpoint create --name <PE> --resource-group <RG> --vnet-name "
         "<VNET> --subnet <SUBNET> --private-connection-resource-id <VAULT_ID> --group-id vault "
         "--connection-name <PE>",
         "The vault has no approved private endpoint, so every client reaches it through its "
         "public endpoint. Public access then cannot be disabled without cutting off the "
         "clients. The vault's isolation depends on a firewall rule list instead of on "
         "network reachability.",
         "The vault cannot be isolated from the internet without breaking its clients.",
         ["Create a private endpoint for the vault with its privatelink.vaultcore DNS zone.",
          "Move clients to it, then disable public network access (AZ-KV-08).",
          "Re-scan and confirm AZ-KV-09 passes."],
         [("keyvault", "read each vault's private endpoint connections")]),
)})


def _expiry(read: str, rbac: bool, noun: str):
    def fn(ctx, v):
        if (_prop(v, "enableRbacAuthorization") is True) != rbac:
            return None
        items, gap = ctx.arm(read, v.id)
        if gap:
            return "WARN", f"NOT EVALUATED — the vault's {noun}s could not be listed ({gap})"
        if items is None:
            return None
        live = [i for i in items if _get(i, "properties", "attributes", "enabled") is not False]
        bare = [str(i.get("name", "?")) for i in live
                if _get(i, "properties", "attributes", "exp") is None]
        if bare:
            return "FAIL", (f"{len(bare)} enabled {noun}(s) never expire: "
                            f"{', '.join(sorted(bare)[:5])}")
        if not live:
            return "PASS", f"The vault holds no enabled {noun}"
        return "PASS", f"Every one of {len(live)} enabled {noun}(s) has an expiration date"
    return fn


def _kv_pna(ctx, v):
    pna = _prop(v, "publicNetworkAccess")
    if _low(pna) == "disabled":
        return "PASS", "Public network access is disabled"
    if _low(pna) not in ("", "enabled"):
        return "WARN", f"NOT EVALUATED — public network access is {pna}, which this check " \
                       f"does not model"
    return "FAIL", "Public network access is not disabled (unset means enabled)"


CHECKS.update({
    "AZ-KV-04": (("keyvault", "keyvault_keys"), lambda c: _each(
        c, "keyvault", _expiry("keyvault_keys", True, "key"), applies="Azure RBAC vaults")),
    "AZ-KV-05": (("keyvault", "keyvault_keys"), lambda c: _each(
        c, "keyvault", _expiry("keyvault_keys", False, "key"), applies="access-policy vaults")),
    "AZ-KV-06": (("keyvault", "keyvault_secrets"), lambda c: _each(
        c, "keyvault", _expiry("keyvault_secrets", True, "secret"), applies="Azure RBAC vaults")),
    "AZ-KV-07": (("keyvault", "keyvault_secrets"), lambda c: _each(
        c, "keyvault", _expiry("keyvault_secrets", False, "secret"),
        applies="access-policy vaults")),
    "AZ-KV-08": (("keyvault",), lambda c: _each(c, "keyvault", _kv_pna)),
    "AZ-KV-09": (("keyvault",), lambda c: _each(c, "keyvault", _private_endpoint("vault"))),
})


# ════════════════════════════════════════════════════════════════════════════
# 6.1 Logging and monitoring
# ════════════════════════════════════════════════════════════════════════════
_MON = "AZ-MONITOR"
_DIAG_CLI = ("az monitor diagnostic-settings subscription create --name <NAME> --location "
             "<REGION> --workspace <WORKSPACE_ID> --logs '[{\"category\":\"Administrative\","
             "\"enabled\":true},{\"category\":\"Alert\",\"enabled\":true},{\"category\":"
             "\"Policy\",\"enabled\":true},{\"category\":\"Security\",\"enabled\":true}]'")

DEFS.update({d.id: d for d in (
    _def("AZ-MON-01", _MON, "HIGH", _LOGGING, _DIAG_CLI,
         "No diagnostic setting exports the subscription's activity log. Azure keeps it for "
         "only 90 days, in a store that cannot be queried together with anything else and "
         "supports only basic alerts. The record of who changed what, who granted which role "
         "and who deleted which resource disappears after three months. That is less than "
         "the time most intrusions go unnoticed.",
         "Control-plane history is lost after 90 days and cannot be correlated.",
         ["Create a subscription diagnostic setting that sends the activity log to a Log "
          "Analytics workspace (and a storage account for long retention).",
          "Re-scan and confirm AZ-MON-01 passes."],
         [("sub_diagnostics", "read each subscription's activity-log diagnostic settings")]),
    _def("AZ-MON-02", _MON, "MEDIUM", _LOGGING, _DIAG_CLI,
         "The activity-log export leaves out a security-relevant category: Administrative "
         "(every create, update, delete and role assignment), Alert, Policy (every deny and "
         "audit decision) or Security (Defender alerts). A missing category is an entire "
         "class of events that never reaches the workspace. An investigation that needs "
         "those events finds nothing.",
         "Whole classes of control-plane events are not exported.",
         ["Edit the subscription diagnostic setting to enable the Administrative, Alert, "
          "Policy and Security categories (or the allLogs category group).",
          "Re-scan and confirm AZ-MON-02 passes."],
         [("sub_diagnostics", "read which categories each activity-log export carries")]),
    _def("AZ-MON-03", _MON, "LOW", _CMK,
         "az storage account update --name <ACCOUNT> --resource-group <RG> --encryption-key-source "
         "Microsoft.Keyvault --encryption-key-vault <VAULT_URI> --encryption-key-name <KEY>",
         "The storage account receiving the activity log is encrypted with a Microsoft-"
         "managed key. The log is the record an investigation and an auditor rely on. With a "
         "customer-managed key, reading it also requires access to a key the organisation "
         "controls and can revoke. Every use of that key is itself logged in the vault.",
         "The audit trail's confidentiality depends on Microsoft-managed keys alone.",
         ["Create a key in a vault with purge protection, and give the account's identity "
          "access to it.",
          "Switch the account's encryption to the customer-managed key.",
          "Re-scan and confirm AZ-MON-03 passes."],
         [("sub_diagnostics", "read where each activity-log export goes"),
          ("storage", "read the destination storage account's encryption key source")]),
    _def("AZ-MON-04", _MON, "MEDIUM", _LOGGING,
         "az monitor diagnostic-settings create --name <NAME> --resource <VAULT_ID> --workspace "
         "<WORKSPACE_ID> --logs '[{\"categoryGroup\":\"audit\",\"enabled\":true}]'",
         "The vault's audit events are not logged, so nobody can tell who read which secret, "
         "who used which key, or who changed an access policy. Key Vault is where an "
         "attacker goes after gaining first access. Without AuditEvent logs, a secret read "
         "at 3 a.m. by a compromised identity leaves no record anywhere.",
         "Reads of secrets and uses of keys leave no record.",
         ["Create a diagnostic setting on the vault that sends the audit category group (or "
          "AuditEvent) to a Log Analytics workspace.",
          "Re-scan and confirm AZ-MON-04 passes."],
         [("keyvault", "list the vaults whose diagnostic settings it reads"),
          ("keyvault_diagnostics", "read each vault's diagnostic settings")]),
    _def("AZ-MON-05", _MON, "LOW", _LOG_FLOW,
         "az network watcher flow-log update --location <REGION> --name <FLOW_LOG> "
         "--traffic-analytics true --workspace <WORKSPACE_ID>",
         "The NSG flow log is not sent to Log Analytics through traffic analytics, so the "
         "records stay as blobs in a storage account that nobody queries. They cannot be "
         "searched, alerted on or joined with anything else. When an incident needs to know "
         "which hosts a compromised VM talked to, the answer is in files nobody can read "
         "quickly.",
         "Network flow records exist but cannot be searched or alerted on.",
         ["Enable traffic analytics on the flow log, sending to a Log Analytics workspace.",
          "Re-scan and confirm AZ-MON-05 passes."],
         [("flow_logs", "read each flow log's traffic analytics configuration")]),
    _def("AZ-MON-06", _MON, "LOW", _LOG_FLOW,
         "az network watcher flow-log create --location <REGION> --name <FLOW_LOG> --vnet <VNET> "
         "--storage-account <ACCOUNT> --traffic-analytics true --workspace <WORKSPACE_ID>",
         "The virtual network's traffic is not captured by a flow log sent to Log Analytics. "
         "VNet flow logs replace NSG flow logs (which can no longer be created) as the record "
         "of which addresses talked to which. Without a flow log, or without traffic "
         "analytics, an investigation has no searchable network evidence for anything in "
         "this network.",
         "Network traffic in the virtual network cannot be searched afterwards.",
         ["Create a virtual network flow log with traffic analytics to a Log Analytics "
          "workspace.",
          "Re-scan and confirm AZ-MON-06 passes."],
         [("vnet", "list the virtual networks that flow logs should capture"),
          ("flow_logs", "read the flow logs and their traffic analytics configuration")]),
    _def("AZ-MON-07", _MON, "LOW", _MONITORING,
         "az monitor app-insights component create --app <NAME> --location <REGION> "
         "--resource-group <RG> --workspace <WORKSPACE_ID>",
         "The subscription has no Application Insights component, so no application in it "
         "reports requests, dependencies, exceptions or availability. Application-layer "
         "attacks (credential stuffing, injection probing, a sudden rise in failed logins) "
         "appear first in exactly that telemetry. Without it, nobody sees them until "
         "something breaks.",
         "Application-layer attacks and failures are not observed.",
         ["Create a workspace-based Application Insights component and instrument the "
          "applications in the subscription.",
          "Re-scan and confirm AZ-MON-07 passes."],
         [("app_insights", "read which subscriptions have Application Insights")]),
)})


_REQUIRED_CATEGORIES = ("Administrative", "Alert", "Policy", "Security")
_DESTINATIONS = ("workspaceId", "storageAccountId", "eventHubAuthorizationRuleId",
                 "marketplacePartnerId")


def _exports(setting: Mapping) -> bool:
    p = setting.get("properties") or {}
    return any(p.get(k) for k in _DESTINATIONS)


def _enabled_logs(setting: Mapping) -> Tuple[set, set]:
    """(enabled categories, enabled category groups), lower-cased."""
    cats, groups = set(), set()
    for log in (setting.get("properties") or {}).get("logs") or []:
        if log.get("enabled") is not True:
            continue
        if log.get("category"):
            cats.add(_low(log["category"]))
        if log.get("categoryGroup"):
            groups.add(_low(log["categoryGroup"]))
    return cats, groups


def _sub_settings(ctx, sub):
    return ctx.arm("sub_diagnostics", f"/subscriptions/{sub}")


def _activity_export(ctx, sub):
    items, gap = _sub_settings(ctx, sub)
    if gap:
        return "WARN", f"NOT EVALUATED — the diagnostic settings could not be read ({gap})"
    live = [s for s in items or [] if _exports(s) and any(_enabled_logs(s))]
    if live:
        return "PASS", (f"The activity log is exported by "
                        f"{', '.join(str(s.get('name', '?')) for s in live[:3])}")
    return "FAIL", "No diagnostic setting exports the activity log"


def _activity_categories(ctx, sub):
    items, gap = _sub_settings(ctx, sub)
    if gap:
        return "WARN", f"NOT EVALUATED — the diagnostic settings could not be read ({gap})"
    live = [s for s in items or [] if _exports(s)]
    if not live:
        return "FAIL", "No diagnostic setting exports the activity log"
    cats, groups = set(), set()
    for s in live:
        c, g = _enabled_logs(s)
        cats |= c
        groups |= g
    if "alllogs" in groups:
        return "PASS", "The export carries every category (allLogs)"
    missing = [c for c in _REQUIRED_CATEGORIES if c.lower() not in cats]
    if missing:
        return "FAIL", f"The activity-log export leaves out {', '.join(missing)}"
    return "PASS", f"The export carries {', '.join(_REQUIRED_CATEGORIES)}"


def _activity_cmk(ctx):
    accounts = {_low(r.id): r for r in ctx.inv.get("storage", [])}
    out = []
    for sub in ctx.subscriptions():
        items, gap = _sub_settings(ctx, sub)
        if gap:
            out.append(("WARN", f"/subscriptions/{sub}", f"NOT EVALUATED — the diagnostic "
                                                         f"settings could not be read ({gap})"))
            continue
        for s in items or []:
            acct_id = _low((s.get("properties") or {}).get("storageAccountId"))
            if not acct_id:
                continue
            acct = accounts.get(acct_id)
            name = acct_id.rsplit("/", 1)[-1]
            if acct is None:
                out.append(("WARN", acct_id, f"NOT EVALUATED — the activity log goes to storage "
                                             f"account {name}, which is not in the snapshot"))
                continue
            src = _low(_prop(acct, "encryption", "keySource"))
            if not src:
                out.append(("WARN", acct_id, _unstated("encryption.keySource") + f" | {name}"))
            elif src == "microsoft.keyvault":
                out.append(("PASS", acct_id, f"The activity-log account uses a customer-"
                                             f"managed key | {name}"))
            else:
                out.append(("FAIL", acct_id, f"The activity-log account uses a Microsoft-"
                                             f"managed key | {name}"))
    return out or [("INFO", ctx.scope, "No activity log is exported to a storage account")]


def _audits(ctx, read: str, r: ResourceRecord, category: str):
    items, gap = ctx.arm(read, r.id)
    if gap:
        return "WARN", f"NOT EVALUATED — the diagnostic settings could not be read ({gap})"
    for s in items or []:
        if not _exports(s):
            continue
        cats, groups = _enabled_logs(s)
        if category.lower() in cats or groups & {"audit", "alllogs"}:
            return "PASS", f"{category} events are exported by {s.get('name', '?')}"
    return "FAIL", f"No diagnostic setting exports {category} events"


def _traffic_analytics(fl: ResourceRecord) -> bool:
    ta = _prop(fl, "flowAnalyticsConfiguration", "networkWatcherFlowAnalyticsConfiguration") or {}
    return ta.get("enabled") is True and bool(ta.get("workspaceResourceId") or
                                              ta.get("workspaceId"))


def _nsg_flow_ta(ctx, fl):
    if not _is_nsg_target(_flow_target(fl)):
        return None
    if _traffic_analytics(fl):
        return "PASS", "The flow log is sent to Log Analytics (traffic analytics)"
    return "FAIL", "The flow log is not sent to Log Analytics"


def _vnet_flow_ta(ctx, v):
    """Captured when a flow log on the network itself is sent to Log Analytics, or when
    every one of its subnets has such a flow log: one subnet's log is not the network's."""
    vid = _low(v.id)
    live = [fl for fl in ctx.inv.get("flow_logs", []) if _prop(fl, "enabled") is not False]
    whole = [fl for fl in live if _flow_target(fl) == vid]
    if any(_traffic_analytics(fl) for fl in whole):
        return "PASS", "A flow log captures the network and is sent to Log Analytics"
    subnets = [_low(sn.get("id")) for sn in _prop(v, "subnets") or [] if sn.get("id")]
    sent = {_flow_target(fl) for fl in live if _traffic_analytics(fl)}
    if subnets and all(sn in sent for sn in subnets):
        return "PASS", "Every subnet's flow log is sent to Log Analytics"
    if whole:
        return "FAIL", "The network's flow log is not sent to Log Analytics"
    uncovered = [sn.rsplit("/", 1)[-1] for sn in subnets if sn not in sent]
    if uncovered and len(uncovered) < len(subnets):
        return "FAIL", f"Subnets not captured into Log Analytics: {', '.join(uncovered[:5])}"
    return "FAIL", "No virtual network flow log captures the network"


def _app_insights(ctx, sub):
    n = sum(1 for c in ctx.inv.get("app_insights", []) if _sub_of(c.id) == sub)
    if n:
        return "PASS", f"{n} Application Insights component(s)"
    return "FAIL", "No Application Insights component in the subscription"


CHECKS.update({
    "AZ-MON-01": (("sub_diagnostics",), lambda c: _each_sub(c, _activity_export)),
    "AZ-MON-02": (("sub_diagnostics",), lambda c: _each_sub(c, _activity_categories)),
    "AZ-MON-03": (("sub_diagnostics", "storage"), _activity_cmk),
    "AZ-MON-04": (("keyvault", "keyvault_diagnostics"), lambda c: _each(
        c, "keyvault", lambda ctx, r: _audits(ctx, "keyvault_diagnostics", r, "AuditEvent"))),
    "AZ-MON-05": (("flow_logs",), lambda c: _each(c, "flow_logs", _nsg_flow_ta,
                                                  applies="NSG flow logs")),
    "AZ-MON-06": (("vnet", "flow_logs"), lambda c: _each(c, "vnet", _vnet_flow_ta)),
    "AZ-MON-07": (("app_insights",), lambda c: _each_sub(c, _app_insights)),
})


# ── 6.1.2 activity log alerts: one per operation the benchmark names ────────
#: (check, the condition field, the value, what it is in words, why it matters)
_ALERTS: Tuple[Tuple[str, str, str, str, str], ...] = (
    ("AZ-ALERT-01", "operationName", "Microsoft.Authorization/policyAssignments/write",
     "creates a policy assignment",
     "A policy assignment can switch a deny into an audit, exempt a scope or deploy "
     "resources through a deployIfNotExists effect. A new one can therefore disable, "
     "without any warning, controls the organisation relies on."),
    ("AZ-ALERT-02", "operationName", "Microsoft.Authorization/policyAssignments/delete",
     "deletes a policy assignment",
     "Deleting an assignment removes its control at once. A deny that blocked public "
     "storage or required encryption stops applying, and every later violation "
     "is not blocked."),
    ("AZ-ALERT-03", "operationName", "Microsoft.Network/networkSecurityGroups/write",
     "creates or updates a network security group",
     "An NSG change is how a management port gets opened to the internet. Attackers "
     "with Contributor open one to reach the VMs whose identity they have just "
     "compromised."),
    ("AZ-ALERT-04", "operationName", "Microsoft.Network/networkSecurityGroups/delete",
     "deletes a network security group",
     "Deleting an NSG removes every rule it held. Whatever it protected is then covered "
     "only by the next filter, and for a subnet NSG there is often no other filter at all."),
    ("AZ-ALERT-05", "operationName", "Microsoft.Security/securitySolutions/write",
     "creates or updates a security solution",
     "Security solutions are the integrations that feed Defender and protect workloads. "
     "Changing one is a way to stop detection without touching Defender itself."),
    ("AZ-ALERT-06", "operationName", "Microsoft.Security/securitySolutions/delete",
     "deletes a security solution",
     "Removing a security solution is one of the first things an intruder does to stop "
     "being detected. Nobody notices it unless something alerts on it."),
    ("AZ-ALERT-07", "operationName", "Microsoft.Sql/servers/firewallRules/write",
     "creates or updates a SQL server firewall rule",
     "A SQL firewall rule is how a database becomes reachable from an attacker's address "
     "range, or from every Azure IP. A single rule change exposes the data."),
    ("AZ-ALERT-08", "operationName", "Microsoft.Sql/servers/firewallRules/delete",
     "deletes a SQL server firewall rule",
     "Deleting a firewall rule can cut off legitimate clients, or it can be one step in "
     "replacing a narrow rule with a broad one. In both cases it changes who can reach "
     "the data."),
    ("AZ-ALERT-09", "operationName", "Microsoft.Network/publicIPAddresses/write",
     "creates or updates a public IP address",
     "A new public IP is a new entry point from the internet. Attaching one to an "
     "internal VM is how a workload nobody meant to expose becomes reachable."),
    ("AZ-ALERT-10", "operationName", "Microsoft.Network/publicIPAddresses/delete",
     "deletes a public IP address",
     "Deleting a public IP can take a service offline. Releasing an address that DNS "
     "still points at allows subdomain takeover by whoever is allocated it next."),
    ("AZ-ALERT-11", "category", "ServiceHealth", "is affected by an Azure service incident",
     "Service Health events announce outages, planned maintenance and security advisories "
     "for the services the subscription uses. Without an alert, the first sign of an "
     "incident is the application failing."),
)


def _alert_def(cid, field_name, value, what, why):
    if field_name == "category":
        cli = (f"az monitor activity-log alert create --name <NAME> --resource-group <RG> "
               f"--scope /subscriptions/<SUBSCRIPTION_ID> --condition category={value} "
               f"--action-group <ACTION_GROUP_ID>")
        risk = (f"No activity log alert fires when the subscription {what}. {why} An alert "
                f"routed to an action group is what tells a person about the event.")
        reads = [("activity_alerts", "read the subscription's Service Health alerts")]
    else:
        cli = (f"az monitor activity-log alert create --name <NAME> --resource-group <RG> "
               f"--scope /subscriptions/<SUBSCRIPTION_ID> --condition category=Administrative "
               f"and operationName={value} --action-group <ACTION_GROUP_ID>")
        risk = (f"No activity log alert fires when someone {what} in the subscription "
                f"({value}). {why} The activity log records it in any case. Without an "
                f"alert, nobody learns about it until someone looks for it.")
        reads = [("activity_alerts", f"read the subscription's alerts on {value}")]
    return _def(cid, _MON, "LOW", _ALERTING, cli, risk,
                f"Nobody is told when the subscription {what}.",
                [f"Create an activity log alert at subscription scope on "
                 f"{field_name} = {value}, routed to an action group that reaches people.",
                 f"Re-scan and confirm {cid} passes."],
                reads)


DEFS.update({cid: _alert_def(cid, f, v, what, why) for cid, f, v, what, why in _ALERTS})


def _values(leaf: Mapping) -> List[str]:
    """What one condition leaf accepts, lower-cased: its ``equals`` or its ``containsAny``."""
    out = [_low(leaf["equals"])] if leaf.get("equals") is not None else []
    return out + [_low(v) for v in leaf.get("containsAny") or []]


def _consistent(field_name: str, values: List[str], operation: str) -> bool:
    """Whether a condition on ``field_name`` still lets an event of ``operation`` through:
    the Administrative category (every control-plane write is one), or a provider or
    resource type the operation itself implies. Anything else (status, caller, a resource
    group, another category) narrows the alert below the whole subscription."""
    op = operation.lower()
    if field_name == "category":
        return "administrative" in values
    if field_name == "resourceprovider":
        return any(op.startswith(v + "/") for v in values)
    if field_name == "resourcetype":
        return any(op.startswith(v + "/") for v in values)
    return False


def _alert_fires(alert: ResourceRecord, field_name: str, value: str) -> Tuple[bool, str]:
    """(whether the alert fires on every ``value`` event in its scope, and why not). Every
    ``allOf`` leaf must admit the event: the wanted one (directly, through ``containsAny``,
    or as one ``anyOf`` alternative), and every other one must not narrow it."""
    want_field, want = field_name.lower(), value.lower()
    matched, narrowing = False, []
    for leaf in _prop(alert, "condition", "allOf") or []:
        alts = list(leaf.get("anyOf") or [])
        if leaf.get("field") is not None:
            alts.append(leaf)
        hits = [a for a in alts if _low(a.get("field")) == want_field and want in _values(a)]
        if hits:
            matched = True
            continue
        if want_field == "category":
            # A Service Health alert may filter within Service Health (incident type,
            # impacted services); only a different category narrows it away.
            if any(_low(a.get("field")) == "category" for a in alts):
                narrowing.append("category")
            continue
        ok = any(_consistent(_low(a.get("field")), _values(a), value) for a in alts)
        if not ok:
            narrowing.append(", ".join(sorted({str(a.get("field")) for a in alts})) or "?")
    if not matched:
        return False, "does not match the event"
    if narrowing:
        return False, f"is narrowed by {', '.join(narrowing)}"
    return True, ""


def _alert_check(field_name: str, value: str):
    def fn(ctx, sub):
        scope = f"/subscriptions/{sub}"
        candidates = [a for a in ctx.inv.get("activity_alerts", [])
                      if _prop(a, "enabled") is not False
                      and scope in {_low(s).rstrip("/") for s in _prop(a, "scopes") or []}]
        notes = []
        for a in candidates:
            fires, why = _alert_fires(a, field_name, value)
            if not fires:
                if why != "does not match the event":
                    notes.append(f"{a.name} {why}")
                continue
            if not _prop(a, "actions", "actionGroups"):
                notes.append(f"{a.name} notifies no action group")
                continue
            return "PASS", f"Alert {a.name} fires on {value} and notifies an action group"
        tail = f" ({'; '.join(notes[:3])})" if notes else ""
        return "FAIL", f"No enabled activity log alert fires on {value} and notifies anyone{tail}"
    return fn


CHECKS.update({cid: (("activity_alerts",),
                     (lambda f, v: lambda c: _each_sub(c, _alert_check(f, v)))(f, v))
               for cid, f, v, _w, _y in _ALERTS})


# ════════════════════════════════════════════════════════════════════════════
# 8.1 Microsoft Defender for Cloud, 8.2 Defender for IoT
# ════════════════════════════════════════════════════════════════════════════
_DEF = "AZ-DEFENDER"
_PRICING = ("defender_pricings", "read which Defender plans each subscription has on")
_CONTACTS = ("security_contacts", "read who Defender for Cloud notifies, and about what")

#: (check, pricing name, the plan's name, what it protects and why that matters)
_PLANS: Tuple[Tuple[str, str, str, str], ...] = (
    ("AZ-DEF-01", "CloudPosture", "Defender CSPM",
     "Defender CSPM adds attack-path analysis, agentless discovery of vulnerabilities and "
     "secrets, the cloud security explorer and data-aware posture on top of the free "
     "foundational CSPM. Without it, Defender cannot say which misconfigurations combine "
     "into a path to sensitive data."),
    ("AZ-DEF-02", "Api", "Defender for APIs",
     "Defender for APIs inventories the APIs published through API Management, flags the "
     "ones that are unauthenticated or exposed, and detects abuse such as data "
     "exfiltration and parameter tampering against them."),
    ("AZ-DEF-03", "VirtualMachines", "Defender for Servers",
     "Defender for Servers brings Microsoft Defender for Endpoint, vulnerability "
     "assessment, just-in-time VM access and threat detection to every VM. Without it, a "
     "compromised VM raises no alert and its missing patches are not assessed."),
    ("AZ-DEF-08", "Containers", "Defender for Containers",
     "Defender for Containers scans registry images for vulnerabilities, assesses cluster "
     "configuration, and detects runtime threats in Kubernetes such as crypto miners and "
     "privileged-container escapes."),
    ("AZ-DEF-09", "StorageAccounts", "Defender for Storage",
     "Defender for Storage detects unusual access to storage accounts (access from Tor or "
     "a new country, mass deletion, enumeration) and can scan uploads for malware before "
     "anything downstream processes them."),
    ("AZ-DEF-10", "AppServices", "Defender for App Service",
     "Defender for App Service watches the platform around web apps for attacks on them: "
     "dangling DNS, web shells, command injection attempts and connections to known "
     "malicious addresses."),
    ("AZ-DEF-11", "CosmosDbs", "Defender for Azure Cosmos DB",
     "Defender for Azure Cosmos DB detects SQL injection attempts, access from suspicious "
     "locations and unusual data extraction against Cosmos DB accounts."),
    ("AZ-DEF-12", "OpenSourceRelationalDatabases", "Defender for open-source relational "
     "databases",
     "This plan detects brute-force sign-ins, access from suspicious locations and unusual "
     "activity against Azure Database for PostgreSQL and MySQL servers."),
    ("AZ-DEF-13", "SqlServers", "Defender for Azure SQL",
     "Defender for Azure SQL runs vulnerability assessment on Azure SQL databases and "
     "managed instances and detects SQL injection, brute force and anomalous access."),
    ("AZ-DEF-14", "SqlServerVirtualMachines", "Defender for SQL servers on machines",
     "This plan brings SQL vulnerability assessment and threat detection to SQL Server "
     "running on VMs, which the Azure SQL plan does not cover."),
    ("AZ-DEF-15", "KeyVaults", "Defender for Key Vault",
     "Defender for Key Vault detects unusual access to vaults: secret enumeration, access "
     "from Tor or an unfamiliar application, and a burst of secret reads by one identity."),
    ("AZ-DEF-16", "Arm", "Defender for Resource Manager",
     "Defender for Resource Manager watches every control-plane operation for attacker "
     "behaviour: toolkits like MicroBurst, persistence through new role assignments, and "
     "operations from known malicious addresses."),
)


def _plan_def(cid, name, label, why):
    return _def(cid, _DEF, "MEDIUM", _MONITORING,
                f"az security pricing create --name {name} --tier Standard",
                f"{label} is off in the subscription. {why} With the plan off, none of that "
                f"happens for the resources it would cover, and the subscription's alerts "
                f"say nothing about them.",
                f"Threats against the resources {label} covers raise no alert.",
                [f"Turn {label} on (pricing tier Standard) for the subscription, or at a "
                 f"management group through Azure Policy.",
                 f"Re-scan and confirm {cid} passes."],
                [_PRICING])


def _ext_def(cid, ext, label, why, compliance):
    return _def(cid, _DEF, "MEDIUM", compliance,
                f"az security pricing create --name VirtualMachines --tier Standard "
                f"--subplan P2 --extensions name={ext} isEnabled=True",
                f"{label} is not on for Defender for Servers in the subscription. {why} It "
                f"is a component of Defender for Servers Plan 2, so a subscription on Plan 1, "
                f"or with the component switched off, does not have it.",
                f"Machines in the subscription do not have {label.lower()}.",
                [f"Turn on Defender for Servers Plan 2 with the {ext} component enabled.",
                 f"Re-scan and confirm {cid} passes."],
                [_PRICING])


_CONTACT_CLI = ("az rest --method put --url /subscriptions/"
                "<SUBSCRIPTION_ID>/providers/Microsoft.Security/securityContacts/default"
                "?api-version=2023-12-01-preview --body @security-contact.json")

DEFS.update({cid: _plan_def(cid, name, label, why) for cid, name, label, why in _PLANS})
DEFS.update({d.id: d for d in (
    _def("AZ-DEF-04", _DEF, "MEDIUM", _VULN,
         "az rest --method put --url /subscriptions/<SUBSCRIPTION_ID>"
         "/providers/Microsoft.Security/serverVulnerabilityAssessmentsSettings/azureServersSetting"
         "?api-version=2023-05-01 --body '{\"kind\":\"AzureServersSetting\",\"properties\":"
         "{\"selectedProvider\":\"MdeTvm\"}}'",
         "Vulnerability assessment for machines is not set to Microsoft Defender "
         "Vulnerability Management in the subscription. Defender therefore does not "
         "inventory the software on its VMs or match it against known vulnerabilities. "
         "Missing patches and exploitable packages on internet-facing machines are then not "
         "reported until someone exploits them.",
         "Known vulnerabilities on the subscription's machines are not reported.",
         ["Set the subscription's server vulnerability assessment provider to MdeTvm (it "
          "comes with Defender for Servers).",
          "Re-scan and confirm AZ-DEF-04 passes."],
         [("vuln_settings", "read the subscription's server vulnerability assessment setting")]),
    _def("AZ-DEF-05", _DEF, "MEDIUM", _MONITORING,
         "az security setting update --name WDATP --enabled true",
         "Defender for Cloud's integration with Microsoft Defender for Endpoint is off, so "
         "Defender for Servers does not deploy endpoint protection to the machines it "
         "covers. Malware, ransomware and hands-on-keyboard activity (an attacker working on "
         "the machine directly) on those VMs then have no endpoint detection and response "
         "watching them.",
         "Machines run without endpoint detection and response.",
         ["Turn on the WDATP (Defender for Endpoint) integration setting.",
          "Re-scan and confirm AZ-DEF-05 passes."],
         [("security_settings", "read whether the Defender for Endpoint integration is on")]),
    _ext_def("AZ-DEF-06", "AgentlessVmScanning", "Agentless machine scanning",
             "Agentless scanning takes a snapshot of each VM's disks and inspects it for "
             "vulnerabilities, secrets and malware, with nothing installed in the guest. "
             "This covers machines that no agent ever reached.", _VULN),
    _ext_def("AZ-DEF-07", "FileIntegrityMonitoring", "File integrity monitoring",
             "File integrity monitoring records changes to operating system files, registry "
             "keys and application binaries. This is how tampering and persistence on a "
             "compromised host are noticed.", _INTEGRITY),
    _def("AZ-DEF-17", _DEF, "MEDIUM", _PATCH,
         "az vm assess-patches --resource-group <RG> --name <VM>",
         "Defender for Cloud reports a machine as missing system updates. Each missing "
         "security update is a published vulnerability with a published fix. The exploit "
         "for a well-known one is often public within days. An unpatched machine reachable "
         "from anywhere is the easiest first access an attacker can get.",
         "Machines are missing published security updates.",
         ["Assess the machine with Azure Update Manager, then install the missing updates "
          "(az vm install-patches) in a maintenance window.",
          "Schedule recurring patching so the machine stays current.",
          "Re-scan and confirm AZ-DEF-17 passes."],
         [("update_assessments", "read Defender's system-update assessments")]),
    _def("AZ-DEF-18", _DEF, "MEDIUM", _BASELINE,
         "az policy assignment update --name SecurityCenterBuiltIn --scope "
         "/subscriptions/<SUBSCRIPTION_ID> --params @mcsb-params.json",
         "The Microsoft cloud security benchmark initiative is not assigned to the "
         "subscription, or some of its policies are set to Disabled. Defender's "
         "recommendations and secure score are built from those policies. When one is "
         "disabled, Defender stops assessing that control completely, so the gap it would "
         "have found never appears anywhere.",
         "Defender stops assessing some security controls without any warning.",
         ["Assign the Microsoft cloud security benchmark initiative to the subscription (or "
          "a management group above it).",
          "Change every parameter set to Disabled back to its default (AuditIfNotExists or "
          "Audit), exempting specific resources instead where needed.",
          "Re-scan and confirm AZ-DEF-18 passes."],
         [("policy_assignments", "read the policy assignments and their parameters")]),
    _def("AZ-DEF-19", _DEF, "LOW", _MONITORING, _CONTACT_CLI,
         "Defender for Cloud does not email security alerts to the subscription's Owners. "
         "The people who can act on an alert immediately (revoke access, isolate a VM, "
         "rotate a key) then learn about it only if someone else forwards it. An alert "
         "nobody reads is the same as no alert.",
         "The subscription's owners are not told about security alerts.",
         ["Turn on notifications by role for the Owner role in the subscription's security "
          "contact.",
          "Re-scan and confirm AZ-DEF-19 passes."],
         [_CONTACTS]),
    _def("AZ-DEF-20", _DEF, "LOW", _MONITORING, _CONTACT_CLI,
         "No additional email address is set on the subscription's security contact, so "
         "Defender's alerts reach nobody but the role holders, if anyone. A security team "
         "mailbox or a ticketing address is what puts an alert into a queue that somebody is "
         "paid to watch.",
         "Security alerts reach no security team.",
         ["Set the security contact's emails to the security team's distribution address.",
          "Re-scan and confirm AZ-DEF-20 passes."],
         [_CONTACTS]),
    _def("AZ-DEF-21", _DEF, "LOW", _MONITORING, _CONTACT_CLI,
         "Alert notifications from Defender for Cloud are off for the subscription, so no "
         "email is sent when Defender raises an alert of high severity or below. The alerts "
         "still appear in the portal, which nobody watches at 3 a.m.",
         "Defender alerts are raised and nobody is told.",
         ["Turn on alert notifications in the security contact, with a minimal severity of "
          "High (or lower).",
          "Re-scan and confirm AZ-DEF-21 passes."],
         [_CONTACTS]),
    _def("AZ-DEF-22", _DEF, "LOW", _MONITORING, _CONTACT_CLI,
         "Attack-path notifications are off for the subscription, so when Defender CSPM "
         "finds a new path from the internet to a sensitive resource, nobody is emailed. "
         "Attack paths are Defender's most meaningful finding. They are the ones that should "
         "alert a person at once.",
         "New attack paths to sensitive resources are found and nobody is told.",
         ["Add an attack-path notification source to the security contact with a minimal "
          "risk level (Critical or High).",
          "Re-scan and confirm AZ-DEF-22 passes."],
         [_CONTACTS]),
    _def("AZ-DEF-23", _DEF, "LOW", _INVENTORY,
         "az resource create --resource-group <RG> --name <WORKSPACE> --resource-type "
         "Microsoft.Easm/workspaces --location <REGION> --properties '{}'",
         "No Defender External Attack Surface Management workspace exists, so nothing "
         "discovers the organisation's internet-facing assets from the outside: forgotten "
         "domains, hosts outside Azure, expired certificates and services exposed on another "
         "cloud. Attackers list exactly these assets first. An organisation cannot patch "
         "what it does not know it owns.",
         "Internet-facing assets outside the scanned estate are not discovered.",
         ["Create a Defender EASM workspace and seed it with the organisation's domains and "
          "address ranges.",
          "Re-scan and confirm AZ-DEF-23 passes."],
         [("easm", "read whether a Defender EASM workspace exists")]),
    _def("AZ-IOT-01", "AZ-IOT", "LOW", _MONITORING,
         "az security iot-solution create --solution-name <NAME> --resource-group <RG> "
         "--iot-hubs <IOT_HUB_ID> --display-name <NAME> --location <REGION>",
         "An IoT hub is not covered by a Defender for IoT security solution, so the devices "
         "and the hub itself are not assessed for misconfiguration and their behaviour is "
         "not watched for compromise. IoT devices are rarely patched and often trusted on "
         "the network. A compromised one gives an attacker first access that is hard to "
         "notice.",
         "Devices and messages on the IoT hub are not watched for compromise.",
         ["Create a Defender for IoT security solution that includes the hub.",
          "Re-scan and confirm AZ-IOT-01 passes."],
         [("iot_hub", "list the IoT hubs Defender for IoT should cover"),
          ("iot_security", "read which IoT hubs Defender for IoT covers")]),
)})


def _pricing(ctx, sub, name):
    """(the plan's pricing record, why it could not be judged)."""
    items, gap = ctx.arm("defender_pricings", f"/subscriptions/{sub}")
    if gap:
        return None, f"NOT EVALUATED — the Defender plans could not be read ({gap})"
    for p in items or []:
        if _low(p.get("name")) == name.lower():
            return p, None
    # The list holds every plan the subscription can take; one missing is unreported, not
    # off (and a plan name that Microsoft retires would otherwise FAIL every subscription).
    return None, f"NOT EVALUATED — the subscription's Defender plans do not list {name}"


def _plan(name, label):
    def fn(ctx, sub):
        p, why = _pricing(ctx, sub, name)
        if why:
            return "WARN", why
        tier = _get(p, "properties", "pricingTier")
        if _low(tier) == "standard":
            return "PASS", f"{label} is on"
        return "FAIL", f"{label} is off (pricing tier {tier or 'not reported'})"
    return fn


def _enabled(v) -> bool:
    return v is True or _low(v) == "true"


def _extension(ext, label):
    def fn(ctx, sub):
        p, why = _pricing(ctx, sub, "VirtualMachines")
        if why:
            return "WARN", why
        if _low(_get(p, "properties", "pricingTier")) != "standard":
            return "FAIL", f"Defender for Servers is off, so {label.lower()} is too"
        plan = _get(p, "properties", "subPlan")
        exts = {_low(e.get("name")): e for e in _get(p, "properties", "extensions") or []}
        e = exts.get(ext.lower())
        if e is not None and _enabled(e.get("isEnabled")):
            return "PASS", f"{label} is on"
        if _low(plan) == "p1":
            return "FAIL", f"Defender for Servers is on Plan 1, which has no {label.lower()}"
        return "FAIL", f"{label} is off"
    return fn


def _vuln_setting(ctx, sub):
    items, gap = ctx.arm("vuln_settings", f"/subscriptions/{sub}")
    if gap:
        return "WARN", f"NOT EVALUATED — the vulnerability assessment setting could not be " \
                       f"read ({gap})"
    for s in items or []:
        if _low(_get(s, "properties", "selectedProvider")) == "mdetvm":
            return "PASS", "Machine vulnerability assessment is Defender Vulnerability " \
                           "Management"
    return "FAIL", "No machine vulnerability assessment provider is selected"


def _wdatp(ctx, sub):
    items, gap = ctx.arm("security_settings", f"/subscriptions/{sub}")
    if gap:
        return "WARN", f"NOT EVALUATED — the Defender settings could not be read ({gap})"
    for s in items or []:
        if _low(s.get("name")) == "wdatp":
            if _get(s, "properties", "enabled") is True:
                return "PASS", "The Defender for Endpoint integration is on"
            return "FAIL", "The Defender for Endpoint integration is off"
    return "WARN", "NOT EVALUATED — the Defender settings do not list the WDATP integration"


#: Defender's system-update assessments: the classic one and the Azure Update Manager one.
UPDATE_ASSESSMENTS = QUERIES["update_assessments"].names


def _assessed(a: ResourceRecord) -> str:
    # ``id`` is the documented field (Microsoft.Security assessments.json AzureResourceDetails,
    # and Microsoft's Resource Graph samples for Defender for Cloud); the other spellings are
    # read only when it is absent.
    det = _prop(a, "resourceDetails") or {}
    return str(det.get("id") or det.get("Id") or det.get("ResourceId") or a.id)


def _updates(ctx):
    rows = ctx.inv.get("update_assessments", [])
    out = []
    for a in rows:
        code = _low(_prop(a, "status", "code"))
        target = _assessed(a)
        name = target.rsplit("/", 1)[-1]
        if code == "unhealthy":
            out.append(("FAIL", target, f"Defender reports missing system updates | {name}"))
        elif code == "healthy":
            out.append(("PASS", target, f"Defender reports the system up to date | {name}"))
    return out or [("INFO", ctx.scope, "No system-update assessment in scope: Defender for "
                                       "Servers or Update Manager is not assessing any machine")]


#: The Microsoft cloud security benchmark initiative, and its v2.
MCSB = ("1f3afdf9-d0c9-4c3d-847f-89da613e70a8", "e3ec7e09-768c-4b64-882c-fcada3772047")


def _mcsb(ctx, sub):
    anc = ctx.snap.ancestors.get(sub, [])
    found = [a for a in ctx.inv.get("policy_assignments", [])
             if _low(_prop(a, "policyDefinitionId")).rsplit("/", 1)[-1] in MCSB
             and azure_graph._covers(_low(_prop(a, "scope")), sub, anc)]
    # An assignment's notScopes exclude the subscription (or a management group above it)
    # from it altogether, whatever its scope says.
    excluded = [a for a in found if any(azure_graph._covers(_low(n), sub, anc)
                                        for n in _prop(a, "notScopes") or [])]
    found = [a for a in found if a not in excluded]
    if not found:
        return "FAIL", ("The Microsoft cloud security benchmark initiative is not assigned to "
                        "the subscription" + (f" (it is excluded by {excluded[0].name}'s "
                                               f"notScopes)" if excluded else ""))
    off = sorted({k for a in found for k, v in (_prop(a, "parameters") or {}).items()
                  if _low((v or {}).get("value") if isinstance(v, Mapping) else v) == "disabled"})
    if off:
        return "FAIL", (f"{len(off)} benchmark polic(ies) set to Disabled: "
                        f"{', '.join(off[:5])}")
    return "PASS", f"The benchmark is assigned ({found[0].name}) with no policy disabled"


def _contact(ctx, sub):
    """(the subscription's security contacts, why they could not be read)."""
    items, gap = ctx.arm("security_contacts", f"/subscriptions/{sub}")
    if gap:
        return None, f"NOT EVALUATED — the security contacts could not be read ({gap})"
    return [c for c in items or [] if _get(c, "properties", "isEnabled") is not False], None


def _contact_check(judge):
    def fn(ctx, sub):
        contacts, why = _contact(ctx, sub)
        if why:
            return "WARN", why
        if not contacts:
            return "FAIL", "No security contact is configured"
        return judge([c.get("properties") or {} for c in contacts])
    return fn


def _owners_notified(props):
    for p in props:
        by_role = p.get("notificationsByRole") or {}
        if _low(by_role.get("state")) == "on" and \
                "owner" in {_low(r) for r in by_role.get("roles") or []}:
            return "PASS", "Security alerts are emailed to the subscription's Owners"
    return "FAIL", "Security alerts are not emailed to the subscription's Owners"


def _emails(props):
    found = sorted({e.strip() for p in props for e in str(p.get("emails") or "").split(";")
                    if e.strip()})
    if found:
        return "PASS", f"{len(found)} security contact address(es) are set"
    return "FAIL", "No security contact email is set"


def _sources(props, kind):
    return [s for p in props for s in p.get("notificationsSources") or []
            if _low(s.get("sourceType")) == kind]


def _alert_mails(props):
    # 2023-12-01-preview: a notification source of type Alert; 2020-01-01-preview:
    # alertNotifications. Either, with a minimal severity, is the setting.
    srcs = _sources(props, "alert")
    legacy = [p.get("alertNotifications") or {} for p in props
              if _low((p.get("alertNotifications") or {}).get("state")) == "on"]
    sev = [s.get("minimalSeverity") for s in srcs] + [a.get("minimalSeverity") for a in legacy]
    sev = [v for v in sev if v]
    if sev:
        return "PASS", f"Alert notifications are on, from {sev[0]} severity"
    return "FAIL", "Alert notifications are off"


def _attack_mails(props):
    levels = [s.get("minimalRiskLevel") for s in _sources(props, "attackpath")
              if s.get("minimalRiskLevel")]
    if levels:
        return "PASS", f"Attack-path notifications are on, from {levels[0]} risk"
    return "FAIL", "Attack-path notifications are off"


def _easm(ctx):
    ws = ctx.inv.get("easm", [])
    if ws:
        return [("PASS", ws[0].id, f"Defender EASM workspace {ws[0].name} exists")]
    return [("FAIL", ctx.scope, "No Defender External Attack Surface Management workspace "
                                "is visible in scope")]


def _iot(ctx, hub):
    covered = any(_low(hub.id) in {_low(h) for h in _prop(s, "iotHubs") or []}
                  and _low(_prop(s, "status")) != "disabled"
                  for s in ctx.inv.get("iot_security", []))
    if covered:
        return "PASS", "A Defender for IoT security solution covers the hub"
    return "FAIL", "No enabled Defender for IoT security solution covers the hub"


CHECKS.update({cid: (("defender_pricings",),
                     (lambda n, l: lambda c: _each_sub(c, _plan(n, l)))(name, label))
               for cid, name, label, _w in _PLANS})
CHECKS.update({
    "AZ-DEF-04": (("vuln_settings",), lambda c: _each_sub(c, _vuln_setting)),
    "AZ-DEF-05": (("security_settings",), lambda c: _each_sub(c, _wdatp)),
    "AZ-DEF-06": (("defender_pricings",), lambda c: _each_sub(
        c, _extension("AgentlessVmScanning", "Agentless machine scanning"))),
    "AZ-DEF-07": (("defender_pricings",), lambda c: _each_sub(
        c, _extension("FileIntegrityMonitoring", "File integrity monitoring"))),
    "AZ-DEF-17": (("update_assessments",), _updates),
    "AZ-DEF-18": (("policy_assignments",), lambda c: _each_sub(c, _mcsb)),
    "AZ-DEF-19": (("security_contacts",), lambda c: _each_sub(c, _contact_check(_owners_notified))),
    "AZ-DEF-20": (("security_contacts",), lambda c: _each_sub(c, _contact_check(_emails))),
    "AZ-DEF-21": (("security_contacts",), lambda c: _each_sub(c, _contact_check(_alert_mails))),
    "AZ-DEF-22": (("security_contacts",), lambda c: _each_sub(c, _contact_check(_attack_mails))),
    "AZ-DEF-23": (("easm",), _easm),
    "AZ-IOT-01": (("iot_hub", "iot_security"), lambda c: _each(c, "iot_hub", _iot)),
})


# ════════════════════════════════════════════════════════════════════════════
# 2.1 Azure Databricks
# ════════════════════════════════════════════════════════════════════════════
_DBX = "AZ-DATABRICKS"
_DBX_READ = ("databricks", "read each Databricks workspace's network and encryption settings")


def _dbx_def(cid, severity, compliance, remediation, risk, impact, steps, reads=(_DBX_READ,)):
    return _def(cid, _DBX, severity, compliance, remediation, risk, impact, steps, list(reads))


DEFS.update({d.id: d for d in (
    _dbx_def("AZ-DBX-01", "MEDIUM", _NETWORK,
             "az databricks workspace create --name <WORKSPACE> --resource-group <RG> --location "
             "<REGION> --sku premium --vnet <VNET_ID> --public-subnet <PUBLIC_SUBNET> "
             "--private-subnet <PRIVATE_SUBNET>",
             "The Databricks workspace runs in a virtual network Databricks manages, not one the "
             "organisation controls. Its clusters then cannot be reached through private "
             "connectivity, and their egress cannot be routed through the organisation's "
             "firewall. No network security group the organisation owns is placed between "
             "them and the data they process.",
             "Cluster traffic cannot be filtered, routed or isolated by the organisation.",
             ["Deploy a new workspace with VNet injection into a network you control "
              "(injection cannot be added to an existing workspace), and migrate to it.",
              "Re-scan and confirm AZ-DBX-01 passes."]),
    _dbx_def("AZ-DBX-02", "MEDIUM", _NETWORK,
             "az network vnet subnet update --resource-group <RG> --vnet-name <VNET> --name "
             "<SUBNET> --network-security-group <NSG>",
             "A subnet the Databricks workspace is injected into has no network security group. "
             "Databricks requires one on both subnets. Without it, nothing filters traffic "
             "to and from the cluster nodes beyond what Azure allows by default, so the "
             "organisation's own network rules do not apply to the clusters at all.",
             "Cluster nodes are not filtered by any NSG the organisation controls.",
             ["Associate an NSG with both the public (host) and private (container) subnets of "
              "the workspace.",
              "Re-scan and confirm AZ-DBX-02 passes."],
             (_DBX_READ, ("vnet", "read the injected subnets and their NSGs"))),
    _dbx_def("AZ-DBX-03", "MEDIUM", _LOGGING,
             "az monitor diagnostic-settings create --name <NAME> --resource <WORKSPACE_ID> "
             "--workspace <LOG_ANALYTICS_ID> --logs '[{\"categoryGroup\":\"allLogs\",\"enabled\":true}]'",
             "The Databricks workspace sends no diagnostic logs anywhere. Its audit trail "
             "(who signed in, who ran which job, who changed cluster or permission settings, "
             "who downloaded results) stays inside Databricks. No investigation and no SIEM "
             "rule can use it.",
             "Activity in the workspace leaves no exported audit trail.",
             ["Create a diagnostic setting on the workspace that sends all log categories to "
              "Log Analytics (diagnostic logging needs the Premium tier).",
              "Re-scan and confirm AZ-DBX-03 passes."],
             (_DBX_READ, ("databricks_diagnostics", "read each workspace's diagnostic "
                                                    "settings"))),
    _dbx_def("AZ-DBX-04", "LOW", _CMK,
             "az databricks workspace update --name <WORKSPACE> --resource-group <RG> "
             "--key-source Microsoft.KeyVault --key-name <KEY> --key-vault <VAULT_URI> "
             "--key-version <VERSION>",
             "The Databricks workspace encrypts its managed services, managed disks and DBFS "
             "root with Microsoft-managed keys only. Where it processes critical data, a "
             "customer-managed key lets the organisation revoke access to all of it at once. "
             "It also makes every use of the key visible in its own vault's logs.",
             "The organisation cannot revoke or audit access to the workspace's encryption.",
             ["Create a key in a vault with purge protection, grant the workspace access, and "
              "configure customer-managed keys for managed services and managed disks.",
              "Re-scan and confirm AZ-DBX-04 passes."]),
    _dbx_def("AZ-DBX-05", "MEDIUM", _NETWORK,
             "az databricks workspace update --name <WORKSPACE> --resource-group <RG> "
             "--enable-no-public-ip true",
             "Secure cluster connectivity is off, so every cluster node gets a public IP "
             "address and the control plane reaches it inbound. Each node is then an "
             "internet-facing host. The NSGs are the only thing between it and every "
             "scanner on the internet.",
             "Every cluster node is an internet-facing host.",
             ["Enable secure cluster connectivity (No Public IP) on the workspace.",
              "Re-scan and confirm AZ-DBX-05 passes."]),
    _dbx_def("AZ-DBX-06", "MEDIUM", _NETWORK,
             "az databricks workspace update --name <WORKSPACE> --resource-group <RG> "
             "--public-network-access Disabled",
             "Public network access to the workspace is not disabled, so its web application "
             "and REST API answer from anywhere on the internet. A phished password or a "
             "leaked personal access token then works from the attacker's own machine, with "
             "nothing at the network layer to stop it.",
             "A stolen credential for the workspace works from anywhere.",
             ["Create private endpoints for the workspace (front end and back end).",
              "Disable public network access.",
              "Re-scan and confirm AZ-DBX-06 passes."]),
    _dbx_def("AZ-DBX-07", "LOW", _NETWORK,
             "az network private-endpoint create --name <PE> --resource-group <RG> --vnet-name "
             "<VNET> --subnet <SUBNET> --private-connection-resource-id <WORKSPACE_ID> "
             "--group-id databricks_ui_api --connection-name <PE>",
             "The Databricks workspace has no approved private endpoint, so users and the "
             "control plane reach it only through its public endpoints, and public access "
             "cannot be disabled without cutting everyone off.",
             "The workspace cannot be isolated from the internet without breaking access.",
             ["Create private endpoints for the workspace's UI/API and browser authentication.",
              "Re-scan and confirm AZ-DBX-07 passes."]),
)})


def _param(r, name):
    return _get(r.properties, "parameters", name, "value")


def _dbx_vnet(ctx, r):
    if _param(r, "customVirtualNetworkId"):
        return "PASS", "The workspace is injected into a customer-managed virtual network"
    return "FAIL", "The workspace runs in a Databricks-managed virtual network"


def _dbx_subnets(ctx, r):
    vnet_id = _low(_param(r, "customVirtualNetworkId"))
    if not vnet_id:
        return None                                   # AZ-DBX-01's finding
    vnet = next((v for v in ctx.inv.get("vnet", []) if _low(v.id) == vnet_id), None)
    if vnet is None:
        return "WARN", "NOT EVALUATED — the injected virtual network is not in the snapshot"
    subnets = {_low(sn.get("name")): sn for sn in _prop(vnet, "subnets") or []}
    bare = []
    for key in ("customPublicSubnetName", "customPrivateSubnetName"):
        name = _param(r, key)
        sn = subnets.get(_low(name))
        if sn is None:
            return "WARN", f"NOT EVALUATED — subnet {name} is not reported on {vnet.name}"
        if not _get(sn, "properties", "networkSecurityGroup", "id"):
            bare.append(str(name))
    if bare:
        return "FAIL", f"Injected subnet(s) without an NSG: {', '.join(bare)}"
    return "PASS", "Both injected subnets carry an NSG"


def _dbx_logs(ctx, r):
    items, gap = ctx.arm("databricks_diagnostics", r.id)
    if gap:
        return "WARN", f"NOT EVALUATED — the diagnostic settings could not be read ({gap})"
    live = [s for s in items or [] if _exports(s) and any(_enabled_logs(s))]
    if live:
        return "PASS", f"Diagnostic logs are exported by {live[0].get('name', '?')}"
    return "FAIL", "No diagnostic setting exports the workspace's logs"


def _dbx_cmk(ctx, r):
    ents = _prop(r, "encryption", "entities") or {}
    srcs = [_low(_get(ents, k, "keySource")) for k in ("managedServices", "managedDisk")]
    srcs.append(_low(_get(_param(r, "encryption") or {}, "keySource")))
    if "microsoft.keyvault" in srcs:
        return "PASS", "A customer-managed key is configured"
    return "FAIL", "Only Microsoft-managed keys are used"


def _dbx_npip(ctx, r):
    v = _param(r, "enableNoPublicIp")
    if v is True:
        return "PASS", "Secure cluster connectivity is on (no public IPs)"
    if v is False:
        return "FAIL", "Cluster nodes get public IP addresses"
    return "WARN", _unstated("parameters.enableNoPublicIp")


def _dbx_pna(ctx, r):
    if _low(_prop(r, "publicNetworkAccess")) == "disabled":
        return "PASS", "Public network access is disabled"
    return "FAIL", "Public network access is not disabled (unset means enabled)"


CHECKS.update({
    "AZ-DBX-01": (("databricks",), lambda c: _each(c, "databricks", _dbx_vnet)),
    "AZ-DBX-02": (("databricks", "vnet"), lambda c: _each(
        c, "databricks", _dbx_subnets, applies="VNet-injected workspaces")),
    "AZ-DBX-03": (("databricks", "databricks_diagnostics"),
                  lambda c: _each(c, "databricks", _dbx_logs)),
    "AZ-DBX-04": (("databricks",), lambda c: _each(c, "databricks", _dbx_cmk)),
    "AZ-DBX-05": (("databricks",), lambda c: _each(c, "databricks", _dbx_npip)),
    "AZ-DBX-06": (("databricks",), lambda c: _each(c, "databricks", _dbx_pna)),
    "AZ-DBX-07": (("databricks",), lambda c: _each(c, "databricks",
                                                   _private_endpoint("workspace"))),
})


# ════════════════════════════════════════════════════════════════════════════
# 3.1 VM sign-in and MFA; 5.6 subscription transfer (both tenant-wide)
# ════════════════════════════════════════════════════════════════════════════
#: The built-in roles that let a user sign in to a VM with Entra ID (Microsoft Learn,
#: "Azure built-in roles for Compute").
VM_LOGIN_ROLES = {"1c0163c0-47e6-4577-8991-ea5c82e286e4": "Virtual Machine Administrator Login",
                  "fb879df8-f326-4884-b1cf-06f3ad86be52": "Virtual Machine User Login"}

DEFS.update({d.id: d for d in (
    D.CheckDef(
        id="AZ-VM-01", section="AZ-COMPUTE", severity="HIGH",
        compliance=dict(_MFA, **{"CIS-AZURE": M.homes()["AZ-VM-01"]}),
        remediation="az role assignment delete --assignee <USER_ID> --role \"Virtual Machine "
                    "Administrator Login\" --scope <SCOPE>",
        risk="A user who may sign in to a virtual machine with Entra ID (Virtual Machine "
             "Administrator Login or User Login, held directly or through a group) has no MFA "
             "method registered. Their password alone then opens a shell or a desktop on every "
             "VM the assignment covers. With the administrator role, it also gives root or "
             "local administrator on it.",
        impact="A password alone signs in to the VMs, possibly as administrator.",
        steps=("Require MFA registration for the user, and a Conditional Access policy "
               "requiring MFA for the Azure Windows VM Sign-In and Linux VM Sign-In apps.",
               "Remove the VM sign-in role from users who no longer need it.",
               "Re-scan and confirm AZ-VM-01 passes."),
        permissions=(_perm("role_assignments", "read who holds a VM sign-in role"),
                     _perm("vm", "read which VMs those roles cover")) + _DIRECTORY,
        provider="azure"),
    _def("AZ-RBAC-04", _RBAC, "MEDIUM", _CHANGE,
         "az rest --method put --url /providers/Microsoft."
         "Subscription/policies/default?api-version=2021-10-01 --body "
         "'{\"properties\":{\"blockSubscriptionsLeavingTenant\":true,"
         "\"blockSubscriptionsIntoTenant\":true}}'",
         "Subscriptions may be moved out of the tenant, or into it. Someone who controls a "
         "subscription can then transfer it to a directory they own. This takes its "
         "resources and data out of reach of the organisation's policies, identities and "
         "logs. Also, a subscription from outside can be moved in, and whatever is in it "
         "then comes under the tenant's trust.",
         "A subscription and everything in it can be moved to another organisation.",
         ["As a Global Administrator, set the tenant's subscription policy to permit no one "
          "to move subscriptions into or out of the directory, with named exemptions only.",
          "Re-scan and confirm AZ-RBAC-04 passes."],
         [("subscription_policy", "read the tenant's subscription transfer policy")]),
)})


def _vm_mfa(ctx):
    d = ctx.directory
    if d is None:
        return []                                    # the directory is read on the root only
    if "registration" in d.gaps:
        return [("INFO", ctx.scope, f"NOT EVALUATED — {d.gaps['registration']}")]
    vms = ctx.inv.get("vm", [])
    if not vms:
        return [("INFO", ctx.scope, "No virtual machines in scope")]
    regs = {_low(r.get("id")): r for r in d.rows.get("registration", [])}
    members = group_members(d)
    holders: Dict[str, Tuple[str, str]] = {}          # user id -> (role, how)
    unread = []
    for ra in ctx.inv.get("role_assignments", []):
        role = VM_LOGIN_ROLES.get(_role_guid(ra))
        if not role:
            continue
        scope = _ra_scope(ra)
        if not any(azure_graph._scope_covers(scope, vm.id, _sub_of(vm.id),
                                             ctx.snap.ancestors.get(_sub_of(vm.id), []))
                   for vm in vms):
            continue
        pid, kind = _low(_prop(ra, "principalId")), _low(_prop(ra, "principalType"))
        if kind == "user":
            holders.setdefault(pid, (role, f"at {scope}"))
        elif kind == "group":
            got = members.get(pid)
            if got is None:
                unread.append(pid)
                continue
            for m in got:
                if str(m.get("@odata.type") or "").endswith(".user"):
                    holders.setdefault(_low(m.get("id")), (role, f"through group {pid}"))
    out = []
    for uid, (role, how) in sorted(holders.items()):
        r = regs.get(uid)
        upn = (r or {}).get("userPrincipalName") or uid
        if r is not None and _low(r.get("userType")) == "guest":
            # A guest registers MFA in their home tenant, which this report does not show;
            # whether this tenant trusts that MFA is a cross-tenant access setting.
            out.append(("WARN", uid, f"NOT EVALUATED — guest {upn} holds {role} {how}; a "
                                     f"guest's MFA is registered in their home tenant"))
        elif r is None or r.get("isMfaRegistered") is None:
            out.append(("WARN", uid, f"NOT EVALUATED — the MFA registration of {upn}, who "
                                     f"holds {role} {how}, was not reported"))
        elif r.get("isMfaRegistered") is False:
            out.append(("FAIL", uid, f"{upn} holds {role} {how} and has no MFA method "
                                     f"registered"))
        else:
            out.append(("PASS", uid, f"{upn} holds {role} {how} and has MFA registered"))
    out += [("WARN", gid, f"NOT EVALUATED — group {gid} holds a VM sign-in role and its "
                          f"members could not be read") for gid in sorted(set(unread))]
    return out or [("PASS", ctx.scope, "No user holds a VM sign-in role over a VM")]


def _transfer_policy(ctx):
    row = A.by_parent(ctx.snap, "subscription_policy").get(A.TENANT)
    if row is None and ctx.directory is not None and "subscription_policy" not in ctx.snap.arm:
        # The root scope (the directory is read here), and no Resource Manager reader ran.
        return [("INFO", ctx.scope, "NOT EVALUATED — the subscription policy was not read: "
                                    "the session has no Resource Manager reader")]
    if row is None:
        return []                                    # read on a connection's root scope only
    if "gap" in row:
        return [("WARN", ctx.scope, f"NOT EVALUATED — the subscription policy could not be "
                                    f"read ({row['gap']})")]
    p = (row.get("item") or {}).get("properties") or {}
    leaving, entering = p.get("blockSubscriptionsLeavingTenant"), \
        p.get("blockSubscriptionsIntoTenant")
    if leaving is None or entering is None:
        return [("WARN", ctx.scope, "NOT EVALUATED — the subscription policy's transfer "
                                    "settings were not reported")]
    open_ = [w for w, v in (("out of", leaving), ("into", entering)) if v is not True]
    exempt = len(p.get("exemptedPrincipals") or [])
    note = f" ({exempt} exempted principal(s))" if exempt else ""
    if open_:
        return [("FAIL", ctx.scope, f"Subscriptions may be moved {' and '.join(open_)} the "
                                    f"tenant{note}")]
    return [("PASS", ctx.scope, f"No one may move subscriptions into or out of the "
                                f"tenant{note}")]


CHECKS.update({
    "AZ-VM-01": (("role_assignments", "vm"), _vm_mfa),
    "AZ-RBAC-04": (("subscription_policy",), _transfer_policy),
})

D.register(*DEFS.values())


def evaluate(snap: Snapshot, directory: Optional[DirectorySnapshot] = None,
             checks: Optional[Mapping[str, Tuple[Tuple[str, ...], Callable]]] = None
             ) -> Tuple[List[Tuple[str, str, str, str]], Dict[str, str], Dict[str, str], set]:
    """Every check over ``snap``: (rows of (status, check_id, resource, message),
    {check_id: why it was not, or not wholly, evaluated}, {check_id: the refused action},
    the checks evaluated for some resources but not all). ``checks`` is a table in the
    shape of ``CHECKS`` (``engine/azure_ai`` runs its own through the same gap rules);
    None means this module's."""
    ctx = Ctx(snap, normalize(snap), directory)
    rows, not_evaluated, denied, partly = [], {}, {}, set()
    unread = {n: "it was not read: the session has no Resource Manager reader"
              for n, r in A.READS.items() if n not in snap.arm and r.parent != A.TENANT}
    for cid, (needs, check) in (CHECKS if checks is None else checks).items():
        # A Resource Manager read that never ran is a gap, never an empty answer: "no
        # diagnostic setting" read from nothing would FAIL a configured subscription, and
        # "no key without expiry" would PASS a vault nobody looked in.
        gaps = {n: snap.gaps.get(n) or unread[n] for n in needs
                if n in snap.gaps or n in unread}
        if gaps:
            not_evaluated[cid] = "; ".join(gaps.values())
            refused = [snap.denied[n] for n in gaps if n in snap.denied]
            if refused:
                denied[cid] = refused[0]
            rows.append(("INFO", cid, snap.scope_uid, f"NOT EVALUATED — {not_evaluated[cid]}"))
            continue
        partial = [n for n in needs if n in snap.partial]
        if partial:
            # Some parents' reads failed: those resources are WARNs, the rest are judged,
            # and the ledger says the check is not whole.
            not_evaluated[cid] = "; ".join(snap.partial[n] for n in partial)
            partly.add(cid)
            refused = [snap.denied[n] for n in partial if n in snap.denied]
            if refused:
                denied[cid] = refused[0]
        for status, resource, message in check(ctx):
            if status == "INFO" and message.startswith("NOT EVALUATED"):
                not_evaluated[cid] = message.split("— ", 1)[-1]
            rows.append((status, cid, resource, message))
    return rows, not_evaluated, denied, partly
