"""Patch compliance as the AWS scan stores it: one record per instance, in the shape the
Patch Management screen reads (``frontend/src/lib/patch.ts``, ``PatchDataset``).

WHY THIS EXISTS (review CA-1, decided 2026-11-29). The hub served a ``patch_compliance``
slice of the stored scan and the console drew a fleet from it, but nothing except the
demo seed ever wrote the slice, so every real scan showed zero instances and no missing
patch. This module is the shaping half of the collection; the reads themselves stay in
``AWSLiveScanner._collect_patch_compliance`` (the scanner owns every AWS call).

PURE. No AWS call, no clock, no I/O: every function is a function of the rows it is
handed, so the same Systems Manager answers always produce the same slice.

WHERE EACH FIELD COMES FROM (names are botocore's, service ``ssm`` and ``ec2``):

  id               ``InstanceInformation.InstanceId`` (or ``Instance.InstanceId`` for an
                   instance Systems Manager does not hold)
  name             the EC2 ``Name`` tag, else ``InstanceInformation.ComputerName`` /
                   ``Name``, else the instance id
  environment      the EC2 ``Environment`` (or ``Env``) tag, compared without case;
                   ``NOT_TAGGED`` when the tags were read and hold neither,
                   ``NOT_STATED`` when no tag was read for the node
  os_family        ``InstanceInformation.PlatformName`` (+ ``PlatformVersion`` unless
                   ``PlatformType`` is Windows); for an unmanaged instance,
                   ``Instance.PlatformDetails``
  patch_group      ``InstancePatchState.PatchGroup``, else the ``Patch Group`` /
                   ``PatchGroup`` tag, else ""
  last_scan_epoch  ``InstancePatchState.OperationEndTime``; None with no patch state
  reboot_pending   ``InstancePatchState.InstalledPendingRebootCount`` > 0
  missing[]        ``DescribeInstancePatches`` rows whose ``State`` is MISSING or FAILED:
                   ``KBId``, ``Title``, ``Classification``, ``Severity``, ``CVEIds``

WHAT SYSTEMS MANAGER DOES NOT STATE, AND WHAT IS DONE ABOUT IT:

* **When the vendor released a patch.** ``PatchComplianceData`` carries no release date
  (only ``InstalledTime``). ``released_epoch`` is therefore None, never a guess.
* **A severity outside the screen's four.** ``Severity`` is a free string. Critical,
  Important/High, Moderate/Medium and Low map onto the screen's four; anything else
  (Unspecified, None, empty) is filed MEDIUM, as ``aws_winvuln`` already does, and the
  row says so: ``severity_stated`` is False and ``vendor_severity`` holds what was read.

THE FOUR STATES (the screen has no others):

  COMPLIANT      a patch state exists, counts nothing missing, failed or non-compliant,
                 and the agent is online
  NON_COMPLIANT  the patch state counts something missing, failed or non-compliant
  SCAN_FAILED    Systems Manager holds the node but its patch posture is not known: no
                 patch state, an agent that is not online behind a clean state, or a
                 patch state this scan could not read. ``note`` says which.
  UNMANAGED      a running EC2 instance Systems Manager does not hold

An instance is never COMPLIANT because nothing was read about it.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional

#: The most instances whose patch LIST one scan reads (``DescribeInstancePatches`` is one
#: paged read per instance). Past it an instance keeps its state and counts, its list is
#: left unread, and the gap says the cap was reached.
DETAIL_INSTANCE_CAP = 200
#: Pages of ``PAGE_SIZE`` rows read for one instance's patch list before it is recorded
#: as cut. The list holds installed patches too, so it is far longer than what is missing.
DETAIL_PAGE_CAP = 50
#: ``PatchComplianceMaxResults`` allows 10 to 100 (botocore, ssm).
PAGE_SIZE = 100
#: ``DescribeInstancePatchStates`` takes at most 50 instance ids in one call, the batch
#: size SSM-02 already uses.
STATE_BATCH = 50

NOT_TAGGED = "Not tagged"
NOT_STATED = "Not stated"

#: ``PatchComplianceDataState`` values that mean the patch is not on the host.
OPEN_STATES = frozenset({"MISSING", "FAILED"})

_SEVERITY = {"critical": "CRITICAL", "important": "HIGH", "high": "HIGH",
             "moderate": "MEDIUM", "medium": "MEDIUM", "low": "LOW"}
#: Where a severity the vendor did not rate is filed (``aws_winvuln._SEV_MAP`` agrees).
UNRATED_SEVERITY = "MEDIUM"

#: What a read of this slice needs, by the operation that failed.
ACTIONS = {
    "DescribeInstanceInformation": "ssm:DescribeInstanceInformation",
    "DescribeInstancePatchStates": "ssm:DescribeInstancePatchStates",
    "DescribeInstancePatches": "ssm:DescribeInstancePatches",
    "DescribeInstances": "ec2:DescribeInstances",
}


def epoch(value) -> Optional[int]:
    """A botocore timestamp (a datetime) as epoch seconds; None when it is not one."""
    ts = getattr(value, "timestamp", None)
    if not callable(ts):
        return None
    try:
        return int(ts())
    except (OverflowError, OSError, ValueError):
        return None


def _count(state: Mapping, key: str) -> int:
    try:
        return max(0, int(state.get(key) or 0))
    except (TypeError, ValueError):
        return 0


def open_count(state: Optional[Mapping]) -> int:
    """How many patches the patch state counts as missing or failed."""
    if not state:
        return 0
    return _count(state, "MissingCount") + _count(state, "FailedCount")


def is_non_compliant(state: Mapping) -> bool:
    return bool(open_count(state)
                or _count(state, "CriticalNonCompliantCount")
                or _count(state, "SecurityNonCompliantCount")
                or _count(state, "OtherNonCompliantCount"))


def tag_value(tags: Optional[Iterable[Mapping]], *keys: str) -> Optional[str]:
    """The value of the first tag whose key is one of ``keys`` (compared without case and
    in the order given); None when no such tag is present."""
    by_key: Dict[str, str] = {}
    for t in tags or []:
        if isinstance(t, Mapping) and t.get("Key") is not None:
            by_key.setdefault(str(t["Key"]).strip().lower(), str(t.get("Value") or ""))
    for k in keys:
        v = by_key.get(k.lower())
        if v:
            return v
    return None


def environment(ec2_row: Optional[Mapping]) -> str:
    if ec2_row is None:
        return NOT_STATED
    return tag_value(ec2_row.get("Tags"), "Environment", "Env") or NOT_TAGGED


def os_family(info: Mapping) -> str:
    name = str(info.get("PlatformName") or "").strip()
    version = str(info.get("PlatformVersion") or "").strip()
    if not name:
        return str(info.get("PlatformType") or "").strip() or NOT_STATED
    if info.get("PlatformType") == "Windows" or not version:
        return name
    return f"{name} {version}"


def severity(raw) -> Dict[str, object]:
    """The screen's severity for one ``PatchComplianceData.Severity``, and whether the
    vendor stated it."""
    text = str(raw or "").strip()
    mapped = _SEVERITY.get(text.lower())
    return {"severity": mapped or UNRATED_SEVERITY, "severity_stated": mapped is not None,
            "vendor_severity": text}


def missing_patches(rows: Optional[Iterable[Mapping]]) -> List[dict]:
    """The MISSING and FAILED rows of one instance's ``DescribeInstancePatches`` listing,
    as the screen's ``MissingPatch``. The wire has been seen in mixed case despite the
    upper-case enum (``aws_winvuln.parse_missing_patches``), so State is compared upper."""
    out: List[dict] = []
    for p in rows or []:
        if not isinstance(p, Mapping):
            continue
        state = str(p.get("State") or "").strip().upper()
        if state not in OPEN_STATES:
            continue
        kb = str(p.get("KBId") or "").strip()
        title = str(p.get("Title") or "").strip()
        cves = str(p.get("CVEIds") or "").strip()
        out.append({
            "id": kb or title or "unknown",
            "title": title or kb or "unknown",
            **severity(p.get("Severity")),
            "classification": str(p.get("Classification") or "").strip(),
            # Systems Manager does not say when the vendor released the patch.
            "released_epoch": None,
            "cve": cves or None,
            "patch_state": state,
        })
    out.sort(key=lambda m: (m["id"], m["title"], m["patch_state"]))
    return out


def managed_record(*, account: str, region: str, info: Mapping,
                   ec2_row: Optional[Mapping], state: Optional[Mapping],
                   state_unread: str = "", patches: Optional[Iterable[Mapping]] = None,
                   patches_unread: str = "") -> dict:
    """One node Systems Manager holds.

    ``state`` is its ``InstancePatchState`` (None when Systems Manager returned none);
    ``state_unread`` says why this scan could not read it, when that is the case.
    ``patches`` is its ``DescribeInstancePatches`` listing, or None when it was not read;
    ``patches_unread`` then says why (a failed read, or a cap)."""
    iid = str(info.get("InstanceId") or "")
    online = info.get("PingStatus") == "Online"
    ping = str(info.get("PingStatus") or "not stated")
    notes: List[str] = []
    if state_unread:
        verdict = "SCAN_FAILED"
        notes.append(f"The patch state of this instance was not read: {state_unread}")
    elif not state:
        verdict = "SCAN_FAILED"
        notes.append("Systems Manager holds no patch state for this instance. "
                     "No patch scan has reported for it")
    elif is_non_compliant(state):
        verdict = "NON_COMPLIANT"
        if not online:
            notes.append(f"The agent is not online (ping status {ping}). "
                         f"The patch state is the last one it reported")
    elif not online:
        verdict = "SCAN_FAILED"
        notes.append(f"The agent is not online (ping status {ping}). The last patch state "
                     f"it reported was compliant, and that is not known to hold now")
    else:
        verdict = "COMPLIANT"
    stated = open_count(state)
    missing = missing_patches(patches) if patches is not None else []
    read = patches is not None
    if not read and patches_unread:
        notes.append(f"Systems Manager counts {stated} missing or failed patch(es). "
                     f"The list was not read: {patches_unread}")
    elif read and patches_unread:
        notes.append(f"The list of missing patches is incomplete: {patches_unread}")
    name = (tag_value((ec2_row or {}).get("Tags"), "Name")
            or str(info.get("ComputerName") or info.get("Name") or "").strip() or iid)
    return {
        "id": iid, "name": name, "account": account, "region": region,
        "environment": environment(ec2_row),
        "os_family": os_family(info),
        "patch_group": (str((state or {}).get("PatchGroup") or "").strip()
                        or tag_value((ec2_row or {}).get("Tags"), "Patch Group", "PatchGroup")
                        or ""),
        "state": verdict,
        "last_scan_epoch": epoch((state or {}).get("OperationEndTime")),
        "reboot_pending": _count(state or {}, "InstalledPendingRebootCount") > 0,
        "note": ". ".join(notes) or None,
        # What Systems Manager counts, beside what this scan listed: the two differ when
        # the list was not read, and the screen must not show that as "none missing".
        "missing_stated": stated if state else None,
        "missing_read": read and not patches_unread,
        "missing": missing,
    }


def unmanaged_record(*, account: str, region: str, ec2_row: Mapping) -> dict:
    """A running EC2 instance Systems Manager does not hold: nothing is known about its
    patches, and the record says that instead of leaving the instance out."""
    iid = str(ec2_row.get("InstanceId") or "")
    return {
        "id": iid, "name": tag_value(ec2_row.get("Tags"), "Name") or iid,
        "account": account, "region": region,
        "environment": environment(ec2_row),
        "os_family": str(ec2_row.get("PlatformDetails") or "").strip() or NOT_STATED,
        "patch_group": tag_value(ec2_row.get("Tags"), "Patch Group", "PatchGroup") or "",
        "state": "UNMANAGED",
        "last_scan_epoch": None,
        "reboot_pending": False,
        "note": (f"Running EC2 instance with no Systems Manager registration in {region}. "
                 f"Its patches cannot be assessed"),
        "missing_stated": None,
        "missing_read": False,
        "missing": [],
    }


def gap(problems: List[Mapping]) -> Optional[dict]:
    """The ``patch_compliance_gap`` block for what the collection could not read, or None
    when it read everything.

    Each problem is ``{"region", "what", "action" (optional), "denied" (bool)}``. An
    action is listed as missing only when the read was refused: a throttled or failed
    read needs no new grant."""
    if not problems:
        return None
    sentences: List[str] = []
    for p in problems:
        text = str(p.get("what") or "").strip()
        if text and text not in sentences:
            sentences.append(text)
    return {
        "reason": ". ".join(sentences),
        "missing_actions": sorted({str(p["action"]) for p in problems
                                   if p.get("denied") and p.get("action")}),
        "regions": sorted({str(p["region"]) for p in problems if p.get("region")}),
    }
