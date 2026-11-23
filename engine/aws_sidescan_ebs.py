#!/usr/bin/env python3
"""
aws_sidescan_ebs.py — EBS-snapshot block plane for agentless side-scanning
(CNAPP Phase 6). The orchestration core (block planning, checksum verification,
sparse reassembly, provenance-guarded cleanup) is unit-tested with an injected fake
`ebs`/`ec2` client. The userspace filesystem extractor that reads the image (ext4, XFS,
LVM, GPT/MBR; no mount, no loop device) is ``aws_sidescan_fs.DissectExtractor``,
golden-image tested.

The live path the scanner's SIDESCAN section opens per instance is
:class:`LiveSnapshotScan`: root volume -> a snapshot (an EXISTING one by default, or one
it CREATES when the operator opts in) -> :class:`LazySnapshotImage`, which fetches
512 KiB blocks through the EBS direct APIs only when the filesystem reader asks for them
and holds a bounded number in memory -> ``DissectExtractor``. Every refusal is a
:class:`SideScanDenied` naming the IAM action, so the scanner reports a stated gap and
never a clean host.

Writes, and where they are gated. ``existing`` mode (the default) writes nothing: it
needs only the read grant ``CnappSideScanReadOnly``. ``create`` mode is the operator's
opt-in (``--side-scan-snapshot-mode create`` AND the ``CnappSideScanSnapshotOps`` grant,
both in deploy/cnapp-scanner-role.yaml and deploy/terraform/scanner-role): it creates one
snapshot per instance, born tagged ``cnapp:sidescan=<this run's tag>``, and deletes it
when the instance is done, on every exit path. This module is the only one in the
product allowed to make those calls (D11's frozen mutation surface).

Read strategy: EBS Direct APIs (ListSnapshotBlocks / ListChangedBlocks /
GetSnapshotBlock) — reads only WRITTEN blocks (cheap, sparse, incremental),
server-side-decrypts encrypted snapshots, is fully mockable, and adds no kernel
attack surface. Block size is a fixed 512 KiB; each block carries a base64
SHA-256 checksum.

Safety invariants (constraint #3): every scanner-created resource is tagged
``cnapp:sidescan=<scan_id>``; cleanup is provenance-guarded by :func:`is_owned`
so a customer's snapshot/volume is NEVER deleted; teardown undoes later-created
resources first and is idempotent/best-effort.
"""

from __future__ import annotations

import base64
import hashlib
import io
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Tuple

try:
    import boto3  # noqa: F401
    HAS_BOTO3 = True
except Exception:
    HAS_BOTO3 = False

BLOCK_SIZE = 524288          # 512 KiB, fixed by the EBS Direct API
CHECKSUM_ALGO = "SHA256"
OWNER_TAG = "cnapp:sidescan"


class ChecksumMismatch(Exception):
    """A fetched block's SHA-256 did not match the API-returned checksum."""


class SideScanUnavailable(RuntimeError):
    """The live side-scan I/O runner or the filesystem extractor could not read the
    volume (boto3 missing, an encrypted or unsupported volume, a refused feature, a
    structure that failed its checksum). The caller degrades to INFO, never to clean."""


class SideScanDenied(SideScanUnavailable):
    """AWS refused an action the side-scan needs. ``action`` is the IAM action to name in
    the report and the coverage ledger (``kms:Decrypt`` when the EBS direct API says the
    snapshot's KMS key refused this role)."""

    def __init__(self, action: str, detail: str):
        super().__init__(f"{action} was refused ({detail})")
        self.action = action


#: Declared for scripts/gen_call_surface.py, which cannot see calls on injected clients:
#: the READS this module makes. Its writes (ec2:CreateSnapshot, ec2:CreateTags on create,
#: ec2:DeleteSnapshot, and the copy/share pair run_snapshot_sidescan can make) are not
#: reads, so they are not declared here; tests/test_sidescan_live.py holds every one of
#: them to the opt-in CnappSideScanSnapshotOps grant instead.
CALL_SURFACE_EXTRA = ("ec2:describe_instances", "ec2:describe_snapshots",
                      "ebs:list_snapshot_blocks", "ebs:get_snapshot_block")

#: AWS error codes that mean "refused": EC2 says UnauthorizedOperation, the EBS direct
#: APIs AccessDeniedException.
_DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                           "UnauthorizedAccess", "AuthFailure"})
_THROTTLE_CODES = frozenset({"RequestThrottledException", "ThrottlingException",
                             "Throttling", "RequestLimitExceeded",
                             "SnapshotCreationPerVolumeRateExceeded",
                             "ServiceQuotaExceededException"})
_GONE_CODES = frozenset({"InvalidSnapshot.NotFound", "InvalidVolume.NotFound"})


def _aws_error(e: BaseException) -> Tuple[str, str]:
    """(error code, modeled Reason) of a botocore ClientError; ("", "") for anything that
    is not an answer from AWS (a timeout, a lost connection, missing credentials)."""
    resp = getattr(e, "response", None)
    if not isinstance(resp, dict):
        return "", ""
    err = resp.get("Error") or {}
    return str(err.get("Code") or ""), str(resp.get("Reason") or err.get("Reason") or "")


def classify(action: str, e: BaseException) -> SideScanUnavailable:
    """The stated gap for a failed AWS call: a refusal names its action, a throttle says
    so, anything else says what failed. Never a clean."""
    code, reason = _aws_error(e)
    if code in _DENIED_CODES:
        if reason == "DEPENDENCY_ACCESS_DENIED":
            return SideScanDenied("kms:Decrypt", f"{action} needs the snapshot's KMS key, "
                                  f"and the key refused this role: {code}/{reason}")
        return SideScanDenied(action, code + (f"/{reason}" if reason else ""))
    if code in _THROTTLE_CODES:
        return SideScanUnavailable(f"{action} was throttled ({code}) beyond the client's "
                                   "retries")
    if code:
        return SideScanUnavailable(f"{action} failed: {code}" + (f"/{reason}" if reason else ""))
    return SideScanUnavailable(f"{action} failed: {type(e).__name__}: {e}")


def _call(action: str, fn: Callable, **kw):
    try:
        return fn(**kw)
    except (KeyboardInterrupt, SystemExit):
        raise
    except SideScanUnavailable:
        raise
    except Exception as e:
        raise classify(action, e) from e


# ── plan data shapes ──────────────────────────────────────────────────────────
@dataclass(frozen=True)
class BlockRef:
    index: int
    token: Optional[str]


@dataclass(frozen=True)
class FetchPlan:
    snapshot_id: str
    volume_size_gib: int
    block_size: int
    blocks: Tuple[BlockRef, ...]
    total_blocks_listed: int
    capped: bool
    base_snapshot_id: Optional[str] = None
    zeroed_indexes: Tuple[int, ...] = ()


# ── plan building (pure; injected ebs client returns canned pages) ────────────
def _paginate(ebs, method: str, key: str, **kwargs):
    """Yield items across NextToken pages from an EBS Direct API list call."""
    token = None
    while True:
        if token:
            kwargs["NextToken"] = token
        resp = getattr(ebs, method)(**kwargs)
        for item in resp.get(key, []):
            yield item, resp
        token = resp.get("NextToken")
        if not token:
            return


def build_full_plan(ebs, snapshot_id: str, *, max_blocks: Optional[int] = None,
                    block_filter: Optional[Callable[[int], bool]] = None) -> FetchPlan:
    """Plan a full read of a snapshot via ListSnapshotBlocks. Honors a hard
    ``max_blocks`` cap (sets ``capped``) and an optional index filter."""
    refs: List[BlockRef] = []
    total = 0
    vol_size = 0
    bsize = BLOCK_SIZE
    capped = False
    for blk, resp in _paginate(ebs, "list_snapshot_blocks", "Blocks", SnapshotId=snapshot_id):
        vol_size = resp.get("VolumeSize", vol_size)
        bsize = resp.get("BlockSize", bsize)
        idx = blk["BlockIndex"]
        total += 1
        if block_filter is not None and not block_filter(idx):
            continue
        if max_blocks is not None and len(refs) >= max_blocks:
            capped = True
            continue
        refs.append(BlockRef(index=idx, token=blk.get("BlockToken")))
    return FetchPlan(snapshot_id=snapshot_id, volume_size_gib=vol_size, block_size=bsize,
                     blocks=tuple(refs), total_blocks_listed=total, capped=capped)


def build_delta_plan(ebs, snapshot_id: str, base_snapshot_id: str, *,
                     max_blocks: Optional[int] = None) -> FetchPlan:
    """Plan an INCREMENTAL read: only blocks changed between a base snapshot and
    the target. A changed block with no SecondBlockToken was ZEROED/removed in the
    target and must be zeroed against the cached base (not skipped) — skipping it
    leaves stale bytes and corrupts the reassembled filesystem."""
    refs: List[BlockRef] = []
    zeroed: List[int] = []
    total = 0
    vol_size = 0
    bsize = BLOCK_SIZE
    capped = False
    for blk, resp in _paginate(ebs, "list_changed_blocks", "ChangedBlocks",
                               FirstSnapshotId=base_snapshot_id, SecondSnapshotId=snapshot_id):
        vol_size = resp.get("VolumeSize", vol_size)
        bsize = resp.get("BlockSize", bsize)
        idx = blk["BlockIndex"]
        total += 1
        second = blk.get("SecondBlockToken")
        if second is None:
            zeroed.append(idx)
            continue
        if max_blocks is not None and len(refs) >= max_blocks:
            capped = True
            # A dropped CHANGED block must be zeroed onto the cached base, not
            # skipped — else the reassembled image keeps STALE non-zero base bytes
            # (indistinguishable from current data = silent inventory FN). A zero
            # hole is at least recognizable.
            zeroed.append(idx)
            continue
        refs.append(BlockRef(index=idx, token=second))
    return FetchPlan(snapshot_id=snapshot_id, volume_size_gib=vol_size, block_size=bsize,
                     blocks=tuple(refs), total_blocks_listed=total, capped=capped,
                     base_snapshot_id=base_snapshot_id, zeroed_indexes=tuple(zeroed))


def rebind_tokens(ebs, plan: FetchPlan, remaining_indexes: Iterable[int]) -> FetchPlan:
    """Block tokens are temporary (expire at ExpiryTime, or when ANY List runs on
    the snapshot). Re-list ONLY the still-needed indexes to refresh their tokens,
    keyed by index so a partial fetch is resumable."""
    want = set(remaining_indexes)
    fresh: Dict[int, Optional[str]] = {}
    for blk, _resp in _paginate(ebs, "list_snapshot_blocks", "Blocks",
                                SnapshotId=plan.snapshot_id):
        idx = blk["BlockIndex"]
        if idx in want:
            fresh[idx] = blk.get("BlockToken")
    rebound = tuple(BlockRef(index=r.index, token=fresh.get(r.index, r.token))
                    for r in plan.blocks if r.index in want)
    return FetchPlan(snapshot_id=plan.snapshot_id, volume_size_gib=plan.volume_size_gib,
                     block_size=plan.block_size, blocks=rebound,
                     total_blocks_listed=plan.total_blocks_listed, capped=plan.capped,
                     base_snapshot_id=plan.base_snapshot_id, zeroed_indexes=plan.zeroed_indexes)


def plan_stats(plan: FetchPlan) -> Dict:
    return {
        "snapshot_id": plan.snapshot_id,
        "blocks_to_fetch": len(plan.blocks),
        "blocks_listed": plan.total_blocks_listed,
        "zeroed_blocks": len(plan.zeroed_indexes),
        "bytes_to_fetch": len(plan.blocks) * plan.block_size,
        "volume_size_gib": plan.volume_size_gib,
        "capped": plan.capped,
        "incremental": plan.base_snapshot_id is not None,
    }


# ── checksum + block fetch ────────────────────────────────────────────────────
def verify_block_checksum(data: bytes, checksum_b64: str, algorithm: str = "SHA256") -> bool:
    if algorithm.upper() != "SHA256":
        return False
    digest = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
    return digest == checksum_b64


def fetch_block(ebs, snapshot_id: str, ref: BlockRef, *, verify: bool = True) -> bytes:
    """Fetch one block via GetSnapshotBlock and verify its checksum. Raises
    :class:`ChecksumMismatch` on corruption (the caller retries after rebind)."""
    resp = ebs.get_snapshot_block(SnapshotId=snapshot_id, BlockIndex=ref.index,
                                  BlockToken=ref.token)
    body = resp["BlockData"]
    data = body.read() if hasattr(body, "read") else bytes(body)
    if verify:
        chk = resp.get("Checksum", "")
        algo = resp.get("ChecksumAlgorithm", CHECKSUM_ALGO)
        if not verify_block_checksum(data, chk, algo):
            raise ChecksumMismatch(f"block {ref.index} checksum mismatch")
    return data


# ── sparse image reassembly ──────────────────────────────────────────────────
class SparseImage:
    """Sparse block store: only written blocks are held; reads zero-fill holes.
    Supports delta reassembly onto a cached base (put changed, zero removed)."""

    def __init__(self, volume_size_gib: int, block_size: int = BLOCK_SIZE):
        self.volume_size = int(volume_size_gib) * (1 << 30)
        self.block_size = block_size
        self._blocks: Dict[int, bytes] = {}
        self._zeroed: set = set()

    def put(self, index: int, data: bytes) -> None:
        self._blocks[index] = data
        self._zeroed.discard(index)

    def zero(self, index: int) -> None:
        self._blocks.pop(index, None)
        self._zeroed.add(index)

    def read(self, offset: int, length: int) -> bytes:
        out = bytearray()
        pos = offset
        end = offset + length
        while pos < end:
            idx = pos // self.block_size
            within = pos % self.block_size
            take = min(self.block_size - within, end - pos)
            blk = self._blocks.get(idx)
            if blk is None:
                out += b"\x00" * take                        # hole / zeroed
            else:
                chunk = blk[within:within + take]
                out += chunk + b"\x00" * (take - len(chunk))  # short block -> pad
            pos += take
        return bytes(out)

    def written_indexes(self) -> set:
        return set(self._blocks)

    def written_bytes(self) -> int:
        return sum(len(b) for b in self._blocks.values())

    def flush_sparse_raw(self, path: str) -> None:
        """Write a sparse raw image (holes stay sparse via seek). Live-path only."""
        with open(path, "wb") as fh:
            fh.truncate(self.volume_size)
            for idx, blk in sorted(self._blocks.items()):
                fh.seek(idx * self.block_size)
                fh.write(blk)

    def as_file(self) -> "SparseImageIO":
        """A seekable read-only file-like over the reassembled image — fed to a
        userspace filesystem parser without a multi-GB temp file."""
        return SparseImageIO(self)


class SparseImageIO(io.RawIOBase):
    """Seekable read-only view of a SparseImage (holes read as zeros)."""

    def __init__(self, image: SparseImage):
        self._img = image
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, pos: int, whence: int = 0) -> int:
        if whence == 0:
            self._pos = pos
        elif whence == 1:
            self._pos += pos
        else:
            self._pos = self._img.volume_size + pos
        return self._pos

    def tell(self) -> int:
        return self._pos

    def readinto(self, b) -> int:
        n = min(len(b), max(0, self._img.volume_size - self._pos))
        if n <= 0:
            return 0
        data = self._img.read(self._pos, n)
        b[:len(data)] = data
        self._pos += len(data)
        return len(data)


def apply_plan(ebs, plan: FetchPlan, image: SparseImage, *,
               on_expired: Callable = rebind_tokens, concurrency: int = 1,
               verify: bool = True) -> SparseImage:
    """Fetch every planned block into the image (zeroing delta-removed blocks),
    rebinding tokens once on expiry. The ONLY function that mixes pure planning
    with live I/O — it has no branching of its own, delegating to pure helpers, so
    the untested surface is minimal."""
    for idx in plan.zeroed_indexes:
        image.zero(idx)
    remaining = {r.index: r for r in plan.blocks}
    rebound_once = False
    while remaining:
        progressed = False
        for idx, ref in list(remaining.items()):
            try:
                image.put(idx, fetch_block(ebs, plan.snapshot_id, ref, verify=verify))
                del remaining[idx]
                progressed = True
            except Exception:
                if rebound_once:
                    raise
                break
        if remaining and not progressed:
            if rebound_once:
                raise SideScanUnavailable("block tokens expired and rebind did not help")
            plan = on_expired(ebs, plan, list(remaining))
            remaining = {r.index: r for r in plan.blocks}
            rebound_once = True
    return image


# ── target selection + cleanup (pure) ────────────────────────────────────────
def pick_target_volumes(describe_instances_page: dict, instance_id: str) -> List[str]:
    """Extract an instance's EBS volume ids (root device first) from a
    DescribeInstances response."""
    for res in describe_instances_page.get("Reservations", []):
        for inst in res.get("Instances", []):
            if inst.get("InstanceId") != instance_id:
                continue
            root = inst.get("RootDeviceName", "")
            vols: List[Tuple[bool, str]] = []
            for bdm in inst.get("BlockDeviceMappings", []):
                ebs = bdm.get("Ebs", {})
                vid = ebs.get("VolumeId")
                if vid:
                    vols.append((bdm.get("DeviceName") == root, vid))
            vols.sort(key=lambda t: (not t[0]))   # root first
            return [v for _r, v in vols]
    return []


@dataclass
class ScanArtifacts:
    scan_id: str
    created_snapshot_id: Optional[str] = None
    copied_snapshot_id: Optional[str] = None
    created_volume_id: Optional[str] = None
    attachment_device: Optional[str] = None
    shared_with: List[str] = field(default_factory=list)
    #: snapshots found, by this run's own tag, after a CreateSnapshot whose answer never
    #: arrived (a timeout or an interrupt): AWS may have created one anyway
    recovered_snapshot_ids: List[str] = field(default_factory=list)


def cleanup_plan(art: ScanArtifacts) -> List[Tuple[str, dict]]:
    """Ordered, idempotent teardown: undo later-created resources first; only
    resources we actually created appear. Each step is (action, kwargs)."""
    steps: List[Tuple[str, dict]] = []
    if art.created_volume_id and art.attachment_device:
        steps.append(("detach_volume", {"VolumeId": art.created_volume_id}))
    if art.created_volume_id:
        steps.append(("delete_volume", {"VolumeId": art.created_volume_id}))
    for acct in art.shared_with:
        steps.append(("unshare_snapshot", {"SnapshotId": art.copied_snapshot_id
                                            or art.created_snapshot_id, "Account": acct}))
    if art.copied_snapshot_id:
        steps.append(("delete_snapshot", {"SnapshotId": art.copied_snapshot_id}))
    if art.created_snapshot_id:
        steps.append(("delete_snapshot", {"SnapshotId": art.created_snapshot_id}))
    for sid in art.recovered_snapshot_ids:
        if sid not in (art.created_snapshot_id, art.copied_snapshot_id):
            steps.append(("delete_snapshot", {"SnapshotId": sid}))
    return steps


def is_owned(resource_tags: Dict[str, str], scan_id: str) -> bool:
    """Provenance guard: True only if this resource carries our owner tag for this
    scan. Cleanup MUST consult this before deleting anything — never delete a
    resource we did not create."""
    return resource_tags.get(OWNER_TAG) == scan_id and bool(scan_id)


# ── LIVE snapshot runner (Phase 7; orchestration mock-tested, fs-parse deferred) ─
@dataclass
class CleanupReport:
    attempted: int
    succeeded: int
    failed: int
    skipped_unowned: int
    fully_clean: bool

    def to_dict(self) -> dict:
        return {"attempted": self.attempted, "succeeded": self.succeeded,
                "failed": self.failed, "skipped_unowned": self.skipped_unowned,
                "fully_clean": self.fully_clean}


@dataclass
class SnapshotSideScanResult:
    instance_id: str
    sidescan: object                    # the SideScanResult from the injected sidescan_fn
    artifacts: ScanArtifacts
    cleanup: CleanupReport
    notes: List[str] = field(default_factory=list)
    error: Optional[str] = None


def _owner_tagspec(scan_id: str, resource_type: str = "snapshot") -> dict:
    """TagSpecification so a scanner-created resource is born-owned (no untagged
    window) — the provenance the cleanup guard and the IAM tag-condition rely on."""
    return {"ResourceType": resource_type,
            "Tags": [{"Key": OWNER_TAG, "Value": scan_id},
                     {"Key": "cnapp:created", "Value": "sidescan"}]}


def _poll_snapshot_completed(ec2, snapshot_id: str, *, sleeper: Callable = time.sleep,
                             timeout_s: float = 900, interval_s: float = 5.0) -> str:
    """Poll describe_snapshots until 'completed' (no boto3 waiter — unmockable).
    Raises SideScanUnavailable on 'error' or timeout. ``sleeper`` injected -> deterministic."""
    waited = 0.0
    while waited <= timeout_s:
        resp = _call("ec2:DescribeSnapshots", ec2.describe_snapshots, SnapshotIds=[snapshot_id])
        snaps = resp.get("Snapshots", [])
        state = snaps[0].get("State") if snaps else "pending"
        if state == "completed":
            return "completed"
        if state == "error":
            why = (snaps[0].get("StateMessage") or "").strip() if snaps else ""
            raise SideScanUnavailable(f"snapshot {snapshot_id} entered error state"
                                      + (f": {why}" if why else ""))
        sleeper(interval_s)
        waited += interval_s
    raise SideScanUnavailable(f"snapshot {snapshot_id} did not complete within {timeout_s}s")


def _do_cleanup_step(ec2, ebs, action: str, kw: dict) -> None:
    if action == "detach_volume":
        ec2.detach_volume(VolumeId=kw["VolumeId"], Force=True)
    elif action == "delete_volume":
        ec2.delete_volume(VolumeId=kw["VolumeId"])
    elif action == "unshare_snapshot":
        ec2.modify_snapshot_attribute(SnapshotId=kw["SnapshotId"],
                                      Attribute="createVolumePermission",
                                      OperationType="remove", UserIds=[kw["Account"]])
    elif action == "delete_snapshot":
        ec2.delete_snapshot(SnapshotId=kw["SnapshotId"])


#: ``describe_tags`` answers this for a snapshot that no longer exists: already gone is
#: the outcome cleanup wants, so it counts as done rather than as "not ours".
GONE = object()


def cleanup_step(ec2, ebs, action: str, kw: dict, scan_id: str,
                 describe_tags: Optional[Callable] = None) -> str:
    """One teardown step: 'ok', 'failed' or 'skipped' (not provably ours, so untouched)."""
    if action == "delete_snapshot" and describe_tags is not None:
        try:
            tags = describe_tags(kw.get("SnapshotId"))
        except Exception:
            tags = {}
        if tags is GONE:
            return "ok"
        if not is_owned(tags or {}, scan_id):
            return "skipped"
    try:
        _do_cleanup_step(ec2, ebs, action, kw)
        return "ok"
    except Exception as e:
        return "ok" if _aws_error(e)[0] in _GONE_CODES else "failed"


def run_cleanup(ec2, ebs, art: ScanArtifacts, *, describe_tags: Optional[Callable] = None) -> CleanupReport:
    """Tear down every scanner-created resource (dependents-first). Best-effort:
    one failure never aborts the rest. Before deleting a snapshot, re-check
    is_owned via ``describe_tags`` (defense-in-depth over the IAM tag-condition) —
    NEVER delete a resource we did not create."""
    attempted = succeeded = failed = skipped = 0
    for action, kw in cleanup_plan(art):
        outcome = cleanup_step(ec2, ebs, action, kw, art.scan_id, describe_tags)
        if outcome == "skipped":
            skipped += 1
            continue
        attempted += 1
        succeeded += outcome == "ok"
        failed += outcome == "failed"
    return CleanupReport(attempted, succeeded, failed, skipped, failed == 0)


def run_snapshot_sidescan(ec2, ebs, instance_id: str, *, scan_id: str, region: str = "",
                          sidescan_fn: Callable, extractor_factory: Callable,
                          describe_instances_fn: Optional[Callable] = None,
                          max_blocks: Optional[int] = None, copy_kms_key_id: Optional[str] = None,
                          share_with: Optional[List[str]] = None, sleeper: Callable = time.sleep,
                          poll_timeout_s: float = 900, verify: bool = True,
                          describe_tags: Optional[Callable] = None) -> SnapshotSideScanResult:
    """Live agentless side-scan of one instance's root volume: snapshot -> (copy/
    re-encrypt) -> fetch blocks -> reassemble -> extract -> scan, with GUARANTEED
    provenance-guarded cleanup even on error. The only live seams are the injected
    ec2/ebs clients and ``extractor_factory`` (the real fs parse); everything else
    is pure and mock-tested. A capped (truncated) read is flagged INCOMPLETE so it
    is NEVER mistaken for a clean bill of health."""
    notes: List[str] = []
    art = ScanArtifacts(scan_id=scan_id)
    result = None
    error = None
    try:
        di = (describe_instances_fn or ec2.describe_instances)(InstanceIds=[instance_id])
        vol_ids = pick_target_volumes(di, instance_id)
        if not vol_ids:
            notes.append("no EBS volume found on the instance")
        else:
            snap = ec2.create_snapshot(VolumeId=vol_ids[0],
                                       TagSpecifications=[_owner_tagspec(scan_id)])
            art.created_snapshot_id = snap["SnapshotId"]
            _poll_snapshot_completed(ec2, art.created_snapshot_id, sleeper=sleeper,
                                     timeout_s=poll_timeout_s)
            read_snap = art.created_snapshot_id
            if copy_kms_key_id:                      # cross-account: re-encrypt under audit CMK
                cp = ec2.copy_snapshot(SourceSnapshotId=art.created_snapshot_id,
                                       SourceRegion=region, Encrypted=True,
                                       KmsKeyId=copy_kms_key_id,
                                       TagSpecifications=[_owner_tagspec(scan_id)])
                art.copied_snapshot_id = cp["SnapshotId"]
                _poll_snapshot_completed(ec2, art.copied_snapshot_id, sleeper=sleeper,
                                         timeout_s=poll_timeout_s)
                read_snap = art.copied_snapshot_id
            for acct in (share_with or []):
                ec2.modify_snapshot_attribute(SnapshotId=read_snap,
                                              Attribute="createVolumePermission",
                                              OperationType="add", UserIds=[acct])
                art.shared_with.append(acct)
            # fetch blocks AFTER the copy — tokens invalidate on any List call
            plan = build_full_plan(ebs, read_snap, max_blocks=max_blocks)
            img = SparseImage(plan.volume_size_gib or 1, plan.block_size)
            apply_plan(ebs, plan, img, verify=verify)
            if plan.capped:
                notes.append("image truncated (max_blocks cap) — inventory INCOMPLETE, "
                             "not a clean bill of health")
            with extractor_factory(img) as ext:
                result = sidescan_fn(ext)
    except SideScanUnavailable as e:
        error = str(e)
        notes.append(f"side-scan unavailable: {e}")
    except Exception as e:
        error = str(e)
        notes.append(f"side-scan failed: {e}")
    finally:
        cleanup = run_cleanup(ec2, ebs, art, describe_tags=describe_tags)
    return SnapshotSideScanResult(instance_id=instance_id, sidescan=result, artifacts=art,
                                  cleanup=cleanup, notes=notes, error=error)


# ── the live path: one instance's root volume, read on demand ───────────────
SNAPSHOT_MODES = ("existing", "create")
#: Blocks held in memory at once (256 x 512 KiB = 128 MiB). The image is never assembled
#: whole: a block is fetched when the filesystem reader first asks for it.
DEFAULT_CACHE_BLOCKS = 256
#: GetSnapshotBlock calls per volume (16384 x 512 KiB = 8 GiB). Past it the read stops and
#: the host is reported PARTIAL; it bounds the transfer, the time and the cost per host.
DEFAULT_MAX_FETCHES = 16384
#: Block tokens listed per ListSnapshotBlocks call (the API allows 100..10000), and how many
#: such windows are kept. Tokens are never held for the whole volume.
LIST_WINDOW = 1000
DEFAULT_TOKEN_WINDOWS = 64
SNAPSHOT_TIMEOUT_S = 1800.0
SNAPSHOT_POLL_S = 15.0
_DESCRIBE_PAGES = 1000              # DescribeSnapshots pages before giving up, stated


def _sleep(seconds: float) -> None:
    time.sleep(seconds)             # resolved per call: a patched time.sleep is honoured


class LazySnapshotImage(SparseImage):
    """A completed EBS snapshot read through the EBS direct APIs only as far as the
    filesystem reader asks, with at most ``cache_blocks`` blocks and ``token_windows`` pages
    of block tokens in memory. It reads like a :class:`SparseImage` (unwritten blocks are
    zeros), so ``aws_sidescan_fs.DissectExtractor`` takes it unchanged.

    The first failure POISONS it: every later read raises the same error at once, and
    :attr:`failure` keeps it, so whoever opened the image can report the read as stopped
    even when a reader above it caught the exception and carried on."""

    def __init__(self, ebs, snapshot_id: str, *, cache_blocks: int = DEFAULT_CACHE_BLOCKS,
                 max_fetches: int = DEFAULT_MAX_FETCHES, window: int = LIST_WINDOW,
                 token_windows: int = DEFAULT_TOKEN_WINDOWS, verify: bool = True):
        super().__init__(0, BLOCK_SIZE)
        self._ebs = ebs
        self.snapshot_id = snapshot_id
        self.cache_blocks = max(1, int(cache_blocks))
        self.max_fetches = max(1, int(max_fetches))
        self._window = max(100, min(10000, int(window)))
        self._token_windows = max(1, int(token_windows))
        self.verify = verify
        self._cache: "OrderedDict[int, bytes]" = OrderedDict()
        self._windows: "OrderedDict[int, Tuple[int, Dict[int, Optional[str]]]]" = OrderedDict()
        self.volume_size_gib = 0
        self.nblocks = 0
        self.fetches = 0
        self.lists = 0
        self.failure: Optional[SideScanUnavailable] = None
        self._opened = False

    # ── opening: size the volume and prove the snapshot can be read ─────────
    def open(self) -> "LazySnapshotImage":
        """List the first window (it carries the volume's size) and fetch the first written
        block. A refused ListSnapshotBlocks, GetSnapshotBlock or KMS key surfaces HERE, as a
        :class:`SideScanDenied`, before any filesystem is parsed."""
        toks, _end = self._list(0)
        self._opened = True
        if not toks:
            raise self._poison(SideScanUnavailable(
                f"snapshot {self.snapshot_id} holds no written blocks — there is nothing on "
                "it to read"))
        self._block(min(toks))
        return self

    def _poison(self, exc: SideScanUnavailable) -> SideScanUnavailable:
        if self.failure is None:
            self.failure = exc
        return self.failure

    # ── block tokens, a window at a time ─────────────────────────────────────
    def _list(self, start: int) -> Tuple[Dict[int, Optional[str]], int]:
        resp = _call("ebs:ListSnapshotBlocks", self._ebs.list_snapshot_blocks,
                     SnapshotId=self.snapshot_id, StartingBlockIndex=start,
                     MaxResults=self._window)
        self.lists += 1
        if not self._opened and self.nblocks == 0:
            gib, bsize = resp.get("VolumeSize"), resp.get("BlockSize")
            if not isinstance(gib, int) or gib <= 0 or gib > 65536:
                raise SideScanUnavailable(f"ListSnapshotBlocks reported volume size {gib!r} GiB")
            if bsize != BLOCK_SIZE:
                raise SideScanUnavailable(f"ListSnapshotBlocks reported a {bsize!r}-byte block, "
                                          f"not the API's {BLOCK_SIZE}")
            self.volume_size_gib = gib
            self.volume_size = gib * (1 << 30)
            self.nblocks = self.volume_size // self.block_size
        toks: Dict[int, Optional[str]] = {}
        for b in resp.get("Blocks") or []:
            if not isinstance(b, dict):
                raise SideScanUnavailable("ListSnapshotBlocks returned a block that is not a "
                                          "record")
            i = b.get("BlockIndex")
            if not isinstance(i, int) or i < start or i >= self.nblocks:
                raise SideScanUnavailable(f"ListSnapshotBlocks returned block index {i!r}, "
                                          f"outside {start}..{self.nblocks - 1}")
            toks[i] = b.get("BlockToken")
        if resp.get("NextToken"):
            if not toks:
                raise SideScanUnavailable("ListSnapshotBlocks returned an empty page that "
                                          "says more follow")
            end = max(toks) + 1                  # this page covers start..its last index
        else:
            end = self.nblocks                   # the rest of the volume is listed
        for st in [st for st, (en, _t) in self._windows.items() if st >= start and en <= end]:
            del self._windows[st]                # superseded by the fresher listing
        self._windows[start] = (end, toks)
        while len(self._windows) > self._token_windows:
            self._windows.popitem(last=False)
        return toks, end

    def _token(self, idx: int) -> Tuple[bool, Optional[str]]:
        """(written?, token) for block ``idx``."""
        for st, (en, toks) in self._windows.items():
            if st <= idx < en:
                self._windows.move_to_end(st)
                return (idx in toks), toks.get(idx)
        toks, _end = self._list(idx)
        return (idx in toks), toks.get(idx)

    def _relist(self, idx: int) -> Optional[str]:
        for st in [st for st, (en, _t) in self._windows.items() if st <= idx < en]:
            del self._windows[st]
        written, tok = self._token(idx)
        if not written:
            raise SideScanUnavailable(f"block {idx} vanished from the snapshot's listing")
        return tok

    # ── blocks ──────────────────────────────────────────────────────────────
    def _fetch(self, idx: int, token: Optional[str]) -> bytes:
        for attempt in (1, 2):
            if self.fetches >= self.max_fetches:
                raise SideScanUnavailable(
                    f"the per-volume read budget of {self.max_fetches} blocks "
                    f"({self.max_fetches * self.block_size >> 20} MiB) was spent before the "
                    "scan finished; the rest of the volume was not read")
            self.fetches += 1
            try:
                resp = self._ebs.get_snapshot_block(SnapshotId=self.snapshot_id,
                                                    BlockIndex=idx, BlockToken=token)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as e:
                code, reason = _aws_error(e)
                if attempt == 1 and code == "ValidationException" and \
                        reason == "INVALID_BLOCK_TOKEN":
                    token = self._relist(idx)    # tokens expire; list this window afresh
                    continue
                raise classify("ebs:GetSnapshotBlock", e) from e
            body = resp.get("BlockData")
            try:
                data = body.read() if hasattr(body, "read") else bytes(body or b"")
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as e:               # the stream broke after the answer began
                if attempt == 1:
                    continue
                raise classify("ebs:GetSnapshotBlock", e) from e
            finally:
                close = getattr(body, "close", None)
                if callable(close):
                    close()
            if len(data) > self.block_size:
                raise SideScanUnavailable(f"block {idx} came back as {len(data)} bytes, more "
                                          "than a block")
            if self.verify and not verify_block_checksum(
                    data, resp.get("Checksum", ""), resp.get("ChecksumAlgorithm", CHECKSUM_ALGO)):
                if attempt == 1:
                    continue
                raise SideScanUnavailable(f"block {idx} failed its SHA-256 checksum twice")
            return data
        raise SideScanUnavailable(f"block {idx} could not be read")

    def _block(self, idx: int) -> Optional[bytes]:
        if idx in self._cache:
            self._cache.move_to_end(idx)
            return self._cache[idx]
        try:
            written, token = self._token(idx)
            if not written:
                return None                      # never written: reads as zeros
            data = self._fetch(idx, token)
        except SideScanUnavailable as e:
            raise self._poison(e)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as e:                   # an answer of the wrong shape: never data
            raise self._poison(SideScanUnavailable(
                f"block {idx} could not be read: {type(e).__name__}: {e}"))
        self._cache[idx] = data
        while len(self._cache) > self.cache_blocks:
            self._cache.popitem(last=False)
        return data

    # ── the SparseImage surface ─────────────────────────────────────────────
    def read(self, offset: int, length: int) -> bytes:
        if self.failure is not None:
            raise self.failure
        if offset < 0 or length < 0 or offset + length > self.volume_size:
            raise SideScanUnavailable(f"read of {length} bytes at {offset} is outside the "
                                      f"{self.volume_size}-byte volume")
        out = bytearray()
        pos, end = offset, offset + length
        while pos < end:
            idx, within = divmod(pos, self.block_size)
            take = min(self.block_size - within, end - pos)
            blk = self._block(idx)
            if blk is None:
                out += bytes(take)
            else:
                chunk = blk[within:within + take]
                out += chunk + bytes(take - len(chunk))
            pos += take
        return bytes(out)

    def put(self, index: int, data: bytes) -> None:
        raise SideScanUnavailable("a snapshot read through the EBS direct APIs is read-only")

    def zero(self, index: int) -> None:
        raise SideScanUnavailable("a snapshot read through the EBS direct APIs is read-only")

    def written_indexes(self) -> set:
        return set(self._cache)

    def written_bytes(self) -> int:
        return sum(len(b) for b in self._cache.values())

    def flush_sparse_raw(self, path: str) -> None:
        raise SideScanUnavailable("a lazily read snapshot is never written to disk")

    def release(self) -> None:
        """Drop every cached block and token (the failure, if any, is kept)."""
        self._cache.clear()
        self._windows.clear()


def root_volume(describe_instances_page: dict, instance_id: str):
    """(root EBS volume id or None, the other EBS volume ids, the instance record or None).
    The root is the mapping whose device is the instance's RootDeviceName; an instance-store
    root has none, and is not guessed at from the other volumes."""
    for res in describe_instances_page.get("Reservations", []) or []:
        for inst in res.get("Instances", []) or []:
            if inst.get("InstanceId") != instance_id:
                continue
            root_name = inst.get("RootDeviceName", "")
            root, others = None, []
            for bdm in inst.get("BlockDeviceMappings", []) or []:
                vid = (bdm.get("Ebs") or {}).get("VolumeId")
                if not vid:
                    continue
                if root is None and root_name and bdm.get("DeviceName") == root_name:
                    root = vid
                else:
                    others.append(vid)
            return root, others, inst
    return None, [], None


def _when(v) -> str:
    return v.isoformat() if hasattr(v, "isoformat") else str(v or "an unrecorded time")


class LiveSnapshotScan:
    """One instance's root volume as an ``aws_sidescan_vfs.FsExtractor``, for the scanner's
    SIDESCAN section: ``with LiveSnapshotScan(ec2, ebs, iid, ...) as extractor: ...``.

    ``mode='existing'`` (the default) reads the newest COMPLETED snapshot the account
    already holds of the root volume, and writes nothing. ``mode='create'`` snapshots the
    root volume now, born tagged ``cnapp:sidescan=<run_tag>`` (so there is no untagged
    window), reads it, and deletes it.

    Cleanup runs on every way out: a normal exit, any exception in the body, a failure
    while opening (``__exit__`` never runs when ``__enter__`` raises, so ``__enter__``
    cleans up itself), and an interrupt. A KeyboardInterrupt or SystemExit is never
    swallowed: cleanup finishes every step — a second interrupt during cleanup is held, not
    obeyed, until the steps are done — and then the interrupt is raised again. Only what
    this run recorded creating is deleted, and only after its tags prove it is this run's.
    What could not be deleted is in :attr:`leaked`, for the scanner to report by id.

    Attributes the scanner reads afterwards: :attr:`notes` (which snapshot, taken when;
    volumes not read), :attr:`read_failure` (the read stopped part-way), :attr:`leaked`,
    :attr:`snapshot_id`, :attr:`fetches`."""

    def __init__(self, ec2, ebs, instance_id: str, *, mode: str = "existing",
                 run_tag: str = "", extractor_factory: Optional[Callable] = None,
                 sleeper: Optional[Callable] = None,
                 poll_timeout_s: float = SNAPSHOT_TIMEOUT_S,
                 poll_interval_s: float = SNAPSHOT_POLL_S,
                 cache_blocks: int = DEFAULT_CACHE_BLOCKS,
                 max_fetches: int = DEFAULT_MAX_FETCHES):
        if mode not in SNAPSHOT_MODES:
            raise ValueError(f"snapshot mode must be one of {SNAPSHOT_MODES}, not {mode!r}")
        if mode == "create" and not run_tag:
            raise ValueError("create mode needs this run's provenance tag")
        self._ec2, self._ebs = ec2, ebs
        self.instance_id = instance_id
        self.mode = mode
        self.run_tag = run_tag
        self._factory = extractor_factory
        # None: time.sleep, looked up when the poll runs (not bound here), so a patched
        # clock -- the golden harness's -- governs the snapshot wait too
        self._sleeper = sleeper if sleeper is not None else _sleep
        self._poll_timeout_s = poll_timeout_s
        self._poll_interval_s = poll_interval_s
        self._cache_blocks = cache_blocks
        self._max_fetches = max_fetches
        self.artifacts = ScanArtifacts(scan_id=run_tag)
        self.notes: List[str] = []
        self.volume_id: Optional[str] = None
        self.snapshot_id: Optional[str] = None
        self.image: Optional[LazySnapshotImage] = None
        self.cleanup: Optional[CleanupReport] = None
        self.leaked: List[str] = []
        self._dx = None
        self._torn = False

    @property
    def read_failure(self) -> Optional[SideScanUnavailable]:
        return self.image.failure if self.image is not None else None

    @property
    def fetches(self) -> int:
        return self.image.fetches if self.image is not None else 0

    # ── context manager ─────────────────────────────────────────────────────
    def __enter__(self):
        try:
            return self._open()
        except BaseException:
            self._teardown()
            raise

    def __exit__(self, *exc) -> bool:
        self._teardown()
        return False

    # ── opening ─────────────────────────────────────────────────────────────
    def _open(self):
        di = _call("ec2:DescribeInstances", self._ec2.describe_instances,
                   InstanceIds=[self.instance_id])
        root, others, inst = root_volume(di, self.instance_id)
        if inst is None:
            raise SideScanUnavailable(f"DescribeInstances did not return {self.instance_id}")
        if root is None:
            raise SideScanUnavailable(
                f"no EBS volume is mapped at the root device "
                f"{inst.get('RootDeviceName') or '(none reported)'} (an instance-store root, "
                "or a mapping AWS did not report), so there is no root snapshot to read")
        self.volume_id = root
        if others:
            self.notes.append(f"{len(others)} more EBS volume(s) attached "
                              f"({', '.join(others)}) were NOT read — only the root volume "
                              "is side-scanned, so anything stored only on them is not "
                              "scanned")
        if self.mode == "existing":
            self.snapshot_id = self._newest_snapshot(root)
        else:
            self.snapshot_id = self._create_snapshot(root)
        self.image = LazySnapshotImage(self._ebs, self.snapshot_id,
                                       cache_blocks=self._cache_blocks,
                                       max_fetches=self._max_fetches)
        self.image.open()
        factory = self._factory
        if factory is None:
            from engine import aws_sidescan_fs    # near use: aws_sidescan_fs imports this module
            factory = aws_sidescan_fs.DissectExtractor
        dx = factory(self.image)
        try:
            ext = dx.__enter__()
        except SideScanUnavailable as e:
            failure = self.image.failure
            if failure is not None and failure is not e:
                raise failure from e             # the reader saw the symptom; report the cause
            raise
        self._dx = dx                            # entered, so it is exited at teardown
        return ext

    def _newest_snapshot(self, volume_id: str) -> str:
        snaps: List[dict] = []
        token = None
        for _page in range(_DESCRIBE_PAGES):
            kw = {"OwnerIds": ["self"],
                  "Filters": [{"Name": "volume-id", "Values": [volume_id]},
                              {"Name": "status", "Values": ["completed"]}]}
            if token:
                kw["NextToken"] = token
            resp = _call("ec2:DescribeSnapshots", self._ec2.describe_snapshots, **kw)
            snaps.extend(s for s in resp.get("Snapshots") or []
                         if s.get("State") == "completed" and s.get("VolumeId") == volume_id
                         and s.get("SnapshotId"))
            token = resp.get("NextToken")
            if not token:
                break
        else:
            raise SideScanUnavailable(f"DescribeSnapshots did not finish listing the snapshots "
                                      f"of {volume_id} within {_DESCRIBE_PAGES} pages")
        if not snaps:
            raise SideScanUnavailable(
                f"no completed snapshot of root volume {volume_id} exists, and the side-scan "
                "is in 'existing' mode, which reads only snapshots the account already holds "
                "and never creates one (--side-scan-snapshot-mode create takes one, and needs "
                "the CnappSideScanSnapshotOps grant)")
        # a snapshot with no start time never outranks one with a time (its placeholder
        # text would sort after every ISO date)
        best = max(snaps, key=lambda s: (s.get("StartTime") is not None,
                                         _when(s.get("StartTime")), s["SnapshotId"]))
        self.notes.append(f"read existing snapshot {best['SnapshotId']} of root volume "
                          f"{volume_id}, started {_when(best.get('StartTime'))} — the "
                          "inventory is the disk as it was then, not as it is now")
        return best["SnapshotId"]

    def _create_snapshot(self, volume_id: str) -> str:
        try:
            resp = self._ec2.create_snapshot(
                VolumeId=volume_id,
                Description="MonitorCloud agentless side-scan (deleted when the scan of this "
                            "instance ends)",
                TagSpecifications=[_owner_tagspec(self.run_tag)])
        except (KeyboardInterrupt, SystemExit):
            self._recover_unanswered_create(volume_id)
            raise
        except Exception as e:
            if not _aws_error(e)[0]:             # no answer from AWS: it may exist anyway
                self._recover_unanswered_create(volume_id)
            raise classify("ec2:CreateSnapshot", e) from e
        sid = resp.get("SnapshotId")
        if not sid:
            self._recover_unanswered_create(volume_id)
            raise SideScanUnavailable("CreateSnapshot answered without a snapshot id")
        self.artifacts.created_snapshot_id = sid
        self.notes.append(f"read snapshot {sid} of root volume {volume_id}, created for this "
                          "scan and deleted after it")
        _poll_snapshot_completed(self._ec2, sid, sleeper=self._sleeper,
                                 timeout_s=self._poll_timeout_s,
                                 interval_s=self._poll_interval_s)
        return sid

    def _recover_unanswered_create(self, volume_id: str) -> None:
        """A CreateSnapshot whose answer never arrived may still have created a snapshot.
        Find it by THIS run's tag (a value no earlier run and no customer resource carries)
        so the teardown deletes it too."""
        try:
            resp = self._ec2.describe_snapshots(
                OwnerIds=["self"],
                Filters=[{"Name": f"tag:{OWNER_TAG}", "Values": [self.run_tag]},
                         {"Name": "volume-id", "Values": [volume_id]}])
            for snap in resp.get("Snapshots") or []:
                tags = {t.get("Key"): t.get("Value") for t in snap.get("Tags") or []}
                sid = snap.get("SnapshotId")
                if sid and is_owned(tags, self.run_tag):
                    self.artifacts.recovered_snapshot_ids.append(sid)
        except Exception:                        # noqa: BLE001 — stated, never silent
            self.notes.append(f"CreateSnapshot on {volume_id} got no answer and the follow-up "
                              f"search failed: look for a snapshot tagged "
                              f"{OWNER_TAG}={self.run_tag} and delete it")

    # ── teardown ────────────────────────────────────────────────────────────
    def _tags_of(self, snapshot_id: str):
        try:
            resp = self._ec2.describe_snapshots(SnapshotIds=[snapshot_id])
        except Exception as e:
            if _aws_error(e)[0] in _GONE_CODES:
                return GONE
            raise
        snaps = resp.get("Snapshots") or []
        if not snaps:
            return GONE
        return {t.get("Key"): t.get("Value") for t in snaps[0].get("Tags") or []}

    def _teardown(self) -> None:
        if self._torn:
            return
        self._torn = True
        held: Optional[BaseException] = None
        if self._dx is not None:
            try:
                self._dx.__exit__(None, None, None)
            except (KeyboardInterrupt, SystemExit) as e:
                held = e
            except Exception:                    # noqa: BLE001 — the reader holds no resource
                pass
        if self.image is not None:
            self.image.release()
        steps = cleanup_plan(self.artifacts)
        attempted = succeeded = failed = skipped = 0
        for action, kw in steps:
            outcome = "failed"
            for _try in range(2):                # an interrupt mid-step: finish, then retry once
                try:
                    outcome = cleanup_step(self._ec2, self._ebs, action, kw,
                                           self.artifacts.scan_id, self._tags_of)
                    break
                except (KeyboardInterrupt, SystemExit) as e:
                    held = held or e
            if outcome == "skipped":
                skipped += 1
            else:
                attempted += 1
                succeeded += outcome == "ok"
                failed += outcome == "failed"
            if outcome != "ok" and action == "delete_snapshot":
                self.leaked.append(kw["SnapshotId"])
        if steps:
            self.cleanup = CleanupReport(attempted, succeeded, failed, skipped, failed == 0)
        if held is not None:
            raise held


#: A snapshot another side-scan is still using is not a leftover. One instance's lifecycle
#: is bounded by the snapshot wait plus the read, so a scanner-tagged snapshot younger than
#: this may belong to a scan running right now (the hub and a CLI run, say) and is not
#: reported; an older one is.
LEFTOVER_MIN_AGE_S = 6 * 3600


def leftover_snapshots(ec2, run_tag: str, *, now=None,
                       min_age_s: float = LEFTOVER_MIN_AGE_S) -> List[Tuple[str, str]]:
    """``[(snapshot id, its cnapp:sidescan tag)]`` for every snapshot the account holds that
    an EARLIER side-scan created and did not delete (a process killed outright cannot clean
    up after itself). Read-only: they are reported, never deleted, because this run did not
    create them. With ``now``, one started less than ``min_age_s`` ago is left out (it may be
    another scan's, in flight); one with no start time is kept (stated rather than hidden)."""
    out: List[Tuple[str, str]] = []
    token = None
    for _page in range(_DESCRIBE_PAGES):
        kw = {"OwnerIds": ["self"], "Filters": [{"Name": "tag-key", "Values": [OWNER_TAG]}]}
        if token:
            kw["NextToken"] = token
        resp = _call("ec2:DescribeSnapshots", ec2.describe_snapshots, **kw)
        for snap in resp.get("Snapshots") or []:
            tags = {t.get("Key"): t.get("Value") for t in snap.get("Tags") or []}
            sid = snap.get("SnapshotId")
            if not (sid and OWNER_TAG in tags and tags[OWNER_TAG] != run_tag):
                continue
            started = snap.get("StartTime")
            if now is not None and getattr(started, "tzinfo", None) is not None:
                try:
                    if (now - started).total_seconds() < min_age_s:
                        continue
                except TypeError:                # naive vs aware: keep it, stated
                    pass
            out.append((sid, str(tags[OWNER_TAG])))
        token = resp.get("NextToken")
        if not token:
            break
    return sorted(out)
