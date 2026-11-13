"""The agentless side-scan, live: the scanner's SIDESCAN section through the EBS direct
APIs, end to end, against a scripted account.

Before this slice the section's default opener raised "integration-only" for every
instance, so ``--side-scan`` could not produce a result in a real scan. These tests run the
REAL scanner (``AWSLiveScanner.run``) over ``tests/_fake_aws.FakeSession`` — clients built
from botocore's own service models, unknown operations raise — with an account scripted
here: an internet-exposed instance whose root volume holds one of P2.1's golden images
(``tests/fixtures/sidescan_fs/amzn-gpt``), served block by block as the EBS direct APIs
serve a snapshot, SHA-256 checksums and all.

What they hold the product to:

* **Findings arrive.** CWPP-01 (a CVE), CWPP-03 (a secret on disk) and CWPP-07 (malware)
  for the instance, with HAS_VULN edges, in both snapshot modes.
* **Writes are opt-in and owned.** The default ``existing`` mode makes no write at all. In
  ``create`` mode the only writes are one CreateSnapshot (born tagged with this run's tag)
  and one DeleteSnapshot of that same snapshot; a customer's snapshot, and one an earlier
  run left behind, are never touched.
* **A refusal is a stated gap.** A denied CreateSnapshot, ListSnapshotBlocks or
  GetSnapshotBlock, or a KMS key that will not decrypt, is a NOT EVALUATED row naming the
  action plus a coverage-ledger entry — never a clean host.
* **Cleanup survives every exit.** An exception mid-read, an interrupt mid-read, an
  interrupt while waiting for the snapshot, a second interrupt during cleanup, an answer
  that never arrived. What cannot be deleted is reported by id.
* **Memory is bounded.** The image is never assembled: blocks are fetched on demand into a
  bounded cache, tokens a window at a time, under a per-volume fetch budget.
* **The IAM we ship matches the calls we make**, both CFN and Terraform.
"""
import ast
import base64
import contextlib
import copy
import hashlib
import io
import lzma
import os
import re
import sys
from datetime import datetime, timezone

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from botocore.exceptions import ClientError, EndpointConnectionError   # noqa: E402

import test_sidescan_fs_golden as G                                      # noqa: E402
from _fake_aws import FakeSession                                         # noqa: E402
from _golden_estate import ACCT, ESTATES                                  # noqa: E402
from test_aws_golden_parity import frozen_clock                          # noqa: E402
from engine import aws_live_scanner as A                                  # noqa: E402
from engine import aws_sidescan as ss                                     # noqa: E402
from engine import aws_sidescan_ebs as eb                                 # noqa: E402

BS = eb.BLOCK_SIZE
RUN = f"{ACCT}-testrun0001"
IID = "i-1"
CVE = "CVE-2026-0001"
MUTATING_OPS = re.compile(r"^(Create|Delete|Copy|Modify|Put|Start|Complete|Attach|Detach)")


def _blocks(raw):
    return {i // BS: raw[i:i + BS] for i in range(0, len(raw), BS)
            if raw[i:i + BS].count(0) != len(raw[i:i + BS])}


def _err(code, op, reason=None):
    resp = {"Error": {"Code": code, "Message": "scripted"}}
    if reason:
        resp["Reason"] = reason
    return ClientError(resp, op)


def _chk(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


class Body:
    def __init__(self, data):
        self.data = data

    def read(self):
        return self.data

    def close(self):
        pass


def _dt(y, m, d):
    return datetime(y, m, d, tzinfo=timezone.utc)


AL2_IMAGE = os.path.join(HERE, "fixtures", "rpmdb_bdb", "amzn2-ext4.img.xz")


class Account:
    """One exposed instance (the golden ``exposed`` estate's i-1) with a root volume and a
    data volume, its snapshots, and the EBS direct APIs over them. ``hooks[op]`` runs before
    an operation answers and may raise; ``calls`` records every write."""

    def __init__(self, root_raw=None, *, root_device="/dev/xvda", tags=None):
        raw = root_raw if root_raw is not None else G.raw_image("amzn-gpt")
        self.volumes = {"vol-root": _blocks(raw), "vol-data": {}}
        self.root_device = root_device
        self.tags = tags if tags is not None else [{"Key": "Name", "Value": "web"},
                                                  {"Key": "scan", "Value": "yes"}]
        self.snaps = {}
        self.created, self.deleted = [], []
        self.hooks = {}
        self.gets = 0
        self.lists = 0
        self.polls_pending = 1          # a created snapshot answers 'pending' this many times
        self._n = 0
        self.gen = 0                    # block-token generation (bump to expire tokens)
        self.page_cap = 10000           # AWS may answer a page shorter than MaxResults

    # ── fixtures ────────────────────────────────────────────────────────────
    def add_snapshot(self, sid, volume="vol-root", *, raw=None, start=_dt(2025, 12, 1),
                     state="completed", tags=()):
        blocks = _blocks(raw) if raw is not None else dict(self.volumes[volume])
        self.snaps[sid] = {"SnapshotId": sid, "VolumeId": volume, "State": state,
                           "StartTime": start, "VolumeSize": 1, "OwnerId": ACCT,
                           "Encrypted": False, "Tags": [dict(t) for t in tags],
                           "_blocks": blocks, "_pending": 0}

    def public(self, snap):
        return {k: copy.deepcopy(v) for k, v in snap.items() if not k.startswith("_")}

    def _hook(self, op, kw):
        h = self.hooks.get(op)
        if h is not None:
            h(**kw)

    # ── EC2 ─────────────────────────────────────────────────────────────────
    def instance(self):
        inst = copy.deepcopy(ESTATES["exposed"][("ec2", "DescribeInstances")]
                             ["Reservations"][0]["Instances"][0])
        inst.update({"RootDeviceName": "/dev/xvda", "RootDeviceType": "ebs",
                     "Tags": copy.deepcopy(self.tags),
                     "BlockDeviceMappings": [
                         {"DeviceName": self.root_device, "Ebs": {"VolumeId": "vol-root"}},
                         {"DeviceName": "/dev/xvdf", "Ebs": {"VolumeId": "vol-data"}}]})
        return inst

    def describe_instances(self, region=None, InstanceIds=None, Filters=None, **kw):
        self._hook("DescribeInstances", dict(InstanceIds=InstanceIds, Filters=Filters))
        inst = self.instance()
        tagmap = {t["Key"]: t["Value"] for t in inst["Tags"]}
        ok = True
        for f in Filters or []:
            if f["Name"].startswith("tag:"):
                ok &= tagmap.get(f["Name"][4:]) in f["Values"]
            elif f["Name"] == "tag-key":
                ok &= any(k in tagmap for k in f["Values"])
        if InstanceIds is not None and inst["InstanceId"] not in InstanceIds:
            ok = False
        return {"Reservations": [{"Instances": [inst]}] if ok else []}

    def describe_snapshots(self, region=None, SnapshotIds=None, OwnerIds=None, Filters=None,
                           NextToken=None, MaxResults=None, **kw):
        self._hook("DescribeSnapshots", dict(SnapshotIds=SnapshotIds, Filters=Filters))
        if SnapshotIds:
            out = []
            for sid in SnapshotIds:
                snap = self.snaps.get(sid)
                if snap is None:
                    raise _err("InvalidSnapshot.NotFound", "DescribeSnapshots")
                if snap["State"] == "pending":
                    if snap["_pending"] >= self.polls_pending:
                        snap["State"] = "completed"
                    snap["_pending"] += 1
                out.append(self.public(snap))
            return {"Snapshots": out}
        out = []
        for snap in self.snaps.values():
            tags = {t["Key"]: t["Value"] for t in snap["Tags"]}
            ok = True
            for f in Filters or []:
                n, vals = f["Name"], f["Values"]
                if n == "volume-id":
                    ok &= snap["VolumeId"] in vals
                elif n == "status":
                    ok &= snap["State"] in vals
                elif n.startswith("tag:"):
                    ok &= tags.get(n[4:]) in vals
                elif n == "tag-key":
                    ok &= any(k in tags for k in vals)
            if ok:
                out.append(self.public(snap))
        return {"Snapshots": out}

    def create_snapshot(self, region=None, VolumeId=None, Description=None,
                        TagSpecifications=None, **kw):
        self._hook("CreateSnapshotBefore", dict(VolumeId=VolumeId))
        self._n += 1
        sid = f"snap-new{self._n}"
        tags = [dict(t) for spec in TagSpecifications or []
                if spec.get("ResourceType") == "snapshot" for t in spec.get("Tags", [])]
        self.created.append(sid)
        self.snaps[sid] = {"SnapshotId": sid, "VolumeId": VolumeId, "State": "pending",
                           "StartTime": _dt(2026, 1, 15), "VolumeSize": 1, "OwnerId": ACCT,
                           "Encrypted": False, "Tags": tags,
                           "_blocks": dict(self.volumes[VolumeId]), "_pending": 0}
        self._hook("CreateSnapshot", dict(VolumeId=VolumeId, sid=sid))
        return {"SnapshotId": sid, "VolumeId": VolumeId, "State": "pending", "Tags": tags}

    def delete_snapshot(self, region=None, SnapshotId=None, **kw):
        self._hook("DeleteSnapshot", dict(SnapshotId=SnapshotId))
        if SnapshotId not in self.snaps:
            raise _err("InvalidSnapshot.NotFound", "DeleteSnapshot")
        del self.snaps[SnapshotId]
        self.deleted.append(SnapshotId)
        return {}

    # ── EBS direct APIs ─────────────────────────────────────────────────────
    def list_snapshot_blocks(self, region=None, SnapshotId=None, StartingBlockIndex=0,
                             MaxResults=10000, NextToken=None, **kw):
        self.lists += 1
        self._hook("ListSnapshotBlocks", dict(SnapshotId=SnapshotId,
                                              StartingBlockIndex=StartingBlockIndex))
        snap = self.snaps.get(SnapshotId)
        if snap is None:
            raise _err("ResourceNotFoundException", "ListSnapshotBlocks")
        if snap["State"] != "completed":
            raise _err("ValidationException", "ListSnapshotBlocks", "INVALID_SNAPSHOT_ID")
        idxs = sorted(i for i in snap["_blocks"] if i >= (StartingBlockIndex or 0))
        pos = int(NextToken) if NextToken else 0
        size = min(MaxResults, self.page_cap)
        page = idxs[pos:pos + size]
        resp = {"Blocks": [{"BlockIndex": i, "BlockToken": f"tok:{SnapshotId}:{i}:{self.gen}"}
                           for i in page],
                "VolumeSize": snap["VolumeSize"], "BlockSize": BS,
                "ExpiryTime": _dt(2026, 1, 16)}
        if pos + size < len(idxs):
            resp["NextToken"] = str(pos + size)
        return resp

    def get_snapshot_block(self, region=None, SnapshotId=None, BlockIndex=None,
                           BlockToken=None, **kw):
        self.gets += 1
        self._hook("GetSnapshotBlock", dict(SnapshotId=SnapshotId, BlockIndex=BlockIndex,
                                            BlockToken=BlockToken))
        if BlockToken != f"tok:{SnapshotId}:{BlockIndex}:{self.gen}":
            raise _err("ValidationException", "GetSnapshotBlock", "INVALID_BLOCK_TOKEN")
        data = self.snaps[SnapshotId]["_blocks"][BlockIndex]
        return {"BlockData": Body(data), "DataLength": len(data), "Checksum": _chk(data),
                "ChecksumAlgorithm": "SHA256"}

    def estate(self):
        est = dict(ESTATES["exposed"])
        est.update({
            ("ec2", "DescribeInstances"): self.describe_instances,
            ("ec2", "DescribeSnapshots"): self.describe_snapshots,
            ("ec2", "CreateSnapshot"): self.create_snapshot,
            ("ec2", "DeleteSnapshot"): self.delete_snapshot,
            ("ebs", "ListSnapshotBlocks"): self.list_snapshot_blocks,
            ("ebs", "GetSnapshotBlock"): self.get_snapshot_block,
        })
        return est


def _osv():
    return {"id": CVE, "aliases": [CVE],
            "affected": [{"package": {"ecosystem": "Amazon Linux:2023", "name": "openssl-libs"},
                          "ranges": [{"type": "ECOSYSTEM",
                                      "events": [{"introduced": "0"},
                                                 {"fixed": "1:3.0.8-1.amzn2023.0.13"}]}],
                          "database_specific": {"severity": "HIGH"}}],
            "severity": [{"type": "CVSS_V3", "score": "7.5"}]}


FEED = ss.OSVFeed.from_records([_osv()])


def scan(acct, *, mode="create", targets="exposed", tags=None, feed=True, run=True):
    """Run the real scanner over the scripted account. Returns (scanner, session)."""
    sess = FakeSession(acct.estate())
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        s = A.AWSLiveScanner(region="us-east-1", session=sess,
                             sections=["EXPOSURE", "SIDESCAN"])
        s.side_scan = True
        s.side_scan_snapshot_mode = mode
        s.side_scan_targets = targets
        s.side_scan_tags = list(tags or [])
        s._sidescan_run = RUN
        if feed:
            s._load_vuln_db = lambda: (FEED, {}, set(), set())
        if run:
            s.run()
    return s, sess


def rows(s, check=None, status=None, resource=None):
    return [r for r in s.results
            if (check is None or r.check_id == check)
            and (status is None or r.status == status)
            and (resource is None or r.resource == resource)]


def writes(sess):
    return [(svc, op) for svc, _reg, op in sess.calls if MUTATING_OPS.match(op)]


def stated_gap(s, needle):
    """The instance was reported NOT EVALUATED with ``needle`` in the reason, and no
    finding (and certainly no PASS) was produced for it."""
    gaps = [r for r in rows(s, "CWPP-04", "INFO", IID) if "NOT EVALUATED" in r.message]
    assert gaps and any(needle in r.message for r in gaps), [r.message for r in rows(s)]
    assert not [r for r in rows(s, resource=IID)
                if r.check_id in ("CWPP-01", "CWPP-02", "CWPP-03", "CWPP-07")]
    assert not [r for r in rows(s) if r.check_id.startswith("CWPP") and r.status == "PASS"]


def ledger_names(s, action):
    cov = s._coverage.to_dict()
    assert action in cov["missing_actions"], cov
    for cid in ("CWPP-01", "CWPP-03", "CWPP-07"):
        assert action in cov["not_evaluated"][cid] and IID in cov["not_evaluated"][cid]
    assert cov["complete"] is False


# ═════════════════════════════════════════════════════════════════════════════
# 1. The default path does nothing new
# ═════════════════════════════════════════════════════════════════════════════
def test_without_side_scan_no_snapshot_or_ebs_call_is_made():
    acct = Account()
    s, sess = scan(acct, run=False)
    s.side_scan = False
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        s.run()
    assert not [c for c in sess.calls if c[0] == "ebs"]
    assert ("ec2", "DescribeSnapshots") not in {(c[0], c[2]) for c in sess.calls}
    assert writes(sess) == []
    assert s._side_scan_report is None


def test_the_default_snapshot_mode_is_existing_everywhere():
    assert A.AWSLiveScanner(region="us-east-1").side_scan_snapshot_mode == "existing"
    assert eb.LiveSnapshotScan(None, None, IID).mode == "existing"
    src = open(os.path.join(ROOT, "engine", "aws_live_scanner.py"), encoding="utf-8").read()
    assert re.search(r'"--side-scan-snapshot-mode", dest="side_scan_snapshot_mode", '
                     r'default="existing"', src)


def test_the_snapshot_wait_honours_a_patched_clock(monkeypatch):
    """The default sleeper resolves time.sleep when the poll runs, so the suite's frozen
    clock (and any operator-side patch) governs the wait; the scanner passes no sleep of
    its own (test_credential_report_timing forbids an unparameterised one)."""
    import time as _time
    slept = []
    monkeypatch.setattr(_time, "sleep", slept.append)
    eb.LiveSnapshotScan(None, None, IID)._sleeper(eb.SNAPSHOT_POLL_S)
    assert slept == [eb.SNAPSHOT_POLL_S]


# ═════════════════════════════════════════════════════════════════════════════
# 2. End to end, both modes
# ═════════════════════════════════════════════════════════════════════════════
def test_create_mode_end_to_end_findings_and_exactly_its_own_snapshot_deleted():
    acct = Account()
    acct.add_snapshot("snap-customer", start=_dt(2025, 11, 1))           # the customer's
    acct.add_snapshot("snap-earlier", start=_dt(2025, 10, 1),            # an earlier run's
                      tags=[{"Key": eb.OWNER_TAG, "Value": f"{ACCT}-oldrun"}])
    s, sess = scan(acct, mode="create")

    # findings for the instance: a CVE, a secret on disk, malware on disk
    assert rows(s, "CWPP-01", "FAIL", IID) and CVE in rows(s, "CWPP-01", "FAIL", IID)[0].message
    assert rows(s, "CWPP-03", "FAIL", IID)
    assert rows(s, "CWPP-07", "FAIL", IID)
    assert len(list(s.graph.edges("HAS_VULN"))) == 1
    rep = s._side_scan_report
    assert rep["snapshot_mode"] == "create" and rep["targets_scanned"] == 1
    inst = rep["per_instance"][0]
    assert inst["complete"] is True and inst["snapshot_id"] == "snap-new1"
    assert inst["blocks_fetched"] > 0

    # the only writes: one create, one delete, of the same snapshot
    assert writes(sess) == [("ec2", "CreateSnapshot"), ("ec2", "DeleteSnapshot")]
    assert acct.created == ["snap-new1"] and acct.deleted == ["snap-new1"]
    assert set(acct.snaps) == {"snap-customer", "snap-earlier"}       # never touched
    # the earlier run's leftover is REPORTED, by id, and left alone
    warn = rows(s, "CWPP-04", "WARN", "snap-earlier")
    assert warn and "delete-snapshot --snapshot-id snap-earlier" in warn[0].message
    assert not rows(s, "CWPP-04", "WARN", "snap-new1")                 # nothing leaked
    # only the root volume is read, and it says so
    assert any("vol-data" in r.message and "NOT read" in r.message
               for r in rows(s, "CWPP-04", "INFO", IID))


def test_create_mode_snapshot_is_born_tagged_with_this_runs_tag():
    acct = Account()
    seen = {}
    acct.hooks["CreateSnapshot"] = lambda VolumeId, sid: seen.update(
        tags={t["Key"]: t["Value"] for t in acct.snaps[sid]["Tags"]}, vol=VolumeId)
    scan(acct, mode="create")
    assert seen["vol"] == "vol-root"
    assert seen["tags"][eb.OWNER_TAG] == RUN


def test_existing_mode_reads_the_newest_completed_root_snapshot_and_writes_nothing():
    acct = Account()
    acct.add_snapshot("snap-older", raw=G.raw_image("debian-ext4"), start=_dt(2025, 1, 1))
    acct.add_snapshot("snap-newest", start=_dt(2025, 12, 1))
    acct.add_snapshot("snap-pending", start=_dt(2026, 1, 1), state="pending")
    acct.add_snapshot("snap-of-data", volume="vol-data", start=_dt(2026, 1, 2))
    s, sess = scan(acct, mode="existing")
    assert writes(sess) == []                                   # not one write
    assert acct.created == [] and acct.deleted == []
    inst = s._side_scan_report["per_instance"][0]
    assert inst["snapshot_id"] == "snap-newest" and inst["os"] == "Amazon Linux:2023"
    assert rows(s, "CWPP-01", "FAIL", IID) and rows(s, "CWPP-03", "FAIL", IID)
    assert any("snap-newest" in r.message and "as it was then" in r.message
               for r in rows(s, "CWPP-04", "INFO", IID))


def test_existing_mode_with_no_snapshot_is_not_evaluated_and_never_creates_one():
    acct = Account()
    s, sess = scan(acct, mode="existing")
    stated_gap(s, "no completed snapshot of root volume vol-root")
    assert writes(sess) == [] and acct.created == []


def test_the_amazon_linux_2_volume_is_inventoried_through_the_live_scanner():
    with lzma.open(AL2_IMAGE) as fh:
        acct = Account(fh.read())
    s, _sess = scan(acct, mode="create", feed=False)
    inst = s._side_scan_report["per_instance"][0]
    assert inst["os"] == "Amazon Linux:2" and inst["packages"] == 6
    assert not any("not decodable" in n or "PARTIAL" in n for n in inst["notes"])
    assert acct.deleted == acct.created == ["snap-new1"]
    sbom = s.sidescan_sboms[0]["doc"]
    assert {c["name"] for c in sbom["components"]} >= {"bash", "openssl-libs", "zlib"}


def test_tagged_target_mode_selects_by_ec2_tag_filters():
    acct = Account()
    s, sess = scan(acct, mode="create", targets="tagged", tags=["scan=yes"])
    assert rows(s, "CWPP-03", "FAIL", IID)
    s2, _ = scan(Account(), mode="create", targets="tagged", tags=["scan=no"])
    assert rows(s2, "CWPP-04", "INFO", "sidescan")
    assert not [r for r in rows(s2, resource=IID) if r.check_id.startswith("CWPP")]
    s3, _ = scan(Account(), mode="create", targets="tagged", tags=[])
    assert any("needs at least one" in r.message for r in rows(s3, "CWPP-04", "INFO"))


# ═════════════════════════════════════════════════════════════════════════════
# 3. A refusal is a stated gap, never a clean
# ═════════════════════════════════════════════════════════════════════════════
def test_a_denied_create_snapshot_is_a_stated_gap_and_nothing_is_deleted():
    acct = Account()
    acct.add_snapshot("snap-customer")

    def deny(**kw):
        raise _err("UnauthorizedOperation", "CreateSnapshot")
    acct.hooks["CreateSnapshotBefore"] = deny
    s, sess = scan(acct, mode="create")
    stated_gap(s, "ec2:CreateSnapshot was refused")
    ledger_names(s, "ec2:CreateSnapshot")
    assert acct.deleted == [] and "snap-customer" in acct.snaps
    assert ("ec2", "DeleteSnapshot") not in writes(sess)


@pytest.mark.parametrize("op,code,reason,action", [
    ("ListSnapshotBlocks", "AccessDeniedException", "UNAUTHORIZED_ACCOUNT", "ebs:ListSnapshotBlocks"),
    ("GetSnapshotBlock", "AccessDeniedException", "UNAUTHORIZED_ACCOUNT", "ebs:GetSnapshotBlock"),
    ("GetSnapshotBlock", "AccessDeniedException", "DEPENDENCY_ACCESS_DENIED", "kms:Decrypt"),
])
@pytest.mark.parametrize("mode", ["create", "existing"])
def test_a_denied_block_read_or_kms_key_is_stated_and_the_snapshot_still_deleted(
        op, code, reason, action, mode):
    acct = Account()
    if mode == "existing":
        acct.add_snapshot("snap-customer")

    def deny(**kw):
        raise _err(code, op, reason)
    acct.hooks[op] = deny
    s, sess = scan(acct, mode=mode)
    stated_gap(s, f"{action} was refused")
    ledger_names(s, action)
    if mode == "create":
        assert acct.deleted == acct.created == ["snap-new1"]
    else:
        assert writes(sess) == [] and "snap-customer" in acct.snaps


def test_a_throttled_read_is_stated_not_clean():
    acct = Account()

    def throttle(**kw):
        raise _err("RequestThrottledException", "ListSnapshotBlocks", "ACCOUNT_THROTTLED")
    acct.hooks["ListSnapshotBlocks"] = throttle
    s, _ = scan(acct, mode="create")
    stated_gap(s, "throttled")
    assert acct.deleted == ["snap-new1"]


def _full_read_fetches():
    acct = Account()
    scan(acct, mode="create")
    return acct.gets


def test_a_denial_part_way_through_the_read_is_partial_and_stated():
    total = _full_read_fetches()
    acct = Account()
    calls = {"n": 0}

    def late_deny(**kw):
        calls["n"] += 1
        if calls["n"] >= total - 1:
            raise _err("AccessDeniedException", "GetSnapshotBlock", "UNAUTHORIZED_ACCOUNT")
    acct.hooks["GetSnapshotBlock"] = late_deny
    s, _ = scan(acct, mode="create")
    msgs = [r.message for r in rows(s, "CWPP-04", "INFO", IID)]
    assert any("stopped part-way" in m and "PARTIAL" in m and "ebs:GetSnapshotBlock" in m
               for m in msgs), msgs
    inst = s._side_scan_report["per_instance"][0]
    assert inst["complete"] is False
    ledger_names(s, "ebs:GetSnapshotBlock")
    assert acct.deleted == ["snap-new1"]


def test_an_instance_store_root_is_not_evaluated_and_nothing_is_created():
    acct = Account(root_device="/dev/sdz")              # no EBS mapping at the root device
    s, sess = scan(acct, mode="create")
    stated_gap(s, "no EBS volume is mapped at the root device")
    assert writes(sess) == []


# ═════════════════════════════════════════════════════════════════════════════
# 4. Cleanup survives every exit, and deletes only what this run created
# ═════════════════════════════════════════════════════════════════════════════
def test_an_exception_mid_read_still_deletes_the_snapshot(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("reader exploded")
    monkeypatch.setattr(ss, "sidescan_filesystem", boom)
    acct = Account()
    s, _ = scan(acct, mode="create")
    assert any("reader exploded" in r.message for r in rows(s, "CWPP-04", "WARN", IID))
    assert acct.deleted == ["snap-new1"]


def test_an_interrupt_mid_read_deletes_the_snapshot_then_propagates(monkeypatch):
    def interrupt(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(ss, "sidescan_filesystem", interrupt)
    acct = Account()
    with pytest.raises(KeyboardInterrupt):
        scan(acct, mode="create")
    assert acct.deleted == ["snap-new1"]


def test_an_interrupt_while_waiting_for_the_snapshot_still_deletes_it():
    acct = Account()
    acct.polls_pending = 5
    polls = {"n": 0}

    def ctrl_c(SnapshotIds=None, Filters=None):
        if SnapshotIds and acct.snaps.get(SnapshotIds[0], {}).get("State") == "pending":
            polls["n"] += 1
            if polls["n"] == 2:
                raise KeyboardInterrupt
    acct.hooks["DescribeSnapshots"] = ctrl_c
    with pytest.raises(KeyboardInterrupt):
        scan(acct, mode="create")
    assert acct.deleted == ["snap-new1"]


def test_a_second_interrupt_during_cleanup_is_held_until_cleanup_finishes(monkeypatch):
    def interrupt(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(ss, "sidescan_filesystem", interrupt)
    acct = Account()
    hits = {"n": 0}

    def ctrl_c_once(SnapshotId=None):
        hits["n"] += 1
        if hits["n"] == 1:
            raise KeyboardInterrupt
    acct.hooks["DeleteSnapshot"] = ctrl_c_once
    with pytest.raises(KeyboardInterrupt):
        scan(acct, mode="create")
    assert acct.deleted == ["snap-new1"] and hits["n"] == 2


def test_a_delete_that_fails_is_reported_by_id_with_the_command():
    acct = Account()

    def fail(SnapshotId=None):
        raise _err("InternalError", "DeleteSnapshot")
    acct.hooks["DeleteSnapshot"] = fail
    s, _ = scan(acct, mode="create")
    warn = rows(s, "CWPP-04", "WARN", "snap-new1")
    assert warn and "could NOT delete" in warn[0].message
    assert "aws ec2 delete-snapshot --snapshot-id snap-new1" in warn[0].message
    assert rows(s, "CWPP-03", "FAIL", IID)              # the scan itself still reported


def test_a_snapshot_whose_tag_is_no_longer_this_runs_is_not_deleted():
    """Defence in depth over the IAM condition: before deleting, the snapshot's own tags are
    read again, and a snapshot that does not carry THIS run's value is left — and reported."""
    acct = Account()

    def retag(SnapshotIds=None, Filters=None):
        for sid in SnapshotIds or []:
            if sid in acct.snaps and acct.snaps[sid]["State"] == "completed":
                acct.snaps[sid]["Tags"] = [{"Key": eb.OWNER_TAG, "Value": "someone-else"}]
    s, _ = scan(acct, mode="create", run=False)
    acct.hooks["DescribeSnapshots"] = retag
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        s.run()
    assert acct.deleted == [] and "snap-new1" in acct.snaps
    assert rows(s, "CWPP-04", "WARN", "snap-new1")


def test_an_unanswered_create_is_found_by_this_runs_tag_and_deleted():
    acct = Account()
    real = acct.create_snapshot

    def lost_answer(region=None, **kw):
        real(region=region, **kw)                       # AWS created it ...
        raise EndpointConnectionError(endpoint_url="https://ec2.us-east-1.amazonaws.com")
    acct.create_snapshot = lost_answer
    s, _ = scan(acct, mode="create")
    stated_gap(s, "ec2:CreateSnapshot failed")
    assert acct.deleted == ["snap-new1"]                # ... and this run found and removed it


def test_cleanup_steps_never_delete_an_unowned_snapshot_directly():
    """The unit beneath the guarantee: cleanup_step refuses a snapshot whose tags do not
    prove this run created it, and counts a vanished one as done."""
    calls = []

    class Ec2:
        def delete_snapshot(self, SnapshotId):
            calls.append(SnapshotId)
    ec2 = Ec2()
    step = ("delete_snapshot", {"SnapshotId": "snap-x"})
    assert eb.cleanup_step(ec2, None, *step, "run-1", lambda sid: {eb.OWNER_TAG: "run-2"}) \
        == "skipped"
    assert eb.cleanup_step(ec2, None, *step, "run-1", lambda sid: {}) == "skipped"
    assert eb.cleanup_step(ec2, None, *step, "", lambda sid: {eb.OWNER_TAG: ""}) == "skipped"
    assert eb.cleanup_step(ec2, None, *step, "run-1", lambda sid: eb.GONE) == "ok"
    assert calls == []
    assert eb.cleanup_step(ec2, None, *step, "run-1", lambda sid: {eb.OWNER_TAG: "run-1"}) \
        == "ok" and calls == ["snap-x"]


# ═════════════════════════════════════════════════════════════════════════════
# 5. The lazy image: bounded memory, same answers
# ═════════════════════════════════════════════════════════════════════════════
def _ebs_for(acct, sid="snap-customer"):
    if sid not in acct.snaps:
        acct.add_snapshot(sid)
    return FakeSession(acct.estate()).client("ebs", region_name="us-east-1")


class Watched(eb.LazySnapshotImage):
    peak = 0

    def _block(self, idx):
        out = super()._block(idx)
        Watched.peak = max(Watched.peak, len(self._cache))
        return out


def test_a_two_block_cache_reads_the_same_host_as_the_whole_image():
    from engine.aws_sidescan_fs import DissectExtractor
    acct = Account()
    acct.page_cap = 8                                    # many short pages: many windows
    ebs = _ebs_for(acct)
    Watched.peak = 0
    img = Watched(ebs, "snap-customer", cache_blocks=2, window=100, token_windows=2).open()
    with DissectExtractor(img) as ext:
        lazy = ss.sidescan_filesystem(ext, None, {}, set())
    with DissectExtractor(G.sparse_image("amzn-gpt")) as ext:
        eager = ss.sidescan_filesystem(ext, None, {}, set())
    assert {(p.name, p.version) for p in lazy.packages} == \
        {(p.name, p.version) for p in eager.packages}
    assert {s.path for s in lazy.secrets} == {s.path for s in eager.secrets}
    assert {m.path for m in lazy.malware} == {m.path for m in eager.malware}
    assert Watched.peak <= 2 and len(img._windows) <= 2
    assert img.lists > 1                                 # tokens came a window at a time
    assert img.failure is None


def test_an_expired_token_is_relisted_once_and_the_read_goes_on():
    acct = Account()
    ebs = _ebs_for(acct)
    img = eb.LazySnapshotImage(ebs, "snap-customer").open()
    first = img.read(0, 4096)
    img._cache.clear()
    acct.gen += 1                                        # every token handed out so far expires
    assert img.read(0, 4096) == first and img.failure is None


def test_a_checksum_mismatch_is_fetched_again_then_refused():
    acct = Account()
    ebs = _ebs_for(acct)
    real = acct.get_snapshot_block
    bad = {"n": 0, "limit": 1}

    def corrupt(region=None, **kw):
        resp = real(region=region, **kw)
        if bad["n"] < bad["limit"]:
            bad["n"] += 1
            resp["Checksum"] = _chk(b"something else")
        return resp
    acct.get_snapshot_block = corrupt
    ebs = FakeSession(acct.estate()).client("ebs", region_name="us-east-1")
    eb.LazySnapshotImage(ebs, "snap-customer").open()        # one bad answer: refetched
    bad.update(n=0, limit=10)
    with pytest.raises(eb.SideScanUnavailable, match="checksum twice"):
        eb.LazySnapshotImage(ebs, "snap-customer").open()


def test_the_fetch_budget_stops_the_read_and_poisons_the_image():
    acct = Account()
    ebs = _ebs_for(acct)
    img = eb.LazySnapshotImage(ebs, "snap-customer", max_fetches=2, cache_blocks=1).open()
    with pytest.raises(eb.SideScanUnavailable, match="read budget"):
        for i in sorted(acct.snaps["snap-customer"]["_blocks"]):
            img.read(i * BS, 16)
    before = acct.gets
    with pytest.raises(eb.SideScanUnavailable, match="read budget"):
        img.read(0, 16)                                  # poisoned: fails fast
    assert acct.gets == before and "budget" in str(img.failure)


def test_a_budget_spent_mid_scan_makes_the_host_partial_not_clean():
    acct = Account()
    acct.add_snapshot("snap-customer")
    sess = FakeSession(acct.estate())
    ec2 = sess.client("ec2", region_name="us-east-1")
    ebs = sess.client("ebs", region_name="us-east-1")
    budget = _full_read_fetches() - 2                    # runs out near the end of the scan
    lss = eb.LiveSnapshotScan(ec2, ebs, IID, mode="existing", max_fetches=budget)
    with lss as ext:
        res = ss.sidescan_filesystem(ext, None, {}, set())
    assert lss.read_failure is not None and "budget" in str(lss.read_failure)
    assert lss.fetches == budget
    # the reader above it saw the failure as unreadable entries: the result says PARTIAL
    assert any("PARTIAL" in n for n in res.notes)


@pytest.mark.parametrize("mangle,word", [
    (lambda r: r.update(VolumeSize=0), "volume size"),
    (lambda r: r.update(BlockSize=4096), "block"),
    (lambda r: r["Blocks"].append({"BlockIndex": 1 << 40, "BlockToken": "x"}), "outside"),
    (lambda r: r.update(Blocks=[], NextToken="more"), "empty page"),
])
def test_a_hostile_listing_is_refused(mangle, word):
    acct = Account()
    acct.add_snapshot("snap-customer")
    real = acct.list_snapshot_blocks

    def hostile(region=None, **kw):
        resp = real(region=region, **kw)
        mangle(resp)
        return resp
    acct.list_snapshot_blocks = hostile
    ebs = FakeSession(acct.estate()).client("ebs", region_name="us-east-1")
    with pytest.raises(eb.SideScanUnavailable, match=word):
        eb.LazySnapshotImage(ebs, "snap-customer").open()


def test_an_oversized_block_is_refused():
    acct = Account()
    acct.add_snapshot("snap-customer")
    real = acct.get_snapshot_block

    def big(region=None, **kw):
        resp = real(region=region, **kw)
        data = resp["BlockData"].read() + b"x"
        resp.update(BlockData=Body(data), Checksum=_chk(data))
        return resp
    acct.get_snapshot_block = big
    ebs = FakeSession(acct.estate()).client("ebs", region_name="us-east-1")
    with pytest.raises(eb.SideScanUnavailable, match="more than a block"):
        eb.LazySnapshotImage(ebs, "snap-customer").open()


def test_an_empty_snapshot_is_stated():
    acct = Account()
    acct.add_snapshot("snap-empty", raw=b"\0" * BS)
    ebs = FakeSession(acct.estate()).client("ebs", region_name="us-east-1")
    with pytest.raises(eb.SideScanUnavailable, match="no written blocks"):
        eb.LazySnapshotImage(ebs, "snap-empty").open()


def test_the_lazy_image_is_read_only():
    img = eb.LazySnapshotImage(None, "snap-x")
    for fn in (lambda: img.put(0, b"x"), lambda: img.zero(0),
               lambda: img.flush_sparse_raw("/nowhere")):
        with pytest.raises(eb.SideScanUnavailable):
            fn()


# ── regressions from the self-review ─────────────────────────────────────────
class BrokenBody(Body):
    def read(self):
        raise ConnectionResetError("stream reset mid-block")


@pytest.mark.parametrize("breaks,ok", [(1, True), (5, False)])
def test_a_block_stream_that_breaks_is_fetched_again_then_stated(breaks, ok):
    """Review: a GetSnapshotBlock whose BODY failed to stream (the answer began, then the
    connection dropped) escaped as a raw exception, past the poison and past FsExtractor's
    gap accounting. It is now refetched once, then a stated, classified gap."""
    acct = Account()
    acct.add_snapshot("snap-customer")
    real = acct.get_snapshot_block
    left = {"n": breaks}

    def flaky(region=None, **kw):
        resp = real(region=region, **kw)
        if left["n"] > 0:
            left["n"] -= 1
            resp["BlockData"] = BrokenBody(b"")
        return resp
    acct.get_snapshot_block = flaky
    ebs = FakeSession(acct.estate()).client("ebs", region_name="us-east-1")
    img = eb.LazySnapshotImage(ebs, "snap-customer")
    if ok:
        assert img.open().failure is None
    else:
        with pytest.raises(eb.SideScanUnavailable, match="ebs:GetSnapshotBlock failed"):
            img.open()
        assert img.failure is not None


def test_an_answer_of_the_wrong_shape_poisons_rather_than_escapes():
    acct = Account()
    acct.add_snapshot("snap-customer")
    ebs = _ebs_for(acct)
    img = eb.LazySnapshotImage(ebs, "snap-customer").open()
    img._cache.clear()
    img._fetch = lambda idx, tok: (_ for _ in ()).throw(KeyError("BlockData"))
    with pytest.raises(eb.SideScanUnavailable, match="KeyError"):
        img.read(0, 16)
    with pytest.raises(eb.SideScanUnavailable):
        img.read(BS, 16)                                 # poisoned from then on
    real = acct.list_snapshot_blocks

    def not_records(region=None, **kw):
        resp = real(region=region, **kw)
        resp["Blocks"] = ["not-a-record"]
        return resp
    acct.list_snapshot_blocks = not_records
    ebs = FakeSession(acct.estate()).client("ebs", region_name="us-east-1")
    with pytest.raises(eb.SideScanUnavailable, match="not a record"):
        eb.LazySnapshotImage(ebs, "snap-customer").open()


def test_a_snapshot_with_no_start_time_never_outranks_a_dated_one():
    """Review: the newest-snapshot key compared ISO dates as text, and the placeholder for a
    missing time ('an unrecorded time') sorts after every date — so an undated snapshot won."""
    acct = Account()
    acct.add_snapshot("snap-dated", start=_dt(2025, 12, 1))
    acct.add_snapshot("snap-undated", raw=G.raw_image("debian-ext4"), start=None)
    s, _ = scan(acct, mode="existing")
    assert s._side_scan_report["per_instance"][0]["snapshot_id"] == "snap-dated"


def test_a_scanner_snapshot_young_enough_to_be_in_flight_is_not_called_a_leftover():
    """Review: two scans of one account at once (the hub and a CLI run) would each have
    reported the other's in-flight snapshot as leaked. Only one older than the longest an
    instance's scan can take is reported."""
    acct = Account()
    acct.add_snapshot("snap-inflight", start=datetime(2026, 1, 15, 11, 0, tzinfo=timezone.utc),
                      tags=[{"Key": eb.OWNER_TAG, "Value": f"{ACCT}-otherscan"}])
    acct.add_snapshot("snap-stale", start=datetime(2026, 1, 14, 11, 0, tzinfo=timezone.utc),
                      tags=[{"Key": eb.OWNER_TAG, "Value": f"{ACCT}-otherscan"}])
    s, _ = scan(acct, mode="create")
    assert rows(s, "CWPP-04", "WARN", "snap-stale")
    assert not rows(s, "CWPP-04", "WARN", "snap-inflight")
    assert {"snap-inflight", "snap-stale"} <= set(acct.snaps)      # neither touched


# ═════════════════════════════════════════════════════════════════════════════
# 6. The calls match AWS's own models
# ═════════════════════════════════════════════════════════════════════════════
def test_every_field_the_live_path_sends_and_reads_is_in_the_botocore_model():
    """FakeSession does not validate request or response members, so this does: every
    parameter the live path sends and every member it reads, against botocore's model."""
    import botocore.session
    sess = botocore.session.get_session()
    ebs, ec2 = sess.get_service_model("ebs"), sess.get_service_model("ec2")

    def inp(model, op):
        return set(model.operation_model(op).input_shape.members)

    def out(model, op):
        return set(model.operation_model(op).output_shape.members)
    assert {"SnapshotId", "StartingBlockIndex", "MaxResults"} <= inp(ebs, "ListSnapshotBlocks")
    assert {"Blocks", "VolumeSize", "BlockSize", "NextToken"} <= out(ebs, "ListSnapshotBlocks")
    assert {"BlockIndex", "BlockToken"} <= set(ebs.shape_for("Block").members)
    assert {"SnapshotId", "BlockIndex", "BlockToken"} <= inp(ebs, "GetSnapshotBlock")
    assert {"BlockData", "Checksum", "ChecksumAlgorithm"} <= out(ebs, "GetSnapshotBlock")
    for exc in ("AccessDeniedException", "ValidationException"):
        assert "Reason" in ebs.shape_for(exc).members
    assert "DEPENDENCY_ACCESS_DENIED" in ebs.shape_for("AccessDeniedExceptionReason").enum
    assert "INVALID_BLOCK_TOKEN" in ebs.shape_for("ValidationExceptionReason").enum
    assert {"VolumeId", "Description", "TagSpecifications"} <= inp(ec2, "CreateSnapshot")
    assert "SnapshotId" in out(ec2, "CreateSnapshot")
    assert {"OwnerIds", "Filters", "SnapshotIds", "NextToken"} <= inp(ec2, "DescribeSnapshots")
    assert {"Snapshots", "NextToken"} <= out(ec2, "DescribeSnapshots")
    assert {"SnapshotId", "State", "StartTime", "VolumeId", "Tags", "StateMessage"} <= \
        set(ec2.shape_for("Snapshot").members)
    assert "SnapshotId" in inp(ec2, "DeleteSnapshot")
    assert {"InstanceId", "RootDeviceName", "BlockDeviceMappings"} <= \
        set(ec2.shape_for("Instance").members)
    assert {"DeviceName", "Ebs"} <= set(ec2.shape_for("InstanceBlockDeviceMapping").members)
    assert "VolumeId" in ec2.shape_for("EbsInstanceBlockDevice").members


# ═════════════════════════════════════════════════════════════════════════════
# 7. The IAM we ship matches the calls we make
# ═════════════════════════════════════════════════════════════════════════════
CFN = os.path.join(ROOT, "deploy", "cnapp-scanner-role.yaml")
TF = os.path.join(ROOT, "deploy", "terraform", "scanner-role", "main.tf")


def _cfn_block(name):
    text = open(CFN, encoding="utf-8").read()
    start = text.index(f"PolicyName: {name}")
    rest = text[start + len(f"PolicyName: {name}"):]
    ends = [i for i in (rest.find("PolicyName:"), rest.find("# ── OPT-IN")) if i >= 0]
    return rest[:min(ends)] if ends else rest


def _tf_block(name):
    tf = open(TF, encoding="utf-8").read()
    start = tf.index(f'"aws_iam_role_policy" "{name}"')
    depth, i = 0, tf.index("{", start)
    for j in range(i, len(tf)):
        depth += tf[j] == "{"
        depth -= tf[j] == "}"
        if depth == 0:
            return tf[start:j + 1]
    return tf[start:]


def _module_writes():
    """The mutating boto3 methods aws_sidescan_ebs calls (D11's verb list)."""
    from test_decisions_d11_d13 import _mutating_calls
    src = open(os.path.join(ROOT, "engine", "aws_sidescan_ebs.py"), encoding="utf-8").read()
    return {name for name, _line in _mutating_calls(src)}


def test_the_side_scan_writes_are_exactly_the_known_set():
    """A new write in the side-scan module fails here until someone decides it (and grants
    it in the opt-in policy, or explains why not)."""
    assert _module_writes() == {"create_snapshot", "delete_snapshot", "copy_snapshot",
                                "modify_snapshot_attribute", "detach_volume", "delete_volume"}


def test_the_live_path_writes_are_granted_only_by_the_opt_in_snapshot_ops_policy():
    live_writes = ("ec2:CreateSnapshot", "ec2:CreateTags", "ec2:DeleteSnapshot")
    ops_cfn, ops_tf = _cfn_block("CnappSideScanSnapshotOps"), _tf_block("sidescan")
    ro_cfn, ro_tf = _cfn_block("CnappSideScanReadOnly"), _tf_block("sidescan_read")
    for action in live_writes:
        assert action in ops_cfn and action in ops_tf, action
        assert action not in ro_cfn and action not in ro_tf, action
    # the volume-based teardown steps are unreachable: nothing ever records a volume
    engine = os.path.join(ROOT, "engine")
    for name in os.listdir(engine):
        if name.endswith(".py"):
            src = open(os.path.join(engine, name), encoding="utf-8").read()
            assert not re.search(r"created_volume_id\s*=(?!=)", src.replace(
                "created_volume_id: Optional[str] = None", "")), name


def test_the_reads_the_side_scan_declares_are_in_both_side_scan_grants():
    import gen_call_surface as Gc                      # noqa: E402  (scripts/ on sys.path)
    reads = {f"{Gc.PREFIX[c]}:{Gc.OPS[c][m]}"
             for c, _, m in (x.partition(":") for x in eb.CALL_SURFACE_EXTRA)}
    assert reads == {"ec2:DescribeInstances", "ec2:DescribeSnapshots",
                     "ebs:ListSnapshotBlocks", "ebs:GetSnapshotBlock"}
    for action in reads - {"ec2:DescribeInstances"}:   # DescribeInstances is always on
        for block in (_cfn_block("CnappSideScanReadOnly"), _tf_block("sidescan_read"),
                      _cfn_block("CnappSideScanSnapshotOps"), _tf_block("sidescan")):
            assert action in block, action


def test_the_snapshot_ops_conditions_admit_what_the_code_does_and_nothing_wider():
    for block in (_cfn_block("CnappSideScanSnapshotOps"), _tf_block("sidescan")):
        # CreateSnapshot on the NEW snapshot: only when the request tags it cnapp:sidescan
        assert "::snapshot/*" in block and "aws:RequestTag/cnapp:sidescan" in block
        # CreateTags only as part of the create: never re-tag an existing snapshot into scope
        assert "ec2:CreateAction" in block
        # delete needs the tag present; the old literal 'true' matched no value the code
        # ever wrote, so every delete would have been refused and every snapshot leaked
        assert "aws:ResourceTag/cnapp:sidescan" in block
        assert "'true'" not in block and '"true"' not in block
        assert "?*" in block
    # the tag the scanner writes is non-empty, so '?*' admits it
    s = A.AWSLiveScanner(region="us-east-1")
    s.account = ACCT
    tag = s._sidescan_run_tag()
    assert re.fullmatch(rf"{ACCT}-[0-9a-f]{{12}}", tag)
    assert s._sidescan_run_tag() == tag                 # one value per run
    assert eb._owner_tagspec(tag)["Tags"][0] == {"Key": eb.OWNER_TAG, "Value": tag}
