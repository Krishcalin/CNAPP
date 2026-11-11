#!/usr/bin/env python3
"""aws_sidescan_lvm.py — a read-only, pure-stdlib LVM2 resolver for the agentless
side-scan (CWPP): the root of a RHEL/CentOS/Rocky/Oracle Linux install is usually a
logical volume, so without this the side-scan could not see it at all.

It reads the physical-volume label (``LABELONE`` in one of the first four sectors, CRC
checked), the PV header (uuid, data and metadata areas), the metadata-area header (CRC,
magic, version) and the current metadata text it points at (CRC checked, including the
wrap-around of the circular buffer), parses the LVM2 text format, and turns every
**linear** logical volume whose extents all lie on this PV into a :class:`MappedDev` the
filesystem readers open like any other device.

It refuses, per logical volume and with the reason stated, everything that is not a
plain linear mapping onto this disk: striped (``stripe_count`` > 1), thin, thin-pool,
RAID, mirror, snapshot, cache, VDO, writecache and any other segment type; a segment on
another physical volume (a volume group spanning several EBS volumes, of which this
snapshot holds one); and hidden sub-volumes. Nothing here is ever written: no metadata
is repaired, no volume is activated.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from engine.aws_sidescan_vfs import BlockDev, FsCorrupt, MappedDev, lvm_crc

SECTOR = 512
LABEL_ID = b"LABELONE"
LABEL_TYPE = b"LVM2 001"
MDA_MAGIC = b" LVM2 x[5A%r0N*>"
MDA_HEADER = 512
MAX_METADATA = 16 * 1024 * 1024
_MAX_DEPTH = 32
_MAX_TOKENS = 2_000_000


@dataclass
class PvLabel:
    uuid: str                                   # 32 chars, no dashes
    dev_size: int
    data_areas: List[Tuple[int, int]] = field(default_factory=list)
    mda_areas: List[Tuple[int, int]] = field(default_factory=list)


@dataclass
class LogicalVolume:
    vg: str
    name: str
    size: int                                   # bytes (0 when refused)
    dev: Optional[BlockDev] = None              # the readable device, None when refused
    refused: str = ""                           # why it cannot be read, when refused


def read_label(dev: BlockDev) -> Optional[PvLabel]:
    """The PV label, or None when the device carries none. A label that is present but
    corrupt raises FsCorrupt."""
    for sector in range(4):
        if (sector + 1) * SECTOR > dev.size:
            break
        s = dev.read(sector * SECTOR, SECTOR)
        if s[:8] != LABEL_ID:
            continue
        sector_xl, crc_xl, offset_xl = struct.unpack_from("<QII", s, 8)
        if sector_xl != sector:
            raise FsCorrupt("LVM label records the wrong sector")
        if lvm_crc(s[20:SECTOR]) != crc_xl:
            raise FsCorrupt("LVM label checksum mismatch")
        if s[24:32] != LABEL_TYPE:
            raise FsCorrupt(f"LVM label type {s[24:32]!r} is not LVM2")
        if not (32 <= offset_xl <= SECTOR - 48):
            raise FsCorrupt("LVM label points its PV header outside the label sector")
        h = s[offset_xl:]
        uuid = h[:32].decode("ascii", "replace")
        if not re.fullmatch(r"[0-9A-Za-z]{32}", uuid):
            raise FsCorrupt("LVM PV uuid is malformed")
        dev_size = struct.unpack_from("<Q", h, 32)[0]
        pos = 40
        lists: List[List[Tuple[int, int]]] = [[], []]
        for which in (0, 1):
            while True:
                if pos + 16 > len(h):
                    raise FsCorrupt("LVM PV header area list is unterminated")
                off, size = struct.unpack_from("<QQ", h, pos)
                pos += 16
                if off == 0 and size == 0:
                    break
                lists[which].append((off, size))
                if len(lists[which]) > 8:
                    raise FsCorrupt("LVM PV header lists implausibly many areas")
        return PvLabel(uuid=uuid, dev_size=dev_size, data_areas=lists[0], mda_areas=lists[1])
    return None


def read_metadata(dev: BlockDev, label: PvLabel) -> str:
    """The current metadata text from the first metadata area that holds a valid copy."""
    errors = []
    for off, size in label.mda_areas:
        try:
            if size < 2 * MDA_HEADER or off + size > dev.size:
                raise FsCorrupt("metadata area lies outside the device")
            hdr = dev.read(off, MDA_HEADER)
            if lvm_crc(hdr[4:MDA_HEADER]) != struct.unpack_from("<I", hdr, 0)[0]:
                raise FsCorrupt("metadata area header checksum mismatch")
            if hdr[4:20] != MDA_MAGIC or struct.unpack_from("<I", hdr, 20)[0] != 1:
                raise FsCorrupt("metadata area header has the wrong magic or version")
            start, msize = struct.unpack_from("<QQ", hdr, 24)
            if start != off or msize != size:
                raise FsCorrupt("metadata area header disagrees with the PV header")
            roff, rsize, rcrc, rflags = struct.unpack_from("<QQII", hdr, 40)
            if rflags & 1:
                raise FsCorrupt("metadata area is marked ignored")
            if rsize == 0 or rsize > min(MAX_METADATA, size - MDA_HEADER) \
                    or not (MDA_HEADER <= roff < size):
                raise FsCorrupt("metadata text location is implausible")
            first = min(rsize, size - roff)
            text = dev.read(off + roff, first)
            if first < rsize:                              # wraps past the end of the area
                text += dev.read(off + MDA_HEADER, rsize - first)
            if lvm_crc(text) != rcrc:
                raise FsCorrupt("metadata text checksum mismatch")
            return text.rstrip(b"\0").decode("utf-8", "replace")
        except FsCorrupt as e:
            errors.append(str(e))
    raise FsCorrupt("no readable LVM metadata area" + (f" ({'; '.join(errors)})" if errors else ""))


# ── the LVM2 text format ─────────────────────────────────────────────────────
_TOKEN = re.compile(r'\s+|#[^\n]*|"((?:[^"\\]|\\.)*)"|(-?\d+)(?![A-Za-z0-9_.+\-])'
                    r'|([A-Za-z0-9_.+\-]+)|([{}\[\]=,])', re.S)


def _tokens(text: str):
    pos, n = 0, 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise FsCorrupt(f"LVM metadata: unexpected character at offset {pos}")
        pos = m.end()
        if m.group(1) is not None:
            yield ("str", re.sub(r"\\(.)", r"\1", m.group(1)))
        elif m.group(2) is not None:
            yield ("int", int(m.group(2)))
        elif m.group(3) is not None:
            yield ("id", m.group(3))
        elif m.group(4) is not None:
            yield ("p", m.group(4))
        else:
            continue
        n += 1
        if n > _MAX_TOKENS:
            raise FsCorrupt("LVM metadata is implausibly large")


def parse_metadata(text: str) -> Dict:
    """Parse LVM2 metadata text into nested dicts (sections) with str/int/list values."""
    toks = list(_tokens(text))
    i = 0

    def value():
        nonlocal i
        kind, v = toks[i]
        if kind in ("str", "int"):
            i += 1
            return v
        if (kind, v) == ("p", "["):
            i += 1
            out = []
            while toks[i] != ("p", "]"):
                k2, v2 = toks[i]
                if k2 not in ("str", "int"):
                    raise FsCorrupt("LVM metadata: bad array element")
                out.append(v2)
                i += 1
                if toks[i] == ("p", ","):
                    i += 1
            i += 1
            return out
        raise FsCorrupt("LVM metadata: expected a value")

    def body(depth: int, closing: bool) -> Dict:
        nonlocal i
        if depth > _MAX_DEPTH:
            raise FsCorrupt("LVM metadata nests too deeply")
        out: Dict = {}
        while i < len(toks):
            if closing and toks[i] == ("p", "}"):
                i += 1
                return out
            kind, key = toks[i]
            if kind != "id" or i + 1 >= len(toks):
                raise FsCorrupt("LVM metadata: expected a key")
            i += 1
            if toks[i] == ("p", "="):
                i += 1
                out[key] = value()
            elif toks[i] == ("p", "{"):
                i += 1
                out[key] = body(depth + 1, True)
            else:
                raise FsCorrupt("LVM metadata: expected '=' or '{'")
        if closing:
            raise FsCorrupt("LVM metadata: unterminated section")
        return out

    try:
        return body(0, False)
    except IndexError:
        raise FsCorrupt("LVM metadata ends mid-statement")


def _int(d: Dict, k: str) -> int:
    v = d.get(k)
    if not isinstance(v, int) or v < 0:
        raise FsCorrupt(f"LVM metadata: '{k}' is missing or not a non-negative integer")
    return v


def logical_volumes(dev: BlockDev) -> Tuple[Optional[PvLabel], List[LogicalVolume]]:
    """Every logical volume of the volume group on this PV: readable linear ones carry a
    device; every other one carries the reason it is refused."""
    label = read_label(dev)
    if label is None:
        return None, []
    meta = parse_metadata(read_metadata(dev, label))
    vgs = [(k, v) for k, v in meta.items() if isinstance(v, dict) and "physical_volumes" in v]
    if len(vgs) != 1:
        raise FsCorrupt("LVM metadata does not describe exactly one volume group")
    vg_name, vg = vgs[0]
    ext = _int(vg, "extent_size") * SECTOR
    if ext == 0:
        raise FsCorrupt("LVM extent size is zero")
    pvs = vg.get("physical_volumes") or {}
    mine = None
    for pv_name, pv in pvs.items():
        if isinstance(pv, dict) and str(pv.get("id", "")).replace("-", "") == label.uuid:
            mine = pv_name
    if mine is None:
        raise FsCorrupt("LVM metadata does not list this physical volume")
    pe_start = _int(pvs[mine], "pe_start") * SECTOR
    pe_count = _int(pvs[mine], "pe_count")
    if pe_start + pe_count * ext > dev.size:
        raise FsCorrupt("LVM physical extents extend past the end of the device")
    out: List[LogicalVolume] = []
    for lv_name, lv in (vg.get("logical_volumes") or {}).items():
        if not isinstance(lv, dict):
            continue
        status = lv.get("status") or []
        if "VISIBLE" not in status:
            out.append(LogicalVolume(vg_name, lv_name, 0, refused="hidden sub-volume "
                                     "(part of a thin pool, RAID, mirror or cache)"))
            continue
        segs = sorted((v for k, v in lv.items() if k.startswith("segment") and isinstance(v, dict)),
                      key=lambda s: s.get("start_extent", 0) if isinstance(s.get("start_extent"), int) else 0)
        if not segs or len(segs) != lv.get("segment_count"):
            out.append(LogicalVolume(vg_name, lv_name, 0, refused="segment count does not match "
                                     "its segments"))
            continue
        mapping, why, pos = [], "", 0
        for seg in segs:
            stype = seg.get("type")
            if stype != "striped":
                why = f"segment type '{stype}' (only linear volumes are read)"
                break
            if seg.get("stripe_count") != 1:
                why = f"striped across {seg.get('stripe_count')} devices"
                break
            stripes = seg.get("stripes")
            if not (isinstance(stripes, list) and len(stripes) == 2):
                why = "malformed stripe list"
                break
            pv_ref, pe_off = stripes
            if pv_ref != mine:
                why = f"extents on physical volume '{pv_ref}', which is not on this disk"
                break
            start, count = _int(seg, "start_extent"), _int(seg, "extent_count")
            if start != pos or count == 0 or not isinstance(pe_off, int) or pe_off < 0 \
                    or pe_off + count > pe_count:
                why = "segments leave a gap or point outside the physical volume"
                break
            mapping.append((start * ext, count * ext, dev, pe_start + pe_off * ext))
            pos += count
        if why:
            out.append(LogicalVolume(vg_name, lv_name, 0, refused=why))
            continue
        out.append(LogicalVolume(vg_name, lv_name, pos * ext, dev=MappedDev(mapping)))
    return label, out
