"""Trusted ranges: public address ranges a workspace says are its own (attack surface
feature 8, second part).

EXPOSURE-04 lists an interface whose security group admits a public range that is not
the whole internet. Often that range is the customer's own office, VPN or partner. An
admin can record such a range here, with a label, and the "Limited exposure" list then
marks every security group range that lies wholly inside it.

WHAT A TRUSTED RANGE DOES, AND NO MORE
---------------------------------------
* It labels a row. It never removes one, and it never changes a finding: EXPOSURE-04
  still reports a wide range, and a waiver stays the way to accept a finding.
* A security group range is marked only when it lies WHOLLY inside a trusted range. A
  range that only overlaps one still admits addresses nobody vouched for.
* A range that holds no public address, or is wider than EXPOSURE-04's "wide" limit
  (an IPv4 prefix shorter than /16, an IPv6 prefix shorter than /32), is refused: a
  trusted range that wide would hide the exposure the check exists to report.

It is the customer's statement, stored per workspace. MonitorCloud does not check who
holds the addresses. Pure apart from the store: no network, no cloud call.
"""
from __future__ import annotations

import copy
import ipaddress
import re
import secrets
from typing import Dict, List, Mapping, Optional, Tuple

from engine.aws_exposure import WIDE_PREFIX, _admits_public

#: how many trusted ranges one workspace may hold
MAX_RANGES = 200
LABEL_MAX = 120
_ID = re.compile(r"^tr-[0-9a-f]{16}$")


def parse_range(cidr) -> Tuple[str, str]:
    """(the range in canonical form, its family), or ValueError saying why it is refused."""
    text = str(cidr or "").strip()
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"{text or 'an empty value'} is not an IP address range. Write "
                         f"an address, a slash and a prefix length, such as x.x.x.0/24") from None
    family = "ipv4" if net.version == 4 else "ipv6"
    if not _admits_public(net):
        raise ValueError(f"{net} holds no public address, so there is nothing to trust")
    if net.prefixlen < WIDE_PREFIX[family]:
        raise ValueError(f"{net} is wider than /{WIDE_PREFIX[family]}. A range this wide is "
                         f"what EXPOSURE-04 reports, so it cannot be trusted")
    return str(net), family


def _ws(workspace_id: Optional[str]) -> str:
    return workspace_id or ""


class TrustedRangeStore:
    """Persistence over a ``cnapp_backend.Backend`` (table ``trusted_ranges``, schema v51)."""

    def __init__(self, backend):
        self._be = backend

    def list(self, workspace_id: Optional[str]) -> List[dict]:
        return [dict(r) for r in self._be.query_all(
            "SELECT range_id, cidr, label, created_by, created_at FROM trusted_ranges "
            "WHERE workspace_id=? ORDER BY cidr, range_id", (_ws(workspace_id),))]

    def add(self, workspace_id: Optional[str], cidr, label: str, *, created_by: str,
            now: int) -> dict:
        net, _family = parse_range(cidr)
        label = str(label or "").strip()
        if not label:
            raise ValueError("a trusted range needs a label that says whose it is")
        if len(label) > LABEL_MAX:
            raise ValueError(f"the label is longer than {LABEL_MAX} characters")
        have = self.list(workspace_id)
        if any(r["cidr"] == net for r in have):
            raise ValueError(f"{net} is already a trusted range")
        if len(have) >= MAX_RANGES:
            raise ValueError(f"this workspace already holds {MAX_RANGES} trusted ranges, "
                             f"the most it may hold")
        rid = "tr-" + secrets.token_hex(8)
        self._be.execute(
            "INSERT INTO trusted_ranges(range_id, workspace_id, cidr, label, created_by, "
            "created_at) VALUES(?,?,?,?,?,?)",
            (rid, _ws(workspace_id), net, label, str(created_by or ""), int(now)))
        return {"range_id": rid, "cidr": net, "label": label,
                "created_by": str(created_by or ""), "created_at": int(now)}

    def remove(self, workspace_id: Optional[str], range_id: str) -> bool:
        """False when no such range exists in this workspace (another's is not found)."""
        if not _ID.match(str(range_id or "")):
            return False
        if self._be.query_one("SELECT range_id FROM trusted_ranges WHERE range_id=? AND "
                              "workspace_id=?", (range_id, _ws(workspace_id))) is None:
            return False
        self._be.execute("DELETE FROM trusted_ranges WHERE range_id=? AND workspace_id=?",
                         (range_id, _ws(workspace_id)))
        return True


def annotate(limited_exposure: Mapping, ranges: List[Mapping]) -> dict:
    """A copy of a stored ``limited_exposure`` block in which every security group range
    lying wholly inside a trusted range carries ``trusted: {cidr, label}``. ``trusted``
    counts those ranges. Every row is kept."""
    out = copy.deepcopy(dict(limited_exposure))
    nets: List[Tuple[object, Dict[str, str]]] = []
    for r in ranges:
        try:
            nets.append((ipaddress.ip_network(str(r.get("cidr")), strict=False),
                         {"cidr": str(r.get("cidr")), "label": str(r.get("label") or "")}))
        except ValueError:
            continue
    nets.sort(key=lambda t: t[0].prefixlen, reverse=True)     # the narrowest match first
    n = 0
    for item in out.get("items") or ():
        for rng in item.get("ranges") or ():
            try:
                net = ipaddress.ip_network(str(rng.get("cidr")), strict=False)
            except ValueError:
                continue
            for t, meta in nets:
                if t.version == net.version and net.subnet_of(t):
                    rng["trusted"] = dict(meta)
                    n += 1
                    break
    out["trusted"] = n
    out["trusted_ranges"] = len(nets)
    return out
