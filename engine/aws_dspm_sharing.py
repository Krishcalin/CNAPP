#!/usr/bin/env python3
"""aws_dspm_sharing.py — DSPM depth: WHO can read the sensitive data, across account and
public boundaries, and the cross-account data-access FLOWS that result.

``aws_dspm.compute_inventory`` already lists each sensitive datastore and COUNTS its readers.
This adds the dimension the leaders headline: the reader's SCOPE. A crown store read only by
same-account principals is contained; one readable by a principal in ANOTHER AWS account is a
cross-account data-access flow (data leaving the trust boundary); one readable by anyone
(public bucket / AnyPrincipal grant) is open data exposure. The cross-account flows are the
lineage edges a DSPM screen draws: ``<foreign account> --reads--> <sensitive store>``.

PURE / read-time over the STORED graph (crown props + CAN_READ_DATA edges + principal ARNs);
no new scan, no graph mutation, no aws_correlate change. Reuses aws_correlate.crown_nodes +
aws_dspm.classify. Config-derived datastore-to-datastore MOVEMENT (S3 replication, streams)
is a separate scanner-collection pass and is deliberately NOT guessed here.
"""
from __future__ import annotations

import re
from typing import List, Optional

_ARN_ACCT = re.compile(r"^arn:[^:]*:[^:]*:[^:]*:(\d{12}):")
_PUBLIC_KINDS = {"AnyPrincipal"}
_PUBLIC_IDS = {"principal:*", "public", "*", "anyprincipal"}


def account_of(node_id: str) -> Optional[str]:
    """The 12-digit AWS account id in an ARN node id, or None (pseudo-node / non-ARN)."""
    m = _ARN_ACCT.match(node_id or "")
    return m.group(1) if m else None


def _reader_scope(reader_id: str, reader_node: dict, store_acct: Optional[str]) -> str:
    """'public' | 'cross-account' | 'same-account' for one CAN_READ_DATA source. Public wins
    (an anyone-grant is the worst), then a foreign account id, else same-account."""
    props = (reader_node or {}).get("props") or {}
    kind = (reader_node or {}).get("kind") or ""
    rid = (reader_id or "").lower()
    if kind in _PUBLIC_KINDS or rid in _PUBLIC_IDS or props.get("public") is True:
        return "public"
    racct = account_of(reader_id)
    if racct and store_acct and racct != store_acct:
        return "cross-account"
    # an external stub (resource-policy named a principal in an un-onboarded account) with no
    # resolvable same-account id is treated as cross-account — it is outside this account.
    if props.get("external") and not (racct and racct == store_acct):
        return "cross-account"
    return "same-account"


def sharing_exposure(graph, account: Optional[str] = None) -> dict:
    """Per sensitive datastore: how its read access is shared (same-account / cross-account /
    public), the foreign accounts that can read it, and a roll-up + the cross-account flows.

    ``account`` (optional) is the scan's own account — used to resolve a store ARN that omits
    the account segment (rare). Reader scope is decided per the store's OWN account id."""
    from engine import aws_correlate
    from engine import aws_dspm

    crowns = aws_correlate.crown_nodes(graph)
    # index CAN_READ_DATA sources by destination store
    readers_by_store: dict = {}
    for e in graph.edges("CAN_READ_DATA"):
        readers_by_store.setdefault(e["dst"], []).append(e["src"])

    exposed: set = set()
    if graph.node("internet") is not None:
        exposed = set(graph.reachable("internet", aws_correlate.E_PATH, max_hops=64).keys())

    stores: List[dict] = []
    flows: List[dict] = []
    for nid in crowns:
        nd = graph.node(nid) or {}
        props = nd.get("props") or {}
        c = aws_dspm.classify(props)
        store_acct = account_of(nid) or account
        store_public = bool(props.get("public"))
        scopes = {"public": 0, "cross-account": 0, "same-account": 0}
        foreign: set = set()
        for src in readers_by_store.get(nid, []):
            scope = _reader_scope(src, graph.node(src) or {}, store_acct)
            scopes[scope] += 1
            if scope == "cross-account":
                racct = account_of(src)
                if racct:
                    foreign.add(racct)
                    flows.append({"from_account": racct, "from_principal": src,
                                  "store": nid, "label": props.get("name") or nid.split("/")[-1],
                                  "data_types": c["data_types"]})
        shared_public = store_public or scopes["public"] > 0
        shared_cross = scopes["cross-account"] > 0
        # exposure rank: public sensitive data is the headline, then cross-account, then reachable
        rank = (3 if shared_public else 0) + (2 if shared_cross else 0) \
            + (1 if nid in exposed else 0)
        stores.append({
            "node_id": nid, "kind": nd.get("kind", "Unknown"),
            "label": props.get("name") or nid.split("/")[-1],
            "data_types": c["data_types"], "sensitivity_tier": c["sensitivity_tier"],
            "shared_public": shared_public, "shared_cross_account": shared_cross,
            "foreign_accounts": sorted(foreign),
            "reader_scopes": scopes, "reachable_from_internet": nid in exposed,
            "exposure_rank": rank,
        })
    stores.sort(key=lambda s: (-s["exposure_rank"], s["kind"], s["node_id"]))
    flows.sort(key=lambda f: (f["from_account"], f["store"]))

    public_stores = [s for s in stores if s["shared_public"]]
    cross_stores = [s for s in stores if s["shared_cross_account"]]
    all_foreign = sorted({a for s in stores for a in s["foreign_accounts"]})
    return {
        "stores": stores,
        "flows": flows,
        "totals": {
            "sensitive_stores": len(stores),
            "shared_public": len(public_stores),
            "shared_cross_account": len(cross_stores),
            "foreign_accounts": len(all_foreign),
            "foreign_account_ids": all_foreign,
            "cross_account_flows": len(flows),
        },
    }
