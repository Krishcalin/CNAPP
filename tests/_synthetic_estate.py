"""A synthetic multi-account, multi-cloud estate with planted attack paths (F15 of
docs/MULTICLOUD_ROADMAP.md, §9 "Testing without live accounts").

Every PLANTED chain is built from nodes of its own and has exactly one route, so the
set of planted node sequences is the ground truth by construction: the engine must find
each one, and nothing else. Every DECOY is one of those chains with exactly one thing
wrong (a missing hop, no internet exposure, a non-path edge, a terminal that is not
crown data, a hop pointing the wrong way, a data path with nothing exploitable on it), so
a decoy that yields a path is an engine that invented one.

A CONDITIONED hop is not a decoy: the engine reports that path, flagged conditioned, at
a lower score. So ``conditioned`` is a planted shape, and the flag is part of what must
be found.

The engine's own rule, stated here because the shapes depend on it: a path to an ADMIN
capability counts as it stands, while a path to crown DATA counts only if something on
it is exploitable (a workload with a KEV vulnerability) or it is a direct public
exposure. So every data shape plants a vulnerable workload.

The shapes:
  * ``to_admin``   internet -> ENI -> instance -> profile -> role -> admin
  * ``to_crown``   ... role -> a crown data store (S3, RDS or DynamoDB)
  * ``cross_acct`` ... role -> CAN_ASSUME -> a role in another account -> its admin
  * ``public``     internet -> a public crown bucket, directly
  * ``funnel``     several exposed instances -> ONE shared role -> a crown store of its
                   own. The shared role is the planted choke point, and it fully blocks
                   that store.
  * ``cross_cloud`` an AWS role -> CAN_ASSUME -> a GCP service account -> a GCS bucket,
                   scored with a vocabulary that knows both clouds (``MIXED``)
  * ``conditioned`` ``to_admin`` whose privilege-escalation hop carries a condition

Non-AWS kinds are not registered in ``cnapp_kinds`` until their provider lands, so the
GCP side uses a vocabulary built here, as tests/test_cnapp_correlate.py already does.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Tuple

from engine import cnapp_correlate as C
from engine.aws_graph import SecurityGraph

INTERNET = "internet"

#: The AWS vocabulary plus the GCP kinds the cross-cloud shape uses.
MIXED = C.Vocabulary(
    providers=("aws", "gcp"), edge_roles=dict(C.AWS.edge_roles),
    public_crown_kinds=C.AWS.public_crown_kinds | {"GcsBucket"},
    object_store_kinds=C.AWS.object_store_kinds | {"GcsBucket"},
    exploit_kinds=C.AWS.exploit_kinds | {"GceInstance"},
    image_kinds=C.AWS.image_kinds | {"ArtifactImage"},
    exclude_kinds=C.AWS.exclude_kinds | {"GcsBucket"},
    remediation_hints=dict(C.AWS.remediation_hints))

PLANTED_SHAPES = ("to_admin", "to_crown", "cross_acct", "public", "funnel", "cross_cloud",
                  "conditioned")
DECOY_SHAPES = ("unexposed", "missing_hop", "annotation_hop", "not_crown", "reversed",
                "unexploited")


@dataclass
class Estate:
    graph: SecurityGraph
    admins: FrozenSet[str]
    planted: FrozenSet[Tuple[str, ...]]
    #: the planted paths the engine must flag conditioned (and only these)
    conditioned: FrozenSet[Tuple[str, ...]] = frozenset()
    #: funnel role -> (the paths it carries, the store only it reaches)
    funnels: Dict[str, Tuple[int, str]] = field(default_factory=dict)
    shapes: Dict[str, int] = field(default_factory=dict)
    accounts: Tuple[str, ...] = ()


class _Builder:
    def __init__(self, rng: random.Random, accounts: List[str]):
        self.g = SecurityGraph()
        self.g.add_node(INTERNET, "InternetSource")
        self.rng, self.accounts, self.n = rng, accounts, 0
        self.planted, self.conditioned, self.funnels, self.shapes = set(), set(), {}, {}
        for a in accounts:
            self.g.add_node(self.admin(a), "AdminCapability", account=a)

    @staticmethod
    def admin(acct: str) -> str:
        return f"capability:admin:{acct}"

    def tag(self) -> str:
        self.n += 1
        return f"{self.n:04d}"

    def node(self, nid: str, kind: str, **props) -> str:
        self.g.add_node(nid, kind, **props)
        return nid

    def edge(self, src: str, dst: str, kind: str, **props) -> None:
        self.g.add_edge(src, dst, kind, conditioned=False, **props)

    def workload(self, acct: str, *, exposed=True, role=None, role_edge="HAS_ROLE",
                 drop_profile_hop=False, vulnerable=False) -> List[str]:
        """internet -> ENI -> instance -> profile -> role; returns the node sequence.
        ``vulnerable`` gives the instance a KEV vulnerability (not a path hop)."""
        t = self.tag()
        eni = self.node(f"arn:aws:ec2:us-east-1:{acct}:network-interface/eni-{t}",
                        "NetworkInterface")
        ec2 = self.node(f"arn:aws:ec2:us-east-1:{acct}:instance/i-{t}", "EC2Instance")
        if vulnerable:
            cve = self.node(f"CVE-2024-{1000 + self.n}", "Vulnerability")
            self.g.add_edge(ec2, cve, "HAS_VULN", kev=True, cve=cve)
        prof = self.node(f"arn:aws:iam::{acct}:instance-profile/p-{t}", "InstanceProfile")
        role = role or self.node(f"arn:aws:iam::{acct}:role/r-{t}", "IAMRole")
        if exposed:
            self.edge(INTERNET, eni, "EXPOSED_TO", ports="tcp/443")
        else:
            self.edge(INTERNET, eni, "OBSERVED_FROM")      # not an attack-path edge
        self.edge(eni, ec2, "ATTACHED_TO")
        self.edge(ec2, prof, "HAS_INSTANCE_PROFILE")
        if not drop_profile_hop:
            self.edge(prof, role, role_edge)
        return [INTERNET, eni, ec2, prof, role]

    def store(self, acct: str, *, crown=True) -> str:
        t = self.tag()
        kind = self.rng.choice(("S3Bucket", "RDSInstance", "DynamoDBTable"))
        nid = {"S3Bucket": f"arn:aws:s3:::crown-{t}",
               "RDSInstance": f"arn:aws:rds:us-east-1:{acct}:db:db-{t}",
               "DynamoDBTable": f"arn:aws:dynamodb:us-east-1:{acct}:table/t-{t}"}[kind]
        return self.node(nid, kind, **({"crown_jewel": True} if crown else {}))

    def plant(self, shape: str, path: List[str]) -> None:
        self.planted.add(tuple(path))
        self.shapes[shape] = self.shapes.get(shape, 0) + 1

    # ── planted ──────────────────────────────────────────────────────────────
    def to_admin(self, acct):
        p = self.workload(acct)
        self.edge(p[-1], self.admin(acct), "CAN_PRIVESC_TO")
        self.plant("to_admin", p + [self.admin(acct)])

    def to_crown(self, acct):
        p = self.workload(acct, vulnerable=True)
        s = self.store(acct)
        self.edge(p[-1], s, "CAN_READ_DATA")
        self.plant("to_crown", p + [s])

    def cross_acct(self, acct):
        other = self.rng.choice([a for a in self.accounts if a != acct])
        p = self.workload(acct)
        target = self.node(f"arn:aws:iam::{other}:role/x-{self.tag()}", "IAMRole")
        self.edge(p[-1], target, "CAN_ASSUME")
        self.edge(target, self.admin(other), "CAN_PRIVESC_TO")
        self.plant("cross_acct", p + [target, self.admin(other)])

    def public(self, acct):
        b = self.node(f"arn:aws:s3:::public-{self.tag()}", "S3Bucket", crown_jewel=True,
                      public=True)
        self.edge(INTERNET, b, "EXPOSED_TO")
        self.plant("public", [INTERNET, b])

    def funnel(self, acct):
        shared = self.node(f"arn:aws:iam::{acct}:role/funnel-{self.tag()}", "IAMRole")
        s = self.store(acct)
        self.edge(shared, s, "CAN_READ_DATA")
        k = self.rng.randint(2, 4)
        for _ in range(k):
            self.plant("funnel", self.workload(acct, role=shared, vulnerable=True) + [s])
        self.funnels[shared] = (k, s)

    def conditioned_hop(self, acct):
        p = self.workload(acct)
        self.g.add_edge(p[-1], self.admin(acct), "CAN_PRIVESC_TO", conditioned=True)
        self.plant("conditioned", p + [self.admin(acct)])
        self.conditioned.add(tuple(p + [self.admin(acct)]))

    def cross_cloud(self, acct):
        p = self.workload(acct, vulnerable=True)
        t = self.tag()
        sa = self.node(f"//iam.googleapis.com/projects/p-{t}/serviceAccounts/sa-{t}",
                       "GcpServiceAccount")
        b = self.node(f"//storage.googleapis.com/projects/_/buckets/gcs-{t}", "GcsBucket",
                      crown_jewel=True)
        self.edge(p[-1], sa, "CAN_ASSUME")
        self.edge(sa, b, "CAN_READ_DATA")
        self.plant("cross_cloud", p + [sa, b])

    # ── decoys: one thing wrong each ─────────────────────────────────────────
    def decoy(self, shape, acct):
        self.shapes["decoy:" + shape] = self.shapes.get("decoy:" + shape, 0) + 1
        if shape == "unexposed":
            p = self.workload(acct, exposed=False)
            self.edge(p[-1], self.admin(acct), "CAN_PRIVESC_TO")
        elif shape == "missing_hop":
            p = self.workload(acct, drop_profile_hop=True, vulnerable=True)
            self.edge(p[-1], self.store(acct), "CAN_READ_DATA")
        elif shape == "annotation_hop":
            p = self.workload(acct, role_edge="RUNS_IMAGE")
            self.edge(p[-1], self.admin(acct), "CAN_PRIVESC_TO")
        elif shape == "not_crown":
            p = self.workload(acct, vulnerable=True)
            self.edge(p[-1], self.store(acct, crown=False), "CAN_READ_DATA")
        elif shape == "reversed":
            p = self.workload(acct, vulnerable=True)
            self.edge(self.store(acct), p[-1], "CAN_READ_DATA")
        elif shape == "unexploited":
            p = self.workload(acct)
            self.edge(p[-1], self.store(acct), "CAN_READ_DATA")
        else:
            raise ValueError(shape)


#: The shapes an AWS-only estate is built from (no GCP side), for the hub's AWS view.
AWS_SHAPES = tuple(s for s in PLANTED_SHAPES if s != "cross_cloud")


def generate(seed: int, *, accounts: int = 3, planted: int = 10, decoys: int = 10,
             shapes: Tuple[str, ...] = PLANTED_SHAPES) -> Estate:
    """A seeded estate. Every shape appears at least once (when there are enough slots),
    so a seed range covers them all. ``shapes`` narrows the planted ones (the default is
    every shape, and gives the same estate as before the parameter existed)."""
    rng = random.Random(seed)
    accts = [f"{seed % 97:03d}{i:09d}" for i in range(accounts)]
    b = _Builder(rng, accts)
    pool = tuple(shapes)
    shapes = list(pool) + [rng.choice(pool) for _ in range(max(0, planted - len(pool)))]
    for shape in shapes[:planted]:
        getattr(b, "conditioned_hop" if shape == "conditioned" else shape)(rng.choice(accts))
    kinds = list(DECOY_SHAPES) + [rng.choice(DECOY_SHAPES)
                                  for _ in range(max(0, decoys - len(DECOY_SHAPES)))]
    for shape in kinds[:decoys]:
        b.decoy(shape, rng.choice(accts))
    return Estate(graph=b.g, admins=frozenset(b.admin(a) for a in accts),
                  planted=frozenset(b.planted), conditioned=frozenset(b.conditioned),
                  funnels=b.funnels, shapes=b.shapes, accounts=tuple(accts))


def account_of(node_id: str) -> str:
    """The AWS account a synthetic node belongs to, or '' (the internet, a bucket, a CVE)."""
    if node_id.startswith("capability:admin:"):
        return node_id.rsplit(":", 1)[1]
    parts = node_id.split(":")
    return parts[4] if node_id.startswith("arn:") and len(parts) > 4 else ""


def split_by_account(est: Estate) -> Dict[str, dict]:
    """The estate as the per-account graphs a hub stores, one ``to_dict`` per account.
    Each edge lives in its source's account (else its target's, else the first account),
    with both endpoints, so the union of the parts is the estate."""
    parts = {a: SecurityGraph() for a in est.accounts}
    g = est.graph
    placed = set()
    for e in g.edges():
        a = account_of(e["src"]) or account_of(e["dst"]) or est.accounts[0]
        part = parts[a]
        for nid in (e["src"], e["dst"]):
            n = g.node(nid)
            if part.node(nid) is None:
                part.add_node(nid, n["kind"], **n["props"])
            placed.add(nid)
        part.add_edge(e["src"], e["dst"], e["kind"], **e["props"])
    for n in g.nodes():
        if n["id"] not in placed:
            parts[account_of(n["id"]) or est.accounts[0]].add_node(n["id"], n["kind"],
                                                                 **n["props"])
    return {a: p.to_dict() for a, p in parts.items()}


def unconditioned(edge) -> bool:
    return not edge["props"].get("conditioned") and not edge["props"].get("has_condition")


def reachable_without(g, removed: str, target: str, path_edges) -> bool:
    """Brute force: can the internet still reach ``target`` once ``removed`` is gone?
    Conditioned hops count, as they do in the scanner's own dominance check."""
    seen, todo = {INTERNET}, [INTERNET]
    while todo:
        n = todo.pop()
        for e in g.edges():
            if e["src"] == n and e["kind"] in path_edges \
                    and e["dst"] != removed and e["dst"] not in seen:
                seen.add(e["dst"])
                todo.append(e["dst"])
    return target in seen
