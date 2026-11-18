"""A synthetic multi-cloud workspace with planted CROSS-CLOUD attack paths (Phase 2 gate of
docs/MULTICLOUD_ROADMAP.md, §9 "Testing without live accounts").

Each scope's graph is built in the shape its scan stores (the props are the ones
tests/test_cnapp_stitch_facts.py checks the real builders write). No single graph holds a
cross-cloud edge: every one is the stitcher's to draw, so what comes back is what
``engine/cnapp_stitch`` found.

Every PLANTED chain is built from nodes of its own and has exactly one route, so the set
of planted node sequences is the ground truth by construction. Every DECOY is one of those
chains with exactly one thing wrong, so a decoy that yields a path is a stitcher that
invented one.

A shape that the stitcher's rules make reachable by MANY parties is kept in a scope of its
own, or its one route would not be one: "any principal of an AWS account" lives in an
account with a single role, and "any identity of a tenant" in a tenant with a single
identity.

Planted shapes:
  * ``ci_any_aws``     internet -> any GitHub workflow -> role (no subject test) -> admin
  * ``ci_unrecorded``  the same role scanned WITHOUT its federation facts, its trust
                       carrying a condition nobody recorded (CONDITIONED)
  * ``ci_tenant_wild`` a role whose subject pattern wildcards the tenant (``repo:*``)
  * ``ci_any_gcp``     internet -> any GitHub workflow -> provider (no condition) ->
                       service account -> project admin
  * ``azure_to_aws``   exposed VM -> managed identity -> role naming its object id -> admin
  * ``gcp_to_aws``     exposed instance -> service account -> role naming its unique id
  * ``gcp_to_azure``   exposed instance -> service account -> managed identity whose
                       federated credential names its unique id -> subscription admin
  * ``aws_to_gcp``     exposed EC2 -> role -> its account -> an AWS provider bound to the
                       whole pool -> service account -> project admin
  * ``tenant_to_aws``  exposed VM -> identity -> any identity of its tenant -> role
                       trusting the whole tenant -> admin
  * ``k8s_to_azure``   pod -> ServiceAccount -> managed identity (``cnapp_join``'s edge)
  * ``k8s_to_aws``     pod -> ServiceAccount -> role naming its subject (CONDITIONED: the
                       pod's audience is not evaluated)
  * ``aws_to_gcp_narrowed``  ``aws_to_gcp`` whose pool member is narrowed (CONDITIONED)

Decoys (no path may come back; where the trust could not be matched, an open boundary must):
  ``wrong_subject``, ``other_tenant``, ``pinned_subject``, ``pinned_provider``,
  ``repo_scoped``, ``unconnected_account``, ``inactive_provider``, ``no_admin``,
  ``unexposed``, ``unread_issuer``, ``unconnected_cluster``, ``annotation_only``.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from engine import cnapp_stitch as X
from engine.aws_graph import SecurityGraph

INTERNET = "internet"
GITHUB = "token.actions.githubusercontent.com"
T1 = "0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55"
#: nobody's: an unconnected tenant, account and cluster
T_NOBODY = "99999999-9999-4999-8999-999999999999"
A_NOBODY = "999900009999"
ISSUER_NOBODY = "https://oidc.nobody.invalid/cluster"
TOKEN_EXCHANGE = "api://AzureADTokenExchange"

PLANTED_SHAPES = ("ci_any_aws", "ci_unrecorded", "ci_tenant_wild", "ci_any_gcp",
                  "azure_to_aws", "gcp_to_aws", "gcp_to_azure",
                  "aws_to_gcp", "tenant_to_aws", "k8s_to_azure", "k8s_to_aws",
                  "aws_to_gcp_narrowed", "k8s_to_gke")
DECOY_SHAPES = ("wrong_subject", "other_tenant", "pinned_subject", "pinned_provider",
                "repo_scoped", "unconnected_account", "inactive_provider", "no_admin",
                "unexposed", "unread_issuer", "unconnected_cluster", "annotation_only",
                "org_pattern", "literal_star", "negated_subject", "contradiction",
                "group_three_clouds", "group_wrong_id", "group_other_set",
                "group_unconnected_account", "group_lookalike_role",
                "gke_other_cluster", "gke_wrong_account")
#: decoys whose trust the stitcher must report as an open boundary on this node kind
BOUNDARY_DECOYS = ("wrong_subject", "other_tenant", "pinned_provider", "repo_scoped",
                   "unconnected_account", "unread_issuer", "unconnected_cluster",
                   "negated_subject", "group_wrong_id", "group_other_set",
                   "group_unconnected_account", "group_lookalike_role",
                   "gke_other_cluster", "gke_wrong_account")


@dataclass
class Estate:
    aws: Dict[str, dict]
    scopes: Dict[str, dict]
    #: planted node sequence -> whether the path is conditioned
    planted: Dict[Tuple[str, ...], bool] = field(default_factory=dict)
    #: the trust targets that must come back as open boundaries, and no others
    boundaries: Set[str] = field(default_factory=set)
    shapes: Dict[str, int] = field(default_factory=dict)
    #: planted identity-provider group node -> the clouds it must reach admin in
    groups: Dict[str, Tuple[str, ...]] = field(default_factory=dict)

    def analyze(self):
        return X.analyze(self.aws, self.scopes)


class _Builder:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.n = 0
        self.graphs: Dict[str, SecurityGraph] = {}
        self.aws_accounts: Set[str] = set()
        self.planted: Dict[Tuple[str, ...], bool] = {}
        self.boundaries: Set[str] = set()
        self.shapes: Dict[str, int] = {}
        self.groups: Dict[str, Tuple[str, ...]] = {}

    # ── ids ──
    def uid(self, label: str) -> str:
        self.n += 1
        return f"{label}-{self.n}-{self.rng.randrange(10 ** 6):06d}"

    def account(self) -> str:
        """A fresh AWS account, with its admin capability."""
        self.n += 1
        acct = f"{100000000000 + self.n * 7919 + self.rng.randrange(1000):012d}"
        self.aws_accounts.add(acct)
        self.g(acct).add_node(f"capability:admin:{acct}", "AdminCapability", account=acct)
        return acct

    def tenant(self) -> str:
        self.n += 1
        return f"{self.rng.randrange(16 ** 8):08x}-0000-4000-8000-{self.n:012d}"

    def g(self, scope: str) -> SecurityGraph:
        return self.graphs.setdefault(scope, SecurityGraph())

    # ── AWS ──
    def role(self, acct: str, *, facts=None, legacy: str = "", admin: bool = True,
             exposed: bool = False) -> Tuple[str, List[str]]:
        """A role, and the node chain from the internet to it when ``exposed``."""
        g, name = self.g(acct), self.uid("role")
        arn = f"arn:aws:iam::{acct}:role/{name}"
        g.add_node(arn, "IAMRole", name=name, account=acct, federated_trusts=facts)
        if admin:
            g.add_edge(arn, f"capability:admin:{acct}", "CAN_PRIVESC_TO", conditioned=False,
                       rules=["IAMPE-19"])
        if legacy:
            # all a scan without --federation-facts leaves: the class of the subject
            # test, and that the trust carries SOME condition
            g.add_node("federated:" + GITHUB, "FederatedPrincipal", provider=GITHUB,
                       provider_type="oidc", public=True)
            g.add_edge("federated:" + GITHUB, arn, "FEDERATED_CAN_ASSUME",
                       has_condition=True, sub_scope=legacy)
        chain: List[str] = []
        if exposed:
            # The instance runs as the role directly. An instance profile is left out on
            # purpose: "any principal of the account" counts a profile as one, which
            # would give the aws_to_gcp chain a second route around its role.
            inst = f"arn:aws:ec2:us-east-1:{acct}:instance/i-{self.uid('i')}"
            g.add_node(inst, "EC2Instance")
            g.add_edge(INTERNET, inst, "EXPOSED_TO", conditioned=False)
            g.add_edge(inst, arn, "HAS_ROLE")
            chain = [INTERNET, inst]
        return arn, chain

    # ── Azure ──
    def azure_scope(self) -> Tuple[str, str]:
        sub = self.uid("sub")
        scope = f"azure.sub.{sub}"
        admin = f"ow:azure:admin:{scope}"
        self.g(scope).add_node(admin, "AdminCapability", scope=scope)
        return scope, admin

    def identity(self, scope: str, tenant: str, *, fics=(), owner: bool = False,
                 exposed: bool = False) -> Tuple[str, str, List[str]]:
        """(node, object id, the chain from the internet to it when ``exposed``)."""
        g, pid = self.g(scope), self.uid("pid")
        ident = f"ow:azure:principal:{pid}"
        g.add_node(ident, "AzureManagedIdentity", principal_id=pid, tenant_id=tenant,
                   federated_subjects=[{"issuer": i, "subject": s, "fic_name": n,
                                        "audiences": [TOKEN_EXCHANGE]}
                                       for (n, i, s) in fics] or None)
        if owner:
            g.add_edge(ident, f"ow:azure:admin:{scope}", "CAN_PRIVESC_TO", conditioned=False)
        chain: List[str] = []
        if exposed:
            vm = f"/subscriptions/{scope}/vm/{self.uid('vm')}"
            g.add_node(vm, "AzureVM")
            g.add_edge(INTERNET, vm, "EXPOSED_TO", conditioned=False)
            g.add_edge(vm, ident, "HAS_ROLE", conditioned=False, via="instance metadata")
            chain = [INTERNET, vm]
        return ident, pid, chain

    # ── Google Cloud ──
    def gcp_scope(self) -> Tuple[str, str]:
        project = self.uid("prj")
        scope = f"gcp.project.{project}"
        admin = f"ow:gcp:admin:{scope}"
        self.g(scope).add_node(admin, "AdminCapability", scope=scope)
        return scope, admin

    def service_account(self, scope: str, *, owner: bool = False, exposed: bool = False
                        ) -> Tuple[str, str, List[str]]:
        g = self.g(scope)
        uid = f"1{self.rng.randrange(10 ** 14):014d}{self.n:03d}"
        self.n += 1
        sa = f"ow:gcp:sa:{self.uid('sa')}@p.iam.gserviceaccount.com"
        g.add_node(sa, "GcpServiceAccount", unique_id=uid)
        if owner:
            g.add_edge(sa, f"ow:gcp:admin:{scope}", "CAN_PRIVESC_TO", conditioned=False)
        chain: List[str] = []
        if exposed:
            inst = f"//compute.googleapis.com/{scope}/instances/{self.uid('vm')}"
            g.add_node(inst, "GceInstance")
            g.add_edge(INTERNET, inst, "EXPOSED_TO", conditioned=False)
            g.add_edge(inst, sa, "HAS_ROLE", conditioned=False)
            chain = [INTERNET, inst]
        return sa, uid, chain

    def provider(self, scope: str, sa: str, *, binding: str = "whole", entry: bool = False,
                 **props) -> str:
        """A workload identity pool provider bound to ``sa``, drawn as the GCP scan draws
        it: an entry with its own unconditioned edge when it admits anyone, otherwise a
        gated (``whole``) or genuinely conditioned (``narrowed``) edge."""
        g = self.g(scope)
        nid = (f"//iam.googleapis.com/projects/{self.n}/locations/global/"
               f"workloadIdentityPools/{self.uid('pool')}/providers/p")
        g.add_node(nid, "GcpWorkloadIdentityProvider", **{"active": True, **props})
        if entry:
            g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=False)
            g.add_edge(nid, sa, "CAN_ASSUME", conditioned=False)
        elif binding == "whole":
            g.add_edge(nid, sa, "CAN_ASSUME", conditioned=True, gate="provider")
        else:
            g.add_edge(nid, sa, "CAN_ASSUME", conditioned=True)
        return nid

    # ── Kubernetes ──
    def cluster(self, *, issuer: str = "") -> Tuple[str, str, str]:
        uid = self.uid("cl")
        scope = f"k8s.cluster.{uid}"
        issuer = issuer if issuer != "" else f"https://oidc.{uid}.invalid/cluster"
        self.g(scope).add_node(f"k8s:{uid}:admin", "KubeAdminCapability",
                               issuer=issuer or None, cluster_uid=uid)
        return scope, uid, issuer

    def pod(self, scope: str, uid: str, issuer, *, annotation: str = "") -> Tuple[str, str, str]:
        """(pod, service account, the account's subject)."""
        g, name = self.g(scope), self.uid("sa")
        subject = f"system:serviceaccount:app:{name}"
        sa, pod = f"k8s:{uid}:app:ServiceAccount:{name}", f"k8s:{uid}:app:Pod:{name}"
        g.add_node(sa, "KubeServiceAccount", cluster_issuer=issuer or None,
                   wi_subject=subject, wi_client_id=annotation or None)
        g.add_node(pod, "KubePod")
        g.add_edge(pod, sa, "HAS_ROLE", conditioned=False,
                   exchange_audiences=[TOKEN_EXCHANGE])
        return pod, sa, subject

    # ── the shared identity provider ──
    def entra_group(self, scope: str, tenant: str, *, owner: bool = True) -> Tuple[str, str]:
        """(node, object id) of a group the directory read, an Owner here when asked."""
        self.n += 1
        gid = f"{self.rng.randrange(16 ** 8):08x}-aaaa-4000-8000-{self.n:012d}"
        node = f"ow:azure:group:{gid}"
        self.g(scope).add_node(node, "EntraGroup", principal_id=gid, tenant_id=tenant,
                               members_read=True, member_count=4, user_count=3)
        if owner:
            self.g(scope).add_edge(node, f"ow:azure:admin:{scope}", "CAN_PRIVESC_TO",
                                   conditioned=False)
        return node, gid

    def identity_center_group(self, home: str, external_id: str,
                              assignments: List[Tuple[str, str]]) -> str:
        key = f"d-{self.uid('store')}:{self.uid('g')}"
        nid = f"identitystore:{key.replace(':', ':group:')}@{home}"
        self.g(home).add_node(
            nid, "IdentityCenterGroup", name=self.uid("grp"), account=home, group_key=key,
            external_ids=[external_id] if external_id else [],
            assignments=[{"account": a, "permission_set": p} for a, p in assignments],
            assignments_read=True)
        return nid

    def sso_role(self, acct: str, permission_set: str, *, admin: bool = True) -> str:
        name = f"AWSReservedSSO_{permission_set}_{self.rng.randrange(16 ** 16):016x}"
        arn = f"arn:aws:iam::{acct}:role/aws-reserved/sso.amazonaws.com/{name}"
        self.g(acct).add_node(arn, "IAMRole", name=name, account=acct, federated_trusts=[])
        if admin:
            self.g(acct).add_edge(arn, f"capability:admin:{acct}", "CAN_PRIVESC_TO",
                                  conditioned=False)
        return arn

    def workforce_group(self, scope: str, group_id: str, *, owner: bool = True) -> str:
        member = ("principalSet://iam.googleapis.com/locations/global/workforcePools/"
                  f"{self.uid('pool')}/group/{group_id}")
        nid = f"ow:gcp:workforce:{member}"
        self.g(scope).add_node(nid, "GcpWorkforceGroup", group_id=group_id, member=member)
        if owner:
            self.g(scope).add_edge(nid, f"ow:gcp:admin:{scope}", "CAN_PRIVESC_TO",
                                   conditioned=False)
        return nid

    def plant(self, shape: str, nodes: List[str], conditioned: bool = False) -> None:
        self.planted[tuple(nodes)] = conditioned
        self.shapes[shape] = self.shapes.get(shape, 0) + 1

    def decoy(self, shape: str, boundary: str = "") -> None:
        if boundary:
            self.boundaries.add(boundary)
        self.shapes[shape] = self.shapes.get(shape, 0) + 1


def _facts(issuer, *, subjects=(), patterns=(), pinned=False):
    row = {"issuer": issuer, "subjects": list(subjects), "patterns": list(patterns),
           "other_conditions": [issuer + ":sub"] if pinned else []}
    if pinned:
        row["subject_unevaluated"] = True
    return [row]


def build(seed: int = 0) -> Estate:
    b = _Builder(seed)
    any_github = X.subject_node(GITHUB, X.ANY)
    shared_aws = [b.account(), b.account()]
    az_scope, az_admin = b.azure_scope()
    gcp_scope, gcp_admin = b.gcp_scope()
    k_scope, k_uid, k_issuer = b.cluster()

    def ci_any_aws():
        acct = b.rng.choice(shared_aws)
        role, _ = b.role(acct, facts=_facts(GITHUB))
        b.plant("ci_any_aws", [INTERNET, any_github, role, f"capability:admin:{acct}"])

    def ci_unrecorded():
        acct = b.rng.choice(shared_aws)
        role, _ = b.role(acct, legacy="open")
        b.plant("ci_unrecorded", [INTERNET, any_github, role, f"capability:admin:{acct}"],
                True)

    def ci_tenant_wild():
        acct = b.rng.choice(shared_aws)
        role, _ = b.role(acct, facts=_facts(GITHUB, patterns=["repo:*"]))
        b.plant("ci_tenant_wild", [INTERNET, any_github, role, f"capability:admin:{acct}"])

    def ci_any_gcp():
        sa, _uid, _ = b.service_account(gcp_scope, owner=True)
        prov = b.provider(gcp_scope, sa, entry=True, provider_type="oidc",
                          issuer="https://" + GITHUB)
        b.plant("ci_any_gcp", [INTERNET, any_github, prov, sa, gcp_admin])

    def azure_to_aws():
        ident, pid, chain = b.identity(az_scope, T1, exposed=True)
        acct = b.rng.choice(shared_aws)
        role, _ = b.role(acct, facts=_facts(f"entra:{T1}", subjects=[pid]))
        b.plant("azure_to_aws", chain + [ident, role, f"capability:admin:{acct}"])

    def gcp_to_aws():
        sa, uid, chain = b.service_account(gcp_scope, exposed=True)
        acct = b.rng.choice(shared_aws)
        role, _ = b.role(acct, facts=_facts(X.GOOGLE, subjects=[uid]))
        b.plant("gcp_to_aws", chain + [sa, role, f"capability:admin:{acct}"])

    def gcp_to_azure():
        sa, uid, chain = b.service_account(gcp_scope, exposed=True)
        ident, _pid, _ = b.identity(az_scope, T1, owner=True,
                                    fics=[("gcp", "https://accounts.google.com", uid)])
        b.plant("gcp_to_azure", chain + [sa, ident, az_admin])

    def aws_to_gcp(narrowed=False):
        acct = b.account()                       # an account of its own: one principal
        role, chain = b.role(acct, admin=False, exposed=True)
        sa, _uid, _ = b.service_account(gcp_scope, owner=True)
        prov = b.provider(gcp_scope, sa, provider_type="aws", aws_account=acct,
                          binding="narrowed" if narrowed else "whole")
        b.plant("aws_to_gcp_narrowed" if narrowed else "aws_to_gcp",
                chain + [role, f"{acct}:root-estate", prov, sa, gcp_admin], narrowed)

    def tenant_to_aws():
        tenant = b.tenant()                      # a tenant of its own: one identity
        scope, _admin = b.azure_scope()
        ident, _pid, chain = b.identity(scope, tenant, exposed=True)
        acct = b.rng.choice(shared_aws)
        role, _ = b.role(acct, facts=_facts(f"entra:{tenant}"))
        b.plant("tenant_to_aws", chain + [ident, X.subject_node(f"entra:{tenant}", X.ANY),
                                          role, f"capability:admin:{acct}"])

    def k8s_to_azure():
        pod, sa, subject = b.pod(k_scope, k_uid, k_issuer)
        ident, _pid, _ = b.identity(az_scope, T1, owner=True,
                                    fics=[("k8s", k_issuer, subject)])
        b.plant("k8s_to_azure", [pod, sa, ident, az_admin])

    def k8s_to_aws():
        pod, sa, subject = b.pod(k_scope, k_uid, k_issuer)
        acct = b.rng.choice(shared_aws)
        role, _ = b.role(acct, facts=_facts(X.issuer_key(k_issuer), subjects=[subject]))
        b.plant("k8s_to_aws", [pod, sa, role, f"capability:admin:{acct}"], True)

    def _gke_trust(issuer, subject):
        """What the GCP scan states on a service account a GKE Workload Identity binding
        names (engine/gcp_graph): the cluster's issuer and the ServiceAccount's subject."""
        return {"pool": "prj.svc.id.goog", "role": "roles/iam.workloadIdentityUser",
                "issuer": X.issuer_key(issuer), "subject": subject, "cluster": "c"}

    def k8s_to_gke():
        """A pod's ServiceAccount is bound to a Google service account that owns the
        project. GKE exchanges the token itself: no audience condition."""
        pod, ksa, subject = b.pod(k_scope, k_uid, k_issuer)
        sa, _uid, _ = b.service_account(gcp_scope, owner=True)
        b.g(gcp_scope).add_node(sa, "GcpServiceAccount",
                                gke_trusts=[_gke_trust(k_issuer, subject)])
        b.plant("k8s_to_gke", [pod, ksa, sa, gcp_admin])

    def gke_other_cluster():
        """The binding names a cluster nobody connected."""
        sa, _uid, _ = b.service_account(gcp_scope, owner=True)
        b.g(gcp_scope).add_node(sa, "GcpServiceAccount", gke_trusts=[_gke_trust(
            "https://container.nobody.invalid/v1/projects/p/locations/l/clusters/c",
            f"system:serviceaccount:app:{b.uid('sa')}")])
        b.decoy("gke_other_cluster", sa)

    def gke_wrong_account():
        """The right cluster, a ServiceAccount it does not hold."""
        b.pod(k_scope, k_uid, k_issuer)
        sa, _uid, _ = b.service_account(gcp_scope, owner=True)
        b.g(gcp_scope).add_node(sa, "GcpServiceAccount", gke_trusts=[_gke_trust(
            k_issuer, f"system:serviceaccount:app:{b.uid('absent')}")])
        b.decoy("gke_wrong_account", sa)

    # ── decoys: one thing wrong each ──
    def wrong_subject():
        b.identity(az_scope, T1, exposed=True)
        role, _ = b.role(b.rng.choice(shared_aws),
                         facts=_facts(f"entra:{T1}", subjects=[b.uid("not-a-pid")]))
        b.decoy("wrong_subject", role)

    def other_tenant():
        b.identity(az_scope, T1, exposed=True)
        role, _ = b.role(b.rng.choice(shared_aws),
                         facts=_facts(f"entra:{T_NOBODY}", subjects=[b.uid("pid")]))
        b.decoy("other_tenant", role)

    def pinned_subject():
        b.role(b.rng.choice(shared_aws),
               facts=_facts(GITHUB, subjects=[f"repo:acme/{b.uid('repo')}:ref:refs/heads/main"]))
        b.decoy("pinned_subject")

    def pinned_provider():
        sa, _uid, _ = b.service_account(gcp_scope, owner=True)
        prov = b.provider(gcp_scope, sa, provider_type="oidc", issuer="https://" + GITHUB,
                          attribute_condition="assertion.repository_owner=='acme'")
        b.decoy("pinned_provider", prov)

    def repo_scoped():
        role, _ = b.role(b.rng.choice(shared_aws), legacy="branch-wildcard")
        b.decoy("repo_scoped", role)

    def unconnected_account():
        sa, _uid, _ = b.service_account(gcp_scope, owner=True)
        prov = b.provider(gcp_scope, sa, provider_type="aws", aws_account=A_NOBODY)
        b.decoy("unconnected_account", prov)

    def inactive_provider():
        acct = b.account()
        b.role(acct, admin=False, exposed=True)
        sa, _uid, _ = b.service_account(gcp_scope, owner=True)
        b.provider(gcp_scope, sa, provider_type="aws", aws_account=acct, active=False)
        b.decoy("inactive_provider")

    def no_admin():
        ident, pid, _ = b.identity(az_scope, T1, exposed=True)
        b.role(b.rng.choice(shared_aws), admin=False,
               facts=_facts(f"entra:{T1}", subjects=[pid]))
        b.decoy("no_admin")

    def unexposed():
        ident, pid, _ = b.identity(az_scope, T1)
        b.role(b.rng.choice(shared_aws), facts=_facts(f"entra:{T1}", subjects=[pid]))
        b.decoy("unexposed")

    def unread_issuer():
        scope, uid, _ = b.cluster(issuer=None)
        _pod, _sa, subject = b.pod(scope, uid, None)
        role, _ = b.role(b.rng.choice(shared_aws),
                         facts=_facts("oidc.unread.invalid/cluster", subjects=[subject]))
        b.decoy("unread_issuer", role)

    def unconnected_cluster():
        ident, _pid, _ = b.identity(az_scope, T1, owner=True, fics=[
            ("k8s", ISSUER_NOBODY, f"system:serviceaccount:app:{b.uid('sa')}")])
        b.decoy("unconnected_cluster", ident)

    # ── the shared identity provider: groups reach, and start no path ──
    def group_three_clouds():
        """The gate's second path: one Entra group, admin in Azure, AWS and Google."""
        node, gid = b.entra_group(az_scope, T1)
        acct = b.rng.choice(shared_aws)
        b.identity_center_group(shared_aws[0], gid, [(acct, "Admin")])
        b.sso_role(acct, "Admin")
        b.workforce_group(gcp_scope, gid)
        b.groups[node] = ("aws", "azure", "gcp")
        b.decoy("group_three_clouds")

    def group_wrong_id():
        """Identity Center names another group's id: nothing is joined, and it is said."""
        b.entra_group(az_scope, T1)
        acct = b.rng.choice(shared_aws)
        nid = b.identity_center_group(
            shared_aws[0], f"{b.rng.randrange(16 ** 8):08x}-bbbb-4000-8000-000000000000",
            [(acct, "Admin")])
        b.sso_role(acct, "Admin")
        b.decoy("group_wrong_id", nid)

    def group_other_set():
        """The group is assigned ReadOnly; the account's Admin role is not its role."""
        node, gid = b.entra_group(az_scope, T1, owner=False)
        acct = b.rng.choice(shared_aws)
        nid = b.identity_center_group(shared_aws[0], gid, [(acct, "ReadOnly")])
        b.sso_role(acct, "ReadOnly_Extra")
        b.groups[node] = ()
        b.decoy("group_other_set", nid)

    def group_lookalike_role():
        """The account holds a role NAMED like Identity Center's, on a path of its own."""
        node, gid = b.entra_group(az_scope, T1, owner=False)
        acct = b.rng.choice(shared_aws)
        nid = b.identity_center_group(shared_aws[0], gid, [(acct, "Power")])
        name = f"AWSReservedSSO_Power_{b.rng.randrange(16 ** 16):016x}"
        arn = f"arn:aws:iam::{acct}:role/team/{name}"
        b.g(acct).add_node(arn, "IAMRole", name=name, account=acct, federated_trusts=[])
        b.g(acct).add_edge(arn, f"capability:admin:{acct}", "CAN_PRIVESC_TO",
                           conditioned=False)
        b.groups[node] = ()
        b.decoy("group_lookalike_role", nid)

    def group_unconnected_account():
        node, gid = b.entra_group(az_scope, T1)
        nid = b.identity_center_group(shared_aws[0], gid, [(A_NOBODY, "Admin")])
        b.groups[node] = ("azure",)
        b.decoy("group_unconnected_account", nid)

    def org_pattern():
        """A pattern inside one organisation: a shared node, not the internet."""
        b.role(b.rng.choice(shared_aws),
               facts=_facts(GITHUB, patterns=[f"repo:{b.uid('org')}/*"]))
        b.decoy("org_pattern")

    def literal_star():
        """StringEquals "*" names a literal, not every subject."""
        b.role(b.rng.choice(shared_aws), facts=_facts(GITHUB, subjects=["*"]))
        b.decoy("literal_star")

    def negated_subject():
        role, _ = b.role(b.rng.choice(shared_aws), facts=_facts(GITHUB, pinned=True))
        b.decoy("negated_subject", role)

    def contradiction():
        """Tests that admit nobody: the scan records no trust at all for the role."""
        b.role(b.rng.choice(shared_aws), facts=[])
        b.decoy("contradiction")

    def annotation_only():
        """The pod's account names an identity's client id; no credential trusts it."""
        ident, pid, _ = b.identity(az_scope, T1, owner=True)
        b.pod(k_scope, k_uid, k_issuer, annotation=pid)
        b.decoy("annotation_only")

    builders = [group_three_clouds, group_wrong_id, group_other_set,
                group_unconnected_account, group_lookalike_role,
                ci_any_aws, ci_any_aws, ci_unrecorded, ci_tenant_wild, org_pattern,
                literal_star, negated_subject, contradiction,
                ci_any_gcp, azure_to_aws, gcp_to_aws, gcp_to_azure,
                aws_to_gcp, lambda: aws_to_gcp(narrowed=True), tenant_to_aws, k8s_to_azure,
                k8s_to_aws, wrong_subject, other_tenant, pinned_subject, pinned_provider,
                repo_scoped, unconnected_account, inactive_provider, no_admin, unexposed,
                unread_issuer, unconnected_cluster, annotation_only,
                k8s_to_gke, gke_other_cluster, gke_wrong_account]
    extra = [ci_any_gcp, azure_to_aws, gcp_to_aws, k8s_to_aws, wrong_subject, no_admin]
    builders += [b.rng.choice(extra) for _ in range(b.rng.randrange(0, 4))]
    b.rng.shuffle(builders)
    for fn in builders:
        fn()
    return Estate(
        aws={a: b.graphs[a].to_dict() for a in sorted(b.aws_accounts)},
        scopes={s: g.to_dict() for s, g in sorted(b.graphs.items())
                if s not in b.aws_accounts},
        planted=b.planted, boundaries=b.boundaries, shapes=b.shapes, groups=b.groups)
