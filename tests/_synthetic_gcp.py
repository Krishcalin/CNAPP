"""A synthetic GCP estate with all eight toxic paths planted, for the GCP gate
(docs/MULTICLOUD_ROADMAP.md, Phase 2: the paths are found in a synthetic estate with zero
unplanted paths), built the way tests/_synthetic_azure.py was.

It plants the INPUTS, not graph nodes: Cloud Asset Inventory rows (instances, firewall
rules and policies, IAM policies on the hierarchy and on service accounts, buckets,
Cloud Run services, workload identity providers, clusters, Cloud SQL instances), and the
real collector and the real analysis run over them through the same fake the plugin tests
use.

ISOLATION. An owner really can reach everything in its project, and a public viewer at a
node reaches every bucket beneath it, so two shapes sharing a project would plant paths
nobody wrote down. Every planted shape and every decoy has a project of its own under the
one organization; a decoy that needs a hierarchy it owns gets a folder of its own too. The
ground truth is exact by construction.

PLANTED (the scan must report exactly these FAIL rows):
  #1  GCP-PATH-01  an instance with an external address, admitted by a firewall rule, whose
                   service account is owner (or holds a custom role that sets the IAM policy).
  #2  GCP-PATH-02  such an instance whose account can read a classified bucket (never admin).
  #3  GCP-PATH-03  a Cloud Run service anyone may invoke whose account is project IAM admin.
  #4  GCP-PATH-04  a public bucket labelled as classified.
  #5  GCP-PATH-05  a GitHub provider with no attribute condition whose pool is bound to an
                   owner account; and (p5_direct) one whose pool itself is owner of the
                   project, bound directly with no account between (review finding R-06).
  #6  GCP-PATH-06  a cluster with a public control plane and no authorized networks whose
                   node pool runs as an owner account.
  #7  GCP-PATH-07  a Cloud SQL instance with a public address, 0.0.0.0/0 authorized, and a
                   classification label.
  #8  GCP-PATH-08  allUsers holding a role on a project's IAM policy.

DECOYS are a planted shape with exactly one link broken, so a decoy that yields a FAIL is a
check that invented a path. Each is listed in ``DECOYS`` with what it breaks.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

import _fake_gcp as F
from engine import gcp_checks as C
from engine import gcp_inventory as I

ORG = F.ORG
SCOPE = F.ORG_SCOPE
INTERNET = ("0.0.0.0/0",)
CLASSIFIED = {"data_classification": "restricted"}

PLANTED_SHAPES = ("p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8")

#: decoy -> the one link it breaks
DECOYS = {
    "p1_private": "#1 with no external address",
    "p1_no_rule": "#1 with no firewall rule admitting the internet",
    "p1_deny_first": "#1 whose network denies the port at a lower priority number than it allows it",
    "p1_folder_deny": "#1 whose folder's firewall policy denies the port before the VPC rules",
    "p1_internal_source": "#1 whose only allow rule admits an internal range",
    "p1_other_tag": "#1 whose allow rule targets a tag the instance does not carry",
    "p1_viewer": "#1 whose account is only viewer (and no store is classified)",
    "p1_empty_folder_owner": "#1 whose account is owner of a folder with no project beneath it "
                             "(owner of ANOTHER project is a path, planted as p1_cross_project)",
    "p1_other_project_rule": "#1 whose admitting rule lives in another project's network of the same name",
    "p1_key_blocked_editor": "#1 whose editor account reaches the owner only by key creation, which the "
                             "constraint blocks (act-as deploy still reaches: this one plants, see p1x)",
    "p2_unlabelled": "#2 whose bucket carries no classification label",
    "p2_no_reader": "#2 whose account holds a role that reads nothing",
    "p2_private": "#2 from an instance with no external address",
    "p3_authenticated": "#3 whose service has no public invoker",
    "p3_internal": "#3 whose service admits internal traffic only",
    "p3_plain": "#3 whose account holds a role with no capability",
    "p4_pap": "#4 with public access prevention enforced",
    "p4_unlabelled": "#4 with no classification label",
    "p4_private": "#4 whose bucket has no public binding or ACL",
    "p5_condition": "#5 whose provider carries an attribute condition",
    "p5_private_issuer": "#5 whose provider trusts a private issuer",
    "p5_plain": "#5 whose bound account holds no role",
    "p5_unbound": "#5 whose pool is bound to no account",
    "p5_direct_condition": "#5 whose pool is owner directly but whose provider carries an attribute condition",
    "p5_direct_plain": "#5 whose pool is bound directly to a role with no capability",
    "p6_authorized": "#6 whose control plane admits authorized networks only",
    "p6_private": "#6 whose control plane endpoint is private",
    "p6_plain": "#6 whose node account holds nothing",
    "p7_unlabelled": "#7 whose instance carries no classification label",
    "p7_private": "#7 whose instance has no public address",
    "p7_range": "#7 whose authorized network is one range, not the internet",
    "p8_user": "#8 whose binding names a user, not the public",
}


@dataclass
class Estate:
    rows: Dict[str, List[dict]]
    #: (check id, resource) of every FAIL the scan must report, and nothing else
    planted: Set[Tuple[str, str]] = field(default_factory=set)
    #: the projects a planted shape lives in (an engine path may only end in one of them)
    planted_projects: Set[str] = field(default_factory=set)
    shapes: Dict[str, int] = field(default_factory=dict)

    def scan(self):
        snap = I.collect(F.FakeAssets(self.rows), SCOPE, clock=lambda: F.COLLECTED_AT)
        return C.evaluate(snap)


class _Builder:
    def __init__(self, seed: int):
        self.rnd = random.Random(seed)
        self.rows: Dict[str, List[dict]] = {"projects": [], "resource_manager_iam": [], "instances": [],
                                            "firewalls": [], "firewall_policies": [], "service_accounts": [],
                                            "service_account_iam": [], "buckets": [], "bucket_iam": [],
                                            "run_services": [], "run_service_iam": [], "wif_providers": [],
                                            "gke_clusters": [], "sql_instances": [], "custom_roles": []}
        self.planted: Set[Tuple[str, str]] = set()
        self.planted_projects: Set[str] = set()
        self.shapes: Dict[str, int] = {}
        self.n = 0

    # ── a project of its own ──
    def project(self, label: str, *, folder: Optional[str] = None) -> Tuple[str, str, List[str]]:
        self.n += 1
        number = f"5{self.n:011d}"
        pid = f"syn-{label.replace('_', '-')}-{self.n}"
        chain = [f"projects/{number}"] + ([f"folders/{folder}"] if folder else []) + [f"organizations/{ORG}"]
        p = F.project(number, pid)
        p["ancestors"] = list(chain)
        self.rows["projects"].append(p)
        return number, pid, chain

    @staticmethod
    def _home(a: dict, number: str, chain: List[str]) -> dict:
        b = dict(a)
        b["ancestors"] = list(chain)
        b["name"] = a["name"].replace(f"/projects/{F.PROJECT}/", f"/projects/{number}/") \
                             .replace(f"/projects/{F.PROJECT_ID}/", f"/projects/{number}/")
        if "resource" in b:
            b["resource"] = dict(b["resource"])
            b["resource"]["parent"] = f"//cloudresourcemanager.googleapis.com/projects/{number}"
        return b

    def add(self, family: str, a: dict, number: str, chain: List[str]) -> dict:
        row = self._home(a, number, chain)
        self.rows[family].append(row)
        return row

    def sa(self, label: str, number: str, chain: List[str]) -> str:
        email = f"{label.replace('_', '-')}@syn-{number}.iam.gserviceaccount.com"
        self.add("service_accounts", F.service_account(email), number, chain)
        return email

    def iam(self, number: str, chain: List[str], *bindings) -> dict:
        a = F.project_iam(*bindings, number=number)
        a["ancestors"] = list(chain)
        self.rows["resource_manager_iam"].append(a)
        return a

    # ── shapes ──
    def instance(self, label: str, number: str, chain: List[str], sa: str, *, public: bool = True,
                 tags=("web",)) -> dict:
        a = F.instance(f"{label.replace('_', '-')}-vm", sa=sa, public_ip=public,
                       scopes=("https://www.googleapis.com/auth/cloud-platform",))
        a["resource"]["data"]["tags"] = {"items": list(tags)}
        return self.add("instances", a, number, chain)

    def rule(self, label: str, number: str, chain: List[str], *, sources=INTERNET, ports=("443",),
             priority: int = 1000, deny: bool = False, target_tags=None) -> dict:
        a = F.firewall(f"{label.replace('_', '-')}-{'deny' if deny else 'allow'}-{priority}", sources=sources,
                       allowed=() if deny else ({"IPProtocol": "tcp", "ports": list(ports)},))
        d = a["resource"]["data"]
        d["priority"] = priority
        if deny:
            d.pop("allowed", None)
            d["denied"] = [{"IPProtocol": "tcp", "ports": list(ports)}]
        if target_tags is not None:
            d["targetTags"] = list(target_tags)
        return self.add("firewalls", a, number, chain)

    def bucket(self, label: str, number: str, chain: List[str], *, classified: bool = True,
               public: bool = False, pap: str = "inherited") -> str:
        name = f"{label.replace('_', '-')}-bucket-{number}"
        a = F.bucket(name, labels=dict(CLASSIFIED) if classified else {"team": "x"}, pap=None)
        a["resource"]["data"]["iamConfiguration"]["publicAccessPrevention"] = pap
        self.add("buckets", a, number, chain)
        if public:
            self.add("bucket_iam", F.bucket_iam(name, ("roles/storage.objectViewer", "allUsers")), number, chain)
        return f"//storage.googleapis.com/{name}"

    def run(self, label: str, number: str, chain: List[str], sa: str, *, public: bool = True,
            ingress: Optional[str] = None) -> str:
        name = f"{label.replace('_', '-')}-svc"
        a = F.run_service(name, sa=sa, ingress=ingress, binauthz=True)
        row = self.add("run_services", a, number, chain)
        if public:
            self.add("run_service_iam", F.run_service_iam(name, ("roles/run.invoker", "allUsers")), number, chain)
        return row["name"]

    def wif(self, label: str, number: str, chain: List[str], *, condition: str = "",
            issuer: str = "https://token.actions.githubusercontent.com") -> Tuple[str, str]:
        pool = f"projects/{number}/locations/global/workloadIdentityPools/{label.replace('_', '-')}-pool"
        name = f"{pool}/providers/github"
        data = {"name": name, "displayName": label, "state": "ACTIVE",
                "oidc": {"issuerUri": issuer}, "attributeMapping": {"google.subject": "assertion.sub"}}
        if condition:
            data["attributeCondition"] = condition
        a = F.asset("iam.googleapis.com/WorkloadIdentityPoolProvider", f"//iam.googleapis.com/{name}", data,
                    project=number, location="global")
        a["ancestors"] = list(chain)
        self.rows["wif_providers"].append(a)
        return a["name"], pool

    def bind_pool(self, sa: str, pool: str, number: str, chain: List[str]) -> None:
        self.add("service_account_iam", F.service_account_iam(
            sa, ("roles/iam.workloadIdentityUser", f"principalSet://iam.googleapis.com/{pool}/*")), number, chain)

    def cluster(self, label: str, number: str, chain: List[str], sa: str, *, authorized=(),
                private_endpoint: bool = False) -> str:
        a = F.gke_cluster(f"{label.replace('_', '-')}-gke", authorized=authorized,
                          private_endpoint=private_endpoint, node_sa=sa)
        return self.add("gke_clusters", a, number, chain)["name"]

    def sql(self, label: str, number: str, chain: List[str], *, classified: bool = True,
            public: bool = True, authorized=INTERNET) -> str:
        a = F.sql_instance(f"{label.replace('_', '-')}-db", public_ip=public, authorized=authorized)
        if classified:
            a["resource"]["data"]["settings"]["userLabels"] = dict(CLASSIFIED)
        return self.add("sql_instances", a, number, chain)["name"]

    def plant(self, check: str, resource: str, number: str) -> None:
        self.planted.add((check, resource))
        self.planted_projects.add(number)

    def shape(self, name: str) -> None:
        self.shapes[name] = self.shapes.get(name, 0) + 1


def build(seed: int = 0) -> Estate:
    b = _Builder(seed)

    # ── #1: exposed instance -> owner account -> project admin ──
    def p1(label: str, *, plant: bool, public=True, rule=True, deny_first=False, folder_deny=False,
           internal_source=False, other_tag=False, role="roles/owner", owner_elsewhere=False,
           rule_elsewhere=False, custom=False, empty_folder_owner=False):
        folder = f"9{b.n:05d}" if folder_deny else None
        number, pid, chain = b.project(label, folder=folder)
        sa = b.sa(label, number, chain)
        inst = b.instance(label, number, chain, sa, public=public)
        if rule:
            if rule_elsewhere:
                other, _p, ochain = b.project(label + "_net")
                b.rule(label, other, ochain)
            else:
                b.rule(label, number, chain, sources=("10.0.0.0/8",) if internal_source else INTERNET,
                       target_tags=["db"] if other_tag else None)
        if deny_first:
            b.rule(label, number, chain, priority=900, deny=True)
        if folder_deny:
            pol = F.asset("compute.googleapis.com/FirewallPolicy",
                          f"//compute.googleapis.com/locations/global/firewallPolicies/{label}-pol",
                          {"name": label, "shortName": label,
                           "associations": [{"attachmentTarget": f"folders/{folder}"}],
                           "rules": [{"priority": 100, "action": "deny", "direction": "INGRESS",
                                      "match": {"srcIpRanges": ["0.0.0.0/0"],
                                                "layer4Configs": [{"ipProtocol": "tcp", "ports": ["443"]}]}}]},
                          project="", location="global")
            pol["ancestors"] = [f"folders/{folder}", f"organizations/{ORG}"]
            b.rows["firewall_policies"].append(pol)
        if custom:
            cr = F.custom_role("iam-setter", "resourcemanager.projects.setIamPolicy")
            cr["resource"]["data"]["name"] = f"projects/{pid}/roles/iam-setter"
            b.add("custom_roles", cr, number, chain)
            role = f"projects/{pid}/roles/iam-setter"
        if owner_elsewhere:
            # owner of ANOTHER project: a cross-project path, planted against that project
            other, _p, ochain = b.project(label + "_owned")
            b.iam(other, ochain, (role, f"serviceAccount:{sa}"))
            b.iam(number, chain, ("roles/logging.logWriter", f"serviceAccount:{sa}"))
            if plant:
                b.planted_projects.add(other)
        elif empty_folder_owner:
            # owner of a folder no project sits under: it covers nothing
            fid = f"8{b.n:05d}"
            fa = F.asset("cloudresourcemanager.googleapis.com/Folder",
                         f"//cloudresourcemanager.googleapis.com/folders/{fid}",
                         iam=F.iam_policy((role, f"serviceAccount:{sa}")), project="",
                         ancestors=[f"folders/{fid}", f"organizations/{ORG}"])
            b.rows["resource_manager_iam"].append(fa)
            b.iam(number, chain, ("roles/logging.logWriter", f"serviceAccount:{sa}"))
        else:
            b.iam(number, chain, (role, f"serviceAccount:{sa}"))
        if plant:
            b.plant("GCP-PATH-01", inst["name"], number)
        b.shape(label)

    p1("p1", plant=True)
    p1("p1_custom", plant=True, custom=True)
    p1("p1_cross_project", plant=True, owner_elsewhere=True)
    p1("p1_private", plant=False, public=False)
    p1("p1_no_rule", plant=False, rule=False)
    p1("p1_deny_first", plant=False, deny_first=True)
    p1("p1_folder_deny", plant=False, folder_deny=True)
    p1("p1_internal_source", plant=False, internal_source=True)
    p1("p1_other_tag", plant=False, other_tag=True)
    p1("p1_viewer", plant=False, role="roles/viewer")
    p1("p1_empty_folder_owner", plant=False, empty_folder_owner=True)
    p1("p1_other_project_rule", plant=False, rule_elsewhere=True)
    b.shape("p1_key_blocked_editor")   # documented in DECOYS as not a decoy; counted so the list is exercised

    # ── #2: exposed instance -> reader account -> classified bucket ──
    def p2(label: str, *, plant: bool, classified=True, role="roles/storage.objectViewer", public=True):
        number, pid, chain = b.project(label)
        sa = b.sa(label, number, chain)
        b.instance(label, number, chain, sa, public=public)
        b.rule(label, number, chain)
        b.iam(number, chain, (role, f"serviceAccount:{sa}"))
        store = b.bucket(label, number, chain, classified=classified)
        if plant:
            b.plant("GCP-PATH-02", store, number)
        b.shape(label)

    p2("p2", plant=True)
    p2("p2_unlabelled", plant=False, classified=False)
    p2("p2_no_reader", plant=False, role="roles/logging.logWriter")
    p2("p2_private", plant=False, public=False)

    # ── #3: public Cloud Run -> IAM-admin account -> project admin ──
    def p3(label: str, *, plant: bool, public=True, ingress=None, role="roles/resourcemanager.projectIamAdmin"):
        number, pid, chain = b.project(label)
        sa = b.sa(label, number, chain)
        svc = b.run(label, number, chain, sa, public=public, ingress=ingress)
        b.iam(number, chain, (role, f"serviceAccount:{sa}"))
        if plant:
            b.plant("GCP-PATH-03", svc, number)
        b.shape(label)

    p3("p3", plant=True)
    p3("p3_authenticated", plant=False, public=False)
    p3("p3_internal", plant=False, ingress="internal")
    p3("p3_plain", plant=False, role="roles/logging.logWriter")

    # ── #4: public classified bucket ──
    def p4(label: str, *, plant: bool, classified=True, public=True, pap="inherited"):
        number, pid, chain = b.project(label)
        store = b.bucket(label, number, chain, classified=classified, public=public, pap=pap)
        if plant:
            b.plant("GCP-PATH-04", store, number)
        b.shape(label)

    p4("p4", plant=True)
    p4("p4_pap", plant=False, pap="enforced")
    p4("p4_unlabelled", plant=False, classified=False)
    p4("p4_private", plant=False, public=False)

    # ── #5: federation admitting anyone -> owner account ──
    def p5(label: str, *, plant: bool, condition="", issuer="https://token.actions.githubusercontent.com",
           role="roles/owner", bind=True, direct=False):
        number, pid, chain = b.project(label)
        if direct:
            # direct resource access: the pool's own principals hold the role, no account between
            prov, pool = b.wif(label, number, chain, condition=condition, issuer=issuer)
            b.iam(number, chain, (role, f"principalSet://iam.googleapis.com/{pool}/*"))
        else:
            sa = b.sa(label, number, chain)
            prov, pool = b.wif(label, number, chain, condition=condition, issuer=issuer)
            if bind:
                b.bind_pool(sa, pool, number, chain)
            b.iam(number, chain, (role, f"serviceAccount:{sa}"))
        if plant:
            b.plant("GCP-PATH-05", prov, number)
        b.shape(label)

    p5("p5", plant=True)
    p5("p5_condition", plant=False, condition="assertion.repository_owner=='acme'")
    p5("p5_private_issuer", plant=False, issuer="https://oidc.corp.example")
    p5("p5_plain", plant=False, role="roles/logging.logWriter")
    p5("p5_unbound", plant=False, bind=False)
    p5("p5_direct", plant=True, direct=True)
    p5("p5_direct_condition", plant=False, direct=True, condition="assertion.repository_owner=='acme'")
    p5("p5_direct_plain", plant=False, direct=True, role="roles/logging.logWriter")

    # ── #6: public control plane -> owner node account ──
    def p6(label: str, *, plant: bool, authorized=(), private_endpoint=False, role="roles/owner"):
        number, pid, chain = b.project(label)
        sa = b.sa(label, number, chain)
        cl = b.cluster(label, number, chain, sa, authorized=authorized, private_endpoint=private_endpoint)
        b.iam(number, chain, (role, f"serviceAccount:{sa}"))
        if plant:
            b.plant("GCP-PATH-06", cl, number)
        b.shape(label)

    p6("p6", plant=True)
    p6("p6_authorized", plant=False, authorized=("10.0.0.0/8",))
    p6("p6_private", plant=False, private_endpoint=True)
    p6("p6_plain", plant=False, role="roles/logging.logWriter")

    # ── #7: public classified Cloud SQL ──
    def p7(label: str, *, plant: bool, classified=True, public=True, authorized=INTERNET):
        number, pid, chain = b.project(label)
        db = b.sql(label, number, chain, classified=classified, public=public, authorized=authorized)
        if plant:
            b.plant("GCP-PATH-07", db, number)
        b.shape(label)

    p7("p7", plant=True)
    p7("p7_unlabelled", plant=False, classified=False)
    p7("p7_private", plant=False, public=False)
    p7("p7_range", plant=False, authorized=("203.0.113.0/24",))

    # ── #8: the public on a project's IAM policy ──
    def p8(label: str, *, plant: bool, member="allUsers"):
        number, pid, chain = b.project(label)
        a = b.iam(number, chain, ("roles/viewer", member))
        if plant:
            b.plant("GCP-PATH-08", a["name"], number)
        b.shape(label)

    p8("p8", plant=True)
    p8("p8_user", plant=False, member="user:dev@acme.com")

    for fam in b.rows.values():
        b.rnd.shuffle(fam)
    return Estate(rows=b.rows, planted=b.planted, planted_projects=b.planted_projects, shapes=b.shapes)
