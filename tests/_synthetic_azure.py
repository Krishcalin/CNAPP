"""A synthetic Azure estate with all eight toxic paths planted, for the Azure GA gate
(docs/MULTICLOUD_ROADMAP.md, Phase 1: "all eight Azure toxic paths (#5 included) are
found, with zero unplanted paths").

tests/_synthetic_estate.py plants node sequences straight into a graph. This plants the
INPUTS instead: Resource Graph rows, the Entra directory, federated credentials, blob
containers and a Kubernetes cluster. The real collectors and the real analysis then run
over them, through the same fakes the plugin tests use. Five of the eight paths are
reported by the Azure analysis rather than by the path engine, so this is the only level
at which the gate means anything.

ISOLATION. An Owner identity really can reach everything in its subscription: list its
storage keys, write its vaults, run code on its VMs. Two shapes sharing a subscription
would therefore plant paths nobody wrote down. Every planted instance and every decoy has a
subscription of its own, under a management group of its own, so the ground truth is exact
by construction.

PLANTED (the scan must report exactly these FAIL rows; #5 is a cross-cloud path):
  #1  AZ-PATH-01  an exposed VM whose identity (system- or user-assigned) can assign roles:
                  Owner, User Access Administrator or a custom role, at the subscription or
                  its management group. Exposed through its own public IP, or a Standard
                  load balancer: an inbound NAT rule bound to its backend pool, or a rule
                  on a frontend that takes its address from a public IP prefix.
  #2  AZ-PATH-02  an exposed VM whose identity holds listKeys (a custom role, or Contributor)
                  over a shared-key storage account, at the account or its resource group.
  #3  AZ-PATH-03  a service principal with an escalating Graph permission, controlled
                  through a long-lived client secret, an owner who is not a tenant admin, or
                  an exposed VM whose managed identity holds the permission.
  #4  AZ-PATH-04  an exposed VM whose identity holds vaults/write over an access-policy vault.
  #5  cross-cloud a pod -> its service account -> a managed identity whose federated
                  credential names that account on the cluster's issuer -> Owner. The
                  account is in an application namespace or in kube-system.
  #6  AZ-PATH-06  a managed identity or app registration whose federated credential admits
                  GitHub pull_request tokens (or a claims-matching expression), and is Owner.
  #7  AZ-PATH-07  an exposed VM whose identity can run commands on a second VM whose
                  identity is Owner.
  #8  AZ-PATH-08  a public blob container in a storage account tagged as classified.

DECOYS are a planted shape with exactly one link broken, so a decoy that yields a FAIL is a
check that invented a path. Each is listed in ``DECOYS`` with what it breaks.
"""
from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

import _fake_azure as F
import _fake_k8s as K
from engine import azure_checks, azure_directory as Dir, azure_inventory as I
from engine import azure_public_data as P, cnapp_join as J, k8s_kiem, k8s_source as S

TENANT = F.TENANT
SCOPE = f"azure.tenant.{TENANT}"
CLUSTER_SCOPE = f"k8s.cluster.{K.UID}"
ISSUER = "https://oidc.example.invalid/synthetic-cluster"
OTHER_ISSUER = "https://oidc.example.invalid/another-cluster"
RG = "rg"

# Custom roles, by what they grant.
ASSIGNER = "c0ffee00-0000-4000-8000-00000000b001"
LISTKEYS = "c0ffee00-0000-4000-8000-00000000b002"
KVWRITE = "c0ffee00-0000-4000-8000-00000000b003"
RUNCMD = "c0ffee00-0000-4000-8000-00000000b004"
ROLE_DEFS = [
    F.role_definition(ASSIGNER, "Access granter", ["Microsoft.Authorization/roleAssignments/write"]),
    F.role_definition(LISTKEYS, "Key lister", ["Microsoft.Storage/storageAccounts/listKeys/action"]),
    F.role_definition(KVWRITE, "Vault writer", ["Microsoft.KeyVault/vaults/write"]),
    F.role_definition(RUNCMD, "Runner", ["Microsoft.Compute/virtualMachines/runCommand/action"]),
]
OWNER, READER = F.OWNER, F.READER
CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c"
UAA = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
GITHUB = F.GITHUB

PLANTED_SHAPES = ("p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8")

#: decoy -> the one link it breaks
DECOYS = {
    "p1_unexposed": "#1 with no public IP",
    "p1_reader": "#1 whose identity is only Reader",
    "p1_rg_owner": "#1 whose Owner is at a resource group, not the subscription",
    "p1_deny_first": "#1 whose NSG denies the port at a higher priority than it allows it",
    "p1_standard_no_nsg": "#1 behind a Standard public IP with no NSG, which admits nothing",
    "p1_internal_lb": "#1 behind a load balancer whose NAT rule to its pool is on a private "
                      "frontend",
    "p1_nat_other_pool": "#1 behind a load balancer whose pool NAT rule targets another "
                         "backend pool",
    "p2_no_shared_key": "#2 on an account with shared-key access disabled",
    "p2_other_rg": "#2 whose listKeys role is scoped to another resource group",
    "p2_unexposed": "#2 from a VM with no public IP",
    "p3_short_secret_admin_owner": "#3 with a short-lived secret and a tenant admin as owner",
    "p3_not_escalating": "#3 whose Graph permission cannot escalate",
    "p4_rbac_vault": "#4 on a vault that uses Azure RBAC",
    "p4_unexposed": "#4 from a VM with no public IP",
    "p5_other_subject": "#5 whose credential names a service account that does not exist",
    "p5_other_issuer": "#5 whose credential trusts another cluster's issuer",
    "p5_reader": "#5 whose managed identity is only Reader",
    "p5_annotation_only": "#5 with the service account annotated but no federated credential",
    "p6_protected_branch": "#6 whose credential names a protected branch",
    "p6_reader": "#6 whose identity is only Reader",
    "p6_no_service_principal": "#6 on an app registration with no service principal in the "
                               "tenant, so it cannot sign in there",
    "p7_target_reader": "#7 onto a second VM whose identity is only Reader",
    "p7_unexposed": "#7 from a VM with no public IP",
    "p8_untagged": "#8 in an account with no classification tag",
    "p8_private": "#8 in a classified account whose container is private",
    "p8_firewalled": "#8 in a classified account whose firewall denies by default",
    "p8_disallowed": "#8 in a classified account that disallows anonymous access",
}


@dataclass
class Estate:
    rg: Dict[str, List[dict]]
    subscriptions: List[dict]
    fics: Dict[str, List[dict]]
    containers: Dict[str, List[dict]]
    entra: dict
    cluster: Dict[str, List[dict]]
    #: (check id, resource) of every FAIL the scan must report, and nothing else
    planted: Set[Tuple[str, str]] = field(default_factory=set)
    #: the managed-identity nodes path #5 must reach a subscription's Owner through
    planted_cross: Set[str] = field(default_factory=set)
    #: AZ-STG-06's ground truth: every container anonymous requests can read
    public_containers: Set[str] = field(default_factory=set)
    #: the VMs an engine admin path may start from (#1, #7 and #3's exposed form)
    admin_entries: Set[str] = field(default_factory=set)
    shapes: Dict[str, int] = field(default_factory=dict)
    #: how each planted #1 VM is reached: public_ip, nat_pool or prefix
    fronts: Dict[str, int] = field(default_factory=dict)
    #: the namespace of each planted #5 service account: app or kube-system
    namespaces: Dict[str, int] = field(default_factory=dict)

    def scan(self):
        """The full Azure scan (resources, the directory, federated credentials and
        containers) and the cross-cloud join with the cluster."""
        rg = F.FakeResourceGraph(self.rg)
        rg.subscriptions = [dict(s) for s in self.subscriptions]
        snap = I.collect(rg, SCOPE)
        I.collect_federated_credentials(F.FakeFederatedCredentials(self.fics), snap)
        P.collect_blob_containers(F.FakeBlobContainers(self.containers), snap)
        # The Resource Manager reads, each answered "nothing configured": the gate is about
        # the paths, and an unread read would (rightly) leave coverage incomplete.
        from engine import azure_arm
        azure_arm.collect(F.FakeArm(), snap, tenant=True)
        directory = Dir.collect(F.FakeGraph(self.entra), TENANT)
        scan = azure_checks.evaluate(snap, directory=directory)
        info = S.ClusterInfo(uid=K.UID, version="v1.30", distro="generic")
        cluster = k8s_kiem.analyze(S.Collection(items=self.cluster), info, ISSUER)
        joined = J.analyze({SCOPE: scan.graph.to_dict(),
                            CLUSTER_SCOPE: cluster.graph.to_dict()})
        return scan, joined


def _low(x) -> str:
    return str(x or "").lower()


class _Builder:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.seed, self.n = seed, 0
        self.rg: Dict[str, List[dict]] = {q: [] for q in I.QUERIES}
        self.rg["role_definitions"] = list(ROLE_DEFS)
        self.subs: List[dict] = []
        self.fics: Dict[str, List[dict]] = {}
        self.containers: Dict[str, List[dict]] = {}
        self.cluster = {"clusterroles": [], "clusterrolebindings": [], "roles": [],
                        "rolebindings": [], "serviceaccounts": [], "pods": []}
        self.e = Estate(rg=self.rg, subscriptions=self.subs, fics=self.fics,
                        containers=self.containers, entra=self._entra(), cluster=self.cluster)

    # ── naming and placement ────────────────────────────────────────────────
    def _id(self) -> str:
        self.n += 1
        return f"{self.seed:x}x{self.n}"

    def _subscription(self) -> Tuple[str, str]:
        """A subscription of its own, under a management group of its own."""
        sub = str(uuid.UUID(int=(self.seed << 64) | len(self.subs) + 1))
        mg = f"mg-{sub[-8:]}"
        self.subs.append({"subscriptionId": sub, "name": f"sub-{sub[-4:]}",
                          "properties": {"managementGroupAncestorsChain": [{"name": mg}]}})
        return sub, mg

    def _row(self, sub, rtype, name, **kw):
        return F._row(rtype, name, sub=sub, rg=RG, **kw)

    def _assign(self, principal, role, scope):
        self.rg["role_assignments"].append(
            F.role_assignment(principal, role, scope, name=f"ra-{self._id()}"))

    # ── workloads ───────────────────────────────────────────────────────────
    def _front(self, sub, tag, cfg, front: str) -> None:
        """Put the ip configuration behind a Standard load balancer instead of a public IP
        of its own, in the backend pool ``pool``. ``front`` is how the load balancer
        forwards SSH to it:

          * ``nat_pool``: an inbound NAT rule bound to the backend POOL (API 2021-08-01's
            form: a frontend port range, one port per member, to backend port 22; the ip
            configuration names only the pool), on a public frontend;
          * ``prefix``: a load-balancing rule on a frontend that takes its address from a
            public IP PREFIX rather than a public IP;
          * ``internal`` (a decoy): the pool NAT rule, on a private frontend;
          * ``other_pool`` (a decoy): the pool NAT rule, bound to another backend pool."""
        lb = f"lb-{tag}"
        frontend = {"nat_pool": f"pip-{lb}", "other_pool": f"pip-{lb}", "internal": None,
                    "prefix": ("prefix", f"pfx-{tag}")}[front]
        target = "spare" if front == "other_pool" else "pool"
        kw = {"rules": [("fe", "pool", "Tcp", 22, 22)]} if front == "prefix" else \
            {"pool_nats": [("ssh", "fe", target, "Tcp", 50000, 50099, 22)]}
        self.rg["load_balancer"].append(F.load_balancer(
            lb, frontends={"fe": frontend}, pools=("pool", "spare"), sub=sub, rg=RG, **kw))
        if isinstance(frontend, str):
            self.rg["public_ip"].append(self._row(sub, F.PIP_T, frontend,
                                                  sku={"name": "Standard"}))
        cfg["loadBalancerBackendAddressPools"] = [
            {"id": F.lb_id(lb, "backendAddressPools", "pool", sub=sub, rg=RG)}]

    def _vm(self, sub, tag, *, exposed=True, network="open", identity="system",
            front: Optional[str] = None) -> str:
        """A VM with a managed identity; returns that identity's principal id. ``network``
        is how an exposed VM is reached: an NSG that admits SSH, an NSG whose higher-
        priority rule denies it, or a Standard public IP with no NSG at all. ``front``, when
        set, reaches it through a load balancer instead of a public IP (``_front``)."""
        pid = f"pid-{tag}"
        vnet, nic, vm, pip, nsg = (f"vnet-{tag}", f"nic-{tag}", f"vm-{tag}", f"pip-{tag}",
                                   f"nsg-{tag}")
        self.rg["vnet"].append(self._row(sub, F.VNET_T, vnet, properties={"subnets": [{
            "id": f"{F.rid(F.VNET_T, vnet, sub=sub, rg=RG)}/subnets/web", "name": "web",
            "properties": {}}]}))
        cfg = {"subnet": {"id": f"{F.rid(F.VNET_T, vnet, sub=sub, rg=RG)}/subnets/web"}}
        props = {"ipConfigurations": [{"name": "ipconfig1", "properties": cfg}],
                 "virtualMachine": {"id": F.rid(F.VM_T, vm, sub=sub, rg=RG)}}
        if exposed:
            if front:
                self._front(sub, tag, cfg, front)
            else:
                cfg["publicIPAddress"] = {"id": F.rid(F.PIP_T, pip, sub=sub, rg=RG)}
                self.rg["public_ip"].append(self._row(sub, F.PIP_T, pip,
                                                      sku={"name": "Standard"}))
            if network != "no_nsg":
                rules = [F.rule("ssh", port="22")]
                rules[0]["properties"]["priority"] = 200
                if network == "deny_first":
                    deny = F.rule("no-ssh", port="22", access="Deny")
                    deny["properties"]["priority"] = 100
                    rules.insert(0, deny)
                self.rg["nsg"].append(self._row(sub, F.NSG_T, nsg,
                                                properties={"securityRules": rules}))
                props["networkSecurityGroup"] = {"id": F.rid(F.NSG_T, nsg, sub=sub, rg=RG)}
        self.rg["nic"].append(self._row(sub, F.NIC_T, nic, properties=props))
        ident = {"type": "SystemAssigned", "principalId": pid}
        if identity == "user":
            ident = {"type": "UserAssigned", "userAssignedIdentities": {
                F.rid(F.MI_T, f"uai-{tag}", sub=sub, rg=RG): {"principalId": pid}}}
        self.rg["vm"].append(self._row(sub, F.VM_T, vm, identity=ident, properties={
            "networkProfile": {"networkInterfaces": [{"id": F.rid(F.NIC_T, nic, sub=sub,
                                                                   rg=RG)}]}}))
        return pid

    def _vm_id(self, sub, tag) -> str:
        return _low(F.rid(F.VM_T, f"vm-{tag}", sub=sub, rg=RG))

    def _managed_identity(self, sub, tag) -> str:
        pid = f"pid-{tag}"
        self.rg["managed_identity"].append(self._row(sub, F.MI_T, f"mi-{tag}", properties={
            "principalId": pid, "clientId": f"client-{tag}"}))
        return pid

    # ── the directory ───────────────────────────────────────────────────────
    @staticmethod
    def _entra() -> dict:
        """The Entra checks' tenant, with every path-bearing listing emptied so that only
        what a shape adds can be a path."""
        e = F.entra_estate()
        e.update({"applications": [], "service_principals": [], Dir.GRANTS: [],
                  Dir.APP_FICS: {}, Dir.OWNERS: {}})
        e["role_assignments"] = [F._ga("admin-1", upn="admin1@contoso.com")]
        return e

    def _app(self, tag, *, secret_days: Optional[int] = None, home=TENANT) -> Tuple[str, str]:
        app_id, sp_id = f"app-{tag}", f"sp-{tag}"
        creds = []
        if secret_days is not None:
            creds = [{"keyId": f"k-{tag}", "displayName": "deploy",
                      "startDateTime": "2025-01-01T00:00:00Z",
                      "endDateTime": _plus_days("2025-01-01", secret_days)}]
        self.e.entra["applications"].append({"id": app_id, "appId": f"appid-{tag}",
                                             "displayName": f"app {tag}",
                                             "passwordCredentials": creds})
        self.e.entra["service_principals"].append(
            F.service_principal(sp_id, f"appid-{tag}", f"sp {tag}", home=home))
        return app_id, sp_id

    def _grant(self, pid, role):
        self.e.entra[Dir.GRANTS].append(F.grant(pid, role, name=pid))

    # ── the shapes ──────────────────────────────────────────────────────────
    def p1(self, decoy: Optional[str] = None):
        sub, mg = self._subscription()
        tag = self._id()
        exposed = decoy != "p1_unexposed"
        network = {"p1_deny_first": "deny_first", "p1_standard_no_nsg": "no_nsg"}.get(
            decoy, "open")
        # The VM's way in: its own public IP, or a load balancer in front of it (review
        # 2026-11-09 R-32, R-33: a NAT rule bound to the backend pool, and a frontend from
        # a public IP prefix, were both read as no way in at all).
        front = {"p1_internal_lb": "internal", "p1_nat_other_pool": "other_pool"}.get(decoy)
        if decoy is None:
            front = self.rng.choice((None, None, "nat_pool", "prefix"))
            self.e.fronts[front or "public_ip"] = self.e.fronts.get(front or "public_ip", 0) + 1
        pid = self._vm(sub, tag, exposed=exposed, network=network,
                       identity=self.rng.choice(("system", "user")), front=front)
        role = self.rng.choice((OWNER, UAA, ASSIGNER, "takeover"))
        scope = self.rng.choice((f"/subscriptions/{sub}",
                                 f"/providers/Microsoft.Management/managementGroups/{mg}"))
        if decoy == "p1_reader":
            role = READER
        if decoy == "p1_rg_owner":
            role, scope = OWNER, f"/subscriptions/{sub}/resourceGroups/{RG}"
        if role == "takeover":
            # Contributor writes a federated credential onto a user-assigned identity that
            # is Owner, and mints its token: Contributor is effectively admin.
            role = CONTRIBUTOR
            self._assign(self._managed_identity(sub, f"{tag}o"), OWNER, f"/subscriptions/{sub}")
        self._assign(pid, role, scope)
        if decoy is None:
            self.e.planted.add(("AZ-PATH-01", self._vm_id(sub, tag)))
            self.e.admin_entries.add(self._vm_id(sub, tag))

    def _store(self, sub, tag, **props) -> str:
        name = f"st{tag}".replace("x", "0")
        self.rg["storage"].append(F._row("Microsoft.Storage/storageAccounts", name, sub=sub,
                                         rg=RG, kind="StorageV2", properties=props))
        return name

    def p2(self, decoy: Optional[str] = None):
        sub, _ = self._subscription()
        tag = self._id()
        pid = self._vm(sub, tag, exposed=decoy != "p2_unexposed")
        name = self._store(sub, tag, allowSharedKeyAccess=False
                           if decoy == "p2_no_shared_key" else
                           self.rng.choice((True, None)),
                           allowBlobPublicAccess=False)
        acct = F.rid("Microsoft.Storage/storageAccounts", name, sub=sub, rg=RG)
        role = self.rng.choice((LISTKEYS, CONTRIBUTOR))
        scope = self.rng.choice((acct, f"/subscriptions/{sub}/resourceGroups/{RG}"))
        if role == CONTRIBUTOR:
            scope = acct            # Contributor wider than the account reaches the VM too
        if decoy == "p2_other_rg":
            role, scope = LISTKEYS, f"/subscriptions/{sub}/resourceGroups/elsewhere"
        self._assign(pid, role, scope)
        if decoy is None:
            self.e.planted.add(("AZ-PATH-02", _low(acct)))

    def p3(self, decoy: Optional[str] = None):
        tag = self._id()
        form = self.rng.choice(("secret", "owner", "exposed"))
        if decoy is not None:
            form = None
        if form == "exposed":
            sub, _ = self._subscription()
            pid = self._vm(sub, tag)
            self.e.entra["service_principals"].append(
                F.service_principal(pid, f"appid-mi-{tag}", f"mi {tag}", kind="ManagedIdentity"))
            self._grant(pid, "role-rmrw")
            self.e.planted.add(("AZ-PATH-03", f"ow:azure:principal:{pid}"))
            self.e.admin_entries.add(self._vm_id(sub, tag))
            return
        long = form == "secret" or decoy == "p3_not_escalating"
        app_id, sp_id = self._app(tag, secret_days=730 if long else 30)
        owner = ("admin-1" if decoy == "p3_short_secret_admin_owner" or form == "secret"
                 else f"dev-{tag}")
        self.e.entra[Dir.OWNERS][f"application:{app_id}"] = [
            F.owner(owner, f"{owner}@contoso.com")]
        self._grant(sp_id, "role-read" if decoy == "p3_not_escalating" else
                    self.rng.choice(("role-rmrw", "role-arw")))
        if decoy is None:
            self.e.planted.add(("AZ-PATH-03", f"ow:azure:principal:{sp_id}"))

    def p4(self, decoy: Optional[str] = None):
        sub, _ = self._subscription()
        tag = self._id()
        pid = self._vm(sub, tag, exposed=decoy != "p4_unexposed")
        name = f"kv-{tag}"
        props = {"enableRbacAuthorization": True} if decoy == "p4_rbac_vault" else \
            self.rng.choice(({}, {"enableRbacAuthorization": False}))
        self.rg["keyvault"].append(self._row(sub, "Microsoft.KeyVault/vaults", name,
                                             properties=props))
        vault = F.rid("Microsoft.KeyVault/vaults", name, sub=sub, rg=RG)
        self._assign(pid, KVWRITE, self.rng.choice(
            (vault, f"/subscriptions/{sub}/resourceGroups/{RG}")))
        if decoy is None:
            self.e.planted.add(("AZ-PATH-04", _low(vault)))

    def p5(self, decoy: Optional[str] = None):
        sub, _ = self._subscription()
        tag = self._id()
        pid = self._managed_identity(sub, tag)
        sa = f"wi-{tag}"
        # An add-on in a system namespace (KEDA, a CSI driver) federates like any workload
        # (review 2026-11-09, R-22: kube-* accounts were skipped, so the join saw nothing).
        ns = self.rng.choice(("app", "app", "kube-system"))
        self.cluster["serviceaccounts"].append(K.sa(sa, ns, wi_client_id=f"client-{tag}"))
        self.cluster["pods"].append(K.pod(f"pod-{tag}", ns, sa=sa,
                                          volumes=[K.projected_token()]))
        subject = f"system:serviceaccount:{ns}:{sa}"
        if decoy == "p5_other_subject":
            subject = f"system:serviceaccount:{ns}:nobody-{tag}"
        if decoy is None:
            self.e.namespaces[ns] = self.e.namespaces.get(ns, 0) + 1
        issuer = OTHER_ISSUER if decoy == "p5_other_issuer" else ISSUER
        if decoy != "p5_annotation_only":
            self.fics[f"mi-{tag}"] = [F.fic(f"k8s-{tag}", issuer, subject)]
        self._assign(pid, READER if decoy == "p5_reader" else OWNER, f"/subscriptions/{sub}")
        if decoy is None:
            self.e.planted_cross.add(f"ow:azure:principal:{pid}")

    def p6(self, decoy: Optional[str] = None):
        sub, _ = self._subscription()
        tag = self._id()
        subject, expression = f"repo:contoso/deploy-{tag}:pull_request", None
        form = "app" if decoy == "p6_no_service_principal" else \
            "mi" if decoy or self.rng.random() < 0.5 else "app"
        # A claims-matching (flexible) credential exists on app registrations only.
        if form == "app" and self.rng.random() < 0.4:
            subject, expression = None, "claims['sub'] matches 'repo:contoso/*'"
        if decoy == "p6_protected_branch":
            subject, expression = f"repo:contoso/deploy-{tag}:ref:refs/heads/main", None
        # Any audience: the workflow asks for the one the credential names.
        audiences = [self.rng.choice((F.TOKEN_EXCHANGE, "api://AzureADTokenExchangeUSGov",
                                      "api://contoso-deploy"))]
        if form == "mi":
            pid = self._managed_identity(sub, tag)
            self.fics[f"mi-{tag}"] = [F.fic(f"gh-{tag}", GITHUB, subject, audiences=audiences)]
        else:
            app_id, pid = self._app(tag)
            self.e.entra[Dir.APP_FICS][app_id] = [F.app_fic(
                f"gh-{tag}", subject, audiences=audiences, expression=expression)]
            if decoy == "p6_no_service_principal":
                self.e.entra["service_principals"] = [
                    s for s in self.e.entra["service_principals"] if s["id"] != pid]
        self._assign(pid, READER if decoy == "p6_reader" else OWNER, f"/subscriptions/{sub}")
        if decoy is None:
            self.e.planted.add(("AZ-PATH-06", f"ow:azure:principal:{pid}"))

    def p7(self, decoy: Optional[str] = None):
        sub, _ = self._subscription()
        tag, target = self._id(), self._id()
        pid = self._vm(sub, tag, exposed=decoy != "p7_unexposed")
        target_pid = self._vm(sub, target, exposed=False)
        self._assign(pid, RUNCMD, F.rid(F.VM_T, f"vm-{target}", sub=sub, rg=RG))
        self._assign(target_pid, READER if decoy == "p7_target_reader" else OWNER,
                     f"/subscriptions/{sub}")
        if decoy is None:
            self.e.planted.add(("AZ-PATH-07", self._vm_id(sub, tag)))
            self.e.admin_entries.add(self._vm_id(sub, tag))

    def p8(self, decoy: Optional[str] = None):
        sub, _ = self._subscription()
        tag = self._id()
        tags = {} if decoy == "p8_untagged" else self.rng.choice((
            {"DataClassification": "Confidential"}, {"Sensitivity": "PII"}, {"phi": "true"}))
        acls = {"defaultAction": "Deny" if decoy == "p8_firewalled" else "Allow"}
        anon = False if decoy == "p8_disallowed" else self.rng.choice((True, None))
        name = self._store(sub, tag, allowBlobPublicAccess=anon, allowSharedKeyAccess=False,
                           networkAcls=acls)
        self.rg["storage"][-1]["tags"] = tags
        level = "None" if decoy == "p8_private" else self.rng.choice(("Blob", "Container"))
        c = F.container(name, f"data-{tag}", level)
        c["id"] = (f"{F.rid('Microsoft.Storage/storageAccounts', name, sub=sub, rg=RG)}"
                   f"/blobServices/default/containers/data-{tag}")
        self.containers[name] = [c]
        if decoy in (None, "p8_untagged"):
            self.e.public_containers.add(_low(c["id"]))
        if decoy is None:
            self.e.planted.add(("AZ-PATH-08", _low(c["id"])))


def _plus_days(day: str, n: int) -> str:
    import datetime
    d = datetime.date.fromisoformat(day) + datetime.timedelta(days=n)
    return f"{d.isoformat()}T00:00:00Z"


def build(seed: int, *, max_per_shape: int = 3) -> Estate:
    """1 to ``max_per_shape`` planted instances of every path, and one to two of every
    decoy, in a seed-dependent order and with seed-dependent variants."""
    b = _Builder(seed)
    work = [(shape, None) for shape in PLANTED_SHAPES
            for _ in range(b.rng.randint(1, max_per_shape))]
    work += [(d.split("_", 1)[0], d) for d in DECOYS for _ in range(b.rng.randint(1, 2))]
    b.rng.shuffle(work)
    for shape, decoy in work:
        getattr(b, shape)(decoy)
        key = decoy or shape
        b.e.shapes[key] = b.e.shapes.get(key, 0) + 1
    return b.e
