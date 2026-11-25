"""A fake Kubernetes API server: a ``k8s_source`` transport over fixed objects.

It answers the reads MonitorCloud makes: the kube-system namespace (who the cluster is),
``/version`` and ``/apis`` (what distribution), and the standard LISTs, paged by
``limit``/``continue`` when asked to split. Any read can be refused (403) or fail (no
answer), and every call is recorded so a test can say what was read.

``builtins()`` are the roles and bindings every API server creates and reconciles itself
(labelled ``kubernetes.io/bootstrapping: rbac-defaults``): a scan must not report them.
"""
from typing import Dict, Iterable, List, Optional

from engine.k8s_source import ADAPTER_GROUPS, ADAPTER_RESOURCES, RESOURCES, Response

UID = "6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b"
OTHER_UID = "0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d"
CA = ("-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUOverWatchTestCAOnlyNotARealCert0wCgYIKoZIzj0E"
      "\n-----END CERTIFICATE-----\n")
TOKEN = "eyJhbGciOiJSUzI1NiJ9.test-token-not-real.sig"
API = "https://k8s.example.invalid:6443"
_BY_PATH = {r.path: n for n, r in {**RESOURCES, **ADAPTER_RESOURCES}.items()}
_DEFAULTS = {"kubernetes.io/bootstrapping": "rbac-defaults"}


class FakeApiServer:
    def __init__(self, objects: Optional[Dict[str, List[dict]]] = None, *, uid: str = UID,
                 version: str = "v1.30.4", groups: Iterable[str] = (), deny: Iterable[str] = (),
                 deny_all: bool = False, unavailable: Iterable[str] = (), page_size: int = 0,
                 refuse_identity: bool = False, issuer: Optional[str] = None,
                 issuer_status: Optional[int] = None):
        self.objects = {k: list(v) for k, v in (objects or {}).items()}
        self.uid, self.version, self.groups = uid, version, list(groups)
        self.deny, self.deny_all = set(deny), deny_all
        self.unavailable = set(unavailable)
        self.page_size = page_size
        self.refuse_identity = refuse_identity
        self.issuer = issuer
        #: answer the OpenID discovery document with this status instead (403: a cluster
        #: hardened by removing the system:service-account-issuer-discovery binding)
        self.issuer_status = issuer_status
        self.calls: List[str] = []
        self.split = 0

    def __call__(self, path: str, params) -> Response:
        params = dict(params or {})
        self.calls.append(path)
        if path == "/api/v1/namespaces/kube-system":
            if self.refuse_identity:
                return Response(403)
            return Response(200, {"metadata": {"name": "kube-system", "uid": self.uid}})
        if path == "/version":
            return Response(200, {"gitVersion": self.version})
        if path == "/apis":
            return Response(200, {"groups": [{"name": g} for g in self.groups]})
        if path == "/.well-known/openid-configuration":
            if self.issuer_status is not None:
                return Response(self.issuer_status)
            return Response(200, {"issuer": self.issuer}) if self.issuer else Response(404)
        name = _BY_PATH.get(path)
        if name is None:
            return Response(404)
        if name in ADAPTER_GROUPS and ADAPTER_GROUPS[name] not in self.groups:
            return Response(404)            # an API group this cluster does not serve
        if self.deny_all or name in self.deny:
            return Response(403)
        if name in self.unavailable:
            return Response(0, None, "timeout")
        items = self.objects.get(name, [])
        limit = int(params.get("limit") or 0)
        size = min(x for x in (self.page_size, limit) if x) if (self.page_size or limit) else 0
        if not size or len(items) <= size:
            return Response(200, {"items": list(items), "metadata": {}})
        start = int(params.get("continue") or 0)
        end = start + size
        if start == 0 and self.page_size:
            self.split += 1
        meta = {"continue": str(end)} if end < len(items) else {}
        return Response(200, {"items": items[start:end], "metadata": meta})


# ── object builders ──────────────────────────────────────────────────────────
def ns(name: str, enforce: Optional[str] = None, **labels) -> dict:
    labels = dict(labels)
    if enforce:
        labels["pod-security.kubernetes.io/enforce"] = enforce
    return {"metadata": {"name": name, "uid": f"ns-{name}", "labels": labels}}


#: The projected token the Azure Workload Identity webhook injects into a labelled pod.
WI_AUDIENCE = "api://AzureADTokenExchange"


def projected_token(audience: Optional[str] = WI_AUDIENCE, name="azure-identity-token") -> dict:
    """A projected serviceAccountToken volume. ``audience=None`` is the API server's own
    audience (an API token); the webhook's volume carries the token-exchange audience."""
    source = {"path": "token", "expirationSeconds": 3600}
    if audience:
        source["audience"] = audience
    return {"name": name, "projected": {"sources": [{"serviceAccountToken": source}]}}


def pod(name: str, namespace: str = "app", *, sa: Optional[str] = "app", host_network=False,
        host_pid=False, volumes=(), env_secret: Optional[str] = None,
        automount: Optional[bool] = None, **sc) -> dict:
    container = {"name": "c", "securityContext": dict(sc)}
    if env_secret:
        container["env"] = [{"name": "PW", "valueFrom": {"secretKeyRef": {"name": env_secret,
                                                                          "key": "pw"}}}]
    spec = {"containers": [container], "volumes": list(volumes)}
    if automount is not None:
        spec["automountServiceAccountToken"] = automount
    if sa:
        spec["serviceAccountName"] = sa
    if host_network:
        spec["hostNetwork"] = True
    if host_pid:
        spec["hostPID"] = True
    return {"metadata": {"name": name, "namespace": namespace}, "spec": spec}


def hardened(name: str, namespace: str = "app") -> dict:
    """A pod that passes every pod check."""
    p = pod(name, namespace, runAsNonRoot=True, runAsUser=1000, allowPrivilegeEscalation=False,
            capabilities={"drop": ["ALL"]}, seccompProfile={"type": "RuntimeDefault"})
    return p


def sa(name: str, namespace: str, automount: Optional[bool] = None,
       wi_client_id: Optional[str] = None, created: Optional[str] = None) -> dict:
    meta = {"name": name, "namespace": namespace}
    if created:
        meta["creationTimestamp"] = created
    if wi_client_id:
        meta["annotations"] = {"azure.workload.identity/client-id": wi_client_id}
    out = {"metadata": meta}
    if automount is not None:
        out["automountServiceAccountToken"] = automount
    return out


def cluster_role(name: str, *rules, builtin=False) -> dict:
    meta = {"name": name, **({"labels": dict(_DEFAULTS)} if builtin else {})}
    return {"metadata": meta, "rules": list(rules)}


def role(name: str, namespace: str, *rules) -> dict:
    return {"metadata": {"name": name, "namespace": namespace}, "rules": list(rules)}


def rule(groups, resources, verbs) -> dict:
    return {"apiGroups": list(groups), "resources": list(resources), "verbs": list(verbs)}


def crb(name: str, role_name: str, *subjects, builtin=False,
        created: Optional[str] = None) -> dict:
    meta = {"name": name, **({"labels": dict(_DEFAULTS)} if builtin else {})}
    if created:
        meta["creationTimestamp"] = created
    return {"metadata": meta, "roleRef": {"kind": "ClusterRole", "name": role_name},
            "subjects": list(subjects)}


def rb(name: str, namespace: str, role_name: str, *subjects, kind="Role",
       created: Optional[str] = None) -> dict:
    meta = {"name": name, "namespace": namespace}
    if created:
        meta["creationTimestamp"] = created
    return {"metadata": meta, "roleRef": {"kind": kind, "name": role_name},
            "subjects": list(subjects)}


def user(name):
    return {"kind": "User", "name": name}


def group(name):
    return {"kind": "Group", "name": name}


def svc_account(name, namespace):
    return {"kind": "ServiceAccount", "name": name, "namespace": namespace}


def netpol(name: str, namespace: str, *, deny_all=False) -> dict:
    spec = {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]} if deny_all else \
        {"podSelector": {"matchLabels": {"app": "web"}}, "policyTypes": ["Ingress"],
         "ingress": [{"from": [{"podSelector": {}}]}]}
    return {"metadata": {"name": name, "namespace": namespace}, "spec": spec}


def service(name: str, namespace: str = "app", *, lb_ip: Optional[str] = None,
            lb_host: Optional[str] = None, kind: str = "LoadBalancer") -> dict:
    """A Service; a LoadBalancer one reports its load balancer under status."""
    points = [{k: v for k, v in (("ip", lb_ip), ("hostname", lb_host)) if v}]
    return {"metadata": {"name": name, "namespace": namespace}, "spec": {"type": kind},
            "status": {"loadBalancer": {"ingress": points if any(points) else []}}}


def ingress(name: str, namespace: str = "app", *, hosts=(), lb_ip: Optional[str] = None,
            lb_host: Optional[str] = None) -> dict:
    points = [{k: v for k, v in (("ip", lb_ip), ("hostname", lb_host)) if v}]
    return {"metadata": {"name": name, "namespace": namespace},
            "spec": {"rules": [{"host": h} for h in hosts]},
            "status": {"loadBalancer": {"ingress": points if any(points) else []}}}


def webhook_config(name: str, *, failure="Fail", resources=("pods",), selector=None) -> dict:
    w = {"name": f"{name}.example.invalid", "failurePolicy": failure,
         "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"],
                    "resources": list(resources)}]}
    if selector is not None:
        w["namespaceSelector"] = selector
    return {"metadata": {"name": name}, "webhooks": [w]}


def builtins() -> Dict[str, List[dict]]:
    """What a fresh API server serves: Kubernetes' own roles and bindings."""
    return {
        "clusterroles": [
            cluster_role("cluster-admin", rule(["*"], ["*"], ["*"]), builtin=True),
            cluster_role("system:discovery", rule([""], ["namespaces"], ["get"]), builtin=True),
            cluster_role("system:controller:replicaset-controller",
                         rule([""], ["pods"], ["create", "delete"]), builtin=True),
            cluster_role("admin", rule([""], ["pods", "secrets"], ["*"]), builtin=True),
            cluster_role("view", rule([""], ["pods"], ["get", "list"]), builtin=True),
        ],
        "clusterrolebindings": [
            crb("cluster-admin", "cluster-admin", group("system:masters"), builtin=True),
            crb("system:discovery", "system:discovery", group("system:authenticated"),
                builtin=True),
            crb("system:controller:replicaset-controller",
                "system:controller:replicaset-controller",
                svc_account("replicaset-controller", "kube-system"), builtin=True),
        ],
        "roles": [], "rolebindings": [],
        "namespaces": [ns("kube-system"), ns("default")],
        "serviceaccounts": [sa("default", "kube-system")],
        "pods": [pod("kube-proxy", "kube-system", host_network=True, privileged=True)],
        "networkpolicies": [], "validatingwebhookconfigurations": [],
    }


def audit_event(at: str, *, user: Optional[str] = None, verb: str = "get",
                resource: str = "pods", namespace: Optional[str] = None,
                name: Optional[str] = None, subresource: Optional[str] = None,
                allowed_by: Optional[str] = None, code: Optional[int] = 200,
                impersonated: Optional[str] = None) -> dict:
    """One ``audit.k8s.io/v1`` Event, as an API server's audit backend writes it.
    ``allowed_by`` is the RBAC authorizer's credit: ``ClusterRoleBinding "x"`` or
    ``RoleBinding "x/ns"``, written into ``authorization.k8s.io/reason`` the way the
    authorizer phrases it."""
    obj = {"resource": resource, "apiVersion": "v1"}
    if namespace:
        obj["namespace"] = namespace
    if name:
        obj["name"] = name
    if subresource:
        obj["subresource"] = subresource
    ev = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata",
          "stage": "ResponseComplete", "verb": verb, "objectRef": obj,
          "user": {"username": user or "alice", "groups": ["system:authenticated"]},
          "requestReceivedTimestamp": at, "stageTimestamp": at,
          "annotations": {"authorization.k8s.io/decision": "allow"}}
    if code is not None:
        ev["responseStatus"] = {"metadata": {}, "code": code}
    if allowed_by:
        ev["annotations"]["authorization.k8s.io/reason"] = (
            f"RBAC: allowed by {allowed_by} of ClusterRole \"view\" to User \"alice\"")
    if impersonated:
        ev["impersonatedUser"] = {"username": impersonated}
    return ev


def merge(*estates: Dict[str, List[dict]]) -> Dict[str, List[dict]]:
    out: Dict[str, List[dict]] = {}
    for e in estates:
        for k, v in e.items():
            out.setdefault(k, []).extend(v)
    return out


#: Review 2026-11-09, R-20: the routes to a pod (or to a token) that never say "create
#: pods", one subject each: (subject, ClusterRole rule, the KIEM primitive it is).
WORKLOAD_ROUTES = (
    ("deployer-eve", rule(["apps"], ["deployments", "daemonsets"], ["create"]),
     "create or change workloads that run pods as any service account"),
    ("sts-ivy", rule(["apps"], ["statefulsets", "replicasets"], ["patch"]),
     "create or change workloads that run pods as any service account"),
    ("jobs-hal", rule(["batch"], ["jobs", "cronjobs"], ["create"]),
     "create or change workloads that run pods as any service account"),
    ("rc-jan", rule([""], ["replicationcontrollers"], ["update"]),
     "create or change workloads that run pods as any service account"),
    ("pod-editor-frank", rule([""], ["pods"], ["update", "patch"]),
     "replace the image of running pods"),
    ("secret-patcher-kim", rule([""], ["secrets"], ["patch"]),
     "rewrite Secrets, which returns their values"),
    ("secret-maker-gina", rule([""], ["secrets"], ["create"]),
     "create service-account token Secrets"),
)


def workload_routes(namespace: Optional[str] = None) -> Dict[str, List[dict]]:
    """One user per WORKLOAD_ROUTES entry, holding its rule cluster-wide (or, with
    ``namespace``, through a RoleBinding there)."""
    out: Dict[str, List[dict]] = {"clusterroles": [], "clusterrolebindings": [],
                                  "rolebindings": []}
    for subject, r, _label in WORKLOAD_ROUTES:
        out["clusterroles"].append(cluster_role(f"route-{subject}", r))
        if namespace:
            out["rolebindings"].append(rb(f"route-{subject}", namespace, f"route-{subject}",
                                          user(subject), kind="ClusterRole"))
        else:
            out["clusterrolebindings"].append(crb(f"route-{subject}", f"route-{subject}",
                                                  user(subject)))
    return out


def population_grants() -> Dict[str, List[dict]]:
    """Review 2026-11-09, R-21: grants to the ``system:`` groups that are populations, not
    components: cluster-admin to every service account and to every node, and admin to
    every service account in ``app``; with a pod in ``app`` running as its own account."""
    return {
        "namespaces": [ns("app")],
        "serviceaccounts": [sa("web", "app")],
        "pods": [pod("web-0", "app", sa="web")],
        "clusterrolebindings": [
            crb("everyone-admin", "cluster-admin", group("system:serviceaccounts")),
            crb("app-ns-admin", "admin", group("system:serviceaccounts:app")),
            crb("nodes-admin", "cluster-admin", group("system:nodes")),
        ]}


def exposed_cluster() -> Dict[str, List[dict]]:
    """A cluster with one finding for nearly every check, beside Kubernetes' own objects."""
    return merge(builtins(), {
        "namespaces": [ns("app"), ns("web", enforce="privileged"),
                       ns("locked", enforce="restricted")],
        "pods": [
            pod("priv", privileged=True, allowPrivilegeEscalation=True,
                capabilities={"add": ["SYS_ADMIN"]}),
            pod("hostnet", host_network=True, host_pid=True,
                volumes=[{"name": "root", "hostPath": {"path": "/"}}]),
            pod("envsecret", env_secret="db-password"),
            pod("default-sa", sa=None),
            pod("in-default", "default"),
            hardened("good", "locked"),
        ],
        # legacy-ci: no pod runs as it (P0.11, K8S-KIEM-03). ci, which ci-full binds, does
        # not exist at all (K8S-KIEM-04).
        "serviceaccounts": [sa("default", "app"), sa("default", "locked", automount=False),
                            sa("app", "app"), sa("legacy-ci", "app")],
        "clusterroles": [
            cluster_role("reader", rule([""], ["pods"], ["get"])),
            cluster_role("wild", rule(["apps"], ["*"], ["get"])),
            cluster_role("secret-reader", rule([""], ["secrets"], ["get", "list"])),
            cluster_role("node-proxy", rule([""], ["nodes/proxy"], ["get"])),
            cluster_role("escalator", rule(["rbac.authorization.k8s.io"], ["clusterroles"],
                                           ["escalate", "bind"])),
            cluster_role("full", rule(["*"], ["*"], ["*"])),
        ],
        "clusterrolebindings": [
            crb("anon-read", "reader", user("system:anonymous")),
            crb("ops-admin", "cluster-admin", group("ops")),
            crb("ci-full", "full", svc_account("ci", "app")),
            crb("wild-alice", "wild", user("alice")),
            crb("secrets-bob", "secret-reader", user("bob")),
            crb("proxy-carol", "node-proxy", user("carol")),
            crb("esc-dave", "escalator", user("dave")),
        ],
        "roles": [role("deployer", "app", rule([""], ["pods"], ["create"]))],
        "rolebindings": [rb("deployer", "app", "deployer", user("erin"))],
        "networkpolicies": [netpol("web-only", "web"), netpol("deny", "locked", deny_all=True)],
        "validatingwebhookconfigurations": [webhook_config("open-policy", failure="Ignore")],
        # the attack surface: one load balancer by address, one by host name
        "services": [service("web", "web", lb_ip="34.120.10.20"),
                     service("internal", "app", kind="ClusterIP")],
        "ingresses": [ingress("shop", "web", hosts=("shop.example.com",),
                              lb_host="a1b2c3-123456.us-east-1.elb.amazonaws.com")],
    })
