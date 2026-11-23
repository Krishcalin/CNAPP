#!/usr/bin/env python3
"""aws_kube.py — pure core for the agentless KSPM + KIEM slice (Phase 3).

MonitorCloud reads Kubernetes posture WITHOUT an in-cluster agent, in two layers:

  * **Layer A (always on, no grant, no cluster reachability):** the AWS **EKS Access
    Entries** API maps an AWS principal → a K8s access policy / group, and **EKS Pod
    Identity** maps a ServiceAccount → an AWS IAM role. Both are ``eks:*`` reads already
    covered by ``SecurityAudit`` — no new onboarding step.
  * **Layer B (optional, injected read-only K8s API seam):** ``GET``/``LIST`` on RBAC,
    ServiceAccounts, Pods, Pod-Security-Admission labels, and NetworkPolicies, behind an
    EKS bearer token. Fail-open when the endpoint is unreachable or read access is not
    granted.

This module holds the **boto3-free** EKS logic — the EKS bearer-token minter (pure
SigV4 presign, lazy botocore import), the access-policy tier classifier, IRSA trust and
reachability — so the whole KSPM/KIEM false-positive/false-negative catalogue runs offline.
The posture logic that holds on any cluster (RBAC, pods, PSA, NetworkPolicy) is in
``k8s_core`` and re-exported here; reads go through ``k8s_source``, whose EKS transport,
``default_k8s_request``, is this module's one socket-touching function. The thin,
reachability-gated collectors live in ``aws_live_scanner.py`` and call these functions.

READ-ONLY invariant: every K8s call is ``GET``/``LIST``; effective RBAC is computed HERE
from listed objects, so the scanner never issues a ``SelfSubjectAccessReview`` /
``SelfSubjectRulesReview`` / ``TokenReview`` (those are POST/create).
"""
from __future__ import annotations

import base64
import re
from typing import Dict, List, Optional, Set, Tuple

# ── EKS access-policy tiers (KIEM) ────────────────────────────────────────────
# The managed EKS cluster-access policies, classified by their (account-less,
# partition-varying) ARN's last segment. Ranked so classify_access_entry can take a MAX.
_TIER_BY_POLICY = {
    "AmazonEKSClusterAdminPolicy": "CLUSTER_ADMIN",
    "AmazonEKSAdminPolicy": "NAMESPACE_ADMIN",
    "AmazonEKSEditPolicy": "EDIT",
    "AmazonEKSAdminViewPolicy": "SECRET",   # read-all incl. Secrets + RBAC
    "AmazonEKSViewPolicy": "VIEW",
}
_TIER_RANK = {"CLUSTER_ADMIN": 5, "NAMESPACE_ADMIN": 4, "EDIT": 3, "SECRET": 2,
              "VIEW": 1, "OTHER": 0}
IRSA_ANNOTATION = "eks.amazonaws.com/role-arn"

# The provider-neutral half lives in k8s_core (Kubernetes slice 1). Re-exported, so the
# scanner and everything else keep calling aws_kube.<name> and get the same functions.
from engine.k8s_core import (ANON_GROUPS, PRIVESC_VERBS, evaluate_rbac,  # noqa: F401,E402
                             is_system_namespace, namespace_has_default_deny,
                             pod_security_findings, pod_service_account, psa_enforce_level,
                             sa_automounts_token)


def access_policy_tier(policy_arn: str) -> str:
    """Classify an EKS access-policy ARN by its last segment (partition-agnostic)."""
    name = (policy_arn or "").rstrip("/").split("/")[-1]
    return _TIER_BY_POLICY.get(name, "OTHER")


def classify_access_entry(entry: dict, associated_policies: List[dict]) -> Tuple[str, str, Set[str]]:
    """Return ``(max_tier, scope, kubernetesGroups)`` for an access entry + its associated
    policies. ``system:masters`` in the entry's groups is cluster-admin regardless of policy.
    ``describe_access_entry`` does NOT return the policies — the caller must pass the result
    of ``list_associated_access_policies``."""
    groups = set(entry.get("kubernetesGroups") or [])
    best_tier, best_scope = "OTHER", "cluster"
    if "system:masters" in groups:
        best_tier, best_scope = "CLUSTER_ADMIN", "cluster"
    for ap in associated_policies or []:
        tier = access_policy_tier(ap.get("policyArn", ""))
        scope = ((ap.get("accessScope") or {}).get("type")) or "cluster"
        if _TIER_RANK.get(tier, 0) > _TIER_RANK.get(best_tier, 0):
            best_tier, best_scope = tier, scope
    return best_tier, best_scope, groups


def tier_is_admin(tier: str) -> bool:
    return tier == "CLUSTER_ADMIN"


def tier_rank(tier: str) -> int:
    return _TIER_RANK.get(tier, 0)


# ── EKS Kubernetes-API bearer token (pure SigV4 presign; no socket) ──────────
def build_eks_bearer_token(credentials, region: str, cluster: str) -> str:
    """Mint an EKS API bearer token — ``"k8s-aws-v1." + base64url_nopad(presigned
    sts:GetCallerIdentity GET URL)`` — bound to ``cluster`` via the signed
    ``x-k8s-aws-id`` header (so a token cannot be replayed to another cluster). This is
    exactly what ``aws eks get-token`` / aws-iam-authenticator emit. Pure crypto, no
    socket; botocore is imported lazily so the rest of this module stays offline-import.

    ``credentials`` is a botocore ``Credentials`` (access_key/secret_key/token). The
    presign uses the REGIONAL STS endpoint. ``X-Amz-Expires=60`` is cosmetic — the STS
    presigned URL is valid ~15 min, so the caller regenerates per scan."""
    from botocore import session as _bcsession   # lazy: keeps import light + offline
    from botocore.signers import RequestSigner

    work = _bcsession.get_session()
    service_id = work.get_service_model("sts").service_id
    signer = RequestSigner(service_id, region, "sts", "v4", credentials,
                           work.get_component("event_emitter"))
    presigned = signer.generate_presigned_url(
        {"method": "GET",
         "url": f"https://sts.{region}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
         "body": {}, "headers": {"x-k8s-aws-id": cluster}, "context": {}},
        region_name=region, expires_in=60, operation_name="")
    return "k8s-aws-v1." + base64.urlsafe_b64encode(presigned.encode("utf-8")).decode("utf-8").rstrip("=")


# ── IRSA: the ServiceAccount -> IAM role bridge (KSPM-04, the KIEM graph) ────
def irsa_role_arn(sa_obj: dict) -> Optional[str]:
    """IRSA: a ServiceAccount annotated ``eks.amazonaws.com/role-arn`` assumes that AWS
    IAM role (the K8s→AWS cross-plane bridge)."""
    arn = ((sa_obj.get("metadata") or {}).get("annotations") or {}).get(IRSA_ANNOTATION)
    return arn if (arn and str(arn).startswith("arn:")) else None


# ── IRSA trust: the role's trust policy is the authority, the annotation a hint ──
# The annotation only tells the pod-identity webhook which role to name in the token
# exchange. Whether STS honours it is decided by the ROLE's trust: an Allow federating this
# cluster's OIDC provider whose ``:sub`` admits the ServiceAccount. Reading the annotation
# alone drew edges to roles that never trusted the cluster, and missed roles whose trust
# admits SAs that carry no annotation at all.
_WEB_IDENTITY_ACTIONS = frozenset({"sts:assumerolewithwebidentity", "sts:*", "*"})


def oidc_provider_path(issuer: Optional[str]) -> Optional[str]:
    """An EKS cluster's OIDC issuer URL as IAM names it:
    ``https://oidc.eks.us-east-1.amazonaws.com/id/ABC`` ->
    ``oidc.eks.us-east-1.amazonaws.com/id/ABC``. It is both the suffix of the provider ARN
    a trust policy federates and the prefix of its condition keys (``<path>:sub``)."""
    if not issuer or not isinstance(issuer, str):
        return None
    path = issuer.strip()
    if path.lower().startswith("https://"):
        path = path[len("https://"):]
    return path.rstrip("/") or None


def _iam_like(pattern: str, value: str) -> bool:
    """IAM ``StringLike``: ``*`` is any run of characters, ``?`` exactly one; nothing else
    is special (unlike fnmatch, ``[`` is a literal)."""
    rx = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.fullmatch(rx, value, flags=re.DOTALL) is not None


def _values(v) -> List[str]:
    if v is None:
        return []
    return [str(v)] if isinstance(v, (str, int, float, bool)) else [str(x) for x in v]


def _federates(stmt: dict, provider_path: str) -> bool:
    return any(str(f).lower().endswith(":oidc-provider/" + provider_path.lower())
               for f in stmt.get("federated") or [])


def trust_federates(trust: Optional[List[dict]], provider_path: Optional[str]) -> bool:
    """Does any statement of this trust name the cluster's OIDC provider? (cheap prefilter)"""
    return bool(trust and provider_path and any(_federates(s, provider_path) for s in trust))


def irsa_trust_verdict(trust: Optional[List[dict]], provider_path: Optional[str],
                       namespace: str, sa_name: str) -> Tuple[Optional[str], bool]:
    """Does a role's trust admit ServiceAccount ``namespace/sa_name`` of the cluster whose
    IAM OIDC provider is ``provider_path``?

    ``trust`` is the role's statements as ``parse_trust_policy`` returns them, or None when
    the trust could not be read. Returns ``(verdict, conditioned)``:

      * ``("match", c)`` — an Allow federates the provider for web identity and its ``:sub``
        admits the SA (no ``:sub`` condition admits every SA in the cluster). ``c`` is True
        when the statement also carries a condition beyond ``:sub``/``:aud``, or a
        conditioned Deny on the provider might still apply.
      * ``("no_match", False)`` — the readable trust provably does not admit it.
      * ``(None, False)`` — cannot decide: the trust is unreadable, or a ``:sub`` operator
        this function does not model. The caller keeps a CONDITIONED edge — never drops it,
        never presents it as proven.

    ``:aud`` never blocks: the pod chooses its projected token's audience.
    """
    if trust is None or not provider_path:
        return None, False
    pp = provider_path.lower()
    sub_key, aud_key = f"{pp}:sub", f"{pp}:aud"
    subject = f"system:serviceaccount:{namespace}:{sa_name}"
    match_conditioned: Optional[bool] = None     # least-conditioned matching Allow
    undecided = conditioned_deny = False
    for st in trust:
        if not _federates(st, pp):
            continue
        actions = st.get("actions") or set()
        if actions and not (actions & _WEB_IDENTITY_ACTIONS):
            continue
        cond = st.get("condition") or {}
        if st.get("effect") == "Deny":
            if cond:
                conditioned_deny = True
                continue
            return "no_match", False             # an unconditional Deny on the provider
        sub_ok, extra, unknown = True, False, False
        for op, kv in cond.items():
            if not isinstance(kv, dict):
                unknown = True
                continue
            for key, vals in kv.items():
                k = str(key).lower()
                if k == aud_key:
                    continue
                if k != sub_key:
                    extra = True
                    continue
                values = _values(vals)
                if op == "StringEquals":
                    sub_ok = sub_ok and subject in values
                elif op == "StringEqualsIgnoreCase":
                    sub_ok = sub_ok and subject.lower() in {v.lower() for v in values}
                elif op == "StringLike":
                    sub_ok = sub_ok and any(_iam_like(v, subject) for v in values)
                else:
                    unknown = True
        if unknown:
            undecided = True
        elif sub_ok:
            match_conditioned = extra if match_conditioned is None else (match_conditioned and extra)
    if match_conditioned is not None:
        return "match", match_conditioned or conditioned_deny
    if undecided or conditioned_deny:
        return None, False
    return "no_match", False


# ── reachability decision (from describe_cluster alone, before connecting) ────
def cluster_reachability(cluster: dict) -> Tuple[bool, str]:
    """Decide, from the ``describe_cluster`` dict alone, whether the K8s API layer can
    even be attempted. Returns ``(attemptable, reason)``. A private-only endpoint or a
    CONFIG_MAP-only auth mode is not attemptable agentlessly from outside the VPC."""
    vpc = cluster.get("resourcesVpcConfig") or {}
    public = vpc.get("endpointPublicAccess", True)
    private = vpc.get("endpointPrivateAccess", False)
    auth = ((cluster.get("accessConfig") or {}).get("authenticationMode")) or "API_AND_CONFIG_MAP"
    if not cluster.get("endpoint") or not (cluster.get("certificateAuthority") or {}).get("data"):
        return False, "cluster endpoint / CA not yet available (creating?)"
    if not public and private:
        return False, ("private-only API endpoint — run the K8s-API layer from inside the "
                       "VPC / via PrivateLink")
    if not public and not private:
        return False, "API endpoint access disabled"
    if auth == "CONFIG_MAP":
        return False, ("authenticationMode=CONFIG_MAP — identity mapping lives only in the "
                       "aws-auth ConfigMap; grant an EKS Access Entry (API mode) to read it")
    return True, "public endpoint reachable"


# ── the ONLY socket-touching function (injected seam default; mirrors default_http_post) ──
#: Per request. A LIST is paged (``k8s_source.PAGE_LIMIT``), so this bounds one page, not a
#: whole cluster's pods.
K8S_TIMEOUT = 8


def _no_redirects():
    """A redirect handler that refuses every redirect. The request carries the bearer token,
    and urllib would re-send it to wherever a 3xx points; an API server never redirects a
    GET it serves, so a 3xx is answered as the error it is."""
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    return _NoRedirect()


def _opener(ssl_ctx):
    import urllib.request
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl_ctx),
                                       _no_redirects())


def default_k8s_request(ctx: dict, path: str, params: Optional[Dict[str, str]] = None):
    """GET a Kubernetes API path with an EKS bearer token, TLS-pinned to the cluster's own CA,
    and say what happened: a ``k8s_source.Response`` with the HTTP status (401 and 403 are a
    refusal, not a failure) or status 0 and the reason when no answer came. ``params`` is the
    query (``limit``/``continue`` when paging). ``ctx`` = ``{cluster, region, endpoint,
    ca_data(base64 PEM), credentials(botocore)}``. READ-ONLY: only ever issues GET."""
    from engine.k8s_source import Response

    endpoint = (ctx.get("endpoint") or "").rstrip("/")
    if not endpoint or not ctx.get("credentials"):
        return Response(0, None, "no endpoint or credentials for the cluster")
    try:
        token = build_eks_bearer_token(ctx["credentials"], ctx["region"], ctx["cluster"])
        ca_pem = base64.b64decode(ctx["ca_data"]).decode("utf-8")
    except Exception as e:                    # no token, or a CA that is not base64 PEM
        return Response(0, None, type(e).__name__)
    return _https_get(endpoint, ca_pem, token, path, params)


#: One page of a LIST is far below this; a body above it is not an API server's answer.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024


def _https_get(base: str, ca_pem: str, token: str, path: str,
               params: Optional[Dict[str, str]] = None):
    """The one GET every Kubernetes read makes: bearer token, TLS verified against the
    cluster's CA only, no redirects, a bounded body. Returns a ``k8s_source.Response``."""
    import json as _json
    import ssl
    import urllib.error
    import urllib.parse
    import urllib.request
    from engine.k8s_source import Response

    query = ("?" + urllib.parse.urlencode(params)) if params else ""
    try:
        ssl_ctx = ssl.create_default_context(cadata=ca_pem)   # verify against the cluster CA only
        req = urllib.request.Request(
            base.rstrip("/") + path + query, method="GET",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
        with _opener(ssl_ctx).open(req, timeout=K8S_TIMEOUT) as resp:
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                return Response(0, None, "the response exceeded the size limit")
            return Response(resp.status, _json.loads(data.decode("utf-8")))
    except urllib.error.HTTPError as e:
        return Response(e.code, None, f"HTTP {e.code}")
    except Exception as e:                    # unreachable / TLS / timeout / not JSON
        return Response(0, None, type(e).__name__)


def bearer_transport(api_server: str, ca_pem: str, token: str):
    """A ``k8s_source.Transport`` for a cluster reached with a bearer token (the generic
    connector, providers/k8s_plugin): the same GET as EKS, against ``api_server`` (a path
    prefix such as a proxy's is kept). The address is checked before anything is sent."""
    from engine.k8s_source import Response, api_server_problem
    problem = api_server_problem(api_server)

    def transport(path: str, params):
        if problem:
            return Response(0, None, problem)
        return _https_get(api_server, ca_pem, token, path, params)
    return transport


def default_k8s_get(ctx: dict, path: str) -> Optional[dict]:
    """The older seam: the decoded JSON of a 200, or ``None`` on ANY other outcome. It cannot
    tell a refusal from a failure and does not page; the scanner reads through
    ``default_k8s_request`` and ``k8s_source`` instead. READ-ONLY: only ever issues GET."""
    resp = default_k8s_request(ctx, path)
    return resp.body if resp.status == 200 and isinstance(resp.body, dict) else None
