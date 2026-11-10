"""Phase 1, Kubernetes slice 1: the engine split (docs/MULTICLOUD_ROADMAP.md).

``k8s_core`` is the posture logic that holds on any cluster, moved out of ``aws_kube``
verbatim; ``k8s_source`` reads a cluster so that a refused, throttled, failed or cut-off
LIST is never an empty one, pages large lists, and names a cluster by its kube-system UID.
Then the EKS Layer B through both, where the results must match what they were.
"""
import ast
import os
import sys
import urllib.error

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import aws_kube, cnapp_ref, k8s_core, k8s_source as KS      # noqa: E402
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable  # noqa: E402

MOVED = ("ANON_GROUPS", "PRIVESC_VERBS", "evaluate_rbac", "is_system_namespace",
         "namespace_has_default_deny", "pod_security_findings", "pod_service_account",
         "psa_enforce_level", "sa_automounts_token")
PODS = KS.RESOURCES["pods"].path


# ── the split ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("name", MOVED)
def test_aws_kube_re_exports_the_very_same_object(name):
    """Identity, not equality: EKS keeps calling the one implementation."""
    assert getattr(aws_kube, name) is getattr(k8s_core, name)


def test_aws_kube_no_longer_defines_what_moved():
    tree = ast.parse(open(os.path.join(ROOT, "engine", "aws_kube.py"), encoding="utf-8").read())
    defined = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)} | \
        {t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets
         if isinstance(t, ast.Name)}
    assert not defined & set(MOVED), "a second copy would drift from k8s_core"


def _code_words(src):
    """Identifiers, comments and string literals, without docstrings (which may say where
    the code came from)."""
    import io
    import tokenize
    tree = ast.parse(src)
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body
            and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)
            and isinstance(n.body[0].value.value, str)}
    words = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name)]
    words += [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)]
    words += [n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    words += [n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)]
    words += [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)
              and isinstance(n.value, str) and id(n) not in docs]
    words += [t.string for t in tokenize.generate_tokens(io.StringIO(src).readline)
              if t.type == tokenize.COMMENT]
    return " ".join(words).lower()


def test_k8s_core_knows_no_cloud():
    """Pure and provider-neutral: no imports beyond the standard library's typing, and
    no EKS, IAM or AWS vocabulary in its code or comments."""
    import re
    src = open(os.path.join(ROOT, "engine", "k8s_core.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | \
        {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imported <= {"__future__", "typing"}, imported
    words = _code_words(src)
    assert "evaluate_rbac" in words, "the word list found nothing to check"
    found = re.findall(r"\b(eks|iam|irsa|aws|boto\w*|ecs|azure|aks|gke)\b|arn:", words)
    assert not found, found


def test_what_stayed_in_aws_kube_is_eks():
    for name in ("access_policy_tier", "classify_access_entry", "build_eks_bearer_token",
                 "irsa_trust_verdict", "cluster_reachability", "default_k8s_request",
                 "default_k8s_get"):
        assert callable(getattr(aws_kube, name)) and not hasattr(k8s_core, name)


# ── tri-state reads ──────────────────────────────────────────────────────────
class Pager:
    """A transport over fixed items, honouring ``limit`` and ``continue``, with scripted
    answers on chosen calls."""

    def __init__(self, routes, *, script=None):
        self.routes = routes
        self.script = dict(script or {})            # (path, call number) -> Response
        self.calls = []

    def __call__(self, path, params):
        self.calls.append((path, dict(params)))
        n = sum(1 for p, _ in self.calls if p == path)
        if (path, n) in self.script:
            return self.script[(path, n)]
        if path not in self.routes:
            return KS.Response(404)
        items = self.routes[path]
        start = int(params.get("continue") or 0)
        limit = int(params["limit"])
        end = start + limit
        meta = {"continue": str(end)} if end < len(items) else {}
        return KS.Response(200, {"items": items[start:end], "metadata": meta})


def _pods(n):
    return [{"metadata": {"name": f"p{i}", "namespace": "app"}} for i in range(n)]


def test_a_large_list_is_read_page_by_page_and_completely():
    t = Pager({PODS: _pods(7)})
    page = KS.list_all(t, PODS, limit=3)
    assert [p["metadata"]["name"] for p in page.rows] == [f"p{i}" for i in range(7)]
    assert not page.truncated
    assert t.calls == [(PODS, {"limit": "3"}), (PODS, {"limit": "3", "continue": "3"}),
                       (PODS, {"limit": "3", "continue": "6"})]


def test_the_default_page_size_is_asked_for():
    t = Pager({PODS: _pods(2)})
    KS.list_all(t, PODS)
    assert t.calls == [(PODS, {"limit": str(KS.PAGE_LIMIT)})]


@pytest.mark.parametrize("resp, raised", [
    (KS.Response(401), ReadDenied), (KS.Response(403), ReadDenied),
    (KS.Response(429), ReadThrottled), (KS.Response(404), ReadUnavailable),
    (KS.Response(500), ReadUnavailable), (KS.Response(0, None, "timeout"), ReadUnavailable),
    (KS.Response(200, None), ReadUnavailable),
])
def test_every_answer_but_a_200_is_an_outcome_never_an_empty_list(resp, raised):
    with pytest.raises(raised):
        KS.list_all(lambda p, q: resp, PODS)


def test_a_refusal_on_a_later_page_discards_the_pages_before_it():
    """A partial list is not a smaller truth."""
    t = Pager({PODS: _pods(6)}, script={(PODS, 2): KS.Response(403)})
    with pytest.raises(ReadDenied):
        KS.list_all(t, PODS, limit=3)


def test_a_listing_that_expires_mid_way_is_truncated():
    t = Pager({PODS: _pods(6)}, script={(PODS, 2): KS.Response(410)})
    page = KS.list_all(t, PODS, limit=3)
    assert page.truncated and len(page.rows) == 3


def test_a_410_on_the_first_page_is_a_failure_not_an_expiry():
    with pytest.raises(ReadUnavailable):
        KS.list_all(lambda p, q: KS.Response(410), PODS)


def test_a_listing_still_paging_after_max_pages_is_truncated():
    page = KS.list_all(Pager({PODS: _pods(10)}), PODS, limit=2, max_pages=3)
    assert page.truncated and len(page.rows) == 6


# ── the coverage ledger ──────────────────────────────────────────────────────
def test_the_ledger_names_each_incomplete_read_and_hides_its_items():
    rbac = KS.RESOURCES["clusterroles"].path
    t = Pager({PODS: _pods(4), KS.RESOURCES["serviceaccounts"].path: [],
               KS.RESOURCES["roles"].path: _pods(5)},
              script={(rbac, 1): KS.Response(403), (KS.RESOURCES["rolebindings"].path, 1):
                      KS.Response(429), (KS.RESOURCES["clusterrolebindings"].path, 1):
                      KS.Response(401)})
    col = KS.collect(t, ("pods", "serviceaccounts", "networkpolicies", "clusterroles",
                         "clusterrolebindings", "roles", "rolebindings"), limit=2, max_pages=2)
    assert len(col.get("pods")) == 4 and col.get("serviceaccounts") == []
    assert col.not_evaluated == {
        "networkpolicies": f"failed (the API server does not serve "
                           f"{KS.RESOURCES['networkpolicies'].path} (404))",
        "clusterroles": "was denied (403)",
        "clusterrolebindings": "was not authenticated (401)",
        "roles": "did not finish (it expired, or was still paging after 2 pages)",
        "rolebindings": "was throttled (429)"}
    for name in col.not_evaluated:
        assert col.get(name) is None, f"{name}: an incomplete read must not be []"
    assert col.denied == {"clusterroles": "list clusterroles.rbac.authorization.k8s.io",
                          "clusterrolebindings":
                              "list clusterrolebindings.rbac.authorization.k8s.io"}
    assert col.explain("clusterroles") == ("LIST of clusterroles was denied (403): "
                                           "KSPM-01/02/03 and the RBAC graph NOT evaluated")
    assert not col.complete


def test_a_cluster_that_answers_everything_is_complete():
    t = Pager({r.path: [] for r in KS.RESOURCES.values()})
    col = KS.collect(t)
    assert col.complete and set(col.items) == set(KS.RESOURCES)


def test_every_standard_read_is_a_list_under_a_known_api_group():
    for r in KS.RESOURCES.values():
        assert r.path.startswith(("/api/v1/", "/apis/")) and r.path.rsplit("/", 1)[-1] == \
            r.name and r.resource.split(".", 1)[0] == r.name and r.feeds


# ── cluster identity ─────────────────────────────────────────────────────────
def test_a_cluster_is_named_by_its_kube_system_uid():
    uid = "6F1D2C3B-4A5E-4F60-8A7B-9C0D1E2F3A4B"
    namespaces = [{"metadata": {"name": "default", "uid": "x"}},
                  {"metadata": {"name": "kube-system", "uid": uid}}]
    assert KS.cluster_uid(namespaces) == uid.lower()
    assert KS.cluster_scope_uid(uid.lower()) == f"k8s.cluster.{uid.lower()}"
    assert cnapp_ref.parse_scope_uid(KS.cluster_scope_uid(uid.lower())).provider == "kubernetes"


def test_no_kube_system_means_no_identity_rather_than_a_guess():
    assert KS.cluster_uid([{"metadata": {"name": "default", "uid": "x"}}]) is None
    assert KS.cluster_uid([]) is None


def test_the_older_seam_is_read_as_one_unpaged_page_and_none_as_a_failure():
    seen = []
    t = KS.from_get(lambda path: seen.append(path) or ({"items": [1]} if path == PODS else None))
    assert KS.list_all(t, PODS).rows == [1] and seen == [PODS]
    with pytest.raises(ReadUnavailable, match="denied or failed"):
        KS.list_all(t, "/api/v1/serviceaccounts")


# ── the EKS transport ────────────────────────────────────────────────────────
class FakeOpener:
    def __init__(self, outcome):
        self.outcome, self.requests = outcome, []

    def open(self, req, timeout):
        self.requests.append((req, timeout))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


class FakeResp:
    status = 200

    def __init__(self, body=b'{"items": []}'):
        self.body = body

    def read(self, n=-1):
        return self.body if n < 0 else self.body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _ctx():
    import base64
    return {"cluster": "prod", "region": "us-east-1", "endpoint": "https://k8s.example.invalid/",
            "ca_data": base64.b64encode(b"pem").decode(), "credentials": object()}


@pytest.fixture
def transport(monkeypatch):
    import ssl
    monkeypatch.setattr(aws_kube, "build_eks_bearer_token", lambda *a: "k8s-aws-v1.tok")
    pinned = []
    monkeypatch.setattr(ssl, "create_default_context",
                        lambda cadata=None: pinned.append(cadata) or "ctx")

    def install(outcome):
        opener = FakeOpener(outcome)
        monkeypatch.setattr(aws_kube, "_opener", lambda ctx: opener)
        return opener, pinned
    return install


def test_the_eks_transport_pages_with_a_query_and_pins_the_cluster_ca(transport):
    opener, pinned = transport(FakeResp())
    resp = aws_kube.default_k8s_request(_ctx(), PODS, {"limit": "500", "continue": "a b"})
    assert (resp.status, resp.body) == (200, {"items": []})
    ((req, timeout),) = opener.requests
    assert req.get_method() == "GET" and timeout == aws_kube.K8S_TIMEOUT
    assert req.full_url == "https://k8s.example.invalid/api/v1/pods?limit=500&continue=a+b"
    assert req.get_header("Authorization") == "Bearer k8s-aws-v1.tok"
    assert pinned == ["pem"]


@pytest.mark.parametrize("code", [401, 403, 404, 410, 429, 500])
def test_the_eks_transport_reports_the_status_it_got(transport, code):
    transport(urllib.error.HTTPError("u", code, "x", {}, None))
    assert aws_kube.default_k8s_request(_ctx(), PODS).status == code


@pytest.mark.parametrize("exc", [TimeoutError("t"), OSError("unreachable")])
def test_no_answer_is_status_zero_with_the_reason(transport, exc):
    transport(exc)
    resp = aws_kube.default_k8s_request(_ctx(), PODS)
    assert (resp.status, resp.reason) == (0, type(exc).__name__)


def test_a_200_that_is_not_json_is_no_answer(transport):
    transport(FakeResp(b"<html>"))
    assert aws_kube.default_k8s_request(_ctx(), PODS).status == 0


def test_the_eks_transport_never_follows_a_redirect():
    """The request carries the bearer token; following a 3xx would re-send it."""
    import urllib.request
    handler = aws_kube._no_redirects()
    req = urllib.request.Request("https://k8s.example.invalid/api/v1/pods")
    assert handler.redirect_request(req, None, 302, "Found", {},
                                    "https://elsewhere.invalid/") is None


def test_the_older_seam_keeps_its_contract(transport):
    transport(FakeResp())
    assert aws_kube.default_k8s_get(_ctx(), PODS) == {"items": []}
    transport(urllib.error.HTTPError("u", 403, "x", {}, None))
    assert aws_kube.default_k8s_get(_ctx(), PODS) is None
    assert aws_kube.default_k8s_request({"endpoint": ""}, PODS).status == 0


# ── EKS Layer B through k8s_source ───────────────────────────────────────────
from test_phase3_kspm_kiem import (CLUSTER, CLUSTER_ARN, K8S_ADMIN,      # noqa: E402
                                   _reachable_cluster, _scanner)

_NS = [{"metadata": {"name": "app", "labels": {}}},
       {"metadata": {"name": "kube-system", "uid": "u-1"}}]


def _privileged(i):
    return {"metadata": {"name": f"priv{i}", "namespace": "app"},
            "spec": {"containers": [{"name": "c", "securityContext": {"privileged": True}}]}}


def _routes(pods):
    r = {res.path: [] for res in KS.RESOURCES.values()}
    r[KS.RESOURCES["namespaces"].path] = _NS
    r[PODS] = pods
    return r


def _rows(s, check):
    return [(r.status, r.resource, r.message) for r in s.results if r.check_id == check]


def _run(s):
    s._check_kspm(CLUSTER, _reachable_cluster(), CLUSTER_ARN, K8S_ADMIN)
    return s


def test_layer_b_finds_a_pod_that_only_a_later_page_holds():
    s = _scanner()
    pods = [{"metadata": {"name": f"ok{i}", "namespace": "app"}, "spec": {"containers": []}}
            for i in range(KS.PAGE_LIMIT)] + [_privileged(1)]
    pager = Pager(_routes(pods))
    s._k8s_request = lambda ctx, path, params: pager(path, params)
    _run(s)
    assert any("priv1" in res for st, res, _ in _rows(s, "KSPM-07") if st == "FAIL")
    assert sum(1 for p, _ in pager.calls if p == PODS) == 2


def test_layer_b_with_the_default_transport_pages_too(monkeypatch):
    pager = Pager(_routes([_privileged(1)]))
    monkeypatch.setattr(aws_kube, "default_k8s_request",
                        lambda ctx, path, params=None: pager(path, params))
    s = _scanner()
    _run(s)
    assert all(params.get("limit") == str(KS.PAGE_LIMIT) for _, params in pager.calls)
    assert any(st == "FAIL" for st, _, _ in _rows(s, "KSPM-07"))


def test_layer_b_says_a_refused_list_was_refused_and_what_to_grant():
    s = _scanner()
    pager = Pager(_routes([]), script={(PODS, 1): KS.Response(403)})
    s._k8s_request = lambda ctx, path, params: pager(path, params)
    _run(s)
    (msg,) = [m for st, res, m in _rows(s, "KSPM-00") if res == f"{CLUSTER}/pods"]
    assert "LIST of pods was denied (403)" in msg and "NOT evaluated" in msg
    assert "Grant get/list on pods" in msg


def test_layer_b_does_not_ask_for_a_grant_when_the_list_was_only_throttled():
    s = _scanner()
    pager = Pager(_routes([]), script={(PODS, 1): KS.Response(429)})
    s._k8s_request = lambda ctx, path, params: pager(path, params)
    _run(s)
    (msg,) = [m for st, res, m in _rows(s, "KSPM-00") if res == f"{CLUSTER}/pods"]
    assert "was throttled (429)" in msg and "Grant" not in msg


def test_an_unreadable_networkpolicy_list_is_not_a_missing_default_deny():
    s = _scanner()
    netpol = KS.RESOURCES["networkpolicies"].path
    pager = Pager(_routes([]), script={(netpol, 1): KS.Response(0, None, "timeout")})
    s._k8s_request = lambda ctx, path, params: pager(path, params)
    _run(s)
    assert not [r for r in _rows(s, "KSPM-06") if r[0] == "FAIL"]
    (msg,) = [m for st, res, m in _rows(s, "KSPM-00") if res == CLUSTER and "NetworkPolicy" in m]
    assert "the NetworkPolicy LIST failed (timeout)" in msg
    assert not [r for r in _rows(s, "KSPM-00") if r[1] == f"{CLUSTER}/networkpolicies"], \
        "reported once, by KSPM-06's own row"


def test_a_namespaces_probe_that_is_refused_stops_layer_b_and_says_how():
    s = _scanner()
    pager = Pager(_routes([]), script={(KS.RESOURCES["namespaces"].path, 1): KS.Response(401)})
    s._k8s_request = lambda ctx, path, params: pager(path, params)
    _run(s)
    ((st, res, msg),) = _rows(s, "KSPM-00")
    assert (st, res) == ("INFO", CLUSTER) and "listing namespaces was not authenticated (401)" \
        in msg
    assert [p for p, _ in pager.calls] == [KS.RESOURCES["namespaces"].path]


# ── the cluster's OpenID issuer (Kubernetes slice 3) ─────────────────────────
ISSUER_PATH = "/.well-known/openid-configuration"


def test_the_issuer_is_read_from_the_discovery_document():
    calls = []

    def transport(path, params):
        calls.append(path)
        return KS.Response(200, {"issuer": "https://oidc.example.invalid/c"})
    assert KS.oidc_issuer(transport) == "https://oidc.example.invalid/c"
    assert calls == [ISSUER_PATH]


@pytest.mark.parametrize("response", [
    KS.Response(403),                              # the token may not read it
    KS.Response(404),                              # the cluster does not serve it
    KS.Response(0, None, "timeout"),               # no answer
    KS.Response(429),                              # throttled
    KS.Response(200, {}),                          # served, but names no issuer
    KS.Response(200, {"issuer": "   "}),
])
def test_an_unreadable_issuer_is_none_rather_than_a_guess(response):
    """The issuer only lets the workload-identity join MATCH; without it the join can only
    condition what it draws, which is why a refusal here must not fail the scan
    (``read_issuer`` says which of unread and absent it was)."""
    assert KS.oidc_issuer(lambda path, params: response) is None


# ── R-78 (2026-11-09 review): the API-server host in ANY spelling a resolver accepts ──
_FW = str.maketrans("0123456789.", "０１２３４５６７８９"
                    "．")


@pytest.mark.parametrize("host", [
    "localhost.", "LOCALHOST.", "api.localhost", "metadata.google.internal.",
    "127.0.0.1".translate(_FW),                    # full-width digits and dots: NFKC folds them
    "127。0。0。1",                    # ideographic full stops: IDNA splits on them
    "169.254.169.254".translate(_FW),
    "0177.0.0.1", "127.1", "0x7f.0.0.1", "0x7f000001", "2130706433",
    "0251.0376.0251.0376", "169.254.43518", "0xa9.0xfe.0xa9.0xfe",
    "012.0.0.1",                                   # octal, even where it lands on a private range
    "167772161",                                   # 10.0.0.1 as one integer
    "[64:ff9b::7f00:1]", "[2002:7f00:1::]", "[::127.0.0.1]", "[::ffff:169.254.169.254]",
    "168.63.129.16", "100.100.100.200", "[fd00:ec2::254]",
])
def test_r78_a_loopback_metadata_or_non_canonical_host_is_refused(host):
    assert KS.api_server_problem(f"https://{host}:6443") is not None, host


@pytest.mark.parametrize("host", [
    "10.20.30.40", "192.168.1.10", "172.16.0.1", "100.64.0.1", "[fd00::1]",
    "[::ffff:10.0.0.1]", "k8s.corp.internal", "api.cluster-1.example.com",
    "1.2.3.4", "abc.1.2.3", "10.20.30.40.",
])
def test_r78_a_private_address_or_a_hostname_is_still_accepted(host):
    """A self-managed cluster's API server is legitimately on a private address, unlike a
    registry redirect, so only the registry seam's NAME judgement is shared, not its ban on
    private ranges."""
    assert KS.api_server_problem(f"https://{host}:6443") is None, host
