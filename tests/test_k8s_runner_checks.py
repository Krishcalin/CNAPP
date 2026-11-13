"""The Kubernetes checks the in-cluster runner's facts decide (AccuKnox parity P2.4, with
P5.7): engine/k8s_runner_checks, through engine/k8s_checks.evaluate.

Pinned here:
* with no runner report (or a part switched off), those checks do not run: a scan caveat
  names them, the coverage ledger is untouched, and no row counts them as evaluated (an INFO
  row would inflate the posture coverage the grade is withheld on);
* once a runner reports, what it should have seen and did not is NOT EVALUATED and on the
  ledger: a node that did not report, a Service that did not answer, a running image no node
  read; a gap is never a PASS;
* a CVE check without a bundle, or over an ecosystem the bundle holds no advisory for, is a
  WARN that says so, never a PASS;
* a running image's CVEs are reported on the registry plane's identity, <repository>@<digest>;
* every CIS citation is a node recommendation the catalogue holds.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import aws_checkdef, k8s_checks as K, k8s_cis, k8s_runner as R           # noqa: E402
from engine import k8s_runner_checks as RC                                            # noqa: E402
from engine.k8s_source import ClusterInfo, Collection                                # noqa: E402

UID = "6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b"
CLUSTER = ClusterInfo(uid=UID, version="v1.30.2", distro="generic")
NOW = 1_793_000_000
DAY = 86400
MANIFEST = "sha256:" + "1" * 64
INDEX = "sha256:" + "2" * 64
REPO = "registry.example/shop/api"
OPENSSL = ["openssl", "3.0.11-1~deb12u1", "amd64", "openssl", "3.0.11-1~deb12u1", "Debian:12",
           "pkg:deb/debian/openssl@3.0.11-1~deb12u1", "dpkg"]
GOOD_KUBELET = {
    "config_state": "found", "config_path": "/var/lib/kubelet/config.yaml",
    "config": {"authentication.anonymous.enabled": False, "authorization.mode": "Webhook",
               "authentication.x509.clientCAFile": "/etc/kubernetes/pki/ca.crt",
               "readOnlyPort": 0, "tlsCertFile": "/c", "tlsPrivateKeyFile": "/k",
               "rotateCertificates": True, "podPidsLimit": 4096, "seccompDefault": True,
               "tlsCipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]},
    "flags_state": "found", "flags": {}}
FILE_OK = {"state": "found", "path": "/x", "mode": 0o600, "uid": 0, "gid": 0}


def bundle(kev=True):
    rec = {"id": "DSA-0001-1", "aliases": ["CVE-2024-0001"],
           "affected": [{"package": {"ecosystem": "Debian:12", "name": "openssl"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [
                             {"introduced": "0"}, {"fixed": "3.0.13-1~deb12u1"}]}]}],
           "severity": [{"type": "CVSS_V3",
                         "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    return {"records": [rec], "kev": ["CVE-2024-0001"] if kev else [], "epss": {},
            "exploits": []}


def _batch(kind, facts, **extra):
    b = {"kind": kind, "window": {"start": NOW - 600, "end": NOW - 60}, "interval": DAY,
         "complete": True, "facts": facts}
    b.update(extra)
    return b


def _report(kind, facts, **extra):
    r = R.reduce_batch(UID, _batch(kind, facts, **extra))
    return R.Report(**{**r.__dict__, "received_at": NOW - 60})


def runner_facts(*, node_scan=True, nodes=("n1",), packages=(OPENSSL,), kubelet=GOOD_KUBELET,
                 files=None, tls=None, ai=None, image=True, os_=None):
    reports = [_report("cluster", {
        "node_scan": node_scan, "namespace": "overwatch",
        "nodes": [{"name": "n1", "internal_ips": ["10.0.0.11"]},
                  {"name": "n2", "internal_ips": ["10.0.0.12"]}],
        "tls": tls or {"state": "read", "targets": [], "skipped": []},
        "ai": ai or {"state": "read", "servers": []}}, cluster_uid=UID)]
    for n in nodes:
        reports.append(_report("node", {
            "node": n, "host_ip": "10.0.0.11" if n == "n1" else "10.0.0.12",
            "os": os_ or {"id": "debian", "version_id": "12", "ecosystem": "Debian:12",
                          "pkgmgr": "dpkg"},
            "packages": {"state": "read", "items": list(packages)},
            "cis": {"state": "read", "files": files or {r: FILE_OK for r in
                                                        ("kubelet_service", "kubelet_kubeconfig",
                                                         "client_ca", "kubelet_config")},
                    "kubelet": kubelet},
            "images": {"state": "read", "manifests": [
                {"digest": MANIFEST, "aliases": [INDEX], "state": "scanned"}]}}))
    if image:
        reports.append(_report("image", {
            "digest": MANIFEST, "aliases": [INDEX], "state": "scanned", "node": "n1",
            "os": {"id": "debian", "version_id": "12", "ecosystem": "Debian:12", "pkgmgr": "dpkg"},
            "components": {"state": "read", "items": [OPENSSL]}}))
    return R.assemble(reports, NOW)


def pods(on_n1=True):
    """The connector's own pod list: the api pod, and (as on every node the node scan runs
    on) the node scan's DaemonSet pod on n1, which is what corroborates n1's report."""
    out = [{"metadata": {"name": "api-1", "namespace": "shop"},
            "spec": {"nodeName": "n1", "containers": [{"name": "api", "image": f"{REPO}:1.4"}]},
            "status": {"hostIP": "10.0.0.11",
                       "containerStatuses": [{"name": "api", "imageID": f"{REPO}@{INDEX}",
                                              "state": {"running": {}}}]}}]
    if on_n1:
        out.append({"metadata": {"name": "rel-overwatch-runner-node-x", "namespace": "overwatch"},
                    "spec": {"nodeName": "n1", "containers": []},
                    "status": {"hostIP": "10.0.0.11"}})
    return out


def col(**extra):
    items = {"pods": pods(), "namespaces": [{"metadata": {"name": "shop"}},
                                            {"metadata": {"name": "ai"}}]}
    items.update(extra)
    return Collection(items=items)


def scan(facts, vuln_bundle=None, c=None):
    return K.evaluate(c or col(), CLUSTER, runner=facts, vuln_bundle=vuln_bundle)


def rows(sc, cid):
    return [(r.status, r.resource, r.message) for r in sc.results if r.check_id == cid]


def test_every_runner_check_is_registered_cites_only_node_recommendations_and_answers():
    regs = aws_checkdef.for_provider("kubernetes")
    assert set(RC.DEFS) <= set(regs) and not set(RC.DEFS) & set(K.DEFS)
    cited = set(RC.CIS_DECIDED.values())
    assert cited == set(__import__("engine.k8s_node_cis", fromlist=["x"]).decided())
    assert all(k8s_cis.where(n) == "node" for n in cited)
    sc = scan(runner_facts(), bundle())
    assert set(RC.DEFS) <= {r.check_id for r in sc.results}, "every check answers"


def test_no_runner_report_runs_no_runner_check_and_says_so_in_a_caveat():
    sc = scan(R.UNREAD)
    assert not {r.check_id for r in sc.results} & set(RC.DEFS)
    assert not set(sc._coverage.not_evaluated) & set(RC.DEFS)
    (cav,) = [c for c in sc.caveats if "in-cluster runner" in c]
    assert f"{len(RC.DEFS)} in-cluster runner check(s) were not run" in cav
    assert R.RUNNER_CHART in cav


def test_review_not_established_checks_do_not_inflate_the_posture_coverage():
    """A row counts as evaluation (aws_live_scanner._posture_evidence), so 37 "not
    established" INFO rows on every cluster without a runner doubled the evaluated count, and
    a cluster with a few refused API reads kept a letter grade it would otherwise lose."""
    from engine import aws_live_scanner as als
    from engine.k8s_source import RESOURCES
    c = Collection(items={"pods": pods(), "namespaces": []},
                   not_evaluated={n: "was denied (403)" for n in RESOURCES
                                  if n not in ("pods", "namespaces")})
    with_runner_off = K.evaluate(c, CLUSTER, runner=R.UNREAD)
    without = K.evaluate(c, CLUSTER)
    q1 = als.qualified_posture(with_runner_off.results, with_runner_off._coverage.not_evaluated)
    q2 = als.qualified_posture(without.results, without._coverage.not_evaluated)
    assert (q1.evaluated, q1.not_evaluated, q1.withheld) == \
        (q2.evaluated, q2.not_evaluated, q2.withheld)


def test_a_caller_with_no_runner_facts_gets_the_api_checks_alone():
    sc = K.evaluate(col(), CLUSTER)
    assert not {r.check_id for r in sc.results} & set(RC.DEFS)


def test_node_cis_rows_per_reporting_node_and_a_gap_for_the_node_that_did_not_report():
    sc = scan(runner_facts(), bundle())
    anon = rows(sc, "K8S-KUBELET-01")
    assert ("PASS", f"k8s:{UID}:_:Node:n1") in {(s, r) for s, r, _m in anon}
    (n2,) = [x for x in anon if x[1].endswith("Node:n2")]
    assert n2[0] == "INFO" and "NOT EVALUATED" in n2[2] and "has not reported" in n2[2]
    assert "K8S-KUBELET-01" in sc._coverage.not_evaluated
    assert not sc._coverage.complete


def test_a_failing_kubelet_setting_fails_and_names_where_it_came_from():
    bad = dict(GOOD_KUBELET, flags={"anonymous-auth": "true", "read-only-port": "10255"})
    sc = scan(runner_facts(nodes=("n1",), kubelet=bad), bundle())
    (fail,) = [x for x in rows(sc, "K8S-KUBELET-01") if x[0] == "FAIL"]
    assert "--anonymous-auth" in fail[2]
    assert any(s == "FAIL" and "10255" in m for s, _r, m in rows(sc, "K8S-KUBELET-04"))
    cat = {c["check_id"]: c for c in sc._build_finding_catalog()}
    assert cat["K8S-KUBELET-01"]["severity"] == "HIGH"
    assert cat["K8S-KUBELET-01"]["compliance"]["CIS-K8S"] == "4.2.1"


def test_a_node_scan_that_is_off_is_not_run_and_not_a_gap():
    sc = scan(runner_facts(node_scan=False, nodes=()), bundle())
    for cid in ("K8S-NODE-01", "K8S-KUBELET-01", "K8S-NVULN-01", "K8S-IMG-01"):
        assert rows(sc, cid) == [], cid
        assert cid not in sc._coverage.not_evaluated
    assert any("node scan is not enabled" in c for c in sc.caveats)
    assert any("running images are read by the node scan" in c for c in sc.caveats)


# ── CVEs ─────────────────────────────────────────────────────────────────────
def test_node_cves_are_matched_against_the_hubs_bundle():
    sc = scan(runner_facts(), bundle())
    (kev,) = [x for x in rows(sc, "K8S-NVULN-01") if x[1].endswith("Node:n1")]
    assert kev[0] == "FAIL" and "CVE-2024-0001" in kev[2]
    (fix,) = [x for x in rows(sc, "K8S-NVULN-02") if x[1].endswith("Node:n1")]
    assert fix[0] == "FAIL" and "3.0.13-1~deb12u1" in fix[2]


def test_without_a_bundle_cves_are_not_established_never_clean():
    sc = scan(runner_facts(), None)
    n1 = [x for x in rows(sc, "K8S-NVULN-01") if x[1].endswith("Node:n1")]
    assert [s for s, _r, _m in n1] == ["WARN"] and "no vulnerability bundle" in n1[0][2]


def test_an_ecosystem_the_bundle_has_no_advisory_for_is_a_warn_not_a_pass():
    al2023 = ["glibc", "2.34-52.amzn2023", "x86_64", "glibc", "", "Amazon Linux:2023",
              "pkg:rpm/amzn/glibc@2.34-52", "rpm"]
    sc = scan(runner_facts(packages=[al2023],
                           os_={"id": "amzn", "version_id": "2023",
                                "ecosystem": "Amazon Linux:2023", "pkgmgr": "rpm"}), bundle())
    n1 = [x for x in rows(sc, "K8S-NVULN-01") if x[1].endswith("Node:n1")]
    assert n1[0][0] == "WARN" and "amazon linux" in n1[0][2].lower()


def test_an_empty_inventory_is_never_clean():
    sc = scan(runner_facts(packages=()), bundle())
    n1 = [x for x in rows(sc, "K8S-NVULN-02") if x[1].endswith("Node:n1")]
    assert n1[0][0] == "WARN" and "no package" in n1[0][2]


def test_a_running_image_is_reported_on_the_registry_identity_and_joins_by_index_digest():
    sc = scan(runner_facts(), bundle())
    (kev,) = rows(sc, "K8S-IMG-01")
    assert kev[0] == "FAIL" and kev[1] == f"{REPO}@{INDEX}" and "shop/api-1" in kev[2]


def test_a_running_image_no_node_read_is_a_gap_with_the_reason():
    sc = scan(runner_facts(image=False), bundle())
    (row,) = rows(sc, "K8S-IMG-01")
    assert row[0] == "INFO" and "NOT EVALUATED" in row[2]
    assert "K8S-IMG-01" in sc._coverage.not_evaluated


def test_an_unreadable_pod_list_is_a_gap_for_the_image_checks():
    c = Collection(items={}, not_evaluated={"pods": "was denied (403)"})
    sc = scan(runner_facts(), bundle(), c)
    assert all(s == "INFO" and "NOT EVALUATED" in m for s, _r, m in rows(sc, "K8S-IMG-01"))


# ── TLS ──────────────────────────────────────────────────────────────────────
def _target(**kw):
    t = {"service": "shop/api", "port": 443, "address": "10.96.0.20", "via": "cluster-ip",
         "state": "tls", "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
         "legacy": {"TLSv1": "refused", "TLSv1_1": "refused"},
         "weak": {k: "refused" for k in ("3des", "rc4", "static-rsa", "cbc-sha1")},
         "cert": {"not_after": NOW + 90 * DAY, "subject_cn": "api", "issuer_cn": "ca",
                  "san_dns": ["api.shop.svc"], "san_ip": [], "signature": "ecdsaWithSHA256",
                  "key": "P-256", "key_bits": 256}}
    t.update(kw)
    return t


def test_a_clean_tls_service_passes_every_tls_check():
    sc = scan(runner_facts(tls={"state": "read", "targets": [_target()], "skipped": []}))
    for cid in ("K8S-TLS-01", "K8S-TLS-02", "K8S-TLS-03", "K8S-TLS-04", "K8S-TLS-05",
                "K8S-TLS-06", "K8S-TLS-07"):
        assert [s for s, _r, _m in rows(sc, cid)] == ["PASS"], cid


@pytest.mark.parametrize("change, cid", [
    ({"cert": dict(_target()["cert"], not_after=NOW - DAY)}, "K8S-TLS-01"),
    ({"cert": dict(_target()["cert"], not_after=NOW + 5 * DAY)}, "K8S-TLS-02"),
    ({"legacy": {"TLSv1": "accepted", "TLSv1_1": "refused"}}, "K8S-TLS-03"),
    ({"weak": {"3des": "accepted", "rc4": "refused", "static-rsa": "refused",
               "cbc-sha1": "refused"}}, "K8S-TLS-04"),
    ({"cert": dict(_target()["cert"], san_dns=["other.example"])}, "K8S-TLS-05"),
    ({"cert": dict(_target()["cert"], signature="sha1WithRSA")}, "K8S-TLS-07"),
    ({"cert": dict(_target()["cert"], key="RSA", key_bits=1024)}, "K8S-TLS-07"),
])
def test_each_tls_defect_fails_its_check(change, cid):
    sc = scan(runner_facts(tls={"state": "read", "targets": [_target(**change)],
                                "skipped": []}))
    assert [s for s, _r, _m in rows(sc, cid)] == ["FAIL"]


def test_a_version_the_runner_could_not_offer_is_untested_never_refused():
    t = _target(legacy={"TLSv1": "untested", "TLSv1_1": "refused"})
    sc = scan(runner_facts(tls={"state": "read", "targets": [t], "skipped": []}))
    (row,) = rows(sc, "K8S-TLS-03")
    assert row[0] == "WARN" and "TLSv1" in row[2]


def test_plaintext_http_fails_outside_the_system_namespaces_only():
    ts = [_target(state="plaintext_http", cert=None),
          _target(service="kube-system/metrics", state="plaintext_http", cert=None)]
    sc = scan(runner_facts(tls={"state": "read", "targets": ts, "skipped": []}))
    got = {r: s for s, r, _m in rows(sc, "K8S-TLS-06")}
    assert got[f"k8s:{UID}:shop:Service:api"] == "FAIL"
    assert got[f"k8s:{UID}:kube-system:Service:metrics"] == "INFO"


def test_a_service_that_did_not_answer_is_a_gap_and_a_refused_one_is_stated():
    ts = [_target(state="no_answer", reason="the handshake timed out", cert=None)]
    skipped = [{"service": "shop/ext", "reason": "ExternalName: it names a host outside"}]
    sc = scan(runner_facts(tls={"state": "read", "targets": ts, "skipped": skipped}))
    assert "K8S-TLS-01" in sc._coverage.not_evaluated
    assert any("Not probed by design" in m and "shop/ext" in m
               for _s, _r, m in rows(sc, "K8S-TLS-03"))


def test_tls_probing_switched_off_is_not_run():
    sc = scan(runner_facts(tls={"state": "off"}))
    assert rows(sc, "K8S-TLS-01") == [] and "K8S-TLS-01" not in sc._coverage.not_evaluated
    assert any("TLS probing is switched off" in c for c in sc.caveats)


# ── AI inference servers (P5.7) ──────────────────────────────────────────────
def _server(**kw):
    s = {"namespace": "ai", "pod": "ollama-0", "owner": "StatefulSet/ollama",
         "kind": "ollama", "image": "ollama/ollama:0.3.6", "declared": False,
         "address": "10.96.5.5", "port": 80, "via": "service", "service": "ai/ollama",
         "confirmed": True, "version": "0.3.6", "reachable": True, "list_status": 200,
         "unauthenticated": True, "same_namespace": False, "models": 3}
    s.update(kw)
    return s


def test_an_undeclared_unauthenticated_inference_server_fails_both_checks():
    sc = scan(runner_facts(ai={"state": "read", "servers": [_server()]}))
    (s1,) = rows(sc, "K8S-SHAI-01")
    (s2,) = rows(sc, "K8S-SHAI-02")
    assert s1[0] == "FAIL" and "Ollama 0.3.6" in s1[2] and s1[1] == f"k8s:{UID}:ai:Pod:ollama-0"
    assert s2[0] == "FAIL" and "without a credential" in s2[2]


def test_a_declared_namespace_and_a_refused_listing_pass():
    nss = [{"metadata": {"name": "ai", "labels": {"overwatch.io/ai-declared": "true"}}}]
    sc = scan(runner_facts(ai={"state": "read", "servers": [
        _server(unauthenticated=False, list_status=401)]}), c=col(namespaces=nss))
    assert [s for s, _r, _m in rows(sc, "K8S-SHAI-01")] == ["PASS"]
    assert [s for s, _r, _m in rows(sc, "K8S-SHAI-02")] == ["PASS"]


def test_same_namespace_reach_does_not_claim_cross_namespace_exposure():
    sc = scan(runner_facts(ai={"state": "read", "servers": [_server(same_namespace=True)]}))
    assert [s for s, _r, _m in rows(sc, "K8S-SHAI-02")] == ["WARN"]


def test_a_server_that_did_not_answer_is_a_gap_never_a_pass():
    sc = scan(runner_facts(ai={"state": "read", "servers": [
        _server(reachable=False, unauthenticated=None, list_status=None,
                reason="10.96.5.5:80 timeout")]}))
    (row,) = rows(sc, "K8S-SHAI-02")
    assert row[0] == "INFO" and "NOT EVALUATED" in row[2]
    assert "K8S-SHAI-02" in sc._coverage.not_evaluated


def test_no_recognised_server_is_info_never_a_pass():
    sc = scan(runner_facts(ai={"state": "read", "servers": []}))
    for cid in ("K8S-SHAI-01", "K8S-SHAI-02"):
        (row,) = rows(sc, cid)
        assert row[0] == "INFO" and "not recognised" in row[2]


# ── review: a report is used only when the hub's own reads corroborate it ────
def test_a_node_report_the_hubs_own_pod_list_does_not_corroborate_is_a_gap():
    """An ingest token can push anything, so a pushed node report is used only when the
    connector's pod list (an independent read) shows a pod on that node at that host IP."""
    c = col(pods=[p for p in pods(on_n1=False) if p["metadata"]["name"] != "api-1"])
    sc = scan(runner_facts(), bundle(), c)
    (n1,) = [x for x in rows(sc, "K8S-KUBELET-01") if x[1].endswith("Node:n1")]
    assert n1[0] == "INFO" and "not corroborated" in n1[2]
    assert "K8S-KUBELET-01" in sc._coverage.not_evaluated


def test_an_image_read_by_an_uncorroborated_node_is_a_gap():
    only_api = [p for p in pods() if p["metadata"]["name"] == "api-1"]
    only_api[0]["status"]["hostIP"] = "10.9.9.9"          # n1 is not where the API says
    sc = scan(runner_facts(), bundle(), col(pods=only_api))
    (row,) = rows(sc, "K8S-IMG-01")
    assert row[0] == "INFO" and "not current and corroborated" in row[2]


def test_without_the_hubs_pod_list_no_node_report_is_used():
    c = Collection(items={"namespaces": []}, not_evaluated={"pods": "was denied (403)"})
    sc = scan(runner_facts(), bundle(), c)
    assert all(s == "INFO" for s, _r, _m in rows(sc, "K8S-KUBELET-01"))


def test_a_stale_cluster_report_is_a_gap_for_everything_it_feeds():
    facts = runner_facts()
    facts.cluster, facts.cluster_gap = None, "the cluster runner last reported 9 day(s) ago"
    facts.nodes = {}
    sc = scan(facts, bundle())
    for cid in ("K8S-NODE-01", "K8S-TLS-01", "K8S-SHAI-01"):
        assert all("9 day(s) ago" in m for _s, _r, m in rows(sc, cid)), cid
        assert cid in sc._coverage.not_evaluated
