"""A pod's image CVEs reach its Kubernetes attack paths; fix guidance per image; and the
coverage strip names registries and the runtime AI control.

What must hold:

* A pod on the identity graph whose image (joined by the digest its container status
  reports) has a known-exploited CVE makes the path through it exploitable and KEV, by
  the shared correlator's own rule (RUNS_IMAGE -> image -> HAS_VULN).
* An image no source covers adds nothing: no edge, never drawn as vulnerable or clean.
* Two sources reporting one CVE keep it once and name both sources.
* A registry image row keeps its worst CVEs (known exploited first) and, per package, the
  fixed versions the advisories name, listed rather than compared; a CVE no advisory
  fixes is counted as unfixed.
* The coverage strip lists registries (how many are scanned) and the runtime AI control.
"""
import os
import sys
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import k8s_checks as K, k8s_image_vulns as IV                # noqa: E402
from engine import k8s_source as S                                       # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402
from hub import aws_registry_connectors as RC                            # noqa: E402

DIGEST = "sha256:" + "a" * 64
POD = f"k8s:{F.UID}:app:Pod:web-0"


def _running(pod, digest=DIGEST):
    pod = dict(pod)
    pod["status"] = {"containerStatuses": [{"name": "c", "state": {"running": {}},
                                            "imageID": f"docker-pullable://reg.corp/app@{digest}"}]}
    return pod


def _estate():
    est = F.merge(F.builtins(), F.population_grants())
    est["pods"] = [_running(p) if p["metadata"]["name"] == "web-0" else p for p in est["pods"]]
    return est


def _scan(image_vulns=None):
    t = F.FakeApiServer(_estate(), issuer="https://issuer.example")
    return K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t),
                      image_vulns=image_vulns)


KEV = {"id": "CVE-2024-0001", "severity": "CRITICAL", "kev": True,
       "exploit_available": None, "epss": 0.4}


def test_a_known_exploited_image_makes_the_pods_path_exploitable():
    plain = _scan()
    hot = _scan({DIGEST: {"sources": ["registry:r1"], "vulns": [KEV]}})
    path_plain = next(p for p in plain.attack_paths if p.nodes[0] == POD)
    path_hot = next(p for p in hot.attack_paths if p.nodes[0] == POD)
    assert path_hot.kev is True and path_plain.kev is False
    assert path_hot.score >= path_plain.score
    img = IV.image_node_id(F.UID, DIGEST)
    assert hot.graph.node(img)["kind"] == "KubeImage"
    (edge,) = hot.graph.out_edges(POD, {"RUNS_IMAGE"})
    assert edge["dst"] == img
    (vuln,) = hot.graph.out_edges(img, {"HAS_VULN"})
    assert vuln["props"]["kev"] is True


def test_an_image_no_source_covers_adds_nothing():
    sc = _scan({"sha256:" + "b" * 64: {"sources": ["registry:r1"], "vulns": [KEV]}})
    assert not sc.graph.out_edges(POD, {"RUNS_IMAGE"})


def test_two_sources_keep_one_cve_and_name_both():
    m = IV.merge({DIGEST: {"sources": ["runner"], "vulns": [KEV]}},
                 {DIGEST: {"sources": ["registry:r1"], "vulns": [KEV, {**KEV, "id": "CVE-2"}]}})
    assert m[DIGEST]["sources"] == ["runner", "registry:r1"]
    assert [v["id"] for v in m[DIGEST]["vulns"]] == ["CVE-2024-0001", "CVE-2"]


def test_attach_is_bounded_and_keeps_the_most_exploitable_first():
    g = SecurityGraph()
    g.add_node(POD, "KubePod")
    vulns = [{"id": f"CVE-{i}", "severity": "LOW", "kev": False, "exploit_available": None,
              "epss": None} for i in range(30)] + [KEV]
    pods = [_running(F.pod("web-0", "app"))]
    assert IV.attach(g, F.UID, pods, {DIGEST: {"sources": ["runner"], "vulns": vulns}}) == 1
    img = IV.image_node_id(F.UID, DIGEST)
    edges = g.out_edges(img, {"HAS_VULN"})
    assert len(edges) == IV.MAX_VULNS_PER_IMAGE and g.node(img)["props"]["vulns_truncated"]
    assert any(e["dst"] == "CVE-2024-0001" for e in edges)


# ── fix guidance ─────────────────────────────────────────────────────────────
def _m(cve, pkg, inst, fixed, sev="HIGH", kev=False):
    return SimpleNamespace(cve=cve, osv_id=cve, package=pkg, installed_version=inst,
                           fixed_version=fixed, severity=sev, epss=None, kev=kev,
                           exploit_available=None)


def test_fix_guidance_lists_fixed_versions_per_package_and_counts_unfixed():
    res = SimpleNamespace(vulns=[_m("CVE-1", "openssl", "3.0.1", "3.0.7", "CRITICAL", kev=True),
                                 _m("CVE-2", "openssl", "3.0.1", "3.0.9"),
                                 _m("CVE-3", "zlib", "1.2.11", None, "LOW")])
    g = RC.fix_guidance(res)
    ossl, zlib = g["fixes"]
    assert (ossl["package"], ossl["installed"], ossl["fixed_versions"]) == \
        ("openssl", "3.0.1", ["3.0.7", "3.0.9"])
    assert (ossl["kev"], ossl["critical"], ossl["cves"]) == (1, 1, 2)
    assert zlib["unfixed"] == 1 and zlib["fixed_versions"] == []
    top = RC.top_vulns(res)["top_vulns"]
    assert top[0]["id"] == "CVE-1" and top[0]["kev"] is True


# ── coverage ─────────────────────────────────────────────────────────────────
def test_coverage_names_registries_and_the_runtime_ai_control():
    from test_clusters_fleet import Hub
    hub = Hub()
    src = {s["source"]: s for s in hub.client("ws-a").get("/org/coverage").json()["sources"]}
    assert src["registries"]["connected"] is False and src["registries"]["count"] == 0
    assert src["ai-runtime"]["connected"] is False
    hub.svc.create_registry({"name": "R", "type": "harbor", "host": "h.corp", "enabled": True,
                             "images": ["a/b:1"]}, workspace_id="ws-a")
    src = {s["source"]: s for s in hub.client("ws-a").get("/org/coverage").json()["sources"]}
    assert (src["registries"]["count"], src["registries"]["scanned"]) == (1, 0)
