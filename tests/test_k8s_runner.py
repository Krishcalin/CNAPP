"""The contract between the in-cluster runner and the hub (AccuKnox parity P2.4):
engine/k8s_runner.

Pinned here:
* a batch is rebuilt FIELD BY FIELD from an allowlist: an extra field, a file's content, a
  certificate, a body, a too-long string, an address the cluster never assigned all fail to
  survive; an over-bound list is refused, never silently cut;
* a cluster batch must carry the scope's own cluster UID;
* assembly never reads absence as clean: no report is "unread", and a node the cluster
  lists that has not reported, a stale report, a node report the node list does not vouch
  for, and a node scan that is off are each stated;
* a running image joins to the report of its manifest by the manifest digest or any index
  digest that points at it.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import k8s_runner as R                                       # noqa: E402

UID = "6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b"
NOW = 1_793_000_000
DAY = 86400
D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64


def _batch(kind, facts, **extra):
    b = {"kind": kind, "window": {"start": NOW - 600, "end": NOW - 60}, "interval": DAY,
         "complete": True, "facts": facts}
    b.update(extra)
    return b


def _cluster(**facts):
    base = {"namespace": "overwatch", "node_scan": True,
            "nodes": [{"name": "n1", "internal_ips": ["10.0.0.11"]},
                      {"name": "n2", "internal_ips": ["10.0.0.12"]}],
            "tls": {"state": "read", "targets": [], "skipped": []},
            "ai": {"state": "read", "servers": []}}
    base.update(facts)
    return R.reduce_batch(UID, _batch("cluster", base, cluster_uid=UID))


def _node(name, ip, **facts):
    base = {"node": name, "host_ip": ip, "packages": {"state": "read", "items": []},
            "cis": {"state": "read"}, "images": {"state": "read", "manifests": []}}
    base.update(facts)
    return R.reduce_batch(UID, _batch("node", base))


def _at(r, received):
    return R.Report(**{**r.__dict__, "received_at": received})


def test_a_batch_is_refused_with_a_reason_and_never_partly_kept():
    with pytest.raises(R.RunnerBatchError, match="kind"):
        R.reduce_batch(UID, {"kind": "exec"})
    with pytest.raises(R.RunnerBatchError, match="start <= end"):
        R.reduce_batch(UID, _batch("cluster", {}, cluster_uid=UID, window={"start": 9, "end": 1}))
    with pytest.raises(R.RunnerBatchError, match="interval"):
        R.reduce_batch(UID, _batch("cluster", {}, cluster_uid=UID, interval=5))
    with pytest.raises(R.RunnerBatchError, match="wrong scope"):
        R.reduce_batch(UID, _batch("cluster", {}, cluster_uid="another-cluster"))
    with pytest.raises(R.RunnerBatchError, match="node's name"):
        R.reduce_batch(UID, _batch("node", {"node": "../../etc", "host_ip": "10.0.0.1"}))
    with pytest.raises(R.RunnerBatchError, match="host_ip"):
        R.reduce_batch(UID, _batch("node", {"node": "n1", "host_ip": "169.254.169.254"}))
    with pytest.raises(R.RunnerBatchError, match="digest"):
        R.reduce_batch(UID, _batch("image", {"digest": "sha256:short"}))


def test_an_over_bound_list_is_refused_not_cut():
    too_many = [["p", "1", "", "", "", "Debian:12", "", "dpkg"]] * (R.MAX_PACKAGES + 1)
    with pytest.raises(R.RunnerBatchError, match="at most"):
        _node("n1", "10.0.0.11", packages={"state": "read", "items": too_many})


def test_the_facts_are_rebuilt_from_the_allowlist_and_nothing_else_survives():
    secret = "-----BEGIN PRIVATE KEY-----MIIEvQ"
    r = _node("n1", "10.0.0.11",
              raw_file=secret,
              packages={"state": "read", "items": [
                  ["openssl", "3.0.11-1", "amd64", "openssl", "3.0.11-1", "Debian:12",
                   "pkg:deb/debian/openssl@3.0.11-1", "dpkg"],
                  ["evil", "1", "", "", "", "", "", "shell"],          # unknown origin: dropped
                  [secret]]},                                         # wrong shape: dropped
              cis={"state": "read",
                   "files": {"kubelet_kubeconfig": {"state": "found", "path": "/etc/k/kubelet.conf",
                                                    "mode": 384, "uid": 0, "gid": 0,
                                                    "content": secret}},
                   "kubelet": {"config_state": "found", "config": {
                       "readOnlyPort": 0, "staticPodPath": "/etc/kubernetes/manifests",
                       "authentication.anonymous.enabled": False},
                       "flags_state": "found", "flags": {"anonymous-auth": "false",
                                                         "token": secret}}})
    dump = json.dumps(r.facts)
    assert secret not in dump and "raw_file" not in dump and '"content":' not in dump
    assert "staticPodPath" not in dump and '"token"' not in dump and "evil" not in dump
    assert r.facts["packages"]["items"] == [["openssl", "3.0.11-1", "amd64", "openssl",
                                             "3.0.11-1", "Debian:12",
                                             "pkg:deb/debian/openssl@3.0.11-1", "dpkg"]]
    assert r.facts["cis"]["kubelet"]["config"] == {"readOnlyPort": 0,
                                                   "authentication.anonymous.enabled": False}


def test_a_tls_target_keeps_the_certificate_facts_never_the_certificate():
    der_hex = "3082" + "ab" * 400
    r = _cluster(tls={"state": "read", "targets": [
        {"service": "app/web", "port": 443, "address": "10.96.0.20", "state": "tls",
         "version": "TLSv1.3", "der": der_hex, "body": "x" * 5000,
         "cert": {"not_after": NOW + DAY, "subject_cn": "web", "pem": "-----BEGIN"},
         "legacy": {"TLSv1": "accepted", "SSLv2": "accepted"}},
        {"service": "app/meta", "port": 80, "address": "169.254.169.254", "state": "tls"}]})
    (t,) = r.facts["tls"]["targets"]
    dump = json.dumps(t)
    assert der_hex not in dump and "pem" not in dump and "body" not in dump
    assert t["legacy"] == {"TLSv1": "accepted"}, "only the versions the probe tries"
    assert t["cert"]["subject_cn"] == "web"


def test_a_declared_total_is_never_smaller_than_what_arrived():
    r = _cluster(ai={"state": "read", "servers": [
        {"kind": "ollama", "namespace": "ai", "pod": "o"}], "servers_total": 0})
    assert r.facts["ai"]["servers_total"] == 1 and r.facts["ai"]["servers_truncated"] is False
    r = _cluster(ai={"state": "read", "servers": [
        {"kind": "ollama", "namespace": "ai", "pod": "o"}], "servers_total": 7})
    assert r.facts["ai"]["servers_truncated"] is True


# ── assembly ─────────────────────────────────────────────────────────────────
def test_no_report_is_unread():
    assert R.assemble([], NOW).state == "unread"


def test_a_node_that_has_not_reported_is_a_gap_and_one_that_has_is_current():
    facts = R.assemble([_at(_cluster(), NOW - 60), _at(_node("n1", "10.0.0.11"), NOW - 60)], NOW)
    assert facts.state == "read" and facts.cluster is not None
    assert facts.nodes["n1"].report is not None and facts.nodes["n1"].gap == ""
    assert facts.nodes["n2"].report is None and "has not reported" in facts.nodes["n2"].gap


def test_a_node_report_the_node_list_does_not_vouch_for_is_not_used():
    facts = R.assemble([_at(_cluster(), NOW), _at(_node("n1", "10.9.9.9"), NOW),
                        _at(_node("ghost", "10.0.0.50"), NOW)], NOW)
    assert facts.nodes["n1"].report is None and "not an internal IP" in facts.nodes["n1"].gap
    assert facts.unmatched == ["ghost"]


def test_stale_reports_are_gaps_that_say_how_old():
    old = NOW - 4 * DAY                     # more than three daily intervals
    facts = R.assemble([_at(_cluster(), old)], NOW)
    assert facts.cluster is None and "4 day(s) ago" in facts.cluster_gap
    facts = R.assemble([_at(_cluster(), NOW), _at(_node("n1", "10.0.0.11"), old)], NOW)
    assert facts.nodes["n1"].report is None and "4 day(s) ago" in facts.nodes["n1"].gap


def test_a_node_scan_that_is_off_is_said():
    facts = R.assemble([_at(_cluster(node_scan=False), NOW)], NOW)
    assert all("not enabled" in v.gap for v in facts.nodes.values())


def test_no_cluster_report_says_so():
    facts = R.assemble([_at(_node("n1", "10.0.0.11"), NOW)], NOW)
    assert facts.state == "read" and facts.cluster is None
    assert "has not reported" in facts.cluster_gap


def test_a_running_image_joins_by_manifest_or_index_digest():
    img = R.reduce_batch(UID, _batch("image", {"digest": D1, "aliases": [D2, "sha256:bad"],
                                               "state": "scanned", "node": "n1",
                                               "components": {"state": "read", "items": []}}))
    facts = R.assemble([_at(_cluster(), NOW), _at(img, NOW)], NOW)
    assert facts.image(D1) is facts.image(D2) is not None
    assert facts.image("sha256:" + "3" * 64) is None
    assert img.facts["aliases"] == [D2]


def test_the_freshness_window_is_three_intervals_within_bounds():
    assert R.fresh_for(DAY) == 3 * DAY
    assert R.fresh_for(600) == R.MIN_FRESH
    assert R.fresh_for(30 * DAY) == R.MAX_FRESH


def test_an_alias_never_displaces_an_images_own_report():
    """A later report for ANOTHER image that names this digest as an alias (an index two
    manifests share, or a forged batch) must not answer for it: its own report does."""
    def img(digest, aliases, items):
        return R.reduce_batch(UID, _batch("image", {
            "digest": digest, "aliases": aliases, "state": "scanned", "node": "n1",
            "components": {"state": "read", "items": items}}))
    row = ["openssl", "3.0.11-1", "amd64", "openssl", "3.0.11-1", "Debian:12",
           "pkg:deb/debian/openssl@3.0.11-1", "dpkg"]
    own = _at(img(D1, [], [row]), NOW - 100)
    other = _at(img(D2, [D1], []), NOW)
    for order in ([own, other], [other, own]):
        facts = R.assemble([_at(_cluster(), NOW)] + order, NOW)
        assert facts.image(D1).subject == D1
        assert facts.image(D1).facts["components"]["items"] == [row]
        assert facts.image(D2).subject == D2
