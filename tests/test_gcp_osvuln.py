"""OS vulnerabilities on Compute Engine from VM Manager (engine/gcp_osvuln, GCP-VULN-01..04).

Two sources, one instance: Google's vulnerability report (exact, bought) and the OS
inventory matched by MonitorCloud's own OSV pipeline (independent, with its binary-vs-source
limitation stated). The checks are three-state, an uninventoried instance is NOT covered
rather than clean, and the graph carries the instances and CVEs in the AWS edge shape.
"""
import dataclasses
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_vuln as X                                           # noqa: E402
from engine import gcp_checks as C                                       # noqa: E402
from engine import gcp_checks_vuln as CV                                 # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402
from engine import gcp_osvuln as V                                       # noqa: E402
from engine.cnapp_provider import ScanRequest                            # noqa: E402

FEED = V.feed_from_bundle(X.BUNDLE)
LEGACY = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/{X.ZONE}/instances/legacy-1"
GHOST = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/{X.ZONE}/instances/ghost-1"


def _rec(row: dict) -> I.AssetRecord:
    return I._record(row)


def _scan(estate, scope=F.ORG_SCOPE, feed=FEED):
    snap = I.collect(F.FakeAssets(estate), scope, clock=lambda: F.COLLECTED_AT)
    return C.evaluate(snap, vuln_feed=feed)


def _rows(scan, cid, resource=None):
    return [(r.status, r.resource, r.message) for r in scan.results
            if r.check_id == cid and (resource is None or r.resource == resource)]


# ── the feed ─────────────────────────────────────────────────────────────────────────
def test_feed_from_bundle_indexes_records_and_sets_and_accepts_none_or_a_callable():
    assert V.feed_from_bundle(None) is None
    assert V.feed_from_bundle({}) is None
    f = V.feed_from_bundle(lambda: X.BUNDLE)
    assert f.osv is not None and X.KEV_CVE in f.kev and f.epss[X.KEV_CVE] == 0.93
    # a bundle with only the enrichment sets (no OSV records) still enriches the report
    g = V.feed_from_bundle({"kev": {"CVE-1"}, "epss": {}, "exploits": set()})
    assert g.osv is None and "CVE-1" in g.kev


# ── the inventory ────────────────────────────────────────────────────────────────────
def test_apt_inventory_becomes_dpkg_packages_in_the_debian_ecosystem():
    inv = X.os_inventory("i", installed=(("openssl", "3.0.9-1", "amd64"), ("curl", "7.88.1-10", "amd64")),
                         available=2)["osInventory"]
    p = V.parse_os_inventory(inv)
    assert p.os.ecosystem == "Debian:12" and p.os.pkgmgr == "dpkg"
    assert {(x.name, x.version, x.origin, x.ecosystem) for x in p.packages} == {
        ("openssl", "3.0.9-1", "dpkg", "Debian:12"), ("curl", "7.88.1-10", "dpkg", "Debian:12")}
    assert p.packages[0].purl == "pkg:deb/debian/openssl@3.0.9-1?arch=amd64"
    assert p.available_updates == 2 and p.matchable
    assert any("binary package name" in n for n in p.notes), "the source-name limitation is stated"


def test_yum_and_zypper_inventories_are_rpm_and_sles_takes_its_major_version():
    rhel = V.parse_os_inventory(X.os_inventory("i", short_name="rhel", version="9.3",
                                               installed=(("openssl", "3.0.7-27.el9", "x86_64"),),
                                               kind="yumPackage")["osInventory"])
    assert rhel.os.ecosystem == "Red Hat:9" and rhel.packages[0].origin == "rpm"
    sles = V.parse_os_inventory(X.os_inventory("i", short_name="sles", version="15-SP5",
                                               installed=(("openssl", "1.1.1l-150500.17.25.1", "x86_64"),),
                                               kind="zypperPackage")["osInventory"])
    assert sles.os.ecosystem == "SUSE Linux Enterprise:15" and sles.packages[0].origin == "rpm"


def test_cos_and_windows_items_are_counted_as_unmatched_never_as_clean():
    inv = X.os_inventory("i", short_name="windows", version="10.0.20348",
                         installed=(("KB5034129", "1", "x86_64"),), kind="wuaPackage")["osInventory"]
    p = V.parse_os_inventory(inv)
    assert not p.packages and not p.matchable
    assert any("Windows updates" in n for n in p.notes)
    cos = V.parse_os_inventory(X.os_inventory("i", short_name="cos", version="109",
                                              installed=(("app", "1", "x86_64"),), kind="cosPackage")["osInventory"])
    assert not cos.packages and any("Container-Optimized OS" in n for n in cos.notes)


def test_an_inventory_naming_no_os_says_so_and_items_as_a_list_still_parse():
    p = V.parse_os_inventory({"items": [{"type": "INSTALLED_PACKAGE",
                                         "installedPackage": {"aptPackage": {"packageName": "a", "version": "1"}}}]})
    assert p.os is None and len(p.packages) == 1 and p.packages[0].ecosystem == ""
    assert any("names no operating system" in n for n in p.notes)
    assert V.match_inventory(p, FEED) == []       # no ecosystem: nothing to match against


def test_own_match_finds_the_osv_record_with_the_dpkg_comparator():
    vuln = V.parse_os_inventory(X.os_inventory("i", installed=(("openssl", X.VULNERABLE, "amd64"),))["osInventory"])
    patched = V.parse_os_inventory(X.os_inventory("i", installed=(("openssl", X.PATCHED, "amd64"),))["osInventory"])
    hit = V.match_inventory(vuln, FEED)
    assert [m.cve for m in hit] == [X.OSV_CVE] and hit[0].fixed_version == X.PATCHED
    assert hit[0].severity == "HIGH" and hit[0].epss == 0.12 and hit[0].kev is False
    assert V.match_inventory(patched, FEED) == []
    assert V.match_inventory(vuln, None) == []


# ── the report ───────────────────────────────────────────────────────────────────────
def test_report_entries_become_matches_with_severity_fix_state_and_enrichment():
    data = X.vulnerability_report("1", [(X.KEV_CVE, "CRITICAL", 9.8, "openssl", True),
                                        ("CVE-2023-0099", "MEDIUM", 5.3, "curl", False)])["resource"]["data"]
    ms, notes = V.parse_vulnerability_report(data, FEED)
    by = {m.cve: m for m in ms}
    assert by[X.KEV_CVE].kev is True and by[X.KEV_CVE].exploit_available == "YES"
    assert by[X.KEV_CVE].fixed_version == X.PATCHED and by[X.KEV_CVE].package == "openssl"
    assert by[X.KEV_CVE].epss == 0.93 and by[X.KEV_CVE].cvss_base == 9.8
    assert by["CVE-2023-0099"].fixed_version is None and by["CVE-2023-0099"].kev is False
    assert by["CVE-2023-0099"].ecosystem == V.SOURCE_REPORT and notes == []


def test_report_without_a_feed_is_still_read_and_minimal_bands_to_low():
    data = {"vulnerabilities": [
        {"details": {"cve": "CVE-1", "severity": "MINIMAL"}, "items": []},
        {"details": {"cve": "CVE-2", "cvssV3": {"baseScore": 7.5}}, "items": [{"fixedCpeUri": "cpe:/x"}]},
        {"details": {"description": "no id"}, "items": []},
    ]}
    ms, notes = V.parse_vulnerability_report(data, None)
    by = {m.cve: m for m in ms}
    assert by["CVE-1"].severity == "LOW" and by["CVE-1"].kev is False and by["CVE-1"].epss is None
    assert by["CVE-2"].severity == "HIGH" and by["CVE-2"].fixed_version == "available"
    assert notes == ["1 report entries carry no CVE id and are not counted"]


# ── the join and the merge ───────────────────────────────────────────────────────────
def test_join_matches_a_report_by_numeric_id_or_by_name_and_an_inventory_by_asset_name():
    inst_id = _rec(X.instance_with_id("legacy-1", X.LEGACY_ID))
    inst_nm = _rec(F.instance("web-1"))
    inv = _rec(X.os_inventory("web-1"))
    rep_id = _rec(X.vulnerability_report(X.LEGACY_ID))
    rep_nm = _rec(X.vulnerability_report("web-1"))
    joined = V.join([inst_id, inst_nm], [inv], [rep_id, rep_nm])
    assert joined[inst_id.id] == (None, rep_id)
    assert joined[inst_nm.id] == (inv, rep_nm)
    assert V.instance_key_of_report(rep_id.id) == X.LEGACY_ID
    assert V.instance_key_of_report("//osconfig.googleapis.com/projects/p/locations/z") == ""


def test_merge_prefers_the_report_row_keeps_both_sources_and_ors_the_kev_flag():
    report = [dataclasses.replace(V.parse_vulnerability_report(
        X.vulnerability_report("1", [(X.OSV_CVE, "HIGH", 8.1, "openssl", False)])["resource"]["data"],
        None)[0][0])]
    own = V.match_inventory(V.parse_os_inventory(
        X.os_inventory("i", installed=(("openssl", X.VULNERABLE, "amd64"),))["osInventory"]), FEED)
    rows, sources = V._merge(report, own)
    assert [r.cve for r in rows] == [X.OSV_CVE]
    assert sources[X.OSV_CVE] == (V.SOURCE_REPORT, V.SOURCE_OSV)
    # the report had no fix and no EPSS: the own match fills them in
    assert rows[0].fixed_version == X.PATCHED and rows[0].epss == 0.12
    assert rows[0].ecosystem == V.SOURCE_REPORT


def test_assess_states_coverage_and_the_limitation_and_ranks_kev_first():
    inst = _rec(X.instance_with_id("legacy-1", X.LEGACY_ID))
    inv = _rec(X.os_inventory("legacy-1", installed=(("openssl", X.VULNERABLE, "amd64"),), available=3))
    rep = _rec(X.vulnerability_report(X.LEGACY_ID, [("CVE-2023-0099", "MEDIUM", 5.3, "curl", False),
                                                     (X.KEV_CVE, "CRITICAL", 9.8, "openssl", True)]))
    a = V.assess(inst, inv, rep, FEED)
    assert a.covered and a.has_inventory and a.has_report and a.available_updates == 3
    assert [m.cve for m in a.matches][0] == X.KEV_CVE
    assert set(a.by_cve()) == {X.KEV_CVE, "CVE-2023-0099", X.OSV_CVE}
    assert [m.cve for m in a.kev()] == [X.KEV_CVE]
    assert {m.cve for m in a.fixable_high()} == {X.KEV_CVE, X.OSV_CVE}
    assert any("binary package name" in n for n in a.notes)
    bare = V.assess(_rec(F.instance("ghost-1")), None, None, FEED)
    assert not bare.covered and bare.matches == [] and any("NOT evaluated" in n for n in bare.notes)
    nofeed = V.assess(inst, inv, None, None)
    assert any("no vulnerability bundle" in n for n in nofeed.notes) and nofeed.matches == []


# ── the checks over the estates ──────────────────────────────────────────────────────
def test_the_exposed_estate_fails_every_check_on_legacy_1_and_passes_on_a_covered_instance():
    scan = _scan(F.exposed_estate())
    assert _rows(scan, "GCP-VULN-01", LEGACY)[0][0] == "FAIL"
    assert X.KEV_CVE in _rows(scan, "GCP-VULN-01", LEGACY)[0][2]
    assert _rows(scan, "GCP-VULN-02", LEGACY)[0][0] == "FAIL"
    assert _rows(scan, "GCP-VULN-03", LEGACY)[0] [0] == "FAIL" and "3 package update" in _rows(scan, "GCP-VULN-03", LEGACY)[0][2]
    assert _rows(scan, "GCP-VULN-04", LEGACY)[0][0] == "PASS"
    web = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/us-central1-a/instances/web-1"
    for cid in ("GCP-VULN-01", "GCP-VULN-02", "GCP-VULN-03", "GCP-VULN-04"):
        assert _rows(scan, cid, web)[0][0] == "PASS", cid


def test_an_instance_with_no_vm_manager_data_is_not_covered_never_clean():
    scan = _scan(F.exposed_estate())
    for cid in ("GCP-VULN-01", "GCP-VULN-02"):
        st, _r, msg = _rows(scan, cid, GHOST)[0]
        assert st == "WARN" and "NOT evaluated" in msg, cid
    assert _rows(scan, "GCP-VULN-03", GHOST)[0][0] == "WARN"
    st, _r, msg = _rows(scan, "GCP-VULN-04", GHOST)[0]
    assert st == "FAIL" and "OS Config agent" in msg


def test_without_a_bundle_the_known_exploited_verdict_is_not_established():
    scan = _scan(F.exposed_estate(), feed=None)
    st, _r, msg = _rows(scan, "GCP-VULN-01", LEGACY)[0]
    assert st == "WARN" and "not established" in msg and "no vulnerability bundle" in msg
    # the report's own fix state still decides GCP-VULN-02 without any bundle
    assert _rows(scan, "GCP-VULN-02", LEGACY)[0][0] == "FAIL"
    # and an instance whose report lists no CVE at all is a PASS, bundle or not
    web = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/us-central1-a/instances/web-1"
    assert _rows(scan, "GCP-VULN-01", web)[0][0] == "PASS"


def test_the_hardened_estate_covers_every_instance_and_fails_nothing_here():
    scan = _scan(F.hardened_estate(), scope=F.SCOPE)
    vuln = [r for r in scan.results if r.check_id.startswith("GCP-VULN-")]
    assert vuln and all(r.status == "PASS" for r in vuln), [(r.check_id, r.resource, r.message)
                                                            for r in vuln if r.status != "PASS"]


def test_a_denied_inventory_listing_is_not_evaluated_and_names_the_permission():
    snap = I.collect(F.FakeAssets(F.exposed_estate(), deny={"instance_os_inventory"}), F.ORG_SCOPE,
                     clock=lambda: F.COLLECTED_AT)
    scan = C.evaluate(snap, vuln_feed=FEED)
    rows = _rows(scan, "GCP-VULN-03")
    assert rows == [("INFO", F.ORG_SCOPE, rows[0][2])] and "NOT EVALUATED" in rows[0][2]
    assert "cloudasset.assets.listOSInventories" in scan._coverage.not_enumerable.values()
    assert scan._coverage.missing_actions == ["cloudasset.assets.listOSInventories"]


# ── the graph and the caveats ────────────────────────────────────────────────────────
def test_the_scan_graph_carries_instances_and_cves_in_the_aws_edge_shape():
    scan = _scan(F.exposed_estate())
    g = scan.graph
    assert g is not None
    d = g.to_dict()
    # node-link format: props are flattened, with id/kind (and source/target) written last
    nodes = {n["id"]: n for n in d["nodes"]}
    assert nodes[LEGACY]["kind"] == "GceInstance" and nodes[LEGACY]["os_inventory"] is True
    assert nodes[GHOST]["kind"] == "GceInstance" and nodes[GHOST]["os_inventory"] is False
    assert nodes[X.KEV_CVE]["kind"] == "Vulnerability" and nodes[X.KEV_CVE]["kev"] is True
    edges = [e for e in d["edges"] if e["kind"] == "HAS_VULN" and e["source"] == LEGACY]
    by = {e["target"]: e for e in edges}
    assert set(by) == {X.KEV_CVE, X.OSV_CVE, "CVE-2023-0099"}
    kev = by[X.KEV_CVE]
    assert kev["fix_available"] == "YES" and kev["scan_source"] == V.SOURCE_REPORT
    assert kev["finding_arn"].startswith(V.SOURCE_REPORT + ":")
    assert by[X.OSV_CVE]["scan_source"] == V.SOURCE_OSV
    assert set(kev) >= {"cve", "severity", "epss", "kev", "exploit_available", "fix_available",
                        "finding_arn", "fixed_version", "package", "installed_version", "scan_source"}
    # ghost-1 has no VM Manager data, so no CVE edge (the access graph may still draw its
    # identity edge: that is a different fact)
    assert not [e for e in d["edges"] if e["source"] == GHOST and e["kind"] == "HAS_VULN"]


def test_the_limitation_and_the_blind_spot_travel_as_scan_caveats():
    scan = _scan(F.exposed_estate())
    assert any("binary package name" in c for c in scan.caveats)
    assert any("OS vulnerabilities NOT evaluated" in c for c in scan.caveats)
    # with no instance at all, the access graph still holds the internet and the project's
    # admin terminal, and nothing else: no instance node, no CVE, no edge
    empty = _scan({"projects": [F.project()]}, scope=F.SCOPE)
    assert empty.graph is not None
    assert not empty.graph.nodes("GceInstance") and not empty.graph.nodes("Vulnerability")
    assert empty.graph.edges() == []


# ── the plumbing ─────────────────────────────────────────────────────────────────────
def test_the_plugin_passes_the_request_bundle_to_the_checks(monkeypatch):
    from providers import gcp_plugin
    seen = {}
    real = C.evaluate

    def spy(snap, **kw):
        seen["feed"] = kw.get("vuln_feed")
        return real(snap, **kw)
    monkeypatch.setattr(gcp_plugin.gcp_checks, "evaluate", spy)
    src = F.FakeAssets(F.exposed_estate())
    gcp_plugin.PROVIDER.scan(gcp_plugin.GcpSession("public", F.SCOPE, src),
                             ScanRequest(scope_uid=F.SCOPE, vuln_bundle=X.BUNDLE))
    assert seen["feed"] is not None and X.KEV_CVE in seen["feed"].kev
    gcp_plugin.PROVIDER.scan(gcp_plugin.GcpSession("public", F.SCOPE, src), ScanRequest(scope_uid=F.SCOPE))
    assert seen["feed"] is None


def test_the_worker_attaches_the_hub_bundle_for_a_gcp_scope_and_not_for_aws():
    from hub import cnapp_service, cnapp_worker

    class Svc:
        def __init__(self):
            self.specs = []
            self.registry = self
            self.clock = lambda: 1.0

        def _vuln_bundle(self):
            return X.BUNDLE

        def get_account(self, account_id):
            return None                     # stops the job right after the spec is built

        def record_scan_job(self, *a, **k):
            pass

        def get_scan_job(self, job_id):
            return {"job_id": job_id, "status": "error"}

    seen = []
    real = dataclasses.replace

    def spy(spec, **changes):
        out = real(spec, **changes)
        seen.append(out)
        return out
    svc = Svc()
    orig = cnapp_worker.dataclasses.replace
    cnapp_worker.dataclasses.replace = spy
    try:
        cnapp_worker.run_scan_job(svc, {"job_id": "j1", "account_id": F.SCOPE})
        cnapp_worker.run_scan_job(svc, {"job_id": "j2", "account_id": "123456789012"})
    finally:
        cnapp_worker.dataclasses.replace = orig
    gcp = [s for s in seen if s.scope_uid == F.SCOPE]
    aws = [s for s in seen if s.scope_uid == "123456789012"]
    assert gcp and gcp[-1].vuln_bundle is X.BUNDLE
    assert aws and all(s.vuln_bundle is None for s in aws)
    assert cnapp_service.ScanSpec().vuln_bundle is None


# ── R-19 (2026-11-09 review): no CVE source ran, so no CVE verdict ───────────────────
INV_ONLY = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/{X.ZONE}/instances/inv-only-1"


def test_r19_an_inventory_with_no_report_and_no_bundle_is_not_established_never_clean():
    # Inventory, no vulnerability report, no bundle: nothing could have named a CVE.
    for feed in (None, V.VulnFeed(osv=None, epss={}, kev=frozenset({X.KEV_CVE}), exploits=frozenset())):
        scan = _scan(F.exposed_estate(), feed=feed)
        for cid in ("GCP-VULN-01", "GCP-VULN-02"):
            st, _r, msg = _rows(scan, cid, INV_ONLY)[0]
            assert st == "WARN" and "not established" in msg, (cid, feed, st, msg)
        # the inventory still decides what it can state: coverage and pending updates
        assert _rows(scan, "GCP-VULN-03", INV_ONLY)[0][0] == "PASS"
        assert _rows(scan, "GCP-VULN-04", INV_ONLY)[0][0] == "PASS"
    # An OS the own match cannot read is no CVE source either, bundle or not.
    inst = _rec(F.instance("inv-only-1"))
    cos = V.assess(inst, _rec(X.os_inventory("inv-only-1", short_name="cos", version="117")), None, FEED)
    assert cos.covered and not cos.cves_established


def test_r19_with_the_bundle_the_own_match_states_the_inventory_only_cves():
    scan = _scan(F.exposed_estate(), feed=FEED)
    st, _r, msg = _rows(scan, "GCP-VULN-02", INV_ONLY)[0]
    assert st == "FAIL" and X.OSV_CVE in msg
    st, _r, msg = _rows(scan, "GCP-VULN-01", INV_ONLY)[0]
    assert st == "PASS" and "among 1 installed-package CVE" in msg


def _scope_svc(bundle):
    """The least of a PlatformService run_scope_job touches, scanning the exposed fake estate
    through the real GCP plugin (picked by the real provider registry from the scope)."""
    from providers import gcp_plugin

    class Store:
        def get_scope(self, uid):
            return {"scope_uid": uid, "connection_id": "c1"}

        def connection_for_scan(self, cid):
            return {"connection_id": cid, "status": "active"}

        def set_connection_health(self, *a, **k):
            pass

        def finish_scan(self, job_id, status, **k):
            return {"job_id": job_id, "status": status, **k}

        def heartbeat_scan(self, job_id, now):
            return True        # the lease still holds (run_scope_job checks it, review R-30)

        def get_scan(self, job_id):
            return {"job_id": job_id, "status": "error", "error": "lease lost"}

    class Results(dict):
        def put(self, key, payload):
            self[key] = payload

        def get_latest(self, key):
            return self.get(key)

    class Svc:
        scopes = Store()
        results = Results()
        clock = staticmethod(lambda: 1.0)

        def scope_session_factory(self, plugin, conn, scope_uid):
            return gcp_plugin.GcpSession("public", scope_uid, F.FakeAssets(F.exposed_estate()))

        def _vuln_bundle(self):
            return bundle() if callable(bundle) else bundle
    return Svc()


def test_r19_the_scope_queue_attaches_the_hub_bundle_so_the_own_match_runs():
    from hub import cnapp_worker
    svc = _scope_svc(X.BUNDLE)
    out = cnapp_worker.run_scope_job(svc, {"job_id": "j1", "scope_uid": F.SCOPE})
    assert out["status"] == "done", out
    rows = {(r["check_id"], r["resource"]): r for r in svc.results[F.SCOPE]["results"]}
    assert rows[("GCP-VULN-02", INV_ONLY)]["status"] == "FAIL"
    assert rows[("GCP-VULN-01", LEGACY)]["status"] == "FAIL", "the KEV set reached the checks"


def test_r19_a_hub_with_no_bundle_configured_is_no_bundle_never_an_empty_kev_pass():
    # cnapp_service._vuln_bundle() answers this all-empty shape when nothing is configured;
    # now that the scope queue attaches it, it must read as "no bundle", not as a KEV
    # catalogue that happens to list nothing.
    from hub import cnapp_worker
    empty = {"records": [], "epss": {}, "kev": set(), "exploits": set(), "nvd": {}, "cwe": {}}
    assert V.feed_from_bundle(empty) is None
    svc = _scope_svc(empty)
    assert cnapp_worker.run_scope_job(svc, {"job_id": "j1", "scope_uid": F.SCOPE})["status"] == "done"
    rows = {(r["check_id"], r["resource"]): r for r in svc.results[F.SCOPE]["results"]}
    assert rows[("GCP-VULN-01", LEGACY)]["status"] == "WARN"
    assert "not established" in rows[("GCP-VULN-01", LEGACY)]["message"]
    # and a bundle of OSV records with no KEV catalogue cannot settle exploited-in-the-wild
    records_only = {"records": X.BUNDLE["records"], "kev": set()}
    scan = _scan(F.exposed_estate(), feed=V.feed_from_bundle(records_only))
    st, _r, msg = _rows(scan, "GCP-VULN-01", INV_ONLY)[0]
    assert st == "WARN" and "no KEV catalogue" in msg, (st, msg)


def test_r19_a_bundle_the_hub_cannot_load_scans_without_it_and_says_not_established():
    from hub import cnapp_worker

    def broken():
        raise OSError("bundle unreadable")
    svc = _scope_svc(broken)
    out = cnapp_worker.run_scope_job(svc, {"job_id": "j1", "scope_uid": F.SCOPE})
    assert out["status"] == "done", out
    rows = {(r["check_id"], r["resource"]): r for r in svc.results[F.SCOPE]["results"]}
    assert rows[("GCP-VULN-02", INV_ONLY)]["status"] == "WARN"
    assert rows[("GCP-VULN-01", LEGACY)]["status"] == "WARN"
