"""Follow-ups the agents of the 2026-11-09 adversarial review noticed but did not fix
(docs/ACCUKNOX_PARITY_PLAN.md, slice P0.10). One section per item, each pinned by a
test that fails on the code before its fix.

* Validation cadence: the UNAUTHORIZED re-validation backoff documented a 24 h cap it
  could never reach. It plateaued at 16 h, the defect R-81 fixed in the scan backoff.
* npm v1 lockfile recursion: ``lockfileVersion`` 1 nests ``dependencies`` recursively and
  the parser recursed once per level. A deep lockfile raised RecursionError, which the
  side-scan caught and turned into "every package of this lockfile dropped"; deeper still,
  ``json.loads`` itself raised RecursionError, which the parser swallowed into an empty
  inventory with no note at all (R-84's defect class, in the side-scan's parser).
* Cross-region coverage: result rows carry no region, so the lifecycle store partitions a
  scan's findings by the label the scan passes. A NOT EVALUATED marker therefore
  excludes its check from the whole sweep (the conservative choice, pinned here). The
  label was wrong in two ways: ``--all-regions`` filed every region's findings under the
  region the scanner started in, so a later single-region scan of that region resolved
  findings in regions it never looked at; and a sweep whose region list could not be
  read ran in one region but still claimed the whole sweep's partition.
* Unbounded path searches: the GCP detection engine, and the Azure, GCP and Kubernetes
  scans' ranked lists, each made ONE ``enumerate_paths`` call over the whole graph. It
  kept the top 200 paths and 25 routes per (entry, admin), and ran out of budget, without
  a word: a detection on any other path's node was never an incident, and a scan's list
  read as complete. They now search through ``engine/cnapp_estate`` and say what the
  search could not settle.
"""
import json
import os
import re
import sys
from types import SimpleNamespace

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from engine import aws_live_scanner as als                               # noqa: E402
from engine import aws_perm_ledger                                       # noqa: E402
from engine import aws_sidescan as ss                                    # noqa: E402
from engine import cnapp_correlate as CC                                 # noqa: E402
from engine import cnapp_estate as EST                                   # noqa: E402
from engine import cnapp_signals                                         # noqa: E402
from engine import gcp_cdr                                               # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402
from hub import cnapp_service                                            # noqa: E402
from hub import cnapp_validate                                           # noqa: E402
from store import aws_state                                              # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_validate import (CheckResult, ConnectionHealth,           # noqa: E402
                                ValidationResult, cadence)

ACCT = "111111111111"


# ═══════════════════════════════════════════════════════════════════════════════
# The validation cadence reaches the cap it documents
# ═══════════════════════════════════════════════════════════════════════════════
def _unauthorized():
    return ValidationResult(
        expected_account_id=ACCT, role_arn="r", region="us-east-1", org_mode=False,
        observed_account_id=ACCT, health=ConnectionHealth.UNAUTHORIZED, summary="denied",
        checks=[CheckResult("assume_role", "fail", "x", error_code="AccessDenied")])


def test_unauthorized_cadence_reaches_the_documented_24h_cap():
    seq = [cadence(ConnectionHealth.UNAUTHORIZED, n) for n in range(0, 16)]
    assert seq[0] == 15 * 60
    assert all(a <= b for a, b in zip(seq, seq[1:])), seq
    assert max(seq) == cnapp_validate._CADENCE_MAX == 24 * 3600
    # 900 * 2**6 = 16 h is the last step below the cap; the next one is the cap
    assert seq[6] == 16 * 3600 and seq[7] == 24 * 3600 and seq[-1] == 24 * 3600


def test_a_connection_refused_on_every_revalidation_backs_off_to_the_cap():
    """Walk the registry's own backoff: each UNAUTHORIZED verdict raises the
    consecutive-failure count, and the next re-validation lands one doubling later
    until the documented cap holds it."""
    reg = AccountRegistry.open(":memory:")
    reg.upsert_account(ACCT, now_epoch=1)
    t, gaps = 1000, []
    for _ in range(12):
        rec = reg.record_health(ACCT, "r", _unauthorized(), t)
        gaps.append(rec["next_due_epoch"] - t)
        t = rec["next_due_epoch"]
    assert gaps[0] == 30 * 60, "the first refusal is consecutive failure 1"
    assert all(a <= b for a, b in zip(gaps, gaps[1:])), gaps
    assert gaps[-1] == 24 * 3600 and max(gaps) == 24 * 3600, gaps
    assert gaps.index(24 * 3600) == 6, "the cap binds from the 7th consecutive refusal"


# ═══════════════════════════════════════════════════════════════════════════════
# npm v1 lockfiles: walked iteratively, and a decoder limit is said, never swallowed
# ═══════════════════════════════════════════════════════════════════════════════
def _npm_v1_chain(depth: int) -> bytes:
    """A lockfileVersion 1 document nesting ``depth`` packages one inside the next,
    written by hand (json.dumps would itself recurse once per level)."""
    head = '{"lockfileVersion": 1, "dependencies": {"root": '
    levels = "".join('{"version": "1.0.%d", "dependencies": {"p%d": ' % (i, i)
                     for i in range(depth))
    return (head + levels + '{"version": "9.9.9"}' + "}}" * depth + "}}").encode()


def _needs_decodable(depth: int) -> None:
    """Skip, naming the limit, where this interpreter's own JSON decoder cannot read a
    chain ``depth`` packages deep. The decoder's nesting limit is the interpreter's: on
    CPython 3.12 for Windows it stops near 1,500 levels, and a 1,500-package npm v1
    chain nests 3,001. There the side-scan correctly names the file it could not read
    (the 6,000-level tests below hold that on every host); what cannot be shown is the
    walk over a document the decoder never produces."""
    try:
        json.loads(_npm_v1_chain(depth))
    except RecursionError:
        pytest.skip(f"this interpreter's JSON decoder cannot read a {depth}-package npm "
                    f"v1 chain ({2 * depth + 1} levels of nesting)")


def _recursive_v1(deps, out):
    """The pre-fix walk, the reference for the order the iterative one must keep."""
    if not isinstance(deps, dict):
        return
    for name, node in deps.items():
        if isinstance(node, dict):
            out.append((name, node.get("version")))
            _recursive_v1(node.get("dependencies"), out)


def test_a_deep_npm_v1_lockfile_is_inventoried_whole():
    """1,500 levels decode fine but recursed past the interpreter's limit: the parser
    raised RecursionError and the side-scan dropped every package of the file."""
    _needs_decodable(1500)
    pkgs = ss.parse_package_lock(_npm_v1_chain(1500))
    names = [p.name for p in pkgs]
    assert len(pkgs) == 1501 and names[0] == "root" and names[-1] == "p1499"
    assert pkgs[-1].version == "9.9.9" and all(p.ecosystem == "npm" for p in pkgs)


def test_the_iterative_walk_keeps_the_recursive_order_and_dedup():
    doc = {"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1", "dependencies": {
            "b": {"version": "2", "dependencies": {"c": {"version": "3"}}},
            "d": {"version": "4"}}},
        "e": {"version": "5", "dependencies": {"b": {"version": "2"}, "f": "not-a-node"}},
        "g": {"version": "6", "dependencies": ["not", "a", "dict"]}}}
    ref: list = []
    _recursive_v1(doc["dependencies"], ref)
    want, seen = [], set()
    for k in ref:
        if k[1] and k not in seen:
            seen.add(k)
            want.append(k)
    got = [(p.name, p.version) for p in ss.parse_package_lock(json.dumps(doc).encode())]
    assert got == want == [("a", "1"), ("b", "2"), ("c", "3"), ("d", "4"), ("e", "5"),
                           ("g", "6")]


def test_a_lockfile_too_deep_to_decode_is_an_error_naming_why():
    """Deeper than json.loads reads, the parser swallowed the decoder's RecursionError
    and returned no packages, so the file read as a project with no dependencies."""
    with pytest.raises(ValueError, match="nests deeper than the JSON decoder"):
        ss.parse_package_lock(_npm_v1_chain(6000))


@pytest.mark.parametrize("depth, decodable", [(1500, True), (6000, False)])
def test_the_side_scan_inventories_or_names_a_deep_lockfile(depth, decodable):
    if decodable:
        _needs_decodable(depth)
    ext = ss.DictExtractor({"/app/package-lock.json": _npm_v1_chain(depth),
                            "/srv/package-lock.json":
                                b'{"lockfileVersion":1,"dependencies":{"lodash":'
                                b'{"version":"4.17.20"}}}'})
    notes: list = []
    pkgs = ss.collect_app_packages(ext, notes=notes)
    names = {p.name for p in pkgs}
    assert "lodash" in names, "a deep file never costs another file its packages"
    if decodable:
        assert {"root", "p0", "p1499"} <= names and not notes, notes
    else:
        assert "root" not in names
        (note,) = notes
        assert "/app/package-lock.json" in note and "nests deeper" in note, note


# ═══════════════════════════════════════════════════════════════════════════════
# Cross-region coverage: what a marker excludes, and which partition a sweep owns
# ═══════════════════════════════════════════════════════════════════════════════
CHK, SEC = "EC2-01", "EC2"                      # a regional check
US, EU = "i-us-east-1", "i-eu-west-1"           # one instance in each region
_ARGS = SimpleNamespace(suppress=None, approver=None, reason=None, expires=None,
                        sla_days=None)


def _fail(resource):
    return als.Result("FAIL", CHK, SEC, resource, "IMDSv1 enabled", "HIGH")


def _pass(resource):
    return als.Result("PASS", CHK, SEC, resource, "IMDSv2 required", "")


def _denied():
    """What a denied regional read leaves behind: the check's own id, a generic
    resource, and the NOT EVALUATED marker (it names no instance and no region)."""
    return als.Result("INFO", CHK, SEC, "ec2", "NOT EVALUATED — AccessDenied for "
                      "ec2:DescribeInstances", "")


def _scanner(results, *, all_regions=False, region_list_read=True, region="us-east-1"):
    cov = aws_perm_ledger.CoverageManifest()
    if all_regions and not region_list_read:
        cov.not_enumerable[als.REGION_LIST_UNREAD] = "ec2:DescribeRegions — denied"
    return SimpleNamespace(account=ACCT, region=region, all_regions_scan=all_regions,
                           results=list(results), _coverage=cov,
                           _emit_mcp_drift=lambda *a, **k: None)


def _cli(store, epoch, results, **kw):
    """The CLI's --state fold (``_process_state``), over a scanner that ran ``results``."""
    als._process_state(store, _scanner(results, **kw), _ARGS, epoch)


def _open(store):
    return {f["finding_key"] for f in store.open_findings(ACCT)}


def _k(resource):
    return aws_state.finding_key(CHK, resource)


def test_a_marker_holds_the_check_open_across_the_whole_sweep():
    """The conservative choice, pinned. A sweep where the check was denied in one region
    and evaluated cleanly in another resolves NEITHER region's finding: the rows carry
    no region, so the store cannot tell which region the marker spoke for, and resolving
    the clean region's finding would resolve the denied region's with it."""
    st = aws_state.StateStore.open(":memory:")
    _cli(st, 100, [_fail(US), _fail(EU)], all_regions=True)
    assert _open(st) == {_k(US), _k(EU)}
    # us-east-1 denied (marker), eu-west-1 fixed and evaluated cleanly
    _cli(st, 200, [_denied(), _pass(EU)], all_regions=True)
    assert _open(st) == {_k(US), _k(EU)}, "a denied read must never resolve"
    # the next sweep reads both regions: both resolve
    _cli(st, 300, [_pass(US), _pass(EU)], all_regions=True)
    assert _open(st) == set()


def _hosted():
    """A hub with a state store, and its lifecycle fold over a payload of ``rows``."""
    svc = cnapp_service.PlatformService(
        registry=None, results=cnapp_service.InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "secretsmanager://x",
        secret_reader=lambda r: "s", state=aws_state.StateStore.open(":memory:"))

    def fold(sid, epoch, rows, coverage=None):
        payload = {"region": "us-east-1", "posture_score": 50.0,
                   "coverage": coverage or {"not_evaluated": {}},
                   "results": [{"status": r.status, "check_id": r.check_id,
                                "section": r.section, "resource": r.resource,
                                "message": r.message, "severity": r.severity}
                               for r in rows]}
        return svc.record_lifecycle(ACCT, payload, scan_id=sid, scan_epoch=epoch)
    return svc.state, fold


def test_the_hosted_fold_holds_a_marked_check_open_the_same_way():
    st, fold = _hosted()
    fold("s1", 100, [_fail(US), _fail(EU)])
    fold("s2", 200, [_denied(), _pass(EU)])
    assert _open(st) == {_k(US), _k(EU)}
    fold("s3", 300, [_pass(US), _pass(EU)])
    assert _open(st) == set()


def test_a_single_region_scan_never_resolves_a_sweeps_other_regions():
    """--all-regions filed eu-west-1's finding under us-east-1, the region the scanner
    started in. A later scan of us-east-1 alone covered that label and resolved a
    finding in a region it never looked at."""
    st = aws_state.StateStore.open(":memory:")
    _cli(st, 100, [_fail(US), _fail(EU)], all_regions=True)
    _cli(st, 200, [_pass(US)])                    # us-east-1 only: eu-west-1 unseen
    assert _k(EU) in _open(st), "eu-west-1 was never looked at"
    # The sweep's findings are filed under the sweep, whose rows say no region, so the
    # single-region scan cannot claim the us-east-1 one either: the conservative cost.
    assert _open(st) == {_k(US), _k(EU)}
    _cli(st, 300, [_pass(US), _pass(EU)], all_regions=True)
    assert _open(st) == set()


def test_a_complete_sweep_resolves_what_a_single_region_scan_filed():
    """A sweep looked at every region, so it may resolve a finding filed under any one."""
    st = aws_state.StateStore.open(":memory:")
    _cli(st, 100, [_fail(EU)], region="eu-west-1")
    _cli(st, 200, [_fail(US)], region="us-east-1")
    assert _open(st) == {_k(US), _k(EU)}
    _cli(st, 300, [_pass(US), _pass(EU)], all_regions=True)
    assert _open(st) == set()


def test_a_sweep_that_could_not_list_regions_owns_only_its_own_region():
    """describe_regions refused: the sweep ran its regional sections in us-east-1 only.
    It must not resolve the findings an earlier full sweep filed for eu-west-1."""
    st = aws_state.StateStore.open(":memory:")
    _cli(st, 100, [_fail(US), _fail(EU)], all_regions=True)
    _cli(st, 200, [_pass(US)], all_regions=True, region_list_read=False)
    assert _open(st) == {_k(US), _k(EU)}, "a one-region sweep is a one-region scan"
    _cli(st, 300, [_pass(US), _pass(EU)], all_regions=True)
    assert _open(st) == set()


def test_the_hosted_fold_files_a_degraded_sweep_under_its_own_region():
    st, fold = _hosted()
    unread = {"not_evaluated": {},
              "not_enumerable": {als.REGION_LIST_UNREAD: "ec2:DescribeRegions — denied"}}
    fold("s1", 100, [_fail(US), _fail(EU)])
    fold("s2", 200, [_pass(US)], coverage=unread)
    assert _open(st) == {_k(US), _k(EU)}, "the degraded sweep looked at us-east-1 only"
    fold("s3", 300, [_pass(US), _pass(EU)])
    assert _open(st) == set()
    assert cnapp_service.HOSTED_REGION == aws_state.ALL_REGIONS


def test_a_scanner_whose_region_list_is_refused_says_so():
    """Under --all-regions, a refused describe_regions used to fall back to one region
    in silence; the coverage manifest now names it, which is what the folds read."""
    class _Ec2:
        def describe_regions(self):
            raise RuntimeError("AccessDenied")
    sc = als.AWSLiveScanner.__new__(als.AWSLiveScanner)
    sc.region, sc.all_regions_scan, sc._all_regions = "us-east-1", True, None
    sc._coverage = aws_perm_ledger.CoverageManifest()
    sc._client = lambda service, region=None: _Ec2()
    assert sc._get_all_regions() == ["us-east-1"]
    assert als.REGION_LIST_UNREAD in sc._coverage.not_enumerable
    assert not sc._coverage.complete
    assert als.lifecycle_region(sc) == "us-east-1"
    sc._coverage = aws_perm_ledger.CoverageManifest()
    assert als.lifecycle_region(sc) == aws_state.ALL_REGIONS
    sc.all_regions_scan = False
    assert als.lifecycle_region(sc) == "us-east-1"


# ═══════════════════════════════════════════════════════════════════════════════
# Bounded, honest path searches: the GCP detection engine
# ═══════════════════════════════════════════════════════════════════════════════
def _vm(project, i):
    return f"//compute.googleapis.com/projects/{project}/zones/z/instances/vm-{i:02d}"


def _project(g, project, n, *, clique=False):
    """``n`` internet-exposed instances in ``project``, each with its own service account
    that can escalate to the project's admin; with ``clique``, every account can also
    impersonate every other (an editor's reach), the shape that burns a search budget."""
    admin = GG.admin_node(project)
    g.add_node(admin, "AdminCapability", scope=f"gcp.project.{project}")
    sas = []
    for i in range(n):
        vm, sa = _vm(project, i), GG.sa_node(f"sa-{i:02d}@{project}.iam.gserviceaccount.com")
        g.add_node(vm, GG.K_INSTANCE)
        g.add_node(sa, GG.K_SA)
        g.add_edge("internet", vm, "EXPOSED_TO", conditioned=False)
        g.add_edge(vm, sa, "HAS_ROLE", conditioned=False)
        g.add_edge(sa, admin, "CAN_PRIVESC_TO", conditioned=False)
        sas.append(sa)
    if clique:
        for a in sas:
            for b in sas:
                if a != b:
                    g.add_edge(a, b, "CAN_ASSUME", conditioned=False)


def _graph(*projects):
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    for project, n, *opts in projects:
        _project(g, project, n, **(opts[0] if opts else {}))
    return g.to_dict()


def _det(resource, i=0):
    return cnapp_signals.Detection(id=f"scc:f{i}-{resource}", source="scc", type="Malware",
                                   title="Malware", severity=7.5, band="High",
                                   node_key=resource, resource_arn=resource)


def test_every_detection_of_a_capped_pair_is_on_its_attack_path():
    """30 exposed instances reach one project admin: one (internet, admin) pair with 30
    routes, and a detection on every instance. The whole-graph call kept 25 routes, so
    five detections read as off-path and were never incidents. (One detection alone
    survived the cap: its threat boost ranks its route first. Thirty boost thirty.)"""
    graph = _graph(("p-a", 30))
    v, incidents, _ = gcp_cdr.compute_verdicts(
        graph, [_det(_vm("p-a", i), i) for i in range(30)])
    assert len(incidents) == 30
    assert all(r["on_attack_path"] and r["reachability_complete"] for r in v.values())
    last = next(r for r in v.values() if r["node_id"] == _vm("p-a", 29))
    assert last["driving_path"].startswith("internet -> " + _vm("p-a", 29))


def test_past_the_refine_limit_an_unfound_detection_is_unsettled_and_escalated(monkeypatch):
    monkeypatch.setattr(EST, "REFINE_LIMIT", 2)
    graph = _graph(("p-a", 30))
    v, incidents, _ = gcp_cdr.compute_verdicts(
        graph, [_det(_vm("p-a", i), i) for i in range(30)])
    by_vm = {r["node_id"]: r for r in v.values()}
    # the five the shared search lost: two searched on their own and found, three not
    for i in (25, 26):
        assert by_vm[_vm("p-a", i)]["on_attack_path"]
        assert by_vm[_vm("p-a", i)]["reachability_complete"]
    for i in (27, 28, 29):
        row = by_vm[_vm("p-a", i)]
        assert not row["on_attack_path"] and not row["reachability_complete"]
        assert row["incident"], "an unsettled reachable detection is escalated, never dropped"
        assert "not searched on its own (the limit is 2" in row["reachability_note"]
    assert len(incidents) == 30


def test_one_projects_clique_does_not_starve_another_projects_detection(monkeypatch):
    """Project a- holds a clique of mutually impersonating accounts, met first; project b-
    one exposed instance. One whole-graph walk spent its budget in a- and never reached
    b-; each component searched alone, b-'s detection is on its path."""
    monkeypatch.setattr(CC, "STEP_BUDGET", 2000)
    graph = _graph(("a-clique", 8, {"clique": True}), ("b-plain", 1))
    v, _, _ = gcp_cdr.compute_verdicts(graph, [_det(_vm("b-plain", 0))])
    (row,) = v.values()
    assert row["on_attack_path"] and row["incident"] and row["reachability_complete"]


def test_a_cut_short_search_leaves_a_reachable_detection_unsettled(monkeypatch):
    """The budget ran out before the walk reached the detected instance: it read as
    off-path, silently, and was not an incident."""
    monkeypatch.setattr(CC, "STEP_BUDGET", 2)
    graph = _graph(("p-a", 3))
    v, incidents, _ = gcp_cdr.compute_verdicts(graph, [_det(_vm("p-a", 2))])
    (row,) = v.values()
    assert row["incident"] and incidents == [row], "never de-escalated by a cut search"
    assert not row["on_attack_path"] and not row["reachability_complete"]
    assert "step budget ran out" in row["reachability_note"]


def test_an_unreachable_detection_is_settled_without_a_search():
    private = "//compute.googleapis.com/projects/p-a/zones/z/instances/private"
    g = SecurityGraph.from_dict(_graph(("p-a", 1)))
    g.add_node(private, GG.K_INSTANCE)
    v, incidents, _ = gcp_cdr.compute_verdicts(g.to_dict(), [_det(private)])
    (row,) = v.values()
    assert not row["on_attack_path"] and not row["incident"] and row["reachability_complete"]
    assert row["reachability_note"] is None and incidents == []


# ═══════════════════════════════════════════════════════════════════════════════
# Bounded, honest path searches: the scans' ranked lists
# ═══════════════════════════════════════════════════════════════════════════════
def _owners_in_one_subscription(n):
    import _fake_azure as F
    from engine import azure_inventory as I
    estate = F.exposed_estate()
    estate["vm"] = [F.vm(f"vm-{i}", nics=[f"nic-{i}"], principal=f"pid-{i}") for i in range(n)]
    estate["nic"] = [F.nic(f"nic-{i}", vm_name=f"vm-{i}", public_ip="pip-std",
                           subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-open")
                     for i in range(n)]
    estate["role_assignments"] = [F.role_assignment(f"pid-{i}", F.OWNER) for i in range(n)]
    return I.collect(F.FakeResourceGraph(estate), F.SCOPE)


def _partial(caveats):
    return [c for c in caveats if c.startswith("The ranked attack paths")]


def test_an_azure_tenant_whose_path_search_was_capped_says_so():
    """Thirty Owners in one subscription: the VM-to-VM run-command routes overflow the
    25-route cap. The ranked list kept the top routes and said nothing."""
    from engine import azure_checks, azure_graph
    a = azure_graph.analyze(_owners_in_one_subscription(30))
    (msg,) = _partial(a.caveats)
    assert f"had more than {CC.PER_PAIR_CAP} routes" in msg
    assert "the AZ-PATH rows are decided by reachability" in msg
    assert len({r[2] for r in a.rows if r[1] == "AZ-PATH-01" and r[0] == "FAIL"}) == 30
    scan = azure_checks.evaluate(_owners_in_one_subscription(30))
    assert _partial(scan.caveats) == [msg]
    assert _partial(cnapp_service.serialize_scanner(scan)["caveats"]) == [msg]


def test_an_azure_tenant_whose_search_ran_out_of_budget_says_so(monkeypatch):
    from engine import azure_graph
    monkeypatch.setattr(CC, "STEP_BUDGET", 3)
    a = azure_graph.analyze(_owners_in_one_subscription(3))
    (msg,) = _partial(a.caveats)
    assert "the step budget ran out in 1 of 1 connected component(s) searched" in msg


def test_a_small_azure_tenant_carries_no_path_caveat():
    from engine import azure_graph
    a = azure_graph.analyze(_owners_in_one_subscription(2))
    assert a.paths and _partial(a.caveats) == []


def _cluster(n_pods):
    import _fake_k8s as F
    from engine.k8s_source import ClusterInfo, Collection
    col = Collection(items={
        "clusterroles": [F.cluster_role("secret-reader", F.rule([""], ["secrets"], ["list"]))],
        "clusterrolebindings": [F.crb("reader", "secret-reader", F.svc_account("reader", "app"))],
        "roles": [], "rolebindings": [], "serviceaccounts": [F.sa("reader", "app")],
        "pods": [F.pod(f"api-{i:03d}", "app", sa="reader") for i in range(n_pods)]})
    return col, ClusterInfo(uid=F.UID, version="v1.30.4", distro="generic")


def _kiem(n_pods):
    from engine import k8s_kiem
    col, info = _cluster(n_pods)
    return k8s_kiem.analyze(col, info, "https://oidc.example.invalid/cluster")


def test_a_cluster_with_more_footholds_than_the_list_holds_says_so():
    """250 pods run as an account that can read every Secret: 250 ways to take the
    cluster over. The list kept 200 and read as complete."""
    a = _kiem(250)
    assert len(a.paths) == CC.TOP_N
    (msg,) = _partial(a.caveats)
    assert f"250 paths were found and the {CC.TOP_N} highest-ranked are listed" in msg
    assert "the K8S-KIEM rows are decided from the RBAC grants" in msg
    assert len([r for r in a.rows["pod"] if r[0] == "FAIL"]) == 250


def test_a_cluster_whose_search_ran_out_of_budget_says_so(monkeypatch):
    assert _partial(_kiem(3).caveats) == []
    monkeypatch.setattr(CC, "STEP_BUDGET", 1)
    (msg,) = _partial(_kiem(3).caveats)
    assert "step budget ran out" in msg


def test_the_cluster_scan_carries_the_kiem_caveat_to_the_hub():
    from engine import k8s_checks
    scan = k8s_checks.evaluate(*_cluster(CC.TOP_N + 1))
    (msg,) = _partial(scan.caveats)
    assert cnapp_service.serialize_scanner(scan)["caveats"] == [msg]
    assert len(scan.attack_paths) == CC.TOP_N


def test_the_caveat_is_none_for_a_whole_search_and_names_every_cut():
    whole = EST.EstatePaths(paths=[], components=3, searched=2)
    assert EST.ranked_caveat([whole], 0) is None
    cut = EST.EstatePaths(paths=[object()] * 5, components=4, searched=3, capped_pairs=2,
                          truncated=[EST.Truncation("a", 40, "the step budget ran out"),
                                     EST.Truncation("b", 9, "the path budget ran out; 2 "
                                                    "entry/terminal pair(s) had more than "
                                                    "25 routes; the highest-scoring were "
                                                    "kept")])
    msg = EST.ranked_caveat([cut], 3, "the rows are not affected")
    assert msg.startswith("The ranked attack paths and the choke points are partial: ")
    assert ("the step budget ran out in 1 of 3 connected component(s) searched (the "
            "largest of 40 nodes)") in msg
    assert "the path budget ran out in 1 of 3" in msg
    assert f"2 entry/terminal pair(s) had more than {CC.PER_PAIR_CAP} routes" in msg
    assert "5 paths were found and the 3 highest-ranked are listed" in msg
    assert msg.endswith("; the rows are not affected.")


# ── the rule, as a ratchet ───────────────────────────────────────────────────
_WHOLE_GRAPH_CALL = re.compile(r"\b(?:C|CC|cnapp_correlate)\.enumerate_paths\(")


def test_no_engine_calls_the_shared_path_engine_over_a_whole_graph():
    """CLAUDE.md, Platform slice 1: path search goes through engine/cnapp_estate, never one
    ``cnapp_correlate.enumerate_paths`` call over a graph. The frozen ``aws_correlate`` is
    the AWS scanner's own engine and not this rule's subject."""
    offenders = []
    for layer in ("engine", "hub", "providers"):
        for name in sorted(os.listdir(os.path.join(ROOT, layer))):
            if not name.endswith(".py") or name in ("cnapp_estate.py", "cnapp_correlate.py"):
                continue
            with open(os.path.join(ROOT, layer, name), encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    if _WHOLE_GRAPH_CALL.search(line):
                        offenders.append(f"{layer}/{name}:{n}")
    assert offenders == [], offenders
