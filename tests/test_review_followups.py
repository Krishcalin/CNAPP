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
"""
import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_live_scanner as als                               # noqa: E402
from engine import aws_perm_ledger                                       # noqa: E402
from engine import aws_sidescan as ss                                    # noqa: E402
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
