"""What a scan records about its own evidence: the SCP outcome and the region scope.

Two facts the scanner knew and threw away. ``_get_scp_context`` fails open through six
different exits and returned ``None`` from five of them, so an escalation edge could not
say whether it survived the organization's SCPs or was never held against them. And a
coverage manifest listed the regions a scan skipped only when an AI section worked that
out, so a one-region scan and a whole-account sweep could carry the same record.

Both are now on the record. These tests pin that each exit names its outcome, that the
outcome reaches the edge and the payload, and that an old record stays "unknown".
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_live_scanner as als  # noqa: E402
from engine import aws_perm_ledger  # noqa: E402

ACCT = "111111111111"


class _Org:
    """An Organizations client scripted per test; an unscripted call raises."""

    def __init__(self, **script):
        self.script = script

    def _do(self, name, **kw):
        v = self.script.get(name)
        if v is None or isinstance(v, Exception):
            raise v or RuntimeError(f"{name} denied")
        return v(**kw) if callable(v) else v

    def describe_organization(self):
        return self._do("describe_organization")

    def list_parents(self, **kw):
        return self._do("list_parents", **kw)

    def describe_policy(self, **kw):
        return self._do("describe_policy", **kw)


def _scanner(org, *, all_regions=False):
    s = als.AWSLiveScanner.__new__(als.AWSLiveScanner)
    s.account, s.region, s.verbose = ACCT, "us-east-1", False
    s._scp_fetched, s._scp_context, s._scp_evaluated, s._scp_status = False, None, False, None
    s._log = lambda *a, **k: None
    if isinstance(org, Exception):
        def boom(_name, **_kw):
            raise org
        s._client = boom
    else:
        s._client = lambda _name, **_kw: org
    s._paginate_all = lambda client, method, key, **kw: org._do(method, **kw)
    return s


ALL = {"Organization": {"FeatureSet": "ALL", "MasterAccountId": "999999999999"}}
ROOT_PARENT = lambda **kw: {"Parents": [{"Id": "r-1", "Type": "ROOT"}]}  # noqa: E731
POLICY = lambda **kw: {"Policy": {"Content": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'}}  # noqa: E731


@pytest.mark.parametrize("org,status", [
    (RuntimeError("no client"), "organizations_unreadable"),
    (_Org(), "organizations_unreadable"),
    (_Org(describe_organization={"Organization": {"FeatureSet": "CONSOLIDATED_BILLING"}}), "scps_not_enabled"),
    (_Org(describe_organization={"Organization": {"FeatureSet": "ALL", "MasterAccountId": ACCT}}), "management_account"),
    (_Org(describe_organization=ALL), "parents_unreadable"),
    (_Org(describe_organization=ALL, list_parents=ROOT_PARENT), "policies_unreadable"),
    (_Org(describe_organization=ALL, list_parents=ROOT_PARENT,
          list_policies_for_target=lambda **kw: [{"Id": "p-1"}]), "policies_unreadable"),
    (_Org(describe_organization=ALL, list_parents=ROOT_PARENT,
          list_policies_for_target=lambda **kw: [{"Id": "p-1"}], describe_policy=POLICY), "read"),
])
def test_every_exit_of_the_scp_read_names_its_outcome(org, status):
    s = _scanner(org)
    levels = s._get_scp_context()
    assert s._scp_status == status
    assert status in als.SCP_STATUSES
    # only "read" yields levels, and only "read" sets the evaluated flag
    assert (levels is not None) == (status == "read") == s._scp_evaluated


def test_the_outcome_is_cached_with_the_levels():
    s = _scanner(_Org())
    s._get_scp_context()
    s._client = lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("read twice"))
    assert s._get_scp_context() is None and s._scp_status == "organizations_unreadable"


def test_the_manifest_says_which_kind_of_scan_it_was():
    m = aws_perm_ledger.CoverageManifest(region_scope="single", scanned_regions=["us-east-1"])
    assert m.to_dict()["region_scope"] == "single"
    assert aws_perm_ledger.CoverageManifest.from_dict(m.to_dict()).region_scope == "single"


def test_a_record_from_before_the_field_stays_unknown_and_is_written_back_unchanged():
    old = {"complete": False, "scanned_regions": ["us-east-1"], "unscanned_regions": [],
           "not_evaluated": {}, "missing_actions": [], "enumerated": [], "not_enumerable": {}}
    m = aws_perm_ledger.CoverageManifest.from_dict(old)
    assert m.region_scope is None
    assert "region_scope" not in m.to_dict()


def test_the_golden_estates_carry_both_records():
    import json
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden", "exposed")
    hub = json.load(open(os.path.join(root, "hub.serialized.json"), encoding="utf-8"))
    assert hub["coverage"]["region_scope"] == "single"
    graph = json.load(open(os.path.join(root, "graph.json"), encoding="utf-8"))
    privesc = [e for e in graph["edges"] if e.get("kind") == "CAN_PRIVESC_TO"]
    assert privesc and all(e.get("scp_layer") in als.SCP_STATUSES for e in privesc)
