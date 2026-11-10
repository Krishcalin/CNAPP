"""The LOW findings of the 2026-11-09 adversarial review against the GCP checks, the access
graph and the declared reads (R-71..R-76), each stated as the input a real estate presents
and the verdict it must receive.
"""
import os
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_iam as X                                            # noqa: E402
import _fake_gcp_ext_platform as P                                       # noqa: E402
from engine import cnapp_correlate as CC                                 # noqa: E402
from engine import gcp_checks as C, gcp_inventory as I                   # noqa: E402
from engine import gcp_graph as GG, gcp_reads as R                       # noqa: E402

PAP = "storage.publicAccessPrevention"
AUDIT_DEST = "storage.googleapis.com/acme-audit"


def _snap(rows, *, reads=None, gaps=None):
    return I.Snapshot(scope_uid=F.SCOPE, rows=dict(rows), projects=[F.PROJECT],
                      project_ids={F.PROJECT: F.PROJECT_ID},
                      ancestors={F.PROJECT: [f"organizations/{F.ORG}"]},
                      collected_at=F.COLLECTED_AT, reads=reads or {}, gaps=dict(gaps or {}))


def _results(cid, rows, **kw):
    return [(r.status, r.message) for r in C.evaluate(_snap(rows, **kw)).results if r.check_id == cid]


def _one(cid, rows, **kw):
    out = _results(cid, rows, **kw)
    assert len(out) == 1, out
    return out[0]


def _record(cid, row):
    """One record check on one row, the snapshot bound as ``evaluate`` binds it."""
    family = C.CHECKS[cid][0]
    snap = _snap({family: [row]})
    for mod in C._MODULES:
        if hasattr(mod, "bind"):
            mod.bind(snap)
    return C.CHECKS[cid][1](I.normalize(snap)[family][0])


def _exposed_snapshot():
    return I.collect(F.FakeAssets(F.exposed_estate()), F.SCOPE, clock=lambda: F.COLLECTED_AT)


# ── R-71: a sink's exclusions apply after its filter ─────────────────────────────────────
def _sink(*exclusions, name="all"):
    return P.sink_with_exclusions(name, AUDIT_DEST, *exclusions)


def _log02(*sinks):
    return _one("GCP-LOG-02", {"log_sinks": list(sinks)})


@pytest.mark.parametrize("flt, stream", [
    ('logName:"cloudaudit.googleapis.com"', "activity"),
    ('LOG_ID("cloudaudit.googleapis.com/data_access")', "data_access"),
    (f'logName="projects/{F.PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity"', "activity"),
    ('protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"', "policy"),
])
def test_r71_an_exclusion_that_drops_an_audit_log_is_not_an_export_of_all_logs(flt, stream):
    status, msg = _log02(_sink({"name": "no-audit", "filter": flt}))
    assert status == "FAIL" and "no-audit" in msg and stream in msg, (status, msg)


@pytest.mark.parametrize("flt", [
    'NOT logName:"cloudaudit.googleapis.com"',      # keeps ONLY the audit logs
    'textPayload:"healthz"',                        # audit entries carry protoPayload
    'jsonPayload.level="debug"',
    'logName:"logs/stdout"',
])
def test_r71_an_exclusion_no_audit_entry_can_match_leaves_the_export_whole(flt):
    status, msg = _log02(_sink({"name": "noise", "filter": flt}))
    assert status == "PASS" and "sink all" in msg, (status, msg)


@pytest.mark.parametrize("flt", [
    'resource.type="k8s_container"',                # GKE audit entries are k8s_cluster, but unseen here
    'severity<ERROR',
    'sample(insertId, 0.5)',
    'logName:"cloudaudit.googleapis.com" AND protoPayload.methodName="storage.objects.get"',
    '(logName:"x"',                                 # unreadable
])
def test_r71_an_exclusion_whose_effect_on_the_audit_logs_cannot_be_judged_is_a_warn(flt):
    status, msg = _log02(_sink({"name": "maybe", "filter": flt}))
    assert status == "WARN" and "maybe" in msg and "not established" in msg, (status, msg)


def test_r71_a_disabled_exclusion_and_a_second_clean_sink_still_export_everything():
    drop = {"name": "no-audit", "filter": 'logName:"cloudaudit.googleapis.com"'}
    assert _log02(_sink(dict(drop, disabled=True)))[0] == "PASS"
    status, msg = _log02(_sink(drop, name="lossy"), _sink(name="whole"))
    assert status == "PASS" and "whole" in msg, (status, msg)
    # beside one that drops, a sink that may export everything makes the row a WARN: a
    # FAIL is asserted only when no sink is left whose effect is open
    status, msg = _log02(_sink(drop, name="lossy"), _sink({"name": "m", "filter": "severity<ERROR"}, name="maybe"))
    assert status == "WARN" and "maybe" in msg


def test_r71_an_ancestor_sink_whose_exclusion_drops_the_audit_logs_does_not_cover_the_project():
    org = F.log_sink("org-all", include_children=True, project_scoped=False)
    org["resource"]["data"]["exclusions"] = [{"name": "no-audit", "filter": 'logName:"cloudaudit.googleapis.com"'}]
    status, msg = _log02(org)
    assert status == "FAIL" and "ancestor sink org-all" in msg, (status, msg)


def test_r71_the_exposed_estate_carries_the_shape():
    rows = [(r.status, r.message) for r in C.evaluate(_exposed_snapshot()).results
            if r.check_id == "GCP-LOG-02"]
    assert any(st == "FAIL" and "dev-export" in m and "no-audit" in m for st, m in rows), rows


# ── R-72: an IP allowlist is judged on the union of its ranges ──────────────────────────
def _key(*ips):
    return F.api_key("k", restrictions={"apiTargets": [{"service": "maps.googleapis.com"}],
                                        "serverKeyRestrictions": {"allowedIps": list(ips)}})


@pytest.mark.parametrize("ips", [
    ("0.0.0.0/1", "128.0.0.0/1"),                   # the review's input
    ("::/1", "8000::/1"),
    ("0.0.0.0/0",),
    ("35.0.0.0/8",),                                # a share of the internet, not a site
    ("1.2.0.0/15",),                                # one past the declared widest
    ("1.2.0.0/17", "1.3.0.0/17", "1.4.0.0/17"),     # three blocks that only together exceed it
    ("2001:db8::/47",),
    ("203.0.113.4", "0.0.0.0/1", "128.0.0.0/1"),
])
def test_r72_an_allowlist_whose_union_is_wider_than_one_site_is_not_a_restriction(ips):
    status, msg = _record("GCP-IAM-12", _key(*ips))
    assert status == "FAIL" and "allowedIps" in msg, (ips, status, msg)


@pytest.mark.parametrize("ips", [
    ("203.0.113.4",),
    ("1.2.0.0/16",),                                # exactly the declared widest
    ("1.2.0.0/17", "1.2.128.0/17"),
    ("1.2.0.0/16", "1.2.3.4"),                      # an overlap is counted once
    ("2001:db8::/48", "203.0.113.0/24"),
])
def test_r72_an_allowlist_of_one_sites_addresses_is_a_restriction(ips):
    assert _record("GCP-IAM-12", _key(*ips))[0] == "PASS", ips


def test_r72_an_entry_that_is_not_an_address_is_not_judged_a_restriction():
    status, msg = _record("GCP-IAM-12", _key("203.0.113.4", "office-egress"))
    assert status == "WARN" and "office-egress" in msg, (status, msg)


# ── R-73: every user-managed replica under a customer-managed key ───────────────────────
def test_r73_one_customer_managed_replica_of_several_does_not_pass():
    status, msg = _record("GCP-SEC-03", F.secret("s", replicas=(("us-central1", True), ("europe-west1", False))))
    assert status == "FAIL" and "europe-west1" in msg and "us-central1" not in msg, (status, msg)
    assert _record("GCP-SEC-03", F.secret("s", replicas=(("us-central1", True), ("europe-west1", True))))[0] == "PASS"
    assert _record("GCP-SEC-03", F.secret("s", replicas=(("us-central1", False),)))[0] == "FAIL"
    assert _record("GCP-SEC-03", F.secret("s"))[0] == "PASS"
    assert _record("GCP-SEC-03", F.secret("s", cmek=False))[0] == "FAIL"


# ── R-74: an inherited bucket is judged by its project's organization policy ────────────
def _stg03(pap, *policies, reads=None, gaps=None):
    rows = {"buckets": [F.bucket("b", pap=pap)], "org_policies": list(policies)}
    return _one("GCP-STG-03", rows, reads=reads, gaps=gaps)


def _effective(enforce):
    return {"effective_org_policy": [{"target": f"{F.PROJECT}/{PAP}",
                                      "item": {"spec": {"rules": [{"enforce": enforce}]}}}]}


@pytest.mark.parametrize("policies, reads, want", [
    ((X.policy_asset(PAP, enforced=True),), None, "PASS"),
    ((X.policy_asset(PAP, enforced=True, node="org"),), None, "PASS"),
    ((X.policy_asset(PAP, enforced=False),), None, "FAIL"),
    ((X.policy_asset(PAP, enforced=True, node="org"), X.policy_asset(PAP, enforced=False)), None, "FAIL"),
    ((), None, "WARN"),
    ((), _effective(True), "PASS"),
    ((), _effective(False), "FAIL"),
    ((), {"effective_org_policy": [{"target": f"{F.PROJECT}/{PAP}", "gap": "denied"}]}, "WARN"),
])
def test_r74_inherited_follows_the_organization_policy_exactly_as_org_06_judges_it(policies, reads, want):
    for pap in ("inherited", "unspecified"):
        status, msg = _stg03(pap, *policies, reads=reads)
        assert status == want, (pap, status, msg)
    org06 = _one("GCP-ORG-06", {"org_policies": list(policies)}, reads=reads)[0]
    assert org06 == want, "the bucket and the organization-policy row must agree"


def test_r74_the_buckets_own_setting_and_an_unreadable_policy():
    assert _stg03("enforced", X.policy_asset(PAP, enforced=False))[0] == "PASS"
    status, msg = _stg03("inherited", gaps={"org_policies": "cloudasset.assets.listOrgPolicy refused"})
    assert status == "WARN" and "could not be read" in msg, (status, msg)
    assert _stg03(None)[0] == "WARN"


def test_r74_the_exposed_estate_passes_the_enforced_project_and_fails_the_other():
    rows = {r.message.rsplit(" | ", 1)[-1]: r.status for r in C.evaluate(_exposed_snapshot()).results
            if r.check_id == "GCP-STG-03"}
    assert rows["acme-public"] == "PASS" and rows["acme-dev-inherit"] == "FAIL", rows


# ── R-75: a cut-short path enumeration is a caveat on the scan ──────────────────────────
# The graph now ranks its paths one connected component at a time
# (cnapp_estate.enumerate_estate) and states the cut with cnapp_estate.ranked_caveat
# (review follow-up P0.10); the caveat's full wording is pinned in
# tests/test_review_followups.py. What R-75 pins stays here: a cut-short scan says so.
def test_r75_the_caveat_names_what_cut_the_enumeration_short():
    from engine import cnapp_estate as E

    def ran(*truncations, capped=0):
        return E.EstatePaths(paths=[], components=1, searched=1, capped_pairs=capped,
                             truncated=[E.Truncation("c", 10, t) for t in truncations])
    assert E.ranked_caveat([ran()], 0) is None
    assert "step budget" in E.ranked_caveat([ran("the step budget ran out")], 0)
    assert "path budget" in E.ranked_caveat([ran("the path budget ran out")], 0)
    msg = E.ranked_caveat([ran("3 entry/terminal pair(s) had more than 25 routes", capped=3)], 0)
    assert "3 entry/terminal pair(s)" in msg and str(CC.PER_PAIR_CAP) in msg and "partial" in msg


def _partial(scan):
    return [c for c in scan.caveats if c.startswith("The ranked attack paths")]


def test_r75_a_scan_whose_enumeration_was_cut_short_says_so(monkeypatch):
    seen = []
    real = CC.enumerate_paths

    def spy(*a, **kw):
        out = real(*a, **kw)
        seen.append(dict(kw.get("stats") or {}))
        return out
    monkeypatch.setattr(CC, "enumerate_paths", spy)
    scan = C.evaluate(_exposed_snapshot())
    assert scan.attack_paths and seen and all("pair_cap_hit" in s for s in seen), \
        "the graph must ask for the stats"
    # the exposed estate has entry/terminal pairs with more routes than the cap keeps
    capped = sum(s["capped_pairs"] for s in seen)
    assert capped and len(_partial(scan)) == 1, scan.caveats
    msg = _partial(scan)[0]
    assert f"{capped} entry/terminal pair(s) had more than {CC.PER_PAIR_CAP} routes" in msg
    assert "GCP-PATH rows are decided by reachability" in msg
    rows = sorted((r.check_id, r.resource, r.status) for r in scan.results if r.check_id.startswith("GCP-PATH-"))
    monkeypatch.setattr(CC, "STEP_BUDGET", 1)
    cut = C.evaluate(_exposed_snapshot())
    assert any("step budget ran out" in c for c in _partial(cut)), cut.caveats
    # the path rows are decided by reachability: the caveat's claim that they are unaffected
    assert sorted((r.check_id, r.resource, r.status) for r in cut.results
                  if r.check_id.startswith("GCP-PATH-")) == rows


def test_r75_a_whole_enumeration_carries_no_caveat():
    hardened = I.collect(F.FakeAssets(F.hardened_estate()), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    assert _partial(C.evaluate(hardened)) == []


# ── R-76: a declared read's parameters match whole, and are encoded once ────────────────
@pytest.mark.parametrize("name, params", [
    ("access_approval_settings", {"project": "123\n"}),
    ("workspace_users", {"customer": "my_customer\n"}),
    ("workspace_users", {"customer": "C01abcdef\n"}),
    ("effective_org_policy", {"project": "123", "constraint": "iam.disableServiceAccountKeyCreation\n"}),
])
def test_r76_a_trailing_newline_is_not_an_accepted_value(name, params):
    problem = R.validate_params(R.READS[name], params)
    assert problem and "not an accepted value" in problem, problem


def test_r76_a_query_value_is_encoded_exactly_once():
    from providers import gcp_client
    probe = R.ApiRead("probe", "admin", "directory", "/admin/directory/v1/users/{user}",
                      {"user": r"[a-z /]+", "customer": r"[A-Za-z0-9 +/=%]+"},
                      "admin.directory.users.list", "probe", listing=True, items_key="users",
                      query={"customer": "{customer}"})
    src = gcp_client.ApiReadSource(object(), "public", reads={"probe": probe}, session=object())
    url = urlsplit(src.url("probe", user="a b/c", customer="a b+c/d=%0A"))
    assert url.path == "/admin/directory/v1/users/a%20b%2Fc"          # one path segment, once
    assert parse_qs(url.query) == {"customer": ["a b+c/d=%0A"]}        # decodes to the value itself
    # a declared read: its fixed query parameters and its value, once each
    real =gcp_client.ApiReadSource(object(), "public", session=object())
    assert parse_qs(urlsplit(real.url("workspace_users", customer="C01abcdef")).query) == \
        {"customer": ["C01abcdef"], "maxResults": ["500"], "projection": ["basic"]}
