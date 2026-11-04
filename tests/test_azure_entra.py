"""Phase 1, Azure slice 4: Entra ID through Microsoft Graph (engine/azure_directory,
engine/azure_entra).

The collector: every page followed, every incomplete read a named gap with its cause and
(for a refusal) the Graph permission, the Graph grants read only after the Graph service
principal. The checks: each finds its FAIL in a tenant built to fail them and its PASS in
one built to pass them; MFA is settled by either source; and a gap is NOT EVALUATED,
never PASS.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
from engine import aws_checkdef as D                                     # noqa: E402
from engine import azure_directory as G, azure_entra as E               # noqa: E402

TENANT = F.TENANT


def _snap(estate=None, **mode):
    return G.collect(F.FakeGraph(F.entra_estate() if estate is None else estate, **mode),
                     TENANT)


def _verdicts(snap):
    rows, not_evaluated, denied = E.evaluate(snap)
    out = {}
    for status, cid, _resource, _message in rows:
        out.setdefault(cid, set()).add(status)
    return out, not_evaluated, denied


# ── the collector ────────────────────────────────────────────────────────────
def test_every_page_is_followed():
    whole, paged = _snap(), _snap(page_size=1)
    assert whole.rows == paged.rows and not paged.gaps and paged.calls > whole.calls


@pytest.mark.parametrize("mode, read, says, needs_it", [
    ({"deny": {"applications"}}, "applications", "refused", {G.APP_FICS, G.OWNERS}),
    ({"throttle": {"role_assignments"}}, "role_assignments", "throttled", set()),
    ({"unavailable": {"conditional_access"}}, "conditional_access", "licence", set()),
])
def test_an_incomplete_read_is_a_gap_and_costs_only_itself(mode, read, says, needs_it):
    """...and the per-object reads that need it, which say so rather than read nothing."""
    snap = _snap(**mode)
    assert set(snap.gaps) == {read} | needs_it and says in snap.gaps[read]
    assert all(n not in snap.denied for n in needs_it)
    assert (read in snap.denied) == ("deny" in mode)
    if "deny" in mode:
        assert snap.denied[read] == G.QUERIES[read].permission


def test_the_graph_grants_need_the_graph_service_principal_first():
    denied = _snap(deny={"graph_sp"})
    assert G.GRANTS in denied.gaps and "could not be read" in denied.gaps[G.GRANTS]
    missing = F.entra_estate()
    missing["graph_sp"] = []
    snap = _snap(missing)
    assert "was not found" in snap.gaps[G.GRANTS]


def test_a_listing_still_paging_at_the_limit_is_cut_off():
    snap = G.collect(F.FakeGraph(F.entra_estate(), page_size=1), TENANT, max_pages=1)
    assert "still paging after 1 pages" in snap.gaps["role_assignments"]


def test_a_directory_snapshot_round_trips():
    snap = _snap(deny={"registration"})
    again = G.DirectorySnapshot.from_dict(json.loads(json.dumps(snap.to_dict())))
    assert again.to_dict() == snap.to_dict() and E.evaluate(again) == E.evaluate(snap)


# ── the checks ───────────────────────────────────────────────────────────────
def test_every_check_fails_in_a_tenant_built_to_fail_them():
    verdicts, not_evaluated, _ = _verdicts(_snap())
    assert not not_evaluated
    for cid in E.CHECKS:
        assert "FAIL" in verdicts[cid], cid


def test_every_check_passes_in_a_tenant_built_to_pass_them():
    verdicts, not_evaluated, _ = _verdicts(_snap(F.good_entra_estate()))
    assert not not_evaluated
    for cid in E.CHECKS:
        assert verdicts[cid] == {"PASS"}, (cid, verdicts[cid])


def _mfa(estate_changes, **mode):
    e = F.entra_estate()
    e.update(estate_changes)
    verdicts, not_evaluated, _ = _verdicts(_snap(e, **mode))
    return verdicts["AZ-ENT-01"], not_evaluated.get("AZ-ENT-01")


def _ca(state="enabled", users=("All",), apps=("All",), grant=("mfa",), strength=None):
    g = {"builtInControls": list(grant)}
    if strength:
        g["authenticationStrength"] = strength
    return [{"displayName": "p", "state": state,
             "conditions": {"users": {"includeUsers": list(users)},
                            "applications": {"includeApplications": list(apps)}},
             "grantControls": g}]


@pytest.mark.parametrize("changes, mode, want", [
    ({"security_defaults": [{"isEnabled": True}]}, {"unavailable": {"conditional_access"}},
     {"PASS"}),                                         # settled by security defaults alone
    ({}, {"unavailable": {"conditional_access"}}, {"INFO"}),   # off, and CA unreadable
    ({"conditional_access": _ca()}, {}, {"PASS"}),
    ({"conditional_access": _ca(grant=(), strength={"id": "phish-resistant"})}, {}, {"PASS"}),
    ({"conditional_access": _ca(state="enabledForReportingButNotEnforced")}, {}, {"FAIL"}),
    ({"conditional_access": _ca(users=("group-1",))}, {}, {"FAIL"}),
    ({"conditional_access": _ca(apps=("office",))}, {}, {"FAIL"}),
    ({"conditional_access": []}, {}, {"FAIL"}),
    ({"security_defaults": [{}]}, {}, {"WARN"}),
])
def test_mfa_is_settled_by_security_defaults_or_an_enforced_policy(changes, mode, want):
    verdict, why = _mfa(changes, **mode)
    assert verdict == want
    if want == {"INFO"}:
        assert why and "Conditional Access could not be read" in why, \
            "a check that decides it is not evaluated must reach the coverage ledger"


def test_a_gap_is_not_evaluated_and_names_the_refused_permission():
    verdicts, not_evaluated, denied = _verdicts(_snap(deny={"applications"},
                                                      unavailable={"registration"}))
    assert verdicts["AZ-ENT-07"] == {"INFO"} and denied["AZ-ENT-07"] == "Application.Read.All"
    assert verdicts["AZ-ENT-09"] == {"INFO"} and "AZ-ENT-09" not in denied
    assert "licence" in not_evaluated["AZ-ENT-09"]
    assert verdicts["AZ-ENT-08"] == {"FAIL"}, "the grants did not need the applications read"


def test_the_global_administrator_count_and_kind():
    rows, _ne, _d = E.evaluate(_snap())
    msgs = {cid: [m for s, c, _r, m in rows if c == cid] for cid in ("AZ-ENT-02", "AZ-ENT-03")}
    assert "6 active Global Administrator(s)" in msgs["AZ-ENT-02"][0]
    assert any("Service principal ci-deployer" in m for m in msgs["AZ-ENT-03"])
    assert any("Guest user vendor_fabrikam" in m for m in msgs["AZ-ENT-03"])


def test_only_an_escalating_graph_permission_on_a_service_principal_fails():
    rows, _ne, _d = E.evaluate(_snap())
    fails = [r for s, c, r, _m in rows if c == "AZ-ENT-08" and s == "FAIL"]
    assert fails == ["sp-ci"], "Directory.Read.All on sp-reader is not escalating"


def test_the_entra_checks_are_azure_checks_with_read_only_graph_permissions():
    assert set(E.DEFS) == set(E.CHECKS) and set(E.DEFS) <= set(D.for_provider("azure"))
    perms = {p.action for d in E.DEFS.values() for p in d.permissions}
    assert perms == {"Policy.Read.All", "RoleManagement.Read.Directory",
                     "Application.Read.All", "AuditLog.Read.All", "GroupMember.Read.All"}
    assert not set(E.DEFS) & set(D.severities())        # never in an AWS projection
    assert all(d.remediation.startswith("az ") for d in E.DEFS.values())
