"""Oracle Cloud attack paths #2 and #5 of docs/MULTICLOUD_ROADMAP.md §6.3, from the reads
the scan already makes (``engine/oracle_graph``).

Held here:

* a statement's location is resolved as Oracle's "Policies and Compartment Hierarchies"
  writes it: a bare name is the attachment compartment or one directly under it, a
  colon-separated path walks down from there, ``id <ocid>`` is the compartment itself; a
  name the scan cannot find is not established, never "no grant";
* OCI-PATH-02: ``manage all-resources`` or ``manage policies`` in a compartment that has
  compartments under it FAILs for a weakly signed-in user in the group and for an
  internet-reachable instance in the dynamic group; a compartment with nothing under it,
  a user with MFA and a fresh key, and a tenancy administrator are not this finding;
* OCI-PATH-03: adding a user to a group takes ``use groups`` AND ``use users`` (Oracle's
  IAM policy reference: AddUserToGroup needs GROUP_UPDATE and USER_UPDATE); Oracle's
  documented guard ``where target.group.name != 'Administrators'`` closes the path, a
  guard on another group does not, and a where clause this scan cannot decide conditions
  the hop;
* never a false clean: an unread input leaves the check NOT EVALUATED and its paths
  unranked with a caveat; an unstated sign-in fact, an unresolved compartment, an
  unreadable statement and one compartment's unread policies are each a WARN.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_oracle as F                                                  # noqa: E402
from engine import oracle_checks as C                                     # noqa: E402
from engine import oracle_graph as G                                      # noqa: E402
from engine import oracle_inventory as I                                  # noqa: E402

ALICE, SVC = "ocid1.user.oc1..alice", "ocid1.user.oc1..svc-ci"
PROD_ADMIN = G.compartment_admin_id(F.SCOPE, F.PROD)


def _scan(mutate=None, **fake):
    data = F.estate()
    if mutate:
        mutate(data)
    snap = I.collect(F.FakeIdentity(data, **fake), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    return C.evaluate(snap)


def _rows(scan, cid):
    return [(r.status, r.resource, r.message) for r in scan.results if r.check_id == cid]


def _delegated(*statements):
    """Replace the root compartment's ``delegated`` policy."""
    def mutate(data):
        data["policies"][F.TENANCY] = [data["policies"][F.TENANCY][0],
                                       F.policy("delegated", F.TENANCY, *statements)]
    return mutate


# ── where a statement grants ───────────────────────────────────────────────────────
def _tree():
    return G.Tree(F.TENANCY, name={"c.a": "A", "c.b": "B", "c.c": "C", "c.b2": "B"},
                  children={F.TENANCY: ["c.a"], "c.a": ["c.b"], "c.b": ["c.c", "c.b2"]})


@pytest.mark.parametrize("location, attached, expected", [
    ("tenancy", F.TENANCY, F.TENANCY),
    ("compartment A", F.TENANCY, "c.a"),                 # directly under the attachment
    ("compartment a", F.TENANCY, "c.a"),                 # one match without regard to case
    ("compartment C", "c.c", "c.c"),                     # the attachment compartment itself
    ("compartment C", "c.b", "c.c"),                     # or its parent
    ("compartment B:C", "c.a", "c.c"),                   # further up: the path
    ("compartment A:B:C", F.TENANCY, "c.c"),
    ("compartment C", F.TENANCY, None),                  # not a direct child: needs the path
    ("compartment A:X:C", F.TENANCY, None),
    ("compartment B", "c.b", None),                      # itself or the B under it: unsettled
    ("compartment id c.zz", F.TENANCY, None),
    (f"compartment id {F.TENANCY}", F.TENANCY, F.TENANCY),
])
def test_a_location_is_resolved_as_oracle_writes_it(location, attached, expected):
    st = G.parse_statement(f"Allow group Ops to manage all-resources in {location}")
    assert G.resolve_location(st, attached, _tree()) == expected


def test_everything_under_a_compartment_inherits():
    tree = _tree()
    assert tree.below("c.a") == ["c.b", "c.c", "c.b2"] and tree.below("c.c") == []


@pytest.mark.parametrize("condition, expected", [
    ("", True),
    ("target.group.name != 'Administrators'", False),            # Oracle's documented guard
    ("target.group.name != 'administrators'", False),            # conditions ignore case
    ("target.group.name != 'A-Admins'", True),                   # guards another group
    ("target.group.name = 'Administrators'", True),
    (f"target.group.id != '{F.ADMINS}'", False),
    ("all {target.group.name != 'Administrators', target.group.name != 'NetAdmins'}", False),
    ("any {target.group.name != 'Administrators', target.group.name = 'Administrators'}", True),
    ("target.group.name = /A-Users-*/", None),                   # a pattern: not decided
    ("request.user.id = 'ocid1.user.oc1..x'", None),
    ("all {target.group.name != 'A-Admins', request.networkSource.name = 'corp'}", None),
    ("all {target.group.name != 'Administrators', request.networkSource.name = 'corp'}", False),
])
def test_a_guard_on_the_target_group(condition, expected):
    admins = {"id": F.ADMINS, "name": "Administrators"}
    assert G.guard_admits(condition, admins) is expected


# ── OCI-PATH-02: a parent compartment's grant flows down ───────────────────────────
def test_a_weak_user_who_manages_a_parent_compartment_fails():
    scan = _scan()
    ((status, resource, message),) = _rows(scan, "OCI-PATH-02")
    assert (status, resource) == ("FAIL", ALICE)
    assert "MFA is not activated" in message and "in group PlatformOps" in message
    assert "manage all-resources in compartment prod" in message
    assert "1 compartment(s) under it inherit (payments)" in message
    node = scan.graph.node(PROD_ADMIN)
    assert node["kind"] == "AdminCapability"
    assert node["props"]["inherited_by"] == [F.PAYMENTS]
    (path,) = [p for p in scan.attack_paths if p.terminal == PROD_ADMIN]
    assert list(path.nodes) == [ALICE, F.PLATFORM_OPS, PROD_ADMIN] and not path.conditioned


def test_an_exposed_instance_whose_dynamic_group_manages_a_parent_compartment_fails():
    def mutate(data):
        # web no longer administers the tenancy; its dynamic group manages prod instead
        data["policies"][F.TENANCY][0]["statements"].pop(1)
        data["policies"][F.PROD] = [F.policy("prod", F.PROD,
                                             "Allow dynamic-group web to manage policies in compartment prod")]
    scan = _scan(mutate)
    assert {r[0] for r in _rows(scan, "OCI-PATH-01")} == {"PASS"}
    rows = {res: (st, msg) for st, res, msg in _rows(scan, "OCI-PATH-02")}
    assert rows[F.WEB][0] == "FAIL" and "manage policies in compartment prod" in rows[F.WEB][1]
    assert F.DB not in rows                                   # no public IP
    assert any(list(p.nodes)[0] == "internet" and p.terminal == PROD_ADMIN
               for p in scan.attack_paths)


def test_a_grant_nothing_inherits_or_a_strong_sign_in_is_not_this_path():
    leaf = _delegated("Allow group PlatformOps to manage all-resources in compartment prod:payments")
    scan = _scan(leaf)
    assert {r[0] for r in _rows(scan, "OCI-PATH-02")} == {"PASS"}
    assert not scan.graph.out_edges(F.PLATFORM_OPS, {"CAN_PRIVESC_TO"})
    assert scan.graph.node(G.compartment_admin_id(F.SCOPE, F.PAYMENTS)) is None

    def strong(data):
        data["memberships"][F.PLATFORM_OPS] = [F.member(F.PLATFORM_OPS, "bob")]
    assert {r[0] for r in _rows(_scan(strong), "OCI-PATH-02")} == {"PASS"}

    # a statement that still names a deleted compartment grants nothing, and is resolved
    def deleted(data):
        data["compartments"] += [
            {"id": "ocid1.compartment.oc1..old", "name": "old", "compartment_id": F.TENANCY,
             "lifecycle_state": "DELETED"},
            {"id": "ocid1.compartment.oc1..oldkid", "name": "kid",
             "compartment_id": "ocid1.compartment.oc1..old", "lifecycle_state": "DELETED"}]
        _delegated("Allow group PlatformOps to manage all-resources in compartment old")(data)
    assert {r[0] for r in _rows(_scan(deleted), "OCI-PATH-02")} == {"PASS"}
    # read is not manage; a family is not all-resources
    weaker = _delegated("Allow group PlatformOps to use all-resources in compartment prod",
                        "Allow group PlatformOps to manage instance-family in compartment prod")
    assert {r[0] for r in _rows(_scan(weaker), "OCI-PATH-02")} == {"PASS"}


def test_a_tenancy_administrator_is_not_reported_for_a_compartment():
    def mutate(data):
        data["memberships"][F.ADMINS].append(F.member(F.ADMINS, "alice"))
    assert {r[0] for r in _rows(_scan(mutate), "OCI-PATH-02")} == {"PASS"}


def test_a_where_clause_conditions_the_compartment_hop():
    scan = _scan(_delegated("Allow group PlatformOps to manage all-resources in compartment prod "
                            "where request.networkSource.name = 'corp'"))
    ((status, _res, message),) = _rows(scan, "OCI-PATH-02")
    assert status == "FAIL" and "the policy statement has a where clause" in message
    (path,) = [p for p in scan.attack_paths if p.terminal == PROD_ADMIN]
    assert path.conditioned is True
    (edge,) = scan.graph.out_edges(F.PLATFORM_OPS, {"CAN_PRIVESC_TO"})
    assert edge["props"]["condition"] == "the policy statement has a where clause"


def test_an_unconditioned_statement_is_not_hidden_by_a_conditioned_one():
    scan = _scan(_delegated(
        "Allow group PlatformOps to manage all-resources in compartment prod",
        "Allow group PlatformOps to manage all-resources in compartment prod where "
        "request.networkSource.name = 'corp'"))
    (path,) = [p for p in scan.attack_paths if p.terminal == PROD_ADMIN]
    assert path.conditioned is False


def test_what_path_two_could_not_read_is_never_a_pass():
    # a compartment the scan did not list
    scan = _scan(_delegated("Allow group PlatformOps to manage all-resources in compartment lost"))
    ((status, _res, message),) = _rows(scan, "OCI-PATH-02")
    assert status == "WARN" and "not among the compartments this scan listed" in message

    # a statement of a compartment's policy in a form this scan does not read
    def odd(data):
        data["policies"][F.PROD] = [F.policy("prod", F.PROD,
                                             "Allow group 'Default'/'Ops' to manage all-resources in compartment prod")]
    rows = _rows(_scan(odd), "OCI-PATH-02")
    assert any(st == "WARN" and "not in a form this scan reads" in m for st, _r, m in rows)

    # a user whose record does not say whether they can use a console password
    def unstated(data):
        data["memberships"][F.PLATFORM_OPS] = [F.member(F.PLATFORM_OPS, "unknown")]
    ((status, resource, message),) = _rows(_scan(unstated), "OCI-PATH-02")
    assert status == "WARN" and resource.endswith("unknown")
    assert "whether the user's sign-in is weak is not established" in message


class _OnePolicyReadFails(F.FakeIdentity):
    def __init__(self, compartment, *a, **k):
        super().__init__(*a, **k)
        self.broken = compartment

    def list_policies(self, compartment):
        if compartment == self.broken:
            from engine.cnapp_collect import ReadUnavailable
            raise ReadUnavailable("scripted")
        return super().list_policies(compartment)


@pytest.mark.parametrize("compartment, checks", [
    (F.PROD, {"OCI-PATH-02"}),
    (F.TENANCY, {"OCI-PATH-01", "OCI-PATH-02", "OCI-PATH-03"}),
])
def test_one_compartments_unread_policies_are_a_warn_on_the_checks_that_need_them(compartment, checks):
    snap = I.collect(_OnePolicyReadFails(compartment), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    assert "policies" in snap.partial and "policies" not in snap.gaps
    scan = C.evaluate(snap)
    warned = {cid for cid in G.INPUTS
              if any(st == "WARN" and "were not read" in m for st, _r, m in _rows(scan, cid))}
    assert warned == checks
    assert not any(st == "PASS" for cid in checks for st, _r, _m in _rows(scan, cid))


# ── OCI-PATH-03: a weak user who can join the administrators ───────────────────────
def test_a_weak_user_who_may_change_group_members_can_join_the_administrators():
    scan = _scan()
    ((status, resource, message),) = _rows(scan, "OCI-PATH-03")
    assert (status, resource) == ("FAIL", SVC)
    assert "active key is 214 days old" in message
    assert "use groups and use users in tenancy" in message
    assert "add the user to group Administrators" in message
    # alice is weak too, but HelpDesk's statements carry Oracle's documented guard
    assert not any(e["src"] == F.HELP_DESK for e in scan.graph.edges("CAN_PRIVESC_TO"))
    (path,) = [p for p in scan.attack_paths if p.entry == SVC]
    assert list(path.nodes) == [SVC, F.GROUP_ADMINS, F.ADMINS, G.admin_id(F.SCOPE)]
    assert path.conditioned is False


@pytest.mark.parametrize("statements", [
    ("Allow group GroupAdmins to use groups in tenancy",),               # GROUP_UPDATE alone
    ("Allow group GroupAdmins to manage users in tenancy",),             # USER_UPDATE alone
    ("Allow group GroupAdmins to inspect groups in tenancy",
     "Allow group GroupAdmins to read users in tenancy"),
    ("Allow group GroupAdmins to use groups in tenancy where target.group.name != 'Administrators'",
     "Allow group GroupAdmins to use users in tenancy"),                 # one guard is enough
    ("Allow group GroupAdmins to use groups in compartment prod",
     "Allow group GroupAdmins to use users in compartment prod"),        # groups are in the tenancy
])
def test_one_permission_of_the_two_or_the_guard_is_no_path(statements):
    scan = _scan(_delegated(*statements))
    assert {r[0] for r in _rows(scan, "OCI-PATH-03")} == {"PASS"}
    assert not [p for p in scan.attack_paths if p.entry == SVC]


@pytest.mark.parametrize("statements, says", [
    (("Allow group GroupAdmins to manage groups in tenancy",
      "Allow group GroupAdmins to manage users in tenancy"), "manage groups and manage users"),
    (("Allow group GroupAdmins to use all-resources in tenancy",), "use all-resources in tenancy"),
    (("Allow group GroupAdmins to use groups in tenancy where target.group.name != 'Auditors'",
      "Allow group GroupAdmins to use users in tenancy where target.group.name != 'Auditors'"),
     "use groups and use users"),                                        # guards the wrong group
    (("Allow any-user to use groups in tenancy", "Allow any-user to use users in tenancy"),
     "use groups and use users"),
])
def test_both_permissions_without_a_guard_on_the_administrators_fail(statements, says):
    rows = _rows(_scan(_delegated(*statements)), "OCI-PATH-03")
    hit = [m for st, res, m in rows if st == "FAIL" and res == SVC]
    assert hit and says in hit[0] and "carry a condition" not in hit[0]


def test_a_where_clause_it_cannot_decide_conditions_the_hop():
    scan = _scan(_delegated(
        "Allow group GroupAdmins to use groups in tenancy where request.networkSource.name = 'corp'",
        "Allow group GroupAdmins to use users in tenancy"))
    ((status, _res, message),) = _rows(scan, "OCI-PATH-03")
    assert status == "FAIL" and "1 hop(s) on the path carry a condition" in message
    (path,) = [p for p in scan.attack_paths if p.entry == SVC]
    assert path.conditioned is True


def test_who_already_administers_or_signs_in_strongly_is_not_this_path():
    def already(data):
        data["memberships"][F.ADMINS].append(F.member(F.ADMINS, "svc-ci"))
    assert {r[0] for r in _rows(_scan(already), "OCI-PATH-03")} == {"PASS"}

    def strong(data):
        data["memberships"][F.GROUP_ADMINS] = [F.member(F.GROUP_ADMINS, "bob")]
        data["keys"]["ocid1.user.oc1..bob"] = [F.api_key("bob", "2025-12-20T00:00:00+00:00", n=4)]
    assert {r[0] for r in _rows(_scan(strong), "OCI-PATH-03")} == {"PASS"}


def test_what_path_three_could_not_read_is_never_a_pass():
    # a user whose record does not say whether they can use a console password
    def unstated(data):
        data["memberships"][F.GROUP_ADMINS] = [F.member(F.GROUP_ADMINS, "unknown")]
    ((status, resource, message),) = _rows(_scan(unstated), "OCI-PATH-03")
    assert status == "WARN" and resource.endswith("unknown")
    assert "does not say whether the user can use a console password" in message

    # the Administrators group exists, and no policy the scan read makes it an administrator
    def no_admin_policy(data):
        data["policies"][F.TENANCY][0]["statements"].pop(0)
    rows = _rows(_scan(no_admin_policy), "OCI-PATH-03")
    assert [st for st, _r, _m in rows] == ["WARN"] and "built-in" in rows[0][2]

    # a root statement in a form this scan does not read
    odd = _delegated("Allow group 'Default'/'GroupAdmins' to use groups in tenancy")
    rows = _rows(_scan(odd), "OCI-PATH-03")
    assert [st for st, _r, _m in rows] == ["WARN"] and "not in a form this scan reads" in rows[0][2]


class _OneMembershipReadFails(F.FakeIdentity):
    def list_user_group_memberships(self, tenancy, group_id):
        if group_id == F.GROUP_ADMINS:
            from engine.cnapp_collect import ReadUnavailable
            raise ReadUnavailable("scripted")
        return super().list_user_group_memberships(tenancy, group_id)


def test_a_group_whose_members_were_not_read_is_a_warn():
    snap = I.collect(_OneMembershipReadFails(), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    rows = _rows(C.evaluate(snap), "OCI-PATH-03")
    assert [(st, res) for st, res, _m in rows] == [("WARN", F.GROUP_ADMINS)]
    assert "members of group GroupAdmins" in rows[0][2]


@pytest.mark.parametrize("read, not_evaluated", [
    ("compartments", {"OCI-PATH-02"}),
    ("api_keys", {"OCI-PATH-02", "OCI-PATH-03"}),
    ("groups", {"OCI-PATH-02", "OCI-PATH-03"}),
    ("users", {"OCI-PATH-02", "OCI-PATH-03"}),
    ("instances", {"OCI-PATH-01", "OCI-PATH-02"}),
    ("policies", {"OCI-PATH-01", "OCI-PATH-02", "OCI-PATH-03"}),
])
def test_a_refused_input_leaves_its_path_checks_not_evaluated_and_unranked(read, not_evaluated):
    scan = _scan(deny=[read])
    for cid in G.INPUTS:
        rows = _rows(scan, cid)
        if cid in not_evaluated:
            assert [(st, m.startswith("NOT EVALUATED")) for st, _r, m in rows] == [("INFO", True)]
            assert any(f"{cid} attack paths are not ranked" in c for c in scan.caveats)
        else:
            assert rows and not any(m.startswith("NOT EVALUATED") and st == "INFO"
                                    for st, _r, m in rows)
    if "OCI-PATH-02" in not_evaluated:
        assert not [p for p in scan.attack_paths if p.terminal == PROD_ADMIN]
    if "OCI-PATH-03" in not_evaluated:
        assert not [p for p in scan.attack_paths if p.entry == SVC]


def test_the_new_checks_are_declared_like_the_others():
    for cid in ("OCI-PATH-02", "OCI-PATH-03"):
        d = C.DEFS[cid]
        assert d.severity == "HIGH" and d.section == "OCI-ATTACK-PATH"
        assert d.remediation.startswith("oci ") and d.compliance and d.steps
        assert C.NEEDS[cid] == G.INPUTS[cid]
    # every read a path check rests on is one the scan already declares: no new grant
    assert {r for reads in G.INPUTS.values() for r in reads} <= set(I.READS)


def test_the_weak_sign_in_facts_are_the_identity_checks_own():
    snap = I.collect(F.FakeIdentity(), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    weak = C.sign_in_weakness(snap)
    assert weak[ALICE].reasons == ("can sign in with a console password and MFA is not activated",)
    assert weak[SVC].reasons == ("active key is 214 days old (limit 90)",)
    assert weak["ocid1.user.oc1..bob"].reasons == () and weak["ocid1.user.oc1..bob"].unknown
    fails = {r.resource if r.check_id == "OCI-IAM-01" else r.message.rsplit(" | ", 1)[-1]
             for r in C.evaluate(snap).results
             if r.check_id in ("OCI-IAM-01", "OCI-IAM-02") and r.status == "FAIL"}
    assert fails == {ALICE, "svc-ci"}
    assert scan_user_prop(snap, ALICE) == weak[ALICE].reasons[0]


def scan_user_prop(snap, uid):
    return C.evaluate(snap).graph.node(uid)["props"].get("weak_sign_in")
