"""Azure path #8, its anonymous form (Phase 1): a blob container that serves reads to the
internet without a credential (engine/azure_public_data.py, engine/azure_graph.py).

  * AZ-STG-06 — a container anonymous requests from the internet can read (HIGH).
  * AZ-PATH-08 — the same, in a storage account tagged as holding classified data
    (CRITICAL), scored by the shared path engine as a direct public terminal.

What is pinned: the three gates (the account's anonymous-access setting, its firewall, the
container's access level) as a false-positive / false-negative catalogue; that containers
are read only where they decide something; that a container read that failed or never
happened is a WARN or NOT EVALUATED and reaches the coverage ledger, never a PASS; that the
classification comes from the account's tags alone; and that #8 neither depends on the VM
graph nor disturbs paths #1 and #7.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
from engine import azure_checks as Chk, azure_graph as G                 # noqa: E402
from engine import azure_inventory as I, azure_public_data as P          # noqa: E402
from engine import cnapp_exposure as X                                   # noqa: E402

OPEN_NET = {"networkAcls": {"defaultAction": "Allow"}}
CLASSIFIED = {"DataClassification": "Confidential"}


def _acct(name="pub", *, tags=None, kind="StorageV2", **props):
    return F.storage(name, tags=tags, kind=kind, **{**OPEN_NET, **props})


def _snap(storage, containers=None, **source):
    """The storage listing plus the containers ``containers`` scripts per account name;
    ``containers=None`` means no container source at all."""
    snap = I.collect(F.FakeResourceGraph({"storage": storage}), F.SCOPE)
    fake = None
    if containers is not None:
        fake = F.FakeBlobContainers(containers, **source)
        P.collect_blob_containers(fake, snap)
    return snap, fake


def _rec(row):
    return I.normalize(I.Snapshot(scope_uid=F.SCOPE, rows={"storage": [row]}))["storage"][0]


def _rows(snap, check):
    return [r for r in G.analyze(snap).rows if r[1] == check]


# ── the gates, as a false-positive / false-negative catalogue ────────────────
def _case(case_id, kind, title, account, container, reachable, blocking=None):
    return X.ExposureCase(case_id, kind, title,
                          tuple(P.account_gates(_rec(account)) + [P.container_gate(container)]),
                          reachable, blocking_gate=blocking)


CATALOGUE = [
    _case("AZ8-FN-01", "false_negative", "an unset allowBlobPublicAccess permits anonymous "
          "access (documented)", _acct(), {"publicAccess": "Container"}, True),
    _case("AZ8-FN-02", "false_negative", "Blob level on an account that allows it",
          _acct(allowBlobPublicAccess=True), {"publicAccess": "Blob"}, True),
    _case("AZ8-FN-03", "false_negative", "the level is matched case-insensitively",
          _acct(allowBlobPublicAccess=True), {"publicAccess": "container"}, True),
    _case("AZ8-FN-04", "false_negative", "publicNetworkAccess Enabled with an Allow firewall",
          _acct(publicNetworkAccess="Enabled"), {"publicAccess": "Blob"}, True),
    _case("AZ8-FP-01", "false_positive", "the account disallows anonymous access, which "
          "overrides the container", _acct(allowBlobPublicAccess=False),
          {"publicAccess": "Container"}, False, "anonymous-access"),
    _case("AZ8-FP-02", "false_positive", "public network access is disabled",
          _acct(publicNetworkAccess="Disabled"), {"publicAccess": "Container"}, False,
          "network"),
    _case("AZ8-FP-03", "false_positive", "a Deny firewall admits only the networks it lists",
          _acct(networkAcls={"defaultAction": "Deny", "ipRules": [{"value": "203.0.113.7"}]}),
          {"publicAccess": "Container"}, False, "network"),
    _case("AZ8-FP-04", "false_positive", "a private container", _acct(),
          {"publicAccess": "None"}, False, "container"),
    _case("AZ8-FP-05", "false_positive", "an unset level is private (documented)", _acct(),
          {}, False, "container"),
    _case("AZ8-FP-06", "false_positive", "a FileStorage account has no blob service",
          _acct(kind="FileStorage"), {"publicAccess": "Container"}, False, "blob-service"),
    _case("AZ8-FP-07", "false_positive", "a network security perimeter is not modelled, so "
          "it is never called exposed", _acct(publicNetworkAccess="SecuredByPerimeter"),
          {"publicAccess": "Container"}, False),
    _case("AZ8-FP-08", "false_positive", "an unreported firewall is never called exposed",
          F.storage("pub"), {"publicAccess": "Container"}, False),
    _case("AZ8-FP-09", "false_positive", "an undocumented level is never called exposed",
          _acct(), {"publicAccess": "Anonymous"}, False),
    _case("AZ8-CT-01", "control", "a private container behind a disabled network is "
          "blocked by the first closed gate", _acct(publicNetworkAccess="Disabled"),
          {"publicAccess": "None"}, False, "network"),
]


@pytest.mark.parametrize("case", CATALOGUE, ids=[c.case_id for c in CATALOGUE])
def test_the_exposure_catalogue(case):
    assert case.check() is None


@pytest.mark.parametrize("account, container, unknown", [
    (_acct(publicNetworkAccess="SecuredByPerimeter"), {"publicAccess": "Blob"}, ("network",)),
    (F.storage("pub"), {"publicAccess": "Blob"}, ("network",)),
    (_acct(), {"publicAccess": "Anonymous"}, ("container",)),
])
def test_a_gate_this_check_cannot_decide_is_named_not_dropped(account, container, unknown):
    v = X.evaluate(P.account_gates(_rec(account)) + [P.container_gate(container)])
    assert not v.reachable and v.blocking_gate is None and v.undetermined == unknown


# ── the collection ───────────────────────────────────────────────────────────
def test_containers_are_read_only_where_they_decide_something():
    snap, fake = _snap([_acct("open"), _acct("off", allowBlobPublicAccess=False),
                        _acct("dark", publicNetworkAccess="Disabled"),
                        _acct("walled", networkAcls={"defaultAction": "Deny"}),
                        _acct("files", kind="FileStorage"),
                        _acct("nsp", publicNetworkAccess="SecuredByPerimeter")], {})
    assert sorted(c[2] for c in fake.calls) == ["nsp", "open"]
    assert all(c[:2] == (F.SUB, "rg-app") for c in fake.calls)
    assert snap.calls == 2 + len(I.QUERIES) + 1          # the two reads, the queries, subs


def test_an_estate_that_disallows_anonymous_access_costs_no_call():
    snap, fake = _snap([_acct("a", allowBlobPublicAccess=False)] * 3, {})
    assert fake.calls == [] and snap.blob_containers == []
    assert [r[0] for r in _rows(snap, "AZ-STG-06")] == ["PASS"]


@pytest.mark.parametrize("mode, says", [
    ("deny", "could not be read"), ("throttle", "throttled"),
    ("unavailable", "could not be listed"),
])
def test_a_failed_account_read_is_that_accounts_gap(mode, says):
    snap, _ = _snap([_acct("bad"), _acct("good")],
                    {"good": [F.container("good", "c", "None")]}, **{mode: {"bad"}})
    by = {e["account_id"].rsplit("/", 1)[-1]: e for e in snap.blob_containers}
    assert says in by["bad"]["gap"] and by["good"]["containers"]
    assert "1 of 2" in snap.gaps[P.READ]
    assert (snap.denied.get(P.READ) == P.CONTAINERS_ACTION) == (mode == "deny")


def test_more_accounts_than_the_cap_makes_the_read_a_gap_never_a_partial_answer(monkeypatch):
    monkeypatch.setattr(P, "MAX_ACCOUNT_READS", 2)
    snap, fake = _snap([_acct(f"a{i}") for i in range(3)], {})
    assert fake.calls == [] and "none was read" in snap.gaps[P.READ]
    (row,) = _rows(snap, "AZ-STG-06")
    assert row[0] == "INFO" and "none was read" in row[3]


def test_nothing_is_read_when_the_storage_listing_itself_had_a_gap():
    snap = I.collect(F.FakeResourceGraph({"storage": [_acct()]}, deny={"storage"}), F.SCOPE)
    fake = F.FakeBlobContainers({})
    P.collect_blob_containers(fake, snap)
    assert fake.calls == [] and P.READ not in snap.gaps


def test_the_containers_survive_a_snapshot_round_trip():
    snap, _ = _snap([_acct("pub", tags=CLASSIFIED)],
                    {"pub": [F.container("pub", "c", "Container")]})
    again = I.Snapshot.from_dict(snap.to_dict())
    assert again.blob_containers == snap.blob_containers
    assert G.analyze(again).rows == G.analyze(snap).rows


# ── AZ-STG-06 ────────────────────────────────────────────────────────────────
def test_a_public_container_fails_and_a_private_one_does_not():
    snap, _ = _snap([_acct("pub")], {"pub": [F.container("pub", "open", "Container"),
                                             F.container("pub", "blobs", "Blob"),
                                             F.container("pub", "shut", "None")]})
    rows = _rows(snap, "AZ-STG-06")
    assert sorted((r[0], r[2].rsplit("/", 1)[-1]) for r in rows) == [
        ("FAIL", "blobs"), ("FAIL", "open")]
    msg = {r[2].rsplit("/", 1)[-1]: r[3] for r in rows}
    assert "list the container and read every blob" in msg["open"]
    assert "read any blob whose name it knows" in msg["blobs"]


def test_no_public_container_is_a_pass_and_no_storage_is_info():
    snap, _ = _snap([_acct("pub")], {"pub": [F.container("pub", "c", "None")]})
    assert [r[0] for r in _rows(snap, "AZ-STG-06")] == ["PASS"]
    snap, _ = _snap([], {})
    assert [r[0] for r in _rows(snap, "AZ-STG-06")] == ["INFO"]


def test_an_undeterminable_container_is_a_warn_naming_it():
    snap, _ = _snap([_acct("nsp", publicNetworkAccess="SecuredByPerimeter")],
                    {"nsp": [F.container("nsp", "c", "Container"),
                             F.container("nsp", "p", "None")]})
    (warn,) = _rows(snap, "AZ-STG-06")
    assert warn[0] == "WARN" and warn[2].endswith("/containers/c")
    assert "container c in storage account nsp" in warn[3] and "SecuredByPerimeter" in warn[3]


def test_containers_never_read_are_not_evaluated_never_clean():
    snap, _ = _snap([_acct("pub")])                     # no container source
    for check in ("AZ-STG-06", "AZ-PATH-08"):
        (row,) = _rows(snap, check)
        assert row[0] == "INFO" and "NOT EVALUATED" in row[3] and "not read" in row[3]
    scan = Chk.evaluate(snap)
    assert "AZ-STG-06" in scan._coverage.not_evaluated and not scan._coverage.complete


def test_a_partly_refused_read_keeps_what_was_read_and_names_what_was_not():
    snap, _ = _snap([_acct("bad"), _acct("pub")],
                    {"pub": [F.container("pub", "c", "Container")]}, deny={"bad"})
    by = {r[0]: r for r in _rows(snap, "AZ-STG-06")}
    assert set(by) == {"FAIL", "WARN"} and by["WARN"][2].endswith("/bad")
    scan = Chk.evaluate(snap)
    nev = scan._coverage.not_evaluated["AZ-STG-06"]
    assert "AccessDenied for the containers of 1 of 2 storage account(s)" in nev
    assert P.CONTAINERS_ACTION in scan._coverage.missing_actions
    assert P.READ in scan._coverage.not_enumerable and not scan._coverage.complete


def test_every_container_refused_is_not_evaluated_with_the_denial_in_the_ledger():
    snap, _ = _snap([_acct("a"), _acct("b")], {}, deny_all=True)
    (row,) = _rows(snap, "AZ-STG-06")
    assert row[0] == "INFO" and "NOT EVALUATED" in row[3]
    scan = Chk.evaluate(snap)
    assert scan._coverage.not_evaluated["AZ-STG-06"] == \
        f"AccessDenied — missing {P.CONTAINERS_ACTION}"


def test_a_gap_in_the_storage_listing_is_not_evaluated():
    snap = I.collect(F.FakeResourceGraph({"storage": [_acct()]}, deny={"storage"}), F.SCOPE)
    for check in ("AZ-STG-06", "AZ-PATH-08"):
        assert [r[0] for r in _rows(snap, check)] == ["INFO"]
    a = G.analyze(snap)
    assert a.denied["AZ-PATH-08"] == "Microsoft.ResourceGraph/resources/read"


# ── AZ-PATH-08: a public container on classified data ────────────────────────
@pytest.mark.parametrize("tags", [
    {"DataClassification": "Confidential"}, {"data-classification": "restricted"},
    {"Sensitivity": "PII"}, {"pii": "true"}, {"Compliance": "HIPAA"},
])
def test_a_public_container_in_a_classified_account_is_the_path(tags):
    snap, _ = _snap([_acct("pub", tags=tags)], {"pub": [F.container("pub", "c", "Blob")]})
    (fail,) = _rows(snap, "AZ-PATH-08")
    assert fail[0] == "FAIL" and fail[2].endswith("/containers/c")
    (k, v), = tags.items()
    assert f"tagged {k}={v}" in fail[3]


@pytest.mark.parametrize("tags", [
    {}, {"environment": "prod"}, {"Classification": "public"},
    {"DataClassification": "high-availability"},
])
def test_a_public_container_in_an_unclassified_account_is_not_the_path(tags):
    snap, _ = _snap([_acct("pub", tags=tags)], {"pub": [F.container("pub", "c", "Blob")]})
    (row,) = _rows(snap, "AZ-PATH-08")
    assert row[0] == "PASS" and "1 container(s) serve anonymous reads (see AZ-STG-06)" in row[3]
    assert [r[0] for r in _rows(snap, "AZ-STG-06")] == ["FAIL"]


def test_a_classified_account_whose_containers_were_refused_is_a_warn():
    """Only the classified account's read is refused: #8 WARNs on it alone, while an
    unclassified account's refusal is AZ-STG-06's WARN and not #8's."""
    snap, _ = _snap([_acct("secret", tags=CLASSIFIED), _acct("plain"), _acct("ok")],
                    {"ok": [F.container("ok", "c", "None")]}, deny={"secret", "plain"})
    rows = _rows(snap, "AZ-PATH-08")
    assert [(r[0], r[2].rsplit("/", 1)[-1]) for r in rows] == [("WARN", "secret")]
    assert sorted(r[2].rsplit("/", 1)[-1] for r in _rows(snap, "AZ-STG-06")) == \
        ["plain", "secret"]


def test_no_account_read_at_all_is_not_evaluated_even_when_each_has_an_entry():
    snap, _ = _snap([_acct("a"), _acct("b")], {}, throttle={"a", "b"})
    for check in ("AZ-STG-06", "AZ-PATH-08"):
        (row,) = _rows(snap, check)
        assert row[0] == "INFO" and "2 of 2" in row[3]


def test_the_path_is_scored_by_the_engine_as_a_direct_public_terminal():
    snap, _ = _snap([_acct("pub", tags=CLASSIFIED)],
                    {"pub": [F.container("pub", "c", "Container")]})
    a = G.analyze(snap)
    (p,) = [p for p in a.paths if p.terminal_kind == "data"]
    assert p.direct_public_crown and not p.conditioned and p.severity == "CRITICAL"
    assert p.nodes[0] == "internet" and p.terminal.endswith("/containers/c")
    node = a.graph.node(p.terminal)
    assert node["kind"] == "AzureBlobContainer" and node["props"]["crown_jewel"] is True
    assert node["props"]["classified_by"] == "DataClassification=Confidential"
    assert a.chokes == [], "nothing between the internet and the container can be cut"


def test_an_unclassified_public_container_is_drawn_but_is_not_a_scored_path():
    snap, _ = _snap([_acct("pub")], {"pub": [F.container("pub", "c", "Container")]})
    a = G.analyze(snap)
    assert not [p for p in a.paths if p.terminal_kind == "data"]
    (n,) = a.graph.nodes("AzureBlobContainer")
    assert not n["props"].get("crown_jewel")
    assert any(e["dst"] == n["id"] for e in a.graph.edges("EXPOSED_TO"))


def test_more_classified_containers_than_the_engine_ranks_are_all_reported(monkeypatch):
    from engine import cnapp_correlate
    monkeypatch.setattr(cnapp_correlate, "TOP_N", 3)
    names = [f"c{i}" for i in range(5)]
    snap, _ = _snap([_acct("pub", tags=CLASSIFIED)],
                    {"pub": [F.container("pub", n, "Blob") for n in names]})
    assert len(G.analyze(snap).paths) == 3, "the engine keeps its top N"
    assert len([r for r in _rows(snap, "AZ-PATH-08") if r[0] == "FAIL"]) == 5


# ── independence from the VM graph, and no effect on it ──────────────────────
def _with_vms(storage, containers, **rg):
    e = F.exposed_estate()
    e["storage"] = storage
    snap = I.collect(F.FakeResourceGraph(e, **rg), F.SCOPE)
    P.collect_blob_containers(F.FakeBlobContainers(containers), snap)
    return snap


def test_path_8_survives_a_gap_in_the_vm_graph():
    snap = _with_vms([_acct("pub", tags=CLASSIFIED)],
                     {"pub": [F.container("pub", "c", "Blob")]}, deny={"role_assignments"})
    a = G.analyze(snap)
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-01"] == ["INFO"]
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-08"] == ["FAIL"]
    assert [p.terminal_kind for p in a.paths] == ["data"]


def test_paths_1_and_7_are_unchanged_by_a_public_container():
    """A differential: the exposed estate's admin rows, paths and choke points with and
    without a classified public container beside them."""
    plain = G.analyze(_with_vms([], {}))
    mixed = G.analyze(_with_vms([_acct("pub", tags=CLASSIFIED)],
                                {"pub": [F.container("pub", "c", "Blob")]}))
    admin = lambda a: [r for r in a.rows if r[1] in ("AZ-PATH-01", "AZ-PATH-07")]  # noqa
    assert admin(mixed) == admin(plain) and admin(plain)
    assert [p for p in mixed.paths if p.terminal_kind == "admin"] == plain.paths
    assert [c.node_id for c in mixed.chokes] == [c.node_id for c in plain.chokes]
    assert len(mixed.paths) == len(plain.paths) + 1


# ── the scan and the hub ─────────────────────────────────────────────────────
def test_the_scan_carries_the_path_to_the_hub():
    from hub.cnapp_service import serialize_scanner
    from engine import azure_arm
    snap, _ = _snap([_acct("pub", tags=CLASSIFIED)],
                    {"pub": [F.container("pub", "c", "Container")]})
    azure_arm.collect(F.FakeArm(), snap)          # the Resource Manager reads, all empty
    out = serialize_scanner(Chk.evaluate(snap))
    (p,) = out["attack_paths"]
    assert p["terminal_kind"] == "data" and p["direct_public_crown"] is True
    cat = {e["check_id"]: e for e in out["finding_catalog"]}
    assert cat["AZ-PATH-08"]["severity"] == "CRITICAL" and cat["AZ-STG-06"]["severity"] == "HIGH"
    assert cat["AZ-PATH-08"]["remediation_cmd"].startswith("az storage account update")
    assert out["coverage"]["complete"] is True


def test_the_declarations_name_the_container_read():
    for check in ("AZ-STG-06", "AZ-PATH-08"):
        d = P.DEFS.get(check) or G.DEFS[check]
        assert P.CONTAINERS_ACTION in {p.action for p in d.permissions}
