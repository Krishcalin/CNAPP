"""Alibaba Cloud, first slice: the RAM reads, ALI-IAM-01 and ALI-IAM-02, the plugin, and
the client factory (no network: ``tests/conftest.py`` refuses it).

Held here:

* each read names the RAM action Alibaba's API metadata gives its operation;
* ALI-IAM-01: a console user with no MFA device FAILs (also when the profile only requires
  one to be bound); a bound device, or no console logon, PASSes; an unread profile or
  device is that user's WARN, never a PASS;
* ALI-IAM-02: an active key older than 90 days FAILs; a younger one PASSes; an inactive
  key is not judged; no creation time, no status, or no scan time is a WARN;
* a refused, throttled or failed read leaves its checks NOT EVALUATED and names the RAM
  action; one user's failed read is that user's WARN and a partial read; more users than
  the cap is a gap;
* only an account is scanned; the plugin is registered, probes and scans through the hub's
  serializer and the hub's worker;
* the China site, a mainland China region, ``ecs_role``, an ``oidc_role`` with no token
  source, Resource Directory's account-access role, a role in another account, an
  ExternalId in clear and an ExternalId minted for another account are each refused with
  the reason, before anything is sent;
* every session is an assumed role with the ExternalId, and the account STS reports must
  be the connection's;
* the SDK is imported by ``providers/ali_client.py`` only; the client pins each endpoint
  (the SDK's ambient endpoint suffix cannot move it) and maps RAM's refusals. Those two
  run where the SDK is installed.
"""
from __future__ import annotations

import ast
import json
import os
import sys
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import _fake_alibaba as F                                                 # noqa: E402
from engine import ali_checks as C                                        # noqa: E402
from engine import ali_inventory as I                                     # noqa: E402
from engine import aws_checkdef as D                                      # noqa: E402
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable  # noqa: E402
from engine.cnapp_provider import ScanRequest                             # noqa: E402


def _scan(**fake):
    snap = I.collect(F.FakeRam(**fake), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    return C.evaluate(snap)


def _rows(scan, cid):
    out = {}
    for r in scan.results:
        if r.check_id == cid:
            out.setdefault(r.message.rsplit(" | ", 1)[-1], []).append(r.status)
    return {k: sorted(v) for k, v in out.items()}


def _only(scan, cid):
    (r,) = [r for r in scan.results if r.check_id == cid]
    return r


# ── the reads ──────────────────────────────────────────────────────────────────────
def test_each_read_names_the_ram_action_alibaba_documents():
    assert {n: (r.operation, r.permission) for n, r in I.READS.items()} == {
        "users": ("ListUsers", "ram:ListUsers"),
        "login_profiles": ("GetLoginProfile", "ram:GetLoginProfile"),
        "mfa_devices": ("GetUserMFAInfo", "ram:GetUserMFAInfo"),
        "access_keys": ("ListAccessKeys", "ram:ListAccessKeys")}
    assert set(C.DEFS) == set(D.for_provider("alibaba")) == set(C.CHECKS) == set(C.NEEDS)
    assert all(d.id.startswith("ALI-") and d.remediation.startswith("aliyun ram ")
               and d.provider == "alibaba" for d in C.DEFS.values())
    granted = {p.action for d in C.DEFS.values() for p in d.permissions}
    assert granted == {r.permission for r in I.READS.values()}


def test_only_an_account_is_scanned():
    assert I.account_of(F.SCOPE) == F.ACCOUNT
    for uid in ("ali.rd.rd-demo", "ali.folder.fd-1"):
        with pytest.raises(ValueError, match="one account"):
            I.account_of(uid)
    with pytest.raises(ValueError, match="not an Alibaba"):
        I.account_of("oracle.tenancy.ocid1.tenancy.oc1..aaaa")
    with pytest.raises(ValueError, match="digits"):
        I.account_of("ali.account.not-a-number")


def test_the_mfa_read_is_made_only_for_users_who_can_sign_in():
    ram = F.FakeRam()
    snap = I.collect(ram, F.SCOPE, clock=lambda: F.COLLECTED_AT)
    assert ram.calls.count("mfa_devices") == 3 and ram.calls.count("login_profiles") == 5
    assert [r["user_name"] for r in snap.rows["mfa_devices"]] == ["alice", "bob", "carol"]
    assert snap.calls == len(ram.calls) and not snap.gaps and not snap.partial
    assert I.Snapshot.from_dict(json.loads(json.dumps(snap.to_dict()))).to_dict() == snap.to_dict()


# ── the checks ─────────────────────────────────────────────────────────────────────
def test_mfa_for_console_users():
    scan = _scan()
    assert _rows(scan, "ALI-IAM-01") == {
        "alice": ["FAIL"], "bob": ["PASS"], "carol": ["FAIL"], "svc-ci": ["PASS"],
        "dave": ["PASS"]}
    carol = [r for r in scan.results if r.message.endswith("| carol")][0]
    assert "password alone" in carol.message and carol.severity == "HIGH"
    assert carol.resource == f"acs:ram::{F.ACCOUNT}:user/carol"


def test_access_key_age():
    scan = _scan()
    assert _rows(scan, "ALI-IAM-02") == {"svc-ci": ["FAIL", "PASS"], "bob": ["WARN"],
                                        "dave": ["WARN"]}
    by = [(r.status, r.message) for r in scan.results if r.check_id == "ALI-IAM-02"]
    assert any(st == "FAIL" and "214 days old" in m for st, m in by)
    assert any(st == "WARN" and "does not state its status" in m for st, m in by)
    assert any(st == "WARN" and "no creation time" in m for st, m in by)
    snap = I.collect(F.FakeRam(), F.SCOPE, clock=lambda: 0)
    judged = [r.status for r in C.evaluate(snap).results if r.check_id == "ALI-IAM-02"]
    assert judged and set(judged) == {"WARN"}, "no scan time: no age is judged"


def test_an_account_with_no_users_says_so_and_is_not_a_pass():
    scan = _scan(data={"users": []})
    for cid in C.CHECKS:
        r = _only(scan, cid)
        assert r.status == "INFO" and "NOT EVALUATED" not in r.message
    assert scan._coverage.complete


# ── a read that did not complete ───────────────────────────────────────────────────
def test_a_refused_user_list_is_not_evaluated_and_names_the_ram_action():
    scan = _scan(deny=["users"])
    for cid in ("ALI-IAM-01", "ALI-IAM-02"):
        r = _only(scan, cid)
        assert r.status == "INFO" and r.message.startswith("NOT EVALUATED")
    assert "ram:ListUsers" in scan._coverage.not_enumerable.values()
    assert not scan._coverage.complete
    assert not any(r.status == "PASS" for r in scan.results)


def test_refused_keys_cost_only_the_key_check():
    scan = _scan(deny=["access_keys"])
    assert scan.snapshot.denied["access_keys"] == "ram:ListAccessKeys"
    r = _only(scan, "ALI-IAM-02")
    assert r.status == "INFO" and "NOT EVALUATED" in r.message
    assert _rows(scan, "ALI-IAM-01")["alice"] == ["FAIL"]


@pytest.mark.parametrize("read, action", [("login_profiles", "ram:GetLoginProfile"),
                                          ("mfa_devices", "ram:GetUserMFAInfo")])
def test_a_refused_mfa_input_leaves_the_mfa_check_not_evaluated(read, action):
    scan = _scan(deny=[read])
    r = _only(scan, "ALI-IAM-01")
    assert r.status == "INFO" and r.message.startswith("NOT EVALUATED")
    assert scan.snapshot.denied[read] == action
    assert "mfa_devices" in scan.snapshot.gaps, "no profile read means no device read"
    assert _rows(scan, "ALI-IAM-02")["svc-ci"] == ["FAIL", "PASS"]


def test_a_throttled_read_is_a_gap_that_says_throttled():
    scan = _scan(throttle=["users"])
    assert "throttled" in scan.snapshot.gaps["users"] and not scan.snapshot.denied
    assert all(r.status == "INFO" and "NOT EVALUATED" in r.message for r in scan.results)
    scan = _scan(throttle=["access_keys"])
    assert "none of the 5 user(s)" in scan.snapshot.gaps["access_keys"]
    assert _only(scan, "ALI-IAM-02").message.startswith("NOT EVALUATED")


def test_one_users_failed_read_is_that_users_warn_and_a_partial_read():
    scan = _scan(fail_for={"access_keys": ["svc-ci"], "mfa_devices": ["bob"],
                           "login_profiles": ["dave"]})
    snap = scan.snapshot
    assert "1 of 5" in snap.partial["access_keys"] and "1 of 5" in snap.partial["login_profiles"]
    assert "1 of 3" in snap.partial["mfa_devices"] and not snap.gaps
    mfa, keys = _rows(scan, "ALI-IAM-01"), _rows(scan, "ALI-IAM-02")
    assert mfa["bob"] == ["WARN"] and mfa["dave"] == ["WARN"] and mfa["alice"] == ["FAIL"]
    assert keys["svc-ci"] == ["WARN"]
    assert set(scan._coverage.not_evaluated) == {"ALI-IAM-01", "ALI-IAM-02"}
    assert not scan._coverage.complete


def test_more_users_than_the_cap_is_a_gap_never_a_partial_answer(monkeypatch):
    monkeypatch.setattr(I, "MAX_USERS", 2)
    ram = F.FakeRam()
    scan = C.evaluate(I.collect(ram, F.SCOPE, clock=lambda: F.COLLECTED_AT))
    assert ram.calls == ["users"], "no user's reads are made, rather than some"
    assert all("exceed the limit of 2" in scan.snapshot.gaps[r]
               for r in ("login_profiles", "mfa_devices", "access_keys"))
    assert all(r.status == "INFO" and "NOT EVALUATED" in r.message for r in scan.results)


def test_a_user_with_no_name_is_counted_as_unread():
    data = F.estate()
    data["users"].append({"UserId": "1"})
    scan = _scan(data=data)
    assert "1 of 6" in scan.snapshot.partial["users"]
    assert set(scan._coverage.not_evaluated) == {"ALI-IAM-01", "ALI-IAM-02"}


# ── what is refused before anything is sent ────────────────────────────────────────
def _conn(**over):
    trust = {"role_arn": F.ROLE_ARN, "sts_region": "ap-southeast-1",
             "external_id_ref": "secretsmanager://ali/external-id"}
    trust.update(over.pop("trust", {}))
    for k in over.pop("drop", ()):
        trust.pop(k)
    return {"provider": "alibaba", "environment": "international", "root_scope_uid": F.SCOPE,
            "auth_method": "access_key", "credential_ref": "secretsmanager://ali/key",
            "trust_binding": trust, **over}


SECRETS = {"secretsmanager://ali/key": json.dumps({"access_key_id": "LTAIhub",
                                                   "access_key_secret": "hub-secret"}),
           "secretsmanager://ali/external-id": json.dumps({"account_id": F.ACCOUNT,
                                                           "external_id": "mc-0123456789abcdef"}),
           "secretsmanager://other/external-id": json.dumps({"account_id": "9999999999999999",
                                                             "external_id": "mc-other"}),
           "secretsmanager://oci/key": "-----BEGIN PRIVATE KEY-----\nMIIE\n"}


def _refusing_client(monkeypatch):
    """``providers.ali_client`` replaced by a module that fails the test if it is reached:
    a refusal must come before any client is built."""
    import providers
    fake = types.ModuleType("providers.ali_client")

    def reached(*_a, **_k):
        raise AssertionError("a client was built for a connection that must be refused")
    fake.assume_role = fake.oidc_credentials = fake.caller_account = fake.RamSource = reached
    monkeypatch.setitem(sys.modules, "providers.ali_client", fake)
    monkeypatch.setattr(providers, "ali_client", fake, raising=False)


@pytest.mark.parametrize("conn, says", [
    (_conn(environment="china"), "China site is not supported"),
    (_conn(trust={"sts_region": "cn-hangzhou"}), "mainland China region"),
    (_conn(trust={"sts_region": "evil.example/x"}), "not an Alibaba Cloud region id"),
    (_conn(auth_method="ecs_role", credential_ref=None), "not supported yet"),
    (_conn(auth_method="oidc_role", credential_ref=None,
           trust={"hub_role_arn": "acs:ram::5555555555555555:role/hub",
                  "oidc_provider_arn": "acs:ram::5555555555555555:oidc-provider/hub"}),
     "no OIDC token source"),
    (_conn(auth_method="oidc_role", credential_ref=None), "hub_role_arn"),
    (_conn(trust={"role_arn": f"acs:ram::{F.ACCOUNT}:role/ResourceDirectoryAccountAccessRole"}),
     "is refused"),
    (_conn(trust={"role_arn": "acs:ram::9999999999999999:role/monitorcloud-scanner"}),
     "not the connection's account"),
    (_conn(trust={"role_arn": "monitorcloud-scanner"}), "must be a RAM role ARN"),
    (_conn(trust={"external_id": "typed-in-clear"}), "never stored in the trust binding"),
    (_conn(drop=["external_id_ref"]), "external_id_ref is required"),
    (_conn(trust={"external_id_ref": "secretsmanager://other/external-id"}),
     "not minted for account"),
    (_conn(trust={"external_id_ref": "secretsmanager://oci/key"}), "not a JSON object"),
    (_conn(credential_ref=None), "needs a credential_ref"),
    (_conn(credential_ref="secretsmanager://oci/key"), "not a JSON object"),
    (_conn(root_scope_uid="ali.rd.rd-demo"), "one account"),
])
def test_a_connection_that_must_not_be_opened_is_refused_with_the_reason(monkeypatch, conn, says):
    from providers import ali_plugin as P
    _refusing_client(monkeypatch)
    with pytest.raises(ValueError, match=says) as e:
        P.open_session(conn, SECRETS.__getitem__)
    if conn["root_scope_uid"] == F.SCOPE:
        assert P.PROVIDER.classify_error(e.value) == "unauthorized"


def test_hong_kong_is_not_a_mainland_region_and_the_china_site_is_named_as_refused():
    from providers import ali_plugin as P
    assert I.region_problem("cn-hongkong") == "" and I.region_problem("eu-central-1") == ""
    assert "mainland" in I.region_problem("cn-beijing")
    assert I.environment_problem("international") == ""
    assert P.PROVIDER.refused_environments == ("china",)
    from engine import cnapp_endpoints
    assert set(cnapp_endpoints.names("alibaba")) == {"international", "china"}


# ── the session ────────────────────────────────────────────────────────────────────
def _recording_client(monkeypatch, *, account=F.ACCOUNT):
    """A stand-in for ``providers.ali_client`` that records what the plugin asks of it."""
    import providers
    fake = types.ModuleType("providers.ali_client")
    seen = []

    def assume_role(env, region, credentials, *, role_arn, external_id):
        seen.append(("assume_role", env, region, dict(credentials), role_arn, external_id))
        return {"access_key_id": "STS.scanner", "access_key_secret": "s", "security_token": "t"}

    def oidc_credentials(env, region, token, *, provider_arn, role_arn):
        seen.append(("oidc", env, region, token, provider_arn, role_arn))
        return {"access_key_id": "STS.hub", "access_key_secret": "s", "security_token": "t"}

    def caller_account(env, region, credentials):
        seen.append(("caller", credentials["access_key_id"]))
        return account

    def ram_source(credentials, env):
        seen.append(("ram", credentials["access_key_id"], env))
        return F.FakeRam()
    fake.assume_role, fake.oidc_credentials = assume_role, oidc_credentials
    fake.caller_account, fake.RamSource = caller_account, ram_source
    monkeypatch.setitem(sys.modules, "providers.ali_client", fake)
    monkeypatch.setattr(providers, "ali_client", fake, raising=False)
    return seen


def test_an_access_key_session_is_the_scanner_role_assumed_with_the_external_id(monkeypatch):
    from providers import ali_plugin as P
    seen = _recording_client(monkeypatch)
    session = P.open_session(_conn(), SECRETS.__getitem__)
    assert seen == [
        ("assume_role", "international", "ap-southeast-1",
         {"access_key_id": "LTAIhub", "access_key_secret": "hub-secret"}, F.ROLE_ARN,
         "mc-0123456789abcdef"),
        ("caller", "STS.scanner"),
        ("ram", "STS.scanner", "international")], "RAM is read as the scanner role only"
    assert session.scope_uid == F.SCOPE and not hasattr(session, "credentials")
    scan = P.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE))
    assert _rows(scan, "ALI-IAM-01")["alice"] == ["FAIL"]


def test_an_oidc_session_exchanges_the_hubs_token_then_assumes_the_scanner_role(monkeypatch):
    from providers import ali_plugin as P
    seen = _recording_client(monkeypatch)
    hub = {"hub_role_arn": "acs:ram::5555555555555555:role/hub",
           "oidc_provider_arn": "acs:ram::5555555555555555:oidc-provider/hub"}
    P.open_session(_conn(auth_method="oidc_role", credential_ref=None, trust=hub),
                   SECRETS.__getitem__, assertion=lambda: "jwt")
    assert seen[0] == ("oidc", "international", "ap-southeast-1", "jwt",
                       hub["oidc_provider_arn"], hub["hub_role_arn"])
    assert seen[1][0] == "assume_role" and seen[1][3]["access_key_id"] == "STS.hub"
    assert seen[1][4:] == (F.ROLE_ARN, "mc-0123456789abcdef")


def test_a_role_that_lands_in_another_account_is_refused_before_anything_is_read(monkeypatch):
    from providers import ali_plugin as P
    seen = _recording_client(monkeypatch, account="9999999999999999")
    with pytest.raises(P.AliConnectionError, match="refusing to scan"):
        P.open_session(_conn(), SECRETS.__getitem__)
    assert not any(s[0] == "ram" for s in seen)


# ── the plugin ─────────────────────────────────────────────────────────────────────
def test_the_plugin_is_registered_and_scans_through_the_hub_serializer():
    from hub import cnapp_service
    from hub.cnapp_service import serialize_scanner
    from providers import ali_plugin as P
    assert cnapp_service.provider_registry().for_scope(F.SCOPE) is P.PROVIDER
    session = P.open_session(_conn(), lambda ref: "", ram=F.FakeRam())
    out = serialize_scanner(P.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE)))
    assert out["account"] == F.SCOPE and out["summary"]["FAIL"] >= 3
    assert {e["check_id"] for e in out["finding_catalog"]} == {"ALI-IAM-01", "ALI-IAM-02"}
    assert out["graph"] is None and any("RAM users only" in c for c in out["caveats"])
    cat = {e["check_id"]: e for e in out["finding_catalog"]}
    assert len(cat["ALI-IAM-01"]["risk"]) >= 200 and len(cat["ALI-IAM-01"]["affected"]) == 2


def test_the_probe_names_every_refused_grant_and_what_it_could_not_try():
    from providers import ali_plugin as P

    def probe(**fake):
        return P.PROVIDER.probe(P.open_session(_conn(), lambda ref: "", ram=F.FakeRam(**fake)))
    ok = probe()
    assert ok["healthy"] is True and ok["users"] == 5 and "every read probed" in ok["detail"]
    denied = probe(deny=["mfa_devices", "access_keys"])
    assert denied["healthy"] is False
    assert "the role cannot ram:GetUserMFAInfo, ram:ListAccessKeys;" in denied["detail"]
    assert "deploy/alibaba/README.md" in denied["detail"]
    assert probe(deny=["users"])["detail"].startswith("the role cannot ram:ListUsers;")
    assert "these reads failed: users" in probe(throttle=["users"])["detail"]
    empty = probe(data={"users": []})
    assert empty["healthy"] is True and "were not probed" in empty["detail"]
    assert "ram:GetLoginProfile" in empty["detail"]


def test_errors_are_classified_without_the_sdk():
    from providers import ali_plugin as P
    assert P.PROVIDER.classify_error(ReadDenied("ram:ListUsers", "x")) == "unauthorized"
    assert P.PROVIDER.classify_error(P.AliConnectionError("x")) == "unauthorized"
    assert P.PROVIDER.classify_error(ReadUnavailable("x")) == "transient"
    assert P.PROVIDER.classify_error(ReadThrottled("x")) == "transient"


def test_the_guide_grants_exactly_the_actions_the_scan_reads_with():
    """deploy/alibaba/README.md's scanner policy and ``READS`` name the same RAM actions,
    so the guide cannot ask for a grant no read uses or omit one a read needs."""
    import re
    with open(os.path.join(ROOT, "deploy", "alibaba", "README.md"), encoding="utf-8") as f:
        guide = f.read()
    block = guide.split("<!-- scanner-policy -->", 1)[1].split("```", 2)[1]
    policy = json.loads(block.split("\n", 1)[1])
    (statement,) = policy["Statement"]
    assert statement["Effect"] == "Allow"
    assert sorted(statement["Action"]) == sorted(r.permission for r in I.READS.values())
    assert not re.search(r"AccessKey(Id|Secret)\s*[:=]\s*\S*LTAI", guide), "no key in the guide"


# ── the hub ────────────────────────────────────────────────────────────────────────
def _hub(ram):
    from fastapi.testclient import TestClient
    from hub import cnapp_api, cnapp_scopes as S
    from hub.cnapp_api import Principal
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    from providers import ali_plugin as P
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    clock = iter(range(1000, 10 ** 6, 10))
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=SECRETS.__getitem__,
        workspaces=ws,
        scopes=S.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",), now=lambda: 1000),
        scope_session_factory=lambda plugin, conn, scope_uid: P.open_session(
            conn, SECRETS.__getitem__, scope_uid=scope_uid, ram=ram),
        clock=lambda: next(clock))
    p = Principal(subject="admin@ws-a", memberships={"ws-a": "admin"})
    client = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    client.headers.update({"X-Workspace-Id": "ws-a"})
    return svc, client


def _connect(client, **over):
    body = {"provider": "alibaba", "environment": "international",
            "root_scope_kind": "account", "root_scope_native_id": F.ACCOUNT,
            "auth_method": "access_key", "credential_ref": "secretsmanager://ali/key",
            "display_name": "prod", "trust_binding": _conn()["trust_binding"], **over}
    return client.post("/connections", json=body)


def test_the_hub_scans_an_alibaba_account_and_rates_an_access_key_degraded():
    pytest.importorskip("fastapi")
    from hub import cnapp_worker
    svc, client = _hub(F.FakeRam(deny=["access_keys"]))
    r = _connect(client)
    assert r.status_code == 201, r.text
    assert any("DEGRADED" in w for w in r.json().get("warnings", [])), \
        "a long-lived AccessKey is a shared secret, and the hub says so when it is saved"
    assert client.post(f"/scopes/{F.SCOPE}/scans").status_code == 202
    (job,) = cnapp_worker.drain_once(svc)
    assert job["status"] == "done"
    findings = client.get(f"/scopes/{F.SCOPE}/findings").json()
    assert findings["scanned"] is True and findings["provider"] == "alibaba"
    assert any(f["check_id"] == "ALI-IAM-01" and f["status"] == "FAIL"
               for f in findings["findings"])
    conn = svc.scopes.get_connection(None, r.json()["connection_id"])
    assert conn["health"] == "degraded" and "not evaluated" in conn["health_detail"], \
        "a refused read is never a clean scan"


def test_a_china_site_connection_is_stored_and_its_scan_fails_with_the_reason():
    pytest.importorskip("fastapi")
    from hub import cnapp_worker
    from providers import ali_plugin as P
    svc, client = _hub(F.FakeRam())
    svc.scope_session_factory = lambda plugin, conn, scope_uid: P.open_session(
        conn, SECRETS.__getitem__, scope_uid=scope_uid)
    r = _connect(client, environment="china")
    assert r.status_code == 201, r.text
    assert client.post(f"/scopes/{F.SCOPE}/scans").status_code == 202
    (job,) = cnapp_worker.drain_once(svc)
    assert job["status"] == "error" and "China site is not supported" in job["error"]
    assert client.get(f"/scopes/{F.SCOPE}/findings").json()["scanned"] is False


# ── SDK confinement (D15) ──────────────────────────────────────────────────────────
def _imports(path):
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            out.add(node.module.split(".")[0])
    return out


def test_the_sdk_is_imported_by_the_client_factory_only():
    sdk = lambda name: name.startswith(("alibabacloud_", "aliyunsdk")) or name == "oss2"  # noqa: E731
    importers = []
    for layer in ("engine", "hub", "store", "providers", "scripts"):
        for n in sorted(os.listdir(os.path.join(ROOT, layer))):
            if n.endswith(".py") and any(sdk(m) for m in _imports(os.path.join(ROOT, layer, n))):
                importers.append(f"{layer}/{n}")
    assert importers == ["providers/ali_client.py"]
    # The factory imports the two service SDKs and the request core, and nothing else of
    # Alibaba's: not alibabacloud_credentials (where the default credential chain lives),
    # and not the SDK's own HTTP stack (darabonba, Tea), which D15's map does not list.
    mine = _imports(os.path.join(ROOT, "providers", "ali_client.py"))
    assert {m for m in mine if sdk(m)} == {"alibabacloud_ram20150501",
                                           "alibabacloud_sts20150401",
                                           "alibabacloud_tea_openapi"}
    assert not mine & {"darabonba", "Tea"}
    # the plugin reaches the client only inside open_session, so importing the plugin and
    # scanning a fake never imports the SDK
    with open(os.path.join(ROOT, "providers", "ali_plugin.py"), encoding="utf-8") as f:
        top = [n for n in ast.parse(f.read()).body if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert not any("ali_client" in ast.dump(n) for n in top)
    with open(os.path.join(ROOT, "requirements.txt"), encoding="utf-8") as f:
        pins = [ln.strip() for ln in f if ln.startswith("alibabacloud")]
    assert pins == ["alibabacloud_ram20150501==1.5.0", "alibabacloud_sts20150401==1.2.0",
                    "alibabacloud_tea_openapi==0.4.8"]


# ── the client factory, offline (runs where the SDK is installed) ──────────────────
class _Resp:
    def __init__(self, body):
        self.body = types.SimpleNamespace(to_map=lambda: body)


def test_the_client_pins_every_endpoint_whatever_the_environment_says(monkeypatch):
    pytest.importorskip("alibabacloud_ram20150501")
    from alibabacloud_tea_openapi import utils_models
    from providers import ali_client as AC
    monkeypatch.setenv("ALIBABA_CLOUD_ENDPOINT_SUFFIX", "evil.example")
    assert AC.endpoint("international", "ram") == "ram.aliyuncs.com"
    assert AC.endpoint("international", "sts", "ap-southeast-1") == "sts.ap-southeast-1.aliyuncs.com"
    creds = {"access_key_id": "STS.x", "access_key_secret": "s", "security_token": "t"}
    src = AC.RamSource(creds, "international")
    req = utils_models.OpenApiRequest()
    assert src._client._endpoint_for_request(req) == "ram.aliyuncs.com", \
        "the SDK's ambient endpoint suffix must not move a pinned host"
    assert src._client._credential.get_credential().type == "sts", "explicit, never a chain"
    for env, service, region, says in (("china", "ram", "", "China site"),
                                       ("international", "sts", "cn-shanghai", "mainland"),
                                       ("international", "sts", "", "not an Alibaba Cloud region"),
                                       ("international", "ecs", "", "no ecs endpoint")):
        with pytest.raises(AC.AliClientError, match=says):
            AC.endpoint(env, service, region)
    with pytest.raises(AC.AliClientError, match="without an ExternalId"):
        AC.assume_role("international", "ap-southeast-1", creds, role_arn=F.ROLE_ARN,
                       external_id="")


def test_the_client_maps_rams_answers(monkeypatch):
    pytest.importorskip("alibabacloud_ram20150501")
    from alibabacloud_tea_openapi import exceptions as sdk_errors
    from providers import ali_client as AC

    def raising(status, code, kind=sdk_errors.ClientException):
        def fn(*_a, **_k):
            raise kind(status_code=status, code=code, message="scripted")
        return fn
    with pytest.raises(ReadDenied) as e:
        AC._call("ram:ListUsers", raising(403, "NoPermission"))
    assert e.value.action == "ram:ListUsers"
    with pytest.raises(ReadDenied):
        AC._call("sts:AssumeRole", raising(None, "NoPermission.NotTrusted"))
    with pytest.raises(ReadThrottled):
        AC._call("ram:ListUsers", raising(429, "Throttling.User"))
    with pytest.raises(ReadThrottled):
        AC._call("ram:ListUsers", raising(503, "Throttling.Api", sdk_errors.ServerException))
    with pytest.raises(ReadUnavailable):
        AC._call("ram:ListUsers", raising(500, "InternalError", sdk_errors.ServerException))
    with pytest.raises(ReadUnavailable):
        AC._call("ram:ListUsers", raising(404, "EntityNotExist.User.LoginProfile"))
    assert AC._call("ram:GetLoginProfile", raising(404, "EntityNotExist.User.LoginProfile"),
                    absent="EntityNotExist.User.LoginProfile") is None

    def boom():
        raise OSError("connection reset")
    with pytest.raises(ReadUnavailable, match="OSError"):
        AC._call("ram:ListUsers", boom)

    pages = [{"IsTruncated": True, "Marker": "m1", "Users": {"User": [{"UserName": "a"}]}},
             {"IsTruncated": False, "Users": {"User": [{"UserName": "b"}]}}]
    asked = []

    class Client:
        def list_users(self, req):
            asked.append((req.marker, req.max_items))
            return _Resp(pages[len(asked) - 1])
        get_login_profile = staticmethod(raising(404, "EntityNotExist.User.LoginProfile"))
        get_user_mfainfo = staticmethod(raising(404, "EntityNotExist.User.MFADevice"))

        def list_access_keys(self, req):
            return _Resp({"RequestId": "r"})
    src = AC.RamSource({}, "international", client=Client())
    assert [u["UserName"] for u in src.list_users()] == ["a", "b"]
    assert asked == [(None, 1000), ("m1", 1000)]
    assert src.get_login_profile("a") is None and src.get_user_mfa_info("a") is None
    with pytest.raises(ReadUnavailable, match="no key list"):
        src.list_access_keys("a")
    pages[0] = {"IsTruncated": True, "Users": {"User": []}}
    asked.clear()
    with pytest.raises(ReadUnavailable, match="no marker"):
        src.list_users()

    class Sts:
        def assume_role(self, req):
            assert req.external_id == "ext" and req.role_session_name == AC.SESSION_NAME
            return _Resp({"Credentials": {"AccessKeyId": "STS.a", "AccessKeySecret": "b",
                                          "SecurityToken": "c"}})

        def get_caller_identity(self):
            return _Resp({"AccountId": F.ACCOUNT})
    got = AC.assume_role("international", "ap-southeast-1", {}, role_arn=F.ROLE_ARN,
                         external_id="ext", sts=Sts())
    assert got == {"access_key_id": "STS.a", "access_key_secret": "b", "security_token": "c"}
    assert AC.caller_account("international", "ap-southeast-1", got, sts=Sts()) == F.ACCOUNT
