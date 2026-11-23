"""The SCM integration on the hub (AccuKnox parity P1.5 / P1.6), against a fake provider.

What it holds:
  * the hub TRIGGERS the customer's pipeline and reads no repository contents: every
    request it sends is recorded by ``tests/_fake_scm.FakeScm`` and checked;
  * a webhook proves itself with its connection's own secret before it is parsed, and a
    replayed body is a duplicate whatever delivery id it carries;
  * a connection, a binding, a run and a delivery belong to one workspace: another
    tenant gets a 404, and an event for a repository another tenant bound is "unbound";
  * the gate is ``aws_guardrail``'s: only a complete, delivered scan of the commit the
    webhook named can be a pass; a timeout, a failed dispatch and an incomplete run are
    exit 2 or a block, never ``success``;
  * no secret (App key, tokens, webhook secret) is stored, returned or left in an error.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import aws_guardrail as G                                   # noqa: E402
from engine import cnapp_scm as S                                       # noqa: E402
from hub import cnapp_api, cnapp_connectors as cc, cnapp_scm, cnapp_worker   # noqa: E402
from hub.cnapp_api import Principal                                     # noqa: E402
from hub.cnapp_registry import AccountRegistry                          # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService      # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                          # noqa: E402
from store import aws_state                                             # noqa: E402
from _fake_scm import FakeScm, app_key_pem                              # noqa: E402

pytest.importorskip("cryptography")

WS_A, WS_B = "ws-a", "ws-b"
ACCT_A, ACCT_A2, ACCT_B = "123456789012", "222233334444", "999988887777"
SHA = "a" * 40
SHA2 = "b" * 40
HOOK = "a-webhook-secret-of-some-length"
GL_TOKEN = "glpat-" + "A1b2C3d4E5f6G7h8I9j0"
GL_TRIGGER = "glptt-" + "0123456789abcdef0123"
BB_TOKEN = "ATCTT3x" + "FfGN0aaaaBBBBccccDDDD"


class Env:
    def __init__(self, fake=None):
        self.now = [1_000_000]
        self.fake = fake or FakeScm()
        self.secrets = {}
        reg = AccountRegistry.open(":memory:")
        self.be = reg._be
        ws = WorkspaceStore(self.be)
        for w in (WS_A, WS_B):
            ws.create_workspace(w, name=w, now_epoch=1)
        for acct, w in ((ACCT_A, WS_A), (ACCT_A2, WS_A), (ACCT_B, WS_B)):
            reg.upsert_account(acct, now_epoch=1, role_arn="r", external_id_ref="ssm://x")
            reg.set_onboarding_status(acct, "active", 1)
            reg.bind_account(acct, w, now_epoch=1)

        def writer(name, value):
            ref = f"secretsmanager://{name}"
            self.secrets[ref] = value
            return ref
        self.svc = PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
            secret_writer=writer, secret_reader=lambda ref: self.secrets[ref],
            connectors=cc.ConnectorStore(self.be), state=aws_state.StateStore(self.be),
            workspaces=ws, http_post=self.fake, hub_base="https://overwatch.example.internal",
            vuln_bundle={"records": [], "epss": {}, "kev": set(), "exploits": set()},
            clock=lambda: self.now[0])
        self.scm = self.svc.scm

    # ── set-up helpers ──
    def github(self, ws=WS_A, **kw):
        body = {"provider": "github", "name": "acme", "app_id": self.fake.app_id,
                "credential": app_key_pem(), "webhook_secret": HOOK, **kw}
        return self.scm.create_connection(ws, body, created_by="root")

    def gitlab(self, ws=WS_A, mode="token"):
        return self.scm.create_connection(ws, {
            "provider": "gitlab", "name": "gl", "credential": GL_TOKEN,
            "webhook_secret": HOOK, "webhook_mode": mode})

    def bitbucket(self, ws=WS_A):
        return self.scm.create_connection(ws, {
            "provider": "bitbucket", "name": "bb", "credential": BB_TOKEN,
            "webhook_secret": HOOK})

    def bind(self, conn, ws=WS_A, account=ACCT_A, config=None, **kw):
        body = {"connection_id": conn["connection_id"], "account_id": account,
                "config": config if config is not None else {}}
        if conn["provider"] == "github":
            body.update(repo=self.fake.repo, installation_id=self.fake.installation)
        elif conn["provider"] == "gitlab":
            body.update(repo=self.fake.gitlab_path, installation_id=self.fake.gitlab_project,
                        trigger_token=GL_TRIGGER)
        else:
            body.update(repo=self.fake.bb_repo, installation_id=self.fake.bb_uuid)
        body.update(kw)
        return self.scm.create_binding(ws, body)

    def stored_text(self) -> str:
        chunks = []
        for t in [dict(r)["name"] for r in self.be.query_all(
                "SELECT name FROM sqlite_master WHERE type='table'", ())]:
            for row in self.be.query_all(f"SELECT * FROM {t}", ()):      # noqa: S608
                chunks.append(json.dumps(dict(row), default=str))
        return "\n".join(chunks)

    def run(self):
        (r,) = self.scm.store.runs(None)
        return r

    def client(self, subject="root", role="admin", ws=WS_A):
        TestClient = pytest.importorskip("fastapi.testclient").TestClient
        p = Principal(subject=subject, memberships={ws: role})
        c = TestClient(cnapp_api.create_app(self.svc, current_principal=lambda: p),
                       raise_server_exceptions=False)
        c.headers.update({"X-Workspace-Id": ws})
        return c


# ── deliveries ──
def _sig(body: bytes, secret=HOOK) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def gh_pr(sha=SHA, number=7, head_repo="acme/app", base="main", action="opened",
          repo="acme/app", installation=42, updated_at=None, delivery="d-1", secret=HOOK):
    pr = {"number": number, "head": {"ref": "feature", "sha": sha,
                                     "repo": {"full_name": head_repo}},
          "base": {"ref": base, "repo": {"full_name": repo}}}
    if updated_at:
        pr["updated_at"] = updated_at
    body = json.dumps({"action": action, "number": number, "installation": {"id": installation},
                       "repository": {"full_name": repo}, "pull_request": pr}).encode()
    return {"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": delivery,
            "X-Hub-Signature-256": _sig(body, secret)}, body


def gl_mr(sha=SHA, iid=3):
    body = json.dumps({"object_kind": "merge_request",
                       "project": {"id": 5, "path_with_namespace": "grp/sub/app"},
                       "object_attributes": {"action": "open", "iid": iid,
                                             "source_branch": "feature", "target_branch": "main",
                                             "source_project_id": 5, "target_project_id": 5,
                                             "last_commit": {"id": sha}}}).encode()
    return {"X-Gitlab-Event": "Merge Request Hook", "X-Gitlab-Token": HOOK}, body


def bb_pr(sha=SHA[:12], number=9, uuid="{0b1f6471-1bf0-4dda-aec3-aaaa00000001}"):
    body = json.dumps({"repository": {"full_name": "acme/app", "uuid": uuid},
                       "pullrequest": {"id": number,
                                       "source": {"branch": {"name": "feature"},
                                                  "commit": {"hash": sha},
                                                  "repository": {"full_name": "acme/app"}},
                                       "destination": {"branch": {"name": "main"},
                                                       "repository": {"full_name": "acme/app"}}}}).encode()
    return {"X-Event-Key": "pullrequest:created", "X-Hub-Signature": _sig(body),
            "X-Request-UUID": "bb-1"}, body


# ── documents ──
def sarif(tool="opengrep", results=(), ok=True):
    run = {"tool": {"driver": {"name": tool, "rules": []}},
           "results": [{"ruleId": rid, "level": level, "message": {"text": msg},
                        "properties": {"security-severity": score},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": path},
                            "region": {"startLine": line}}}]}
                       for rid, level, score, msg, path, line in results]}
    if not ok:
        run["invocations"] = [{"executionSuccessful": False,
                               "toolExecutionNotifications": [
                                   {"level": "error",
                                    "message": {"text": f"engine {tool} did not complete"}}]}]
    return {"version": "2.1.0", "runs": [run]}


HIGH = ("py.sqli", "error", "8.5", "SQL injection", "app.py", 3)
LOW = ("py.style", "note", "2.0", "style", "app.py", 9)


def summary(engines=("opengrep",), complete=True, sha=SHA, code=0, undelivered=0,
            incomplete=()):
    return {"complete": complete, "exit_code": code, "undelivered": undelivered,
            "scanned_sha": sha,
            "engines": [{"engine": e, "lane": "sast", "complete": e not in incomplete,
                         "posted": True, "reason": "boom" if e in incomplete else ""}
                        for e in engines]}


def started(env, config=None, provider="github"):
    """A connection, a binding and one verified pull-request delivery → the open run."""
    conn = getattr(env, provider)()
    env.bind(conn, config=config)
    headers, body = {"github": gh_pr, "gitlab": gl_mr, "bitbucket": bb_pr}[provider]()
    out = env.scm.receive_webhook(provider, conn["connection_id"], headers, body)
    assert out == {"outcome": "triggered", "runs": 1}, out
    return conn, env.run()


BLOCK = {"rules": [{"branches": ["main"], "mode": "block", "fail_on": "HIGH"}]}
WARN = {"rules": [{"branches": ["main"], "mode": "warn", "fail_on": "HIGH"}]}


def finish(env, run, docs=(("opengrep", sarif()),), **kw):
    for engine, doc in docs:
        env.scm.ingest(run["account_id"], run["run_id"], engine=engine, doc=doc,
                       source_tool=None, target_resource=None, workspace_id=WS_A)
    kw.setdefault("engines", tuple(e for e, _ in docs))
    return env.scm.complete(run["account_id"], run["run_id"], summary(**kw), WS_A)


def last_check(env):
    done = [c for c in env.fake.calls if "/check-runs" in c["path"]
            and (c["body"] or {}).get("status") == "completed"]
    return done[-1]["body"]


# ═══════════════════════════════════════════════════════════════════════════════
#  Schema
# ═══════════════════════════════════════════════════════════════════════════════
def test_the_scm_tables_are_schema_v42_on_both_dialects():
    from store import aws_state_dialect as D
    assert aws_state.SCHEMA_VERSION >= 42
    env = Env()
    have = {dict(r)["name"] for r in env.be.query_all(
        "SELECT name FROM sqlite_master WHERE type='table'", ())}
    assert set(D.SCM_TABLES) <= have
    pg = "\n".join(D.POSTGRES_DDL)
    for t in D.SCM_TABLES:
        assert f"CREATE TABLE IF NOT EXISTS {t}(" in pg


# ═══════════════════════════════════════════════════════════════════════════════
#  Connections: proof of control, secret refs only
# ═══════════════════════════════════════════════════════════════════════════════
def test_a_github_connection_proves_it_holds_the_app_key_and_stores_only_refs():
    env = Env()
    view = env.github()
    (probe,) = env.fake.find("GET", r"^/app$")
    assert probe["host"] == "api.github.com"
    assert view["credential_configured"] and view["webhook_secret_configured"]
    assert view["webhook_url"].endswith(
        f"/api/scm/github/webhook?connection={view['connection_id']}")
    row = env.scm.store.connection(view["connection_id"])
    assert row["credential_ref"].startswith("secretsmanager://")
    assert row["webhook_secret_ref"].startswith("secretsmanager://")
    for text in (json.dumps(view), json.dumps(env.scm.list_connections(WS_A))):
        assert "PRIVATE KEY" not in text and HOOK not in text and "secretsmanager://" not in text
    assert "PRIVATE KEY" not in env.stored_text() and HOOK not in env.stored_text()
    assert "PRIVATE KEY" not in env.fake.text()          # the key signs; it is never sent


def test_a_key_that_signs_in_as_another_app_is_refused_and_nothing_is_stored():
    env = Env(FakeScm(app_id="777"))
    env.fake.app_id = "777"
    with pytest.raises(cnapp_scm.ScmError):
        env.scm.create_connection(WS_A, {"provider": "github", "name": "x", "app_id": "12345",
                                         "credential": app_key_pem(), "webhook_secret": HOOK})
    assert env.scm.store.connections(None) == [] and env.secrets == {}


def test_one_github_app_is_registered_by_one_workspace_only():
    env = Env()
    env.github(WS_A)
    with pytest.raises(cnapp_scm.ScmConflict) as e:
        env.github(WS_B)
    assert WS_A not in str(e.value)


@pytest.mark.parametrize("body, needle", [
    ({"provider": "github", "api_url": "http://ghe.example.com/api/v3"}, "https"),
    ({"provider": "github", "api_url": "https://user:pw@ghe.example.com/api/v3"}, "credentials"),
    ({"provider": "github", "api_url": "https://ghe.example.com/api/v3?x=1"}, "credentials"),
    ({"provider": "github", "api_url": "https://ghe.example.com/a/../b"}, "plain segments"),
    ({"provider": "bitbucket", "api_url": "https://bb.example.com"}, "Bitbucket Cloud only"),
    ({"provider": "gitlab", "webhook_mode": "signing", "webhook_secret": "not base64 at all!!"},
     "whsec_"),
    ({"provider": "gitlab", "webhook_mode": "hmac"}, "webhook_mode"),
    ({"provider": "bitbucket", "app_id": "5"}, "app_id"),
    ({"provider": "github", "webhook_secret": "short"}, "16"),
    ({"provider": "svn"}, "provider"),
])
def test_a_connection_that_cannot_be_right_is_refused(body, needle):
    env = Env()
    base = {"name": "n", "credential": app_key_pem() if body["provider"] == "github" else GL_TOKEN,
            "webhook_secret": HOOK, "app_id": "12345" if body["provider"] == "github" else None}
    with pytest.raises(cnapp_scm.ScmError) as e:
        env.scm.create_connection(WS_A, {**base, **body})
    assert needle in str(e.value)
    assert env.fake.calls == [] or body["provider"] == "github"


def test_a_small_or_non_rsa_app_key_is_refused():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    pems = [k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
            for k in (rsa.generate_private_key(public_exponent=65537, key_size=1024),
                      ec.generate_private_key(ec.SECP256R1()))]
    for pem in pems + ["not a key at all, but long enough"]:
        with pytest.raises(cnapp_scm.ScmError):
            cnapp_scm.load_app_key(pem)


# ═══════════════════════════════════════════════════════════════════════════════
#  Bindings: one repository, one workspace, one account
# ═══════════════════════════════════════════════════════════════════════════════
def test_a_binding_needs_its_own_workspaces_connection_and_account():
    env = Env()
    conn = env.github()
    with pytest.raises(cnapp_scm.ScmNotFound):                 # another tenant's account
        env.bind(conn, account=ACCT_B)
    with pytest.raises(cnapp_scm.ScmNotFound):                 # another tenant's connection
        env.bind(conn, ws=WS_B, account=ACCT_B)
    with pytest.raises(cnapp_scm.ScmNotFound):                 # an account nobody onboarded
        env.bind(conn, account="000000000000")
    assert env.scm.store.bindings(None) == []
    b = env.bind(conn)
    assert b["account_id"] == ACCT_A and b["config"]["rules"][0]["events"] == ["pull_request"]
    assert "trigger_ref" not in b and "secretsmanager" not in json.dumps(b)


def test_a_repository_is_bound_once_across_the_whole_hub():
    env = Env()
    env.bind(env.gitlab(WS_A))
    other = env.gitlab(WS_B)
    with pytest.raises(cnapp_scm.ScmConflict) as e:
        env.bind(other, ws=WS_B, account=ACCT_B)
    assert WS_A not in str(e.value) and ACCT_A not in str(e.value)


@pytest.mark.parametrize("kw, needle", [
    ({"repo": "not a repo"}, "repository full name"),
    ({"installation_id": "abc"}, "installation id"),
    ({"config": {"rulez": []}}, "unknown config key"),
    ({"config": {"rules": [{"mode": "enforce"}]}}, "mode"),
    ({"config": {"rules": [{"fail_on": "SEVERE"}]}}, "fail_on"),
    ({"config": {"rules": [{"pipeline": "../../evil.yml"}]}}, "pipeline"),
    ({"trigger_token": "glptt-0123456789"}, "GitLab bindings only"),
])
def test_a_binding_that_cannot_be_right_is_refused(kw, needle):
    env = Env()
    with pytest.raises(cnapp_scm.ScmError) as e:
        env.bind(env.github(), **kw)
    assert needle in str(e.value)


def test_gitlab_needs_a_trigger_token_and_keeps_it_as_a_ref():
    env = Env()
    conn = env.gitlab()
    with pytest.raises(cnapp_scm.ScmError):
        env.bind(conn, trigger_token=None)
    b = env.bind(conn)
    assert b["trigger_token_configured"] is True
    assert GL_TRIGGER not in env.stored_text() and GL_TOKEN not in env.stored_text()


def test_the_binding_test_is_read_only_and_names_what_is_missing():
    env = Env(FakeScm(installation_permissions={"checks": "write", "metadata": "read",
                                                "contents": "write"}))
    b = env.bind(env.github())
    before = len(env.fake.calls)
    out = env.scm.test_binding(b["binding_id"], WS_A)
    sent = env.fake.calls[before:]
    assert [c["method"] for c in sent] == ["GET"]              # nothing triggered or written
    perms = next(c for c in out["checks"] if c["check"] == "permissions")
    assert out["ok"] is False and "actions: write" in perms["detail"] \
        and "pull_requests: write" in perms["detail"]
    assert any("contents: write" in w for w in out["warnings"])
    with pytest.raises(cnapp_scm.ScmNotFound):
        env.scm.test_binding(b["binding_id"], WS_B)


# ═══════════════════════════════════════════════════════════════════════════════
#  P1.5: the webhook starts the customer's pipeline; the hub reads no code
# ═══════════════════════════════════════════════════════════════════════════════
CODE_READS = ("/contents", "/git/", "/tarball", "/zipball", "/archive", "/raw/",
              "/repository/files", "/repository/tree", "/src/", "/blobs", "/trees")


def test_a_pull_request_dispatches_the_customers_workflow_and_reads_no_code():
    env = Env()
    conn, run = started(env, BLOCK)
    (d,) = env.fake.find("POST", r"/actions/workflows/overwatch-scan\.yml/dispatches$")
    assert d["path"].startswith("/repos/acme/app/")
    assert d["body"] == {"ref": "feature", "inputs": {
        "overwatch_run_id": run["run_id"], "overwatch_sha": SHA, "overwatch_pr": "7"}}
    assert cnapp_scm.RUN_ID_RE.match(run["run_id"])
    assert run["status"] == "dispatched" and run["mode"] == "block" and run["pr_number"] == 7
    # every installation token: one repository, only what the operation needs
    asked = [body for _inst, body in env.fake.tokens]
    assert {json.dumps(b["permissions"], sort_keys=True) for b in asked} == {
        '{"checks": "write"}', '{"actions": "write"}'}
    assert all(b["repositories"] == ["app"] for b in asked)
    assert not any("contents" in b["permissions"] for b in asked)
    # a queued check says nothing has been evaluated
    queued = next(c["body"] for c in env.fake.calls if c["path"].endswith("/check-runs"))
    assert queued["status"] == "queued" and "conclusion" not in queued
    assert queued["head_sha"] == SHA and "nothing has been evaluated" in queued["output"]["summary"]
    # THE HUB NEVER CLONES: no request reads a file, a tree or an archive
    assert {c["host"] for c in env.fake.calls} == {"api.github.com"}
    for c in env.fake.calls:
        assert not any(p in c["path"] for p in CODE_READS), c["path"]


def test_gitlab_is_started_through_the_trigger_api_with_the_run_id_only():
    env = Env()
    conn, run = started(env, BLOCK, provider="gitlab")
    (t,) = env.fake.find("POST", r"/trigger/pipeline$")
    assert t["path"] == "/api/v4/projects/5/trigger/pipeline"
    assert t["body"] == {"token": GL_TRIGGER, "ref": "feature",
                         "variables[OW_SCM_RUN]": run["run_id"]}
    assert "PRIVATE-TOKEN" not in t["headers"]
    (pending,) = env.fake.find("POST", r"/statuses/")
    assert pending["body"]["state"] == "pending"
    for c in env.fake.calls:
        assert not any(p in c["path"] for p in CODE_READS), c["path"]


def test_bitbucket_runs_the_custom_pipeline_and_pins_only_a_full_commit_id():
    env = Env()
    conn, run = started(env, BLOCK, provider="bitbucket")
    (p,) = env.fake.find("POST", r"/pipelines$")
    assert p["body"]["target"] == {"type": "pipeline_ref_target", "ref_type": "branch",
                                   "ref_name": "feature",
                                   "selector": {"type": "custom", "pattern": "overwatch-scan"}}
    assert p["body"]["variables"] == [{"key": "OW_SCM_RUN", "value": run["run_id"]}]
    # the webhook named a 12-character prefix; the runner's full id of the SAME commit passes
    out = finish(env, run, sha=SHA)
    assert out["conclusion"] == "SUCCESSFUL" and out["exit_code"] == 0
    statuses = [c["body"]["state"] for c in env.fake.find("POST", r"/statuses/build$")]
    assert statuses == ["INPROGRESS", "SUCCESSFUL"]


def test_bitbucket_scanning_another_commit_is_never_successful():
    env = Env()
    conn, run = started(env, BLOCK, provider="bitbucket")
    out = finish(env, run, sha=SHA2)
    assert out["conclusion"] == "FAILED" and out["verdict"]["verified"] is False


def test_per_branch_rules_decide_what_runs_and_how():
    cfg = {"rules": [{"branches": ["release/*"], "mode": "block", "fail_on": "MEDIUM",
                      "pipeline": "release-scan.yml"},
                     {"branches": ["main"], "mode": "audit"}]}
    env = Env()
    conn = env.github()
    env.bind(conn, config=cfg)
    h, b = gh_pr(base="release/1.2", delivery="d-1")
    assert env.scm.receive_webhook("github", conn["connection_id"], h, b)["outcome"] == "triggered"
    assert env.fake.find("POST", r"/workflows/release-scan\.yml/dispatches$")
    (run,) = env.scm.store.runs(None)
    assert (run["mode"], run["fail_on"], run["base_branch"]) == ("block", "MEDIUM", "release/1.2")
    h, b = gh_pr(base="develop", sha=SHA2, delivery="d-2")
    out = env.scm.receive_webhook("github", conn["connection_id"], h, b)
    assert out == {"outcome": "ignored", "runs": 0}
    (latest,) = [d for d in env.scm.list_deliveries(WS_A) if d["delivery_id"] == "d-2"]
    assert "no branch rule covers pull_request on develop" in latest["detail"]


def test_a_fork_pull_request_is_never_dispatched():
    env = Env()
    conn = env.github()
    env.bind(conn)
    h, b = gh_pr(head_repo="mallory/app")
    assert env.scm.receive_webhook("github", conn["connection_id"], h, b) == {
        "outcome": "ignored", "runs": 0}
    assert not env.fake.find("POST", r"/dispatches$") and env.scm.store.runs(None) == []


def test_a_stale_event_is_not_dispatched():
    env = Env()
    conn = env.github()
    env.bind(conn)
    h, b = gh_pr(updated_at="1970-01-02T00:00:00Z")
    assert env.scm.receive_webhook("github", conn["connection_id"], h, b)["outcome"] == "stale"
    assert env.scm.store.runs(None) == []


# ═══════════════════════════════════════════════════════════════════════════════
#  The webhook authenticates itself, and a replay is a duplicate
# ═══════════════════════════════════════════════════════════════════════════════
def test_an_unverified_delivery_writes_nothing_and_calls_nobody():
    env = Env()
    conn = env.github()
    env.bind(conn)
    before = len(env.fake.calls)
    h, b = gh_pr(secret="some-other-secret-entirely")
    with pytest.raises(S.WebhookRejected):
        env.scm.receive_webhook("github", conn["connection_id"], h, b)
    h, b = gh_pr()
    with pytest.raises(S.WebhookRejected):                     # an unknown connection
        env.scm.receive_webhook("github", "scmc-" + "0" * 16, h, b)
    with pytest.raises(S.WebhookRejected):                     # not a connection id at all
        env.scm.receive_webhook("github", "' OR 1=1 --", h, b)
    with pytest.raises(S.WebhookRejected):                     # the wrong provider's route
        env.scm.receive_webhook("bitbucket", conn["connection_id"],
                                {"X-Event-Key": "repo:push", "X-Hub-Signature": _sig(b)}, b)
    h2 = {**h, "X-GitHub-Hook-Installation-Target-ID": "99999"}
    with pytest.raises(S.WebhookRejected):                     # another App's delivery
        env.scm.receive_webhook("github", conn["connection_id"], h2, b)
    assert env.scm.store.deliveries(None) == [] and env.scm.store.runs(None) == []
    assert len(env.fake.calls) == before


def test_a_replayed_body_is_a_duplicate_whatever_its_delivery_id():
    env = Env()
    conn, run = started(env)
    dispatched = len(env.fake.find("POST", r"/dispatches$"))
    h, b = gh_pr(delivery="d-1")                               # the provider's own retry
    assert env.scm.receive_webhook("github", conn["connection_id"], h, b)["outcome"] == "duplicate"
    h, b = gh_pr(delivery="a-fresh-id")                        # the same signed body, replayed
    assert env.scm.receive_webhook("github", conn["connection_id"], h, b)["outcome"] == "duplicate"
    assert len(env.fake.find("POST", r"/dispatches$")) == dispatched
    assert len(env.scm.store.runs(None)) == 1


def test_a_second_event_for_an_open_commit_does_not_start_a_second_pipeline():
    env = Env()
    conn, run = started(env)
    h, b = gh_pr(action="synchronize", delivery="d-2")         # a different body, same commit
    out = env.scm.receive_webhook("github", conn["connection_id"], h, b)
    assert out == {"outcome": "duplicate-run", "runs": 0}
    assert len(env.fake.find("POST", r"/dispatches$")) == 1


def test_intake_is_rate_limited_per_connection_before_the_secret_is_read():
    env = Env()
    conn = env.github()
    reads = []
    inner = env.svc.secret_reader
    env.svc.secret_reader = lambda ref: (reads.append(ref), inner(ref))[1]
    h, b = gh_pr(secret="wrong-secret-wrong-secret")
    for _ in range(cnapp_scm.WEBHOOK_RATE_PER_MINUTE):
        with pytest.raises(S.WebhookRejected):
            env.scm.receive_webhook("github", conn["connection_id"], h, b)
    with pytest.raises(cnapp_scm.ScmRateLimited):
        env.scm.receive_webhook("github", conn["connection_id"], h, b)
    assert len(reads) == 1                                     # cached, not one read per request


def test_an_unreadable_secret_store_is_unavailable_never_accepted():
    env = Env()
    conn = env.github()
    env.bind(conn)

    def down(ref):
        raise OSError("secrets manager is down")
    env.svc.secret_reader = down
    h, b = gh_pr()
    with pytest.raises(cnapp_scm.ScmUnavailable) as e:
        env.scm.receive_webhook("github", conn["connection_id"], h, b)
    assert "secretsmanager://" not in str(e.value)
    assert env.scm.store.deliveries(None) == []


# ═══════════════════════════════════════════════════════════════════════════════
#  Tenancy
# ═══════════════════════════════════════════════════════════════════════════════
def test_an_unbound_repository_is_acknowledged_and_ignored():
    env = Env()
    conn = env.github()
    h, b = gh_pr()
    assert env.scm.receive_webhook("github", conn["connection_id"], h, b) == {
        "outcome": "unbound", "runs": 0}
    assert env.scm.store.bindings(None) == [] and env.scm.store.runs(None) == []
    (d,) = env.scm.list_deliveries(WS_A)
    assert d["account_id"] is None and d["outcome"] == "unbound"


def test_an_event_never_routes_to_a_repository_another_connection_bound():
    """ws-b signs a perfectly valid delivery, with ITS secret, naming the project ws-a
    bound. It must not start ws-a's pipeline or land in ws-a's account."""
    env = Env()
    env.bind(env.gitlab(WS_A))
    theirs = env.gitlab(WS_B)
    before = len(env.fake.calls)
    h, b = gl_mr()
    out = env.scm.receive_webhook("gitlab", theirs["connection_id"], h, b)
    assert out == {"outcome": "unbound", "runs": 0}
    assert len(env.fake.calls) == before and env.scm.store.runs(None) == []
    assert env.scm.list_deliveries(WS_A) == []
    (d,) = env.scm.list_deliveries(WS_B)
    assert d["account_id"] is None and d["binding_id"] is None


def test_a_renamed_or_reinstalled_repository_stops_matching():
    env = Env()
    conn = env.github()
    env.bind(conn)
    for kw in ({"installation": 43}, {"repo": "acme/other", "head_repo": "acme/other"}):
        h, b = gh_pr(delivery=json.dumps(kw), **kw)
        assert env.scm.receive_webhook("github", conn["connection_id"], h, b)["outcome"] == "unbound"


def test_lists_and_objects_are_workspace_scoped():
    env = Env()
    conn, run = started(env)
    assert env.scm.list_connections(WS_B) == [] and env.scm.list_bindings(WS_B) == []
    assert env.scm.list_runs(WS_B) == [] and env.scm.list_deliveries(WS_B) == []
    (b,) = env.scm.list_bindings(WS_A)
    for fn, arg in ((env.scm.delete_binding, b["binding_id"]),
                    (env.scm.delete_connection, conn["connection_id"]),
                    (env.scm.test_binding, b["binding_id"])):
        with pytest.raises(cnapp_scm.ScmNotFound):
            fn(arg, WS_B)
    with pytest.raises(cnapp_scm.ScmConflict):                 # bindings first
        env.scm.delete_connection(conn["connection_id"], WS_A)


def test_a_run_takes_documents_only_for_its_own_account_and_workspace():
    env = Env()
    conn, run = started(env)
    args = dict(engine="opengrep", doc=sarif(), source_tool=None, target_resource=None)
    with pytest.raises(cnapp_scm.ScmNotFound):                 # another account, same tenant
        env.scm.ingest(ACCT_A2, run["run_id"], workspace_id=WS_A, **args)
    with pytest.raises(cnapp_scm.ScmNotFound):                 # another tenant
        env.scm.ingest(ACCT_A, run["run_id"], workspace_id=WS_B, **args)
    with pytest.raises(cnapp_scm.ScmNotFound):
        env.scm.complete(ACCT_A2, run["run_id"], summary(), WS_A)
    with pytest.raises(cnapp_scm.ScmNotFound):
        env.scm.ingest(ACCT_A, "scmr-" + "0" * 32, workspace_id=WS_A, **args)
    assert env.scm.store.run_docs(run["run_id"]) == [] and env.run()["status"] == "dispatched"


# ═══════════════════════════════════════════════════════════════════════════════
#  P1.6: the gate is aws_guardrail's, and only a complete scan passes
# ═══════════════════════════════════════════════════════════════════════════════
def test_a_complete_clean_scan_of_the_named_commit_is_the_only_success():
    env = Env()
    conn, run = started(env, BLOCK)
    out = finish(env, run, docs=(("opengrep", sarif(results=[LOW])),))
    assert out["exit_code"] == G.EXIT_OK and out["conclusion"] == "success"
    assert out["verdict"]["verified"] is True
    check = last_check(env)
    assert check["conclusion"] == "success" and check["output"]["title"] == "MonitorCloud: passed"
    row = env.run()
    assert row["status"] == "completed" and row["decoration_status"] == "posted"


def test_a_finding_at_the_floor_blocks_in_block_mode_and_warns_in_warn_mode():
    for cfg, concl, code, title in ((BLOCK, "failure", G.EXIT_BLOCKED, "MonitorCloud: blocked"),
                                    (WARN, "success", G.EXIT_OK, "MonitorCloud: passed with warnings")):
        env = Env()
        conn, run = started(env, cfg)
        out = finish(env, run, docs=(("opengrep", sarif(results=[HIGH, LOW])),))
        assert (out["conclusion"], out["exit_code"]) == (concl, code)
        assert last_check(env)["output"]["title"] == title
        assert out["verdict"]["verified"] is True


@pytest.mark.parametrize("kw, docs", [
    ({"complete": False, "code": 2}, (("opengrep", sarif()),)),              # the runner says so
    ({"incomplete": ("opengrep",), "complete": False, "code": 2}, (("opengrep", sarif()),)),
    ({"undelivered": 1}, (("opengrep", sarif()),)),
    ({"sha": SHA2}, (("opengrep", sarif()),)),                               # another commit
    ({"sha": ""}, (("opengrep", sarif()),)),                                 # no commit named
    ({"code": 2}, (("opengrep", sarif()),)),                                 # exit 2, "complete"
    ({"engines": ("opengrep", "checkov")}, (("opengrep", sarif()),)),        # one never arrived
    ({"engines": ()}, ()),                                                   # nothing ran at all
    ({}, (("opengrep", sarif(ok=False)),)),                                  # the document says so
])
def test_an_incomplete_run_is_never_a_pass(kw, docs):
    for cfg, concl, code in ((WARN, "neutral", G.EXIT_UNVERIFIED), (BLOCK, "failure", G.EXIT_BLOCKED)):
        env = Env()
        conn, run = started(env, cfg)
        out = finish(env, run, docs=docs, **kw)
        assert out["conclusion"] == concl and out["exit_code"] == code, (kw, cfg, out)
        assert out["verdict"]["verified"] is False
        check = last_check(env)
        assert check["conclusion"] != "success"
        if cfg is WARN:
            assert "not a pass" in check["output"]["title"]
            assert "Not a pass" in check["output"]["summary"]


def test_a_document_from_an_engine_the_runner_did_not_report_is_not_a_pass():
    env = Env()
    conn, run = started(env, WARN)
    out = finish(env, run, docs=(("opengrep", sarif()), ("checkov", sarif("checkov"))),
                 engines=("opengrep",))
    assert out["conclusion"] == "neutral" and out["verdict"]["verified"] is False


def test_a_pipeline_that_never_reports_times_out_and_is_never_a_pass():
    for cfg, concl in ((WARN, "neutral"), (BLOCK, "failure")):
        env = Env()
        conn, run = started(env, {**cfg, "timeout_minutes": 10})
        env.now[0] += 9 * 60
        assert env.scm.sweep()["timed_out"] == 0
        env.now[0] += 2 * 60
        assert cnapp_worker.sweep_scm_runs(env.svc)["timed_out"] == 1     # the worker's tick
        row = env.run()
        assert row["status"] == "timed_out"
        v = json.loads(row["verdict_json"])
        assert v["conclusion"] == concl and v["verified"] is False and v["outcome"] == G.TIMEOUT
        assert last_check(env)["conclusion"] == concl
        with pytest.raises(cnapp_scm.ScmConflict):             # a late completion changes nothing
            env.scm.complete(ACCT_A, run["run_id"], summary(), WS_A)
        with pytest.raises(cnapp_scm.ScmConflict):
            env.scm.ingest(ACCT_A, run["run_id"], engine="opengrep", doc=sarif(),
                           source_tool=None, target_resource=None, workspace_id=WS_A)
        assert env.scm.sweep()["timed_out"] == 0


def test_a_pipeline_that_cannot_be_started_is_unavailable_and_never_a_pass():
    for cfg, concl in ((WARN, "neutral"), (BLOCK, "failure")):
        env = Env()
        env.fake.fail[("POST", r"/dispatches$")] = 500
        conn = env.github()
        env.bind(conn, config=cfg)
        h, b = gh_pr()
        out = env.scm.receive_webhook("github", conn["connection_id"], h, b)
        assert out == {"outcome": "dispatch-failed", "runs": 1}
        row = env.run()
        v = json.loads(row["verdict_json"])
        assert row["status"] == "dispatch_failed" and v["outcome"] == G.UNAVAILABLE
        assert v["conclusion"] == concl and v["verified"] is False
        assert last_check(env)["conclusion"] == concl


def test_exactly_one_completion_wins():
    env = Env()
    conn, run = started(env, BLOCK)
    finish(env, run)
    with pytest.raises(cnapp_scm.ScmConflict):
        env.scm.complete(ACCT_A, run["run_id"], summary(), WS_A)
    done = [c for c in env.fake.calls if (c["body"] or {}).get("status") == "completed"]
    assert len(done) == 1


def test_a_run_takes_one_document_per_engine_and_a_bounded_number_of_engines():
    env = Env()
    conn, run = started(env, BLOCK)
    args = dict(source_tool=None, target_resource=None, workspace_id=WS_A)
    env.scm.ingest(ACCT_A, run["run_id"], engine="opengrep", doc=sarif(), **args)
    with pytest.raises(cnapp_scm.ScmConflict):
        env.scm.ingest(ACCT_A, run["run_id"], engine="opengrep", doc=sarif(results=[HIGH]), **args)
    with pytest.raises(cnapp_scm.ScmError):
        env.scm.ingest(ACCT_A, run["run_id"], engine="Not An Engine", doc=sarif(), **args)
    for i in range(S.MAX_ENGINES - 1):
        env.scm.ingest(ACCT_A, run["run_id"], engine=f"extra-{i}",
                       doc=sarif(results=[("r%d" % i, "note", "1.0", "m", "a.py", i + 1)]), **args)
    with pytest.raises(cnapp_scm.ScmConflict) as e:
        env.scm.ingest(ACCT_A, run["run_id"], engine="one-too-many", doc=sarif(), **args)
    assert "at most" in str(e.value)
    assert len(env.scm.store.run_docs(run["run_id"])) == S.MAX_ENGINES


def test_a_malformed_completion_record_is_refused_and_the_run_stays_open():
    env = Env()
    conn, run = started(env, BLOCK)
    for bad in ({}, {"complete": "yes"}, {**summary(), "exit_code": 7},
                {**summary(), "scanned_sha": "not a sha"}, []):
        with pytest.raises(cnapp_scm.ScmError):
            env.scm.complete(ACCT_A, run["run_id"], bad, WS_A)
    assert env.run()["status"] == "dispatched"


# ═══════════════════════════════════════════════════════════════════════════════
#  P1.6: decoration
# ═══════════════════════════════════════════════════════════════════════════════
PATCH = "@@ -1,2 +1,4 @@\n line\n+added two\n+added three\n line"


def test_annotations_land_only_on_lines_the_pull_request_changed():
    env = Env(FakeScm(pr_files=[{"filename": "app.py", "patch": PATCH}]))
    conn, run = started(env, BLOCK)
    untouched = ("py.other", "error", "8.0", "elsewhere", "app.py", 40)
    other_file = ("py.other", "error", "8.0", "elsewhere", "lib.py", 3)
    finish(env, run, docs=(("opengrep", sarif(results=[HIGH, untouched, other_file])),))
    (files,) = env.fake.find("GET", r"/pulls/7/files$")
    ann = last_check(env)["output"]["annotations"]
    assert [(a["path"], a["start_line"], a["annotation_level"]) for a in ann] == [
        ("app.py", 3, "failure")]
    assert "py.sqli" in ann[0]["title"]


def test_annotations_are_withheld_when_the_changed_lines_cannot_be_read():
    env = Env()
    env.fake.fail[("GET", r"/pulls/\d+/files$")] = 500
    conn, run = started(env, BLOCK)
    out = finish(env, run, docs=(("opengrep", sarif(results=[HIGH])),))
    check = last_check(env)
    assert check["output"]["annotations"] == [] and out["conclusion"] == "failure"
    assert "Annotations withheld" in check["output"]["summary"]


def test_one_summary_comment_per_pull_request_updated_in_place():
    env = Env()
    conn, run = started(env, BLOCK)
    finish(env, run, docs=(("opengrep", sarif(results=[HIGH])),))
    (posted,) = env.fake.find("POST", r"/issues/7/comments$")
    (cid,) = env.fake.comments
    assert S.marker(run["binding_id"]) in posted["body"]["body"]
    assert "py.sqli" in env.fake.comments[cid] and "blocked" in env.fake.comments[cid]
    # a second commit on the same pull request
    h, b = gh_pr(sha=SHA2, action="synchronize", delivery="d-2")
    env.scm.receive_webhook("github", conn["connection_id"], h, b)
    second = next(r for r in env.scm.store.runs(None) if r["head_sha"] == SHA2)
    finish(env, second, sha=SHA2)
    assert len(env.fake.find("POST", r"/issues/7/comments$")) == 1
    assert len(env.fake.find("PATCH", rf"/issues/comments/{cid}$")) == 1
    assert list(env.fake.comments) == [cid]
    assert "py.sqli" not in env.fake.comments[cid]             # this commit's results only
    assert SHA2[:12] in env.fake.comments[cid] and "MonitorCloud: passed" in env.fake.comments[cid]


def test_comments_and_annotations_can_be_turned_off_but_the_status_cannot():
    env = Env()
    conn, run = started(env, {**BLOCK, "comment": False, "annotations": False})
    finish(env, run, docs=(("opengrep", sarif(results=[HIGH])),))
    assert env.fake.comments == {} and not env.fake.find("GET", r"/pulls/")
    assert last_check(env)["conclusion"] == "failure"


def test_the_comment_shows_this_runs_documents_and_never_the_accounts_other_rows():
    env = Env()
    # another upload to the same account, outside any run
    env.svc.ingest_document(ACCT_A, doc=sarif(results=[
        ("py.unrelated", "error", "9.0", "from another repository", "other.py", 1)]))
    conn, run = started(env, BLOCK)
    out = finish(env, run, docs=(("opengrep", sarif(results=[LOW])),))
    (body,) = env.fake.comments.values()
    assert "py.unrelated" not in body and "py.style" in body
    assert out["conclusion"] == "success"                      # the other row gates nothing here


def test_no_credential_shape_or_secret_message_reaches_the_pull_request():
    ghp = "gh" + "p_" + "A" * 36
    env = Env(FakeScm(pr_files=[{"filename": "app.py", "patch": PATCH}]))
    conn, run = started(env, BLOCK)
    leaky = ("py.hardcoded", "error", "8.0", f"token {ghp} is hard-coded", "app.py", 3)
    secret = ("generic-api-key", "error", "8.0", f"found {ghp}", "app.py", 2)
    finish(env, run, docs=(("opengrep", sarif(results=[leaky])),
                           ("gitleaks", sarif("gitleaks", results=[secret]))))
    sent = env.fake.text()
    assert ghp not in sent
    (body,) = env.fake.comments.values()
    assert "(value not shown)" in body and "generic-api-key" in body
    ann = {a["start_line"]: a["message"] for a in last_check(env)["output"]["annotations"]}
    assert "value is not shown" in ann[2] and "[redacted]" in ann[3]
    docs = json.dumps([dict(r) for r in env.be.query_all("SELECT * FROM scm_run_docs", ())])
    assert ghp not in docs and "found" not in docs      # a secret tool's message is not kept


def test_gitlab_gets_a_status_and_one_note():
    env = Env()
    conn, run = started(env, WARN, provider="gitlab")
    out = finish(env, run, docs=(("opengrep", sarif(ok=False)),))
    states = [c["body"]["state"] for c in env.fake.find("POST", r"/statuses/")]
    assert states == ["pending", "skipped"] and out["exit_code"] == G.EXIT_UNVERIFIED
    final = env.fake.find("POST", r"/statuses/")[-1]["body"]
    assert "not a pass" in final["description"] and final["name"] == "overwatch"
    (note,) = env.fake.find("POST", r"/merge_requests/3/notes$")
    assert "This is not a pass" in note["body"]["body"]


def test_a_decoration_failure_is_recorded_and_never_changes_the_verdict():
    env = Env()
    conn, run = started(env, BLOCK)
    env.fake.fail[("PATCH", r"/check-runs/\d+$")] = 502
    out = finish(env, run, docs=(("opengrep", sarif(results=[HIGH])),))
    row = env.run()
    assert out["exit_code"] == G.EXIT_BLOCKED and row["decoration_status"] == "failed"
    assert json.loads(row["verdict_json"])["conclusion"] == "failure"
    assert env.scm.list_runs(WS_A)[0]["decoration_detail"].startswith("PATCH ")


# ═══════════════════════════════════════════════════════════════════════════════
#  Tokens and secrets
# ═══════════════════════════════════════════════════════════════════════════════
def test_an_installation_token_broader_than_asked_is_refused():
    env = Env()
    conn = env.github()
    env.bind(conn, config=BLOCK)
    env.fake.grant_override = {"actions": "write", "contents": "write", "metadata": "read"}
    h, b = gh_pr()
    out = env.scm.receive_webhook("github", conn["connection_id"], h, b)
    assert out["outcome"] == "dispatch-failed"
    assert "beyond those requested: contents" in env.run()["dispatch_detail"]
    assert not env.fake.find("POST", r"/dispatches$")


def test_a_provider_error_that_echoes_a_token_is_scrubbed_before_it_is_stored():
    env = Env()
    inner = env.fake

    def echoing(url, **kw):
        if "/trigger/pipeline" in url:
            inner.calls.append({"method": "POST", "url": url, "path": "/x", "host": "gitlab.com",
                                "headers": {}, "body": None, "query": ""})
            return cc.HttpResp(403, json.dumps(
                {"message": f"trigger token {GL_TRIGGER} is not valid for {GL_TOKEN}"}))
        return inner(url, **kw)
    env.svc._http_post = echoing
    conn = env.gitlab()
    env.bind(conn, config=BLOCK)
    h, b = gl_mr()
    assert env.scm.receive_webhook("gitlab", conn["connection_id"], h, b)["outcome"] == "dispatch-failed"
    stored = env.stored_text()
    assert GL_TRIGGER not in stored and GL_TOKEN not in stored
    assert "HTTP 403" in env.run()["dispatch_detail"]
    assert GL_TRIGGER not in json.dumps(env.scm.list_runs(WS_A)) \
        and GL_TRIGGER not in json.dumps(env.scm.list_deliveries(WS_A))


def test_old_ledger_rows_and_old_run_documents_are_pruned_and_the_run_stays():
    env = Env()
    conn, run = started(env, BLOCK)
    finish(env, run, docs=(("opengrep", sarif(results=[HIGH])),))
    env.now[0] += S.LEDGER_RETENTION_SECONDS + 60
    out = env.scm.sweep()
    assert out["pruned"] == 1 and out["pruned_run_docs"] == 1
    assert env.scm.store.run_docs(run["run_id"]) == []
    assert env.run()["verdict_json"]


# ═══════════════════════════════════════════════════════════════════════════════
#  The API
# ═══════════════════════════════════════════════════════════════════════════════
def test_the_webhook_route_answers_one_401_for_every_failure_to_verify():
    env = Env()
    conn = env.github()
    env.bind(conn)
    c = env.client()
    c.headers.pop("X-Workspace-Id")
    h, b = gh_pr(secret="wrong-secret-wrong-secret")
    url = f"/scm/github/webhook?connection={conn['connection_id']}"
    answers = [c.post(url, content=b, headers=h),
               c.post("/scm/github/webhook?connection=scmc-0000000000000000", content=b, headers=h),
               c.post("/scm/github/webhook", content=b, headers=h),
               c.post(url, content=b, headers={"X-GitHub-Event": "pull_request"})]
    assert {(r.status_code, r.text) for r in answers} == {
        (401, '{"detail":"webhook verification failed"}')}
    assert c.post("/scm/svn/webhook", content=b, headers=h).status_code == 404
    big = b"x" * (S.MAX_BODY_BYTES + 1)
    assert c.post(url, content=big, headers=h).status_code == 413
    assert env.scm.store.deliveries(None) == []
    h, b = gh_pr()
    r = c.post(url, content=b, headers=h)
    assert r.status_code == 200 and r.json() == {"outcome": "triggered", "runs": 1}


def test_the_webhook_needs_no_session_and_every_other_scm_route_does():
    env = Env()
    conn = env.github()
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    anon = TestClient(cnapp_api.create_app(env.svc, current_principal=lambda: Principal()),
                      raise_server_exceptions=False)
    h, b = gh_pr()
    r = anon.post(f"/scm/github/webhook?connection={conn['connection_id']}", content=b, headers=h)
    assert r.status_code == 200 and r.json()["outcome"] == "unbound"
    for method, path in (("GET", "/scm/connections"), ("GET", "/scm/bindings"),
                         ("GET", "/scm/runs"), ("GET", "/scm/deliveries"),
                         ("POST", "/scm/connections"), ("POST", "/scm/bindings"),
                         ("DELETE", f"/scm/connections/{conn['connection_id']}"),
                         ("POST", f"/accounts/{ACCT_A}/scm/runs/scmr-{'0' * 32}/complete")):
        assert anon.request(method, path, json={}).status_code in (401, 403), path


def test_the_api_keeps_each_tenant_to_its_own_and_returns_no_secret():
    env = Env()
    a, b = env.client(), env.client("bob", "admin", WS_B)
    r = a.post("/scm/connections", json={"provider": "github", "name": "acme", "app_id": "12345",
                                         "credential": app_key_pem(), "webhook_secret": HOOK})
    assert r.status_code == 201, r.text
    conn = r.json()
    assert "PRIVATE KEY" not in r.text and HOOK not in r.text and "secretsmanager" not in r.text
    r = a.post("/scm/bindings", json={"connection_id": conn["connection_id"], "repo": "acme/app",
                                      "installation_id": "42", "account_id": ACCT_A,
                                      "config": BLOCK})
    assert r.status_code == 201, r.text
    bind = r.json()
    assert [x["connection_id"] for x in a.get("/scm/connections").json()] == [conn["connection_id"]]
    assert b.get("/scm/connections").json() == [] and b.get("/scm/bindings").json() == []
    # another tenant: 404 on every object, 409 that names nobody, nothing bound to its account
    assert b.delete(f"/scm/bindings/{bind['binding_id']}").status_code == 404
    assert b.delete(f"/scm/connections/{conn['connection_id']}").status_code == 404
    assert b.post(f"/scm/bindings/{bind['binding_id']}/test").status_code == 404
    r = b.post("/scm/bindings", json={"connection_id": conn["connection_id"], "repo": "acme/x",
                                      "installation_id": "42", "account_id": ACCT_B})
    assert r.status_code == 404
    r = b.post("/scm/connections", json={"provider": "github", "name": "dup", "app_id": "12345",
                                         "credential": app_key_pem(), "webhook_secret": HOOK})
    assert r.status_code == 409 and WS_A not in r.text
    # roles: a viewer reads nothing here, an ingest token cannot configure
    assert env.client("v", "viewer").post("/scm/connections", json={}).status_code == 403
    assert env.client("ci", "ingest").post("/scm/bindings", json={
        "connection_id": conn["connection_id"], "repo": "acme/y", "installation_id": "42",
        "account_id": ACCT_A}).status_code == 403
    assert a.delete(f"/scm/connections/{conn['connection_id']}").status_code == 409
    assert a.delete(f"/scm/bindings/{bind['binding_id']}").status_code == 204
    assert a.delete(f"/scm/connections/{conn['connection_id']}").status_code == 204


def test_the_runner_routes_take_an_ingest_token_for_the_runs_own_account_only():
    env = Env()
    conn, run = started(env, BLOCK)
    ci = env.client("ci", "ingest")
    other = env.client("ci-b", "ingest", WS_B)
    doc = {"doc": sarif(results=[HIGH]), "scm_run": run["run_id"], "scm_engine": "opengrep"}
    assert ci.post(f"/accounts/{ACCT_A}/ingest", json={"doc": sarif(), "scm_run": run["run_id"]}
                   ).status_code == 400                           # both or neither
    assert ci.post(f"/accounts/{ACCT_A2}/ingest", json=doc).status_code == 404
    assert other.post(f"/accounts/{ACCT_B}/ingest", json=doc).status_code == 404
    assert other.post(f"/accounts/{ACCT_A}/ingest", json=doc).status_code == 404
    assert env.client("v", "viewer").post(f"/accounts/{ACCT_A}/ingest", json=doc).status_code == 403
    r = ci.post(f"/accounts/{ACCT_A}/ingest", json=doc)
    assert r.status_code == 200 and r.json()["scm_run"] == run["run_id"]
    assert ci.post(f"/accounts/{ACCT_A}/ingest", json=doc).status_code == 409
    done = f"/scm/runs/{run['run_id']}/complete"
    assert other.post(f"/accounts/{ACCT_B}{done}", json={"summary": summary()}).status_code == 404
    assert ci.post(f"/accounts/{ACCT_A2}{done}", json={"summary": summary()}).status_code == 404
    assert ci.post(f"/accounts/{ACCT_A}{done}", json={"summary": {"complete": 1}}).status_code == 400
    r = ci.post(f"/accounts/{ACCT_A}{done}", json={"summary": summary()})
    assert r.status_code == 200 and r.json()["conclusion"] == "failure" and r.json()["exit_code"] == 1
    assert ci.post(f"/accounts/{ACCT_A}{done}", json={"summary": summary()}).status_code == 409
    (shown,) = env.client("aud", "auditor").get("/scm/runs").json()
    assert shown["conclusion"] == "failure" and shown["verified"] is True
    assert env.client("aud-b", "auditor", WS_B).get("/scm/runs").json() == []


# ═══════════════════════════════════════════════════════════════════════════════
#  End to end: the real runner, started by the hub's dispatch, reports to the hub
# ═══════════════════════════════════════════════════════════════════════════════
def _runner(env, target, run_id, sha, fake=None):
    import urllib.parse
    from engine import cnapp_scan_runner as R
    import test_scan_runner as T
    ci = env.client("ci", "ingest")
    posts = []

    def post(url, body, headers, *, timeout, cafile):
        p = urllib.parse.urlsplit(url)
        assert p.path.startswith("/api/")
        r = ci.post(p.path[len("/api"):], content=body,
                    headers={"Content-Type": "application/json"})
        posts.append((p.path, r.status_code))
        return r.status_code, r.content
    args = ["--target", target, "--hub-url", "https://hub.overwatch.local",
            "--account-id", ACCT_A, "--workspace-id", WS_A, "--rules-dir", T.RULES]
    environ = {"OW_TOKEN": T.TOKEN, "OW_SECRET_SALT": T.SALT, "OW_SCM_RUN": run_id,
               "OW_SCM_SHA": sha, "PATH": os.environ.get("PATH", "")}
    rc = R.main(args, execute=fake or T.FakeEngines(target), environ=environ, post=post)
    return rc, posts


def test_end_to_end_the_dispatched_runner_decorates_the_pull_request(tmp_path):
    import test_scan_runner as T
    target = T._tree(str(tmp_path / "src"))
    env = Env()
    conn, run = started(env, BLOCK)
    rc, posts = _runner(env, target, run["run_id"], SHA)
    assert all(code == 200 for _p, code in posts), posts
    assert posts[-1][0].endswith(f"/scm/runs/{run['run_id']}/complete")
    row = env.run()
    v = json.loads(row["verdict_json"])
    # the fixture tree is full of planted findings: a complete scan, and a block
    assert row["status"] == "completed" and v["verified"] is True
    assert v["conclusion"] == "failure" and v["exit_code"] == G.EXIT_BLOCKED
    assert last_check(env)["conclusion"] == "failure"
    (body,) = env.fake.comments.values()
    sent = env.fake.text() + env.stored_text()
    for planted in T.PLANTED:
        assert planted not in sent
    assert "(value not shown)" in body


def test_end_to_end_a_failed_engine_is_exit_2_at_the_runner_and_not_a_pass_at_the_hub(tmp_path):
    import test_scan_runner as T
    from engine import cnapp_scan_runner as R
    target = T._tree(str(tmp_path / "src"))
    env = Env()
    conn, run = started(env, {"rules": [{"branches": ["main"], "mode": "warn",
                                         "fail_on": "CRITICAL"}]})
    rc, posts = _runner(env, target, run["run_id"], SHA,
                        fake=T.FakeEngines(target, fail={"opengrep", "gitleaks", "checkov",
                                                         "trivy-config", "trivy-fs"}))
    assert rc == R.EXIT_INCOMPLETE
    v = json.loads(env.run()["verdict_json"])
    assert v["verified"] is False and v["conclusion"] != "success"
    assert "code" in v["unevaluated_policies"] and "scan" in v["unevaluated_policies"]
