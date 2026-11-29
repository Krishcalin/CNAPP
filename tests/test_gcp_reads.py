"""The declared API reads beyond Cloud Asset Inventory (engine/gcp_reads) and the provider
source that sends only those (providers/gcp_client.ApiReadSource).

The declaration is the allowlist: an undeclared read, a parameter outside its pattern or a
host the environment does not register is refused before a request exists. A refused,
throttled or failed target is that target's gap; a read that answered for nothing is the
read's gap; the Workspace read runs only when opted in.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_reads as XR                                         # noqa: E402
from engine import gcp_checks_org as ORG                                 # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402
from engine import gcp_reads as R                                        # noqa: E402
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable   # noqa: E402

gcp_client = pytest.importorskip("providers.gcp_client")


def _snap(estate=None, scope=F.SCOPE):
    return I.collect(F.FakeAssets(estate if estate is not None else F.hardened_estate()), scope,
                     clock=lambda: F.COLLECTED_AT)


# ── the declaration ──────────────────────────────────────────────────────────────────
def test_every_declared_read_names_a_read_permission_and_its_parameters():
    for name, read in R.READS.items():
        assert read.name == name and read.role in ("inventory", "directory")
        # members.hasMember answers a yes or no about one membership: a read
        assert read.permission.rsplit(".", 1)[1] in ("get", "list") or (
            read.role == "directory" and read.permission.endswith(".hasMember"))
        for p in read.params:
            assert "{%s}" % p in read.path or any("{%s}" % p in v for v in read.query.values()), (name, p)
    assert "iam.disableServiceAccountKeyCreation" in R.CONSTRAINT_NAMES
    assert all("/" not in c for c in R.CONSTRAINT_NAMES)


def test_validate_params_refuses_what_the_declaration_does_not_name():
    read = R.READS["effective_org_policy"]
    assert R.validate_params(read, {"project": "123", "constraint": "iam.disableServiceAccountKeyCreation"}) is None
    assert "not an accepted value" in R.validate_params(read, {"project": "acme-prod", "constraint": "iam.disableServiceAccountKeyCreation"})
    assert "not an accepted value" in R.validate_params(read, {"project": "123", "constraint": "iam.something.else"})
    assert "missing parameter" in R.validate_params(read, {"project": "123"})
    assert "unexpected" in R.validate_params(read, {"project": "123", "constraint": "iam.disableServiceAccountKeyCreation", "x": "1"})
    ws = R.READS["workspace_users"]
    assert R.validate_params(ws, {"customer": "my_customer"}) is None
    assert R.validate_params(ws, {"customer": "C01abcdef"}) is None
    assert R.validate_params(ws, {"customer": "acme.com"}) is not None


def test_target_key_is_the_parameters_in_declaration_order():
    assert R.target_key("effective_org_policy", {"constraint": "c", "project": "1"}) == "1/c"
    assert R.target_key("access_approval_settings", {"project": "1"}) == "1"


# ── the collectors ───────────────────────────────────────────────────────────────────
KEYS = "iam.disableServiceAccountKeyCreation"


def _unset(estate, constraint=KEYS):
    """The estate with every set policy for ``constraint`` removed: nothing visible decides
    it, which is the one case the effective-policy read exists for."""
    estate["org_policies"] = [a for a in estate["org_policies"]
                              if all(constraint not in str(p.get("constraint")) for p in a.get("orgPolicy", []))]
    return estate


def test_effective_policy_targets_are_exactly_the_not_established_rows():
    # the hardened estate sets every constraint it judges: nothing to read
    assert R.effective_policy_targets(_snap(), I.normalize(_snap())) == []
    snap = _snap(_unset(F.hardened_estate()))
    inv = I.normalize(snap)
    targets = R.effective_policy_targets(snap, inv)
    assert targets == [(F.PROJECT, KEYS)]
    for p, c in targets:
        cid = next(k for k, v in ORG.CONSTRAINTS.items() if v[0] == c)
        per = {"org_policies": [r for r in inv["org_policies"] if r.project == p],
               "_hierarchy": [r for r in inv["org_policies"] if not r.project]}
        assert ORG.verdict_from_set_policies(p, per, snap, cid) is None


def test_collect_records_items_gaps_and_the_partial_statement():
    snap = _snap(_unset(F.hardened_estate()))
    src = XR.FakeReads({"access_approval_settings": {F.PROJECT: XR.approval_settings(F.PROJECT)}},
                       default={"effective_org_policy": XR.effective_policy("x", enforce=True)})
    R.collect_all(src, snap)
    assert snap.reads["access_approval_settings"] == [{"target": F.PROJECT, "item": XR.approval_settings(F.PROJECT)}]
    rows = snap.reads["effective_org_policy"]
    assert rows and all("item" in r for r in rows) and "effective_org_policy" not in snap.gaps
    assert snap.calls > 0 and "workspace_users" not in snap.reads, "the Workspace read is opt-in"
    # a refused target is its gap and names the permission; every target refused is the read's gap
    denied = XR.FakeReads(deny={"access_approval_settings"})
    snap2 = _snap()
    R.collect_access_approval(denied, snap2)
    assert "refused" in snap2.reads["access_approval_settings"][0]["gap"]
    assert snap2.denied["access_approval_settings"] == "accessapproval.settings.get"
    assert "none of the 1 target(s)" in snap2.gaps["access_approval_settings"]
    # one of several failing is partial, not a gap
    snap3 = _snap(F.exposed_estate(), F.ORG_SCOPE)
    partial = XR.FakeReads({"access_approval_settings": {F.PROJECT: XR.approval_settings(F.PROJECT)}})
    R.collect_access_approval(partial, snap3)
    assert "access_approval_settings" not in snap3.gaps
    assert "could not be read" in snap3.partial["access_approval_settings"]


def test_the_workspace_read_runs_only_with_a_source_and_a_customer():
    snap = _snap()
    ws = XR.FakeReads({"workspace_users": {XR.CUSTOMER: [XR.user("a@acme.com")]}})
    R.collect_all(None, snap, workspace=ws, customer="")
    assert snap.reads == {}
    R.collect_all(None, snap, workspace=ws, customer=XR.CUSTOMER)
    assert snap.reads["workspace_users"][0]["items"][0]["primaryEmail"] == "a@acme.com"
    assert "effective_org_policy" not in snap.reads, "no CAI-side source: those reads did not run"


def test_too_many_targets_is_a_gap_never_a_partial_answer():
    snap = _snap(F.exposed_estate(), F.ORG_SCOPE)
    R.collect_access_approval(XR.FakeReads(), snap) if False else None
    R._run(XR.hardened_reads(), snap, "access_approval_settings", [{"project": p} for p in snap.projects],
           max_targets=1)
    assert snap.reads["access_approval_settings"] == [] and "exceed the limit" in snap.gaps["access_approval_settings"]


def test_the_snapshot_round_trips_its_reads():
    snap = _snap()
    R.collect_all(XR.hardened_reads(), snap)
    again = I.Snapshot.from_dict(json.loads(json.dumps(snap.to_dict())))
    assert again.reads == snap.reads and again.partial == snap.partial


# ── the provider source ──────────────────────────────────────────────────────────────
class _Resp:
    def __init__(self, status, body=None, text=""):
        self.status_code, self._body, self.text = status, body, text

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class _Session:
    def __init__(self, answers):
        self.answers = list(answers)
        self.urls = []

    def get(self, url, timeout=None, allow_redirects=True):
        self.urls.append(url)
        self.allow_redirects = allow_redirects
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def _source(answers):
    return gcp_client.ApiReadSource(object(), "public", session=_Session(answers))


def test_the_source_builds_only_declared_urls_on_the_registered_host():
    src = _source([_Resp(200, {})])
    url = src.url("effective_org_policy", project="123", constraint="iam.disableServiceAccountKeyCreation")
    assert url == ("https://orgpolicy.googleapis.com/v2/projects/123/policies/"
                   "iam.disableServiceAccountKeyCreation:getEffectivePolicy")
    assert src.url("access_approval_settings", project="9") == \
        "https://accessapproval.googleapis.com/v1/projects/9/accessApprovalSettings"
    assert src.url("workspace_users", customer="my_customer") == \
        "https://admin.googleapis.com/admin/directory/v1/users?customer=my_customer&maxResults=500&projection=basic"
    with pytest.raises(gcp_client.GcpClientError, match="not a declared read"):
        src.url("list_everything", project="1")
    with pytest.raises(gcp_client.GcpClientError, match="not an accepted value"):
        src.url("effective_org_policy", project="123", constraint="compute.somethingNew")
    with pytest.raises(gcp_client.GcpClientError, match="not an accepted value"):
        src.url("effective_org_policy", project="../x", constraint="iam.disableServiceAccountKeyCreation")


def test_the_source_classifies_errors_and_follows_pages_on_the_same_url():
    with pytest.raises(ReadDenied) as e:
        _source([_Resp(403, text="forbidden")]).get("access_approval_settings", project="1")
    assert e.value.action == "accessapproval.settings.get"
    with pytest.raises(ReadUnavailable):
        _source([_Resp(404, text="no such project")]).get("access_approval_settings", project="1")
    with pytest.raises(ReadThrottled):
        _source([_Resp(429), _Resp(503), _Resp(500)]).get("access_approval_settings", project="1")
    src = _source([_Resp(200, {"users": [{"primaryEmail": "a@x"}], "nextPageToken": "t1"}),
                   _Resp(200, {"users": [{"primaryEmail": "b@x"}]})])
    users = src.get("workspace_users", customer="my_customer")
    assert [u["primaryEmail"] for u in users] == ["a@x", "b@x"]
    assert src._session.urls[1].endswith("&pageToken=t1") and src._session.urls[1].startswith("https://admin.googleapis.com/")
    # a retried 5xx that then answers is an answer
    ok = _source([_Resp(503), _Resp(200, {"enrolledServices": []})]).get("access_approval_settings", project="1")
    assert ok == {"enrolledServices": []}


def test_the_workspace_source_needs_a_delegating_credential():
    class Key:
        def with_subject(self, s):
            self.subject = s
            return self

        def with_scopes(self, scopes):
            self.scopes = scopes
            return self
    k = Key()
    src = gcp_client.workspace_source(k, "public", "admin@acme.com", session=_Session([_Resp(200, {})]))
    assert k.subject == "admin@acme.com" and k.scopes == [gcp_client.DIRECTORY_SCOPE]
    assert isinstance(src, gcp_client.ApiReadSource)
    with pytest.raises(gcp_client.GcpClientError, match="domain-wide delegation"):
        gcp_client.workspace_source(object(), "public", "admin@acme.com")
    with pytest.raises(gcp_client.GcpClientError, match="domain-wide delegation"):
        gcp_client.workspace_source(Key(), "public", "")


def test_the_plugin_session_carries_the_reads_and_opts_into_workspace_only_when_told(monkeypatch):
    from providers import gcp_plugin

    class Cred:
        service_account_email = "scanner@acme-sec.iam.gserviceaccount.com"

        def with_subject(self, s):
            return self

        def with_scopes(self, s):
            return self
    monkeypatch.setattr(gcp_client, "credential", lambda env, method, **kw: Cred())
    monkeypatch.setattr(gcp_client, "ApiReadSource",
                        lambda cred, env, **kw: ("reads", env))
    monkeypatch.setattr(gcp_client, "workspace_source",
                        lambda cred, env, subject, **kw: ("workspace", subject))
    base = {"environment": "public", "auth_method": "service_account_key",
            "credential_ref": "secretsmanager://gcp/key", "root_scope_uid": F.ORG_SCOPE,
            "trust_binding": {"service_account_email": Cred.service_account_email}}
    s = gcp_plugin.open_session(base, lambda ref: '{"type":"service_account"}', assets=F.FakeAssets({}))
    assert s.reads == ("reads", "public") and s.workspace is None and s.workspace_customer == ""
    opted = dict(base, trust_binding={**base["trust_binding"], "workspace_customer_id": "C01abcdef",
                                      "workspace_admin_subject": "admin@acme.com"})
    s2 = gcp_plugin.open_session(opted, lambda ref: '{"type":"service_account"}', assets=F.FakeAssets({}))
    assert s2.workspace == ("workspace", "admin@acme.com") and s2.workspace_customer == "C01abcdef"
    # federation cannot delegate: the opt-in is ignored rather than attempted
    wif = dict(opted, auth_method="workload_identity_federation", credential_ref=None,
               trust_binding={**opted["trust_binding"], "audience": "//iam.googleapis.com/x"})
    s3 = gcp_plugin.open_session(wif, lambda ref: "", assets=F.FakeAssets({}), assertion=lambda: "t")
    assert s3.workspace is None and s3.workspace_customer == ""
