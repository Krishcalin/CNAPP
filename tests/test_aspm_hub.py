"""P1.8 / P1.10 through the hub: the code-provenance ledger written by SARIF ingest,
attestation ingest against a configured trust root, the ASPM view per account and per
organisation (visibility-aware), the ``aspm`` report template, the v43 tables, and the
CNAPP_ATTESTATION_TRUST loader."""
import io
import json
import os
import sys
import zipfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

pytest.importorskip("cryptography")

import _attest_fixtures as F                                             # noqa: E402
from engine import aws_ingest, cnapp_aspm as M, cnapp_attest as A        # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService       # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state, aws_state_dialect as dia, cnapp_backend     # noqa: E402

DAY = 86_400
NOW = 1_800_000_000
A1, A2, A3 = "111122223333", "444455556666", "777788889999"   # ws-a, ws-a, ws-b
RURI = f"{A2}.dkr.ecr.us-east-1.amazonaws.com/api"
TASK = f"arn:aws:ecs:us-east-1:{A2}:task/c/abc"
ROLE = f"arn:aws:iam::{A2}:role/api-task"


def runtime_graph(digest=F.DIGEST) -> dict:
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node(TASK, "ECSFargateTask")
    g.add_node(f"{RURI}@{digest}", "ECRImage", repository="api", digest=digest)
    g.add_edge(TASK, f"{RURI}@{digest}", "RUNS_IMAGE")
    g.add_node(ROLE, "IAMRole")
    g.add_edge(TASK, ROLE, "HAS_ROLE")
    g.add_edge("internet", TASK, "EXPOSED_TO")
    g.add_node(f"admin:{A2}", "AdminCapability")
    g.add_edge(ROLE, f"admin:{A2}", "CAN_PRIVESC_TO")
    return g.to_dict()


def sarif(*, n=1, commit=F.COMMIT, repo_uri="https://github.com/acme/api", tool="Opengrep",
          complete=True, vcp=True, rule="py.sqli"):
    run = {"tool": {"driver": {"name": tool, "rules": [
        {"id": rule, "name": "SQL injection", "properties": {
            "tags": ["external/cwe/cwe-089"], "security-severity": "9.5"}}]}},
        "results": [{"ruleId": rule, "level": "error", "message": {"text": "SQL injection"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": f"src/app{i}.py"},
                         "region": {"startLine": 10}}}]} for i in range(n)]}
    if vcp:
        run["versionControlProvenance"] = [{"repositoryUri": repo_uri, "revisionId": commit,
                                            "branch": "main"}]
    if not complete:
        run["invocations"] = [{"executionSuccessful": False}]
    return {"version": "2.1.0", "runs": [run]}


class Hub:
    def __init__(self, trust=None, clock=None):
        self.now = [NOW]
        reg = AccountRegistry.open(":memory:")
        self.reg, self.be = reg, reg._be
        ws = WorkspaceStore(reg._be)
        for w in ("ws-a", "ws-b"):
            ws.create_workspace(w, name=w, now_epoch=1)
        self.results = InMemoryResultStore()
        for acct, w in ((A1, "ws-a"), (A2, "ws-a"), (A3, "ws-b")):
            reg.upsert_account(acct, now_epoch=1, role_arn="r", external_id_ref="ssm://x")
            reg.set_onboarding_status(acct, "active", 1)
            reg.bind_account(acct, w, now_epoch=1)
        self.results.put(A1, {"account": A1, "graph_full": SecurityGraph().to_dict(),
                              "attack_paths": [], "finding_catalog": [], "results": []})
        self.results.put(A2, {"account": A2, "graph_full": runtime_graph(),
                              "attack_paths": [], "finding_catalog": [], "results": []})
        reg.record_scan_job(A1, "j1", "done", now_epoch=NOW - DAY, finished_at=NOW - DAY)
        reg.record_scan_job(A2, "j2", "done", now_epoch=NOW - DAY, finished_at=NOW - DAY)
        self.state = aws_state.StateStore(reg._be)
        self.svc = PlatformService(
            registry=reg, results=self.results, hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
            connectors=cc.ConnectorStore(reg._be), state=self.state, workspaces=ws,
            vuln_bundle={"records": [], "epss": {}, "kev": set(), "exploits": set()},
            attestation_trust=trust, clock=clock or (lambda: self.now[0]))

    def ingest(self, acct=A1, **kw):
        return self.svc.ingest_document(acct, doc=sarif(**kw))


@pytest.fixture()
def key():
    return F.ec_key()


@pytest.fixture()
def hub(key):
    return Hub(trust=F.trust(F.key_entry(key, "ci-release")))


# ── the ledger ingest writes ─────────────────────────────────────────────────
def test_sarif_provenance_records_the_scan_and_where_each_finding_was_seen(hub):
    res = hub.ingest(n=2)
    assert res["code_scans"] == [{"tool": "opengrep", "repo": F.REPO, "commit": F.COMMIT,
                                  "ref": "main", "complete": True}]
    (scan,) = hub.state.list_code_scans(A1)
    assert scan["repo"] == F.REPO and scan["commit"] == F.COMMIT and scan["complete"]
    assert scan["finding_count"] == 2
    sights = hub.state.list_code_sightings(A1)
    assert len(sights) == 2 and {s["commit"] for s in sights} == {F.COMMIT}


def test_a_clean_run_is_recorded_so_it_can_verify_a_fix(hub):
    hub.ingest(n=0)
    (scan,) = hub.state.list_code_scans(A1)
    assert scan["finding_count"] == 0 and scan["complete"]


def test_an_incomplete_run_is_recorded_as_incomplete(hub):
    hub.ingest(n=0, complete=False)
    assert hub.state.list_code_scans(A1)[0]["complete"] is False


def test_a_run_that_names_no_repository_records_nothing(hub):
    res = hub.ingest(vcp=False)
    assert res["code_scans"] == [] and hub.state.list_code_sightings(A1) == []


def test_the_request_fills_in_provenance_the_sarif_does_not_carry(hub):
    res = hub.svc.ingest_document(A1, doc=sarif(vcp=False),
                                  source_repo="https://github.com/acme/api.git",
                                  source_commit=F.COMMIT.upper(), source_ref="main")
    assert res["code_scans"][0]["repo"] == F.REPO
    assert res["code_scans"][0]["commit"] == F.COMMIT


@pytest.mark.parametrize("kw, match", [
    ({"source_repo": "https://github.com/other/x"}, "versionControlProvenance names"),
    ({"source_commit": F.COMMIT2}, "disagrees"),
])
def test_a_request_that_disagrees_with_the_sarif_is_refused(hub, kw, match):
    with pytest.raises(ValueError, match=match):
        hub.svc.ingest_document(A1, doc=sarif(), **kw)


@pytest.mark.parametrize("kw, match", [
    ({"source_repo": "https://github.com/acme/api", "source_commit": "main"}, "full commit id"),
    ({"source_commit": F.COMMIT}, "needs source_repo"),
    ({"source_repo": "  "}, "does not name a repository"),
])
def test_a_commit_that_moves_or_names_no_code_is_refused(hub, kw, match):
    with pytest.raises(ValueError, match=match):
        hub.svc.ingest_document(A1, doc=sarif(vcp=False), **kw)


def test_two_repositories_in_one_run_record_neither():
    doc = sarif()
    doc["runs"][0]["versionControlProvenance"].append(
        {"repositoryUri": "https://github.com/acme/other", "revisionId": F.COMMIT2})
    parsed = aws_ingest.parse_document(doc)
    assert parsed.code_runs[0]["repo"] == "" and parsed.sast[0].repo == ""
    assert any("2 repositories" in n for n in parsed.notes)


def test_a_revision_that_is_not_a_commit_is_noted_and_not_recorded():
    parsed = aws_ingest.parse_document(sarif(commit="v1.2.0"))
    assert parsed.code_runs[0]["repo"] == F.REPO and parsed.code_runs[0]["commit"] == ""
    assert any("not a full commit id" in n for n in parsed.notes)


def test_the_weakness_id_does_not_change_with_the_commit():
    a = aws_ingest.parse_document(sarif(commit=F.COMMIT)).sast[0]
    b = aws_ingest.parse_document(sarif(commit=F.COMMIT2)).sast[0]
    assert aws_ingest.sast_weakness_id(a) == aws_ingest.sast_weakness_id(b)


def test_the_same_document_for_two_commits_is_two_scans(hub):
    hub.svc.ingest_document(A1, doc=sarif(vcp=False), source_repo=F.REPO_URI,
                            source_commit=F.COMMIT)
    hub.svc.ingest_document(A1, doc=sarif(vcp=False), source_repo=F.REPO_URI,
                            source_commit=F.COMMIT2)
    assert sorted(s["commit"] for s in hub.state.list_code_scans(A1)) == [F.COMMIT, F.COMMIT2]


# ── attestations ─────────────────────────────────────────────────────────────
def test_an_attestation_signed_by_a_configured_key_is_verified(hub, key):
    out = hub.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), key))
    assert out["status"] == A.VERIFIED and out["verified_by"] == "ci-release"
    assert out["this_upload"]["verified"] is True
    assert out["subjects"][0]["digest"] == F.DIGEST
    assert out["sources"][0] == dict(out["sources"][0], repo=F.REPO, commit=F.COMMIT,
                                     admitted=True)


def test_without_a_trust_root_everything_is_unverified_and_says_so():
    h = Hub(trust=None)
    out = h.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), F.ec_key()))
    assert out["status"] == A.UNVERIFIED and out["reason"] == A.NO_TRUST_ROOT


def test_a_stripped_reupload_never_erases_an_earlier_verification(hub, key):
    env = F.envelope(F.statement_v1(), key)
    hub.svc.ingest_attestation(A1, doc=env)
    out = hub.svc.ingest_attestation(A1, doc=dict(env, signatures=[]))
    assert out["status"] == A.VERIFIED and out["this_upload"]["verified"] is False


def test_removing_the_key_unverifies_on_the_next_read_without_reingest(hub, key):
    hub.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), key))
    hub.svc._attestation_trust = F.trust(F.key_entry(F.ec_key(), "rotated"))
    out = hub.svc.list_attestations(A1)
    (row,) = out["attestations"]
    assert out["attestations_total"] == 1 and out["attestations_truncated"] is False
    assert row["status"] == A.UNVERIFIED and row["reason"] == A.KEY_RETIRED


def test_purge_ingest_clears_the_provenance_tables(hub, key):
    hub.ingest()
    hub.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), key))
    removed = hub.state.purge_ingest(A1)
    assert {"code_scans", "code_sightings", "attestations"} <= set(removed)
    assert hub.state.list_attestations(A1) == [] and hub.state.list_code_scans(A1) == []


# ── the join, end to end ─────────────────────────────────────────────────────
def test_a_finding_built_into_an_image_running_on_a_path_ranks_first(hub, key):
    """Code scanned in account A1, the image attested there, the image RUNNING in A2: the
    organisation view joins across the two (same workspace)."""
    hub.ingest()
    hub.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), key))
    org = hub.svc.org_aspm(workspace_id="ws-a")
    (f,) = org["findings"]
    assert f["tier"] == M.TIER_ON_PATH and f["verified"] is True
    assert f["workloads"][0]["node_id"] == TASK and f["workloads_total"] == 1
    assert org["joins"]["verified"] == 1
    # the account view of A1 alone sees no running workload: built, and A1 observed fresh
    (g,) = hub.svc.aspm(A1)["findings"]
    assert g["tier"] == M.TIER_BUILT


def test_without_an_attestation_the_finding_is_provenance_unknown(hub):
    hub.ingest()
    (f,) = hub.svc.org_aspm(workspace_id="ws-a")["findings"]
    assert f["tier"] == M.TIER_UNKNOWN and "no attestation" in f["tier_reason"]


def test_an_unverified_attestation_raises_the_tier_and_is_labelled(hub):
    hub.ingest()
    hub.svc.ingest_attestation(A1, doc=F.statement_v1())               # unsigned
    (f,) = hub.svc.org_aspm(workspace_id="ws-a")["findings"]
    assert f["tier"] == M.TIER_ON_PATH and f["verified"] is False


def test_a_stale_runtime_scan_does_not_make_a_finding_running(hub, key):
    hub.ingest()
    hub.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), key))
    hub.now[0] = NOW + 30 * DAY
    (f,) = hub.svc.org_aspm(workspace_id="ws-a")["findings"]
    assert f["tier"] == M.TIER_UNKNOWN and "last seen running" in f["tier_reason"]


def test_the_join_reads_the_latest_graph_never_a_stored_tier(hub, key):
    hub.ingest()
    hub.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), key))
    assert hub.svc.org_aspm(workspace_id="ws-a")["findings"][0]["tier"] == M.TIER_ON_PATH
    hub.results.put(A2, {"account": A2, "graph_full": runtime_graph(F.DIGEST2),
                         "attack_paths": []})                            # redeployed
    assert hub.svc.org_aspm(workspace_id="ws-a")["findings"][0]["tier"] == M.TIER_BUILT


def test_the_join_never_crosses_a_workspace(hub, key):
    """The image runs in A2 (ws-a). The same code posted to A3 (ws-b) never sees it."""
    hub.svc.ingest_document(A3, doc=sarif())
    hub.svc.ingest_attestation(A3, doc=F.envelope(F.statement_v1(), key))
    out = hub.svc.org_aspm(workspace_id="ws-b")
    assert out["accounts"] == [A3]
    assert out["findings"][0]["tier"] != M.TIER_ON_PATH
    assert A2 not in json.dumps(out)


def test_a_restricted_member_sees_only_their_groups_accounts(hub, key):
    hub.ingest()
    hub.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), key))
    vis = hub.svc.workspaces.visibility
    g = vis.create_group("ws-a", {"name": "only-a1", "members": [A1]})
    vis.set_restriction("ws-a", "alice", [g["group_id"]])
    out = hub.svc.org_aspm(workspace_id="ws-a",
                           visible=hub.svc.visibility_for("alice", "ws-a"))
    assert out["accounts"] == [A1] and A2 not in json.dumps(out)
    assert out["findings"][0]["tier"] == M.TIER_BUILT      # A2's runtime is not theirs
    assert out["visibility"]["restricted"] is True


def test_a_fix_verified_by_a_later_complete_scan_closes_the_clock(hub):
    hub.ingest()
    hub.now[0] = NOW + 2 * DAY
    hub.ingest(n=0, commit=F.COMMIT2)
    v = hub.svc.aspm(A1)
    (f,) = v["findings"]
    assert f["status"] == "resolved" and f["remediation_verified"]
    assert f["sla"]["state"] == "closed-in-sla"
    assert v["sla"]["closure"]["in_sla"] == 1


def test_a_repository_that_stopped_being_scanned_is_not_evaluated(hub):
    hub.ingest()
    hub.now[0] = NOW + 45 * DAY
    v = hub.svc.aspm(A1)
    (f,) = v["findings"]
    assert f["status"] == "open" and not f["remediation_verified"]
    kra = {m["id"]: m for m in v["kra"]["metrics"]}
    assert kra["CODE-A"]["verdict"] == "NOT_ESTABLISHED"
    assert v["repos"][0]["fresh"] is False and "no complete scan since" in v["repos"][0]["stale_reason"]


def test_the_view_caps_its_lists_and_declares_it(hub, monkeypatch):
    monkeypatch.setattr(type(hub.svc), "ASPM_FINDINGS_CAP", 2)
    hub.ingest(n=3)
    v = hub.svc.aspm(A1)
    assert len(v["findings"]) == 2 and v["findings_total"] == 3 and v["findings_truncated"]


def test_no_state_store_is_a_runtime_error_not_an_empty_view():
    h = Hub()
    h.svc.state = None
    with pytest.raises(RuntimeError):
        h.svc.aspm(A1)


# ── the report ───────────────────────────────────────────────────────────────
def _docx_text(content: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        return "".join(z.read(n).decode("utf-8", "replace") for n in z.namelist()
                       if n.endswith(".xml"))


def test_the_aspm_report_renders_and_states_what_is_not_established(hub, key):
    hub.ingest()
    hub.svc.ingest_attestation(A1, doc=F.statement_v1())
    for fmt in ("docx", "pdf"):
        rep = hub.svc.build_report("aspm", fmt, account_id=A1)
        assert rep["content"] and rep["filename"].endswith("aspm-20270115." + fmt)
    text = _docx_text(hub.svc.build_report("aspm", "docx", account_id=A1)["content"])
    for phrase in ("Code to runtime", "Not established", "Key risk indicators",
                   "Mean time to remediate", "UNVERIFIED attestation", "Runtime observations"):
        assert phrase in text, phrase
    # a withheld figure is a reason, never a dash or a blank
    from engine import cnapp_doc, cnapp_report
    doc = cnapp_report.build_document("aspm", hub.svc.report_inputs("aspm", account_id=A1),
                                      scope_label="x", generated_at="t")
    cells = [c for b in doc.blocks if isinstance(b, cnapp_doc.Table) for r in b.rows for c in r]
    assert cells and not [c for c in cells if c.strip() in ("", "-", "—", "–",
                                                            "None", "nan")]


def test_the_org_aspm_report_reads_only_scanned_visible_accounts(hub, key):
    hub.ingest()
    vis = hub.svc.workspaces.visibility
    g = vis.create_group("ws-a", {"name": "only-a1", "members": [A1]})
    vis.set_restriction("ws-a", "carol", [g["group_id"]])
    inputs = hub.svc.report_inputs("aspm", workspace_id="ws-a",
                                   visible=hub.svc.visibility_for("carol", "ws-a"))
    assert inputs["aspm"]["accounts"] == [A1] and A2 not in json.dumps(inputs)


def test_without_a_state_store_the_aspm_input_is_named_unavailable():
    h = Hub()
    h.svc.state = None
    inputs = h.svc.report_inputs("aspm", account_id=A1)
    assert "no state store" in inputs["unavailable"]["aspm"]
    from engine import cnapp_report
    doc = cnapp_report.build_document("aspm", inputs, scope_label="x", generated_at="t")
    assert any("not available: this hub has no state store" in getattr(b, "text", "")
               for b in doc.blocks)


# ── the API ──────────────────────────────────────────────────────────────────
fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient                               # noqa: E402
from hub import cnapp_api                                                # noqa: E402
from hub.cnapp_api import Principal                                      # noqa: E402


def client(hub, role, ws="ws-a"):
    p = Principal(subject="u-" + role, memberships={ws: role})
    c = TestClient(cnapp_api.create_app(hub.svc, current_principal=lambda: p),
                   raise_server_exceptions=False)
    c.headers.update({"X-Workspace-Id": ws})
    return c


def test_the_routes_ingest_list_and_serve_the_view(hub, key):
    ing = client(hub, "ingest")
    r = ing.post(f"/accounts/{A1}/ingest", json={
        "doc": sarif(vcp=False), "source_repo": F.REPO_URI, "source_commit": F.COMMIT})
    assert r.status_code == 200 and r.json()["code_scans"][0]["repo"] == F.REPO
    r = ing.post(f"/accounts/{A1}/attestations",
                 json={"attestation": F.envelope(F.statement_v1(), key)})
    assert r.status_code == 200 and r.json()["status"] == "verified"
    aud = client(hub, "auditor")
    assert aud.get(f"/accounts/{A1}/attestations").json()["attestations"][0]["status"] == "verified"
    v = aud.get(f"/accounts/{A1}/aspm").json()
    assert v["findings"][0]["tier"] == M.TIER_BUILT
    o = aud.get("/org/aspm")
    assert o.status_code == 200 and o.json()["findings"][0]["tier"] == M.TIER_ON_PATH


def test_a_non_provenance_attestation_is_a_400_and_a_viewer_cannot_post(hub):
    ing = client(hub, "ingest")
    st = dict(F.statement_v1(), predicateType="https://cyclonedx.org/bom")
    r = ing.post(f"/accounts/{A1}/attestations", json={"attestation": st})
    assert r.status_code == 400 and "not SLSA provenance" in r.json()["detail"]
    r = client(hub, "auditor").post(f"/accounts/{A1}/attestations",
                                    json={"attestation": F.statement_v1()})
    assert r.status_code == 403


def test_another_tenants_account_is_a_404_on_every_aspm_route(hub):
    c = client(hub, "admin")
    for method, url in (("POST", f"/accounts/{A3}/attestations"),
                        ("GET", f"/accounts/{A3}/attestations"),
                        ("GET", f"/accounts/{A3}/aspm")):
        assert c.request(method, url, json={"attestation": {}}).status_code == 404


def test_a_bad_source_commit_is_a_400_not_a_stored_guess(hub):
    r = client(hub, "ingest").post(f"/accounts/{A1}/ingest", json={
        "doc": sarif(vcp=False), "source_repo": F.REPO_URI, "source_commit": "main"})
    assert r.status_code == 400 and "full commit id" in r.json()["detail"]


# ── schema v43 ───────────────────────────────────────────────────────────────
def test_v43_tables_exist_in_both_dialects():
    pg = "\n".join(dia.POSTGRES_DDL)
    for t in dia.ASPM_TABLES:
        assert f"CREATE TABLE IF NOT EXISTS {t}(" in aws_state.ASPM_DDL
        assert f"CREATE TABLE IF NOT EXISTS {t}(" in pg
    assert aws_state.SCHEMA_VERSION >= 40
    assert "first_epoch BIGINT NOT NULL" in pg.split("code_scans(", 1)[1]
    assert set(dia.ASPM_TABLES) <= set(aws_state.StateStore.INGEST_TABLES)


def test_the_v43_tables_are_created_on_an_open_that_finds_them_missing(tmp_path):
    url = f"sqlite:///{tmp_path / 'old.db'}"
    be = cnapp_backend.backend_for(url)
    be.raw.executescript("DROP TABLE code_scans; DROP TABLE code_sightings; "
                         "DROP TABLE attestations;")
    be.raw.execute(f"PRAGMA user_version={aws_state.SCHEMA_VERSION}")
    be.raw.commit()
    be.close()
    be = cnapp_backend.backend_for(url)
    names = {r[0] for r in be.raw.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert set(dia.ASPM_TABLES) <= names
    be.close()


# ── the trust-root loader ────────────────────────────────────────────────────
def test_the_trust_loader_reads_json_or_a_file_and_fails_loudly(tmp_path, key):
    from hub import cnapp_server
    cfg = {"keys": [F.key_entry(key, "ci")]}
    assert cnapp_server._load_attestation_trust({}).configured is False
    assert cnapp_server._load_attestation_trust(
        {"CNAPP_ATTESTATION_TRUST": json.dumps(cfg)}).keys[0].name == "ci"
    p = tmp_path / "trust.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    assert cnapp_server._load_attestation_trust({"CNAPP_ATTESTATION_TRUST": str(p)}).configured
    with pytest.raises(ValueError, match="neither JSON nor a readable JSON file"):
        cnapp_server._load_attestation_trust({"CNAPP_ATTESTATION_TRUST": str(tmp_path / "x")})
    with pytest.raises(ValueError, match="no PEM public key"):
        cnapp_server._load_attestation_trust(
            {"CNAPP_ATTESTATION_TRUST": json.dumps({"keys": [{"name": "x"}]})})


# ── adversarial review ───────────────────────────────────────────────────────
def test_reordered_results_never_make_an_unchanged_weakness_read_as_fixed(hub):
    """Without target_resource a document is owned onto a node named after its FIRST
    result's path. The next scan, with its results in another order, files the same two
    weaknesses under another node. They are the same findings, still open."""
    hub.ingest(n=2)
    hub.now[0] = NOW + DAY
    doc = sarif(n=2, commit=F.COMMIT2)
    doc["runs"][0]["results"].reverse()
    hub.svc.ingest_document(A1, doc=doc)
    rows = hub.state.account_sast_rows(A1)
    assert len({r["node_id"] for r in rows}) == 2 and len(rows) == 4      # two owner nodes
    v = hub.svc.aspm(A1)
    assert v["counts"] == {"findings": 2, "open": 2, "resolved": 0, "suppressed_included": 0}
    assert all(len(f["node_ids"]) == 2 for f in v["findings"])


def test_a_clean_pull_request_scan_does_not_fix_the_default_branch(hub):
    hub.ingest()                                                      # branch main
    hub.now[0] = NOW + DAY
    pr = sarif(n=0, commit=F.COMMIT2)
    pr["runs"][0]["versionControlProvenance"][0]["branch"] = "refs/pull/9/merge"
    hub.svc.ingest_document(A1, doc=pr)
    (f,) = hub.svc.aspm(A1)["findings"]
    assert f["status"] == "open" and f["remediation_verified"]
    hub.now[0] = NOW + 2 * DAY
    main = sarif(n=0, commit=F.COMMIT2)
    main["runs"][0]["versionControlProvenance"][0]["branch"] = "refs/heads/main"
    res = hub.svc.ingest_document(A1, doc=main)
    (f,) = hub.svc.aspm(A1)["findings"]
    assert f["status"] == "resolved"
    assert f["resolved_by"] == [{"tool": "opengrep", "epoch": NOW + 2 * DAY, "ref": "main",
                                 "doc_id": res["doc_id"]}]


# ── bounded reads (adversarial pass) ─────────────────────────────────────────
def _statement_for(i: int) -> dict:
    st = F.statement_v1()
    st["subject"] = [{"name": "ghcr.io/acme/other", "digest": {"sha256": "%064x" % (i + 1)}}]
    return st


def test_the_attestation_list_is_capped_and_says_so(hub, key):
    """An ingest token can post attestations without end. The list an auditor reads is the
    newest ones under a cap, with the total beside it: never a silent prefix."""
    hub.svc.ATTESTATIONS_CAP = 3
    for i in range(5):
        hub.now[0] = NOW + i
        hub.svc.ingest_attestation(A1, doc=F.envelope(_statement_for(i), key))
    out = hub.svc.list_attestations(A1)
    assert len(out["attestations"]) == 3
    assert out["attestations_total"] == 5 and out["attestations_truncated"] is True
    # newest first: the cap drops the oldest
    assert [a["last_epoch"] for a in out["attestations"]] == [NOW + 4, NOW + 3, NOW + 2]


def test_a_view_that_did_not_read_every_attestation_says_so_on_the_findings_it_could_not_place(
        hub, key):
    """The join reads the newest attestations under a cap. When the one that places a
    finding fell outside it, the finding is 'unknown' (never 'not running'), the reason
    names the cap, and the totals say how many were read of how many."""
    hub.ingest()
    hub.svc.ingest_attestation(A1, doc=F.envelope(F.statement_v1(), key))
    hub.svc.ATTESTATIONS_CAP = 2
    for i in range(3):
        hub.now[0] = NOW + 1 + i
        hub.svc.ingest_attestation(A1, doc=F.envelope(_statement_for(i), key))
    v = hub.svc.org_aspm(workspace_id="ws-a")
    at = v["attestations"]
    assert at["stored"] == 4 and at["total"] == 2 and at["truncated"] is True
    f = v["findings"][0]
    assert f["tier"] == M.TIER_UNKNOWN
    assert "2 attestation(s) in scope were not read" in f["tier_reason"]
    assert f["verified_tier"] is None and "newest 2 of 4" in at["statement"]
    # and with the cap lifted the same data places it
    hub.svc.ATTESTATIONS_CAP = 5000
    assert hub.svc.org_aspm(workspace_id="ws-a")["findings"][0]["tier"] == M.TIER_ON_PATH
