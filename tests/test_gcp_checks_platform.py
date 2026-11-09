"""The platform check slice (GKE / serverless / logging / AI additions) over the fake Cloud
Asset Inventory.

The parametrised test puts each new check in front of a configured, a misconfigured and an
unstated resource and requires PASS, FAIL and WARN (or FAIL) respectively, so a check can
neither invent a PASS from silence nor fail a resource for what it never said. The rest
pins the judgements that are not a single field: the secret-in-environment heuristic
(names only, references excluded), the maintenance exclusion against the collection time,
Autopilot's node-level verdicts, the sink destination against the visible projects, and
the metric-and-alert pairs beyond CIS judged per project.
"""
import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_platform as P                                       # noqa: E402
from engine import gcp_checks as C, gcp_inventory as I                   # noqa: E402
from engine import gcp_checks_gke, gcp_checks_logging, gcp_checks_serverless  # noqa: E402

NEW_IDS = (
    [f"GCP-GKE-{n}" for n in range(20, 34)]
    + ["GCP-FN-05", "GCP-FN-06", "GCP-FN-07", "GCP-FN-08", "GCP-RUN-05", "GCP-RUN-06",
       "GCP-GAE-02", "GCP-GAE-03", "GCP-CB-02", "GCP-CB-03", "GCP-CB-04", "GCP-CB-05"]
    + [f"GCP-LOG-{n}" for n in range(13, 24)]
    + [f"GCP-AI-{n:02d}" for n in range(8, 16)]
)


def _verdict(cid, row, *, collected_at=F.COLLECTED_AT, scope=F.SCOPE, projects=None):
    family = C.CHECKS[cid][0]
    snap = I.Snapshot(scope_uid=scope, rows={family: [row]}, projects=projects or [F.PROJECT],
                      project_ids={F.PROJECT: F.PROJECT_ID}, collected_at=collected_at)
    for mod in C._MODULES:
        if hasattr(mod, "bind"):
            mod.bind(snap)
    rec = I.normalize(snap)[family][0]
    return C.CHECKS[cid][1](rec)


def _status(cid, row, **kw):
    return _verdict(cid, row, **kw)[0]


def _with(builder, **fields):
    """A base-builder asset whose resource data is widened by ``fields``."""
    a = copy.deepcopy(builder)
    a["resource"]["data"].update(fields)
    return a


def _without(a, *keys):
    a = copy.deepcopy(a)
    for k in keys:
        a["resource"]["data"].pop(k, None)
    return a


GOOD = P.gke_platform_cluster("c")
BAD = P.gke_platform_cluster("c", hardened=False)
BARE = F.gke_cluster("c")                       # the base builder: none of the new fields
FN_GOOD, FN_BAD = P.function_platform("f"), P.function_platform("f", hardened=False)
RUN_GOOD, RUN_BAD = P.run_platform("s"), P.run_platform("s", hardened=False)
NB_GOOD, NB_BAD = P.notebook_platform("n"), P.notebook_platform("n", hardened=False)
CB_GOOD, CB_BAD = P.build_trigger_platform("t"), P.build_trigger_platform("t", hardened=False)
NB_BARE = F.notebook("n")

CASES = [
    # id, configured, misconfigured, unstated (None when the family has no unstated shape)
    ("GCP-GKE-20", GOOD, BAD,
     _without(_with(BARE, networkConfig={"datapathProvider": "LEGACY_DATAPATH"}), "privateClusterConfig")),
    ("GCP-GKE-21", GOOD, BAD, _without(BARE, "privateClusterConfig")),
    ("GCP-GKE-22", GOOD, BAD, _without(BARE, "nodePools")),
    ("GCP-GKE-23", GOOD, BAD, BARE),
    ("GCP-GKE-24", GOOD, BAD, BARE),
    ("GCP-GKE-25", GOOD, BAD, BARE),
    ("GCP-GKE-26", GOOD, BAD, BARE),
    ("GCP-GKE-27", GOOD, BAD, _without(BARE, "nodePools")),
    ("GCP-GKE-28", GOOD, BAD, None),
    ("GCP-GKE-29", GOOD, BAD, BARE),
    ("GCP-GKE-30", GOOD, F.gke_cluster("c", logging=False), None),
    ("GCP-GKE-31", GOOD, BAD, None),
    ("GCP-GKE-32", GOOD, BAD, BARE),
    ("GCP-GKE-33", GOOD, BAD, None),
    ("GCP-FN-05", FN_GOOD, FN_BAD, None),
    ("GCP-FN-06", FN_GOOD, FN_BAD, None),
    ("GCP-FN-07", FN_GOOD, FN_BAD, _without(F.function("f"), "runtime")),
    ("GCP-FN-08", FN_GOOD, FN_BAD, F.function("f")),
    ("GCP-RUN-05", RUN_GOOD, RUN_BAD, None),
    ("GCP-RUN-06", RUN_GOOD, RUN_BAD, F.run_service("s")),
    ("GCP-GAE-02", P.appengine_version("s", "v1"), P.appengine_version("s", "v1", security_level="SECURE_OPTIONAL"),
     _without(P.appengine_version("s", "v1"), "handlers")),
    ("GCP-GAE-03", P.appengine_version("s", "v1"), P.appengine_version("s", "v1", runtime="nodejs10"),
     _without(P.appengine_version("s", "v1"), "runtime")),
    ("GCP-CB-02", CB_GOOD, CB_BAD, None),
    ("GCP-CB-03", CB_GOOD, CB_BAD, None),
    ("GCP-CB-04", CB_GOOD, CB_BAD, F.build_trigger("t")),
    ("GCP-CB-05", CB_GOOD, CB_BAD, None),
    ("GCP-LOG-20", P.sink_to("s", f"bigquery.googleapis.com/projects/{F.PROJECT_ID}/datasets/d"),
     P.sink_to("s", "pubsub.googleapis.com/projects/other-org-project/topics/t"), F.log_sink("s")),
    ("GCP-LOG-21", P.log_bucket_cmek("b"), F.log_bucket("b"), None),
    ("GCP-LOG-22", F.log_bucket("_Default"), F.log_bucket("_Default", retention_days=30),
     _without(F.log_bucket("_Default"), "retentionDays")),
    ("GCP-LOG-23", P.default_sink(), P.default_sink(exclusions=({"name": "x", "filter": "severity<ERROR"},)),
     _with(P.default_sink(), disabled=True)),
    ("GCP-AI-08", NB_GOOD, NB_BARE, None),
    ("GCP-AI-09", NB_GOOD, NB_BAD, None),
    ("GCP-AI-10", NB_GOOD, NB_BAD, NB_BARE),
    ("GCP-AI-11", P.vertex_model("m"), P.vertex_model("m", kms=None), None),
    ("GCP-AI-12", P.vertex_dataset("d"), P.vertex_dataset("d", kms=None), None),
    ("GCP-AI-13", NB_GOOD, NB_BAD, None),
    ("GCP-AI-14", NB_GOOD, NB_BAD, None),
    ("GCP-AI-15", F.enabled_service("generativelanguage.googleapis.com", state="DISABLED"),
     F.enabled_service("generativelanguage.googleapis.com"),
     _without(F.enabled_service("generativelanguage.googleapis.com"), "state")),
]


@pytest.mark.parametrize("cid,good,bad,unstated", CASES, ids=[c[0] for c in CASES])
def test_each_check_on_a_configured_a_misconfigured_and_an_unstated_resource(cid, good, bad, unstated):
    assert _status(cid, good) == "PASS", _verdict(cid, good)
    assert _status(cid, bad) == "FAIL", _verdict(cid, bad)
    if unstated is not None:
        assert _status(cid, unstated) in ("WARN", "FAIL"), f"{cid}: silence must not pass: {_verdict(cid, unstated)}"


def test_every_new_record_check_has_a_case_and_the_project_checks_are_registered():
    record_ids = {c[0] for c in CASES}
    for cid in NEW_IDS:
        assert cid in C.DEFS, cid
        if cid in C.CHECKS:
            assert cid in record_ids, f"{cid} has no configured/misconfigured case"
        else:
            assert cid in C.PROJECT_CHECKS, cid
    assert {c for c in NEW_IDS if c in C.PROJECT_CHECKS} == {f"GCP-LOG-{n}" for n in range(13, 20)}


def test_the_existing_ids_were_not_renumbered():
    for cid, what in (("GCP-GKE-19", "intranode"), ("GCP-FN-04", "SECURE_OPTIONAL"),
                      ("GCP-RUN-04", "Binary Authorization"), ("GCP-GAE-01", "Identity-Aware Proxy"),
                      ("GCP-CB-01", "legacy Cloud Build service account"), ("GCP-LOG-12", "Cloud Asset Inventory"),
                      ("GCP-AI-07", "customer-managed encryption")):
        assert what.lower() in C.DEFS[cid].risk.lower(), cid


# ── GKE ───────────────────────────────────────────────────────────────────────
def test_autopilot_passes_the_node_level_checks_and_says_gke_manages_them():
    auto = P.gke_platform_cluster("a", autopilot=True)
    for cid in ("GCP-GKE-20", "GCP-GKE-23", "GCP-GKE-27"):
        status, msg = _verdict(cid, auto)
        assert status == "PASS" and "Autopilot" in msg, (cid, msg)
    # the boot-disk key and the kubelet port are the customer's to set on Autopilot too
    assert _verdict("GCP-GKE-22", auto) == ("PASS", "Autopilot node boot disks on a customer-managed key")
    assert _status("GCP-GKE-29", auto) == "PASS"
    bare_auto = F.gke_cluster("a", autopilot=True)
    assert _status("GCP-GKE-22", bare_auto) == "WARN"
    assert _status("GCP-GKE-29", bare_auto) == "WARN"


def test_vpc_native_is_implied_by_dataplane_v2_or_private_nodes_and_routes_fail():
    assert _status("GCP-GKE-20", F.gke_cluster("c")) == "PASS"                      # DPv2 + private nodes
    routes = _with(F.gke_cluster("c", private_nodes=False, dataplane_v2=False), ipAllocationPolicy={})
    assert _status("GCP-GKE-20", routes) == "FAIL"
    explicit = _with(F.gke_cluster("c"), ipAllocationPolicy={"useRoutes": True})
    assert _status("GCP-GKE-20", explicit) == "FAIL", "an explicit routes-based policy wins over the implication"


def test_a_maintenance_exclusion_is_judged_against_the_collection_time_and_only_when_it_blocks_upgrades():
    assert _status("GCP-GKE-28", BAD) == "FAIL"
    assert _status("GCP-GKE-28", BAD, collected_at=0.0) == "WARN", "no collection time: not judged"
    assert _status("GCP-GKE-28", GOOD) == "PASS", "an exclusion that ended is not a block"
    minor_only = copy.deepcopy(BAD)
    excl = minor_only["resource"]["data"]["maintenancePolicy"]["window"]["maintenanceExclusions"]
    excl["freeze-forever"]["maintenanceExclusionOptions"]["scope"] = "NO_MINOR_UPGRADES"
    assert _status("GCP-GKE-28", minor_only) == "PASS", "patches still apply under NO_MINOR_UPGRADES"
    unscoped = copy.deepcopy(BAD)
    del unscoped["resource"]["data"]["maintenancePolicy"]["window"]["maintenanceExclusions"]["freeze-forever"]["maintenanceExclusionOptions"]
    assert _status("GCP-GKE-28", unscoped) == "FAIL", "the API's default scope is NO_UPGRADES"


def test_the_kubelet_read_only_port_falls_back_to_the_cluster_default_per_pool():
    c = F.gke_cluster("c")
    assert _status("GCP-GKE-29", c) == "WARN"
    c = _with(c, nodePoolDefaults={"nodeConfigDefaults": {"nodeKubeletConfig": {"insecureKubeletReadonlyPortEnabled": True}}})
    assert _status("GCP-GKE-29", c) == "FAIL"
    c["resource"]["data"]["nodePools"][0]["config"]["kubeletConfig"] = {"insecureKubeletReadonlyPortEnabled": False}
    assert _status("GCP-GKE-29", c) == "PASS", "the pool's own setting wins over the cluster default"


def test_node_auto_provisioning_off_passes_and_each_weak_default_is_named():
    off = _with(F.gke_cluster("c"), autoscaling={"enableNodeAutoprovisioning": False})
    assert _status("GCP-GKE-23", off) == "PASS"
    status, msg = _verdict("GCP-GKE-23", BAD)
    assert status == "FAIL"
    for part in ("default service account", "auto-upgrade", "Secure Boot"):
        assert part in msg


def test_workload_logging_accepts_the_legacy_kubernetes_service():
    legacy = _without(F.gke_cluster("c"), "loggingConfig", "monitoringConfig")
    legacy["resource"]["data"]["loggingService"] = "logging.googleapis.com/kubernetes"
    assert _status("GCP-GKE-30", legacy) == "PASS"
    legacy["resource"]["data"]["loggingService"] = "none"
    assert _status("GCP-GKE-30", legacy) == "FAIL"


# ── serverless ────────────────────────────────────────────────────────────────
def test_the_secret_heuristic_matches_names_excludes_references_and_never_records_a_value():
    names = gcp_checks_serverless.secret_env_names
    assert names({"DB_PASSWORD": "literal-value-for-test-1234"}) == ["DB_PASSWORD"]
    assert names({"api_key": "literal-value-for-test-1234", "X_TOKEN": "literal-value-for-test-1234"}) == ["X_TOKEN", "api_key"]
    # references to a secret, not the secret
    assert names({"DB_PASSWORD_SECRET_NAME": "db-password", "TOKEN_TTL": "3600", "KEY_PATH": "/var/run/key.pem",
                  "API_KEY_HEADER": "X-Api-Key-Header-Name", "JWT_ALGORITHM": "RS256-literal"}) == []
    # a Secret Manager reference, a template, a placeholder, a short or numeric value
    assert names({"API_KEY": "projects/p/secrets/k/versions/1", "TOKEN": "${TOKEN}", "PASSWORD": "<set-me>",
                  "SECRET": "short", "PWD": "12345678", "ACCESS_KEY": "changeme"}) == []
    status, msg = _verdict("GCP-FN-06", FN_BAD)
    assert status == "FAIL" and "literal-value" not in msg and "DB_PASSWORD" in msg and "STRIPE_API_KEY" in msg
    status, msg = _verdict("GCP-RUN-06", RUN_BAD)
    assert status == "FAIL" and "literal-value" not in msg and "API_KEY" in msg
    status, msg = _verdict("GCP-CB-05", CB_BAD)
    assert status == "FAIL" and "literal-value" not in msg


def test_a_run_variable_mounted_from_secret_manager_is_not_a_literal():
    assert _verdict("GCP-RUN-06", RUN_GOOD) == ("PASS", "no secret-named variable holds a literal value")


def test_second_generation_functions_are_read_under_service_config():
    v2 = P.function_gen2("f")
    assert _status("GCP-FN-05", v2) == "PASS"
    assert _status("GCP-FN-07", v2) == "PASS"
    assert _verdict("GCP-FN-08", v2) == ("PASS", "maximum 20 instances")
    d = v2["resource"]["data"]
    d["serviceConfig"]["vpcConnectorEgressSettings"] = "PRIVATE_RANGES_ONLY"
    assert _status("GCP-FN-05", v2) == "FAIL", "private-ranges-only leaves internet egress outside the VPC"
    d["buildConfig"]["runtime"] = "python37"
    assert _status("GCP-FN-07", v2) == "FAIL"


def test_only_decommissioned_runtimes_fail_and_java_11_is_not_among_them():
    R = gcp_checks_serverless.DECOMMISSIONED_FUNCTION_RUNTIMES
    assert {"nodejs10", "python37", "python38", "go116", "ruby27", "dotnet3", "php74"} <= R
    assert not {"java11", "java17", "python312", "nodejs20", "go122"} & R
    for rt in ("java11", "python312", "nodejs20"):
        assert _status("GCP-FN-07", _with(F.function("f"), runtime=rt)) == "PASS", rt
    assert "python27" in gcp_checks_serverless.END_OF_SUPPORT_APPENGINE_RUNTIMES
    assert _status("GCP-GAE-03", P.appengine_version("s", "v1", runtime="python39")) == "PASS"


def test_app_engine_application_and_service_records_and_stopped_versions_are_not_judged():
    app = F.appengine_app()
    assert _verdict("GCP-GAE-02", app) == ("PASS", "judged on versions")
    assert _verdict("GCP-GAE-03", app) == ("PASS", "judged on versions")
    stopped = P.appengine_version("s", "v0", runtime="python27", security_level="SECURE_OPTIONAL", serving=False)
    assert _verdict("GCP-GAE-02", stopped) == ("PASS", "version not serving")
    assert _verdict("GCP-GAE-03", stopped) == ("PASS", "version not serving")
    mixed = P.appengine_version("s", "v1")
    mixed["resource"]["data"]["handlers"].append({"urlRegex": "/static", "securityLevel": "SECURE_OPTIONAL",
                                                  "staticFiles": {"path": "static"}})
    status, msg = _verdict("GCP-GAE-02", mixed)
    assert status == "FAIL" and "/static" in msg


def test_build_trigger_verdicts_follow_the_trigger_kind():
    push = CB_GOOD
    assert _verdict("GCP-CB-03", push) == ("PASS", "not a pull-request trigger")
    disabled = _with(CB_BAD, disabled=True)
    for cid in ("GCP-CB-02", "GCP-CB-03", "GCP-CB-04"):
        assert _verdict(cid, disabled) == ("PASS", "trigger disabled"), cid
    external_only = copy.deepcopy(CB_BAD)
    external_only["resource"]["data"]["github"]["pullRequest"]["commentControl"] = \
        "COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY"
    assert _status("GCP-CB-03", external_only) == "PASS"
    tagged = _with(F.build_trigger("t"), triggerTemplate={"tagName": "^v[0-9]+\\.[0-9]+\\.[0-9]+$"})
    assert _status("GCP-CB-04", tagged) == "PASS"
    wide = _with(F.build_trigger("t"), triggerTemplate={"branchName": ".*"})
    assert _status("GCP-CB-04", wide) == "FAIL"
    gen2_repo = _with(F.build_trigger("t"), repositoryEventConfig={"pullRequest": {"branch": "^main$"}})
    assert _status("GCP-CB-03", gen2_repo) == "FAIL", "a 2nd-gen repository PR trigger without comment control"


# ── logging ───────────────────────────────────────────────────────────────────
def test_the_sink_destination_is_judged_against_the_visible_projects():
    L = gcp_checks_logging
    assert L.destination_project("bigquery.googleapis.com/projects/p1/datasets/d") == "p1"
    assert L.destination_project("logging.googleapis.com/projects/123/locations/global/buckets/b") == "123"
    assert L.destination_project("storage.googleapis.com/my-bucket") == ""
    own = P.sink_to("s", f"logging.googleapis.com/projects/{F.PROJECT}/locations/global/buckets/b")
    assert _status("GCP-LOG-20", own) == "PASS", "the project number is visible too"
    foreign = P.sink_to("s", "pubsub.googleapis.com/projects/elsewhere/topics/t")
    status, msg = _verdict("GCP-LOG-20", foreign, scope=F.ORG_SCOPE)
    assert status == "FAIL" and "organization" in msg
    status, msg = _verdict("GCP-LOG-20", foreign)
    assert status == "FAIL" and "scanned scope" in msg
    assert _status("GCP-LOG-20", _with(foreign, disabled=True)) == "PASS"
    assert _status("GCP-LOG-20", F.log_sink("s")) == "WARN", "a bucket destination names no project"


def test_the_metric_and_alert_pairs_beyond_cis_are_judged_per_project():
    estate = F.hardened_estate()
    estate["projects"].append(F.project(F.DEV, F.DEV_ID))
    scan = C.evaluate(I.collect(F.FakeAssets(estate), F.ORG_SCOPE))
    for cid in (f"GCP-LOG-{n}" for n in range(13, 20)):
        rows = {(r.resource.rsplit("/", 1)[1], r.status) for r in scan.results if r.check_id == cid}
        assert rows == {(F.PROJECT, "PASS"), (F.DEV, "FAIL")}, (cid, rows)
    # a metric that watches only creation does not cover creation-or-deletion
    estate["projects"] = [F.project()]
    estate["log_metrics"] = [m for m in estate["log_metrics"] if m["resource"]["data"]["name"] != "sa-changes"]
    estate["log_metrics"].append(F.log_metric("sa-create", 'protoPayload.methodName="google.iam.admin.v1.CreateServiceAccount"'))
    estate["alert_policies"].append(F.alert_policy("alert-sa-create", "sa-create"))
    scan = C.evaluate(I.collect(F.FakeAssets(estate), F.SCOPE))
    assert {r.status for r in scan.results if r.check_id == "GCP-LOG-13"} == {"FAIL"}
    assert {r.status for r in scan.results if r.check_id == "GCP-LOG-14"} == {"PASS"}


def test_the_beyond_cis_pairs_do_not_borrow_the_cis_text_or_a_cis_citation():
    for cid in (f"GCP-LOG-{n}" for n in range(13, 20)):
        d = C.DEFS[cid]
        assert "not in the CIS GCP Foundations set" in d.risk, cid
        assert "CIS-GCP" not in d.compliance, cid
    assert "CIS asks for this pair" in C.DEFS["GCP-LOG-04"].risk


def test_default_bucket_and_default_sink_checks_only_judge_the_default_resources():
    assert _verdict("GCP-LOG-22", F.log_bucket("audit", retention_days=30)) == ("PASS", "not the _Default bucket")
    assert _verdict("GCP-LOG-23", F.log_sink("all-logs")) == ("PASS", "not the _Default sink")
    assert _verdict("GCP-LOG-21", F.log_bucket("_Required")) == ("PASS", "_Required bucket (not configurable)")
    disabled_excl = P.default_sink(exclusions=({"name": "x", "filter": "severity<ERROR", "disabled": True},))
    assert _status("GCP-LOG-23", disabled_excl) == "PASS", "a disabled exclusion drops nothing"


def test_the_hardened_default_sink_does_not_count_as_an_export_of_every_entry():
    estate = F.hardened_estate()
    estate["log_sinks"] = [s for s in estate["log_sinks"] if s["resource"]["data"]["name"] == "_Default"]
    scan = C.evaluate(I.collect(F.FakeAssets(estate), F.SCOPE))
    assert {r.status for r in scan.results if r.check_id == "GCP-LOG-02"} == {"FAIL"}


# ── AI ────────────────────────────────────────────────────────────────────────
def test_managed_runtimes_pass_the_user_managed_notebook_checks():
    rt = F.asset("notebooks.googleapis.com/Runtime",
                 f"//notebooks.googleapis.com/projects/{F.PROJECT_ID}/locations/us-central1/runtimes/r",
                 {"name": "r"})
    for cid in ("GCP-AI-08", "GCP-AI-09", "GCP-AI-10", "GCP-AI-13", "GCP-AI-14"):
        status, msg = _verdict(cid, rt)
        assert status == "PASS" and "managed runtime" in msg, (cid, msg)


def test_notebook_access_modes():
    sa_mode = copy.deepcopy(NB_GOOD)
    sa_mode["resource"]["data"]["metadata"]["proxy-mode"] = "service_account"
    status, msg = _verdict("GCP-AI-10", sa_mode)
    assert status == "PASS" and "service_account" in msg
    assert _status("GCP-AI-10", NB_BAD) == "FAIL"
    assert _status("GCP-AI-10", NB_BARE) == "WARN"


def test_the_gemini_api_check_leaves_other_services_alone():
    assert _verdict("GCP-AI-15", F.enabled_service("cloudasset.googleapis.com")) == ("PASS", "other service")
    assert _status("GCP-AI-15", F.enabled_service("generativelanguage.googleapis.com")) == "FAIL"


def test_every_new_check_passes_and_fails_in_the_exposed_estate_at_project_scope():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    statuses = {}
    for r in C.evaluate(snap).results:
        statuses.setdefault(r.check_id, set()).add(r.status)
    missing = sorted(c for c in NEW_IDS if not {"PASS", "FAIL"} <= statuses.get(c, set()))
    assert missing == [], missing


def test_the_declarations_meet_the_bar():
    for cid in NEW_IDS:
        d = C.DEFS[cid]
        assert len(d.risk) >= 200 and len(d.steps) >= 2 and "gcloud " in d.remediation, cid
        assert d.permissions and d.permissions[0].action.startswith("cloudasset.assets.list"), cid
        text = " ".join((d.remediation, d.risk, d.impact, *d.steps)).lower()
        assert "http://" not in text and "https://" not in text, cid


def test_gke_module_binds_the_collection_time():
    snap = I.Snapshot(scope_uid=F.SCOPE, collected_at=123.0)
    gcp_checks_gke.bind(snap)
    assert gcp_checks_gke._collected_at() == 123.0
