"""P1.8 / P1.10 — the code -> image -> workload join, its tiers, and the SLA and KRAs of
code findings (engine/cnapp_aspm.py). Pure: graphs and rows built here, no hub."""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import aws_kra, aws_sla, cnapp_aspm as M, cnapp_attest as A   # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402

DAY = 86_400
NOW = 1_800_000_000
ACCT = "111122223333"
REPO = "github.com/acme/api"
C1, C2 = "a" * 40, "b" * 40
D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
RURI = f"{ACCT}.dkr.ecr.us-east-1.amazonaws.com/api"
TASK = f"arn:aws:ecs:us-east-1:{ACCT}:task/c/abc"
TASKDEF = f"arn:aws:ecs:us-east-1:{ACCT}:task-definition/api:3"
ROLE = f"arn:aws:iam::{ACCT}:role/api-task"


def graph(*, digest=D1, on_path=True, kind="ECSFargateTask", tag_only=False) -> dict:
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    src = TASK if kind == "ECSFargateTask" else TASKDEF if kind == "ECSTaskDefinition" \
        else f"k8s:pod:arn:aws:eks:us-east-1:{ACCT}:cluster/c:default:api"
    g.add_node(src, kind)
    if tag_only:
        g.add_node(f"{RURI}:latest", "ECRImage", repository="api")
        g.add_edge(src, f"{RURI}:latest", "RUNS_IMAGE", resolved=False)
    else:
        g.add_node(f"{RURI}@{digest}", "ECRImage", repository="api", digest=digest)
        g.add_edge(src, f"{RURI}@{digest}", "RUNS_IMAGE")
    g.add_node(ROLE, "IAMRole")
    g.add_edge(src, ROLE, "HAS_ROLE")
    if on_path:
        g.add_edge("internet", src, "EXPOSED_TO")
        g.add_node(f"admin:{ACCT}", "AdminCapability")
        g.add_edge(ROLE, f"admin:{ACCT}", "CAN_PRIVESC_TO")
    return g.to_dict()


def view(g=None, *, observed=NOW - 3600, account=ACCT, **kw):
    return M.runtime_view(account, graph(**kw) if g is None else g,
                          observed_epoch=observed, now=NOW)


def row(wid="w1", sev="CRITICAL", tool="opengrep", first=NOW - 2 * DAY, **kw) -> dict:
    return dict({"account": ACCT, "node_id": "ingest:image:x", "weakness_id": wid,
                 "severity": sev, "source_tool": tool, "sources": [f"ingest:{tool}"],
                 "rule_id": "r1", "priority_score": 50, "first_ingested_epoch": first}, **kw)


def sighting(wid="w1", commit=C1, repo=REPO, epoch=NOW - 2 * DAY, first=None, ref=""):
    return {"account": ACCT, "node_id": "ingest:image:x", "weakness_id": wid, "repo": repo,
            "commit": commit, "ref": ref, "first_epoch": first or epoch, "last_epoch": epoch}


def scan(epoch, *, complete=True, tool="opengrep", repo=REPO, commit=C1, ref="", doc="d"):
    return {"account": ACCT, "repo": repo, "tool": tool, "commit": commit, "ref": ref,
            "doc_id": doc, "last_epoch": epoch, "complete": complete}


def fact(digest=D1, commit=C1, verified=True, repo=REPO, name=""):
    return {"repo": repo, "commit": commit, "digest": digest, "verified": verified,
            "attestation_id": "sha256:att", "builder_id": "b", "account": ACCT, "name": name,
            "why": "" if verified else "a bare in-toto statement carries no signature"}


def gkey(wid="w1", repo=REPO):
    """The key of a code finding seen in a repository (cnapp_aspm.code_findings)."""
    return f"code:{ACCT}|{wid}|{repo}" if repo else f"row:{M.finding_key(row(wid))}"


def prov(rows, sightings, facts, views):
    groups = M.code_findings(rows, sightings)
    return M.provenance(groups, facts, views)[groups[0]["key"]]


# ── the runtime side ─────────────────────────────────────────────────────────
def test_an_image_digest_is_read_from_the_prop_or_the_id_tail_only():
    assert M.image_digest({"id": "x", "props": {"digest": D1}}) == D1
    assert M.image_digest({"id": f"{RURI}@{D2}", "props": {}}) == D2
    assert M.image_digest({"id": f"arn:aws:ecr:us-east-1:{ACCT}:repository/api/{D2}",
                           "props": {}}) == D2
    assert M.image_digest({"id": f"{RURI}:latest", "props": {"repository": "api"}}) is None
    assert M.image_digest({"id": "x", "props": {"digest": "built from " + D1}}) is None


def test_a_running_task_on_a_path_is_running_on_a_path():
    v = view()
    (w,) = v.by_digest[D1]
    assert v.fresh and w.running and w.on_path and w.kind == "ECSFargateTask"


def test_a_task_definition_is_not_a_running_workload():
    (w,) = view(kind="ECSTaskDefinition").by_digest[D1]
    assert not w.running


def test_a_pod_is_a_running_workload():
    (w,) = view(kind="KubePod").by_digest[D1]
    assert w.running and w.on_path


def test_a_workload_not_reachable_from_the_internet_is_running_but_not_on_a_path():
    (w,) = view(on_path=False).by_digest[D1]
    assert w.running and not w.on_path


def test_a_hop_of_a_stored_ranked_path_is_on_a_path():
    v = M.runtime_view(ACCT, graph(on_path=False), now=NOW, observed_epoch=NOW,
                       attack_paths=[{"nodes": ["internet", TASK, ROLE]}])
    assert v.by_digest[D1][0].on_path


def test_a_tag_keyed_image_never_joins():
    assert view(tag_only=True).by_digest == {}


def test_a_stale_or_undated_scan_is_not_fresh():
    assert not view(observed=NOW - 8 * DAY).fresh
    assert "more than 7 days" in view(observed=NOW - 8 * DAY).reason
    undated = view(observed=None)
    assert not undated.fresh and "cannot be dated" in undated.reason
    none = M.runtime_view(ACCT, None, observed_epoch=NOW, now=NOW)
    assert not none.fresh and not none.has_graph


# ── provenance tiers ─────────────────────────────────────────────────────────
def test_verified_build_running_on_a_path_is_the_top_tier():
    p = prov([row()], [sighting()], [fact()], [view()])
    assert p["tier"] == M.TIER_ON_PATH and p["verified"] is True
    assert p["verified_tier"] == M.TIER_ON_PATH and "verified attestation" in p["reason"]
    assert p["workloads"][0]["node_id"] == TASK


def test_an_unverified_build_may_raise_the_tier_and_says_so():
    p = prov([row()], [sighting()], [fact(verified=False)], [view()])
    assert p["tier"] == M.TIER_ON_PATH and p["verified"] is False
    assert p["verified_tier"] is None and "UNVERIFIED" in p["reason"]


def test_mixed_evidence_reports_what_verified_evidence_alone_establishes():
    g = SecurityGraph.from_dict(graph())
    g.add_node(f"{RURI}@{D2}", "ECRImage", digest=D2)
    g.add_node("arn:task/other", "ECSFargateTask")
    g.add_edge("arn:task/other", f"{RURI}@{D2}", "RUNS_IMAGE")
    p = prov([row()], [sighting()], [fact(D1, verified=False), fact(D2, verified=True)],
             [M.runtime_view(ACCT, g.to_dict(), observed_epoch=NOW, now=NOW)])
    assert p["tier"] == M.TIER_ON_PATH and p["verified"] is False
    assert p["verified_tier"] == M.TIER_RUNNING


def test_no_repository_no_commit_or_no_attestation_is_unknown_never_not_running():
    assert prov([row()], [], [fact()], [view()])["reason"] == M.NO_REPO
    p = prov([row()], [sighting(commit="")], [fact()], [view()])
    assert p["tier"] == M.TIER_UNKNOWN and "no full commit id" in p["reason"]
    p = prov([row()], [sighting(commit=C2)], [fact(commit=C1)], [view()])
    assert p["tier"] == M.TIER_UNKNOWN and "no attestation names a build" in p["reason"]


def test_a_short_commit_never_joins():
    p = prov([row()], [sighting(commit="aaaaaaa")], [fact()], [view()])
    assert p["tier"] == M.TIER_UNKNOWN and p["commits"] == []


def test_a_digest_one_character_off_never_joins():
    near = "sha256:" + "1" * 63 + "2"
    p = prov([row()], [sighting()], [fact(digest=near)], [view()])
    assert p["tier"] == M.TIER_BUILT                 # built, and nothing runs THAT digest


def test_built_verified_and_observed_fresh_is_built_not_seen_running():
    p = prov([row()], [sighting()], [fact(digest=D2)], [view()])
    assert p["tier"] == M.TIER_BUILT and p["verified"] is True


def test_an_unverified_claim_never_lowers_a_finding_below_unknown():
    p = prov([row()], [sighting()], [fact(digest=D2, verified=False)], [view()])
    assert p["tier"] == M.TIER_UNKNOWN and "never lowers" in p["reason"]


def test_a_workload_seen_only_in_a_stale_scan_is_not_running_now():
    p = prov([row()], [sighting()], [fact()], [view(observed=NOW - 30 * DAY)])
    assert p["tier"] == M.TIER_UNKNOWN and "last seen running" in p["reason"]


def test_not_running_is_established_only_when_every_account_was_observed():
    other = view(account="999988887777", observed=NOW - 40 * DAY)
    p = prov([row()], [sighting()], [fact(digest=D2)], [view(), other])
    assert p["tier"] == M.TIER_UNKNOWN and "not observed within the bound" in p["reason"]


def test_a_task_definition_reference_is_built_with_a_note_not_running():
    p = prov([row()], [sighting()], [fact()], [view(kind="ECSTaskDefinition")])
    assert p["tier"] == M.TIER_BUILT and "not proof that anything runs it" in p["reason"]


def test_a_resolved_finding_still_running_is_fixed_but_running():
    rows = [row()]
    out = M.assemble(rows, [sighting(epoch=NOW - 5 * DAY)],
                     [scan(NOW - 5 * DAY), scan(NOW - DAY, commit=C2)],
                     [], [view()], now=NOW)
    assert out["fixed_but_running"] == []       # no attestation -> unknown, not running
    ev = {"status": A.VERIFIED, "attestation_id": "x", "builder_id": "b",
          "subjects": [{"digest": D1}], "sources": [{"repo": REPO, "commit": C1,
                                                    "admitted": True}]}
    out = M.assemble(rows, [sighting(epoch=NOW - 5 * DAY)],
                     [scan(NOW - 5 * DAY), scan(NOW - DAY, commit=C2)],
                     [ev], [view()], now=NOW)
    assert out["fixed_but_running"] == [gkey()]


def test_open_findings_rank_by_tier_then_severity():
    rows = [row("a", sev="CRITICAL"), row("b", sev="LOW"), row("c", sev="HIGH")]
    sights = [sighting("b"), sighting("c", commit=C2)]
    facts = [{"status": A.VERIFIED, "attestation_id": "x", "builder_id": "b",
              "subjects": [{"digest": D1}],
              "sources": [{"repo": REPO, "commit": C1, "admitted": True}]}]
    out = M.assemble(rows, sights, [scan(NOW - 2 * DAY)], facts, [view()], now=NOW)
    order = [(f["weakness_id"], f["tier"]) for f in out["findings"]]
    assert order == [("b", M.TIER_ON_PATH), ("a", M.TIER_UNKNOWN), ("c", M.TIER_UNKNOWN)]


# ── the SLA ──────────────────────────────────────────────────────────────────
def _sla(rows, sightings, scans):
    return M.code_sla(M.code_findings(rows, sightings), scans, now=NOW)


def test_a_later_complete_scan_that_no_longer_reports_it_resolves_it():
    s = _sla([row()], [sighting(epoch=NOW - 5 * DAY)],
             [scan(NOW - 5 * DAY), scan(NOW - 2 * DAY, commit=C2)])
    rec = s[gkey()]
    assert rec["resolved_epoch"] == NOW - 2 * DAY and rec["determined"]
    assert rec["state"].state == aws_sla.CLOSED_IN_SLA


def test_an_incomplete_later_scan_never_resolves():
    s = _sla([row()], [sighting(epoch=NOW - 5 * DAY)],
             [scan(NOW - 5 * DAY), scan(NOW - 2 * DAY, complete=False)])
    assert s[gkey()]["resolved_epoch"] is None


def test_another_engines_scan_never_resolves():
    s = _sla([row()], [sighting(epoch=NOW - 5 * DAY)],
             [scan(NOW - 5 * DAY), scan(NOW - 2 * DAY, tool="checkov")])
    assert s[gkey()]["resolved_epoch"] is None


def test_every_engine_that_reported_it_must_clear_it():
    r = row(sources=["ingest:checkov", "ingest:trivy-misconfig"])
    base = [sighting(epoch=NOW - 5 * DAY)]
    one = _sla([r], base, [scan(NOW - 2 * DAY, tool="checkov")])
    assert one[gkey()]["resolved_epoch"] is None
    both = _sla([r], base, [scan(NOW - 2 * DAY, tool="checkov"),
                            scan(NOW - DAY, tool="trivy-misconfig")])
    assert both[gkey()]["resolved_epoch"] == NOW - DAY


def test_a_repository_that_stopped_being_scanned_has_remediated_nothing():
    s = _sla([row(first=NOW - 60 * DAY)], [sighting(epoch=NOW - 50 * DAY)],
             [scan(NOW - 50 * DAY)])
    rec = s[gkey()]
    assert rec["resolved_epoch"] is None and not rec["determined"]
    assert "no complete opengrep scan of" in rec["coverage"]
    assert rec["state"].is_open


def test_a_fresh_repository_still_reporting_it_is_determined_open():
    s = _sla([row()], [sighting(epoch=NOW - DAY)], [scan(NOW - DAY)])
    rec = s[gkey()]
    assert rec["resolved_epoch"] is None and rec["determined"]


def test_no_repository_is_undetermined():
    rec = _sla([row()], [], [scan(NOW - DAY)])[gkey(repo="")]
    assert not rec["determined"] and "no repository" in rec["coverage"]


def test_a_finding_seen_again_after_a_clean_scan_is_open_again():
    s = _sla([row()], [sighting(epoch=NOW - DAY, first=NOW - 5 * DAY)],
             [scan(NOW - 3 * DAY, commit=C2), scan(NOW - DAY)])
    assert s[gkey()]["resolved_epoch"] is None


def test_a_weakness_in_two_repositories_is_two_findings_each_fixed_on_its_own():
    other = "github.com/acme/fork"
    sights = [sighting(epoch=NOW - 5 * DAY), sighting(repo=other, epoch=NOW - 5 * DAY)]
    s = _sla([row()], sights, [scan(NOW - DAY)])
    assert s[gkey()]["resolved_epoch"] == NOW - DAY
    assert s[gkey(repo=other)]["resolved_epoch"] is None


def test_one_weakness_under_two_owner_nodes_is_one_finding_never_falsely_fixed():
    """A document posted without target_resource is owned onto a node named after its
    first result's path, so the next scan can file the SAME weakness under another node.
    Judged row by row, the old row would read as fixed while the code is unchanged."""
    old = row(node_id="ingest:image:src/a.py", last_seen_epoch=NOW - 5 * DAY)
    new = row(node_id="ingest:image:src/b.py", last_seen_epoch=NOW - DAY)
    sights = [dict(sighting(epoch=NOW - 5 * DAY), node_id="ingest:image:src/a.py"),
              dict(sighting(epoch=NOW - DAY, commit=C2), node_id="ingest:image:src/b.py")]
    groups = M.code_findings([old, new], sights)
    assert [g["key"] for g in groups] == [gkey()]
    assert groups[0]["row"]["node_ids"] == ["ingest:image:src/a.py", "ingest:image:src/b.py"]
    s = M.code_sla(groups, [scan(NOW - 5 * DAY), scan(NOW - DAY, commit=C2)], now=NOW)
    assert s[gkey()]["resolved_epoch"] is None and s[gkey()]["determined"]


def test_a_merged_finding_takes_the_worst_severity_and_the_earliest_detection():
    a = row(sev="MEDIUM", first=NOW - 3 * DAY, node_id="n1", last_seen_epoch=NOW - DAY)
    b = row(sev="CRITICAL", first=NOW - 9 * DAY, node_id="n2", last_seen_epoch=NOW - 2 * DAY,
            sources=["ingest:semgrep"])
    sights = [dict(sighting(), node_id="n1"), dict(sighting(), node_id="n2")]
    (g,) = M.code_findings([a, b], sights)
    assert g["row"]["severity"] == "CRITICAL"
    assert g["row"]["first_ingested_epoch"] == NOW - 9 * DAY
    assert g["row"]["sources"] == ["ingest:opengrep", "ingest:semgrep"]


def test_the_first_detection_is_the_earliest_of_ingest_and_sighting():
    s = _sla([row(first=NOW - 10 * DAY)], [sighting(epoch=NOW - DAY, first=NOW - 20 * DAY)],
             [scan(NOW - DAY)])
    assert s[gkey()]["first_seen_epoch"] == NOW - 20 * DAY


# ── the KRAs ─────────────────────────────────────────────────────────────────
def _kras(rows, sightings, scans, facts=(), views=()):
    out = M.assemble(rows, sightings, scans, list(facts), list(views) or [view()], now=NOW)
    return {m["id"]: m for m in out["kra"]["metrics"]}, out


def test_a_stale_repository_makes_critical_closure_not_established_never_met():
    k, _ = _kras([row(first=NOW - 60 * DAY)], [sighting(epoch=NOW - 50 * DAY)],
                 [scan(NOW - 50 * DAY)])
    assert k["CODE-A"]["verdict"] == aws_kra.NOT_ESTABLISHED
    assert k["CODE-A"]["population"]["not_evaluated"] == 1
    assert "github.com/acme/api" in str(k["CODE-A"]["population"]["reasons"])


def test_a_known_late_closure_is_not_met_whatever_is_unknown():
    rows = [row("late", first=NOW - 40 * DAY), row("stale", first=NOW - 60 * DAY)]
    sights = [sighting("late", epoch=NOW - 40 * DAY), sighting("stale", repo="github.com/o/x",
                                                                epoch=NOW - 60 * DAY)]
    k, _ = _kras(rows, sights, [scan(NOW - 40 * DAY), scan(NOW - DAY, commit=C2),
                                scan(NOW - 60 * DAY, repo="github.com/o/x")])
    assert k["CODE-A"]["verdict"] == aws_kra.NOT_MET


def test_every_critical_closed_in_time_and_nothing_unknown_is_met():
    k, out = _kras([row(first=NOW - 3 * DAY)], [sighting(epoch=NOW - 3 * DAY)],
                   [scan(NOW - 3 * DAY), scan(NOW - DAY, commit=C2)])
    assert k["CODE-A"]["verdict"] == aws_kra.MET
    assert {"CODE-F", "CODE-G"} <= set(k)            # never quoted without its pair


def test_running_on_a_path_is_not_met_only_on_verified_evidence():
    ev = {"status": A.VERIFIED, "attestation_id": "x", "builder_id": "b",
          "subjects": [{"digest": D1}], "sources": [{"repo": REPO, "commit": C1,
                                                    "admitted": True}]}
    k, _ = _kras([row()], [sighting()], [scan(NOW - 2 * DAY)], [ev])
    assert k["CODE-B"]["verdict"] == aws_kra.NOT_MET and k["CODE-B"]["value"] == 1
    unv = dict(ev, status=A.UNVERIFIED)
    k, _ = _kras([row()], [sighting()], [scan(NOW - 2 * DAY)], [unv])
    assert k["CODE-B"]["verdict"] == aws_kra.NOT_ESTABLISHED


def test_provenance_unknown_findings_keep_running_on_path_not_established():
    k, _ = _kras([row()], [], [])
    assert k["CODE-B"]["verdict"] == aws_kra.NOT_ESTABLISHED
    assert k["CODE-B"]["population"]["not_evaluated"] == 1


def test_the_code_closure_kra_is_paired():
    k, out = _kras([row()], [sighting()], [scan(NOW - DAY)])
    metrics = [aws_kra.Metric(aws_kra.CODE_CRITICAL_CLOSURE, None, None, None,
                              aws_kra.Population(0), aws_kra.NOT_ESTABLISHED)]
    assert aws_kra.unpaired(metrics) == ("CODE-F", "CODE-G")
    assert aws_kra.PAIRED_WITH["CODE-A"] == ("CODE-F", "CODE-G")
    assert len(aws_kra.ALL_KRAS) == 7                # the published seven are unchanged


def test_the_dashboard_counts_tiers_severity_age_and_repositories():
    rows = [row("a", sev="CRITICAL", first=NOW - 100 * DAY), row("b", sev="HIGH")]
    out = M.assemble(rows, [sighting("a"), sighting("b")], [scan(NOW - 2 * DAY)], [], [view()],
                     now=NOW)
    assert out["counts"] == {"findings": 2, "open": 2, "resolved": 0, "suppressed_included": 0}
    assert {t["tier"]: t["open"] for t in out["tiers"]}[M.TIER_UNKNOWN] == 2
    assert out["severity"]["CRITICAL"] == 1 and out["severity"]["HIGH"] == 1
    assert {a["bucket"]: a["open"] for a in out["age"]}["over 90 days"] == 1
    (repo,) = out["repos"]
    assert repo["repo"] == REPO and repo["open"] == 2 and repo["fresh"]
    assert out["sla"]["mttr"]["definition"] == aws_sla.MTTR_DEFINITION


def test_a_digest_resolved_from_a_tag_is_not_proof_a_task_runs_it():
    g = SecurityGraph.from_dict(graph())
    for e in g.out_edges(TASK, ["RUNS_IMAGE"]):
        e["props"]["digest_from_tag"] = True
    (w,) = M.runtime_view(ACCT, g.to_dict(), observed_epoch=NOW, now=NOW).by_digest[D1]
    assert not w.running and "resolved from its image tag" in w.label
    p = prov([row()], [sighting()], [fact()],
             [M.runtime_view(ACCT, g.to_dict(), observed_epoch=NOW, now=NOW)])
    assert p["tier"] == M.TIER_BUILT


# ── adversarial review: branches, audit, and the index/manifest digest gap ───
def test_a_pull_request_scanned_clean_does_not_fix_the_default_branch():
    s = _sla([row()], [sighting(epoch=NOW - 5 * DAY, ref="main"),
                       sighting(epoch=NOW - 4 * DAY, ref="refs/pull/7/merge")],
             [scan(NOW - 5 * DAY, ref="main"), scan(NOW - 2 * DAY, ref="refs/pull/7/merge")])
    rec = s[gkey()]
    assert rec["resolved_epoch"] is None and rec["determined"]        # main still has it


def test_the_default_branch_scanned_clean_fixes_it_and_an_abandoned_pr_is_named():
    s = _sla([row(first=NOW - 60 * DAY)],
             [sighting(epoch=NOW - 60 * DAY, ref="refs/pull/7/merge"),
              sighting(epoch=NOW - 5 * DAY, ref="main")],
             [scan(NOW - 60 * DAY, ref="refs/pull/7/merge"), scan(NOW - DAY, ref="main",
                                                                   doc="d-main")])
    rec = s[gkey()]
    assert rec["resolved_epoch"] == NOW - DAY
    assert rec["resolved_by"] == [{"tool": "opengrep", "epoch": NOW - DAY, "ref": "main",
                                   "doc_id": "d-main"}]
    assert rec["disregarded_branches"] == ["refs/pull/7/merge"]


def test_a_branch_still_scanned_and_still_reporting_it_keeps_it_open():
    s = _sla([row()], [sighting(epoch=NOW - 3 * DAY, ref="release"),
                       sighting(epoch=NOW - 5 * DAY, ref="main")],
             [scan(NOW - 3 * DAY, ref="release"), scan(NOW - DAY, ref="main")])
    assert s[gkey()]["resolved_epoch"] is None and s[gkey()]["determined"]


def test_only_stale_branches_is_not_determined():
    s = _sla([row(first=NOW - 90 * DAY)], [sighting(epoch=NOW - 80 * DAY, ref="main")],
             [scan(NOW - 80 * DAY, ref="main"), scan(NOW - DAY, ref="other")])
    rec = s[gkey()]
    assert rec["resolved_epoch"] is None and not rec["determined"]
    assert "scan of main since" in rec["coverage"]


def test_codeql_and_runner_branch_spellings_are_one_branch():
    from engine import aws_ingest
    assert aws_ingest.normalize_ref("refs/heads/main") == aws_ingest.normalize_ref("main")
    assert aws_ingest.normalize_ref("refs/pull/7/merge") == "refs/pull/7/merge"


def test_an_unattested_digest_of_the_same_repository_running_keeps_it_unknown():
    """The attestation names the image INDEX digest; the task reports a per-platform
    manifest digest of the same repository. They never match by digest, and "not running"
    must not be concluded from that."""
    p = prov([row()], [sighting()], [fact(digest=D2, name=f"{RURI}")], [view()])
    assert p["tier"] == M.TIER_UNKNOWN and "per-platform manifests" in p["reason"]


def test_a_running_digest_another_build_explains_does_not_cast_doubt():
    p = prov([row()], [sighting()],
             [fact(digest=D2, name="api"), fact(digest=D1, commit=C2, name="api")],
             [view()])
    assert p["tier"] == M.TIER_BUILT


def test_a_tag_resolved_task_of_the_same_repository_casts_doubt():
    g = SecurityGraph.from_dict(graph())
    for e in g.out_edges(TASK, ["RUNS_IMAGE"]):
        e["props"]["digest_from_tag"] = True
    p = prov([row()], [sighting()], [fact(digest=D1, name="api")],
             [M.runtime_view(ACCT, g.to_dict(), observed_epoch=NOW, now=NOW)])
    assert p["tier"] == M.TIER_UNKNOWN and "an unresolved digest" in p["reason"]


def test_image_repository_strips_host_tag_and_digest():
    assert M.image_repository(f"{RURI}:v2") == "api"
    assert M.image_repository("ghcr.io/Acme/Api@" + D1) == "acme/api"
    assert M.image_repository("team/api") == "team/api"


def test_a_finding_fixed_in_source_still_counts_while_its_build_runs_on_a_path():
    ev = {"status": A.VERIFIED, "attestation_id": "x", "builder_id": "b",
          "subjects": [{"digest": D1}], "sources": [{"repo": REPO, "commit": C1,
                                                    "admitted": True}]}
    k, out = _kras([row()], [sighting(epoch=NOW - 5 * DAY)],
                   [scan(NOW - 5 * DAY), scan(NOW - DAY, commit=C2)], [ev])
    assert out["findings"][0]["status"] == "resolved"
    assert k["CODE-B"]["verdict"] == aws_kra.NOT_MET and k["CODE-B"]["value"] == 1


def test_a_fixed_finding_with_no_evidence_its_build_runs_is_not_counted():
    k, _ = _kras([row()], [sighting(epoch=NOW - 5 * DAY)],
                 [scan(NOW - 5 * DAY), scan(NOW - DAY, commit=C2)])
    assert k["CODE-B"]["population"]["not_evaluated"] == 0
    assert k["CODE-B"]["verdict"] == aws_kra.MET


def test_an_unread_attestation_means_nothing_is_built_and_not_running():
    """Adversarial pass. The hub reads attestations under a cap. One it did not read may
    name ANOTHER image built from the same commit, and that image may be running, so the
    engine must not say 'built, not seen running' on a partial set."""
    repo, commit = "github.com/acme/api", "a" * 40
    fd = [{"key": "k", "account": "a", "weakness_id": "w", "repo": repo, "row": {},
           "rows": [], "sightings": [{"repo": repo, "commit": commit, "last_epoch": 1}]}]
    facts = [{"repo": repo, "commit": commit, "digest": "sha256:" + "1" * 64,
              "name": "acme/api", "verified": True, "attestation_id": "x", "builder_id": "",
              "account": "a", "why": ""}]
    view = M.RuntimeView("a", 100, True, "", {})
    whole = M.provenance(fd, facts, [view])["k"]
    assert whole["tier"] == M.TIER_BUILT
    part = M.provenance(fd, facts, [view], unread_attestations=3)["k"]
    assert part["tier"] == M.TIER_UNKNOWN and part["verified_tier"] is None
    assert "3 attestation(s) in scope were not read" in part["reason"]
