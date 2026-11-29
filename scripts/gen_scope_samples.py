#!/usr/bin/env python3
"""gen_scope_samples.py — the SAMPLE-mode fixtures for every cloud but AWS, from the REAL hub.

The console's sample mode (VITE_DATA_SOURCE=sample) reads frontend/public/sample/*.json in
place of the hub. The AWS fixtures come from the AWS generators. These come from the Azure
GA gate's synthetic estate (tests/_synthetic_azure.py, seed 7, one of each shape) and the
fake cluster, scanned through the hub's REAL scope-scan path exactly as
deploy/local/seed_azure_demo.py scans them: a queued job, the worker, the provider plugins,
serialize_scanner, the result store. So what the sample console shows for those scopes is
what a live hub would serve for that estate (SAMPLE == LIVE by construction).

The AWS sample accounts are loaded into the same hub from their own fixtures, so the
scope list and the posture-by-cloud view hold every cloud at once.

Writes, under frontend/public/sample/:

  scopes.json                  GET /scopes               every scope, AWS accounts projected
  org_clouds.json              GET /org/clouds           posture by cloud
  org_cross-cloud.json         GET /org/cross-cloud/attack-paths  the join across scopes
  org_clusters.json            GET /org/clusters         the Clusters screen (24-hour window)
  org_clusters_namespaces.json GET /org/clusters/namespaces
  org_clusters_workloads.json  GET /org/clusters/workloads
  scope_<uid>_cluster.json     GET /scopes/{uid}/cluster  the cluster's detail page
  org_coverage.json            GET /org/coverage         what the dashboard covers
  org_compliance_frameworks.json  GET /org/compliance/frameworks
  org_trends.json              GET /org/trends           (7 days)
  org_runtime.json             GET /org/runtime          (24 hours)
  org_dast.json                GET /org/dast
  org_code-secrets.json        GET /org/code-secrets
  org_ai_posture.json          GET /org/ai/posture       AI assets and AI findings
  org_ai_runtime.json          GET /org/ai/runtime       (30 days)
  org_running-vulnerable-images.json  GET /org/running-vulnerable-images
  scope_<uid>_summary.json     GET /scopes/{uid}/summary  } for each scope that holds a scan
  scope_<uid>_catalog.json     GET /scopes/{uid}/catalog  } (the Azure tenant and the
  scope_<uid>_paths.json       GET /scopes/{uid}/paths    } cluster); an unscanned scope
  scope_<uid>_graph.json       GET /scopes/{uid}/graph    } has no file, and the console
                                                           reads that as "not scanned"
  scope_<uid>_code-remediations.json  GET /scopes/{uid}/code-remediations (P1.3: the
                               Azure tenant with a demo IaC repo connected, and the cluster)
  scope_<uid>_paths-proof.json GET /scopes/{uid}/paths/proof  each scanned scope's per-hop
                               proof, by that cloud's own rules
  account_<id>_paths-proof.json  GET /accounts/{id}/paths/proof  each AWS sample account's,
                               from its own fixture graph and paths

    python scripts/gen_scope_samples.py            # regenerate
    python scripts/gen_scope_samples.py --check    # exit 1 if the committed files differ

tests/test_console_scopes.py runs the check, so a change to any of these shapes is a
fixture change too, made here and nowhere else.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Dict

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_REPO, "tests"), _REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

SAMPLE_DIR = os.path.join(_REPO, "frontend", "public", "sample")

#: The synthetic estate's seed, the demo seeder's: the same tenant every run.
SEED = 7
WORKSPACE = "ws-default"
CLIENT_ID = "11111111-2222-3333-4444-555555555555"
#: A fixed clock, so computed_at and the scope rows' timestamps never move.
NOW = 1_700_000_000


def _read(name: str):
    with open(os.path.join(SAMPLE_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def _aws_payload(acct: str):
    """A stored-scan payload for an AWS sample account, from the fixtures the AWS
    generators wrote for it. None when the account has no scan fixtures (two of the
    five sample accounts), which the scope views then report as unscanned."""
    try:
        summary = _read(f"account_{acct}_summary.json")
    except FileNotFoundError:
        return None

    def opt(name, default):
        try:
            return _read(name)
        except FileNotFoundError:
            return default
    return {"account": acct, "region": summary.get("region"),
            "posture_score": summary.get("posture_score"),
            "posture_grade": summary.get("posture_grade"),
            "summary": summary.get("summary", {}),
            "compliance_scorecard": summary.get("compliance_scorecard", {}),
            "graph": summary.get("graph"),
            "coverage": summary.get("coverage"),
            "attack_paths": opt(f"account_{acct}_paths.json", summary.get("attack_paths", [])),
            "choke_points": summary.get("choke_points", []),
            "finding_catalog": opt(f"account_{acct}_findings.json", []),
            "graph_full": opt(f"account_{acct}_graph.json", None)}


def build() -> Dict[str, object]:
    """Every fixture, by file name, from a hub built in memory."""
    import _fake_azure as FA
    import _fake_k8s as FK
    import _synthetic_azure as SA
    from engine import k8s_source
    from hub import cnapp_scopes, cnapp_secrets, cnapp_worker
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from providers import azure_plugin, k8s_plugin

    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    aws_accounts = []
    for a in _read("accounts.json"):
        reg.upsert_account(a["account_id"], now_epoch=NOW, alias=a.get("alias") or "")
        reg.set_onboarding_status(a["account_id"], a.get("onboarding_status") or "active", NOW)
        payload = _aws_payload(a["account_id"])
        if payload:
            results.put(a["account_id"], payload)
            aws_accounts.append(a["account_id"])

    # Connection ids are minted by the store (twelve hex digits of a uuid4 by default);
    # counted here instead, in the same form, so the fixtures are the same bytes on
    # every run.
    counter = iter(range(1, 100))
    store = cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=(cnapp_secrets.SCHEME,),
                                    now=lambda: NOW,
                                    id_gen=lambda: "conn-%012x" % next(counter))
    estate = SA.build(SEED, max_per_shape=1)
    placeholder = f"{cnapp_secrets.SCHEME}overwatch/demo-only-not-a-secret"
    bodies = {
        SA.SCOPE: {
            "provider": "azure", "environment": "public", "root_scope_kind": "tenant",
            "root_scope_native_id": SA.TENANT, "auth_method": "client_secret",
            "credential_ref": placeholder, "display_name": "Contoso (demo tenant)",
            "trust_binding": {"tenant_id": SA.TENANT, "client_id": CLIENT_ID}},
        SA.CLUSTER_SCOPE: {
            "provider": "kubernetes", "environment": "default", "root_scope_kind": "cluster",
            "root_scope_native_id": FK.UID, "auth_method": "registered_token",
            "credential_ref": placeholder, "display_name": "demo-cluster (demo)",
            "trust_binding": {"api_server": FK.API,
                              "ca_sha256": k8s_source.ca_fingerprint(FK.CA),
                              "distro": "generic"}},
    }
    for body in bodies.values():
        store.create_connection(WORKSPACE, body, created_by="gen_scope_samples")

    objects = FK.builtins()
    for kind, items in estate.cluster.items():
        objects.setdefault(kind, []).extend(items)
    api = FK.FakeApiServer(objects, issuer=SA.ISSUER)

    def session(plugin, conn, scope_uid):
        if plugin.name == "azure":
            rg = FA.FakeResourceGraph(estate.rg)
            rg.subscriptions = [dict(s) for s in estate.subscriptions]
            return azure_plugin.AzureSession(
                "public", scope_uid, rg, directory=FA.FakeGraph(estate.entra),
                tenant_id=SA.TENANT, fic_source=FA.FakeFederatedCredentials(estate.fics),
                container_source=FA.FakeBlobContainers(estate.containers),
                arm_source=FA.FakeArm(FA.exposed_arm()))
        return k8s_plugin.open_session(conn, lambda ref: "", transport=api,
                                       scope_uid=scope_uid)

    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
        scopes=store, scope_session_factory=session, clock=lambda: NOW)
    for uid in bodies:
        svc.trigger_scope_scan(uid, requested_by="gen_scope_samples", is_superadmin=True)
    ran = {job["scope_uid"]: job for job in cnapp_worker.drain_once(svc)}
    failed = {uid: job.get("error") for uid, job in ran.items() if job.get("status") != "done"}
    if failed or set(ran) != set(bodies):
        raise SystemExit(f"a sample scan did not complete: {failed or ran}")

    out: Dict[str, object] = {"scopes.json": svc.list_scopes(),
                              "org_clouds.json": svc.clouds(),
                              # the join across every scanned scope (the Cross-Cloud screen)
                              "org_cross-cloud.json": svc.cross_cloud_attack_paths(),
                              # the Clusters screen and its two tabs
                              "org_clusters.json": svc.org_clusters(),
                              "org_clusters_namespaces.json": svc.org_cluster_namespaces(),
                              "org_clusters_workloads.json": svc.org_cluster_workloads()}
    for uid in bodies:
        out[f"scope_{uid}_summary.json"] = svc.scope_summary(uid)
        out[f"scope_{uid}_catalog.json"] = svc.scope_catalog(uid)
        out[f"scope_{uid}_paths.json"] = svc.scope_paths(uid)
        # what was read for each hop, by the scope's own cloud rules (the live route's answer)
        out[f"scope_{uid}_paths-proof.json"] = svc.scope_path_proofs(uid)
        out[f"scope_{uid}_graph.json"] = svc.scope_graph(uid)
        # the Attack Surface screen under a non-AWS scope (attack surface feature 2)
        out[f"scope_{uid}_external-surface.json"] = svc.scope_external_surface(uid)
    # Code-to-cloud (P1.3): the Azure tenant with a demo provisioning repo connected that
    # declares ONE of the estate's failing storage accounts, so the Code Fixes screen shows
    # a traced finding beside untraced ones. Connected last: the views above are the scan's.
    # the cluster's detail page (its 24-hour window), from the same scan
    out[f"scope_{SA.CLUSTER_SCOPE}_cluster.json"] = svc.cluster_detail(SA.CLUSTER_SCOPE)
    _connect_demo_iac(svc, SA.SCOPE, out)
    # the Overview's dashboard panels, after the demo repository is connected
    out.update({"org_coverage.json": svc.org_coverage(),
                "org_compliance_frameworks.json": svc.org_compliance_frameworks(),
                "org_trends.json": svc.org_trends(days=7),
                "org_runtime.json": svc.org_runtime(window_hours=24),
                "org_dast.json": svc.org_dast(),
                "org_code-secrets.json": svc.org_code_secrets(),
                # the AI security dashboard (hub/cnapp_ai_dashboard.py)
                "org_ai_posture.json": svc.org_ai_posture(),
                "org_ai_runtime.json": svc.org_ai_runtime(days=30),
                "org_running-vulnerable-images.json": svc.org_running_vulnerable_images()})
    out[f"scope_{SA.CLUSTER_SCOPE}_code-remediations.json"] = \
        svc.scope_code_remediations(SA.CLUSTER_SCOPE)
    # each AWS sample account's proof, from its own fixture graph and paths
    for acct in aws_accounts:
        out[f"account_{acct}_paths-proof.json"] = svc.path_proofs(acct)
    return out


def _connect_demo_iac(svc, uid: str, out: Dict[str, object]) -> None:
    import re
    target = None
    for e in sorted(svc.scope_catalog(uid)["findings"], key=lambda e: e["check_id"]):
        for r in sorted(e.get("affected") or []):
            m = re.fullmatch(r"/subscriptions/[^/]+/resourcegroups/([^/]+)/providers/"
                             r"microsoft\.storage/storageaccounts/([^/]+)", r)
            if m and e.get("status") == "FAIL":
                target = target or (m.group(1), m.group(2))
    files = {}
    if target:
        files["azure/storage.tf"] = (
            'resource "azurerm_storage_account" "data" {\n'
            f'  name                     = "{target[1]}"\n'
            f'  resource_group_name      = "{target[0]}"\n'
            '  location                 = "westeurope"\n'
            '  account_tier             = "Standard"\n'
            '  account_replication_type = "LRS"\n'
            '}\n')
    svc.connect_iac_source(uid, repo="contoso/infra (demo)", ref="main", files=files)
    out[f"scope_{uid}_code-remediations.json"] = svc.scope_code_remediations(uid)


def _dump(obj) -> str:
    return json.dumps(obj, indent=2) + "\n"


def check(fixtures: Dict[str, object]) -> list:
    """The names whose committed file differs from (or lacks) the freshly built one."""
    stale = []
    for name, obj in fixtures.items():
        path = os.path.join(SAMPLE_DIR, name)
        try:
            with open(path, encoding="utf-8") as f:
                if json.load(f) != json.loads(_dump(obj)):
                    stale.append(name)
        except (FileNotFoundError, ValueError):
            stale.append(name)
    return stale


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    fixtures = build()
    if "--check" in argv:
        stale = check(fixtures)
        if stale:
            print("stale sample fixtures (run python scripts/gen_scope_samples.py):")
            for n in stale:
                print("  " + n)
            return 1
        print(f"{len(fixtures)} scope fixtures are current")
        return 0
    for name, obj in fixtures.items():
        with open(os.path.join(SAMPLE_DIR, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(_dump(obj))
        print(f"wrote {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
