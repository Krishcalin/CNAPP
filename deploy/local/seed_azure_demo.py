#!/usr/bin/env python3
"""Seed the LOCAL stack with an Azure tenant and a Kubernetes cluster, so the multi-cloud
side has something to show WITHOUT a real tenant or cluster.

    # from the repo root, with the stack up:
    docker compose -f deploy/local/docker-compose.yml run --rm seed-azure

The tenant is the Azure GA gate's synthetic estate (tests/_synthetic_azure.py) at a fixed
seed: each of the eight toxic paths planted once, beside decoys that each break one link.
It is scanned through the hub's REAL scope-scan path (a queued job, the worker's
``run_scope_job``, the provider plugins, ``serialize_scanner``, the result store), with
only the session swapped for the test fakes. So what the hub serves is what a real scan
of that estate would store, and it is the estate tests/test_azure_gate.py certifies.

What there is to look at:
  * the console's Cloud Connections page: both connections, scanned;
  * ``GET /api/scopes/azure.tenant.<tenant>/findings``: the Azure findings, with
    AZ-PATH-01..08 among them;
  * ``GET /api/org/cross-cloud/attack-paths``: path #5, a pod to its service account to a
    federated managed identity to Owner of a subscription.
In the console, pick the tenant or the cluster in the scope switcher: Overview, Findings,
Attack Paths and Inventory read them, and the organization's Overview rolls them up under
"Posture by cloud" (Platform slice 2). The sample console shows the same estate from
fixtures scripts/gen_scope_samples.py wrote the same way.

DEV ONLY. The two connections carry a placeholder credential reference this hub cannot
resolve (the local stack has no secrets backend), accepted by a scope store opened here for
the purpose. "Validate" on either connection will therefore fail and mark it unhealthy;
re-run this script to scan them again. Nothing here reaches Azure or a cluster.
"""
from __future__ import annotations

import os
import sys

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in ("/app/demo", os.path.join(_REPO, "tests"), "/app", _REPO):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

#: The synthetic estate's seed, so every run seeds the same tenant.
SEED = 7
WORKSPACE = "ws-default"
CLIENT_ID = "11111111-2222-3333-4444-555555555555"


def seed(svc) -> dict:
    import _fake_azure as FA
    import _fake_k8s as FK
    import _synthetic_azure as SA
    from engine import k8s_source
    from hub import cnapp_scopes, cnapp_secrets, cnapp_worker
    from providers import azure_plugin, k8s_plugin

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
    store = cnapp_scopes.ScopeStore(svc.scopes._be, resolvable_schemes=(cnapp_secrets.SCHEME,))
    for uid, body in bodies.items():
        if store.get_scope(uid) is None:
            store.create_connection(WORKSPACE, body, created_by="seed_azure_demo")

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

    # Queue and run at once, in this process: the stack's worker polls every minute and
    # would try a real sign-in with the placeholder credential if it claimed these jobs.
    svc.scope_session_factory = session
    for uid in bodies:
        svc.trigger_scope_scan(uid, requested_by="seed_azure_demo", is_superadmin=True)
    ran = {job["scope_uid"]: job for job in cnapp_worker.drain_once(svc)
           if job.get("scope_uid") in bodies}
    return {"estate": estate, "ran": ran}


def main() -> int:
    os.environ.setdefault("CNAPP_DB_URL",
                          "postgresql://overwatch:overwatch-local-only@127.0.0.1:5432/overwatch")
    from hub.cnapp_server import build_service
    import _synthetic_azure as SA
    svc = build_service()
    out = seed(svc)
    failed = [uid for uid, job in out["ran"].items() if job.get("status") != "done"]
    for uid, job in sorted(out["ran"].items()):
        print(f"scanned {uid}: {job.get('status')} {job.get('error') or ''}".rstrip())
    if failed or len(out["ran"]) != 2:
        print("seed incomplete: a scan did not run here (did the stack's worker claim it? "
              "re-run this script)")
        return 1
    payload = svc.results.get_latest(SA.SCOPE) or {}
    paths = sorted({r["check_id"] for r in payload.get("results", [])
                    if r["status"] == "FAIL" and r["check_id"].startswith("AZ-PATH-")})
    cross = svc.cross_cloud_attack_paths(workspace_id=WORKSPACE)
    print(f"Azure tenant {SA.TENANT}: {len(out['estate'].subscriptions)} subscriptions, "
          f"toxic paths {', '.join(paths)}")
    print(f"cross-cloud paths (path #5): {len(cross.get('paths') or [])}")
    print("seed complete — Cloud Connections in the console; findings at "
          f"/api/scopes/{SA.SCOPE}/findings and /api/org/cross-cloud/attack-paths")
    return 0


if __name__ == "__main__":
    sys.exit(main())
