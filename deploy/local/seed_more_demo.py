#!/usr/bin/env python3
"""Seed the LOCAL stack with MORE synthetic data: three further AWS accounts, a denser
Azure tenant beside a second one, and a second Kubernetes cluster. Builds on the two
accounts seed_demo.py writes and the tenant + cluster seed_azure_demo.py scans; run those
first (or not: nothing here depends on them).

    # from the repo root, with the stack up:
    docker compose -f deploy/local/docker-compose.yml run --rm seed-more

AWS. Three accounts are onboarded and scanned through the hub's REAL job path (a queued
scan job, ``cnapp_worker.run_scan_job``, the AWS plugin, ``AWSLiveScanner``,
``serialize_scanner``, the result store, the lifecycle fold), with only the boto3 session
swapped for the golden harness's fake (tests/_fake_aws.py over tests/_golden_estate.py,
re-keyed to each account id). So every finding, graph node and attack path is what the
engine itself emits over that estate, the one tests/test_aws_golden_parity.py pins.

  * 333333333333  staging   the "exposed" estate (an internet-facing instance whose
                            role escalates to admin, an MFA-less user, an old key ...)
  * 444444444444  sandbox   the "empty" estate: an account with no resources at all. It
                            still fails the account-level checks (root MFA, CloudTrail,
                            alternate contacts, EBS default encryption, ...), because an
                            empty account is not a hardened one
  * 555555555555  prod-eu   scanned TWICE on first seeding, empty first and exposed
                            second, so the lifecycle store holds NEW findings, a posture
                            drop and a drift digest ("what changed since last scan"). A
                            re-run re-scans only the current (exposed) state, so the
                            trend keeps its one drop rather than a sawtooth

Each scan waits on the fake's credential report the way the engine does (about 20 s), so
the AWS half takes a couple of minutes. Nothing here calls AWS.

Azure and Kubernetes. The GA gate's synthetic estate (tests/_synthetic_azure.py) is
built denser for the Contoso tenant seed_azure_demo.py created (up to three of every
toxic path instead of one), and a SECOND tenant, Fabrikam, is built from another seed
and re-keyed to a tenant id of its own. The second Kubernetes cluster is the K8s
plugin's "exposed" cluster (a finding for nearly every K8S- check) carrying Fabrikam's
workload-identity pods, federated on an issuer of its own, so the cross-cloud path (#5,
pod -> service account -> managed identity -> Owner) exists from BOTH clusters.

Idempotent: re-running re-scans the same accounts and scopes (prod-eu's earlier state
is not replayed). DEV ONLY: the connections carry a placeholder credential reference this hub
cannot resolve, so "Validate" on them fails; re-run this script to scan them again.
Delete everything by recreating the overwatch-pgdata volume.
"""
from __future__ import annotations

import copy
import os
import sys
import time
from typing import Any, Dict, List

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in ("/app/demo", os.path.join(_REPO, "tests"), "/app", _REPO):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

WORKSPACE = "ws-default"

# -- AWS ---------------------------------------------------------------------
#: account id -> (alias, the golden estates to scan, in order). Every estate but the
#: last is the account's HISTORY, scanned only the first time the account is seeded.
AWS_ACCOUNTS: Dict[str, tuple] = {
    "333333333333": ("staging (synthetic exposed estate)", ("exposed",)),
    "444444444444": ("sandbox (synthetic empty estate)", ("empty",)),
    "555555555555": ("prod-eu (synthetic, drifting)", ("empty", "exposed")),
}

# -- Azure + Kubernetes ------------------------------------------------------
#: seed_azure_demo.py's tenant, rebuilt denser (it used max_per_shape=1)
SEED_1, DENSITY_1 = 7, 3
#: the second tenant: another seed, re-keyed to its own tenant id and cluster issuer
SEED_2, DENSITY_2 = 11, 2
TENANT_2 = "7b2e9d41-5c6a-4f8e-b3d0-9a1c2e4f6b8d"
CLIENT_1 = "11111111-2222-3333-4444-555555555555"
CLIENT_2 = "66666666-7777-8888-9999-aaaaaaaaaaaa"
ISSUER_2 = "https://oidc.example.invalid/staging-cluster"
API_2 = "https://k8s-staging.example.invalid:6443"


def _rekey(obj: Any, old: str, new: str) -> Any:
    """``obj`` with every occurrence of ``old`` in a string (a key or a value) replaced by
    ``new``. Datetimes, numbers and bytes pass through untouched."""
    if isinstance(obj, str):
        return obj.replace(old, new)
    if isinstance(obj, dict):
        return {_rekey(k, old, new): _rekey(v, old, new) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_rekey(v, old, new) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_rekey(v, old, new) for v in obj)
    return obj


def _merge_objects(*estates: Dict[str, List[dict]]) -> Dict[str, List[dict]]:
    """Kubernetes objects from several fixtures, one object per (kind, namespace, name):
    the first fixture's copy wins."""
    out: Dict[str, List[dict]] = {}
    seen = set()
    for est in estates:
        for kind, items in est.items():
            for obj in items:
                meta = obj.get("metadata") or {}
                key = (kind, meta.get("namespace"), meta.get("name"))
                if key in seen:
                    continue
                seen.add(key)
                out.setdefault(kind, []).append(obj)
    return out


def seed_aws(svc) -> Dict[str, list]:
    from _fake_aws import FakeSession
    from _golden_estate import ACCT, ESTATES
    from hub import cnapp_worker
    from hub.cnapp_service import ScanSpec

    reg = svc.registry
    now = int(time.time())
    current: Dict[str, dict] = {}
    # The session the job runner asks for: the account's re-keyed estate, as the
    # assumed-role session would be. The identity it answers is the account's own.
    svc.session_factory = lambda account_id: FakeSession(current[account_id])
    # One region, like the golden harness: the fake answers DescribeRegions with the
    # model's empty output, so an all-regions sweep would find none.
    spec = ScanSpec(all_regions=False)
    out: Dict[str, list] = {}
    for acct, (alias, estates) in AWS_ACCOUNTS.items():
        reg.upsert_account(acct, now_epoch=now, alias=alias,
                           role_arn=f"arn:aws:iam::{acct}:role/CnappScannerRole",
                           external_id_ref="demo", enabled_regions=["us-east-1"])
        reg.set_onboarding_status(acct, "active", now)
        reg.set_health(acct, "healthy", "synthetic estate (seed_more_demo)", now)
        reg.bind_account(acct, WORKSPACE, now)
        # The account's history is scanned once; a re-run only re-scans its current state.
        if svc.results.get_latest(acct):
            estates = estates[-1:]
        runs = []
        for name in estates:
            current[acct] = _rekey(copy.deepcopy(ESTATES[name]), ACCT, acct)
            # Queue and run at once, in this process: the stack's worker polls every
            # minute and has no fake session, so a job it claimed would fail.
            jobs = svc.trigger_scan([acct], is_superadmin=True)
            ran = [j for j in cnapp_worker.drain_once(svc, spec=spec)
                   if j.get("account_id") == acct and j.get("job_id") in jobs]
            runs.append((name, ran[0] if ran else None))
            job = runs[-1][1] or {}
            payload = svc.results.get_latest(acct) or {}
            fails = sum(1 for r in payload.get("results", []) if r.get("status") == "FAIL")
            print(f"scanned {acct} ({name}): {job.get('status') or 'NOT RUN'} "
                  f"{job.get('error') or ''} / {fails} FAIL, "
                  f"{len(payload.get('attack_paths') or [])} attack path(s), "
                  f"posture {payload.get('posture_score', '?')}")
        out[acct] = runs
    return out


def seed_clouds(svc) -> dict:
    import _fake_azure as FA
    import _fake_k8s as FK
    import _synthetic_azure as SA
    from engine import k8s_source
    from hub import cnapp_scopes, cnapp_secrets, cnapp_worker
    from providers import azure_plugin, k8s_plugin

    def parts(est) -> dict:
        return {"rg": est.rg, "subscriptions": est.subscriptions, "fics": est.fics,
                "containers": est.containers, "entra": est.entra, "cluster": est.cluster}

    t1 = parts(SA.build(SEED_1, max_per_shape=DENSITY_1))
    # The second tenant is re-keyed consistently throughout: its own tenant id, its own
    # cluster issuer, and its own directory identities (the fixture's Global Administrator
    # and domain would otherwise repeat across the two tenants).
    t2 = parts(SA.build(SEED_2, max_per_shape=DENSITY_2))
    for old, new in ((SA.TENANT, TENANT_2), (SA.ISSUER, ISSUER_2),
                     ("admin-1", "admin-f1"), ("contoso", "fabrikam")):
        t2 = _rekey(t2, old, new)
    scope_2 = f"azure.tenant.{TENANT_2}"
    cluster_2 = f"k8s.cluster.{FK.OTHER_UID}"
    placeholder = f"{cnapp_secrets.SCHEME}overwatch/demo-only-not-a-secret"
    ca = k8s_source.ca_fingerprint(FK.CA)
    bodies = {
        SA.SCOPE: {
            "provider": "azure", "environment": "public", "root_scope_kind": "tenant",
            "root_scope_native_id": SA.TENANT, "auth_method": "client_secret",
            "credential_ref": placeholder, "display_name": "Contoso (demo tenant)",
            "trust_binding": {"tenant_id": SA.TENANT, "client_id": CLIENT_1}},
        scope_2: {
            "provider": "azure", "environment": "public", "root_scope_kind": "tenant",
            "root_scope_native_id": TENANT_2, "auth_method": "client_secret",
            "credential_ref": placeholder, "display_name": "Fabrikam (demo tenant)",
            "trust_binding": {"tenant_id": TENANT_2, "client_id": CLIENT_2}},
        SA.CLUSTER_SCOPE: {
            "provider": "kubernetes", "environment": "default", "root_scope_kind": "cluster",
            "root_scope_native_id": FK.UID, "auth_method": "registered_token",
            "credential_ref": placeholder, "display_name": "demo-cluster (demo)",
            "trust_binding": {"api_server": FK.API, "ca_sha256": ca, "distro": "generic"}},
        cluster_2: {
            "provider": "kubernetes", "environment": "default", "root_scope_kind": "cluster",
            "root_scope_native_id": FK.OTHER_UID, "auth_method": "registered_token",
            "credential_ref": placeholder, "display_name": "staging-cluster (demo, k3s)",
            "trust_binding": {"api_server": API_2, "ca_sha256": ca, "distro": "k3s"}},
    }
    store = cnapp_scopes.ScopeStore(svc.scopes._be, resolvable_schemes=(cnapp_secrets.SCHEME,))
    for uid, body in bodies.items():
        if store.get_scope(uid) is None:
            store.create_connection(WORKSPACE, body, created_by="seed_more_demo")

    objects_1 = _merge_objects(FK.builtins(), t1["cluster"])
    objects_2 = _merge_objects(FK.exposed_cluster(), t2["cluster"])
    apis = {
        SA.CLUSTER_SCOPE: FK.FakeApiServer(objects_1, issuer=SA.ISSUER),
        cluster_2: FK.FakeApiServer(objects_2, uid=FK.OTHER_UID, version="v1.31.2+k3s1",
                                    issuer=ISSUER_2),
    }
    tenants = {SA.SCOPE: (SA.TENANT, t1), scope_2: (TENANT_2, t2)}

    def session(plugin, conn, scope_uid):
        if plugin.name == "azure":
            tenant, est = tenants[scope_uid]
            rg = FA.FakeResourceGraph(est["rg"])
            rg.subscriptions = [dict(s) for s in est["subscriptions"]]
            return azure_plugin.AzureSession(
                "public", scope_uid, rg, directory=FA.FakeGraph(est["entra"]),
                tenant_id=tenant, fic_source=FA.FakeFederatedCredentials(est["fics"]),
                container_source=FA.FakeBlobContainers(est["containers"]),
                arm_source=FA.FakeArm(FA.exposed_arm()))
        return k8s_plugin.open_session(conn, lambda ref: "", transport=apis[scope_uid],
                                       scope_uid=scope_uid)

    # Queue and run at once, in this process (see seed_aws).
    svc.scope_session_factory = session
    for uid in bodies:
        svc.trigger_scope_scan(uid, requested_by="seed_more_demo", is_superadmin=True)
    ran = {job["scope_uid"]: job for job in cnapp_worker.drain_once(svc)
           if job.get("scope_uid") in bodies}
    for uid in bodies:
        job = ran.get(uid) or {}
        payload = svc.results.get_latest(uid) or {}
        fails = sorted({r["check_id"] for r in payload.get("results", [])
                        if r.get("status") == "FAIL"})
        paths = [c for c in fails if "-PATH-" in c]
        print(f"scanned {uid}: {job.get('status') or 'NOT RUN'} {job.get('error') or ''}"
              f" / {len(fails)} failing check(s)"
              + (f", toxic paths {', '.join(paths)}" if paths else ""))
    return {"bodies": bodies, "ran": ran,
            "subscriptions": {SA.SCOPE: len(t1["subscriptions"]),
                              scope_2: len(t2["subscriptions"])}}


def main() -> int:
    os.environ.setdefault("CNAPP_DB_URL",
                          "postgresql://overwatch:overwatch-local-only@127.0.0.1:5432/overwatch")
    from hub.cnapp_server import build_service
    svc = build_service()

    aws = seed_aws(svc)
    clouds = seed_clouds(svc)

    not_run = [f"{acct} ({name})" for acct, runs in aws.items()
               for name, job in runs if not job or job.get("status") != "done"]
    not_run += [uid for uid in clouds["bodies"]
                if (clouds["ran"].get(uid) or {}).get("status") != "done"]
    for uid, n in clouds["subscriptions"].items():
        print(f"{uid}: {n} subscriptions")
    cross = svc.cross_cloud_attack_paths(workspace_id=WORKSPACE)
    print(f"cross-cloud paths (pod -> managed identity -> Owner): {len(cross.get('paths') or [])}")
    if not_run:
        print("seed incomplete: these scans did not run here (did the stack's worker "
              "claim them? re-run this script): " + ", ".join(not_run))
        return 1
    print("\nseed complete: open http://127.0.0.1:8080. Cloud Accounts now lists five "
          "accounts, Cloud Connections two tenants and two clusters; the scope switcher "
          "reads each of them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
