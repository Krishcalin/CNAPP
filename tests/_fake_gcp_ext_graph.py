"""Fixture rows for the access graph and the toxic paths (engine/gcp_graph, GCP-PATH-01..08):
``EXPOSED`` plants every path beside a near-miss that must PASS, so the exposed estate shows
each path check a FAIL and a PASS; ``HARDENED`` adds nothing (the hardened estate has no
exposure to draw). Loaded by ``_fake_gcp._extensions``.

The planted shapes:
  #1 an instance with an external address, admitted by a firewall rule on its tag, running
     as a service account that is owner of the project (and one whose account is only viewer).
  #2 the same account reads the classified bucket (a classified bucket in the other project
     is read by nobody reachable).
  #3 a publicly invocable Cloud Run service whose account is project IAM admin (and one whose
     account holds nothing).
  #4 a public bucket labelled confidential, in the project that does not enforce public
     access prevention (the base estate's public bucket is unlabelled, and sits under a
     project that enforces it).
  #5 a GitHub provider with no attribute condition whose pool is bound to an owner account
     (and a pinned provider).
  #6 a cluster with a public control plane and no authorized networks whose node pool runs
     as an owner account (and one on the plain node account).
  #7 a Cloud SQL instance with a public address, 0.0.0.0/0 authorized and a classification
     label (and one without the label).
  #8 the base estate's organization binding to allUsers (its project node carries none).
"""
from __future__ import annotations

import copy
import os
import sys
from typing import Dict, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fake_gcp as F                                                    # noqa: E402

ZONE = "us-central1-a"
PID = F.PROJECT_ID
ADMIN_SA = "admin-sa@acme-prod.iam.gserviceaccount.com"        # owner of the project
IAMADMIN_SA = "deployer-sa@acme-prod.iam.gserviceaccount.com"  # project IAM admin
WEB_SA = "web-sa@acme-prod.iam.gserviceaccount.com"            # holds nothing
CI_SA = "ci-deploy@acme-prod.iam.gserviceaccount.com"          # owner, reached through federation
#: CI_SA's unique id. Its IAM record is named by it, one of the two name forms Cloud Asset
#: Inventory documents for a service account, so path #5 holds only through the uniqueId join (R-11).
CI_UID = "105123456789012345678"
NODES_ADMIN_SA = "nodes-admin@acme-prod.iam.gserviceaccount.com"
POOL = f"projects/{F.PROJECT}/locations/global/workloadIdentityPools/ci-pool"
CLASSIFIED = {"data_classification": "confidential"}


def _data(a: dict) -> dict:
    return a["resource"]["data"]


def tagged_instance(name: str, *, sa: str, tags=("web",), public_ip: bool = True, **kw) -> dict:
    a = F.instance(name, sa=sa, public_ip=public_ip,
                   scopes=("https://www.googleapis.com/auth/cloud-platform",), **kw)
    _data(a)["tags"] = {"items": list(tags)}
    return a


def wif_provider(name: str, *, issuer: str = "https://token.actions.githubusercontent.com",
                 condition: str = "", state: str = "ACTIVE") -> dict:
    data = {"name": f"{POOL}/providers/{name}", "displayName": name, "state": state,
            "oidc": {"issuerUri": issuer, "allowedAudiences": []},
            "attributeMapping": {"google.subject": "assertion.sub",
                                 "attribute.repository": "assertion.repository"}}
    if condition:
        data["attributeCondition"] = condition
    return F.asset("iam.googleapis.com/WorkloadIdentityPoolProvider",
                   f"//iam.googleapis.com/{POOL}/providers/{name}", data, location="global")


def classified_bucket(name: str, *, public: bool = False) -> dict:
    a = F.bucket(name, labels=dict(CLASSIFIED), pap=None)
    _data(a)["iamConfiguration"]["publicAccessPrevention"] = "inherited"
    return a


def classified_secret(name: str) -> dict:
    a = F.secret(name)
    _data(a)["labels"] = dict(CLASSIFIED)
    return a


def classified_sql(name: str, *, labelled: bool = True) -> dict:
    a = F.sql_instance(name, public_ip=True, authorized=("0.0.0.0/0",))
    if labelled:
        _data(a)["settings"]["userLabels"] = dict(CLASSIFIED)
    return a


def _exposed() -> Dict[str, List[dict]]:
    return {
        "service_accounts": [F.service_account(ADMIN_SA), F.service_account(IAMADMIN_SA),
                             F.service_account(WEB_SA), F.service_account(CI_SA, unique_id=CI_UID),
                             F.service_account(NODES_ADMIN_SA)],
        "resource_manager_iam": [F.project_iam(
            ("roles/owner", f"serviceAccount:{ADMIN_SA}", f"serviceAccount:{CI_SA}",
             f"serviceAccount:{NODES_ADMIN_SA}"),
            ("roles/resourcemanager.projectIamAdmin", f"serviceAccount:{IAMADMIN_SA}"),
            # the near-miss identity: a role with no capability at all (viewer would read
            # every bucket in the project, classified ones included)
            ("roles/logging.logWriter", f"serviceAccount:{WEB_SA}"))],
        # #1 and its near-miss
        "instances": [tagged_instance("bastion-1", sa=ADMIN_SA),
                      tagged_instance("web-public-1", sa=WEB_SA)],
        "firewalls": [F.firewall("allow-ssh-web", sources=("0.0.0.0/0",),
                                 allowed=({"IPProtocol": "tcp", "ports": ["22", "443"]},))],
        # #2: acme-pii is read by bastion-1's owner account; dev-pii is read by ANYONE, because
        # the base estate binds allUsers to roles/viewer on the organization and viewer reads
        # objects. The classified secret in the other project is read through the default
        # compute account, which the base estate binds to editor on the ORGANIZATION and
        # attaches to an exposed instance: the graph finds what the fixture's author did not
        # intend, which is the point of it. web-public-1's log-writer-only account is the PASS.
        # #4 is acme-leak, in acme-dev: a bucket's ``inherited`` public access prevention is
        # the project's organization policy, which acme-dev explicitly does not enforce. In
        # acme-prod, which enforces it, the base estate's public-ACL bucket grants nothing
        # (R-48); the near-miss is dev-open, public beside acme-leak but unlabelled.
        "buckets": [classified_bucket("acme-pii"), F.in_project(classified_bucket("dev-pii"), F.DEV),
                    F.in_project(classified_bucket("acme-leak", public=True), F.DEV),
                    F.in_project(F.bucket("dev-open", pap="inherited"), F.DEV)],
        "secrets": [F.in_project(classified_secret("dev-pii-key"), F.DEV)],
        "bucket_iam": [F.in_project(F.bucket_iam("acme-leak", ("roles/storage.objectViewer", "allUsers")), F.DEV),
                       F.in_project(F.bucket_iam("dev-open", ("roles/storage.objectViewer", "allUsers")), F.DEV)],
        # #3 and its near-miss
        "run_services": [F.run_service("public-admin", sa=IAMADMIN_SA, ingress=None),
                         F.run_service("public-web", sa=WEB_SA, ingress=None)],
        "run_service_iam": [F.run_service_iam("public-admin", ("roles/run.invoker", "allUsers")),
                            F.run_service_iam("public-web", ("roles/run.invoker", "allUsers"))],
        # #5 and its near-miss
        "wif_providers": [wif_provider("github-any"),
                          wif_provider("github-pinned", condition="assertion.repository_owner=='acme'")],
        "service_account_iam": [F.service_account_iam(
            CI_SA, ("roles/iam.workloadIdentityUser", f"principalSet://iam.googleapis.com/{POOL}/*"),
            unique_id=CI_UID)],
        # #6 and its near-miss
        "gke_clusters": [F.gke_cluster("public-cp", authorized=(), node_sa=NODES_ADMIN_SA),
                         F.gke_cluster("public-cp-ok", authorized=())],
        # #7 and its near-miss
        "sql_instances": [classified_sql("pii-db"), classified_sql("open-db", labelled=False)],
    }


def _hardened() -> Dict[str, List[dict]]:
    return {}


def _per_family(build) -> Dict[str, object]:
    return {fam: (lambda fam=fam: copy.deepcopy(build()[fam])) for fam in build()}


HARDENED = _per_family(_hardened)
EXPOSED = _per_family(_exposed)
