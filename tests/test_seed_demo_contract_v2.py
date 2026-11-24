"""The local demo's AWS accounts carry what a contract v2 scan records.

deploy/local/seed_demo.py builds its two AWS graphs by hand, so on its own it would never
show the federation facts or the Identity Center groups a real scan now records by
default. It runs the scanner's own parser and collector over the documents and answers
AWS would return instead. Held here, so a change to either cannot leave the demo quietly
empty or shaped differently from a scan:

* every demo role carries ``federated_trusts``, and the CI role's record names its one
  pinned GitHub subject;
* the prod account holds an Identity Center instance whose every read completed, a
  provisioned group with its external id and assignment, and a local group without one;
* the cross-cloud stitch reads Identity Center as read, lists the CI subject as pinned
  (no internet path), and the provisioned group as an open boundary, never a path,
  because no connected directory holds its id;
* the per-account attack paths are what they were.
"""
from __future__ import annotations

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from engine import cnapp_stitch                                         # noqa: E402


def _seed():
    spec = importlib.util.spec_from_file_location(
        "seed_demo", os.path.join(ROOT, "deploy", "local", "seed_demo.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    graphs = {mod.DEV: mod._dev_graph(), mod.PROD: mod._prod_graph()}
    for g in graphs.values():
        mod._federation_facts(g)
    mod._identity_center(graphs[mod.PROD], mod.PROD)
    return mod, graphs


def test_every_demo_role_carries_its_federation_facts():
    mod, graphs = _seed()
    facts = {n["id"]: n["props"].get("federated_trusts")
             for g in graphs.values() for n in g.nodes("IAMRole")}
    assert None not in facts.values(), facts
    assert facts[mod.GITHUB_ROLE] == [{
        "issuer": "token.actions.githubusercontent.com",
        "subjects": ["repo:acme/payments-api:ref:refs/heads/main"], "patterns": [],
        "other_conditions": []}]
    assert all(v == [] for k, v in facts.items() if k != mod.GITHUB_ROLE)


def test_the_prod_account_reads_identity_center_whole():
    mod, graphs = _seed()
    g = graphs[mod.PROD]
    (inst,) = g.nodes("IdentityCenterInstance")
    assert inst["props"]["groups_read"] is True and inst["props"]["assignments_read"] is True
    assert inst["props"]["gaps"] == []
    groups = {n["props"]["name"]: n["props"] for n in g.nodes("IdentityCenterGroup")}
    assert groups["platform-admins"]["external_ids"] == ["3f6e2a91-8c4d-4b7a-9e15-6d2c8f0b4a73"]
    assert groups["platform-admins"]["assignments"] == [
        {"account": mod.PROD, "permission_set": "DataAccess"}]
    assert groups["local-auditors"]["external_ids"] == []
    assert not graphs[mod.DEV].nodes("IdentityCenterInstance")


def test_the_cross_cloud_view_reads_it_as_a_scan_would():
    mod, graphs = _seed()
    res = cnapp_stitch.analyze({a: g.to_dict() for a, g in graphs.items()}, {})
    assert res.identity_center == {"read": True, "instances": 1, "gaps": []}
    assert res.aws_without_facts == []
    (subject,) = res.subjects
    assert subject["internet_exposed"] is False and subject["trusted_by"] == [mod.GITHUB_ROLE]
    (boundary,) = [b for b in res.boundaries if b.basis == cnapp_stitch.BASIS_SCIM]
    assert "platform-admins" in boundary.name
    assert not [e for e in res.edges if e.basis == cnapp_stitch.BASIS_ASSIGNMENT]


def test_the_per_account_paths_are_unchanged():
    mod, graphs = _seed()
    assert [len(mod._paths(g)) for g in (graphs[mod.DEV], graphs[mod.PROD])] == [2, 0]
