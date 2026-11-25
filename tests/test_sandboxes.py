"""deploy/sandboxes: the live-validation estates say what they plant, truthfully.

Held here, offline (applying a sandbox is the owner's act, never a test's):

* every check the README's table names is a registered check of that sandbox's provider;
* every sandbox the table names has its Terraform, and that Terraform names the check it
  plants (a comment beside the resource), so the two cannot drift apart;
* the Terraform pins exact provider versions and never configures a remote backend or a
  credential value, so applying it is the owner's choice of account and nothing more.
"""
from __future__ import annotations

import os
import re

import pytest

from engine import aws_checkdef as D
from engine import azure_checks, gcp_checks, oracle_checks  # noqa: F401  (registers them)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SANDBOXES = os.path.join(ROOT, "deploy", "sandboxes")
PROVIDER = {"gcp": "gcp", "azure": "azure", "oracle": "oracle"}


def _table():
    text = open(os.path.join(SANDBOXES, "README.md"), encoding="utf-8").read()
    return re.findall(r"^\| `(gcp|azure|oracle)` \| `([A-Z]+-[A-Z]+-\d+)` \|", text, re.M)


def test_the_table_names_registered_checks():
    rows = _table()
    assert len(rows) >= 10
    for sandbox, cid in rows:
        assert cid in D.for_provider(PROVIDER[sandbox]), (sandbox, cid)


@pytest.mark.parametrize("sandbox", sorted(PROVIDER))
def test_each_sandbox_plants_what_the_table_says(sandbox):
    tf = open(os.path.join(SANDBOXES, sandbox, "main.tf"), encoding="utf-8").read()
    named = {cid for sb, cid in _table() if sb == sandbox}
    assert named and all(cid in tf for cid in named), named - {c for c in named if c in tf}


@pytest.mark.parametrize("sandbox", sorted(PROVIDER))
def test_the_terraform_pins_versions_and_holds_no_credential(sandbox):
    tf = open(os.path.join(SANDBOXES, sandbox, "main.tf"), encoding="utf-8").read()
    versions = re.findall(r'(?<!required_)version\s*=\s*"([^"]+)"', tf)   # provider pins
    assert versions and all(v.startswith("= ") for v in versions), versions
    assert "backend " not in tf
    assert not re.search(r"(client_secret|password|private_key)\s*=\s*\"", tf)
