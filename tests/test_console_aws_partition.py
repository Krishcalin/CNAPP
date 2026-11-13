"""P0.9 — the console's AWS partition table is the engine's.

``frontend/src/lib/awsPartition.ts`` is what the onboarding wizard offers; the hub decides
from ``engine/aws_partition.py``. A partition the console offers that the hub does not serve
would be refused at onboarding, and one the hub serves that the console omits could not be
onboarded from the console at all, so the two are held equal here (the same discipline as
``tests/test_console_scopes.py`` for scope grammar).
"""
from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import aws_partition as P                                    # noqa: E402

TS = open(os.path.join(ROOT, "frontend", "src", "lib", "awsPartition.ts"),
          encoding="utf-8").read()

_ENTRY = re.compile(r"\{\s*id:\s*'([a-z-]+)',\s*label:\s*'[^']*',\s*defaultRegion:\s*'([a-z0-9-]+)',"
                    r"\s*regions:\s*\[([^\]]*)\],\s*consoleHost:\s*'([a-z0-9.-]+)'\s*\}", re.S)


def _ts_table():
    out = {}
    for pid, default, regions, host in _ENTRY.findall(TS):
        out[pid] = (default, tuple(re.findall(r"'([a-z0-9-]+)'", regions)), host)
    return out


def test_the_console_offers_exactly_the_partitions_the_hub_serves():
    table = _ts_table()
    assert set(table) == set(P.PARTITIONS), table
    for pid, (default, regions, host) in table.items():
        p = P.PARTITIONS[pid]
        assert default == p.default_region, pid
        assert regions == p.regions, pid
        assert host == p.console_host, pid


def test_the_wizard_sends_the_region_and_builds_the_partition_role_arn():
    wizard = open(os.path.join(ROOT, "frontend", "src", "components", "OnboardWizard.tsx"),
                  encoding="utf-8").read()
    assert "region })" in wizard and "scannerRoleArn(accountId, region)" in wizard
    assert "arn:aws:iam::${accountId}" not in wizard
