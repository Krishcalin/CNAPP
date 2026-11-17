#!/usr/bin/env python3
"""aws_plugin.py — the AWS provider plugin: "provider zero".

It implements the plugin contract (``engine/cnapp_provider.py``) by running
``AWSLiveScanner`` exactly as the hub always has — same constructor arguments, same
``run()``. AWS is deliberately NOT decomposed into the staged pipeline the other
providers will implement: the scanner's sections build the graph in an order-dependent
way and 125 test files import it directly, so a port would be slow and risky for no gain
(docs/MULTICLOUD_ROADMAP.md §0, §12.1). Neutral pieces are built beside it and AWS moves
onto each only behind a differential test; tests/test_aws_golden_parity.py pins that
scanning through this plugin changes nothing.

Holds no SDK and no network primitive: boto3 lives in the engine, as it always has.
"""
from __future__ import annotations

from typing import Any

from engine import aws_live_scanner as als
from engine.cnapp_provider import ScanRequest


class AwsProvider:
    name = "aws"

    def scan(self, session: Any, request: ScanRequest):
        sc = als.AWSLiveScanner(region=request.region, verbose=False,
                                sections=request.sections, session=session,
                                all_regions=request.all_regions,
                                federation_facts=request.federation_facts,
                                identity_center=request.identity_center)
        sc.run()                      # cnapp_worker traps the engine's sys.exit(2)
        return sc


PROVIDER = AwsProvider()
