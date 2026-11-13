"""Fixture rows for the API inventory slice (parity plan P6.1, engine/gcp_apis): one API
Gateway gateway in each estate, so the ``api_gateways`` family has a record to page through
and the inventory an entry to build. No check reads the family, and no path goes through
a gateway, so the rest of the estate's verdicts are untouched."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fake_gcp as F                                                    # noqa: E402

GATEWAY_HOST = "orders-gw-1a2b3c4d.uc.gateway.dev"


def gateway(name: str = "orders-gw", host: str = GATEWAY_HOST) -> dict:
    full = f"projects/{F.PROJECT_ID}/locations/us-central1/gateways/{name}"
    return F.asset("apigateway.googleapis.com/Gateway", f"//apigateway.googleapis.com/{full}",
                   {"name": full, "displayName": name, "state": "ACTIVE",
                    "defaultHostname": host,
                    "apiConfig": f"projects/{F.PROJECT}/locations/global/apis/orders/configs/v1"})


HARDENED = {"api_gateways": lambda: [gateway()]}
EXPOSED: dict = {}             # the hardened gateway carries over into the exposed estate
