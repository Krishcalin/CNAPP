#!/usr/bin/env python3
"""cnapp_signals.py — the provider-neutral detection contract (F12 of
docs/MULTICLOUD_ROADMAP.md).

A detection is a signal some detector raised — GuardDuty, Security Hub, a CloudTrail
rule, Falco, an EDR, MonitorCloud's own sensor, and in Phase 1 Defender for Cloud, Security
Command Center, Cloud Guard and Security Center — normalised into one shape, so that
reachability, incidents, ATT&CK mapping and the timeline treat every cloud's signals
alike. ``aws_cdr.NormalizedDetection`` is this class under its original name: every AWS
normaliser builds it, and the hub restores it from ``cdr_detections`` rows.

WHAT A DETECTION MAY CARRY
--------------------------
* Its fields are a closed set (``tests/test_zero_telemetry.py`` F3), so a field that
  could carry payload is a conscious diff.
* ``evidence`` holds structure and identifiers, never model conversation content.
  ``test_zero_telemetry`` F1 and F2 check that statically: no ingest module reads a
  content key, and every evidence dict is written out field by field. What they cannot
  see is a key that arrives through a pass-through or a re-projection, so the
  constructor refuses a content key as well.

WHAT IS NOT CHECKED HERE
------------------------
``source`` is not validated on construction. The hub rebuilds detections from stored
rows, and ``aws_edr`` builds a transient one from a sensor's vendor name to resolve its
node, so a runtime check would refuse legitimate data. ``SOURCES`` is pinned statically
instead: every source a normaliser writes must be registered here, and every registered
source must be written somewhere (``tests/test_cnapp_signals.py``).

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from engine.cnapp_ref import SHARED

#: Keys whose value is model input or output. Reading one is reading a prompt. Shared
#: with test_zero_telemetry F1, which explains why "text", "message" and "content" are
#: deliberately absent.
CONTENT_KEYS = frozenset({
    "prompt", "prompts", "completion", "completions",
    "input_body", "output_body", "inputbodyjson", "outputbodyjson",
    "inputbody", "outputbody", "prompttext", "completiontext",
    "model_input", "model_output", "modelinput", "modeloutput",
    "invocationinput", "invocationoutput", "inputtext", "outputtext",
    "messages", "arguments", "tool_input", "toolinput",
    "systemprompt", "system_prompt", "user_message", "assistant_message",
})

#: Every source a normaliser writes -> the provider whose signal it is, or SHARED for a
#: detector that runs on any cloud's workloads. A Phase 1 normaliser registers here.
SOURCES = {
    "guardduty": "aws",
    "guardduty-malware": "aws",
    "guardduty-runtime": "aws",
    "securityhub": "aws",
    "cloudtrail": "aws",
    "cloudtrail-ai": "aws",
    "ueba": "aws",                 # baselined from CloudTrail and VPC flow logs
    "scc": "gcp",                  # Security Command Center findings (engine/gcp_cdr)
    # The pushed cloud audit-log rule packs (AccuKnox parity P7.1)
    "azure-activity": "azure",     # Activity Log + Key Vault AuditEvent (azure_cdr_rules)
    "entra": "azure",              # Entra sign-in and audit logs (azure_cdr_rules)
    "gcp-audit": "gcp",            # Cloud Audit Logs, Admin Activity (gcp_cdr_rules)
    "owned-sensor": SHARED,
    "falco": SHARED,
    "crowdstrike": SHARED,
    "ocsf": SHARED,
    "clamav": SHARED,
    "yara": SHARED,
    # Firewall and proxy logs (engine/cnapp_netlog, P7.4). A FortiGate, a PAN-OS firewall
    # or a Squid proxy guards whichever network it is deployed in, so the source belongs
    # to no one cloud; the scope it attaches to must be one whose scan indexes addresses
    # (cnapp_netlog.PROVIDERS), which PlatformService._netlog_provider enforces.
    "fortigate": SHARED,
    "panos": SHARED,
    "squid": SHARED,
}


def is_content_key(key: str) -> bool:
    k = key.lower()
    return k in CONTENT_KEYS or k.replace("-", "_") in CONTENT_KEYS


@dataclass
class Detection:
    id: str
    source: str                    # a SOURCES key
    type: str
    title: str
    severity: float                # 0..10
    band: str                      # Critical | High | Medium | Low | Unknown
    node_kind: Optional[str] = None
    node_key: Optional[str] = None
    resource_arn: Optional[str] = None
    first_seen: Optional[str] = None
    evidence: dict = field(default_factory=dict)

    def __post_init__(self):
        if isinstance(self.evidence, dict):
            bad = sorted(k for k in self.evidence if isinstance(k, str) and is_content_key(k))
            if bad:
                raise ValueError(f"detection {self.id!r}: evidence carries model "
                                 f"conversation content {bad}; MonitorCloud reads config, "
                                 f"not data")
