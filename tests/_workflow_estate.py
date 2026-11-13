"""A small two-tenant hub for the finding-workflow tests (parity plan P0.5).

ws-a owns account A (two FAILs and a WARN, one on an attack path) and a Jira connector;
ws-b owns account B and a Slack connector. Every outbound request goes to a recording
fake, the clock is a mutable box, and the lifecycle store has folded one scan of each
account, so the invariant tests can show the workflow left all of it alone.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_connectors as cc                                  # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService      # noqa: E402
from hub.cnapp_workflow_store import WorkflowStore                       # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state                                              # noqa: E402

A, B = "111111111111", "222222222222"
T0 = 1_800_000_000
DAY = 86400


def _entry(check_id, section, severity, status="FAIL", *, compliance=None, affected=None,
           on_path=False):
    return {"check_id": check_id, "section": section, "severity": severity, "status": status,
            "compliance": compliance or {"NIST 800-53": "AC-3"}, "remediation_cmd": "aws ...",
            "risk": f"{check_id} risk. More.", "impact": "impact", "steps": ["one", "two", "three"],
            "affected": affected or [f"arn:aws:s3:::{check_id.lower()}"],
            "count": 1, "distinct": 1, "on_attack_path": on_path}


def payload(account, entries):
    results = [{"status": e["status"], "check_id": e["check_id"], "section": e["section"],
                "resource": e["affected"][0], "message": f"{e['check_id']} | x",
                "severity": e["severity"], "compliance": e["compliance"],
                "remediation_cmd": e["remediation_cmd"]} for e in entries]
    results.append({"status": "PASS", "check_id": "IAM-99", "section": "IAM", "resource": "root",
                    "message": "ok", "severity": "LOW", "compliance": {}, "remediation_cmd": ""})
    return {"account": account, "results": results, "finding_catalog": entries,
            "attack_paths": [{"id": "p1", "driving_findings": [
                f"{e['check_id']}:{e['affected'][0]}" for e in entries if e.get("on_attack_path")]}],
            "summary": {"PASS": 1, "FAIL": sum(e["status"] == "FAIL" for e in entries),
                        "WARN": sum(e["status"] == "WARN" for e in entries), "INFO": 0},
            "posture_score": 61.5, "posture_grade": "D"}


A_FINDINGS = [
    _entry("S3-01", "S3", "CRITICAL", compliance={"CIS": "2.1.4", "PCI-DSS": "1.3.1"},
           affected=["arn:aws:s3:::crown"], on_path=True),
    _entry("EC2-07", "EC2", "HIGH", compliance={"NIST 800-53": "SC-7"}),
    _entry("LOG-02", "LOGGING", "MEDIUM", status="WARN"),
]
B_FINDINGS = [_entry("S3-01", "S3", "CRITICAL", affected=["arn:aws:s3:::other"])]


class Http:
    """The outbound seam: records each request and answers 201."""

    def __init__(self, status=201):
        self.calls = []
        self.status = status

    def __call__(self, url, *, headers, json_body=None, data=None, timeout=8.0, method="POST"):
        self.calls.append({"url": url, "json": json_body})
        return cc.HttpResp(self.status, '{"key": "SEC-%d", "id": "1"}' % len(self.calls))


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


def hub(*, workflow=True, multi_tenant=True):
    """(svc, http, clock). Connectors are created ENABLED and without baseline rules
    unless a test arms some, so only the workflow sends."""
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be) if multi_tenant else None
    if ws is not None:
        ws.create_workspace("ws-a", name="Acme", now_epoch=1)
        ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    clock, http = Clock(), Http()
    results = InMemoryResultStore()
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda cid, v: f"secretsmanager://ow/{cid}", secret_reader=lambda r: "tok-123456",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws, http_post=http, clock=clock,
        workflow=WorkflowStore(reg._be, now=clock) if workflow else None,
        connector_id_gen=iter(f"conn-{i:04d}" for i in range(1, 999)).__next__)
    for acct, w, entries in ((A, "ws-a", A_FINDINGS), (B, "ws-b", B_FINDINGS)):
        reg.upsert_account(acct, now_epoch=1, alias=f"aws-{w}")
        reg.set_onboarding_status(acct, "active", 1)
        if ws is not None:
            reg.bind_account(acct, w, now_epoch=1)
        p = payload(acct, [dict(e) for e in entries])
        results.put(acct, p)
        svc.record_lifecycle(acct, p, scan_id=f"scan-{acct}", scan_epoch=T0 - DAY)
    jira = svc.create_connector(type="jira", name="jira-a", secret="tok-123456",
                                config={"site": "https://acme.atlassian.net", "project_key": "SEC",
                                        "email": "x@acme.example"},
                                workspace_id="ws-a", seed_baseline=False)
    slack = svc.create_connector(type="slack", name="slack-b", secret="tok-123456",
                                 config={"mode": "webhook"}, workspace_id="ws-b",
                                 seed_baseline=False)
    svc.set_connector_enabled(jira["connector_id"], True)
    svc.set_connector_enabled(slack["connector_id"], True)
    svc.test_ids = {"jira": jira["connector_id"], "slack": slack["connector_id"]}
    return svc, http, clock
