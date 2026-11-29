#!/usr/bin/env python3
"""Seed the LOCAL stack with the data the other three seed scripts leave out, so every
console screen has something on it WITHOUT a real cloud account.

    # from the repo root, with the stack up:
    docker compose -f deploy/local/docker-compose.yml run --rm seed-extra

Run seed_demo.py, seed-azure and seed-more first if you want their accounts too; nothing
here depends on them, but the workflow and schedule steps below skip an account that is
not there.

Two halves, and the split is deliberate.

SCANS run in this process through the hub's REAL job path (a queued job, the worker's
drain, the provider plugin, ``serialize_scanner``, the result store), with only the
session swapped for the test fakes, exactly as seed_more_demo.py does:

  * Google Cloud, which no other seed covers:
      gcp.org.123456789012       the GCP GA gate's synthetic organization
                                 (tests/_synthetic_gcp.py): all eight toxic paths planted
                                 beside one-link-broken decoys
      gcp.project.310987654321   the plugin's "exposed" project (a finding for nearly
                                 every GCP- check), re-keyed to a project of its own
  * a SECOND WORKSPACE, ``ws-acme``, with two AWS accounts of its own, so tenant
    isolation has two tenants to isolate:
      666666666666   acme-prod   the golden "exposed" estate
      777777777777   acme-dev    scanned empty, then exposed (drift and a posture drop)

EVERYTHING ELSE goes through the running app's HTTP API as the bootstrap administrator,
so each write is validated by the same route the console uses and a body this script gets
wrong is a printed 4xx rather than a row no route would have accepted: applications,
custom controls, connectors and routing rules, workflow statuses, a workflow rule and
finding annotations, scan schedules, SBOM snapshots (two versions of one image, for the
diff), a VEX statement, live detections, a Kubernetes audit batch, workspace members and
a visibility group.

Idempotent enough to re-run: scans re-scan the same scopes, and an object that already
exists by name is left alone. Every connector is created DISABLED and points at a
``.invalid`` or ``.example`` host: nothing here can deliver anywhere.

DEV ONLY. The data is synthetic; nothing here calls a cloud. Delete everything by
recreating the overwatch-pgdata volume.
"""
from __future__ import annotations

import copy
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in ("/app/demo", os.path.join(_REPO, "tests"), "/app", _REPO):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

WS = "ws-default"
WS2 = "ws-acme"
GCP_PROJECT_2 = "310987654321"
GCP_ORG_2 = "468013579246"
GCP_EMAIL = "overwatch-scanner@acme-sec.iam.gserviceaccount.com"
ACME_ACCOUNTS: Dict[str, tuple] = {
    "666666666666": ("acme-prod (synthetic exposed estate)", ("exposed",)),
    "777777777777": ("acme-dev (synthetic, drifting)", ("empty", "exposed")),
}

_problems: List[str] = []
#: The fields of an API answer worth a line of output.
_SHOW = ("id", "connector_id", "rule_id", "schedule_id", "group_id", "enabled", "lane",
         "finding_count", "vex_suppressed", "mapped", "incident_count", "events",
         "service_accounts", "findings_evaluated", "mapping_status")


def step(label: str, fn):
    """Run one seeding step. A failure is printed and counted, and the rest still run:
    one refused body must not leave every later screen empty."""
    try:
        out = fn()
        shown = out if isinstance(out, (str, int)) else (
            {k: v for k, v in out.items() if isinstance(v, (str, int, bool)) and k in _SHOW}
            if isinstance(out, dict) else None)
        print(f"  ok    {label}" + (f": {shown}" if shown not in (None, "", {}) else ""))
        return out
    except Exception as e:                                   # noqa: BLE001 - reported
        _problems.append(f"{label}: {e}")
        print(f"  FAIL  {label}: {e}")
        return None


def _rekey(obj: Any, old: str, new: str) -> Any:
    if isinstance(obj, str):
        return obj.replace(old, new)
    if isinstance(obj, dict):
        return {_rekey(k, old, new): _rekey(v, old, new) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_rekey(v, old, new) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_rekey(v, old, new) for v in obj)
    return obj


# ── scans, in this process ───────────────────────────────────────────────────
def seed_workspace_and_aws(svc) -> None:
    from _fake_aws import FakeSession
    from _golden_estate import ACCT, ESTATES
    from hub import cnapp_worker
    from hub.cnapp_service import ScanSpec

    if svc.get_workspace(WS2) is None:
        svc.create_workspace(WS2, name="Acme Subsidiary (demo tenant)", slug="acme")
    reg = svc.registry
    now = int(time.time())
    current: Dict[str, dict] = {}
    svc.session_factory = lambda account_id: FakeSession(current[account_id])
    spec = ScanSpec(all_regions=False)
    for acct, (alias, estates) in ACME_ACCOUNTS.items():
        reg.upsert_account(acct, now_epoch=now, alias=alias,
                           role_arn=f"arn:aws:iam::{acct}:role/CnappScannerRole",
                           external_id_ref="demo", enabled_regions=["us-east-1"])
        reg.set_onboarding_status(acct, "active", now)
        reg.set_health(acct, "healthy", "synthetic estate (seed_extra_demo)", now)
        reg.bind_account(acct, WS2, now)
        if svc.results.get_latest(acct):
            estates = estates[-1:]
        for name in estates:
            current[acct] = _rekey(copy.deepcopy(ESTATES[name]), ACCT, acct)
            jobs = svc.trigger_scan([acct], is_superadmin=True)
            ran = [j for j in cnapp_worker.drain_once(svc, spec=spec)
                   if j.get("account_id") == acct and j.get("job_id") in jobs]
            job = ran[0] if ran else {}
            payload = svc.results.get_latest(acct) or {}
            fails = sum(1 for r in payload.get("results", []) if r.get("status") == "FAIL")
            line = (f"{job.get('status') or 'NOT RUN'} {job.get('error') or ''} / {fails} FAIL, "
                    f"{len(payload.get('attack_paths') or [])} attack path(s)")
            print(f"  scan  {acct} in {WS2} ({name}): {line}")
            if job.get("status") != "done":
                _problems.append(f"scan {acct} ({name}): {line}")


def seed_gcp(svc) -> List[str]:
    import _fake_gcp as FG
    import _synthetic_gcp as SG
    from hub import cnapp_scopes, cnapp_secrets, cnapp_worker
    from providers import gcp_plugin

    org_scope = SG.SCOPE
    project_scope = f"gcp.project.{GCP_PROJECT_2}"
    exposed = FG.exposed_estate()
    for old, new in ((FG.PROJECT, GCP_PROJECT_2), (FG.ORG, GCP_ORG_2),
                     (FG.PROJECT_ID, "globex-prod")):
        exposed = _rekey(exposed, old, new)
    estates = {org_scope: SG.build(4).rows, project_scope: exposed}
    placeholder = f"{cnapp_secrets.SCHEME}overwatch/demo-only-not-a-secret"
    bodies = {
        org_scope: {
            "provider": "gcp", "environment": "public", "root_scope_kind": "org",
            "root_scope_native_id": SG.ORG, "auth_method": "service_account_key",
            "credential_ref": placeholder, "display_name": "Acme (demo organization)",
            "trust_binding": {"service_account_email": GCP_EMAIL}},
        project_scope: {
            "provider": "gcp", "environment": "public", "root_scope_kind": "project",
            "root_scope_native_id": GCP_PROJECT_2, "auth_method": "service_account_key",
            "credential_ref": placeholder, "display_name": "globex-prod (demo project)",
            "trust_binding": {"service_account_email": GCP_EMAIL}},
    }
    store = cnapp_scopes.ScopeStore(svc.scopes._be, resolvable_schemes=(cnapp_secrets.SCHEME,))
    for uid, body in bodies.items():
        if store.get_scope(uid) is None:
            store.create_connection(WS, body, created_by="seed_extra_demo")

    def session(plugin, conn, scope_uid):
        return gcp_plugin.GcpSession(conn["environment"], scope_uid,
                                     FG.FakeAssets(estates[scope_uid]),
                                     service_account_email=GCP_EMAIL)

    svc.scope_session_factory = session
    for uid in bodies:
        svc.trigger_scope_scan(uid, requested_by="seed_extra_demo", is_superadmin=True)
    ran = {job["scope_uid"]: job for job in cnapp_worker.drain_once(svc)
           if job.get("scope_uid") in bodies}
    for uid in bodies:
        job = ran.get(uid) or {}
        payload = svc.results.get_latest(uid) or {}
        fails = sorted({r["check_id"] for r in payload.get("results", [])
                        if r.get("status") == "FAIL"})
        paths = [c for c in fails if "-PATH-" in c]
        line = (f"{job.get('status') or 'NOT RUN'} {job.get('error') or ''} / "
                f"{len(fails)} failing check(s)"
                + (f", toxic paths {', '.join(paths)}" if paths else ""))
        print(f"  scan  {uid}: {line}")
        if job.get("status") != "done":
            _problems.append(f"scan {uid}: {line}")
    return list(bodies)


# ── everything else, through the app's own API ───────────────────────────────
class Api:
    def __init__(self, base: str):
        self.base = base.rstrip("/") + "/api"
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, method: str, path: str, body: Optional[dict] = None, ws: Optional[str] = WS):
        req = urllib.request.Request(
            self.base + path, method=method,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     **({"X-Workspace-Id": ws} if ws else {})})
        try:
            with self.opener.open(req, timeout=120) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")
            raise RuntimeError(f"{method} {path} -> {e.code} {detail[:400]}") from None
        return json.loads(raw) if raw else None

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, body if body is not None else {}, **kw)

    def put(self, path, body=None, **kw):
        return self.call("PUT", path, body if body is not None else {}, **kw)


def _named(rows, name: str, key: str = "name") -> Optional[dict]:
    for r in rows or []:
        if isinstance(r, dict) and r.get(key) == name:
            return r
    return None


def _rows(out, *keys) -> list:
    """A list route answers a bare list or wraps it; take whichever it is."""
    if isinstance(out, list):
        return out
    for k in keys + ("items", "rows"):
        if isinstance((out or {}).get(k), list):
            return out[k]
    return []


def _sbom(version: str, components: list, vulns: list) -> dict:
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:00000000-0000-4000-8000-{version.replace('.', '').zfill(12)}",
        "metadata": {"component": {"type": "container", "name": "payments-api",
                                   "version": version,
                                   "purl": f"pkg:oci/payments-api@{version}"},
                     "tools": [{"vendor": "aquasecurity", "name": "trivy", "version": "0.50.0"}]},
        "components": [
            {"type": "library", "name": n, "version": v, "purl": p, "bom-ref": p,
             "licenses": [{"license": {"id": lic}}]} for n, v, p, lic in components],
        "vulnerabilities": [
            {"id": cve, "source": {"name": "NVD"},
             "ratings": [{"severity": sev, "score": score, "method": "CVSSv31"}],
             "affects": [{"ref": ref}]} for cve, sev, score, ref in vulns],
    }


_LOG4J_OLD = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
_LOG4J_NEW = "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"
_SPRING = "pkg:maven/org.springframework/spring-beans@5.3.17"
_JACKSON = "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2"
_GPL = "pkg:maven/org.example/reporting-engine@3.2.0"
_NETTY = "pkg:maven/io.netty/netty-codec-http@4.1.100.Final"

SBOM_V1 = _sbom("1.4.0", [
    ("log4j-core", "2.14.1", _LOG4J_OLD, "Apache-2.0"),
    ("spring-beans", "5.3.17", _SPRING, "Apache-2.0"),
    ("jackson-databind", "2.13.2", _JACKSON, "Apache-2.0"),
    ("reporting-engine", "3.2.0", _GPL, "GPL-3.0-only"),
], [("CVE-2021-44228", "critical", 10.0, _LOG4J_OLD),
    ("CVE-2022-22965", "critical", 9.8, _SPRING),
    ("CVE-2020-36518", "high", 7.5, _JACKSON)])

SBOM_V2 = _sbom("1.5.0", [
    ("log4j-core", "2.17.1", _LOG4J_NEW, "Apache-2.0"),
    ("spring-beans", "5.3.17", _SPRING, "Apache-2.0"),
    ("jackson-databind", "2.13.2", _JACKSON, "Apache-2.0"),
    ("netty-codec-http", "4.1.100.Final", _NETTY, "Apache-2.0"),
], [("CVE-2022-22965", "critical", 9.8, _SPRING),
    ("CVE-2020-36518", "high", 7.5, _JACKSON)])

OPENVEX = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://overwatch.example/vex/demo-2026-001",
    "author": "Acme Product Security (demo)", "timestamp": "2026-11-20T00:00:00Z", "version": 1,
    "statements": [{
        "vulnerability": {"name": "CVE-2020-36518"},
        "products": [{"@id": "pkg:oci/payments-api@1.5.0"}],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
        "impact_statement": "Deep-nesting deserialisation is not reachable: inputs are "
                            "schema-validated before they reach the mapper."}],
}


def _guardduty(acct: str, n: int, gtype: str, title: str, sev: float, instance: str) -> dict:
    return {
        "SchemaVersion": "2.0", "AccountId": acct, "Region": "us-east-1", "Partition": "aws",
        "Id": f"seedextra{n:024d}",
        "Arn": f"arn:aws:guardduty:us-east-1:{acct}:detector/demo/finding/seedextra{n:024d}",
        "Type": gtype, "Title": title, "Description": title, "Severity": sev,
        "CreatedAt": "2026-11-20T08:00:00.000Z", "UpdatedAt": "2026-11-20T09:00:00.000Z",
        "Resource": {"ResourceType": "Instance",
                     "InstanceDetails": {"InstanceId": instance}},
        "Service": {"Archived": False, "Count": 3, "ServiceName": "guardduty"},
    }


def seed_api(api: Api, gcp_scopes: List[str]) -> None:
    user = (os.environ.get("MONITORCLOUD_SEED_USER") or os.environ.get("OVERWATCH_SEED_USER") or "admin")
    api.call("POST", "/auth/login", {
        "username": user,
        "password": (os.environ.get("MONITORCLOUD_SEED_PASSWORD") or os.environ.get("OVERWATCH_SEED_PASSWORD") or "overwatch-local-admin")}, ws=None)

    accounts = [a["account_id"] for a in _rows(api.get("/accounts"), "accounts")]
    has = lambda a: a in accounts                                         # noqa: E731
    print(f"  accounts in {WS}: {', '.join(accounts) or 'none'}")

    # ── applications (scorecards, ownership) ──
    apps = _rows(step("list applications", lambda: api.get("/applications")), "applications")
    for body in (
        {"name": "Payments", "owner": "payments-team@acme.example", "portfolio": "Retail",
         "criticality": "crown-jewel", "accounts": [a for a in ("222222222222", "555555555555") if has(a)]},
        {"name": "Storefront", "owner": "web-team@acme.example", "portfolio": "Retail",
         "criticality": "high", "accounts": [a for a in ("333333333333",) if has(a)]},
        {"name": "Data Platform", "owner": "data-eng@acme.example", "portfolio": "Analytics",
         "criticality": "high", "tag_selectors": [{"key": "App", "value": "data-platform"}]},
        {"name": "Internal Tools", "owner": "it-ops@acme.example", "portfolio": "Corporate",
         "criticality": "standard", "accounts": [a for a in ("111111111111", "444444444444") if has(a)]},
    ):
        if _named(apps, body["name"]) is None and (body.get("accounts") or body.get("tag_selectors")):
            step(f"application {body['name']}",
                 lambda b=body: api.post("/applications", b).get("id"))

    # ── custom controls (WQL over the graph) ──
    controls = _rows(step("list controls", lambda: api.get("/controls")), "controls")
    for body in (
        {"name": "Crown-jewel bucket reachable from the internet", "severity": "CRITICAL",
         "section": "CUSTOM", "description": "A classified bucket on an internet path.",
         "query": {"kind": "S3Bucket", "where": {"op": "and", "of": [
             {"pred": "crown_jewel"}, {"pred": "reachable_from", "target": "internet"}]}}},
        {"name": "Role that reaches admin", "severity": "HIGH", "section": "CUSTOM",
         "description": "An IAM role with an escalation path to administrator.",
         "query": {"kind": "IAMRole", "where": {"pred": "reaches", "target": "admin"}}},
        {"name": "Inventory: every EC2 instance", "severity": "LOW", "section": "CUSTOM",
         "description": "A listing control, to show a control that only inventories.",
         "query": {"kind": "EC2Instance"}},
    ):
        if _named(controls, body["name"]) is None:
            step(f"control {body['name']}", lambda b=body: api.post("/controls", b).get("id"))

    # ── connectors (all DISABLED, all pointed at hosts that do not exist) ──
    # None carries a secret: the local stack has no secret store, and the app refuses to
    # keep one anywhere else. Each shows "secret not set", which is the state to test.
    conns = _rows(step("list connectors", lambda: api.get("/connectors")), "connectors")
    made: Dict[str, str] = {c["name"]: c["connector_id"] for c in conns if isinstance(c, dict)}
    for ctype, name, config, secret in (
        ("webhook", "SOC webhook (demo)", {"url": "https://hooks.overwatch-demo.invalid/findings"},
         None),
        ("slack", "#sec-alerts (demo)", {"mode": "webhook"}, None),
        ("jira", "Jira SEC project (demo)",
         {"site": "https://acme-demo.atlassian.net", "email": "overwatch-bot@acme.example",
          "project_key": "SEC", "issue_type": "Task"}, None),
        ("pagerduty", "On-call (demo)", {}, None),
        ("email", "SecOps mailbox (demo)",
         {"smtp_host": "smtp.acme.example", "from_addr": "overwatch@acme.example",
          "to": ["secops@acme.example"]}, None),
    ):
        if name not in made:
            out = step(f"connector {name}", lambda t=ctype, n=name, c=config, s=secret: api.post(
                "/connectors", {"type": t, "name": n, "config": c,
                                **({"secret": s} if s else {})}))
            if out:
                made[name] = out.get("connector_id")
    mail = made.get("SecOps mailbox (demo)")
    if mail:
        scheds = _rows(step("list report schedules", lambda: api.get("/report-schedules")),
                       "schedules")
        for name, template, fmt, cadence, acct in (
                ("Weekly posture (organization)", "posture", "pdf", "weekly", None),
                ("Monthly compliance mapping", "compliance-mapping", "docx", "monthly", None),
                ("Daily vulnerability summary: staging", "vulnerability-summary", "pdf",
                 "daily", "333333333333")):
            if _named(scheds, name) is None and (acct is None or has(acct)):
                step(f"report schedule {name}", lambda n=name, t=template, f=fmt, c=cadence,
                     a=acct: api.post("/report-schedules", {
                         "name": n, "template": t, "fmt": f, "cadence": c,
                         "connector_id": mail, **({"account_id": a} if a else {})}))
    for name, spec in (
        ("SOC webhook (demo)", {"name": "Everything high and above", "min_severity": "HIGH"}),
        ("Jira SEC project (demo)", {"name": "Critical findings on an attack path",
                                     "min_severity": "CRITICAL", "on_attack_path": True}),
        ("#sec-alerts (demo)", {"name": "IAM and exposure", "min_severity": "MEDIUM",
                                "check_globs": ["IAM-*", "IAMPE-*", "EXPOSURE-*"]}),
    ):
        cid = made.get(name)
        if not cid:
            continue
        rules = _rows(step(f"list rules of {name}", lambda c=cid: api.get(f"/connectors/{c}/rules")),
                      "rules")
        if not any((r.get("spec") or r).get("name") == spec["name"] for r in rules
                   if isinstance(r, dict)):
            step(f"rule '{spec['name']}'", lambda c=cid, s=spec: api.post(
                f"/connectors/{c}/rules", {"spec": s}).get("rule_id"))

    # ── finding workflow: statuses, a rule, and hand-triaged findings ──
    statuses = _rows(step("list workflow statuses", lambda: api.get("/workflow/statuses")),
                     "statuses")
    ids: Dict[str, str] = {s["name"]: s.get("status_id") or s.get("id") for s in statuses
                           if isinstance(s, dict)}
    for name, desc in (("In review", "A security engineer is confirming the finding."),
                       ("Fix scheduled", "The owning team has a change planned."),
                       ("Awaiting risk decision", "The owner has asked for an exception; not yet approved.")):
        if name not in ids:
            out = step(f"workflow status {name}", lambda n=name, d=desc: api.post(
                "/workflow/statuses", {"name": n, "description": d}))
            if out:
                ids[name] = out.get("status_id") or out.get("id")
    rules = _rows(step("list workflow rules", lambda: api.get("/workflow/rules")), "rules")
    if _named(rules, "Critical to SecOps") is None:
        step("workflow rule Critical to SecOps", lambda: api.post("/workflow/rules", {
            "name": "Critical to SecOps", "description": "Every critical finding is assigned.",
            "match": {"severities": ["CRITICAL"]},
            "actions": [{"type": "assign", "assignee": "team:secops"},
                        {"type": "label", "add": ["priority"]}]}).get("rule_id"))
    triage = [("In review", "alice@acme.example", ["needs-owner"], None),
              ("Fix scheduled", "bob@acme.example", ["sprint-48"], None),
              ("Awaiting risk decision", "carol@acme.example", ["exception-requested"], 30),
              (None, "team:platform", ["quick-win"], None)]
    for acct in [a for a in ("333333333333", "555555555555", "222222222222") if has(a)]:
        cat = _rows(step(f"findings of {acct}", lambda a=acct: api.get(f"/accounts/{a}/findings")),
                    "findings")
        real = [e for e in cat if e.get("risk") and e.get("check_id")]
        for e, (status, who, labels, snooze) in zip(real, triage):
            body = {"assignee": who, "labels_add": labels,
                    "reason": "seeded triage state (seed_extra_demo)"}
            if status and ids.get(status):
                body["status_id"] = ids[status]
            if snooze:
                body["snooze_days"] = snooze
            step(f"triage {acct} {e['check_id']} -> {status or 'assigned'}",
                 lambda a=acct, c=e["check_id"], b=body: api.put(
                     f"/accounts/{a}/findings/{c}/workflow", b) and None)
        step(f"run workflow rules on {acct}",
             lambda a=acct: api.post(f"/accounts/{a}/workflow/run"))

    # ── scan schedules ──
    for acct, cadence in (("333333333333", "daily"), ("444444444444", "weekly"),
                          ("555555555555", "hourly")):
        if has(acct):
            step(f"schedule {acct} {cadence}", lambda a=acct, c=cadence: api.put(
                f"/accounts/{a}/schedule", {"schedule": c}) and None)

    # ── supply chain: two versions of one image, then a VEX statement ──
    sbom_acct = next((a for a in ("333333333333", "555555555555", "111111111111") if has(a)), None)
    if sbom_acct:
        # A CycloneDX document WITH a vulnerabilities array is a scanner's findings; one
        # WITHOUT is an inventory, and only an inventory is kept as a diffable snapshot.
        # So each version goes in twice: its components, then its scan results.
        def inventory(doc):
            return {k: v for k, v in doc.items() if k != "vulnerabilities"}
        for label, doc in (("SBOM snapshot payments-api 1.4.0", inventory(SBOM_V1)),
                           ("SBOM snapshot payments-api 1.5.0", inventory(SBOM_V2)),
                           ("scan results payments-api 1.4.0", SBOM_V1),
                           ("scan results payments-api 1.5.0", SBOM_V2),
                           ("OpenVEX statement", OPENVEX)):
            step(label, lambda d=doc: {k: v for k, v in (api.post(
                f"/accounts/{sbom_acct}/ingest", {"doc": d}) or {}).items()
                if isinstance(v, (str, int, float, bool))})

    # ── live detections on the exposed instance ──
    for acct in [a for a in ("333333333333", "555555555555") if has(a)]:
        events = [
            _guardduty(acct, 1, "UnauthorizedAccess:EC2/SSHBruteForce",
                       "i-1 is the target of an SSH brute-force attack", 5.0, "i-1"),
            _guardduty(acct, 2, "CryptoCurrency:EC2/BitcoinTool.B!DNS",
                       "i-1 is querying a domain associated with cryptocurrency mining", 8.0, "i-1"),
            _guardduty(acct, 3, "Recon:EC2/PortProbeUnprotectedPort",
                       "An unprotected port on i-1 is being probed", 2.0, "i-1"),
        ]
        step(f"GuardDuty detections on {acct}", lambda a=acct, ev=events: {
            k: v for k, v in (api.post(f"/accounts/{a}/detections",
                                       {"source": "guardduty", "events": ev}) or {}).items()
            if isinstance(v, (str, int, float, bool))})

    # ── a Kubernetes audit batch, so unused identities can be decided ──
    try:
        import _fake_k8s as FK
        cluster = f"k8s.cluster.{FK.UID}"
        now = int(time.time())
        day = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 3600))
        events = [
            FK.audit_event(day, user="system:serviceaccount:default:default"),
            FK.audit_event(day, user="system:serviceaccount:kube-system:coredns",
                           verb="list", resource="endpoints", namespace="kube-system"),
            FK.audit_event(day, user="system:serviceaccount:default:default",
                           verb="get", resource="secrets", namespace="default", name="db"),
        ]
        step(f"k8s audit batch on {cluster}", lambda: {
            k: v for k, v in (api.post(f"/scopes/{cluster}/k8s-audit", {
                "window": {"start": now - 86400, "end": now, "complete": True},
                "events": events}) or {}).items() if isinstance(v, (str, int, float, bool))})
    except ImportError:
        print("  skip  k8s audit batch (the test fakes are not mounted)")

    # ── people: members, the second tenant's, and a visibility group ──
    for ws, who, role in ((WS, "alice@acme.example", "analyst"),
                          (WS, "bob@acme.example", "auditor"),
                          (WS, "ci-pipeline@acme.example", "ingest"),
                          (WS2, "dana@acme-subsidiary.example", "admin"),
                          (WS2, "erin@acme-subsidiary.example", "auditor")):
        step(f"member {who} ({role}) in {ws}", lambda w=ws, p=who, r=role: api.post(
            f"/workspaces/{w}/members", {"principal": p, "role": r}, ws=None) and None)
    groups = _rows(step("list visibility groups", lambda: api.get(
        f"/workspaces/{WS}/visibility-groups", ws=None)), "groups")
    members = [a for a in ("333333333333", "444444444444") if has(a)] + gcp_scopes[:1]
    if members and _named(groups, "Non-production") is None:
        step("visibility group Non-production", lambda: api.post(
            f"/workspaces/{WS}/visibility-groups",
            {"name": "Non-production", "members": members}, ws=None).get("group_id"))


def main() -> int:
    os.environ.setdefault("CNAPP_DB_URL",
                          "postgresql://overwatch:overwatch-local-only@127.0.0.1:5432/overwatch")
    from hub.cnapp_server import build_service
    svc = build_service()

    print("scans (in this process, through the hub's job path):")
    step("second workspace and its AWS accounts", lambda: seed_workspace_and_aws(svc))
    gcp = step("Google Cloud scopes", lambda: seed_gcp(svc)) or []

    base = (os.environ.get("MONITORCLOUD_URL") or os.environ.get("OVERWATCH_URL") or "http://127.0.0.1:8080")
    print(f"\neverything else (through {base}/api, as the bootstrap administrator):")
    step("the app's API", lambda: seed_api(Api(base), gcp))

    if _problems:
        print(f"\nseed finished with {len(_problems)} step(s) not done:")
        for p in _problems:
            print("  - " + p)
        return 1
    print("\nseed complete: open http://127.0.0.1:8080")
    return 0


if __name__ == "__main__":
    sys.exit(main())
