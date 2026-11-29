#!/usr/bin/env python3
"""
cnapp_service.py — the PlatformService facade for the hosted CNAPP (Phase 8).

One dependency-injected class that every web route delegates to in a single line,
so the whole backend is unit-testable with dict fakes and the FastAPI layer
(cnapp_api.py) carries zero business logic. It orchestrates the existing pieces —
cnapp_onboarding (mint ExternalId + CFN URL), cnapp_validate (connection health),
cnapp_registry (persistence), and the UNCHANGED aws_live_scanner engine
(assume_role_session, AWSLiveScanner, aggregate_results) — and never re-implements
scanning or scoring.

Pure/offline-testable: all AWS access and persistence arrive as injected
collaborators (session_factory, assume_role_fn, client_factory, org_lister,
scan_runner, registry, results store, secret reader/writer, id generators, clock).
Production defaults wire to boto3 lazily; tests inject fakes and never import it.
"""

from __future__ import annotations

import json
import re
import secrets
import time
from collections import namedtuple
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Protocol, Tuple

from engine import aws_copilot
from engine import aws_copilot_agent
from engine import aws_correlate
from engine import aws_crossaccount
from engine import aws_deepplane
from engine import aws_mitre
from engine import aws_graph
from engine import aws_easm
from engine import aws_guardrail
from engine import aws_cdr_rules
from engine import aws_runtime_rules
from engine import aws_reachability
from engine import aws_image_assurance
from engine import aws_sbom_coverage
from engine import aws_threatintel
from engine import aws_ingest
from engine import aws_cdr
from engine import aws_cdr_incident
from engine import cnapp_api_inventory
from engine import cnapp_correlate
from engine import cnapp_openapi
from engine import cnapp_ref
from engine import cnapp_netlog
from engine import cnapp_signals
from engine import gcp_cdr
from engine import azure_cdr
from engine import aws_dataflow
from engine import aws_dspm
from engine import aws_ciem
from engine import aws_pr_remediation
from engine import aws_dspm_content
from engine import aws_dspm_sharing
from engine import aws_aidr_lane
from engine import aws_ingest_aidr
from engine import aws_customframework
from engine import aws_siem_correlate
from engine import aws_edr
from engine import aws_sensor
from engine import aws_remediate_apply
from engine import aws_admission
from engine import aws_forensics
from engine import aws_malware
from engine import aws_policy
from hub import aws_registry_connectors
from hub import cnapp_scanner_pull
from engine import cnapp_scanner_ingest
from engine import aws_license
from engine import aws_sbom_diff
from engine import aws_sidescan
from engine import aws_trend
from engine import aws_partition
from store import aws_state
from engine import aws_vex
from engine import cnapp_codetocloud
from engine import cnapp_correlate
from engine import cnapp_estate
from engine import cnapp_finding
from engine import cnapp_provider
from engine import cnapp_ref
from hub import cnapp_connectors as cc
from hub import cnapp_workspace
from hub import cnapp_onboarding
from hub import cnapp_validate
from hub.cnapp_aspm_service import AspmService
from engine import cnapp_attest
from hub.cnapp_validate import ConnectionHealth

# Lightweight result row reconstructed from the serialized payload — enough for the
# StateStore lifecycle fold (status/check_id/section/resource/message/severity), so the
# lifecycle path is decoupled from the engine's mutable object model + dict-fake testable.
_LR = namedtuple("_LR", "status check_id section resource message severity")

ROLE_NAME = "CnappScannerRole"
SLA_DAYS = 30                # open-finding SLA window for MTTR / drift-digest breaches
HOSTED_REGION = aws_state.ALL_REGIONS   # 'all': the lifecycle partition of a full multi-region hosted scan
#: The check ids the hub synthesises from the ingest plane (_ingested_finding_entries) and
#: the detection plane (_detection_finding_entries). Covered whenever those planes were
#: read, present or not, so their connector tickets can resolve (P0.10).
_SYNTHETIC_PLANE_CHECKS = ("VULN-ING-KEV", "VULN-ING", "THREAT-ING-KEV", "THREAT-ING",
                           "MAL-01", "MAL-02", "MAL-03", "EDR-02")


# ── scan spec + result store protocol ────────────────────────────────────────
@dataclass(frozen=True)
class ScanSpec:
    region: str = "us-east-1"
    sections: Optional[List[str]] = None
    all_regions: bool = True
    #: The scope being scanned — what picks the provider plugin. The worker fills it in
    #: from the job's account; None (a direct caller) means an AWS scan, the only kind
    #: there was before the plugin contract.
    scope_uid: Optional[str] = None
    #: The hub's vulnerability bundle for a provider that matches an OS inventory itself
    #: (GCP). The worker attaches it for non-AWS scopes; the AWS engine takes its own.
    vuln_bundle: Optional[Any] = None
    #: AWS only: record each role's OIDC federation trusts on the graph, for the
    #: cross-cloud view. On since contract v2 (decision #7); the worker turns it off when
    #: the hub was started with CNAPP_AWS_FEDERATION_FACTS=0.
    federation_facts: bool = True
    #: AWS only: read Identity Center's groups and assignments onto the graph. On since
    #: contract v2; the worker turns it off when the hub was started with
    #: CNAPP_AWS_IDENTITY_CENTER=0. A scanner role deployed from a template older than the
    #: three explicit grants records the refusal as a gap, never as no assignments.
    identity_center: bool = True


DEFAULT_SPEC = ScanSpec()
#: The version of what ``PlatformService.estate`` computes. Bumped when a view reads more
#: than it did, so a materialised estate from the older view is recomputed, not served.
#: 5: contract v2, the cross-cloud view joins EKS-built nodes to a connected cluster's.
ESTATE_VIEW = 5
DEFAULT_WORKSPACE = "ws-default"      # the tenant every pre-multitenancy account is bound to
#: The workspace of something no workspace owns. Not a valid workspace id (it holds a
#: space), so it selects nothing; used where None would mean "every workspace".
_NO_WORKSPACE = "no workspace"


class ResultStore(Protocol):
    def put(self, account_id: str, payload: dict) -> None: ...
    def get_latest(self, account_id: str) -> Optional[dict]: ...
    def list_latest(self) -> List[dict]: ...
    #: The estate's inputs (Platform slice): each scope's graph version, and its graph.
    def graph_versions(self, keys: Iterable[str]) -> Dict[str, object]: ...
    def graphs(self, keys: Iterable[str]) -> Dict[str, dict]: ...


class InMemoryResultStore:
    """Dev/test result store: keeps the most recent serialized scan per account."""

    def __init__(self):
        self._latest: Dict[str, dict] = {}

    def put(self, account_id: str, payload: dict) -> None:
        self._latest[account_id] = payload

    def get_latest(self, account_id: str) -> Optional[dict]:
        return self._latest.get(account_id)

    def list_latest(self) -> List[dict]:
        return list(self._latest.values())

    def graphs(self, keys: Iterable[str]) -> Dict[str, dict]:
        out = {}
        for k in keys:
            gd = (self._latest.get(k) or {}).get("graph_full")
            if gd:
                out[k] = gd
        return out

    def graph_versions(self, keys: Iterable[str]) -> Dict[str, object]:
        """The graph's digest, taken now: a payload is held by reference here and can be
        changed in place, so a version counted at ``put`` could go stale unseen."""
        from hub import cnapp_estate
        return {k: cnapp_estate.graph_digest(gd) for k, gd in self.graphs(keys).items()}


class BackendResultStore:
    """The scan payload store, persisted through the hub backend.

    WHY THIS EXISTS. `InMemoryResultStore` kept the payload in a process
    dictionary, so a hub restart blanked every screen that renders a scan —
    Findings, Overview, Attack Paths, Inventory, Identity, Compliance,
    Remediation, Reports — until the next scan ran. Cloud Accounts and
    Vulnerabilities kept working because they read tables directly, and that
    asymmetry is what made the fault read as "some tabs are broken" rather than
    "results are not persisted".

    The interface is `ResultStore` unchanged, so this is a wiring swap in
    `cnapp_server.py` and nothing else has to know.

    ONE ROW PER ACCOUNT. Exactly what the in-memory store did — `get_latest` was
    always the only read. Retaining every historical payload is a different
    feature with a different storage answer, and `scans` already carries the
    per-scan history the trend and MTTR screens use.
    """

    def __init__(self, backend) -> None:
        from hub import cnapp_estate
        self._be = backend
        self._rows = cnapp_estate.GraphRows(backend)

    def put(self, account_id: str, payload: dict) -> None:
        """The payload, and its graph as rows (schema v30) in the same transaction, so the
        estate never reads a graph its payload does not have."""
        now = int(time.time())
        with self._be.transaction():
            self._be.upsert(
                "scan_results",
                cols=("account_id", "payload_json", "scan_id", "updated_at"),
                conflict_cols=("account_id",),
                update_cols=("payload_json", "scan_id", "updated_at"),
                params=(str(account_id), json.dumps(payload, default=str),
                        str((payload or {}).get("scan_id") or ""), now))
            graph = (payload or {}).get("graph_full")
            if graph:
                self._rows.replace(account_id, graph, now)
            else:
                self._rows.remove(account_id)

    def graphs(self, keys: Iterable[str]) -> Dict[str, dict]:
        return self._rows.graphs(keys)

    def graph_versions(self, keys: Iterable[str]) -> Dict[str, object]:
        keys = sorted({str(k) for k in keys})
        self._sync_rows(keys)
        return dict(self._rows.versions(keys))

    def _sync_rows(self, keys: List[str]) -> None:
        """Rebuild the graph rows of every key whose rows are missing or older than its
        payload: a hub upgraded from before schema v30 has payloads and no rows, and a
        payload written into scan_results without this store (the demo seeder) leaves its
        rows behind. Without this, such an estate reads as unscanned, or as an old scan."""
        from hub import cnapp_estate
        stale: Dict[str, int] = {}
        for part in cnapp_estate.chunks(keys):
            marks = ",".join("?" for _ in part)
            for r in self._be.query_all(
                    f"SELECT s.account_id AS k, s.updated_at AS su, g.updated_at AS gu "
                    f"FROM scan_results s LEFT JOIN graph_scopes g ON g.scope_uid = "
                    f"s.account_id WHERE s.account_id IN ({marks})", tuple(part)):
                r = dict(r)
                if r["gu"] is None or int(r["gu"]) != int(r["su"] or 0):
                    stale[r["k"]] = int(r["su"] or 0)
        for k, su in stale.items():
            graph = (self.get_latest(k) or {}).get("graph_full")
            if graph:
                self._rows.replace(k, graph, su)
            else:
                self._rows.remove(k)

    def get_latest(self, account_id: str) -> Optional[dict]:
        row = self._be.query_one(
            "SELECT payload_json FROM scan_results WHERE account_id=?",
            (str(account_id),))
        if not row:
            return None
        try:
            return json.loads(row[0])
        except (TypeError, ValueError):
            # A row that will not parse is a corrupt payload, and returning {}
            # would render as "this account has nothing" — which is the exact
            # confusion this class was written to end. None means "no result",
            # which every caller already handles.
            return None

    def list_latest(self) -> List[dict]:
        out: List[dict] = []
        for row in self._be.query_all(
                "SELECT payload_json FROM scan_results ORDER BY account_id"):
            try:
                out.append(json.loads(row[0]))
            except (TypeError, ValueError):
                continue
        return out



# -- declared truncation -----------------------------------------------------
def capped(items, limit: int, prefix: str) -> dict:
    """Render a list under a cap AND declare the cap.

    A truncated list that does not say it is truncated reads as complete, which
    is the same defect this product refuses everywhere else: a number whose
    denominator quietly shrank. Ten attack paths could be ten of ten or ten of
    four hundred, and nothing in the list itself tells them apart.

    Emits three fields rather than one:

        <prefix>            the items actually rendered
        <prefix>_total      how many there were before the cap
        <prefix>_truncated  whether anything was dropped

    ``_total`` is emitted even where a sibling count already carries the same
    number. The duplication is deliberate: a list that describes itself cannot
    be rendered without its denominator, whereas one that relies on a
    neighbouring field can be, and eventually is.
    """
    items = list(items or ())
    return {prefix: items[:limit],
            prefix + "_total": len(items),
            prefix + "_truncated": len(items) > limit}


def scan_provider(sc) -> str:
    """The cloud a run scan belongs to, from the module that made it."""
    mod = type(sc).__module__
    return {"engine.azure_checks": "azure", "engine.gcp_checks": "gcp",
            "engine.k8s_checks": "kubernetes"}.get(mod, "aws")


def paths_partial(payload: Optional[dict]) -> bool:
    """Does a stored scan say its ranked attack-path list is cut? Every engine words that
    caveat as "The ranked attack paths ... partial"."""
    return any("ranked attack paths" in str(c) and "partial" in str(c)
               for c in (payload or {}).get("caveats") or [])


def all_check_severities() -> Dict[str, str]:
    """check id -> declared severity, for every provider. The AWS map alone holds no
    Azure, Google Cloud or Kubernetes id, so an unevaluated CRITICAL check of those
    clouds was said to "carry no declared severity" and added nothing to the worst-case
    score (quality review 2026-11-20, #68). The ids do not collide across providers."""
    from engine import aws_checkdef, aws_live_scanner as als
    out = dict(als.CHECK_SEVERITY)
    try:
        from engine import azure_checks, gcp_checks, k8s_checks  # noqa: F401 (they register)
        for provider in ("azure", "gcp", "kubernetes"):
            for cid, sev in aws_checkdef.severities(provider).items():
                out.setdefault(cid, sev)
    except Exception:                                   # noqa: BLE001
        pass                    # the AWS map still stands; the caveat says "lower bound"
    return out


# ── serialization: mirror save_json's field expressions, return a dict ────────
def serialize_scanner(sc) -> dict:
    """Project a run AWSLiveScanner into a JSON-able dict, mirroring
    ``AWSLiveScanner.save_json`` field-for-field, plus ``graph_full`` (the full
    node-link graph, needed to rebuild an org-wide graph later)."""
    from engine import aws_live_scanner as als
    score = als.compute_risk_score(sc.results)
    # The score counts only what was OBSERVED, so a refused read raises it. Attach
    # what the scan could not see; the score itself is untouched.
    qual = als.qualified_posture(
        sc.results, dict(getattr(getattr(sc, "_coverage", None), "not_evaluated", {})),
        check_severity=all_check_severities())
    # P6.1: every cloud's scan may carry its API inventory (engine/cnapp_api_inventory).
    # Present only when the scan consulted an API source, like the caveats below.
    apis = getattr(sc, "api_inventory", None)
    return {
        "account": sc.account,
        "region": sc.region,
        "posture_score": score,
        "posture_grade": qual.grade,   # None when withheld -- see qualify(); do NOT fall back here
        "posture_coverage": qual.to_dict(),
        "summary": {
            "PASS": sum(1 for r in sc.results if r.status == "PASS"),
            "FAIL": sum(1 for r in sc.results if r.status == "FAIL"),
            "WARN": sum(1 for r in sc.results if r.status == "WARN"),
            "INFO": sum(1 for r in sc.results if r.status == "INFO"),
        },
        **als.compliance_payload(sc.results, provider=scan_provider(sc)),
        "graph": sc.graph.stats() if sc.graph else None,
        "graph_full": sc.graph.to_dict() if sc.graph else None,
        # Negative assurance travels WITH the scan, not alongside it. A consumer that
        # reads posture_score without reading this is reading a number whose
        # denominator it does not know.
        "coverage": (sc._coverage.to_dict()
                     if getattr(sc, "_coverage", None) else None),
        # What the collection says it could not cover (an Azure management-group scan sees
        # only the subscriptions its identity can read). Present only when there is one,
        # so a scan without caveats (every AWS scan) serialises exactly as before.
        **({"caveats": list(sc.caveats)} if getattr(sc, "caveats", None) else {}),
        # audit-mode runtime policies a cluster scan proposes against its proven paths
        # (engine/k8s_kubearmor.py); absent otherwise, so an AWS scan is unchanged
        **({"runtime_policies": list(sc.runtime_policies)}
           if getattr(sc, "runtime_policies", None) else {}),
        "permission_ledger": (sc._perm_ledger.to_dict()
                              if getattr(sc, "_perm_ledger", None) else None),
        "attack_paths": [p.to_dict() for p in sc.attack_paths],
        "choke_points": [c.to_dict() for c in sc.choke_points],
        "finding_catalog": sc._build_finding_catalog(),
        **({"api_inventory": apis} if isinstance(apis, dict) else {}),
        # The AI assets an AWS scan read (engine/cnapp_ai_inventory): agents with their
        # model, knowledge bases and tools, and the AgentCore estate. Absent on a scan
        # that has no inventory (another cloud, or an AWS scan from before it existed).
        **({"ai_inventory": sc._ai_inv.to_dict()}
           if getattr(sc, "_ai_inv", None) is not None else {}),
        # Attack surface feature 3: what an AWS scan read the estate pointing OUTWARD at
        # (public DNS records, the account's Elastic IPs, the organisation's accounts).
        # Each says whether its read completed; absent when its section did not run.
        # An Azure or Google Cloud scan carries its DNS records and what it holds
        # (held_public) instead of the AWS address lists (attack surface feature 6).
        **{k: getattr(sc, k) for k in ("dns_inventory", "elastic_ips", "org_accounts",
                                       "limited_exposure", "held_public",
                                       "cluster_inventory")
           if isinstance(getattr(sc, k, None), dict)},
        # The v1 row is defined once, in cnapp_finding (F7); the provider-neutral v2
        # finding adds provider / scope / location only where a reader asks for it.
        "results": [cnapp_finding.v1_row(r) for r in sc.results],
    }


#: The most addresses one scan's index keeps (cnapp_netlog, P7.4). Past it the index says
#: it was truncated, and an address it does not hold reads "not indexed", not "not ours".
NET_INDEX_CAP = 250_000
#: The detection sources the firewall / proxy log adapter writes (cnapp_netlog.FORMATS).
_NETLOG_SOURCES = frozenset(cnapp_netlog.FORMATS)


def net_index_block(sc) -> dict:
    """The address index a scan collected (address -> the workload nodes it maps to), as
    the hub stores it BESIDE the serialised scan: the worker merges it into the stored
    payload after ``serialize_scanner``, which stays exactly what it was, so no report and
    no AWS golden changes. Firewall and proxy log ingest (``ingest_netlog``) maps a log
    line's address onto the graph through it. Empty when the scanner collected none (a
    scan without its EXPOSURE section, or a scanner that predates the index)."""
    raw = getattr(sc, "net_index", None)
    if not isinstance(raw, dict):
        return {}
    addrs = cnapp_netlog.AddressIndex.normalise(raw)
    return {"net_index": {**capped([[ip, addrs[ip]] for ip in addrs], NET_INDEX_CAP,
                                   "addresses"),
                          "gaps": list(getattr(sc, "net_index_gaps", None) or [])}}


_PROVIDERS: Optional[cnapp_provider.ProviderRegistry] = None


def provider_registry() -> cnapp_provider.ProviderRegistry:
    """The provider plugins this hub scans with. Built on first use, so importing the
    hub never imports a provider (or boto3) — tests that inject a scan_runner never do."""
    global _PROVIDERS
    if _PROVIDERS is None:
        from providers import aws_plugin, azure_plugin, gcp_plugin, k8s_plugin, oracle_plugin
        _PROVIDERS = cnapp_provider.ProviderRegistry([aws_plugin.PROVIDER,
                                                      azure_plugin.PROVIDER,
                                                      gcp_plugin.PROVIDER,
                                                      k8s_plugin.PROVIDER,
                                                      oracle_plugin.PROVIDER])
    return _PROVIDERS


def default_scan_runner(session, spec: ScanSpec):
    """Production scan runner: dispatch to the provider plugin that owns the scope and
    run it with the assumed-role session. For AWS that is exactly the old behaviour —
    AWSLiveScanner with the same arguments (tests/test_aws_golden_parity.py pins it)."""
    registry = provider_registry()
    plugin = registry.for_scope(spec.scope_uid) if spec.scope_uid else registry.get("aws")
    return plugin.scan(session, cnapp_provider.ScanRequest(
        scope_uid=spec.scope_uid or "", region=spec.region, sections=spec.sections,
        all_regions=spec.all_regions, vuln_bundle=spec.vuln_bundle,
        federation_facts=spec.federation_facts,
        identity_center=spec.identity_center))


# ── the service ───────────────────────────────────────────────────────────────
class PlatformService(AspmService):
    def __init__(self, *, registry, results: ResultStore, hub_role_arn: str,
                 cfn_template_url: str, secret_writer: cnapp_onboarding.SecretWriter,
                 secret_reader: cnapp_onboarding.SecretReader,
                 session_factory: Optional[Callable] = None,
                 assume_role_fn: Optional[cnapp_validate.AssumeRoleFn] = None,
                 client_factory: Optional[cnapp_validate.ClientFactory] = None,
                 org_lister: Optional[Callable] = None,
                 scan_runner: Callable = default_scan_runner,
                 id_gen: Callable[[], str] = cnapp_onboarding.default_id_gen,
                 job_id_gen: Callable[[], str] = lambda: "job-" + secrets.token_hex(8),
                 connectors=None, http_post: Optional[Callable] = None, hub_base: str = "",
                 connector_id_gen: Callable[[], str] = lambda: "conn-" + secrets.token_hex(6),
                 crosswalk=None, state=None, vuln_bundle=None, workspaces=None, metering=None,
                 vulndb_refresher=None,
                 threat_intel=None, threat_intel_pubkey=None,
                 threatintel_refresher=None,
                 copilot_llm: Optional[Callable] = None,
                 trail_reader: Optional[Callable] = None,
                 projects: Optional[List[dict]] = None,
                 controls: Optional[List[dict]] = None,
                 custom_controls=None,
                 custom_frameworks=None,
                 correlation_rules=None,
                 workflow=None,
                 applications=None,
                 scopes=None,
                 scope_session_factory: Optional[Callable] = None,
                 consents=None,
                 azure_apps: Optional[Dict[str, str]] = None,
                 azure_consent_redirect: str = "",
                 azure_auth: Optional[Dict[str, Optional[str]]] = None,
                 azure_assertion: Optional[Callable[[], str]] = None,
                 gcp_assertion: Optional[Callable[[str], Callable[[], str]]] = None,
                 k8s_transport_factory: Optional[Callable] = None,
                 aws_federation_facts: bool = True,
                 aws_identity_center: bool = True,
                 estate_store=None,
                 policies: Optional[List[dict]] = None,
                 registry_connectors: Optional[List[dict]] = None,
                 registry_request: Optional[Callable] = None,
                 registry_blob_get: Optional[Callable] = None,
                 marketplace_product_code: str = "",
                 marketplace_client: Optional[Callable] = None,
                 marketplace_settings=None,
                 remediation_executor: Optional[Callable] = None,
                 vcs_pr_opener: Optional[Callable] = None,
                 smtp_send: Optional[Callable] = None,
                 syslog_send: Optional[Callable] = None,
                 aws_partitions: Optional[Dict[str, Dict[str, str]]] = None,
                 attestation_trust=None,
                 clock: Callable[[], int] = None):
        import time
        # P1.8: the keys attestations are verified against, from configuration only
        # (CNAPP_ATTESTATION_TRUST). A TrustRoot, or its config; None verifies nothing,
        # and every attestation is then recorded and stated UNVERIFIED.
        self._attestation_trust = (
            attestation_trust if isinstance(attestation_trust, cnapp_attest.TrustRoot)
            else cnapp_attest.TrustRoot.from_config(attestation_trust))
        # Optional grounded-copilot LLM seam (system, question, context) -> str. None (default)
        # -> the offline EXTRACTIVE answerer (no network, no hallucination). Inject a Claude/
        # Bedrock caller to get fluent answers; the context is always the retrieved scan corpus.
        self._copilot_llm = copilot_llm
        # Optional cloud-forensics seam (account_id, resource_arn, start, end, limit) -> list of
        # CloudTrail event dicts | None. None (default) -> the timeline is dormant (FORENSIC-00),
        # never a phantom clean timeline. A deployment wires aws_forensics.default_trail_lookup
        # behind its injected client_factory (read-only cloudtrail:LookupEvents, mgmt events only).
        self._trail_reader = trail_reader
        self.registry = registry
        self.results = results
        # The materialised estate (hub/cnapp_estate): on the registry's backend when there
        # is one, so it survives a restart and every worker shares it; else in-process.
        if estate_store is None:
            from hub import cnapp_estate
            be = getattr(registry, "_be", None)
            estate_store = (cnapp_estate.EstateStore(be) if be is not None
                            else cnapp_estate.InMemoryEstateStore())
        self.estate_store = estate_store
        self.hub_role_arn = hub_role_arn
        self.cfn_template_url = cfn_template_url
        # P0.9 / D16: the hub's identity in each AWS partition it serves beyond commercial,
        # {partition: {"hub_role_arn", "cfn_template_url"}}. An IAM principal cannot be
        # trusted across a partition, so a GovCloud account trusts a GovCloud hub role and
        # deploys a template served from GovCloud. Unset: the hub serves commercial only.
        self.aws_partitions = dict(aws_partitions or {})
        self.secret_writer = secret_writer
        self.secret_reader = secret_reader
        self.session_factory = session_factory
        self.assume_role_fn = assume_role_fn
        self.client_factory = client_factory
        self.org_lister = org_lister
        self.scan_runner = scan_runner
        self.id_gen = id_gen
        self.job_id_gen = job_id_gen
        # ── connector framework (Phase-2 workflow plane) ──────────────────────
        self.connectors = connectors            # a cnapp_connectors.ConnectorStore (or None)
        self.hub_base = hub_base
        self.connector_id_gen = connector_id_gen
        self._crosswalk = crosswalk             # None -> lazy bundled compliance_crosswalk
        self.state = state                      # an aws_state.StateStore (or None) — lifecycle/drift/trend
        self.workspaces = workspaces            # a cnapp_workspace.WorkspaceStore (or None -> single-tenant)
        self.metering = metering                # a cnapp_metering.MeteringStore (or None -> no metering)
        # ── AWS Marketplace metering (OPT-IN, off by default) ─────────────────
        # BOTH must be set before a single byte leaves for AWS Marketplace, and both
        # default to off, because the deployments this product is built for are the
        # ones where unexpected egress is disqualifying: an air-gapped install bills
        # on a contract or private-offer SKU and must never call MeterUsage at all
        # (NETWORK.md records this seam as unused for exactly that reason). A
        # METERED listing sets the product code and injects a client; everything
        # else keeps the emitter dormant. `marketplace_client` is a FACTORY rather
        # than a client so constructing the service imports no boto3 and opens no
        # connection — the same seam discipline as session_factory.
        self.marketplace_product_code = marketplace_product_code or ""
        self.marketplace_client = marketplace_client
        # P0.8: which ONE marketplace (AWS, Azure or Google Cloud) a metered listing
        # bills — a cnapp_marketplace_metering.Settings that cnapp_server builds from the
        # environment. None keeps the pre-P0.8 meaning: a product code alone is AWS.
        self.marketplace_settings = marketplace_settings
        # ── remediation WRITE-MODE executor seam (P2 #2) ──────────────────────
        # MonitorCloud is read-only by default, so this is None unless a deployment wires a
        # scoped executor behind a SEPARATE role (CnappRemediatorRole) — the FACTORY-not-
        # client discipline, so constructing the service imports no boto3 and holds no
        # write capability. apply() raises when it is None (an approved action waits for
        # an executor rather than silently reporting success). Signature:
        #   executor(spec: dict, *, dry_run: bool) -> {ok, detail, revert, error}
        self.remediation_executor = remediation_executor
        # ── code-to-cloud PR opener seam (closed-loop source remediation) ─────
        # Opens a pull request against the operator's provisioning repo. None by
        # default (MonitorCloud opens no PR unless a deployment wires a scoped VCS
        # client behind the same opt-in as write-mode remediation). FACTORY-not-
        # client discipline: constructing the service imports no VCS SDK. Signature:
        #   opener(pr: dict, *, repo: str, secret_ref: str|None) -> {ok, url, number, error}
        self.vcs_pr_opener = vcs_pr_opener
        # ── external-vuln ingest plane (Phase-2 capstone) ─────────────────────
        # The SAME {records/osv, epss, kev, exploits} bundle the native side-scan
        # uses, so an ingested CVE gets byte-identical KEV/EPSS. Fail-open: None →
        # CVEs are owned but enrichment is empty (reachability surfaced honestly).
        # ── vuln signature DB: a static bundle, OR an opt-in live-fetch refresher ──────
        # When a VulnDbRefresher is wired (CNAPP_VULNDB_LIVE_FETCH=1), its current feed is the
        # bundle source, so an operator "update signatures" refresh takes effect at the next
        # read with no restart (the OSV cache re-keys on records identity below). Off by
        # default: no refresher → the static ``vuln_bundle`` (CNAPP_VULN_DB) path is unchanged.
        self._vulndb_refresher = vulndb_refresher
        self._vuln_bundle_data = (vulndb_refresher.bundle_callable
                                  if vulndb_refresher is not None else vuln_bundle)
        self._osv_feed_cache = None
        # ── threat-intel enrichment (P1 #6) ───────────────────────────────────
        # A bundled, offline CVE->actor/campaign/ransomware + IOC feed. A dict is used
        # as-is; a str is a feed path (optionally Ed25519-verified with the pubkey);
        # None → the curated default pack shipped in engine/. Loaded once, cached;
        # enrichment is a read-time overlay (no schema change).
        self._threat_intel_data = threat_intel
        self._threat_intel_pubkey = threat_intel_pubkey
        self._threat_intel_cache = None
        # Opt-in live threat intelligence (MISP feeds, OpenCTI): hub/cnapp_threatintel_refresh.
        # None on a hub that did not opt in, and then nothing below changes.
        self._threatintel_refresher = threatintel_refresher
        self._threat_intel_base = None
        self._threat_intel_live_sha = None
        self._http_post = http_post             # None -> lazy urllib default (see http_post)
        # P0.1/P0.2: the email (SMTP) and syslog-over-TLS seams, beside http_post.
        self._smtp_send = smtp_send
        self._syslog_send = syslog_send
        # ── Projects (LBI/MBI/HBI business-impact grouping) ───────────────────
        # Read-only, config-driven resource groupings ({id,name,tier,match:{accounts,resource_globs}}).
        # DISPLAY-ONLY: a project rolls up its EXISTING findings; the tier NEVER feeds the posture
        # or attack-path score (aws_correlate stays byte-frozen). No DB table (no schema churn).
        self.projects = projects or []
        # ── Controls (saved-WQL-query-as-Control) ─────────────────────────────
        # Read-only, config-driven saved queries ({id,name,query,severity?,section?,description?}).
        # DISPLAY-ONLY: a matching control overlays a synthetic WARN finding into the catalog at
        # READ time; it never re-runs scoring (compute_risk_score counts FAIL only, baked at scan
        # time → aws_correlate stays byte-frozen). No DB table (no schema churn). Fail-safe per
        # control: a bad/unsafe saved query is inert, never an error.
        self.controls = controls or []
        # ── User-authored Controls (v16) ───────────────────────────────────────
        # The same object as above, but AUTHORED rather than configured: persisted per
        # workspace and edited through the API instead of an env var read once at boot.
        # Optional and fail-open -- with no store wired, `_all_controls` returns the config
        # list unchanged, so every pre-v16 deployment and test behaves identically.
        # Authored controls keep the SAME display-only discipline: WARN, never FAIL, so a
        # customer's own query can never move the posture score it is being compared on.
        self.custom_controls = custom_controls
        self.custom_frameworks = custom_frameworks
        self.correlation_rules = correlation_rules
        # The finding workflow (v34, parity plan P0.5): a cnapp_workflow_store.WorkflowStore
        # or None, in which case the routes 501. Annotations only: see run_workflow.
        self.workflow = workflow
        # The FR-2 application registry (schema v17). Optional for the same
        # reason custom_controls is: an offline or single-account deployment has
        # no workspace store to scope it to, and the routes 501 rather than
        # pretending the feature is present.
        self.applications = applications
        # ── Multi-cloud scopes (v27, hub/cnapp_scopes.py) ─────────────────────
        # Connections + every NON-AWS scope. AWS accounts stay in the registry and are
        # projected as scopes by list_scopes(); None = the feature is not enabled here,
        # and the routes 501.
        self.scopes = scopes
        #: AWS scans record each role's OIDC federation trusts on the graph, so the
        #: cross-cloud view can match a role to an Azure, Google Cloud or Kubernetes
        #: identity. On since contract v2; CNAPP_AWS_FEDERATION_FACTS=0 turns it off.
        self.aws_federation_facts = bool(aws_federation_facts)
        #: AWS scans read Identity Center's groups and account assignments, so the
        #: cross-cloud view can follow an identity-provider group into AWS. On since
        #: contract v2; CNAPP_AWS_IDENTITY_CENTER=0 turns it off. It needs three read
        #: permissions on the scanner role, which both templates grant.
        self.aws_identity_center = bool(aws_identity_center)
        # (plugin, connection, scope_uid) -> the session plugin.scan needs. Defaults to the
        # plugin's own open_session with this hub's secret reader; tests inject a fake.
        self.scope_session_factory = scope_session_factory or self._open_scope_session
        # ── Azure onboarding (Phase 1, Azure slice 3) ─────────────────────────
        # consents: the admin-consent state nonces (hub/cnapp_consent.ConsentStore).
        # azure_apps: environment -> the MonitorCloud app registration's client id there.
        # azure_auth: how the hub authenticates as that app ({"method": "federated_credential"}
        # or {"method": "certificate", "credential_ref": ...}); azure_assertion: the
        # AWS-signed JWT for the federated case (hub/cnapp_federation).
        self.consents = consents
        self.azure_apps = dict(azure_apps or {})
        self.azure_consent_redirect = azure_consent_redirect
        self.azure_auth = dict(azure_auth or {"method": "federated_credential"})
        self.azure_assertion = azure_assertion
        # gcp_assertion: pool-provider audience -> the supplier of the hub's subject token
        # for it (hub/cnapp_federation.GcpAssertions). None: this hub cannot use a keyless
        # Google connection, and connecting one is refused rather than stored unusable.
        self.gcp_assertion = gcp_assertion
        # Kubernetes (Phase 1, Kubernetes slice 2): (api_server, ca_pem, token) -> transport.
        # The real one is aws_kube's CA-pinned, GET-only transport; tests inject a fake.
        self.k8s_transport_factory = k8s_transport_factory
        # ── Policies (policy-as-code; the custom-rule engine) ─────────────────
        # Read-only, config-driven rules ({id,name,match:{op?,graph?,finding?},...}) that combine a
        # graph condition (WQL) and/or a finding-catalog condition (compliance-as-code). Same
        # DISPLAY-ONLY discipline as Controls: a firing policy overlays a synthetic WARN POLICY-xx
        # finding at read time; never re-runs scoring. Fail-safe per policy (a malformed rule is inert).
        self.policies = policies or []
        # ── Non-AWS registry connectors (Batch 6) ─────────────────────────────
        # Operator-declared GHCR/Docker Hub/Harbor/ACR registries to agentlessly pull + side-scan,
        # reusing the SAME SBOM/OSV engine as ECR. Config-driven (no DB schema — like Controls/
        # Policies/Projects). The pull's egress lives ENTIRELY in aws_layer_fetch (the sole
        # allowlisted file); the two seams below default-bind to it lazily so tests inject fakes and
        # never touch a socket. Results are cached in-memory (last scan), never fed to the posture
        # score or the frozen attack-path graph.
        # Entries the configuration rejects are kept beside the live ones WITH their error, so a
        # bad regex or an unknown kind is listed as not scanning rather than silently dropped.
        self.registry_connector_rejections: List[dict] = []
        self.registry_connectors = aws_registry_connectors.load_connectors(
            registry_connectors or [], rejected=self.registry_connector_rejections)
        self._registry_request = registry_request
        self._registry_blob_get = registry_blob_get
        self._registry_scan_cache: Dict[str, dict] = {}
        self.clock = clock or (lambda: int(time.time()))

    @property
    def http_post(self):
        """The outbound seam. Lazily bound to the urllib impl (with the SSRF guard)
        so tests can inject a fake and never import it."""
        if self._http_post is None:
            self._http_post = cc.default_http_post
        return self._http_post

    @property
    def smtp_send(self):
        """The email seam (implicit TLS or mandatory STARTTLS); lazily the smtplib impl."""
        if self._smtp_send is None:
            self._smtp_send = cc.default_smtp_send
        return self._smtp_send

    @property
    def syslog_send(self):
        """The syslog-over-TLS seam (RFC 5425); lazily the socket impl."""
        if self._syslog_send is None:
            self._syslog_send = cc.default_syslog_send
        return self._syslog_send

    def _role_arn(self, account_id: str, partition: str = aws_partition.COMMERCIAL) -> str:
        return aws_partition.role_arn(account_id, ROLE_NAME, partition)

    @staticmethod
    def _account_partition(acct: dict) -> str:
        """The AWS partition an onboarded account lives in: its role ARN's, else its first
        enabled region's, else commercial (every account onboarded before P0.9). A bare
        role NAME carries no partition, so the regions decide."""
        if str(acct.get("role_arn") or "").startswith("arn:"):
            return aws_partition.partition_of_arn(acct["role_arn"])
        for r in acct.get("enabled_regions") or []:
            try:
                return aws_partition.partition_for_region(r)
            except aws_partition.UnsupportedPartition:
                continue
        return aws_partition.COMMERCIAL

    def _hub_for(self, partition: str):
        """(hub role ARN, scanner-role template URL) for ``partition``. Refuses — before
        any secret is written or any call made — a partition this hub has no identity in,
        or one configured with a hub role from another partition: such a trust can never
        be assumed, and onboarding against it would hand the customer a stack that fails
        silently at its first scan."""
        cfg = self.aws_partitions.get(partition) or {}
        hub, template = cfg.get("hub_role_arn"), cfg.get("cfn_template_url")
        if hub and template:
            if aws_partition.partition_of_arn(hub) != partition:
                raise ValueError(
                    f"the hub role configured for {partition} is not a {partition} ARN. "
                    f"IAM cannot trust a principal across partitions")
            return hub, template
        if not cfg and partition == self._own_partition():
            return self.hub_role_arn, self.cfn_template_url
        raise ValueError(
            f"this hub has no identity in AWS partition {partition}. Configure its hub "
            f"role and scanner-role template URL for {partition} (CNAPP_AWS_PARTITIONS) "
            f"before onboarding an account there")

    def _own_partition(self) -> str:
        """The partition of the hub's own role (``hub_role_arn``): commercial for every
        hub before P0.9, GovCloud for a hub deployed in GovCloud."""
        try:
            return aws_partition.partition_of_arn(self.hub_role_arn)
        except aws_partition.UnsupportedPartition:
            return aws_partition.COMMERCIAL

    def _validation_region(self, acct: dict, region: Optional[str]) -> str:
        """The region an account's validation calls STS in. A caller's region in the
        account's own partition wins. Otherwise a commercial account keeps the behaviour
        it always had (us-east-1), and a sovereign one goes to its own home region: a
        GovCloud role is only reachable on a GovCloud STS endpoint."""
        partition = self._account_partition(acct)
        if region:
            try:
                if aws_partition.partition_for_region(region) == partition:
                    return region
            except aws_partition.UnsupportedPartition:
                pass
        if partition == aws_partition.COMMERCIAL:
            return "us-east-1"
        return aws_partition.home_region(partition, acct.get("enabled_regions"))

    # ── onboarding ────────────────────────────────────────────────────────────
    def init_onboarding(self, account_id: str, *, region: str = "us-east-1",
                        method: str = "single", alias: str = "",
                        workspace_id: Optional[str] = None) -> dict:
        """Mint the ExternalId (stored only as a secret ref), register the account
        as 'pending', bind it to the caller's workspace, and return the CloudFormation
        launch URL + CLI.

        IDEMPOTENT: re-onboarding an account that already has an ExternalId REUSES
        it (never rotates) — rotating would invalidate the already-deployed CFN
        trust and silently break a live connection. Only a dedicated rotate flow
        should mint a new ExternalId. The upsert + workspace binding are atomic; a
        second tenant onboarding the same real AWS account raises ValueError (the API
        maps it to 409) — one account belongs to exactly one workspace.

        ``method`` is normalised FIRST ('stackset' -> 'org'; an unknown value raises
        ValueError) — before the ExternalId is minted, so a method the accounts table
        would reject can no longer leave an orphaned secret behind.

        THE REGION'S PARTITION DECIDES EVERYTHING ELSE (P0.9, D16). ``us-gov-west-1``
        onboards a GovCloud account: an ``arn:aws-us-gov:`` role, the GovCloud console and
        the hub's GovCloud identity. A partition this hub has no identity in, or one it
        does not serve at all, is refused here, before anything is minted or stored."""
        method = cnapp_onboarding.normalize_method(method)
        partition = aws_partition.partition_for_region(region)
        hub_role_arn, template_url = self._hub_for(partition)
        now = self.clock()
        ws = workspace_id or DEFAULT_WORKSPACE
        existing = self.registry.get_account(account_id)
        if existing and existing.get("role_arn") \
                and self._account_partition(existing) != partition:
            # One account id, one partition: re-onboarding it into another would point
            # the registry at a role that does not exist and keep the old ExternalId.
            raise ValueError(
                f"account {account_id} is onboarded in AWS partition "
                f"{self._account_partition(existing)}, not {partition}")
        if existing and existing.get("external_id_ref"):
            ref = existing["external_id_ref"]
            external_id = cnapp_onboarding.resolve_external_id(
                ref, secret_reader=self.secret_reader, region=region) or ""
            # refresh only non-secret config; preserve lifecycle + the ExternalId
            with self.registry._be.transaction():
                self.registry.upsert_account(account_id, now_epoch=now, alias=(alias or None),
                                             onboarding_method=method, enabled_regions=[region])
                self.registry.bind_account(account_id, ws, now)
            self._meter("account.onboarded", event_key=account_id, account_id=account_id,
                        workspace_id=ws, meta={"method": method})
            return {"account_id": account_id, "role_name": cnapp_onboarding.ROLE_NAME,
                    "external_id_ref": ref, "reused": True, "partition": partition,
                    "cfn_launch_url": cnapp_onboarding.build_launch_url(
                        template_url, hub_role_arn, external_id, region),
                    "cli": cnapp_onboarding.build_cli(
                        template_url, hub_role_arn, external_id, region)}
        init = cnapp_onboarding.init_onboarding(
            account_id, region, id_gen=self.id_gen, secret_writer=self.secret_writer,
            hub_role_arn=hub_role_arn, cfn_template_url=template_url)
        # FIRST BINDING (review R-57): anything already stored against this id was pushed
        # while it belonged to no workspace, so it is not this tenant's data. Dropped
        # before the account becomes theirs; the ingest routes now refuse an unbound or
        # inactive account (account_accepts_ingest), so nothing new can be planted.
        if (self.workspaces is not None and self.state is not None
                and self.workspaces.workspace_of_account(account_id) is None):
            self.state.purge_ingest(account_id)
        with self.registry._be.transaction():
            self.registry.upsert_account(
                account_id, now_epoch=now, alias=alias, onboarding_method=method,
                role_arn=self._role_arn(account_id, partition),
                external_id_ref=init.external_id_ref, enabled_regions=[region])
            self.registry.bind_account(account_id, ws, now)
        self._meter("account.onboarded", event_key=account_id, account_id=account_id,
                    workspace_id=ws, meta={"method": method})
        return {"account_id": account_id, "role_name": init.role_name,
                "external_id_ref": init.external_id_ref, "reused": False,
                "partition": partition,
                "cfn_launch_url": init.cfn_launch_url, "cli": init.cli}

    # ── validation ────────────────────────────────────────────────────────────
    def validate_account(self, account_id: str, *, org_mode: bool = False,
                         region: Optional[str] = None) -> dict:
        """Assume the role and confirm read access, persist the health verdict, and
        flip onboarding_status: healthy -> active, unauthorized -> denied.

        A sovereign account is validated in its own partition (``_validation_region``),
        and a partition the hub has no identity in is a ValueError BEFORE any call: the
        hub's missing configuration says nothing about the customer's trust, so it must
        not reach ``validate_connection``, which would read it as a refusal and deny."""
        acct = self.registry.get_account(account_id)
        if not acct:
            raise KeyError(f"account {account_id} is not onboarded")
        partition = self._account_partition(acct)
        self._hub_for(partition)
        region = self._validation_region(acct, region)
        role_arn = acct.get("role_arn") or self._role_arn(account_id, partition)
        external_id = cnapp_onboarding.resolve_external_id(
            acct.get("external_id_ref"), secret_reader=self.secret_reader, region=region)
        now = self.clock()
        result = cnapp_validate.validate_connection(
            expected_account_id=account_id, role=role_arn, now_epoch=now,
            assume_role_fn=self.assume_role_fn, client_factory=self.client_factory,
            external_id=external_id, region=region, org_mode=org_mode)
        self.registry.record_health(account_id, role_arn, result, now,
                                    region=region, org_mode=org_mode)
        if result.health == ConnectionHealth.HEALTHY:
            self.registry.set_onboarding_status(account_id, "active", now)
        elif result.health == ConnectionHealth.UNAUTHORIZED:
            self.registry.set_onboarding_status(account_id, "denied", now)
        # VALIDATING / DEGRADED leave the status as-is (still pending / previously active)
        return result.to_dict()

    # ── inventory ─────────────────────────────────────────────────────────────
    def _scoped_ws(self, workspace_id: Optional[str]) -> Optional[str]:
        """Workspace filtering only engages when a WorkspaceStore is wired (multi-tenant).
        Single-tenant deployments (and every pre-tenancy test) pass no store ⇒ the filter is
        dropped ⇒ global, byte-identical behavior."""
        return workspace_id if self.workspaces is not None else None

    # ── visibility groups inside a workspace (v36, hub/cnapp_visibility.py) ────
    # ``visible`` on every enumeration below is a ``cnapp_visibility.Visibility`` (a
    # restricted member's groups) or None (the whole workspace, today's behaviour). The
    # two helpers are the ONLY places an org-level view enumerates a workspace's accounts
    # and scopes, so a view cannot filter the account list and forget the rows inside it.
    def visibility_for(self, subject: str, workspace_id: Optional[str], *,
                       is_superadmin: bool = False):
        """The caller's visibility in ``workspace_id``: None when unrestricted. A platform
        superadmin always sees everything, and so does a call with no workspace (the
        superadmin's all-workspaces view) or a hub with no WorkspaceStore. Read on every
        request, so a restriction set or lifted applies to a session already open."""
        if is_superadmin or not workspace_id or self.workspaces is None:
            return None
        store = getattr(self.workspaces, "visibility", None)
        if store is None:
            return None
        return store.resolve(workspace_id, subject or "", ancestors=self._scope_ancestors,
                             scopes=lambda: self._scope_native_ids(workspace_id))

    def _scope_native_ids(self, workspace_id: str) -> List[tuple]:
        """Every non-AWS scope of the workspace as ``(scope_uid, native_id)``, read from
        the scope store: what the visibility scrub needs to recognise a hidden
        subscription, project, cluster or tenancy named inside configuration."""
        if self.scopes is None:
            return []
        return [(s["scope_uid"], s.get("native_id") or "")
                for s in self.scopes.list_scopes(workspace_id)]

    def _scope_ancestors(self, uid: str) -> List[str]:
        if self.scopes is None or cnapp_ref.provider_of_scope(uid) == "aws":
            return [uid]
        return self.scopes.ancestors(uid) or [uid]

    def _ws_accounts(self, workspace_id: Optional[str], visible=None, **filters) -> List[dict]:
        """The workspace's accounts (``registry.list_accounts`` filters), narrowed to what
        ``visible`` grants."""
        rows = self.registry.list_accounts(workspace_id=self._scoped_ws(workspace_id),
                                           **filters)
        return rows if visible is None else visible.keep(rows)

    def _ws_scopes(self, workspace_id: Optional[str], visible=None) -> List[dict]:
        """The workspace's non-AWS scopes, narrowed to what ``visible`` grants. A visible
        scope whose parent is hidden has the parent's uid withheld: the record would
        otherwise name a scope the member cannot see."""
        if self.scopes is None:
            return []
        rows = self.scopes.list_scopes(self._scoped_ws(workspace_id))
        if visible is None:
            return rows
        return [self._visible_scope_row(s, visible) for s in visible.keep(rows, "scope_uid")]

    @staticmethod
    def _visible_scope_row(row: dict, visible) -> dict:
        if visible is None or not row.get("parent_uid") or visible.sees(row["parent_uid"]):
            return row
        return {**row, "parent_uid": None}

    @staticmethod
    def sees(visible, uid) -> bool:
        """``visible`` grants ``uid`` (None grants everything)."""
        return visible is None or visible.sees(uid)

    def visibility_group_view(self, workspace_id: str, group: dict) -> dict:
        """A group as the administrator sees it: its definition, what it selects in the
        workspace today, and warnings for an explicit member the workspace does not hold
        (it grants nothing until it does)."""
        from hub import cnapp_visibility
        accounts = [a["account_id"] for a in self._ws_accounts(workspace_id)]
        scopes = [s["scope_uid"] for s in self._ws_scopes(workspace_id)]
        held = set(accounts) | set(scopes)
        pick = [uid for uid in accounts + scopes
                if cnapp_visibility.group_selects(group, uid, self._scope_ancestors)]
        warnings = [f"{m} is not an account or scope of this workspace today. It grants "
                    "nothing until it is" for m in group.get("members") or []
                    if m not in held]
        if not pick:
            warnings.append("this group selects nothing in the workspace today. A member "
                            "restricted to only this group sees nothing")
        return {**group, "selects": {"accounts": [u for u in pick if u in set(accounts)],
                                     "scopes": [u for u in pick if u not in set(accounts)]},
                "warnings": warnings}

    def set_visibility_restriction(self, workspace_id: str, principal: str, group_ids, *,
                                   set_by: str = "") -> dict:
        """Restrict a member to groups. Refused when it would leave the workspace with no
        unrestricted active admin: groups are managed only by an unrestricted admin, so
        that restriction would leave nobody but a platform superadmin able to lift it."""
        from hub import cnapp_visibility
        store = self.workspaces.visibility
        # The restriction is looked up by the member's exact name at sign-in. Accepting one
        # for a name that is not a member ("Dave" for "dave") answered 200 and restricted
        # nobody: the control said restricted and failed open (adversarial review 2026-11-22).
        if self.workspaces.member_role(workspace_id, principal) is None:
            raise cnapp_visibility.VisibilityError(
                "that principal is not a member of this workspace, so there is nobody to "
                "restrict. Names are matched exactly")
        if (self.workspaces.member_role(workspace_id, principal) == "admin"
                and not self._other_unrestricted_admin(workspace_id, principal)):
            raise cnapp_visibility.VisibilityConflict(
                "this is the workspace's last unrestricted admin: restricting them would leave "
                "nobody able to manage visibility groups")
        return store.set_restriction(workspace_id, principal, group_ids, set_by=set_by)

    def _other_unrestricted_admin(self, workspace_id: str, principal: str) -> bool:
        restricted = self.workspaces.visibility.restricted_principals(workspace_id)
        return any(m["principal"] != principal and m.get("status") == "active"
                   and m.get("role") == "admin" and m["principal"] not in restricted
                   for m in self.workspaces.list_members(workspace_id))

    def account_in_scope(self, account_id: str, *, workspace_id: Optional[str] = None,
                         is_superadmin: bool = False) -> bool:
        """Tenant-isolation gate: may a caller scoped to ``workspace_id`` touch this
        account? A platform superadmin, an unscoped/single-tenant call (``workspace_id``
        None, or no WorkspaceStore wired), always may. Otherwise the account's bound
        workspace must equal the caller's — a legacy/unbound account counts as
        ``ws-default``. The API maps a False here to a 404 (existence-hiding)."""
        if is_superadmin or workspace_id is None or self.workspaces is None:
            return True
        # Every /accounts/{id} route is a twin of a /scopes/{uid} route once {id} is
        # another cloud's scope uid, and such a uid never has a workspace_accounts
        # row: the legacy "unbound counts as ws-default" fallback below handed any
        # ws-default member another tenant's Azure / GCP / Kubernetes scope, read and
        # write. A non-AWS scope is gated exactly as /scopes/ gates it.
        if (cnapp_ref.is_scope_uid(account_id)
                and cnapp_ref.provider_of_scope(account_id) != "aws"):
            return self.scope_in_scope(account_id, workspace_id=workspace_id,
                                       is_superadmin=is_superadmin)
        acct_ws = self.workspaces.workspace_of_account(account_id) or DEFAULT_WORKSPACE
        return acct_ws == workspace_id

    def account_accepts_ingest(self, account_id: str, *, workspace_id: Optional[str] = None,
                               is_superadmin: bool = False) -> bool:
        """May a caller scoped to ``workspace_id`` WRITE externally supplied data (an SBOM,
        a SARIF report, a detection, sensor telemetry) keyed on this account? Stricter than
        ``account_in_scope`` (review R-57): the account must be onboarded and ``active``,
        and BOUND to the caller's workspace. The read gate's "an unbound account counts as
        ws-default" is exactly what let a ws-default ingest token seed CVE rows against an
        account id nobody had onboarded yet, which then surfaced as findings in whichever
        workspace onboarded it. A superadmin may write to any active, bound account. A
        single-tenant hub (no WorkspaceStore) keeps its old behaviour: with one tenant there
        is nobody else for a pre-seeded row to surface to. The API maps False to a 404."""
        if self.workspaces is None or (workspace_id is None and not is_superadmin):
            return self.account_in_scope(account_id, workspace_id=workspace_id,
                                         is_superadmin=is_superadmin)
        if (cnapp_ref.is_scope_uid(account_id)
                and cnapp_ref.provider_of_scope(account_id) != "aws"):
            # Another cloud's scope is created bound to its workspace (cnapp_scopes).
            return self.scope_in_scope(account_id, workspace_id=workspace_id,
                                       is_superadmin=is_superadmin)
        acct = self.registry.get_account(account_id)
        if not acct or acct.get("onboarding_status") != "active":
            return False
        bound = self.workspaces.workspace_of_account(account_id)
        if bound is None:
            return False
        return is_superadmin or bound == workspace_id

    def connector_in_scope(self, connector_id: str, *, workspace_id: Optional[str] = None,
                           is_superadmin: bool = False) -> bool:
        """Tenant-isolation gate for a connector — the connector twin of
        ``account_in_scope``. A superadmin, or an unscoped/single-tenant call (workspace_id
        None, or no WorkspaceStore wired), always may. Otherwise the connector's bound
        workspace must equal the caller's — a legacy/unbound connector counts as
        ``ws-default``. The API maps a False here to a 404 (existence-hiding)."""
        if is_superadmin or workspace_id is None or self.workspaces is None:
            return True
        conn_ws = self.workspaces.workspace_of_connector(connector_id) or DEFAULT_WORKSPACE
        return conn_ws == workspace_id

    def _account_ws(self, account_id: str) -> Optional[str]:
        """The workspace an account's notifications may be delivered through: single-tenant /
        no WorkspaceStore ⇒ None (global, byte-identical); else the account's bound workspace
        (an unbound/legacy account counts as ws-default). A scan of this account then fires
        ONLY that workspace's connectors — never another tenant's."""
        if self.workspaces is None:
            return None
        # Another cloud's scope has no `workspace_accounts` row: its workspace is the one
        # that connected it. Resolving it through the accounts table answered None, which
        # became ws-default, so a tenant's Azure/GCP/Kubernetes findings were previewed
        # against and DELIVERED through ws-default's connectors, signed with its secret
        # (adversarial review 2026-11-22). A scope nobody connected has no workspace and
        # so no connectors: `_NO_WORKSPACE` is an id no workspace can have, because None
        # here means "every connector" to the store.
        if (cnapp_ref.is_scope_uid(account_id)
                and cnapp_ref.provider_of_scope(account_id) != "aws"):
            ws = self.scopes.workspace_of_scope(account_id) if self.scopes is not None else None
            return ws or _NO_WORKSPACE
        return self.workspaces.workspace_of_account(account_id) or DEFAULT_WORKSPACE

    def list_accounts(self, *, onboarding_status=None, health=None,
                      workspace_id: Optional[str] = None, visible=None) -> List[dict]:
        rows = [_mask_account(a) for a in
                self._ws_accounts(workspace_id, visible, onboarding_status=onboarding_status,
                                  health=health)]
        # Enrich each row with the latest scan's posture (the registry holds only
        # lifecycle/health metadata). The console's accounts list shows a posture
        # column, drawn from the SAME source get_account_summary/org_overview use;
        # None until the account has a first scan.
        for row in rows:
            p = self.results.get_latest(row.get("account_id"))
            row["posture_score"] = p.get("posture_score") if p else None
            row["posture_grade"] = p.get("posture_grade") if p else None
        return rows

    def get_account(self, account_id: str) -> Optional[dict]:
        a = self.registry.get_account(account_id)
        return _mask_account(a) if a else None

    # ── multi-cloud scopes (F4 / F7) ──────────────────────────────────────────
    @staticmethod
    def _aws_scope(a: dict) -> dict:
        """An AWS account projected as a scope — the same fields a stored scope has, so a
        reader sees one shape for every cloud. Not stored: the account is the record."""
        return {"scope_uid": a["account_id"], "provider": "aws", "kind": "account",
                "native_id": a["account_id"], "parent_uid": None, "connection_id": None,
                "display_name": a.get("alias") or "", "lifecycle": "in_scope",
                "billable": True, "status": a.get("onboarding_status")}

    def list_scopes(self, *, workspace_id: Optional[str] = None,
                    provider: Optional[str] = None, visible=None) -> List[dict]:
        """Every scope the caller's workspace holds: its AWS accounts, projected, and its
        stored scopes for every other provider (each with its connection's status).
        ``provider`` narrows it to one cloud."""
        out = []
        if provider in (None, "aws"):
            out = [self._aws_scope(a) for a in self._ws_accounts(workspace_id, visible)]
        if self.scopes is not None and provider != "aws":
            status = {c["connection_id"]: c["status"]
                      for c in self.scopes.list_connections(self._scoped_ws(workspace_id))}
            for s in self._ws_scopes(workspace_id, visible):
                if provider is None or s["provider"] == provider:
                    out.append({**s, "status": status.get(s["connection_id"])})
        return out

    def get_scope(self, scope_uid: str) -> Optional[dict]:
        if cnapp_ref.is_scope_uid(scope_uid) and cnapp_ref.provider_of_scope(scope_uid) == "aws":
            a = self.registry.get_account(scope_uid)
            return self._aws_scope(a) if a else None
        if self.scopes is None:
            return None
        s = self.scopes.get_scope(scope_uid)
        if s is None:
            return None
        conn = self.scopes.get_connection(None, s["connection_id"])
        return {**s, "status": conn["status"] if conn else None}

    def scope_fields(self, scope_uid: str) -> dict:
        """Contract v2's four provider fields for one scope, from the hub's own records
        (docs/MULTICLOUD_ROADMAP.md, decision #7). Every v1 /accounts route that answers
        a JSON object carries them (``cnapp_api``), and so does each stored scan payload.

        * ``provider``: the cloud the scope uid names.
        * ``environment``: an AWS account's partition (its role ARN's, else its regions');
          another cloud's connection environment. None when the hub holds no record.
        * ``scope_path``: the scope and its ancestors as the hub knows them, root first.
          The hub stores no AWS organization tree, so an AWS account's path is itself;
          nothing is inferred from what a scan read."""
        provider = (cnapp_ref.provider_of_scope(scope_uid)
                    if cnapp_ref.is_scope_uid(scope_uid) else "aws")
        environment, path = None, [scope_uid]
        if provider == "aws":
            acct = self.registry.get_account(scope_uid)
            if acct:
                environment = self._account_partition(acct)
        elif self.scopes is not None:
            s = self.scopes.get_scope(scope_uid)
            if s is not None:
                conn = self.scopes.get_connection(None, s["connection_id"])
                environment = conn.get("environment") if conn else None
                path = list(reversed(self.scopes.ancestors(scope_uid))) or [scope_uid]
        return {"provider": provider, "environment": environment,
                "scope_uid": scope_uid, "scope_path": path}

    def scope_in_scope(self, scope_uid: str, *, workspace_id: Optional[str] = None,
                       is_superadmin: bool = False) -> bool:
        """Tenant-isolation gate for a scope — the account_in_scope twin. An AWS scope IS
        an account; any other scope belongs to its nearest bound ancestor's workspace."""
        if not cnapp_ref.is_scope_uid(scope_uid):
            return False
        if cnapp_ref.provider_of_scope(scope_uid) == "aws":
            return self.account_in_scope(scope_uid, workspace_id=workspace_id,
                                         is_superadmin=is_superadmin)
        if is_superadmin or workspace_id is None or self.workspaces is None:
            return True
        if self.scopes is None:
            return False
        # A non-AWS scope exists only through a connection, and a connection is always
        # bound to the workspace that made it. A scope with no bound ancestor is
        # therefore nobody's: never ws-default's, or a ws-default member could write
        # detections onto a scope uid before the tenant who owns it connects it.
        owner = self.scopes.workspace_of_scope(scope_uid)
        return owner is not None and owner == workspace_id

    def scope_findings(self, scope_uid: str) -> dict:
        """The scope's latest findings as provider-neutral v2 findings (F7).

        ``scanned`` distinguishes "no findings" from "never scanned": an empty list with
        scanned=False is a scope MonitorCloud has not looked at, and must not read as clean."""
        provider = cnapp_ref.provider_of_scope(scope_uid)
        payload = self.results.get_latest(scope_uid)
        head = self._scope_head(scope_uid, payload)
        if not payload:
            return {**head, "findings": []}
        return {**head,
                "findings": [cnapp_finding.from_v1(r, provider=provider,
                                                   scope_uid=scope_uid).v2()
                             for r in payload.get("results", [])]}

    # ── the console's view of any scope (console v1) ─────────────────────────
    # The per-account routes (/accounts/{id}/summary, /findings, /paths, /graph) read a
    # stored AWS payload behind account_gate, which knows only the AWS registry. A
    # non-AWS scope's payload has the same shape (the worker runs every provider's scan
    # through serialize_scanner), so these four read it behind scope_gate. Each answers
    # ``scanned``: a scope no scan has reached is a state the screen shows, never an
    # empty estate and never a 404.

    def _scope_head(self, scope_uid: str, payload: Optional[dict]) -> dict:
        """What every /scopes/{uid} view opens with: contract v2's four provider fields
        (``scope_fields``) and whether a scan has reached the scope."""
        return {**self.scope_fields(scope_uid), "scanned": bool(payload)}

    def scope_items(self, scope_uid: str, items) -> dict:
        """A list answer for one scope, as contract v2 serves it: the scope head, then
        ``items``. ``scanned`` says whether a scan has reached the scope, so an empty
        list from a scope never scanned is not read as a clean one. ``items`` is exactly
        what the matching /accounts/{account_id} route answers."""
        return {**self._scope_head(scope_uid, self.results.get_latest(scope_uid)),
                "items": list(items or [])}

    def scope_summary(self, scope_uid: str) -> dict:
        """The Overview's slice of a scope's latest scan: ``get_account_summary``'s body
        under a head that says whether there was one."""
        p = self.results.get_latest(scope_uid)
        head = self._scope_head(scope_uid, p)
        if not p:
            return head
        out = {**head, **self._summary_of(p)}
        if head["provider"] != "aws":
            # What the AWS-first capabilities (machine identity, unused access, ownership,
            # end of life) establish on this cloud, and what they do not. An AWS account's
            # summary is unchanged: there the modules themselves report.
            from engine import cnapp_dispositions
            out["capabilities"] = cnapp_dispositions.for_scope(head["provider"],
                                                               p.get("results"))
        return out

    def scope_catalog(self, scope_uid: str) -> dict:
        """The scope's finding catalog, each entry naming its provider and scope.

        An AWS account's is exactly ``get_finding_catalog``'s, the display-only overlays
        included, so a reader moving from the account route to this one loses nothing.
        A non-AWS scope's is the stored catalog alone: the overlays (controls, EDR and
        DSPM coverage, SAST, policies) read AWS shapes and would judge an Azure estate
        by them."""
        p = self.results.get_latest(scope_uid)
        head = self._scope_head(scope_uid, p)
        if not p:
            return {**head, "findings": []}
        entries = (self.get_finding_catalog(scope_uid) if head["provider"] == "aws"
                   else list(p.get("finding_catalog", [])))
        return {**head, "findings": [{**e, "provider": head["provider"],
                                       "scope_uid": scope_uid} for e in entries]}

    def scope_paths(self, scope_uid: str) -> dict:
        """Every ranked attack path and choke point of the scope's latest scan. Uncapped,
        like ``get_paths``: the summary carries the capped ten. The scan's caveats ride
        along when it has any: a scan whose path search was cut short says so in them
        (``cnapp_estate.ranked_caveat``), and a list without them reads as complete."""
        p = self.results.get_latest(scope_uid)
        return {**self._scope_head(scope_uid, p),
                "attack_paths": list((p or {}).get("attack_paths", [])),
                "choke_points": list((p or {}).get("choke_points", [])),
                **({"caveats": list(p["caveats"])} if (p or {}).get("caveats") else {}),
                **({"runtime_policies": list(p["runtime_policies"])}
                   if (p or {}).get("runtime_policies") else {})}

    def scope_graph(self, scope_uid: str) -> dict:
        p = self.results.get_latest(scope_uid)
        return {**self._scope_head(scope_uid, p), "graph": (p or {}).get("graph_full")}

    def scope_code_remediations(self, scope_uid: str) -> dict:
        """The Code Fixes view of any scope (``code_remediations`` under a head that says
        whether there was a scan). An unscanned scope is ``scanned: false`` with no
        proposals, never a 404 and never an empty view that reads as clean."""
        p = self.results.get_latest(scope_uid)
        head = self._scope_head(scope_uid, p)
        view = self.code_remediations(scope_uid) if p else None
        if view is None:
            view = {"proposals": [], "repo": "", "ref": "main", "iac_connected": False,
                    "vcs_opener_wired": self.vcs_pr_opener is not None,
                    "counts": {"findings": 0, "deliverable": 0, "unmatched": 0, "advisory": 0}}
        return {**head, **view}

    def clouds(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Posture by cloud: every provider the workspace holds a scope for, how many
        of its scopes a scan covers, and what the covered ones found.

        A scope is COVERED when it or an ancestor holds a stored scan: an Azure tenant
        scan reads every subscription its identity can see, and a subscription under
        it is a scope of its own with no payload. The posture is the mean over the
        stored scans and None where there is none. An unscanned cloud has no posture,
        not a perfect one, exactly as ``aggregate_overview`` reports no posture for an
        AWS estate with no scored account. A scope whose ancestor's scan is also stored
        is counted as scanned and listed, but its findings, paths and score are not
        summed again (``nested_scans_not_summed``)."""
        rows = self.list_scopes(workspace_id=workspace_id, visible=visible)
        payloads = {s["scope_uid"]: self.results.get_latest(s["scope_uid"]) for s in rows}
        by: Dict[str, dict] = {}
        for s in rows:
            prov = s["provider"]
            c = by.setdefault(prov, {
                "provider": prov, "scopes": 0, "scanned": 0, "covered": 0,
                "summary": {"PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0},
                "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "attack_paths": 0, "critical_attack_paths": 0, "coverage_incomplete": 0,
                "nested_scans_not_summed": 0,
                "_scores": [], "_crowns": set(), "_rows": []})
            uid = s["scope_uid"]
            p = payloads.get(uid)
            above = (self.scopes.ancestors(uid)[1:]
                     if self.scopes is not None and prov != "aws" else [])
            covered = bool(p) or any(payloads.get(a) for a in above)
            # a scope whose ancestor's scan is also stored was read by that scan too:
            # its own scan is listed, but not summed a second time
            nested = bool(p) and any(payloads.get(a) for a in above)
            row = {"scope_uid": uid, "kind": s.get("kind"),
                   "display_name": s.get("display_name") or "",
                   "parent_uid": s.get("parent_uid"), "status": s.get("status"),
                   "scanned": bool(p), "covered": covered,
                   "posture_score": None, "posture_grade": None, "critical_paths": 0}
            c["scopes"] += 1
            c["covered"] += int(covered)
            if p:
                c["scanned"] += 1
                paths = p.get("attack_paths", [])
                crit = sum(1 for ap in paths if ap.get("severity") == "CRITICAL")
                if nested:
                    c["nested_scans_not_summed"] += 1
                else:
                    for k in c["summary"]:
                        c["summary"][k] += int((p.get("summary") or {}).get(k, 0) or 0)
                    for e in p.get("finding_catalog", []):
                        sv = e.get("severity", "")
                        if sv in c["severity_counts"]:
                            c["severity_counts"][sv] += 1
                    c["attack_paths"] += len(paths)
                    c["critical_attack_paths"] += crit
                    # a cut list's length is a lower bound, and the roll-up says so (#60)
                    c["attack_paths_partial_scopes"] = (
                        c.get("attack_paths_partial_scopes", 0) + int(paths_partial(p)))
                    if p.get("posture_score") is not None:
                        c["_scores"].append(p["posture_score"])
                c["_crowns"].update(ap.get("terminal") for ap in paths
                                    if ap.get("terminal_kind") == "data")
                cov = p.get("coverage") or {}
                if cov.get("complete") is False:
                    c["coverage_incomplete"] += 1
                row.update(posture_score=p.get("posture_score"),
                           posture_grade=p.get("posture_grade"), critical_paths=crit)
            c["_rows"].append(row)
        out = []
        for prov in sorted(by, key=cnapp_ref.PROVIDERS.index):
            c = by[prov]
            scores, crowns, srows = c.pop("_scores"), c.pop("_crowns"), c.pop("_rows")
            c["posture_score"] = round(sum(scores) / len(scores), 1) if scores else None
            c["crown_jewels_at_risk"] = len(crowns)
            # Worst posture first among the scanned, then the unscanned, so the cap keeps
            # what needs looking at.
            srows.sort(key=lambda r: (not r["scanned"],
                                      r["posture_score"] if r["posture_score"] is not None
                                      else 101, r["scope_uid"]))
            c.update(capped(srows, 12, "scopes_by_posture"))
            out.append(c)
        return {"providers": out, "computed_at": self.clock()}

    # ── scanning ──────────────────────────────────────────────────────────────
    def trigger_scan(self, account_ids: Optional[List[str]] = None, *, all: bool = False,
                     spec: ScanSpec = DEFAULT_SPEC, workspace_id: Optional[str] = None,
                     is_superadmin: bool = False, visible=None) -> List[str]:
        """Enqueue scan jobs for ACTIVE accounts only. Returns one job id per account: the
        new job, or the one already queued or running for it — an account has at most one
        outstanding scan, so asking again joins it rather than scanning twice (review R-31).
        (The worker drains the queue; this never blocks on a scan.) Tenant-scoped: an
        ``all`` sweep covers only the caller's workspace; explicit ids outside the
        caller's workspace are silently skipped (never scan another tenant's account)."""
        if all:
            targets = [a["account_id"] for a in
                       self._ws_accounts(workspace_id, visible, onboarding_status="active")]
        else:
            targets = []
            for aid in (account_ids or []):
                if not self.account_in_scope(aid, workspace_id=workspace_id,
                                             is_superadmin=is_superadmin) \
                        or not self.sees(visible, aid):
                    continue
                a = self.registry.get_account(aid)
                if a and a.get("onboarding_status") == "active":
                    targets.append(aid)
        now = self.clock()
        job_ids = []
        for aid in targets:
            jid, _created = self.registry.enqueue_scan_job(aid, self.job_id_gen(),
                                                          now_epoch=now)
            if jid not in job_ids:
                job_ids.append(jid)
        return job_ids

    def get_scan_job(self, job_id: str) -> Optional[dict]:
        return self.registry.get_scan_job(job_id)

    def pending_jobs(self) -> List[dict]:
        return self.registry.list_scan_jobs(status="queued")

    def claim_next_job(self) -> Optional[dict]:
        """Take the next queued job for this worker, atomically (see
        AccountRegistry.claim_next_job): no two workers ever run the same job."""
        return self.registry.claim_next_job(self.clock())

    # ── scans of non-AWS scopes (v28) ────────────────────────────────────────
    def _open_scope_session(self, plugin, connection: dict, scope_uid: str):
        extra = {}
        if plugin.name == "azure" and connection.get("auth_method") == "federated_credential":
            extra["assertion"] = self.azure_assertion
        if (plugin.name == "gcp" and self.gcp_assertion is not None
                and connection.get("auth_method") == "workload_identity_federation"):
            from hub import cnapp_federation
            audience = str((connection.get("trust_binding") or {}).get("audience") or "")
            extra["assertion"] = self.gcp_assertion(audience)
            extra["subject_token_type"] = cnapp_federation.GCP_SUBJECT_TOKEN_TYPE
        return plugin.open_session(connection, self.secret_reader, scope_uid=scope_uid, **extra)

    # ── Google Cloud onboarding: a service account, keyless where the hub can be ──
    def connect_gcp(self, body: dict, *, workspace_id: str, created_by: str = "") -> dict:
        """Connect a Google Cloud organization, folder or project through a read-only
        service account. Two ways in:

        * ``workload_identity_federation`` (keyless): the customer's workload identity
          pool provider trusts this hub's own AWS-signed token; nothing is stored.
        * ``service_account_key`` (DEGRADED, a long-lived secret): the key is checked to
          be a key for the named account, stored behind a secret reference and never
          returned.

        Nothing is read from Google here: the connection is created pending, and
        ``validate_connection`` proves it (the session asserts the account, the probe
        lists the projects). ValueError for anything the caller can fix."""
        from hub import cnapp_federation, cnapp_scopes
        if self.scopes is None:
            raise ValueError("multi-cloud connections are not enabled on this deployment")
        kind = str(body.get("root_scope_kind") or "").strip()
        native = str(body.get("root_scope_native_id") or "").strip()
        problem = gcp_scope_problem(kind, native)
        if problem:
            raise ValueError(problem)
        email = str(body.get("service_account_email") or "").strip().lower()
        if not _GCP_SERVICE_ACCOUNT.match(email):
            raise ValueError("service_account_email must be the scanner service account's "
                             "address (name@project.iam.gserviceaccount.com)")
        method = str(body.get("auth_method") or "workload_identity_federation")
        trust = {"service_account_email": email}
        ref = None
        if method == "workload_identity_federation":
            if self.gcp_assertion is None:
                raise ValueError("this hub has no identity of its own to present to Google "
                                 "Cloud, so it cannot use a keyless connection. Run the hub in "
                                 "AWS with outbound identity federation, or connect with a "
                                 "service account key")
            audience = str(body.get("audience") or "").strip()
            problem = cnapp_federation.gcp_audience_problem(audience)
            if problem:
                raise ValueError(problem)
            trust["audience"] = audience
        elif method == "service_account_key":
            raw = str(body.get("key_json") or "")
            try:
                info = json.loads(raw)
            except (TypeError, ValueError):
                raise ValueError("the service account key is not JSON") from None
            if not isinstance(info, dict) or info.get("type") != "service_account":
                raise ValueError("that is not a service account key")
            if str(info.get("client_email") or "").lower() != email:
                # Refused before it is stored: the session would refuse it at scan time
                # anyway (IdentityMismatch), and by then the key is already kept.
                raise ValueError("the key belongs to another service account than the one "
                                 "named")
            customer = str(body.get("workspace_customer_id") or "").strip()
            subject = str(body.get("workspace_admin_subject") or "").strip()
            if bool(customer) != bool(subject):
                raise ValueError("the Workspace directory read needs both the customer id "
                                 "and the administrator to act as, or neither")
            if customer:
                if not _GCP_WORKSPACE_CUSTOMER.match(customer) or "@" not in subject:
                    raise ValueError("workspace_customer_id is my_customer or a C... id, "
                                     "and workspace_admin_subject is an administrator's address")
                trust["workspace_customer_id"] = customer
                trust["workspace_admin_subject"] = subject
        else:
            raise ValueError("auth_method must be workload_identity_federation or "
                             "service_account_key")
        if (method == "workload_identity_federation"
                and (body.get("workspace_customer_id") or body.get("workspace_admin_subject"))):
            raise ValueError("the Workspace directory read needs domain-wide delegation, "
                             "which a federated credential cannot use. Connect with a "
                             "service account key to turn this read on")
        root = cnapp_ref.scope_uid("gcp", kind, native)
        if self.scopes.get_scope(root) is not None:
            raise cnapp_scopes.ScopeConflict(f"scope {root} is already connected")
        if method == "service_account_key":
            try:
                ref = self.secret_writer(f"gcp-{kind}-{native}", raw)
            except Exception as e:                            # noqa: BLE001
                # The writers never put the value in their messages (hub/cnapp_secrets).
                raise ValueError(f"the key could not be stored: {e}") from None
        return self.scopes.create_connection(workspace_id, {
            "provider": "gcp", "environment": "public",
            "root_scope_kind": kind, "root_scope_native_id": native,
            "auth_method": method, "credential_ref": ref, "trust_binding": trust,
            "display_name": (str(body.get("display_name") or "").strip()
                             or f"Google Cloud {kind} {native}")}, created_by=created_by)

    # ── Oracle Cloud onboarding: an API key, checked before it is stored ────────
    def connect_oracle(self, body: dict, *, workspace_id: str, created_by: str = "") -> dict:
        """Connect an Oracle Cloud tenancy with an API key (deploy/oracle/README.md). The
        fields are checked and the private key is stored behind a secret reference, never
        returned. Nothing is read from Oracle here: the connection is created pending, and
        ``validate_connection`` proves it (the probe lists the compartments). ValueError for
        anything the caller can fix."""
        from engine import cnapp_endpoints, oracle_inventory
        from hub import cnapp_scopes
        if self.scopes is None:
            raise ValueError("multi-cloud connections are not enabled on this deployment")
        tenancy = str(body.get("tenancy_ocid") or "").strip()
        user = str(body.get("user_ocid") or "").strip()
        fingerprint = str(body.get("fingerprint") or "").strip().lower()
        region = str(body.get("region") or "").strip()
        key = str(body.get("private_key_pem") or "")
        realm = str(body.get("environment") or "oc1").strip()
        if realm not in cnapp_endpoints.names("oracle"):
            raise ValueError(f"environment must be one of {', '.join(cnapp_endpoints.names('oracle'))}")
        problem = oracle_inventory.connection_problem(tenancy, user, fingerprint, region, key)
        if problem:
            raise ValueError(problem)
        root = cnapp_ref.scope_uid("oracle", "tenancy", tenancy)
        if self.scopes.get_scope(root) is not None:
            raise cnapp_scopes.ScopeConflict(f"scope {root} is already connected")
        try:
            ref = self.secret_writer(f"oracle-tenancy-{tenancy}", key)
        except Exception as e:                                # noqa: BLE001
            # The writers never put the value in their messages (hub/cnapp_secrets).
            raise ValueError(f"the key could not be stored: {e}") from None
        return self.scopes.create_connection(workspace_id, {
            "provider": "oracle", "environment": realm,
            "root_scope_kind": "tenancy", "root_scope_native_id": tenancy,
            "auth_method": "api_key", "credential_ref": ref,
            "trust_binding": {"user_ocid": user, "fingerprint": fingerprint, "region": region},
            "display_name": (str(body.get("display_name") or "").strip()
                             or f"Oracle Cloud tenancy {tenancy[-12:]}")}, created_by=created_by)

    # ── Kubernetes onboarding: a registered token, checked before it is stored ─
    def connect_kubernetes(self, body: dict, *, workspace_id: str,
                           created_by: str = "") -> dict:
        """Connect a cluster with a token registered for MonitorCloud's reader role. The hub
        reaches the API server once, reads who the cluster is (its kube-system UID), keeps
        the token and CA behind a secret reference, and roots the connection at that UID.
        Nothing is stored unless the cluster answered. ValueError for anything the caller
        can fix; ScopeConflict when the cluster is already connected."""
        from engine import aws_kube, k8s_source
        from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable
        from hub import cnapp_scopes
        if self.scopes is None:
            raise ValueError("multi-cloud connections are not enabled on this deployment")
        api = str(body.get("api_server") or "").strip().rstrip("/")
        problem = k8s_source.api_server_problem(api)
        if problem:
            raise ValueError(problem)
        pem = k8s_source.ca_pem(body.get("ca_data") or "")
        token = str(body.get("token") or "").strip()
        if not token:
            raise ValueError("a token is required")
        factory = self.k8s_transport_factory or aws_kube.bearer_transport
        try:
            cluster = k8s_source.discover(factory(api, pem, token))
        except ReadDenied:
            raise ValueError("the API server refused the token: it cannot read the "
                             "kube-system namespace. Apply deploy/kubernetes/"
                             "overwatch-reader.yaml and create the token for its service "
                             "account") from None
        except (ReadThrottled, ReadUnavailable) as e:
            raise ValueError(f"could not identify the cluster: {e}") from None
        root = k8s_source.cluster_scope_uid(cluster.uid)
        if self.scopes.get_scope(root) is not None:
            raise cnapp_scopes.ScopeConflict(f"scope {root} is already connected")
        try:
            ref = self.secret_writer(f"k8s-{cluster.uid}",
                                     json.dumps({"token": token, "ca_pem": pem}))
        except Exception as e:                            # noqa: BLE001
            # The writers never put the value in their messages (hub/cnapp_secrets).
            raise ValueError(f"the token could not be stored: {e}") from None
        return self.scopes.create_connection(workspace_id, {
            "provider": "kubernetes", "environment": "default",
            "root_scope_kind": "cluster", "root_scope_native_id": cluster.uid,
            "auth_method": "registered_token", "credential_ref": ref,
            "trust_binding": {"api_server": api, "ca_sha256": k8s_source.ca_fingerprint(pem),
                              "distro": cluster.distro},
            # The store bounds display names (cnapp_scopes._validate_connection).
            "display_name": (str(body.get("display_name") or "").strip()
                             or f"Kubernetes cluster {cluster.uid}")}, created_by=created_by)

    # ── Azure onboarding: admin consent, bound by the state nonce ─────────────
    def start_azure_consent(self, environment: str, *, workspace_id: str,
                            created_by: str = "") -> dict:
        """Issue a consent request and the admin-consent link that carries its state."""
        from hub import cnapp_consent, cnapp_scopes
        if self.consents is None or self.scopes is None:
            raise ValueError("Azure onboarding is not enabled on this deployment")
        if environment not in cnapp_scopes.ENVIRONMENTS["azure"]:
            raise ValueError(f"azure environment must be one of "
                             f"{list(cnapp_scopes.ENVIRONMENTS['azure'])}")
        client_id = self.azure_apps.get(environment)
        if not client_id:
            raise ValueError(f"no MonitorCloud app registration is configured for the Azure "
                             f"{environment} environment (CNAPP_AZURE_CLIENT_ID_"
                             f"{environment.upper()})")
        if not self.azure_consent_redirect:
            raise ValueError("no consent redirect is configured "
                             "(CNAPP_AZURE_CONSENT_REDIRECT_URI)")
        rec = self.consents.create(workspace_id, "azure", environment, created_by=created_by)
        from engine import azure_directory
        # What the administrator is about to grant, from the reads that need it, so the
        # console shows the hub's list rather than a copy that can drift.
        return {"state": rec["state"], "expires_at": rec["expires_at"],
                "consent_url": cnapp_consent.azure_consent_url(
                    environment, client_id, self.azure_consent_redirect, rec["state"]),
                "grants": {"graph_permissions": list(azure_directory.GRAPH_PERMISSIONS),
                           "arm_roles": list(cnapp_consent.AZURE_ARM_ROLES)}}

    def complete_azure_consent(self, state: str, *, tenant: str, admin_consent: str,
                               error: str = "", workspace_id: str,
                               created_by: str = "") -> dict:
        """Turn a consent redirect into a connection rooted at the tenant. The state is used
        once, for the workspace it was issued to, before it expires; nothing else binds the
        tenant (hub/cnapp_consent.py)."""
        import re
        from hub import cnapp_consent
        if self.consents is None or self.scopes is None:
            raise ValueError("Azure onboarding is not enabled on this deployment")
        rec = self.consents.take(state, workspace_id, provider="azure")
        if error:
            code = re.sub(r"[^A-Za-z0-9_]", "", str(error))[:60]
            raise cnapp_consent.ConsentError(400, f"the administrator did not consent ({code})")
        if str(admin_consent).strip().lower() != "true":
            raise cnapp_consent.ConsentError(400, "Microsoft did not report admin consent")
        if not cnapp_consent.is_tenant_id(tenant):
            raise cnapp_consent.ConsentError(400, "the redirect's tenant is not a tenant id")
        tenant = tenant.lower()
        client_id = self.azure_apps.get(rec["environment"])
        if not client_id:
            raise cnapp_consent.ConsentError(400, f"no MonitorCloud app registration is "
                                                  f"configured for {rec['environment']}")
        conn = self.scopes.create_connection(workspace_id, {
            "provider": "azure", "environment": rec["environment"],
            "root_scope_kind": "tenant", "root_scope_native_id": tenant,
            "auth_method": self.azure_auth.get("method") or "federated_credential",
            "credential_ref": self.azure_auth.get("credential_ref"),
            "trust_binding": {"tenant_id": tenant, "client_id": client_id},
            "display_name": f"Azure tenant {tenant}"}, created_by=created_by)
        self.consents.bind(state, conn["connection_id"])
        return conn

    def validate_connection(self, connection_id: str, *, workspace_id: Optional[str] = None,
                            ) -> dict:
        """Open a session (which asserts the tenant) and make the provider's cheapest read;
        record what that proved on the connection, as a scan would (``run_scope_job``).
        KeyError when the caller cannot see it; ValueError when it cannot be validated."""
        if self.scopes is None or self.scopes.get_connection(
                self._scoped_ws(workspace_id), connection_id) is None:
            raise KeyError(connection_id)
        conn = self.scopes.connection_for_scan(connection_id)
        if conn["status"] == "disabled":
            # A success below would mark it active: re-enabling is not validation's call.
            raise ValueError("the connection is disabled")
        try:
            plugin = provider_registry().for_scope(conn["root_scope_uid"])
        except cnapp_provider.UnknownProvider as e:
            raise ValueError(str(e)) from None
        if not callable(getattr(plugin, "probe", None)):
            raise ValueError(f"validation is not available for {conn['provider']} yet")

        def record(health, detail, status=None):
            self.scopes.set_connection_health(connection_id, health=health, detail=detail,
                                              status=status, now=self.clock())
            return {"connection_id": connection_id, "health": health, "detail": detail,
                    "status": status or conn["status"]}
        try:
            session = self.scope_session_factory(plugin, conn, conn["root_scope_uid"])
            seen = plugin.probe(session)
        except cnapp_provider.IdentityMismatch as e:
            return record("unauthorized", str(e), "denied")
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as e:                            # noqa: BLE001
            cls = plugin.classify_error(e)
            return record("unauthorized" if cls == "unauthorized" else "degraded",
                          f"{type(e).__name__}: {e}"[:500])
        # The plugin says whether what it saw is enough (``healthy``) and why (``detail``);
        # either way the trust itself worked, so the connection is active.
        seen = dict(seen)
        healthy, detail = bool(seen.pop("healthy", False)), str(seen.pop("detail", ""))
        out = record("healthy" if healthy else "degraded", detail[:500], "active")
        return {**out, **seen}

    def trigger_scope_scan(self, scope_uid: str, *, requested_by: str = "",
                           workspace_id: Optional[str] = None,
                           is_superadmin: bool = False) -> dict:
        """Queue a scan of a non-AWS scope. KeyError when the caller cannot see it (the
        API's 404); ValueError when it cannot be scanned here, and why. One outstanding
        scan per scope: asking again returns the one already queued or running."""
        if self.scopes is None:
            raise ValueError("multi-cloud connections are not enabled on this deployment")
        if not self.scope_in_scope(scope_uid, workspace_id=workspace_id,
                                   is_superadmin=is_superadmin) \
                or self.get_scope(scope_uid) is None:
            raise KeyError(scope_uid)
        if cnapp_ref.provider_of_scope(scope_uid) == "aws":
            raise ValueError("an AWS account is scanned through POST /scans")
        scope = self.scopes.get_scope(scope_uid)
        conn = self.scopes.get_connection(None, scope["connection_id"])
        if conn is None or conn["status"] == "disabled":
            raise ValueError("this scope's connection is disabled")
        try:
            provider_registry().for_scope(scope_uid)
        except cnapp_provider.UnknownProvider as e:
            raise ValueError(str(e)) from None
        return self.scopes.enqueue_scan(scope_uid, self.job_id_gen(),
                                        requested_by=requested_by, now=self.clock())

    def _schedulable_scope(self, scope_uid: str, workspace_id: Optional[str],
                           is_superadmin: bool) -> bool:
        """KeyError when the caller cannot see the scope; True when it is an AWS account,
        whose cadence lives on ``accounts.scan_schedule`` (one store, not two)."""
        if not self.scope_in_scope(scope_uid, workspace_id=workspace_id,
                                   is_superadmin=is_superadmin) \
                or self.get_scope(scope_uid) is None:
            raise KeyError(scope_uid)
        if cnapp_ref.provider_of_scope(scope_uid) == "aws":
            return True
        if self.scopes is None:
            raise ValueError("multi-cloud connections are not enabled on this deployment")
        return False

    def _aws_schedule_state(self, account_id: str) -> dict:
        """An AWS account's cadence in the scope schedule's shape, read from the account
        row the scheduler itself reads (``AccountRegistry.scans_due``)."""
        from hub.cnapp_validate import scan_interval
        a = self.registry.get_account(account_id) or {}
        cadence = a.get("scan_schedule") or "off"
        try:
            interval = scan_interval(cadence)
        except ValueError:
            interval, cadence = None, "off"
        last = a.get("last_scan_at")
        held = None
        if interval is None:
            held = "scanned on demand only: no cadence is set"
        elif a.get("onboarding_status") != "active":
            held = (f"the account is {a.get('onboarding_status') or 'not onboarded'}, so "
                    "scheduled scans wait until it is active")
        elif a.get("health") == "unauthorized":
            held = ("the account's role was refused, so scheduled scans wait until it is "
                    "validated again")
        now = int(self.clock())
        next_due = None
        if held is None:
            next_due = now if last is None else max(now, int(last) + interval)
        return {"scope_uid": account_id, "scan_schedule": cadence, "last_queued_at": None,
                "last_scan_at": last, "next_due_at": next_due, "held": held}

    def scope_scan_schedule(self, scope_uid: str, *, workspace_id: Optional[str] = None,
                            is_superadmin: bool = False) -> dict:
        """A scope's cadence, when it is next due, and why it is held if the scheduler
        will not queue it (``ScopeStore.schedule_state``; an AWS account's from its
        account row)."""
        if self._schedulable_scope(scope_uid, workspace_id, is_superadmin):
            return self._aws_schedule_state(scope_uid)
        out = self.scopes.schedule_state(scope_uid, self.clock())
        try:
            provider_registry().for_scope(scope_uid)
        except cnapp_provider.UnknownProvider as e:
            out = {**out, "next_due_at": None, "held": str(e)}
        return out

    def set_scope_scan_schedule(self, scope_uid: str, schedule: Optional[str], *,
                                updated_by: str = "", workspace_id: Optional[str] = None,
                                is_superadmin: bool = False) -> dict:
        """Set a scope's cadence. An AWS account's goes to its account row through
        ``set_scan_schedule``, as PUT /accounts/{id}/schedule does. A provider with no
        plugin is refused: its scope could never be scanned, so a cadence on it would
        only read as watched."""
        from hub.cnapp_scopes import ScopeError
        if self._schedulable_scope(scope_uid, workspace_id, is_superadmin):
            self.set_scan_schedule(scope_uid, schedule)
            return self._aws_schedule_state(scope_uid)
        if (schedule or "off") != "off":
            try:
                provider_registry().for_scope(scope_uid)
            except cnapp_provider.UnknownProvider as e:
                raise ValueError(str(e)) from None
        try:
            self.scopes.set_scan_schedule(scope_uid, schedule, updated_by=updated_by,
                                          now=self.clock())
        except ScopeError as e:
            raise ValueError(str(e)) from None
        return self.scopes.schedule_state(scope_uid, self.clock())

    def schedule_due_scope_scans(self, *, workspace_id: Optional[str] = None) -> List[str]:
        """Queue a scan of every non-AWS scope whose cadence is due; return the new job
        ids. A scope whose provider has no plugin is never queued (it would never run),
        and one another tick queued first is not reported here (``enqueue_scan`` returns
        the outstanding scan, whose id was not minted by this call)."""
        if self.scopes is None:
            return []
        now = self.clock()
        job_ids: List[str] = []
        for uid in self.scopes.scans_due(now, workspace_id=self._scoped_ws(workspace_id)):
            try:
                provider_registry().for_scope(uid)
            except cnapp_provider.UnknownProvider:
                continue
            jid = self.job_id_gen()
            job = self.scopes.enqueue_scan(uid, jid, requested_by="scheduler", now=now)
            if job and job["job_id"] == jid:
                job_ids.append(jid)
        return job_ids

    # ── the organization dashboard (hub/cnapp_dashboard) ────────────────────
    @property
    def overview_layouts(self):
        if getattr(self, "_overview_layouts", None) is None:
            from hub.cnapp_dashboard import LayoutStore
            self._overview_layouts = LayoutStore(self.registry._be)
        return self._overview_layouts

    @property
    def dast_store(self):
        if getattr(self, "_dast_store", None) is None:
            from hub.cnapp_dashboard import DastStore
            self._dast_store = DastStore(self.registry._be)
        return self._dast_store

    def _scanned_estate(self, workspace_id: Optional[str], visible=None):
        """(uid, provider, payload) for every scope whose scan is stored: the workspace's
        active AWS accounts, then every other cloud's (a scope under a scanned ancestor is
        left out, ``_summed_scope_payloads``)."""
        out = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            p = self.results.get_latest(a["account_id"])
            if p:
                out.append((a["account_id"], "aws", p))
        out.extend(self._summed_scope_payloads(workspace_id, visible))
        return out

    def _ws_scope_uids(self, workspace_id: Optional[str], visible=None) -> List[Tuple[str, str]]:
        """(uid, provider) for every scope the caller sees, scanned or not."""
        rows = [(a["account_id"], "aws")
                for a in self._ws_accounts(workspace_id, visible, onboarding_status="active")]
        rows += [(s["scope_uid"], s["provider"]) for s in self._ws_scopes(workspace_id, visible)]
        return rows

    def org_coverage(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """What the dashboard can show, per data source: connected or not, and how much of
        it a scan or an import has reached. A panel whose source is not connected says so
        instead of reading as empty (CLAUDE.md rule 2)."""
        from engine import cnapp_ref as R
        from hub.cnapp_connectors import INBOUND_TYPES
        clouds = {c["provider"]: c for c in self.clouds(workspace_id=workspace_id,
                                                         visible=visible)["providers"]}
        sources = []
        for prov in R.PROVIDERS:
            c = clouds.get(prov)
            sources.append({"source": f"cloud:{prov}", "connected": bool(c and c["scopes"]),
                            "count": c["scopes"] if c else 0,
                            "scanned": c["scanned"] if c else 0,
                            "covered": c["covered"] if c else 0})
        uids = self._ws_scope_uids(workspace_id, visible)
        estate = self._scanned_estate(workspace_id, visible)
        if self.connectors is None:
            scanners = None
        else:
            ws = self._scoped_ws(workspace_id)
            scanners = [c for c in self.connectors.list_connectors(workspace_id=ws)
                        if c.type in INBOUND_TYPES]
        sources.append({"source": "code-scanners",
                        "connected": bool(scanners), "count": len(scanners or []),
                        "enabled": sum(1 for c in scanners or [] if c.enabled),
                        "why": None if scanners is not None else
                        "connectors are not enabled on this hub"})
        if self.state is None:
            imports = None
        else:
            imports = sum(len(self.state.list_ingest_docs(uid, limit=1000)) for uid, _ in uids)
        sources.append({"source": "imports", "connected": bool(imports), "count": imports,
                        "why": None if imports is not None else
                        "this hub has no import store"})
        repos = sum(1 for _, _, p in estate if (p.get("iac_source") or {}).get("files"))
        sources.append({"source": "repositories", "connected": bool(repos), "count": repos})
        dast = sum(1 for uid, _ in uids if self.dast_store.get(uid))
        sources.append({"source": "dast", "connected": bool(dast), "count": dast})
        if self.state is None:
            det = None
        else:
            det = sum(len(self.state.list_cdr_detections(uid, limit=1)) for uid, _ in uids)
        sources.append({"source": "runtime", "connected": bool(det), "count": det,
                        "why": None if det is not None else "this hub has no detection store"})
        runners = sum(1 for uid, prov in uids if prov == "kubernetes"
                      and self._runner_last(uid) is not None)
        sources.append({"source": "runners", "connected": bool(runners), "count": runners})
        # Registries (hub config and console) and how many hold a stored scan; and the
        # runtime AI control's verdict lane (aidr_decisions), by accounts reporting.
        regs = self._registry_connectors_in_scope(workspace_id) if visible is None else []
        sources.append({"source": "registries", "connected": bool(regs), "count": len(regs),
                        "scanned": sum(1 for rc in regs
                                       if self._registry_last_scan(rc.connector_id)),
                        "why": None if visible is None else
                        "registries are workspace-wide, and your view is limited to "
                        "visibility groups"})
        if self.state is None:
            ai = None
        else:
            ai = sum(1 for uid, prov in uids if prov == "aws"
                     and self.state.list_aidr_decisions(uid, limit=1))
        sources.append({"source": "ai-runtime", "connected": bool(ai), "count": ai,
                        "why": None if ai is not None else "this hub has no verdict store"})
        return {"sources": sources, "computed_at": int(self.clock())}

    def org_compliance_frameworks(self, *, workspace_id: Optional[str] = None,
                                  visible=None) -> dict:
        """Compliance by framework across every cloud: each framework's controls summed
        over every scanned scope (its native tags and the crosswalk's derived frameworks,
        as ``get_account_compliance`` builds them for any scope), its failure rate, and its
        worst scopes by failure rate with their counts. ``/org/compliance`` is unchanged."""
        from hub import cnapp_dashboard as DB
        _xw, fw, digest = self._get_crosswalk()
        per_scope = []
        for uid, prov, _p in self._scanned_estate(workspace_id, visible):
            comp = self.get_account_compliance(uid) or {}
            per_scope.append((uid, prov, {**(comp.get("native") or {}),
                                          **(comp.get("derived") or {})}))
        rows = DB.compliance_by_framework(per_scope, DB.framework_meta(fw))
        return {"frameworks": rows, "scopes_scanned": len(per_scope),
                "crosswalk_version": digest, "computed_at": int(self.clock())}

    TREND_DAYS = (7, 30)

    def org_trends(self, *, workspace_id: Optional[str] = None, visible=None,
                   days: int = 7) -> dict:
        """New, resolved and open findings and the posture change over the window, per
        scope of every cloud, from the lifecycle store (AWS accounts since the start; other
        clouds' scopes since ``record_scope_lifecycle``). A scope with no scan in the window
        says so. A scope nested under a scanned scope is listed but not added to the totals:
        its parent's scan read it too (``_summed_scope_payloads``' rule)."""
        from hub import cnapp_dashboard as DB
        if int(days) not in self.TREND_DAYS:
            raise ValueError(f"days must be one of {list(self.TREND_DAYS)}")
        now = int(self.clock())
        since = now - int(days) * 86400
        rows, totals = [], {"new": 0, "resolved": 0, "open": 0, "scans": 0}
        summed = {uid for uid, _, _ in self._summed_scope_payloads(workspace_id, visible)}
        for uid, prov in self._ws_scope_uids(workspace_id, visible):
            w = DB.trend_window(self.get_trend(uid), since) if self.state is not None else None
            nested = prov != "aws" and uid not in summed and self.results.get_latest(uid) is not None
            rows.append({"scope_uid": uid, "provider": prov, "window": w, "nested": nested,
                         "why": None if w else ("this hub has no lifecycle store"
                                                if self.state is None
                                                else "no scan finished in the window")})
            if w and not nested:
                for k in totals:
                    totals[k] += w[k]
        return {"days": int(days), "accounts": rows, "totals": totals,
                "not_recorded": [], "computed_at": now}

    def org_runtime(self, *, workspace_id: Optional[str] = None, visible=None,
                    window_hours: int = 24) -> dict:
        """Every scope's runtime detections last seen in the window, grouped by source,
        band, workload and namespace. A workload says whether a policy the scan PROPOSED
        (audit mode) covers it; MonitorCloud applies and blocks nothing."""
        from engine import k8s_kubearmor
        from hub import cnapp_dashboard as DB
        if int(window_hours) not in self.CLUSTER_WINDOWS:
            raise ValueError(f"window_hours must be one of {list(self.CLUSTER_WINDOWS)}")
        if self.state is None:
            return {"window_hours": int(window_hours), "detections": None,
                    "why": "this hub has no detection store"}
        since = int(self.clock()) - int(window_hours) * 3600
        dets, proposed = [], {}
        for uid, prov in self._ws_scope_uids(workspace_id, visible):
            for d in self.state.list_cdr_detections(uid, limit=2000):
                if int(d.get("last_seen_epoch") or 0) >= since and not d.get("archived"):
                    dets.append((uid, d))
            if prov == "kubernetes":
                p = self.results.get_latest(uid) or {}
                proposed[uid] = {(x.get("metadata") or {}).get("name")
                                 for x in p.get("runtime_policies") or [] if isinstance(x, dict)}
        out = DB.runtime_groups(dets, proposed, k8s_kubearmor.policy_name)
        return {"window_hours": int(window_hours), **out, "mode": "audit", "applied": 0,
                "why": None}

    def overview_layout(self, subject: str, workspace_id: Optional[str]) -> dict:
        got = self.overview_layouts.get(subject, workspace_id or "")
        return {"saved": got is not None, **(got or {"panels": [], "updated_at": None})}

    def set_overview_layout(self, subject: str, workspace_id: Optional[str], panels) -> dict:
        from hub.cnapp_dashboard import LayoutError
        try:
            out = self.overview_layouts.put(subject, workspace_id or "", panels,
                                            now=int(self.clock()))
        except LayoutError as e:
            raise ValueError(str(e)) from None
        return {"saved": True, **out}

    def reset_overview_layout(self, subject: str, workspace_id: Optional[str]) -> dict:
        self.overview_layouts.reset(subject, workspace_id or "")
        return {"saved": False, "panels": [], "updated_at": None}

    #: The largest DAST report accepted.
    DAST_MAX_BYTES = 20 * 1024 * 1024

    def import_dast(self, scope_uid: str, doc, *, imported_by: str = "",
                    workspace_id: Optional[str] = None, is_superadmin: bool = False) -> dict:
        """Store the latest DAST report for a scope (D38): import only, never a probe."""
        from engine import cnapp_dast
        self._visible_scope(scope_uid, workspace_id, is_superadmin)
        try:
            rep = cnapp_dast.parse_report(doc)
        except cnapp_dast.DastError as e:
            raise ValueError(str(e)) from None
        self.dast_store.put(scope_uid, rep, imported_by=imported_by, now=int(self.clock()))
        return {"scope_uid": scope_uid, "tool": rep["tool"], "generated": rep["generated"],
                "findings": len(rep["findings"]), "findings_total": rep["findings_total"],
                "findings_truncated": rep["findings_truncated"], "unrated": rep["unrated"]}

    def scope_dast(self, scope_uid: str) -> dict:
        rep = self.dast_store.get(scope_uid)
        return {**self.scope_fields(scope_uid), "imported": rep is not None,
                **({"report": rep} if rep else {})}

    def org_dast(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        from engine import cnapp_dast
        reports = [(uid, r) for uid, _ in self._ws_scope_uids(workspace_id, visible)
                   for r in [self.dast_store.get(uid)] if r]
        return {"reports": [{"scope_uid": u, "tool": r["tool"], "generated": r["generated"],
                             "imported_at": r["imported_at"],
                             "findings_total": r["findings_total"],
                             "findings_truncated": r["findings_truncated"]}
                            for u, r in reports],
                **cnapp_dast.summarize(reports), "mode": "imported",
                "computed_at": int(self.clock())}

    def org_code_secrets(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Secrets in the files of every connected repository (D38): kind, file, line and a
        first-4...last-4 preview; never the secret, and never tried against its service."""
        from engine.aws_sidescan import scan_text_secrets
        from hub import cnapp_dashboard as DB
        rows, files, skipped, repos = [], 0, 0, 0
        for uid, _prov, p in self._scanned_estate(workspace_id, visible):
            src = p.get("iac_source") or {}
            if not src.get("files"):
                continue
            repos += 1
            got = DB.code_secrets(uid, src, scan_text_secrets)
            rows.extend(got["findings"])
            files += got["files"]
            skipped += got["skipped_large"]
        by_kind: Dict[str, int] = {}
        for r in rows:
            by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
        return {"repositories": repos, "files": files, "skipped_large": skipped,
                "by_kind": dict(sorted(by_kind.items(), key=lambda kv: -kv[1])),
                **capped(rows, 200, "findings"), "verified": False,
                "computed_at": int(self.clock())}

    # ── a connection's history (schema v54) ──────────────────────────────────
    def connection_history(self, connection_id: str, *,
                           workspace_id: Optional[str] = None) -> Optional[dict]:
        """The connection's status and health changes, newest first, under a declared
        cap; None when the caller's workspace does not hold the connection."""
        if self.scopes is None:
            return None
        conn = self.scopes.get_connection(self._scoped_ws(workspace_id), connection_id)
        if conn is None:
            return None
        rows = self.scopes.history(connection_id, limit=200)
        total = self.scopes.history_total(connection_id)
        return {"connection_id": connection_id, "status": conn.get("status"),
                "health": conn.get("health"), "events": rows, "events_total": total,
                "events_truncated": total > len(rows)}

    # ── labels on any scope (schema v53) ─────────────────────────────────────
    @property
    def scope_tag_store(self):
        if getattr(self, "_scope_tags", None) is None:
            from hub.cnapp_scopes import ScopeTags
            self._scope_tags = ScopeTags(self.registry._be, now=self.clock)
        return self._scope_tags

    def _visible_scope(self, scope_uid: str, workspace_id: Optional[str],
                       is_superadmin: bool) -> None:
        if not self.scope_in_scope(scope_uid, workspace_id=workspace_id,
                                   is_superadmin=is_superadmin) \
                or self.get_scope(scope_uid) is None:
            raise KeyError(scope_uid)

    def scope_tags(self, scope_uid: str, *, workspace_id: Optional[str] = None,
                   is_superadmin: bool = False) -> dict:
        self._visible_scope(scope_uid, workspace_id, is_superadmin)
        return {"scope_uid": scope_uid, "tags": self.scope_tag_store.tags(scope_uid)}

    def set_scope_tags(self, scope_uid: str, tags, *, updated_by: str = "",
                       workspace_id: Optional[str] = None,
                       is_superadmin: bool = False) -> dict:
        """Replace a scope's labels. ValueError names a label that is refused."""
        from hub.cnapp_scopes import ScopeError
        self._visible_scope(scope_uid, workspace_id, is_superadmin)
        try:
            out = self.scope_tag_store.set_tags(scope_uid, tags, updated_by=updated_by,
                                                now=self.clock())
        except ScopeError as e:
            raise ValueError(str(e)) from None
        return {"scope_uid": scope_uid, "tags": out}

    # ── the cluster fleet (the Clusters screen) ──────────────────────────────
    #: The alert windows the Clusters screen offers, in hours.
    CLUSTER_WINDOWS = (24, 168, 720)
    #: A manual cluster is stale when its last scan is older than this.
    CLUSTER_STALE_MANUAL = 7 * 86400

    def _clusters(self, workspace_id, visible):
        if self.scopes is None:
            return []
        return [s for s in self._ws_scopes(workspace_id, visible)
                if s.get("provider") == "kubernetes"]

    def _runner_last(self, scope_uid: str) -> Optional[int]:
        r = self.registry._be.query_one(
            "SELECT MAX(received_at) AS at FROM k8s_runner_reports WHERE scope_uid = ?",
            (scope_uid,))
        at = dict(r)["at"] if r else None
        return int(at) if at is not None else None

    def org_clusters(self, *, workspace_id: Optional[str] = None, visible=None,
                     window_hours: int = 24) -> dict:
        """One row per Kubernetes cluster the caller sees: its connection, when it was
        onboarded, last scanned and last reported by its runner, its cadence and whether it
        is STALE, what its latest scan holds (namespaces, workloads, pods, nodes, findings,
        CIS, attack paths), its runtime detections in the window, the policies the scan
        proposed, and its labels. A figure the hub does not hold is None with the reason
        beside it, never 0: a cluster no scan has reached is not an empty cluster."""
        if int(window_hours) not in self.CLUSTER_WINDOWS:
            raise ValueError(f"window_hours must be one of {list(self.CLUSTER_WINDOWS)}")
        now = int(self.clock())
        clusters = self._clusters(workspace_id, visible)
        tags = self.scope_tag_store.tags_for([s["scope_uid"] for s in clusters])
        rows = [self._cluster_row(s, now, int(window_hours), tags.get(s["scope_uid"], []))
                for s in clusters]
        rows.sort(key=lambda r: (not r["stale"], -(r["critical_paths"] or 0), r["name"]))
        return {**capped(rows, 500, "clusters"), "window_hours": int(window_hours),
                "admission": ("admission decisions are kept under the webhook's own cluster "
                              "label, which is not tied to a connection, so they are not "
                              "counted here (Admission screen)"),
                "computed_at": now}

    def _cluster_row(self, s: dict, now: int, window_hours: int, tags: List[str]) -> dict:
        """One cluster's row: the Clusters screen's, and the head of its detail page."""
        from hub.cnapp_validate import scan_interval
        since = now - int(window_hours) * 3600
        uid = s["scope_uid"]
        conn = self.scopes.get_connection(None, s["connection_id"]) or {}
        p = self.results.get_latest(uid)
        sched = self.scopes.schedule_state(uid, now) or {}
        jobs = self.scopes.list_scans(uid, limit=1)
        last = sched.get("last_scan_at")
        try:
            interval = scan_interval(sched.get("scan_schedule") or "off")
        except ValueError:
            interval = None
        limit = 2 * interval if interval else self.CLUSTER_STALE_MANUAL
        if not p:
            stale, why = True, "no scan has reached this cluster yet"
        elif last is None:
            stale, why = True, "the time of its stored scan is not recorded"
        elif now - int(last) > limit:
            stale, why = True, (f"its last scan is older than "
                                f"{'twice its cadence' if interval else 'seven days'}")
        else:
            stale, why = False, None
        inv = (p or {}).get("cluster_inventory")
        counts, counts_why = {}, {}
        for k in ("namespaces", "workloads", "pods", "nodes"):
            if not p:
                counts[k], counts_why[k] = None, "not scanned"
            elif not isinstance(inv, dict):
                counts[k], counts_why[k] = None, ("scanned before the inventory was "
                                                  "stored: scan again")
            else:
                counts[k] = inv["counts"].get(k)
                if counts[k] is None:
                    src = "pods" if k == "workloads" else k
                    counts_why[k] = inv.get("gaps", {}).get(src, "not read")
        sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        cis = 0
        for e in (p or {}).get("finding_catalog", []):
            if e.get("severity") in sev:
                sev[e["severity"]] += 1
            if e.get("status") == "FAIL" and "CIS-K8S" in (e.get("compliance") or {}):
                cis += 1
        paths = (p or {}).get("attack_paths", [])
        if self.state is None:
            alerts = {"detections": None, "incidents": None,
                      "why": "this hub has no detection store"}
        else:
            alerts = self.state.count_cdr_detections(uid, since=since)
        policies = list((p or {}).get("runtime_policies") or [])
        return {
            "scope_uid": uid, "name": s.get("display_name") or uid,
            "distro": (conn.get("trust_binding") or {}).get("distro"),
            "status": conn.get("status"), "health": conn.get("health"),
            "health_detail": conn.get("health_detail"),
            "onboarded_at": conn.get("created_at"),
            "last_scan_at": last,
            "last_scan_status": jobs[0]["status"] if jobs else None,
            "scan_schedule": sched.get("scan_schedule"),
            "next_due_at": sched.get("next_due_at"), "held": sched.get("held"),
            "stale": stale, "stale_reason": why,
            "runner_last_report_at": self._runner_last(uid),
            "counts": counts, "counts_why": counts_why,
            "nodes": (inv or {}).get("nodes") if isinstance(inv, dict) else None,
            "findings": sev if p else None, "cis_failing": cis if p else None,
            "attack_paths": len(paths) if p else None,
            "critical_paths": sum(1 for a in paths if a.get("severity") == "CRITICAL")
            if p else None,
            "alerts": {**alerts, "window_hours": int(window_hours)},
            "policies": {"proposed": len(policies) if p else None, "mode": "audit",
                         "applied": 0},
            "tags": list(tags)}

    # ── one cluster's detail page ────────────────────────────────────────────
    #: The workload hygiene checks the Overview shows as tiles, in order.
    HYGIENE = ("K8S-WL-01", "K8S-WL-02", "K8S-WL-03", "K8S-WL-04", "K8S-WL-05",
               "K8S-WL-06", "K8S-WL-07")
    #: The frameworks the cluster checks are mapped to, as the mapping itself names them.
    CLUSTER_FRAMEWORKS = ("CIS-K8S", "DISA-STIG-K8S")

    @staticmethod
    def _check_states(results: List[dict]) -> Dict[str, str]:
        """check id -> FAIL / PASS / NOT EVALUATED / NOT ESTABLISHED / INFO, from one
        scan's stored rows: any FAIL fails; an INFO "NOT EVALUATED" is not evaluated; a
        WARN is not established; otherwise PASS when anything passed."""
        out: Dict[str, str] = {}
        for r in results:
            cid, st = r.get("check_id"), r.get("status")
            msg = str(r.get("message") or "")
            cur = out.get(cid)
            if st == "FAIL":
                out[cid] = "FAIL"
            elif cur == "FAIL":
                continue
            elif st == "INFO" and msg.startswith("NOT EVALUATED"):
                out[cid] = "NOT EVALUATED"
            elif st == "WARN" and cur != "NOT EVALUATED":
                out[cid] = "NOT ESTABLISHED"
            elif st == "PASS" and cur in (None, "INFO"):
                out[cid] = "PASS"
            elif cur is None:
                out[cid] = "INFO"
        return out

    def cluster_detail(self, scope_uid: str, *, window_hours: int = 24) -> dict:
        """Everything the cluster's detail page shows, read from ONE stored scan and stamped
        with that scan's time (``as_of``), so no two figures can come from different
        scans. A cluster no scan has reached says so; another kind of scope answers that
        it is not a cluster. Figures the scan does not hold carry their reason."""
        from engine import aws_checkdef as D
        head = {**self.scope_fields(scope_uid)}
        if cnapp_ref.provider_of_scope(scope_uid) != "kubernetes" or self.scopes is None:
            return {**head, "applies": False, "scanned": False,
                    "reason": "this scope is not a Kubernetes cluster"}
        if int(window_hours) not in self.CLUSTER_WINDOWS:
            raise ValueError(f"window_hours must be one of {list(self.CLUSTER_WINDOWS)}")
        s = self.scopes.get_scope(scope_uid)
        now = int(self.clock())
        row = self._cluster_row(s, now, int(window_hours),
                                self.scope_tag_store.tags(scope_uid))
        history = self.connection_history(s["connection_id"]) or {"events": [],
                                                                   "events_total": 0,
                                                                   "events_truncated": False}
        p = self.results.get_latest(scope_uid)
        out = {**head, "applies": True, "scanned": bool(p), "as_of": row["last_scan_at"],
               "cluster": row, "history": history}
        if not p:
            return out
        results = list(p.get("results") or [])
        states = self._check_states(results)
        defs = D.for_provider("kubernetes")

        hygiene = []
        for cid in self.HYGIENE:
            d = defs.get(cid)
            rows = [r for r in results if r.get("check_id") == cid]
            fails = [r for r in rows if r.get("status") == "FAIL"]
            tile = {"check_id": cid, "severity": d.severity if d else None,
                    "title": (d.risk.split(". ")[0] + ".") if d else cid}
            if not rows:
                tile.update(failing=None, why="this check is newer than the stored scan: "
                                              "scan again")
            elif states.get(cid) == "NOT EVALUATED":
                tile.update(failing=None, why=str(rows[0].get("message") or ""))
            else:
                tile.update(failing=len(fails), why=None,
                            **capped(sorted({str(r.get("resource")) for r in fails}), 10,
                                     "affected"))
            hygiene.append(tile)

        frameworks = []
        for fw in self.CLUSTER_FRAMEWORKS:
            mapped = sorted(cid for cid, d in defs.items() if fw in (d.compliance or {}))
            if not mapped:
                continue
            count = {"FAIL": 0, "PASS": 0, "NOT EVALUATED": 0, "NOT ESTABLISHED": 0,
                     "not in this scan": 0, "INFO": 0}
            failing = []
            for cid in mapped:
                st = states.get(cid, "not in this scan")
                count[st] = count.get(st, 0) + 1
                if st == "FAIL":
                    failing.append({"check_id": cid, "control": defs[cid].compliance[fw]})
            frameworks.append({"framework": fw, "mapped": len(mapped), "failing": count["FAIL"],
                               "passing": count["PASS"],
                               "not_evaluated": count["NOT EVALUATED"],
                               "not_established": count["NOT ESTABLISHED"],
                               "not_applicable": count["INFO"],
                               "not_in_scan": count["not in this scan"],
                               "failing_checks": failing})

        since = now - int(window_hours) * 3600
        if self.state is None:
            detections = {"items": None, "why": "this hub has no detection store"}
        else:
            items = [d for d in self.state.list_cdr_detections(scope_uid, limit=2000)
                     if int(d.get("last_seen_epoch") or 0) >= since and not d.get("archived")]
            detections = {**capped(items, 20, "items"), "why": None}
        try:
            runner = self.k8s_runner_coverage(scope_uid)
        except Exception as e:                            # noqa: BLE001
            runner = {"state": "unread", "reason": f"{type(e).__name__}: {e}"}
        policies = [{"name": ((x.get("metadata") or {}).get("name")),
                     "namespace": ((x.get("metadata") or {}).get("namespace"))}
                    for x in (p.get("runtime_policies") or []) if isinstance(x, dict)]
        inv = p.get("cluster_inventory")
        out["image_coverage"] = self.image_coverage(scope_uid, inv)
        out.update(
            hygiene=hygiene, frameworks=frameworks,
            runtime={"window_hours": int(window_hours), "detections": detections,
                     "runner": runner,
                     "policies": {"mode": "audit", "applied": 0, "proposed": policies}},
            inventory=inv if isinstance(inv, dict) else None,
            inventory_why=None if isinstance(inv, dict) else
            "scanned before the inventory was stored: scan again")
        return out

    def _cluster_lists(self, key: str, workspace_id, visible, limit: int) -> dict:
        rows, missing, cut = [], [], []
        for s in self._clusters(workspace_id, visible):
            uid = s["scope_uid"]
            p = self.results.get_latest(uid)
            inv = (p or {}).get("cluster_inventory")
            if not p:
                missing.append({"scope_uid": uid, "why": "not scanned"})
                continue
            if not isinstance(inv, dict):
                missing.append({"scope_uid": uid, "why": "scanned before the inventory was "
                                                         "stored: scan again"})
                continue
            if inv.get("gaps", {}).get("pods") and key == "workloads":
                missing.append({"scope_uid": uid, "why": inv["gaps"]["pods"]})
            if inv.get(f"{key}_truncated"):
                cut.append({"scope_uid": uid, "total": inv.get(f"{key}_total")})
            name = s.get("display_name") or uid
            rows.extend({**r, "scope_uid": uid, "cluster": name} for r in inv.get(key, []))
        rows.sort(key=lambda r: (-(r.get("failing") or 0), r["cluster"],
                                 r.get("namespace") or r.get("name") or "",
                                 r.get("name") or ""))
        return {**capped(rows, limit, key), "not_inventoried": missing,
                "cut_by_scan": cut}

    def org_cluster_namespaces(self, *, workspace_id: Optional[str] = None,
                               visible=None) -> dict:
        """Every cluster's namespaces with their pods, workloads and failing results."""
        return self._cluster_lists("namespaces", workspace_id, visible, 2000)

    def org_cluster_workloads(self, *, workspace_id: Optional[str] = None,
                              visible=None) -> dict:
        """Every cluster's workloads (a pod's controller) with their pods and failing
        results."""
        return self._cluster_lists("workloads", workspace_id, visible, 2000)

    def list_scope_scans(self, scope_uid: str) -> List[dict]:
        return self.scopes.list_scans(scope_uid) if self.scopes is not None else []

    def claim_next_scope_scan(self) -> Optional[dict]:
        """Take one queued scope scan, atomically, like ``claim_next_job``."""
        return self.scopes.claim_next_scan(self.clock()) if self.scopes is not None else None

    def reap_stale_jobs(self) -> dict:
        """Fail every running job, AWS or scope, whose lease lapsed (its worker stopped
        renewing it), so a worker that died mid-scan no longer strands its scope."""
        now = self.clock()
        return {"scan_jobs": self.registry.reap_stale_jobs(now),
                "scope_jobs": (self.scopes.reap_stale_scans(now)
                               if self.scopes is not None else [])}

    # ── continuous scheduling (cadence) ─────────────────────────────────────────
    def set_scan_schedule(self, account_id: str, schedule: Optional[str]) -> dict:
        """Set an account's scan cadence (off | hourly | daily | weekly | interval:N).
        Validates the grammar (fail-loud) before persisting to accounts.scan_schedule."""
        from hub import cnapp_validate
        cnapp_validate.scan_interval(schedule)      # raises ValueError on a bad grammar
        if not self.registry.get_account(account_id):
            raise KeyError(f"account {account_id} not found")
        self.registry.upsert_account(account_id, now_epoch=self.clock(),
                                     scan_schedule=(schedule or "off"))
        return _mask_account(self.registry.get_account(account_id))

    def schedule_due_scans(self, *, workspace_id: Optional[str] = None) -> List[str]:
        """Enqueue a scan for every active account whose cadence has elapsed and which
        has no queued/running job. Returns the new job ids. ``workspace_id`` scopes the
        sweep to one tenant (None => every tenant — the platform cron); the filter only
        engages when a WorkspaceStore is wired.

        A concurrent tick cannot double-enqueue: the transaction only made the read and
        the inserts atomic in ONE process, and every ``--interval`` worker schedules. On
        Postgres two ticks both passed the ``NOT EXISTS`` read. The v32 partial unique
        index refuses the second job, and an account another tick queued first is simply
        not reported as enqueued here (review R-31)."""
        now = self.clock()
        job_ids: List[str] = []
        with self.registry._be.transaction():
            for a in self.registry.scans_due(now, workspace_id=self._scoped_ws(workspace_id)):
                jid, created = self.registry.enqueue_scan_job(
                    a["account_id"], self.job_id_gen(), now_epoch=now)
                if created:
                    job_ids.append(jid)
        return job_ids

    # ── lifecycle / drift readers (fail-open when no state store) ────────────────
    def get_trend(self, account_id: str) -> List[dict]:
        return self.state.trend(account_id) if self.state is not None else []

    def get_forecast(self, account_id: str, *, horizon_days: int = 30) -> dict:
        """Project the posture score forward, or refuse to.

        The forecast half of FR-4. `get_trend` reports what was measured, which is a
        fact; this reports where it is heading, which is a claim — so it goes through
        `aws_trend`, whose whole discipline is that a claim below three usable
        MONTHS produces no number at all rather than a labelled one. A caveat
        travels separately from a value and only the value survives into the slide.

        THE COVERAGE DENOMINATOR IS A JUDGEMENT, and it is made here rather than in
        the pure module because it is the arguable part. A period is usable only if
        its scan coverage cleared the floor, and coverage needs a denominator that
        the store does not hold. Three candidates:

        * the registered catalogue (532 today) — WRONG, and quietly so. No account
          runs every check; an estate with no Neptune, no Timestream and no
          MemoryDB legitimately executes far fewer, so every period would sit under
          the floor and the forecast would refuse forever for a reason that has
          nothing to do with data quality.
        * a per-account expected set — right in principle, and the store does not
          have one; inferring it is the same problem again.
        * the account's own HIGH-WATER MARK, used here: the most checks this account
          has ever executed in one scan. Self-calibrating, needs nothing new, and it
          measures the thing that actually matters — this scan against this
          estate's normal.

        Its limitation, stated because it is real: if EVERY scan for an account was
        degraded, the high-water mark is degraded too and coverage reads 1.0. It
        catches the scan that went wrong, not the estate that was never reachable.
        `aws_perm_ledger`'s coverage manifest is the artefact for the latter, and it
        is per-scan rather than historical.
        """
        if self.state is None:
            return {}
        rows = self.state.trend(account_id)
        counts = self.state.coverage_counts(account_id)
        best = max(counts.values()) if counts else 0

        observations = []
        for r in rows:
            n = counts.get(r.get("scan_id"), 0)
            if n:
                observations.append((int(r.get("ts_epoch") or 0),
                                     float(r.get("posture_score") or 0.0),
                                     float(n) / best))
            else:
                # A scan with no coverage rows is not a scan that inspected nothing
                # — it is one whose coverage was never recorded, which is a
                # different sentence and the honest one to write. It cannot count
                # toward sufficiency, because there is no evidence it was clean;
                # but claiming it "measured nothing" would be a false statement
                # about a scan that plainly produced a score.
                observations.append((
                    int(r.get("ts_epoch") or 0), None, 0.0,
                    "this scan recorded no coverage rows, so what it inspected is "
                    "unknown. It is excluded because it cannot be verified, not because it failed"))

        series = aws_trend.monthly_series(
            observations, metric="posture score", unit="points")
        projection = aws_trend.project(series, horizon_days=horizon_days)
        out = projection.to_dict()
        out["series"] = {
            "describe": series.describe(),
            "periods": len(series.periods),
            "usable": len(series.usable),
            "gaps": [{"start_epoch": s, "reason": why} for s, why in series.gaps],
            "coverage_basis": (
                "%d checks, the most this account has run in one scan" % best
                if best else "no coverage recorded for this account"),
        }
        return out

    def get_mttr(self, account_id: str) -> dict:
        if self.state is None:
            return {}
        return self.state.mttr(account_id, by_severity=True, sla_days=SLA_DAYS,
                               now_epoch=self.clock())

    def get_drift(self, account_id: str) -> dict:
        """The latest scan row's drift counters (populated by record_posture)."""
        if self.state is None:
            return {}
        rows = self.state.trend(account_id)
        return rows[-1] if rows else {}

    def record_lifecycle(self, account_id: str, payload: dict, *, scan_id: str,
                        scan_epoch: int) -> dict:
        """Fold a completed scan's results into the shared StateStore (drift / trend /
        MTTR). Mirrors the CLI's ``--state`` pipeline (record_scan → classify_and_diff →
        record_posture). Region is pinned to ``HOSTED_REGION`` ('all') for a full
        multi-region hosted scan — a byte-stable coverage partition, never
        ``payload['region']`` (the engine mutates self.region during iteration).
        The one exception is a sweep whose region list could not be read
        (``als.REGION_LIST_UNREAD`` on its coverage): it ran in its own region only,
        and is filed as a one-region scan of it, so it cannot resolve the findings
        of regions it never looked at (``als.lifecycle_region``, the CLI's twin).
        Returns the drift dict."""
        from engine import aws_live_scanner as als
        ts = aws_state.make_scan_ts(scan_epoch)
        rows = [_LR(r.get("status", ""), r.get("check_id", ""), r.get("section", ""),
                    r.get("resource", ""), r.get("message", ""), r.get("severity", ""))
                for r in payload.get("results", [])]
        coverage = payload.get("coverage") or {}
        region = HOSTED_REGION
        if als.REGION_LIST_UNREAD in (coverage.get("not_enumerable") or {}):
            region = str(payload.get("region") or "unswept")
        counts = aws_state.severity_counts(rows)
        # the payload's QUALIFIED grade: None (withheld) must stay withheld in the trend
        self.state.record_scan(account_id, scan_id, ts, payload.get("posture_score", 0.0),
                               counts, region=region, scanner_version=als.VERSION,
                               **({"grade": payload["posture_grade"]}
                                  if "posture_grade" in payload else {}))
        drift = self.state.classify_and_diff(
            account_id, scan_id, ts, rows, region=region,
            global_sections=als.AWSLiveScanner.GLOBAL_SECTIONS,
            not_evaluated=(coverage.get("not_evaluated") or {}),
            empty_inventory_covers=als.EMPTY_INVENTORY_COVERS)
        self.state.record_posture(account_id, scan_id, drift)
        return drift

    def record_scope_lifecycle(self, scope_uid: str, payload: dict, *, scan_id: str,
                               scan_epoch: int) -> Optional[dict]:
        """``record_lifecycle`` for an Azure, Google Cloud, Kubernetes or Oracle scope scan,
        so its trend, new and resolved findings are kept as an AWS account's are. The
        lifecycle store's ``account`` column is opaque, so it holds the scope uid.

        Provider-neutral on purpose: a scope scan reads the whole scope, so every finding is
        filed under one partition (``HOSTED_REGION``) and there are no global sections; no
        "an empty listing covers these checks" map is passed, so a finding resolves only
        when its own check ran and no longer reports it. A check the scan could not
        evaluate is left out of the coverage, so it resolves nothing (rule 2). None when
        this hub has no lifecycle store."""
        if self.state is None:
            return None
        ts = aws_state.make_scan_ts(scan_epoch)
        rows = [_LR(r.get("status", ""), r.get("check_id", ""), r.get("section", ""),
                    r.get("resource", ""), r.get("message", ""), r.get("severity", ""))
                for r in payload.get("results", [])]
        coverage = payload.get("coverage") or {}
        self.state.record_scan(scope_uid, scan_id, ts, payload.get("posture_score", 0.0),
                               aws_state.severity_counts(rows), region=HOSTED_REGION,
                               scanner_version=str(payload.get("provider") or "scope"),
                               **({"grade": payload["posture_grade"]}
                                  if "posture_grade" in payload else {}))
        drift = self.state.classify_and_diff(
            scope_uid, scan_id, ts, rows, region=HOSTED_REGION,
            not_evaluated=(coverage.get("not_evaluated") or {}))
        self.state.record_posture(scope_uid, scan_id, drift)
        return drift

    # ── results ───────────────────────────────────────────────────────────────
    def get_paths(self, account_id: str) -> List[dict]:
        p = self.results.get_latest(account_id)
        return (p or {}).get("attack_paths", [])

    def path_proofs(self, account_id: str) -> Optional[dict]:
        """The evidence behind every hop of the account's ranked attack paths.

        A path says an attacker can walk it. This says, hop by hop, what the scan read
        to believe that, how firmly (from the properties the stored edge carries), which
        read-only commands re-read the same configuration, and what the evidence does not
        establish (``engine/cnapp_pathproof``). Computed at read time from the stored
        paths and graph: nothing is rescanned and the stored payload is not changed.
        None (a 404) when the account has no scan; ``graph_held`` false when the scan
        stored paths without a graph, in which case every hop is ``unknown`` and says so.
        The list is parallel to ``get_paths``: proof ``i`` is path ``i``."""
        from engine import cnapp_pathproof, cnapp_pathproof_clouds
        p = self.results.get_latest(account_id)
        if not p:
            return None
        provider = self._scope_provider(account_id)
        graph = p.get("graph_full")
        head = {"account": account_id, "graph_held": graph is not None,
                "strengths": [{"id": sid, "meaning": cnapp_pathproof.STRENGTH_MEANING[sid]}
                              for sid in cnapp_pathproof.STRENGTH_ORDER]}
        if provider != "aws":
            # another cloud's own rule table: running the AWS one over its graph had every
            # hop fall through (review 2026-11-22 follow-up, PP-1)
            return {**head, "provider": provider, "paths": cnapp_pathproof_clouds.prove_scope_paths(
                provider, p.get("attack_paths", []), graph)}
        from engine import aws_live_scanner as als
        rules = [*als.IAM_PRIVESC_RULES, als.IAM_PRIVESC_FULL_ADMIN]
        return {**head, "paths": cnapp_pathproof.prove_paths(p.get("attack_paths", []), graph, rules,
                                                          als.SCP_STATUSES)}

    def scope_path_proofs(self, scope_uid: str) -> dict:
        """Any scope's path proofs (``path_proofs``) under the scope head: an unscanned
        scope is ``scanned: false`` with no paths, never a 404 that reads as clean."""
        p = self.results.get_latest(scope_uid)
        body = self.path_proofs(scope_uid) if p else None
        return {**self._scope_head(scope_uid, p),
                **(body or {"graph_held": False, "strengths": [], "paths": []})}

    def scope_path_whatif(self, scope_uid: str, changes: List[dict]) -> Optional[dict]:
        """``path_whatif`` for any scope: an AWS account through ``aws_correlate``, every
        other cloud through its own search rebuilt from the stored graph
        (``engine/cnapp_whatif_scopes``). None (a 404) when no scan has reached the scope.
        Raises ``cnapp_whatif.ChangeError`` for a change the graph cannot take, or for a
        cloud with no search to run."""
        from engine import cnapp_whatif, cnapp_whatif_scopes
        if not changes:
            raise cnapp_whatif.ChangeError("no change was given")
        provider = self._scope_provider(scope_uid)
        if provider == "aws":
            return self.path_whatif(scope_uid, changes)
        p = self.results.get_latest(scope_uid)
        if not p:
            return None
        if not cnapp_whatif_scopes.supported(provider):
            raise cnapp_whatif.ChangeError(f"a fix cannot be tested on a {provider} scope: "
                                           f"there is no path search for it here")
        return {**self._scope_head(scope_uid, p), "provider": provider,
                **cnapp_whatif_scopes.simulate(provider, p.get("graph_full"),
                                               p.get("attack_paths", []), changes)}

    def path_whatif(self, account_id: str, changes: List[dict]) -> Optional[dict]:
        """What a proposed fix would sever: ``changes`` applied to a COPY of the account's
        stored graph, the scan's own path search run on it, and the result compared with
        the search run on the unchanged graph (``engine/cnapp_whatif``).

        Nothing is rescanned, nothing is stored and nothing in the customer's cloud is
        touched: it is a question asked of the last scan. The search is ``aws_correlate``'s,
        called exactly as ``_check_correlate`` calls it, so a simulation ranks what the scan
        ranked; the result says so itself when that does not reproduce the stored paths.
        None (a 404) when the account has no scan. Raises ``cnapp_whatif.ChangeError`` for
        a change the stored graph cannot take, which the API answers 422."""
        from engine import (aws_correlate, aws_deepplane, aws_graph, cnapp_whatif,
                            aws_live_scanner as als)
        p = self.results.get_latest(account_id)
        if not p:
            return None
        admin = f"capability:admin:{account_id}"

        def evaluate(graph: dict) -> List[dict]:
            g = aws_graph.SecurityGraph.from_dict(graph)
            if g.node("internet") is None:
                return []
            threatened = {e["dst"] for e in g.edges("THREAT_ON")}
            return [x.to_dict() for x in aws_correlate.enumerate_paths(
                g, {"internet"}, admin, aws_correlate.crown_nodes(g),
                als.AWSLiveScanner._edge_unconditioned, aws_deepplane.is_exploitable,
                lambda nid: nid in threatened)]

        return {"account": account_id,
                **cnapp_whatif.simulate(p.get("graph_full"), p.get("attack_paths", []), changes,
                                        evaluate=evaluate, path_kinds=aws_correlate.E_PATH)}

    def get_graph(self, account_id: str) -> Optional[dict]:
        p = self.results.get_latest(account_id)
        return (p or {}).get("graph_full")

    # ── who owns each surface asset (attack surface feature 7) ────────────────
    def surface_ownership_ctx(self, *, workspace_id: Optional[str] = None,
                              visible=None) -> dict:
        """What the workspace's stored AWS scans say about who owns a surface asset, read
        once for any number of surfaces: the public DNS names that point at each
        resource, where each account sits in the organisation, and the application
        registry.

        DNS names are joined over the accounts ``visible`` grants only, and the result
        then says the join was partial: a record in a hidden account is never shown.
        The organisation listing is read from any active account's scan in the
        workspace, because it describes the caller's own account."""
        from engine import cnapp_outward
        payloads: Dict[str, dict] = {}
        org: Dict[str, dict] = {}
        for a in self._ws_accounts(workspace_id, None, onboarding_status="active"):
            acct = a["account_id"]
            p = self.results.get_latest(acct)
            if not p:
                continue
            oa = p.get("org_accounts")
            if isinstance(oa, dict) and oa.get("read"):
                for row in oa.get("accounts") or ():
                    if row.get("id"):
                        org.setdefault(str(row["id"]), {
                            "name": row.get("name") or "", "ou_path": row.get("ou_path"),
                            "ou_gap": oa.get("ou_gap"), "listed_by": acct})
            if self.sees(visible, acct):
                payloads[acct] = p
        apps = None
        if self.applications is not None:
            try:
                apps = self.applications.applications(self._scoped_ws(workspace_id))
            except Exception:                         # noqa: BLE001
                apps = None
        dns = cnapp_outward.names_pointing_at(payloads)
        return {"names": dns["names"], "dns_read": bool(dns["read"]) and visible is None,
                "dns_partial": visible is not None, "org": org, "apps": apps}

    @staticmethod
    def _surface_ownership(account_id: str, surf: dict, ctx: dict) -> dict:
        """Put the ownership block on each asset of an AWS account's surface and re-rank
        it. Every field is read from a stored scan or the application registry. What
        was not read says so: an account no scan lists has no organisation path, and
        resource tags are not read at all, so no owner tag is shown."""
        from engine import aws_ownership
        org = ctx["org"].get(account_id)
        if org is None:
            ou_why = ("No scanned account in this workspace lists the organisation: the "
                      "management account is not onboarded, or its scan could not list "
                      "the organisation's accounts.")
        elif org.get("ou_path") is None:
            ou_why = (org.get("ou_gap") or "the latest scan of the management account "
                      "did not read the organisation's units")
        else:
            ou_why = ""
        apps = ctx.get("apps")
        aws_easm.add_dns_names(surf, ctx["names"].get(account_id) or {},
                               read=ctx["dns_read"])
        for a in surf.get("assets") or []:
            own = {"account": account_id, "account_name": (org or {}).get("name") or None,
                   "ou_path": (org or {}).get("ou_path"),
                   "ou_read": bool(org and org.get("ou_path") is not None),
                   "ou_why": ou_why, "application": None, "application_rule": None,
                   "application_basis": "", "application_candidates": []}
            if apps is None:
                own["application_basis"] = "no application registry is configured"
            else:
                att = aws_ownership.attribute(str(a.get("id") or ""), None, account_id, apps)
                app = next((x for x in apps if x.app_id == att.app_id), None)
                own["application"] = ({"id": app.app_id, "name": app.name,
                                       "owner": app.owner} if app else None)
                own["application_rule"] = att.rule
                own["application_basis"] = att.basis
                own["application_candidates"] = list(att.candidates)
            a["ownership"] = own
        surf["ownership"] = {
            "tags_read": False,
            "tags_note": ("Resource tags are not read, so an owner, team or cost-centre "
                          "tag is not shown and an application's tag selector cannot "
                          "match."),
            "dns_read": bool(ctx["dns_read"]), "dns_partial": bool(ctx["dns_partial"]),
            "org_read": org is not None}
        return surf

    def get_external_surface(self, account_id: str, *,
                             own_ctx: Optional[dict] = None,
                             trusted_workspace: Optional[str] = None) -> Optional[dict]:
        """External Attack Surface Management view: every internet-facing asset in
        this account's persisted graph joined to the config-validated exploit paths
        that begin at it (read-only, zero AWS calls). Recomputed on demand from the
        stored ``graph_full`` + ``attack_paths`` via the byte-pure ``aws_easm`` —
        single-sourced with the scan-time pass that fires EASM-01, mirrored by the
        frontend's lib/easm.ts in sample mode. None (→404) when the account has no
        scan; a well-formed empty surface when a scan exists but nothing is
        internet-facing.

        ``own_ctx`` (``surface_ownership_ctx``) adds each AWS asset's ownership block
        and the DNS names pointing at it (feature 7). ``trusted_workspace`` labels the
        limited-exposure list with that workspace's trusted ranges (feature 8)."""
        p = self.results.get_latest(account_id)
        if not p:
            return None
        provider = (cnapp_ref.provider_of_scope(account_id)
                    if cnapp_ref.is_scope_uid(account_id) else "aws")
        # What the surface could not see travels with it: an empty list is "nothing
        # internet-facing among what was read", never "nothing reachable" (rule 2).
        cov = aws_easm.surface_coverage(provider, p.get("results"), p.get("coverage"))
        gd = p.get("graph_full")
        if gd is None:
            return {"assets": [], "counts": aws_easm._empty_counts(), "coverage": cov}
        g = aws_graph.SecurityGraph.from_dict(gd)
        surf = {**aws_easm.build_surface(g, p.get("attack_paths") or [], provider,
                                         now=int(self.clock())),
                "coverage": cov}
        if own_ctx is not None and provider == "aws":
            surf = self._surface_ownership(account_id, surf, own_ctx)
        # interfaces a public range short of the whole internet can reach as far as the
        # security group (feature 8); absent when the scan predates it
        if isinstance(p.get("limited_exposure"), dict):
            surf["limited_exposure"] = p["limited_exposure"]
            # a range the workspace says is its own is labelled, never dropped
            if trusted_workspace is not None:
                from hub import cnapp_trusted_ranges as TR
                surf["limited_exposure"] = TR.annotate(
                    p["limited_exposure"], self.trusted_ranges.list(trusted_workspace))
        # each asset's first-seen date and what closed recently (feature 4)
        try:
            surf = self.surface_history.annotate(account_id, surf, now=self.clock())
        except Exception:                             # noqa: BLE001
            pass
        # what the customer's own outside-in scans saw of each asset (feature 5)
        try:
            from engine import cnapp_outside_in as OI
            rows = self.outside_in.latest(account_id)
            if rows:
                j = OI.judge(rows, surf, net_index=p.get("net_index"), graph=gd)
                for a in surf.get("assets") or []:
                    if a.get("id") in j["per_asset"]:
                        a["outside_in"] = j["per_asset"][a["id"]]
                surf["outside_in"] = {"observations": len(rows), "counts": j["counts"]}
        except Exception:                             # noqa: BLE001
            pass
        return surf

    def scope_external_surface(self, scope_uid: str) -> dict:
        """One scope's external surface under the scope head (contract v2's four fields
        and ``scanned``), for every cloud. A scope no scan has reached says so: no assets,
        and a coverage that is not complete, never an empty surface read as clean."""
        p = self.results.get_latest(scope_uid)
        head = self._scope_head(scope_uid, p)
        surf = self.get_external_surface(scope_uid)
        if surf is None:
            return {**head, "assets": [], "counts": aws_easm._empty_counts(),
                    "coverage": {"complete": False, "exposure_read": False, "not_read": [],
                                 "not_read_total": 0, "not_read_truncated": False,
                                 "unscanned_regions": [],
                                 "notes": ["No scan of this scope has completed."],
                                 "limits": list(aws_easm.MODEL_LIMITS.get(
                                     head["provider"], ()))}}
        return {**head, **surf}

    def org_external_surface(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """The external attack surface merged across every active AWS account and every
        scanned Azure, Google Cloud and Kubernetes scope — the fleet EASM view. Each asset
        is tagged with the account or scope it belongs to and its provider; counts are
        re-aggregated over the union. Scoped to ``workspace_id`` (a tenant); None =>
        every workspace (superadmin / single-tenant)."""
        assets: List[dict] = []
        incomplete: List[dict] = []
        unscanned: List[str] = []
        limits: Dict[str, List[str]] = {}
        seen: set = set()

        def fold(uid: str, provider: str, surf: dict) -> None:
            for asset in surf.get("assets", []):
                # A tenant's scan and its subscription's can both hold one resource, so
                # another cloud's asset is listed once. Each AWS account is its own scan
                # of its own resources, so an AWS asset is keyed by its account too.
                key = (provider, uid if provider == "aws" else "", asset.get("id"))
                if key in seen:
                    continue
                seen.add(key)
                assets.append({**asset, "account": uid, "provider": provider})
            cov = surf.get("coverage") or {}
            if cov.get("limits"):
                limits[provider] = list(cov["limits"])
            if not cov.get("complete"):
                incomplete.append({"account": uid, "provider": provider,
                                   "exposure_read": bool(cov.get("exposure_read")),
                                   "not_read_total": int(cov.get("not_read_total") or 0),
                                   "unscanned_regions": list(cov.get("unscanned_regions") or []),
                                   "notes": list(cov.get("notes") or [])})

        own_ctx = self.surface_ownership_ctx(workspace_id=workspace_id, visible=visible)
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            acct = a["account_id"]
            surf = self.get_external_surface(acct, own_ctx=own_ctx)
            if not surf:
                # an active account no scan has reached is not an empty surface
                unscanned.append(acct)
                continue
            fold(acct, "aws", surf)
        # Every other cloud's scanned scopes. A connection's root scope is what a scan
        # runs on, so a root no scan has reached is unscanned; a child scope with no scan
        # of its own is covered by its root's and is not listed.
        roots = ({c["root_scope_uid"] for c in self.scopes.list_connections(
                     self._scoped_ws(workspace_id))} if self.scopes is not None else set())
        for s in self._ws_scopes(workspace_id, visible):
            uid = s["scope_uid"]
            surf = self.get_external_surface(uid)
            if not surf:
                if uid in roots:
                    unscanned.append(uid)
                continue
            fold(uid, s["provider"], surf)
        assets = aws_easm.rank(assets)
        return {"assets": assets, "counts": aws_easm._counts(assets),
                # the fleet surface is complete only when every scope's is and every
                # active account and connected root has been scanned (rule 2)
                "coverage": {"complete": not incomplete and not unscanned,
                             "incomplete_accounts": incomplete,
                             "unscanned_accounts": sorted(unscanned),
                             "limits": [x for prov in sorted(limits) for x in limits[prov]]}}

    def outside_estate(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Attack surface feature 3: where the estate points OUTSIDE what MonitorCloud
        scans (``engine/cnapp_outward``). Every public DNS record the workspace's AWS, Azure
        and Google Cloud scans read, joined against what those scans hold, and the organisation's
        ACTIVE accounts that are not onboarded in this workspace.

        A restricted member's view is computed over the accounts in their groups only,
        and says so: a record pointing at an account outside their groups reads as
        outside, rather than the view revealing what a hidden account holds. Onboarding
        is judged over the whole workspace, so a hidden onboarded account is never
        listed as not onboarded."""
        from engine import cnapp_outward
        payloads, seen = {}, []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            seen.append(a["account_id"])
            p = self.results.get_latest(a["account_id"])
            if p:
                payloads[a["account_id"]] = p
        # feature 6, Azure and Google Cloud: each scope's own scan (a connection's root,
        # or a scope scanned on its own). A Kubernetes cluster adds what its load
        # balancers hold, so a record at a Service or Ingress is matched.
        scoped = {}
        for s in self._ws_scopes(workspace_id, visible):
            if s.get("provider") not in ("azure", "gcp", "kubernetes", "oracle"):
                continue
            p = self.results.get_latest(s["scope_uid"])
            if p:
                scoped[s["scope_uid"]] = p
        # An organisation's or tenant's scan already read the projects or subscriptions
        # under it, so one also scanned on its own would be counted twice: the
        # ancestor's scan stands for it. Only the scopes this view sees are compared.
        for uid, p in scoped.items():
            if not any(a in scoped for a in self.scopes.ancestors(uid)[1:]):
                seen.append(uid)
                payloads[uid] = p
        onboarded = [a["account_id"] for a in self.registry.list_accounts(
            workspace_id=self._scoped_ws(workspace_id))]
        # feature 6: the addresses these accounts held at an earlier scan and released.
        # Only the visible accounts' history is read, so a hidden account's is not shown.
        out = cnapp_outward.view(payloads, onboarded,
                                 self.surface_history.released_addresses(seen))
        if visible is not None:
            out["coverage"]["gaps"].append(
                "Computed over the accounts in your visibility groups only. A record that "
                "points at an account outside them is shown as outside what is scanned.")
            out["coverage"]["complete"] = False
        return out

    # ── API inventory and OpenAPI spec posture (parity plan P6.1 / P6.2) ─────────
    def _stored_api_inventory(self, scope_uid: str, payload: Optional[dict]) -> dict:
        """The inventory the scope's latest scan carried, or an empty one that says why it
        is empty: no scan, a scan from before the inventory existed, or (a Kubernetes
        cluster) a surface the reader does not list."""
        provider = cnapp_ref.provider_of_scope(scope_uid)
        inv = (payload or {}).get("api_inventory")
        if isinstance(inv, dict):
            return {**inv, "read": True}
        if not payload:
            why = "no scan of this scope has completed"
        else:
            why = "the latest scan carries no API inventory (the scan was made before the inventory existed, or it read no API source)"
        not_read = [{"surface": "API inventory", "why": why}]
        if provider == "kubernetes":
            not_read.append(cnapp_api_inventory.KUBERNETES_NOT_READ)
        return {**cnapp_api_inventory.inventory([], provider=provider, not_read=not_read),
                "read": False}

    def _judged_specs(self, scope_uid: str, entries: List[dict]) -> List[dict]:
        """Every spec ingested for the scope, bound and judged NOW against ``entries``:
        a spec posted before its API was scanned is bound by the scan that finds it."""
        if self.state is None:
            return []
        out = []
        for row in self.state.list_api_specs(scope_uid):
            red = row.get("reduced") or {}
            verdict = cnapp_openapi.judge(red, entries, row.get("target_resource"))
            out.append({
                "doc_id": row["doc_id"], "title": row.get("title") or "",
                "version": row.get("version") or "", "source_format": row["source_format"],
                "source_tool": row.get("source_tool"),
                "target_resource": row.get("target_resource"),
                "ingested_epoch": row["ingested_epoch"],
                "operations": red.get("operations_total", 0),
                "operations_truncated": bool(red.get("operations_truncated")),
                "servers": [s.get("url") for s in red.get("servers") or ()],
                **verdict})
        return out

    def api_inventory(self, scope_uid: str) -> dict:
        """The APIs a scope's latest scan read, every spec ingested for it, and each
        spec's binding and posture. ``scanned`` False is a scope no scan has reached,
        never an estate with no APIs; ``read`` False says the scan carried no inventory."""
        p = self.results.get_latest(scope_uid)
        inv = self._stored_api_inventory(scope_uid, p)
        entries = [dict(e) for e in inv.get("entries") or ()]
        specs = self._judged_specs(scope_uid, entries)
        by_entry: Dict[str, List[str]] = {}
        for s in specs:
            eid = (s.get("binding") or {}).get("entry_id")
            if eid:
                by_entry.setdefault(eid, []).append(s["doc_id"])
        for e in entries:
            e["specs"] = by_entry.get(e["entry_id"], [])
        rules: Dict[str, int] = {}
        for s in specs:
            for f in s["findings"]:
                rules[f["rule"]] = rules.get(f["rule"], 0) + 1
        status = [(s.get("binding") or {}).get("status") for s in specs]
        return {**self._scope_head(scope_uid, p), "read": inv["read"],
                "entries": entries, "summary": inv.get("summary") or
                cnapp_api_inventory.summary(entries),
                "sources": inv.get("sources") or [], "not_read": inv.get("not_read") or [],
                "specs": specs,
                "spec_summary": {
                    "total": len(specs),
                    "bound": sum(1 for x in status if x in ("bound", "operator")),
                    "ambiguous": status.count("ambiguous"),
                    "unmatched": status.count("unmatched"),
                    "findings": dict(sorted(rules.items()))}}

    def org_api_inventory(self, *, workspace_id: Optional[str] = None,
                          visible=None) -> dict:
        """Every scope's API entries in the caller's workspace that the caller may see
        (P0.4), each tagged with its scope. Capped and declared: the per-scope view carries
        every entry and every spec."""
        entries: List[dict] = []
        scanned = 0
        for s in self.list_scopes(workspace_id=workspace_id, visible=visible):
            v = self.api_inventory(s["scope_uid"])
            scanned += int(bool(v["scanned"]))
            entries += [{**e, "scope_uid": s["scope_uid"]} for e in v["entries"]]
        entries.sort(key=lambda e: (-len(e.get("issues") or ()), e["provider"], e["name"],
                                    e["entry_id"]))
        return {"scopes_scanned": scanned,
                "summary": cnapp_api_inventory.summary(entries),
                **capped(entries, 500, "entries")}

    def _ingest_api_spec(self, account_id: str, parsed, doc_id: str,
                         target_resource: Optional[str], tool: str, now: int) -> dict:
        """The apispec lane (parity plan P6.2): store the REDUCED spec, then bind and judge
        it against the latest scan. Nothing about the scanned estate changes."""
        spec = parsed.api_spec
        reduced = spec.reduced()
        target = target_resource or None
        if target is not None and len(target) > 512:          # an id, never a document
            raise ValueError("target_resource is longer than 512 characters")
        self.state.upsert_api_spec(account_id, doc_id, source_format=parsed.source_format,
                                   title=spec.title, version=spec.version, source_tool=tool,
                                   target_resource=target, reduced=reduced, epoch=now)
        entries = self._stored_api_inventory(
            account_id, self.results.get_latest(account_id)).get("entries") or []
        verdict = cnapp_openapi.judge(reduced, entries, target)
        entry = next((e for e in entries
                      if e["entry_id"] == verdict["binding"].get("entry_id")), None)
        return {"doc_id": doc_id, "lane": "apispec", "source_format": parsed.source_format,
                "title": spec.title, "version": spec.version,
                "operations": reduced["operations_total"],
                "mapping_status": verdict["binding"]["status"],
                "entry_id": verdict["binding"].get("entry_id"),
                "resolved_node": (entry or {}).get("graph_node"),
                "binding": verdict["binding"], "findings": verdict["findings"],
                "gaps": verdict["gaps"], "notes": parsed.notes}

    def get_blast_radius(self, account_id: str, node: str,
                         *, max_hops: int = 8) -> Optional[dict]:
        """Blast radius of a graph node, computed ON DEMAND from the account's persisted
        ``graph_full`` (read-only; zero AWS calls). Over the attack-edge universe
        (``aws_correlate.E_PATH``) it answers: what crown-jewel / admin can ``node`` REACH
        (forward), and what can REACH ``node`` (reverse). Returns None when the account has
        no scan (→404). ``max_hops`` is clamped to a sane bound. Imports-and-calls the
        byte-frozen ``aws_correlate`` (E_PATH, crown_nodes) — never edits it."""
        gd = self.get_graph(account_id)
        if gd is None:
            return None
        return self._blast_radius(gd, node, max_hops, aws_correlate.E_PATH)

    def scope_blast_radius(self, scope_uid: str, node: Optional[str], *,
                           max_hops: int = 8) -> dict:
        """Blast radius for a node of ANY scope's graph, under the scope head. An AWS
        account's answer is ``get_blast_radius``'s. Another cloud's graph is read from its
        stored scan and walked over its own provider's attack edges
        (``cnapp_correlate.vocabulary``); its crown jewels and admin capabilities are the
        same node marks every provider's graph uses. A scope no scan has reached answers
        ``scanned: false``, never an empty radius."""
        provider = cnapp_ref.provider_of_scope(scope_uid)
        if provider == "aws":
            gd = self.get_graph(scope_uid)
        else:
            gd = (self.results.get_latest(scope_uid) or {}).get("graph_full")
        head = {**self.scope_fields(scope_uid), "scanned": gd is not None}
        if gd is None:
            return head
        if not node:
            return {**head, "node": None, "exists": False,
                    "detail": "name a node of this scope's graph with ?node="}
        edges = (aws_correlate.E_PATH if provider == "aws"
                 else cnapp_correlate.vocabulary((provider,)).path_edges)
        return {**head, **self._blast_radius(gd, node, max_hops, edges)}

    def _blast_radius(self, gd: dict, node: str, max_hops: int, edges) -> dict:
        """Forward and reverse reachability from ``node`` over ``edges``, the crown jewels
        and admin capabilities it reaches, and what reaches it."""
        hops = max(1, min(int(max_hops or 8), 12))
        g = aws_graph.SecurityGraph.from_dict(gd)

        def _seg(nid: str) -> str:
            return nid.rsplit("/", 1)[-1].rsplit(":", 1)[-1]

        def _row(nid: str, path: List[str], terminal: Optional[str] = None) -> dict:
            nd = g.node(nid) or {}
            props = nd.get("props") or {}
            return {"id": nid, "kind": nd.get("kind", "Unknown"),
                    "label": props.get("name") or _seg(nid),
                    "path": path, "terminal": terminal}

        if g.node(node) is None:
            return {"node": node, "exists": False, "kind": None, "label": _seg(node),
                    "reaches": [], "reached_by": [], "internet_reachable": False,
                    "max_hops": hops, "counts": {"crowns": 0, "admins": 0, "sources": 0}}

        E = edges
        fwd = g.reachable(node, E, max_hops=hops)
        rev = g.reverse_reachable(node, E, max_hops=hops)
        crowns = aws_correlate.crown_nodes(g)
        admins = {n["id"] for n in g.nodes("AdminCapability")}

        reaches: List[dict] = []
        for nid, path in fwd.items():
            term = "data" if nid in crowns else ("admin" if nid in admins else None)
            if term:
                reaches.append(_row(nid, path, term))
        # crowns first, then shortest path, then id — a stable, most-critical-first order
        reaches.sort(key=lambda r: (r["terminal"] != "data", len(r["path"]), r["id"]))

        reached_by = [_row(nid, path) for nid, path in rev.items()]
        reached_by.sort(key=lambda r: (len(r["path"]), r["id"]))
        internet = any((g.node(nid) or {}).get("kind") == "InternetSource" for nid in rev)

        nd = g.node(node)
        return {"node": node, "exists": True, "kind": nd.get("kind", "Unknown"),
                "label": (nd.get("props") or {}).get("name") or _seg(node),
                "reaches": reaches, "reached_by": reached_by,
                "internet_reachable": internet, "max_hops": hops,
                "counts": {"crowns": sum(1 for r in reaches if r["terminal"] == "data"),
                           "admins": sum(1 for r in reaches if r["terminal"] == "admin"),
                           "sources": len(reached_by)}}

    def _graph_with_runtime(self, account_id: str, graph_dict: dict):
        """Rehydrate ``graph_dict`` and apply the READ-TIME overlays that make the enrichment
        props WQL/Control-queryable — runtime_monitored (EDR coverage) + DSPM data_types/
        sensitivity_tier — WITHOUT mutating graph_full (the pristine native seed) or aws_correlate."""
        g = aws_graph.SecurityGraph.from_dict(graph_dict)
        if self.state is not None:
            aws_edr.apply_runtime_monitored(g, self._edr_sensor_records(account_id), account=account_id)
            # SAST overlay — CodeWeakness annotations from ingested CodeQL/Semgrep, so the
            # Explorer and WQL see them without mutating the pristine graph_full seed.
            aws_ingest.apply_sast_overlay(g, self.state.list_sast_findings(account_id))
        aws_dspm.apply_dspm(g)                                # data_types / sensitivity_tier (pure)
        return g

    def run_wql(self, account_id: str, query: dict) -> Optional[dict]:
        """Run a WQL query against the account's persisted graph (read-only; on-demand — never
        stored). None when the account has no scan (→404). Raises ValueError on a malformed /
        unsafe query (→400). The graph is runtime_monitored-overlaid so the endpoint-security
        queries are live. Imports-and-calls aws_wql (which imports frozen aws_correlate)."""
        gd = self.get_graph(account_id)
        if gd is None:
            return None
        from engine import aws_wql
        g = self._graph_with_runtime(account_id, gd)
        try:
            rows = aws_wql.evaluate(query, g)
        except aws_wql.WQLError as e:
            raise ValueError(str(e))
        return {"count": len(rows), "nodes": rows}

    def get_issues(self, account_id: str, *, severity: Optional[str] = None,
                   status: Optional[str] = None) -> List[dict]:
        p = self.results.get_latest(account_id) or {}
        out = []
        for r in p.get("results", []):
            if r.get("status") not in ("FAIL", "WARN"):
                continue
            if severity and r.get("severity") != severity:
                continue
            if status and r.get("status") != status:
                continue
            out.append(r)
        return out

    def get_sast_findings(self, account_id: str, *, min_band: Optional[str] = None,
                          on_path: Optional[bool] = None, cwe: Optional[str] = None,
                          tool: Optional[str] = None) -> List[dict]:
        """Owned SAST findings (CodeQL/Semgrep) for an account, ranked by severity
        amplified by the owning resource's reachability. Read-only off the state store."""
        state = self._require_state()
        return state.list_sast_findings(account_id, min_band=min_band, on_path=on_path,
                                        cwe=cwe, tool=tool)

    def attack_coverage(self, account_id: str) -> dict:
        """Align the account's findings to MITRE ATT&CK — the offence lens. A failing
        control marks its technique(s) exposed. Matrix + node-link graph + per-technique
        findings. Read-only off the finding catalog."""
        return aws_mitre.attack_rollup(self.get_finding_catalog(account_id))

    def d3fend_coverage(self, account_id: str) -> dict:
        """Align the account's findings to MITRE D3FEND — the defence lens. A failing
        control marks its countermeasure(s) a gap. Same shape as ATT&CK."""
        return aws_mitre.d3fend_rollup(self.get_finding_catalog(account_id))

    def org_attack_coverage(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """ATT&CK alignment across every active account's findings (the org offence lens)."""
        return aws_mitre.attack_rollup(self.org_findings(workspace_id=workspace_id,
                                                         visible=visible))

    def org_d3fend_coverage(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """D3FEND alignment across every active account's findings (the org defence lens)."""
        return aws_mitre.d3fend_rollup(self.org_findings(workspace_id=workspace_id,
                                                         visible=visible))

    def _sast_findings_catalog(self, account_id: str) -> List[dict]:
        """Fold ingested SAST findings into the finding_catalog, GROUPED BY CWE so the
        workspace shows one row per weakness class rather than hundreds of raw hits.
        DISPLAY-ONLY (ingested, never touches the FAIL-only posture score), exactly like
        the EDR/DSPM coverage findings. A group's severity is the worst member band, and
        it is marked on_attack_path when ANY member sits on an internet-to-crown chain,
        so the Findings screen's path marker lights up. Empty when nothing was ingested."""
        if self.state is None:
            return []
        rows = self.state.list_sast_findings(account_id, include_suppressed=False)
        if not rows:
            return []
        from collections import defaultdict
        # The MITRE CWE catalogue (id -> name) from the signature DB, so a group reads
        # "CWE-89: Improper Neutralization of ... (SQL Injection)" instead of a bare id.
        cwe_names = self._vuln_bundle().get("cwe") or {}
        groups: dict = defaultdict(list)
        for r in rows:
            groups[r.get("cwe") or "uncategorized"].append(r)
        out = []
        for cwe, members in sorted(groups.items()):
            worst = max(members, key=lambda m: int(m.get("priority_score") or 0))
            on_path = any(m.get("on_attack_path") for m in members)
            exposed = sum(1 for m in members if m.get("on_attack_path"))
            tools = sorted({m.get("source_tool") or "sast" for m in members})
            nodes = sorted({m.get("node_id") for m in members if m.get("node_id")})
            name = cwe_names.get(cwe)
            label = ("uncategorized weakness" if cwe == "uncategorized"
                     else f"{cwe}: {name}" if name else cwe)
            out.append({
                "check_id": f"SAST-{cwe}" if cwe != "uncategorized" else "SAST",
                "section": "Code",
                "severity": (worst.get("priority_band") or worst.get("severity") or "MEDIUM"),
                "status": "WARN",
                "on_attack_path": on_path,
                "compliance": {"NIST 800-53": "SA-11"},   # developer security testing
                "remediation_cmd": ("Fix the flagged source locations and re-run the scanner, or "
                                    "triage false positives in the tool and re-upload the SARIF."),
                "risk": (f"{len(members)} static-analysis finding(s) of {label} from "
                         f"{', '.join(tools)} on deployed code ({exposed} on a path from the "
                         f"internet to the most sensitive data). A code-level weakness on a reachable "
                         f"resource is an entry point an attacker can use, not only a code-quality warning."),
                "impact": ("A weakness like this on an internet-reachable resource that leads to the most "
                           "sensitive data is the source-code part of an attack path the graph already scores."),
                "steps": [f"Open /accounts/{account_id}/sast?cwe={cwe} for the ranked findings."
                          if cwe != "uncategorized" else
                          f"Open /accounts/{account_id}/sast for the ranked findings.",
                          "Fix the resources on an attack path first (an attacker can really reach them).",
                          "Re-upload the SARIF to confirm the weakness is resolved."],
                **capped(nodes, 500, "affected"),
                "count": len(members), "distinct": len(nodes), "account": account_id,
            })
        return out

    def get_finding_catalog(self, account_id: str) -> List[dict]:
        """The deduped, severity-ranked finding_catalog (risk / business impact /
        step-by-step remediation / compliance / affected resources) for an account's
        latest scan — the data source for the Findings workspace + detail panel. When
        Controls are configured, their synthetic WARN entries are appended (display-only)."""
        base = list((self.results.get_latest(account_id) or {}).get("finding_catalog", []))
        return (base + self._controls_for_account(account_id)
                + self._edr_coverage_findings(account_id) + self._dspm_coverage_findings(account_id)
                + self._sast_findings_catalog(account_id)
                + self._policies_for_account(account_id))

    # ── grounded copilot (Slice 2) ────────────────────────────────────────────
    def _account_copilot_tools(self, account_id: str) -> dict:
        """The read-only capabilities the agentic copilot may call for one account, each
        bound + scoped. All are pure reads over the persisted scan — zero AWS calls."""
        return {
            "external_surface": lambda: self.get_external_surface(account_id),
            "image_assurance": lambda: self.image_assurance(account_id),
            "threat_intel": lambda: self.threat_intel(account_id),
            "attack_paths": lambda: self.get_paths(account_id),
            "vulns": lambda **f: self.list_vulns(account_id, **f),
            "findings": lambda: self.get_finding_catalog(account_id),
            "summary": lambda: self.get_account_summary(account_id),
            "blast_radius": lambda node, max_hops=8: self.get_blast_radius(
                account_id, node, max_hops=max_hops),
        }

    def _org_copilot_tools(self, workspace_id: Optional[str], visible=None) -> dict:
        """The org-level capability set (no per-node blast-radius / single-account
        posture — those need an account)."""
        return {
            "external_surface": lambda: self.org_external_surface(workspace_id=workspace_id, visible=visible),
            "image_assurance": lambda: self.org_image_assurance(workspace_id=workspace_id, visible=visible),
            "threat_intel": lambda: self.org_threat_intel(workspace_id=workspace_id, visible=visible),
            "attack_paths": lambda: self.org_attack_paths(workspace_id=workspace_id, visible=visible),
            "vulns": lambda **f: self.org_vulns(workspace_id=workspace_id, visible=visible, **f),
            "findings": lambda: self.org_findings(workspace_id=workspace_id, visible=visible),
        }

    def copilot_answer(self, account_id: str, question: str) -> Optional[dict]:
        """Answer a natural-language question about this account's latest scan. The
        AGENTIC copilot first tries to route the question to a read-only platform tool
        (attack paths, blast radius, EASM, image assurance, threat intel, vulns,
        findings, posture) and answers from the LIVE result; else it falls back to the
        grounded RAG answerer over the scan corpus. None if the account has no scan.
        Offline-safe unless a copilot LLM seam was injected (RAG fallback only)."""
        p = self.results.get_latest(account_id)
        if not p:
            return None
        corpus = aws_copilot.build_corpus(findings=p.get("finding_catalog", []),
                                          paths=p.get("attack_paths", []),
                                          chokes=p.get("choke_points", []))
        return aws_copilot_agent.answer(
            question, tools=self._account_copilot_tools(account_id),
            corpus=corpus, llm=self._copilot_llm)

    def org_copilot_answer(self, question: str, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Agentic copilot over the portfolio: org-level tools + the merged RAG corpus
        across ACTIVE accounts. Scoped to ``workspace_id`` (a tenant); None => every
        workspace (superadmin/single-tenant)."""
        findings, paths, chokes = [], [], []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            p = self.results.get_latest(a["account_id"])
            if not p:
                continue
            findings += p.get("finding_catalog", [])
            paths += p.get("attack_paths", [])
            chokes += p.get("choke_points", [])
        corpus = aws_copilot.build_corpus(findings=findings, paths=paths, chokes=chokes)
        return aws_copilot_agent.answer(
            question, tools=self._org_copilot_tools(workspace_id, visible),
            corpus=corpus, llm=self._copilot_llm)

    def get_account_summary(self, account_id: str) -> Optional[dict]:
        """Dashboard-shaped slice of an account's latest scan — posture + compliance
        + top attack paths/choke points + a severity histogram. Feeds the per-account
        Overview screen (the registry row alone has no compliance/paths)."""
        p = self.results.get_latest(account_id)
        if not p:
            return None
        return self._summary_of(p)

    @staticmethod
    def _summary_of(p: dict) -> dict:
        """The summary body of one stored scan, for an AWS account or any other scope:
        the payloads share a shape, because the worker runs every provider's scan
        through serialize_scanner."""
        sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for e in p.get("finding_catalog", []):
            s = e.get("severity", "")
            if s in sev:
                sev[s] += 1
        return {
            "account": p.get("account"), "region": p.get("region"),
            "posture_score": p.get("posture_score"), "posture_grade": p.get("posture_grade"),
            "summary": p.get("summary", {}), "severity_counts": sev,
            "compliance_scorecard": p.get("compliance_scorecard", {}),
            "graph": p.get("graph"),
            **capped(p.get("attack_paths"), 10, "attack_paths"),
            **capped(p.get("choke_points"), 10, "choke_points"),
            # The stored list is itself cut at the engine's limit when the scan says so:
            # its length is then a lower bound, not the number of paths (#60).
            **({"attack_paths_partial": True, "caveats": list(p["caveats"])}
               if paths_partial(p) else {}),
            # What this scan did NOT establish, travelling with the number it did.
            # A grade rendered without it is a grade whose denominator is unknown.
            "coverage": p.get("coverage"),
            "permission_ledger": p.get("permission_ledger"),
            # Why posture_grade is None when it is (R-37): serialize_scanner withholds
            # the letter below the coverage floor and records the qualification here.
            # Without it the console could only draw a letterless dial and say nothing.
            "posture_coverage": p.get("posture_coverage"),
        }

    def patch_overview(self, account_id: str) -> Optional[dict]:
        """The SSM Patch Manager compliance slice of an account's latest scan — managed
        instances and the patches missing on each. Feeds the per-account Patch Management
        screen. None (→404) if the account has no scan; an empty {instances: []} if the
        scan carried no patch data (the screen then renders an honest empty dashboard)."""
        p = self.results.get_latest(account_id)
        if not p:
            return None
        pc = p.get("patch_compliance") or {}
        return {"as_of_epoch": int(pc.get("as_of_epoch") or 0),
                "instances": list(pc.get("instances", []))}

    def org_patch(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Patch compliance merged across all active accounts — the fleet Patch Management
        view. ``as_of`` is the most recent account scan's reference time. Scoped to
        ``workspace_id`` (a tenant); None => every workspace (superadmin/single-tenant)."""
        as_of = 0
        instances: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            p = self.results.get_latest(a["account_id"])
            if not p:
                continue
            pc = p.get("patch_compliance") or {}
            as_of = max(as_of, int(pc.get("as_of_epoch") or 0))
            instances += list(pc.get("instances", []))
        return {"as_of_epoch": as_of, "instances": instances}

    def org_overview(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Roll every active account's latest scan into an org posture summary.
        (Metadata aggregation across per-account results; cross-account graph-union
        correlation is a separate follow-on — see docs.)"""
        # Over the accounts this member may see (P0.4): an unscanned account a visibility
        # group hides is neither listed nor counted against the member's grade.
        active = [a["account_id"] for a in self._ws_accounts(
            workspace_id, visible, onboarding_status="active")]
        payloads = [(a, self.results.get_latest(a)) for a in active]
        ov = aggregate_overview([p for _a, p in payloads if p])
        unscanned = [a for a, p in payloads if not p]
        ov.update(capped(unscanned, 50, "accounts_without_scan"))
        ov.update(org_grade_qualification(ov, unscanned))
        return ov

    def _summed_scope_payloads(self, workspace_id: Optional[str],
                               visible=None) -> List[Tuple[str, str, dict]]:
        """(uid, provider, payload) for every non-AWS scope the caller sees whose scan is
        stored, less those whose ancestor's scan is also stored: that scan read them too,
        so theirs is not counted a second time (``clouds``' rule)."""
        if self.scopes is None:
            return []
        scoped = {}
        for s in self._ws_scopes(workspace_id, visible):
            p = self.results.get_latest(s["scope_uid"])
            if p:
                scoped[s["scope_uid"]] = (s["provider"], p)
        return [(uid, prov, p) for uid, (prov, p) in sorted(scoped.items())
                if not any(a in scoped for a in self.scopes.ancestors(uid)[1:])]

    def _scope_catalog_rows(self, workspace_id: Optional[str], visible=None) -> List[dict]:
        """Every non-AWS scope's stored finding catalog, each entry naming its provider and
        scope (``_summed_scope_payloads``). The overlays are AWS shapes and are not applied
        (``scope_catalog``)."""
        return [{**e, "account": uid, "provider": prov, "scope_uid": uid}
                for uid, prov, p in self._summed_scope_payloads(workspace_id, visible)
                for e in p.get("finding_catalog", [])]

    def org_scope_paths(self, *, workspace_id: Optional[str] = None, visible=None,
                        limit: int = 50) -> dict:
        """Every non-AWS scope's ranked attack paths, each naming its provider and scope
        (``account`` too, which is how the console opens a path's graph), highest score
        first, under a declared cap. ``scopes_partial`` counts the scopes whose own scan
        says its path list is cut: with any, the list is not the whole picture.
        ``critical_attack_paths`` is counted before the cap."""
        rows: List[dict] = []
        scanned = partial = 0
        for uid, prov, p in self._summed_scope_payloads(workspace_id, visible):
            scanned += 1
            partial += int(paths_partial(p))
            rows.extend({**ap, "account": uid, "provider": prov, "scope_uid": uid}
                        for ap in p.get("attack_paths", []))
        rows.sort(key=lambda ap: (-float(ap.get("score") or 0), str(ap.get("scope_uid")),
                                  str(ap.get("entry")), str(ap.get("terminal"))))
        return {**capped(rows, limit, "attack_paths"), "scopes_scanned": scanned,
                "scopes_partial": partial,
                "critical_attack_paths": sum(1 for ap in rows
                                             if ap.get("severity") == "CRITICAL")}

    def org_findings(self, *, workspace_id: Optional[str] = None, visible=None,
                     include_controls: bool = True, clouds: str = "aws") -> List[dict]:
        """Flat, severity-ranked finding_catalog across all active accounts, each entry tagged
        with its account — the org-wide Findings queue. Control WARN overlays are included by
        default (the Findings queue shows them); ``include_controls=False`` returns ONLY real
        scan findings so the Projects business-impact roll-up is not inflated by display-only
        controls (and so it matches the SAMPLE Projects path, which reads raw findings).

        ``clouds="all"`` adds every non-AWS scope's catalog (``_scope_catalog_rows``) and
        tags every row with ``provider`` and ``scope_uid``, for the console's queue and its
        provider filter. The default stays the AWS estate: the roll-ups that read this
        (MITRE, projects, reports) judge AWS shapes."""
        if clouds not in ("aws", "all"):
            raise ValueError("clouds must be aws or all")
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "": 4}
        out: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            p = self.results.get_latest(a["account_id"]) or {}
            for e in p.get("finding_catalog", []):
                tagged = dict(e)
                tagged["account"] = a["account_id"]
                if clouds == "all":
                    tagged.update(provider="aws", scope_uid=a["account_id"])
                out.append(tagged)
            if include_controls:
                out.extend(self._controls_for_account(a["account_id"]))   # display-only WARN overlay
                out.extend(self._edr_coverage_findings(a["account_id"]))   # EDR-01 coverage gap (WARN)
                out.extend(self._dspm_coverage_findings(a["account_id"]))  # DSPM-GAP classification (WARN)
                out.extend(self._policies_for_account(a["account_id"]))    # POLICY-xx policy-as-code (WARN)
        if clouds == "all":
            # the overlays above are the AWS account's too
            out = [e if e.get("provider") else {**e, "provider": "aws",
                                                "scope_uid": e.get("account")} for e in out]
            if self.scopes is not None:
                out.extend(self._scope_catalog_rows(workspace_id, visible))
        out.sort(key=lambda e: (order.get(e.get("severity", ""), 4), e.get("check_id", "")))
        return out

    # ── the estate (Platform slice): materialised, recomputed only when inputs change ──
    def _estate_key(self, workspace_id: Optional[str], visible=None) -> str:
        """The materialised estate a call reads: its workspace's, or ``cnapp_estate.ALL``
        for an unscoped call (and for every call on a single-tenant hub).

        A RESTRICTED member's estate is a different estate and has its own key, the
        workspace plus the digest of the groups it was computed over. Keyed by the
        workspace alone, the first member to ask would decide what every other member of
        the workspace is served: a restricted member handed the whole workspace's cached
        paths, or an unrestricted one handed a subset as if it were the whole."""
        from hub import cnapp_estate as ES
        scoped = self._scoped_ws(workspace_id)
        key = ES.ALL if scoped is None else scoped
        return key if visible is None else f"{key}#visible:{visible.digest()}"

    def _estate_inputs(self, workspace_id: Optional[str], visible=None):
        """(the active AWS accounts, the non-AWS scopes by their workspace) an estate is
        computed from: the workspace's, narrowed to ``visible``. A hidden account's graph
        is never read, so a path cannot cross into it and name what is there."""
        ws = self._scoped_ws(workspace_id)
        aws = [a["account_id"] for a in
               self._ws_accounts(ws, visible, onboarding_status="active")]
        parts: Dict[Optional[str], List[str]] = {}
        if self.scopes is not None:
            for s in self._ws_scopes(ws, visible):
                parts.setdefault(self.scopes.workspace_of_scope(s["scope_uid"]),
                                 []).append(s["scope_uid"])
        return aws, parts

    def estate(self, *, workspace_id: Optional[str] = None, visible=None,
               force: bool = False) -> dict:
        """Both estate views for a workspace, served from the materialised estate when the
        graphs it was computed from are unchanged (``cnapp_estate.fingerprint``), and
        recomputed (then stored) when any changed. ``force`` recomputes regardless (the
        estate job). A cached estate is therefore never served stale: the worker keeps it
        warm, and a request that finds it cold computes it. A restricted member's estate
        (``visible``) is computed over their groups only, under its own key; the worker
        never warms it, so the first such request computes it."""
        from hub import cnapp_estate as ES
        key = self._estate_key(workspace_id, visible)
        aws, parts = self._estate_inputs(workspace_id, visible)
        keys = aws + [uid for part in parts.values() for uid in part]
        versions = self.results.graph_versions(keys)
        # Which tenant each input is joined in. It is part of what the estate was computed
        # from: an account or scope re-bound to another workspace changes the join without
        # changing any graph, and the materialised estate must not outlive that.
        tenants = {a: self._account_tenant(a) for a in aws}
        tenants.update({u: self._tenant_key(ws) for ws, part in parts.items() for u in part})
        # So is the view's own version: a hub upgraded to a view that reads more must not
        # serve the estate the old view stored.
        fp = ES.fingerprint({**versions, "__estate_view__": ESTATE_VIEW,
                             "__tenants__": json.dumps(sorted(tenants.items()))})
        cached = None if force else self.estate_store.get(key)
        if cached is not None and cached["fingerprint"] == fp:
            return cached["payload"]
        graphs = self.results.graphs([k for k in keys if k in versions])
        now = self.clock()
        payload = {
            "aws": self._aws_estate_view({k: graphs[k] for k in aws if k in graphs}),
            "cross_cloud": self._cross_cloud_view(
                self._scopes_by_tenant(parts, graphs),
                self._aws_by_tenant({a: graphs[a] for a in aws if a in graphs})),
            "computed_at": now, "fingerprint": fp,
        }
        self.estate_store.put(key, fp, now, payload)
        return payload

    def request_estate(self, scope_key: str) -> None:
        """A scope's graph was just stored: ask for its workspace's estate (and, on a
        multi-tenant hub, the unscoped one) to be recomputed in the background."""
        from hub import cnapp_estate as ES
        now = self.clock()
        if self.workspaces is None:
            self.estate_store.request(ES.ALL, now)
            return
        if cnapp_ref.is_scope_uid(scope_key) and \
                cnapp_ref.provider_of_scope(scope_key) != "aws" and self.scopes is not None:
            ws = self.scopes.workspace_of_scope(scope_key)
        else:
            ws = self.workspaces.workspace_of_account(scope_key)
        self.estate_store.request(ws or DEFAULT_WORKSPACE, now)
        self.estate_store.request(ES.ALL, now)

    def run_estate_jobs(self, *, limit: int = 10,
                        lease: Optional[Callable[[Callable[[], object]], object]] = None) -> list:
        """Recompute every requested estate (the worker runs this after the scan queues).
        Each job is claimed atomically and recomputed under a lease; a request that lands
        while it runs makes it run once more. An estate that fails to compute is recorded,
        never left running, and requests keep computing it on their own meanwhile."""
        from hub import cnapp_estate as ES
        done = []
        while len(done) < limit:
            key = self.estate_store.claim(self.clock())
            if key is None:
                break
            ctx = lease(lambda k=key: self.estate_store.heartbeat(k, self.clock())) \
                if lease is not None else None
            error = None
            try:
                if ctx is not None:
                    with ctx:
                        self.estate(workspace_id=None if key == ES.ALL else key, force=True)
                else:
                    self.estate(workspace_id=None if key == ES.ALL else key, force=True)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as e:                    # noqa: BLE001
                error = f"{type(e).__name__}: {e}"
            done.append({"workspace_id": key,
                         "status": self.estate_store.finish(key, self.clock(), error=error),
                         "error": error})
        return done

    def org_attack_paths(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Cross-account attack paths across the onboarded estate, from the materialised
        estate (``estate``). See ``_aws_estate_view`` for how they are found."""
        e = self.estate(workspace_id=workspace_id, visible=visible)
        return {**e["aws"], "computed_at": e["computed_at"]}

    def cross_cloud_attack_paths(self, *, workspace_id: Optional[str] = None,
                                 visible=None) -> dict:
        """Attack paths that cross from one cloud into another, from the materialised
        estate (``estate``). See ``_cross_cloud_view``."""
        e = self.estate(workspace_id=workspace_id, visible=visible)
        return {**e["cross_cloud"], "computed_at": e["computed_at"]}

    def _aws_estate_view(self, graphs: Dict[str, dict]) -> dict:
        """Cross-account attack paths across the onboarded estate.

        Unions every active account's latest graph into ONE estate graph, stitches the
        cross-account assume-role hops the per-account scans recorded as dead-end stubs,
        and re-runs the SAME path engine — so a path can run from a foothold in one account,
        across a trust, to crown-jewel data in another. Read-only; derived purely from the
        stored per-account graphs (no new scan, no AWS call). Returns the CROSS-ACCOUNT paths
        (those spanning more than one account — single-account paths are already on each
        account's own screen), ranked, plus the stitched-hop evidence and the account set.

        An UNSCOPED call unions every active account, as it always has; the API always
        names a workspace (the cross-cloud view partitions by workspace itself)."""
        if len(graphs) < 2:
            # a cross-account picture needs at least two scanned accounts; say so honestly.
            return {"accounts": sorted(graphs), "cross_account_hops": [],
                    "paths": [], "note": "a cross-account view needs at least two scanned "
                    "accounts" if len(graphs) < 2 else ""}
        g, hops = aws_crossaccount.build_estate_graph(graphs)
        crown_ids = cnapp_correlate.crown_nodes(g)
        threatened = {e["dst"] for e in g.edges("THREAT_ON")}
        is_uncond = (lambda e: not e["props"].get("conditioned")
                     and not e["props"].get("has_condition"))

        def _spans_accounts(nodes) -> bool:
            accts_on_path = {aws_crossaccount._account_of(n) for n in nodes}
            return len({a for a in accts_on_path if a}) > 1

        # Every onboarded account contributes its own AdminCapability. The per-account
        # engine (aws_correlate, frozen) takes exactly ONE admin terminal, and taking only
        # the first silently dropped every other account's admin — the usual target of a
        # cross-account hop. The estate therefore runs the provider-neutral engine, which
        # takes the SET of admin terminals (F8), one connected component at a time
        # (engine/cnapp_estate): one call over a whole estate ran out of its search
        # budget and returned a fraction of the paths without saying so. The
        # cross-account filter is applied BEFORE the cap, so single-account paths cannot
        # crowd the cross-account ones out of it.
        res = cnapp_estate.enumerate_estate(
            g, {"internet"}, {n["id"] for n in g.nodes("AdminCapability")}, crown_ids,
            is_uncond, aws_deepplane.is_exploitable, lambda nid: nid in threatened,
            vocab=cnapp_correlate.AWS, keep=_spans_accounts)
        return {
            "accounts": sorted(graphs),
            "cross_account_hops": [
                {"src_account": h.src_account, "dst_account": h.dst_account,
                 "grantor": h.grantor, "target_role": h.target_role,
                 "conditioned": h.conditioned} for h in hops],
            **capped([p.to_dict() for p in res.paths], cnapp_correlate.TOP_N, "paths"),
            "coverage": res.coverage(),
            "note": "",
        }

    def _tenant_key(self, workspace_id: Optional[str]) -> str:
        """The partition a cross-cloud join runs inside. On a hub with no workspace store
        there is one tenant, so everything shares one partition; otherwise it is the
        workspace, and whatever is bound to none joins only what else is bound to none."""
        return "" if self.workspaces is None else (workspace_id or "")

    def _account_tenant(self, account: str) -> str:
        return self._tenant_key(self.workspaces.workspace_of_account(account)
                                if self.workspaces is not None else None)

    def _aws_by_tenant(self, graphs: Dict[str, dict]) -> Dict[str, Dict[str, dict]]:
        """The AWS account graphs, partitioned by each account's OWN workspace: an
        unscoped estate lists every tenant's accounts, and a join must never cross one."""
        out: Dict[str, Dict[str, dict]] = {}
        for account, graph in graphs.items():
            out.setdefault(self._account_tenant(account), {})[account] = graph
        return out

    def _scopes_by_tenant(self, parts: Dict[Optional[str], List[str]],
                          graphs: Dict[str, dict]) -> Dict[str, Dict[str, dict]]:
        """The scope graphs by tenant. MERGED, not assigned: on a hub with no workspace
        store every workspace key maps to the one tenant, and a comprehension keyed on it
        kept only the last partition and dropped the rest from the answer (review
        2026-11-17, #10)."""
        out: Dict[str, Dict[str, dict]] = {}
        for ws, part in parts.items():
            out.setdefault(self._tenant_key(ws), {}).update(
                {u: graphs[u] for u in part if u in graphs})
        return out

    def _cross_cloud_view(self, partitions: Dict[Optional[str], Dict[str, dict]],
                          aws_partitions: Optional[Dict[str, Dict[str, dict]]] = None
                          ) -> dict:
        """Attack paths that cross from one cloud into another across a workspace's scanned
        estate: its AWS accounts and its non-AWS scopes (Phase 2, the cross-cloud stitcher).
        Read-only: it unions the stored graphs, stitches every federation trust the
        accepting cloud states (``engine/cnapp_stitch``: a role's trust policy, a federated
        credential, a workload identity pool provider), and re-runs the shared path engine.

        NEVER ACROSS WORKSPACES (decision #15), and not by trusting the caller: a call that
        names no workspace lists every tenant's scopes and accounts, so the graphs arrive
        partitioned by each one's own workspace and each partition is joined on its own.

        Returns the cross-cloud paths and their choke points, the stitched edges as
        evidence, the shared subjects (a CI workflow several clouds trust) with what each
        reaches, and the OPEN TRUST BOUNDARIES: trusts naming an issuer nothing connected
        holds, which are not established, never clean."""
        empty = {"workload_identity_edges": [], "federation_edges": [],
                 "shared_subjects": [], "shared_groups": [], "open_boundaries": [],
                 "paths": [], "choke_points": [], "managed_clusters": [],
                 "eks_aliases": [], "nodes": {}}
        if self.scopes is None:
            return {"scopes": [], "accounts": [], **empty,
                    "note": "this hub has no scope store"}
        aws_partitions = {k: v for k, v in (aws_partitions or {}).items() if v}
        partitions = {ws: part for ws, part in partitions.items() if part}
        scanned = sorted(uid for part in partitions.values() for uid in part)
        accounts = sorted(a for part in aws_partitions.values() for a in part)
        tenants = sorted(set(partitions) | set(aws_partitions), key=str)
        joinable = [(aws_partitions.get(t, {}), partitions.get(t, {})) for t in tenants
                    if len(aws_partitions.get(t, {})) + len(partitions.get(t, {})) >= 2]
        if not joinable:
            return {"scopes": scanned, "accounts": accounts, **empty,
                    "note": "a cross-cloud view needs at least two scanned scopes "
                            "(cloud accounts, subscriptions, projects or clusters) in "
                            "one workspace"}
        from engine import cnapp_stitch
        wi, fed, subjects, boundaries, paths, chokes, groups = [], [], [], [], [], [], []
        clusters: List[dict] = []
        aliases: List[dict] = []
        truncated, complete, blind, unassessed = [], True, [], []
        ic = {"read": False, "instances": 0, "gaps": []}
        nodes: Dict[str, dict] = {}
        for aws_part, part in joinable:
            res = cnapp_stitch.analyze(aws_part, part)
            unassessed += res.aws_without_facts
            if res.identity_center:
                ic = {"read": ic["read"] or res.identity_center["read"],
                      "instances": ic["instances"] + res.identity_center["instances"],
                      "gaps": ic["gaps"] + res.identity_center["gaps"]}
            wi += [{"service_account": e.service_account,
                    "managed_identity": e.managed_identity, "issuer": e.issuer,
                    "subject": e.subject, "fic_name": e.fic_name,
                    "conditioned": e.conditioned,
                    **({"condition": e.condition} if e.condition else {})}
                   for e in res.wi_edges]
            fed += [e.to_dict() for e in res.edges]
            subjects += res.subjects
            groups += res.groups
            clusters += res.clusters or []
            aliases += res.aliases or []
            boundaries += [b.to_dict() for b in res.boundaries]
            paths += res.paths
            chokes += res.chokes
            # What the console needs to draw a hop: its kind and its cloud, read from the
            # union the paths were found in, never inferred from the shape of an id.
            nodes.update(cnapp_stitch.node_rows(res.graph, _cross_cloud_ids(res)))
            complete = complete and res.coverage["complete"]
            truncated += res.coverage["truncated"]
            # The join is only as complete as the scans it joins: an Azure scope whose
            # federated credentials were refused draws no edge, and "no cross-cloud path"
            # from it is not a finding about the estate.
            for uid in sorted(part):
                cov = (self.results.get_latest(uid) or {}).get("coverage") or {}
                if cov.get("complete") is False:
                    blind.append(uid)
        chokes.sort(key=lambda c: (c.weighted_score, len(c.targets_fully_blocked),
                                   c.paths_severed, c.node_id), reverse=True)
        return {
            "scopes": scanned,
            "accounts": accounts,
            "workload_identity_edges": wi,
            **capped(fed, 200, "federation_edges"),
            **capped(subjects, 100, "shared_subjects"),
            **capped(groups, 100, "shared_groups"),
            **capped(boundaries, 200, "open_boundaries"),
            **capped([p.to_dict() for p in cnapp_estate.total_order(paths)],
                     cnapp_correlate.TOP_N, "paths"),
            **capped([c.to_dict() for c in chokes], 20, "choke_points"),
            # connected clusters named as the cloud-managed cluster they are (GKE today)
            **capped(clusters, 200, "managed_clusters"),
            # EKS-built nodes joined to the same object in a connected cluster's own scan
            # (contract v2, cnapp_stitch.merge_aliases)
            **capped(aliases, 200, "eks_aliases"),
            "nodes": nodes,
            # An AWS account scanned without its federation facts is only partly
            # assessed here: the trusts IAMPE-23 flags are stitched, but a role that
            # trusts a tenant, a project or a cluster is not read at all. That is "not
            # established", so the view is not complete and names the accounts.
            # Identity Center is read by default (contract v2) but many estates do not use
            # it, and only the management or delegated-administrator account holds it, so
            # "not read" is stated but does not by itself make the view incomplete. A read
            # that was started and could not finish does: part of an answer is not one.
            "coverage": {"complete": (complete and not blind and not unassessed
                                      and not ic["gaps"]),
                         "incomplete_scopes": blind,
                         "aws_accounts_without_federation_facts": sorted(unassessed),
                         "identity_center": {
                             **ic, "note": "" if ic["read"] else (
                                 "no connected AWS account's scan read IAM Identity "
                                 "Center, so no identity-provider group is followed into "
                                 "AWS. Connect and scan the management or "
                                 "delegated-administrator account. The read is on unless "
                                 "the hub sets CNAPP_AWS_IDENTITY_CENTER=0")},
                         **capped(truncated, 20, "truncated")},
            "note": "",
        }

    # ── Scorecards (FR-2) ────────────────────────────────────────────────────
    def scorecards(self, *, workspace_id: Optional[str] = None, visible=None,
                   since_epoch: Optional[int] = None, period: str = "") -> dict:
        """Assemble the FR-2 portfolio pack for a workspace.

        Every input aws_scorecard.build() cannot be given is WITHHELD by that module
        with a stated reason rather than defaulted, and three are genuinely absent
        today:

          * risk factors per application -- the composite is not yet wired to live
            factor inputs, so every grade is withheld. That is the honest state; a
            grade derived from finding counts would not be the published model.
          * asset counts per application -- so peer rank is withheld rather than
            computed on raw counts (OW2-SC-004).
          * prior-period posture -- so no trend, rather than "0% change".

        What IS real: attribution and its coverage, open counts, the SLA closure
        rate with its D4 exception pairing, and the excepted segregation.
        """
        from engine import aws_factors
        from engine import aws_ownership
        from engine import aws_scorecard
        if self.applications is None or self.state is None:
            raise ValueError("scorecards need the application registry and a state store")

        apps = self.applications.applications(self._scoped_ws(workspace_id))
        rows: List[dict] = []
        waived: set = set()
        windows: Dict[tuple, list] = {}
        now = self.clock()
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            acct = a["account_id"]
            rows.extend(self.state.findings_for_period(acct, since_epoch))
            for w in self.state.list_waivers(acct, scan_epoch=now):
                if w.get("state") != "active" or not w.get("finding_key"):
                    continue
                # An active waiver both segregates the finding (OW2-SC-008) and
                # pauses its SLA clock (OW2-AR-031) -- the same approval, both effects.
                # Keyed on the ACCOUNT as well. A finding key is check|resource and is
                # the same in every account with that account-level resource, so a set of
                # bare keys let a waiver granted in one account except, and pause the
                # clock of, the same-keyed finding in every other account of the
                # workspace: an open CRITICAL nobody had approved left the open count
                # (adversarial review 2026-11-22). `list_waivers(acct)` is already the
                # waivers that apply to THIS account, '*' ones included.
                waived.add((acct, w["finding_key"]))
                windows.setdefault((acct, w["finding_key"]), []).append(
                    (w.get("created_epoch") or 0, w.get("expires_epoch")))

        # Live risk factors, per application. Everything absent stays absent:
        # aws_factors returns an excluded factor with a reason rather than a value
        # that flatters, and aws_riskscore then redistributes its weight or refuses
        # the composite outright.
        acct_ids = [a["account_id"] for a in self._ws_accounts(workspace_id, visible, onboarding_status="active")]
        # `paths=[]` and `paths=None` mean DIFFERENT things to aws_factors: an
        # empty list is "the graph was built and found nothing", None is "no graph
        # exists". Passing [] for an account that was never scanned would score
        # exposure a measured 0.0 -- a false zero, and exactly the conflation this
        # layer exists to prevent. So the list stays None until a scan result with
        # a graph is actually seen.
        # Kept PER ACCOUNT. One list over the whole workspace gave every application the
        # same paths, vulnerabilities and history, so an account an application does not
        # own moved its grade (quality review 2026-11-20, #13).
        paths_of: Dict[str, List[dict]] = {}
        vulns_of: Dict[str, List[dict]] = {}
        trend_of: Dict[str, List[dict]] = {}
        for acct in acct_ids:
            p = self.results.get_latest(acct)
            if p is not None and p.get("graph") is not None:
                paths_of[acct] = list(p.get("attack_paths") or [])
            trend_of[acct] = list(self.state.trend(acct))
            got = self.state.list_ingested_vulns(acct)
            if got:
                vulns_of[acct] = got

        buckets, _cov = aws_ownership.attribute_findings(rows, apps)
        factors_by_app, gates_by_app = {}, {}
        for a in apps:
            # the findings factor is the OPEN load: resolved rows are for the closure rate
            owned = [f for f, _ in buckets.get(a.app_id, []) if aws_factors.is_open(f)]
            # The accounts this application is attributed to: the ones it declares and
            # the ones its findings came from. Nothing else may reach its score.
            mine = [x for x in acct_ids
                    if x in set(a.accounts)
                    or x in {f.get("account") for f, _ in buckets.get(a.app_id, [])}]
            paths: Optional[List[dict]] = None
            vulns: Optional[List[dict]] = None
            for x in mine:
                if x in paths_of:
                    paths = (paths or []) + paths_of[x]
                if x in vulns_of:
                    vulns = (vulns or []) + vulns_of[x]
            fv, gate = aws_factors.build(
                owned, criticality=a.criticality, paths=paths, vulns=vulns,
                trend=aws_factors.worst_trend([trend_of.get(x, []) for x in mine]))
            factors_by_app[a.app_id] = fv
            gates_by_app[a.app_id] = gate

        pack = aws_scorecard.build(rows, apps, now_epoch=now,
                                   exception_windows=windows, excepted_keys=waived,
                                   factors_by_app=factors_by_app,
                                   gates_by_app=gates_by_app,
                                   period=period)
        return pack.to_dict()

    # ── CloudRisk Score: the composite risk model, over the whole estate ─────
    #: How many accounts one CloudRisk answer lists, the riskiest first. The cut is declared.
    CLOUD_RISK_ACCOUNTS_CAP = 50
    #: The most vulnerability rows read per account (``list_ingested_vulns``'s own limit).
    CLOUD_RISK_VULN_ROWS = 2000

    #: The most rows ``work_queue`` returns; its summary counts every row.
    WORK_QUEUE_ROWS = 200

    def work_queue(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Every open finding of the workspace in one order: what to fix first.

        The order is ``engine/cnapp_workqueue``'s and is lexicographic over facts the hub
        already holds (drives a ranked path, a known-exploited vulnerability on the same
        resource, the SLA clock, severity, age); no new score is computed. Each row says
        why it sits where it does and who owns it.

        What goes in: findings the lifecycle store holds as open with a FAIL. An open WARN
        is a check that could not establish its answer; it is counted in
        ``not_established`` and is not work to be ranked. An account with no stored graph
        has no path list, so its rows carry ``path: null`` with the reason and are ranked
        without the first tier, never as "not on a path". Ownership needs the application
        registry; without one every row says ownership is not established.
        Raises ``ValueError`` without a lifecycle store (the API answers 501)."""
        from engine import aws_ownership, aws_sla, cnapp_workqueue
        if self.state is None:
            raise ValueError("the work queue needs the lifecycle store, which records when "
                             "each finding was first seen")
        now = self.clock()
        apps = (self.applications.applications(self._scoped_ws(workspace_id))
                if self.applications is not None else None)
        items: List[dict] = []
        not_established = 0
        accounts_without_paths: List[str] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            acct = a["account_id"]
            rows = self.state.open_findings(acct)
            if not rows:
                continue
            p = self.results.get_latest(acct)
            # a list only when a scan with a graph is stored: [] then means "ranked, none"
            paths = (list(p.get("attack_paths") or [])
                     if p is not None and p.get("graph") is not None else None)
            index = cnapp_workqueue.path_index(paths)
            if index is None:
                accounts_without_paths.append(acct)
            exploited: Dict[str, int] = {}
            for v in self.state.list_ingested_vulns(acct):
                if v.get("kev") and not v.get("suppressed"):
                    exploited[v.get("node_id")] = exploited.get(v.get("node_id"), 0) + 1
            windows: Dict[str, list] = {}
            for w in self.state.list_waivers(acct, scan_epoch=now):
                if w.get("state") == "active" and w.get("finding_key"):
                    windows.setdefault(w["finding_key"], []).append(
                        (w.get("created_epoch") or 0, w.get("expires_epoch")))
            for f in rows:
                if f.get("result_status") != "FAIL":
                    not_established += 1
                    continue
                st = aws_sla.evaluate(f, now, exception_windows=windows.get(f["finding_key"], ()))
                if apps is None:
                    owner = {"app_id": None, "name": None, "owner": None,
                             "basis": "no application registry is configured on this hub"}
                else:
                    att = aws_ownership.attribute(f.get("resource") or "", None, acct, apps)
                    app = next((x for x in apps if x.app_id == att.app_id), None)
                    owner = {"app_id": att.app_id, "name": app.name if app else None,
                             "owner": (app.owner or None) if app else None, "basis": att.basis}
                items.append({
                    "account": acct, "finding_key": f["finding_key"], "check_id": f["check_id"],
                    "section": f.get("section"), "resource": f.get("resource"),
                    "severity": f.get("severity"), "first_seen_epoch": f.get("first_seen_epoch"),
                    "path": (index or {}).get(f["check_id"]) if index is not None else None,
                    "path_why": (None if index is not None else
                                 "this account's scan stored no graph, so no path was ranked"),
                    "exploited": exploited.get(f.get("resource"), 0),
                    "sla": {"state": st.state, "due_epoch": st.due_epoch,
                            "remaining_seconds": st.remaining_seconds,
                            "pct_elapsed": st.pct_elapsed, "reason": st.reason},
                    "owner": owner,
                })
        ranked = cnapp_workqueue.rank(items, now)
        return {"summary": {**cnapp_workqueue.summarize(ranked),
                            "not_established": not_established,
                            "accounts_without_paths": sorted(accounts_without_paths)},
                "order": list(cnapp_workqueue.ORDER_EXPLAINED),
                "sla_days": dict(aws_sla.DEFAULT_SLA_DAYS),
                "ownership_established": apps is not None,
                **capped(ranked, self.WORK_QUEUE_ROWS, "items")}

    #: The most accounts ``org_coverage_gate`` lists; the roll-up counts all of them.
    COVERAGE_ROWS = 200

    def org_coverage_gate(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """What the workspace's headline figures rest on: one coverage verdict per active
        account, and how many of those verdicts are qualified.

        Every figure the console quotes (a posture score, a grade, a compliance rate, a
        path count) is computed over the accounts' latest scans, and reads the same
        whether a scan examined everything or withheld a tenth of its checks. The scan
        already stores what it withheld and the risk model already stores whether the
        grade survived; ``engine/cnapp_coverage_gate`` folds the two into a verdict. An
        account with no scan is listed as ``not_scanned``: it is in no figure, and a list
        that left it out would read as an estate fully accounted for. Least assured
        first, so a capped list keeps the rows that most need reading."""
        from engine import cnapp_coverage_gate as gate
        rows = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            v = gate.verdict(self.results.get_latest(a["account_id"]))
            rows.append({"account": a["account_id"], "alias": a.get("alias") or "", **v})
        rows.sort(key=lambda r: (gate.STATES.index(r["state"]), r["account"]))
        return {"summary": gate.rollup(rows),
                "states": [{"id": sid, "meaning": gate.STATE_MEANING[sid]} for sid in gate.STATES],
                **capped(rows, self.COVERAGE_ROWS, "accounts")}

    def cloud_risk(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """The CloudRisk Score: ``aws_riskscore``'s composite (docs/RISK_MODEL.md) for the
        workspace's AWS estate, and for each account in it.

        It is the SAME model the application scorecards are graded with, given the same
        kind of inputs from ``aws_factors``: nothing here weighs, bands or rounds. The
        score is risk, 0 to 100, HIGHER IS WORSE. It is a different number from the
        posture score of a scan (100 minus the severity penalties of that scan's failed
        checks), and the answer says so rather than leaving two figures to be compared.

        What is absent stays absent:

          * an account with no completed scan is listed as not scored, and counted;
          * an account whose findings never reached the lifecycle store has no findings
            factor, rather than "no open findings";
          * no ingested vulnerability data leaves exploitability excluded, not zero;
          * asset criticality is declared per application, so an estate and an account
            have none: the factor is excluded and its weight redistributed;
          * the non-AWS scopes of the workspace are counted beside the score, because
            their findings are not in it.
        """
        from engine import aws_factors
        from engine import aws_riskscore
        model = aws_riskscore.RiskModel()
        active = [a["account_id"] for a in self._ws_accounts(
            workspace_id, visible, onboarding_status="active")]

        no_scan = "no completed scan is stored for this scope, so there are no findings to weigh"
        no_lifecycle = ("the open findings of this scope are not in the finding lifecycle "
                        "store, so their load is unknown rather than zero")
        no_criticality = (
            "asset criticality is declared per application, and %s has none of its own. "
            "It is excluded rather than assumed, and its weight is redistributed")

        def factors_for(what, findings, why, paths, vulns, trends):
            return [
                (aws_factors.findings_factor(findings) if findings is not None else
                 aws_riskscore.FactorValue(aws_riskscore.FINDINGS, None, reason=why)),
                aws_factors.exploitability_factor(vulns),
                aws_factors.exposure_factor(paths),
                aws_riskscore.FactorValue(aws_riskscore.CRITICALITY, None,
                                          reason=no_criticality % what),
                aws_factors.hygiene_factor(aws_factors.worst_trend(trends)),
            ]

        est_findings: Optional[List[dict]] = None
        est_paths: Optional[List[dict]] = None
        est_vulns: Optional[List[dict]] = None
        est_trends: List[List[dict]] = []
        rows: List[dict] = []
        scanned = with_findings = with_graph = with_vulns = withheld = 0
        paths_cut = vulns_cut = False
        for acct in active:
            p = self.results.get_latest(acct)
            if not p:
                rows.append({"account": acct, "scanned": False, "risk": None, "grade": None,
                             "refused": True, "weight_coverage_pct": None,
                             "reason": "No completed scan."})
                continue
            scanned += 1
            pc = p.get("posture_coverage") or {}
            if pc.get("posture_grade_withheld"):
                # The scan read too little for its own grade to mean anything. Scored,
                # its few findings would make it the LEAST risky account: a scan refused
                # nearly every read came out risk 0, band A (review 2026-11-22
                # follow-up, CR-1). It is listed, not scored, and kept out of the estate.
                withheld += 1
                rows.append({
                    "account": acct, "scanned": True, "risk": None, "grade": None,
                    "refused": True, "weight_coverage_pct": None, "grade_withheld": True,
                    "reason": ("The scan's posture grade was withheld, so its risk is not "
                               "scored: " + str(pc.get("caveat") or "too much of the "
                                                "account was not evaluated."))})
                continue
            # A withheld scan's score is a ceiling, not a measurement: it would read as
            # an improvement in the hygiene trend.
            trend = ([r for r in self.state.trend(acct)
                      if r.get("grade") != aws_state.GRADE_WITHHELD]
                     if self.state is not None else [])
            findings: Optional[List[dict]] = None
            why = no_lifecycle
            # A scan the lifecycle store never recorded has no rows there, and "no rows"
            # would read as "nothing open": the findings stay unknown instead.
            if self.state is not None and trend:
                findings = [f for f in self.state.open_findings(acct)
                            if aws_factors.is_open(f)]
                with_findings += 1
                est_findings = (est_findings or []) + findings
            paths: Optional[List[dict]] = None
            if p.get("graph") is not None:
                paths = list(p.get("attack_paths") or [])
                with_graph += 1
                est_paths = (est_paths or []) + paths
                paths_cut = paths_cut or paths_partial(p)
            vulns: Optional[List[dict]] = None
            got = (self.state.list_ingested_vulns(acct, limit=self.CLOUD_RISK_VULN_ROWS)
                   if self.state is not None else [])
            if got:
                vulns = got
                with_vulns += 1
                est_vulns = (est_vulns or []) + got
                vulns_cut = vulns_cut or len(got) >= self.CLOUD_RISK_VULN_ROWS
            est_trends.append(trend)
            fv = factors_for("an account", findings, why, paths, vulns, [trend])
            s = aws_riskscore.score(fv, model, scope="account", scope_id=acct,
                                    exposure_gate=aws_factors.exposure_gate(paths))
            top = aws_riskscore.drivers(s, 1)
            rows.append({
                "account": acct, "scanned": True, "risk": s.risk, "grade": s.grade,
                "refused": s.refused,
                "weight_coverage_pct": round(100.0 * s.weight_coverage, 2),
                "reason": s.refusal_reason if s.refused else s.caveat(),
                "top_factor": ({"factor": top[0].key, "label": top[0].label,
                                "points": round(top[0].points, 2)} if top else None)})

        est_why = (no_scan if not scanned else
                   "every scanned account's posture grade was withheld, so no account's "
                   "findings are weighed" if scanned == withheld else no_lifecycle)
        est_fv = factors_for("an estate", est_findings, est_why,
                             est_paths, est_vulns, est_trends)
        gate = aws_factors.exposure_gate(est_paths)
        est = aws_riskscore.score(est_fv, model, scope="estate",
                                  scope_id=self._scoped_ws(workspace_id) or "",
                                  exposure_gate=gate)

        methodology = model.methodology()
        declared = {f["key"]: f for f in methodology["factors"]}
        points = {c.key: c for c in est.contributions}
        factors = []
        for f in est_fv:
            c = points.get(f.key)
            factors.append({
                "key": f.key, "label": aws_riskscore.FACTOR_LABELS[f.key],
                "inputs": aws_riskscore.FACTOR_INPUTS[f.key],
                "available": f.available,
                "value": round(f.value, 4) if f.available else None,
                "basis": f.basis, "reason": f.reason,
                "weight_normalised_pct": declared[f.key]["weight_normalised_pct"],
                "weight_used_pct": round(100.0 * c.weight_used, 2) if c else None,
                "points": round(c.points, 2) if c else None})

        sev: Optional[Dict[str, int]] = None
        if est_findings is not None:
            sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for f in est_findings:
                k = str(f.get("severity") or "").upper()
                if k in sev:
                    sev[k] += 1
        vul = None
        if est_vulns is not None:
            kev = sum(1 for v in est_vulns if v.get("kev"))
            hot = sum(1 for v in est_vulns if v.get("kev") or (
                v.get("epss") is not None
                and float(v["epss"]) >= aws_factors.EPSS_EXPLOITABLE))
            vul = {"known": len(est_vulns), "kev_listed": kev, "exploitable": hot,
                   "epss_exploitable_at": aws_factors.EPSS_EXPLOITABLE,
                   "lower_bound": vulns_cut}
        pth = None
        if est_paths is not None:
            pth = {"stored": len(est_paths),
                   "unconditioned": sum(1 for x in est_paths if not x.get("conditioned")),
                   "lower_bound": paths_cut}

        # the riskiest account first; the accounts with no score after them, by id
        rows.sort(key=lambda r: (r["risk"] is None, -(r["risk"] or 0), r["account"]))
        scored = [r for r in rows if r["risk"] is not None]
        # The estate's BAND is the figure that travels alone (a board pack, a summary), so
        # it follows the posture grade's rule: below the coverage floor of scored accounts
        # it is withheld and the number stays, with the reason. One clean account among ten
        # unscanned read "Band A, the lowest-risk band" (review 2026-11-22 follow-up, CR-2).
        est_dict = est.to_dict()
        band_withheld = ""
        if active and not est.refused and \
                len(scored) / len(active) < aws_riskscore.POSTURE_COVERAGE_FLOOR:
            band_withheld = (
                f"Band withheld: {len(scored)} of {len(active)} active accounts are scored, "
                f"under the {round(100 * aws_riskscore.POSTURE_COVERAGE_FLOOR)}% needed for a "
                f"band to describe the estate. The number covers the scored accounts only.")
            est_dict["grade"] = None
        worst = model.bands[-1][0]
        # The model bands the POSTURE (100 - risk). The same bands, read off the risk.
        bands, floor = [], 0
        for grade, min_posture in model.bands:
            top_risk = int(round(100.0 - float(min_posture)))
            bands.append({"grade": grade, "risk_from": floor, "risk_to": top_risk})
            floor = top_risk + 1
        return {
            "name": "CloudRisk Score",
            "scope": "estate",
            "direction": "0 to 100, higher is worse",
            "score": est_dict,
            **({"band_withheld": band_withheld} if band_withheld else {}),
            "factors": factors,
            "exposure_gate": {"tripped": gate.tripped, "reason": gate.reason},
            "signals": {"open_findings": sev, "vulnerabilities": vul, "attack_paths": pth},
            "coverage": {
                "accounts_active": len(active), "accounts_scanned": scanned,
                "accounts_without_scan": len(active) - scanned,
                # scanned, but too little was read for a score: not in the estate figure
                "accounts_grade_withheld": withheld,
                "accounts_scored": len(scored),
                "accounts_in_worst_band": sum(1 for r in scored if r["grade"] == worst),
                "accounts_with_findings": with_findings,
                "accounts_with_graph": with_graph,
                "accounts_with_vulnerability_data": with_vulns,
                # counted, because their findings are NOT in this score
                "non_aws_scopes_not_scored": len(self._ws_scopes(workspace_id, visible)),
            },
            "bands": bands,
            "worst_band": worst,
            "methodology": {**methodology, "saturation": aws_factors.saturation_points()},
            **capped(rows, self.CLOUD_RISK_ACCOUNTS_CAP, "accounts"),
        }

    #: How many of an application's findings one response lists. The counts beside the
    #: list are over all of them, and the list says when it is cut (``capped``).
    APP_FINDINGS_CAP = 2000

    def application_findings(self, app_id: str, *, workspace_id: Optional[str] = None,
                             visible=None, since_epoch: Optional[int] = None) -> dict:
        """The findings one application's scorecard is made of, one row per finding.

        The scorecard gives an application its counts; this is what they count. It runs
        the SAME attribution over the SAME rows as :meth:`scorecards` (the workspace's
        active accounts, open findings plus those resolved in the period, the same
        waivers), so a card that says seven critical opens a page that lists seven.
        ``app_id`` may be the unattributed bucket: the findings no application claims.

        Each row carries why it landed here (the attribution rule and its basis). The
        write-up of a check (risk, impact, steps, command, compliance) is the same for
        every row of that check, so it is sent once, under ``checks``. Raises KeyError
        for an application this workspace does not have.
        """
        from engine import aws_factors
        from engine import aws_finding_detail
        from engine import aws_live_scanner
        from engine import aws_ownership
        if self.applications is None or self.state is None:
            raise ValueError("scorecards need the application registry and a state store")

        apps = self.applications.applications(self._scoped_ws(workspace_id))
        app = next((a for a in apps if a.app_id == app_id), None)
        if app is None and app_id != aws_ownership.UNATTRIBUTED:
            raise KeyError(app_id)

        rows: List[dict] = []
        waived: set = set()
        now = self.clock()
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            acct = a["account_id"]
            rows.extend(self.state.findings_for_period(acct, since_epoch))
            for w in self.state.list_waivers(acct, scan_epoch=now):
                if w.get("state") == "active" and w.get("finding_key"):
                    waived.add((acct, w["finding_key"]))   # per account, as scorecards()
        buckets, _cov = aws_ownership.attribute_findings(rows, apps)

        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        items: List[dict] = []
        by_rule: Dict[str, int] = {}
        open_by_sev: Dict[str, int] = {}
        n_open = n_excepted = n_excepted_open = 0
        for f, att in buckets.get(app_id, []):
            is_open = aws_factors.is_open(f)
            excepted = (f.get("account"), f.get("finding_key")) in waived
            sev = str(f.get("severity") or "").upper()
            by_rule[att.rule] = by_rule.get(att.rule, 0) + 1
            # `excepted` is the CARD's figure: every owned finding under an active
            # exception, a resolved one included (aws_scorecard._one). The page said 0
            # where the card said 1 (adversarial review 2026-11-22). `excepted_open` is
            # the part of it still open: set aside by decision, never counted as open.
            if excepted:
                n_excepted += 1
            if is_open and excepted:
                n_excepted_open += 1
            elif is_open:
                n_open += 1
                open_by_sev[sev] = open_by_sev.get(sev, 0) + 1
            items.append({
                "key": "%s|%s" % (f.get("account"), f.get("finding_key")),
                "account": f.get("account"), "region": f.get("region"),
                "check_id": f.get("check_id"), "section": f.get("section"),
                "resource": f.get("resource"), "message": f.get("message"),
                "severity": sev, "result_status": f.get("result_status"),
                "open": is_open, "excepted": excepted,
                "first_seen_epoch": f.get("first_seen_epoch"),
                "last_seen_epoch": f.get("last_seen_epoch"),
                "resolved_epoch": f.get("resolved_epoch"),
                "times_seen": f.get("times_seen"), "reopen_count": f.get("reopen_count"),
                "rule": att.rule, "basis": att.basis,
                "candidates": list(att.candidates)})
        items.sort(key=lambda i: (not i["open"], i["excepted"], sev_rank.get(i["severity"], 9),
                                  str(i["check_id"]), str(i["account"]), str(i["resource"])))

        # The check's write-up: the account's own catalog entry where the scan produced
        # one, else the scanner's maps. Never a paraphrase written here.
        checks: Dict[str, dict] = {}
        catalogs: Dict[str, Dict[str, dict]] = {}
        for i in items:
            cid = str(i["check_id"] or "")
            if not cid or cid in checks:
                continue
            acct = str(i["account"])
            if acct not in catalogs:
                catalogs[acct] = self._workflow_entries(acct)
            e = catalogs[acct].get(cid)
            if e is None:
                d = aws_finding_detail.get_detail(cid) or {}
                e = {"risk": d.get("risk", ""), "impact": d.get("impact", ""),
                     "steps": list(d.get("steps", [])),
                     "compliance": aws_live_scanner.COMPLIANCE_MAP.get(cid, {}),
                     "remediation_cmd": aws_live_scanner.REMEDIATION_MAP.get(cid, "")}
            checks[cid] = {"risk": e.get("risk") or "", "impact": e.get("impact") or "",
                           "steps": list(e.get("steps") or []),
                           "compliance": dict(e.get("compliance") or {}),
                           "remediation_cmd": e.get("remediation_cmd") or ""}

        return {
            "app": ({"app_id": app.app_id, "name": app.name, "owner": app.owner,
                     "portfolio": app.portfolio, "criticality": app.criticality,
                     "accounts": list(app.accounts)} if app is not None else
                    {"app_id": aws_ownership.UNATTRIBUTED, "name": None, "owner": None,
                     "portfolio": None, "criticality": None, "accounts": []}),
            "counts": {"total": len(items), "open": n_open, "excepted": n_excepted,
                       "excepted_open": n_excepted_open,
                       "resolved": sum(1 for i in items if not i["open"]),
                       "open_by_severity": open_by_sev},
            "by_rule": by_rule,
            "checks": checks,
            **capped(items, self.APP_FINDINGS_CAP, "findings"),
        }

    # ── Projects (LBI/MBI/HBI business-impact grouping; read-only, display-only) ─
    @staticmethod
    def _finding_in_project(entry: dict, proj: dict) -> bool:
        """A finding belongs to a project when its account is in ``match.accounts`` (if given)
        AND one of its ``affected`` resources matches a ``match.resource_globs`` (if given). A
        project with neither an account nor a glob matches NOTHING (never everything)."""
        m = proj.get("match") or {}
        accts = set(m.get("accounts") or [])
        globs = m.get("resource_globs") or []
        if accts and entry.get("account") not in accts:
            return False
        if globs:
            from store.aws_state import _glob
            return any(_glob(g, str(r)) for r in (entry.get("affected") or []) for g in globs)
        return bool(accts)                       # account-only project (globs omitted)

    def _project_rollup(self, proj: dict, matched: List[dict], *,
                        workspace_id: Optional[str] = None, visible=None) -> dict:
        sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for e in matched:
            s = e.get("severity", "")
            if s in sev:
                sev[s] += 1
        return {"id": proj.get("id"), "name": proj.get("name", proj.get("id")),
                "tier": proj.get("tier", ""),
                "match": self._project_match_view(proj, workspace_id, visible),
                "severity_counts": sev, "finding_count": len(matched)}

    @staticmethod
    def _project_ws(proj: dict) -> str:
        """The workspace a configured project belongs to. Projects are operator config
        (CNAPP_PROJECTS), so the binding is a field of the entry; one without it is a
        legacy, pre-tenancy project and belongs to ws-default, as an unbound account does."""
        return str(proj.get("workspace_id") or DEFAULT_WORKSPACE)

    def _projects_in_scope(self, workspace_id: Optional[str]) -> List[dict]:
        """The configured projects a caller scoped to ``workspace_id`` may see (review
        R-27). Single-tenant (no WorkspaceStore) and the superadmin's all-workspaces view
        see every project; a tenant sees only its own workspace's."""
        ws = self._scoped_ws(workspace_id)
        if ws is None:
            return list(self.projects)
        return [p for p in self.projects if self._project_ws(p) == ws]

    def _project_match_view(self, proj: dict, workspace_id: Optional[str],
                            visible=None) -> dict:
        """The project's ``match`` as the caller may see it. A project bound to one
        workspace can still NAME another tenant's account (an operator typo, or a legacy
        project defaulted to ws-default): that literal id is dropped from a tenant's view
        rather than disclosed. Matching is unaffected (the findings are already scoped).
        The same holds inside a workspace for a member restricted to visibility groups: an
        account, or a resource glob naming one, outside their groups is dropped."""
        m = dict(proj.get("match") or {})
        ws = self._scoped_ws(workspace_id)
        if ws is not None and m.get("accounts"):
            m["accounts"] = [a for a in m["accounts"]
                             if self.account_in_scope(str(a), workspace_id=ws)
                             and self.sees(visible, str(a))]
        if visible is not None and m.get("resource_globs"):
            m["resource_globs"] = [g for g in m["resource_globs"]
                                   if not visible.names_hidden_account(str(g))]
        return m

    def list_projects(self, *, workspace_id: Optional[str] = None, visible=None) -> List[dict]:
        """The caller's workspace's configured projects with a per-project severity roll-up
        over the CURRENT finding catalog (scoped to the same tenant). Empty when none are
        configured for it."""
        projects = self._projects_in_scope(workspace_id)
        if not projects:
            return []
        findings = self.org_findings(workspace_id=workspace_id, visible=visible,
                                     include_controls=False)
        return [self._project_rollup(p, [f for f in findings if self._finding_in_project(f, p)],
                                     workspace_id=workspace_id, visible=visible)
                for p in projects]

    def project_summary(self, project_id: str, *, workspace_id: Optional[str] = None,
                        visible=None) -> Optional[dict]:
        """One project's roll-up PLUS its matched findings (for the project detail view).
        None when the project id is unknown OR belongs to another workspace (→404, the same
        answer, so a tenant cannot learn another's project exists)."""
        proj = next((p for p in self._projects_in_scope(workspace_id)
                     if p.get("id") == project_id), None)
        if proj is None:
            return None
        matched = [f for f in self.org_findings(workspace_id=workspace_id, visible=visible,
                                                include_controls=False)
                   if self._finding_in_project(f, proj)]
        return {**self._project_rollup(proj, matched, workspace_id=workspace_id,
                                       visible=visible),
                "findings": matched}

    # ── Controls (saved-WQL-query-as-Control; read-only, display-only) ──────────
    def _controls_for_account(self, account_id: str) -> List[dict]:
        """Synthetic WARN finding_catalog entries for every configured control whose saved WQL
        matches >=1 node in this account's graph. Read-time + display-only (status=WARN → never
        touches the FAIL-only posture score). The graph is rehydrated ONCE and every control is
        evaluated against it. Fail-safe per control: a bad/unsafe saved query is inert, never an
        error. Empty when no controls, no scan, or nothing matches."""
        controls = self._controls_for_workspace_of(account_id)
        if not controls:
            return []
        gd = self.get_graph(account_id)
        if gd is None:
            return []
        from engine import aws_controls
        from engine import aws_wql
        g = self._graph_with_runtime(account_id, gd)         # runtime_monitored-aware for EDR controls
        out: List[dict] = []
        for ctrl in controls:
            try:
                rows = aws_wql.evaluate(ctrl.get("query"), g)
            except aws_wql.WQLError:
                continue                                    # inert control (never crashes findings)
            if rows:
                out.append(aws_controls.control_finding(ctrl, account_id, rows))
        return out

    def preview_control_query(self, query, *, workspace_id: Optional[str] = None, visible=None,
                              max_accounts: int = 25) -> dict:
        """Evaluate a candidate control query across the workspace's active accounts
        WITHOUT persisting anything.

        The point is that an author sees the blast radius before they commit: a query that
        matches every node in the estate is a control that will bury its own findings, and
        that should be visible at authoring time rather than discovered afterwards.

        Bounded on purpose -- `max_accounts` caps the sweep so a preview cannot become an
        expensive org-wide scan triggered by an unauthenticated-ish viewer action, and the
        response SAYS when it stopped early rather than presenting a partial count as total."""
        from engine import aws_wql
        try:
            aws_wql.parse(query)                       # 400 on malformed, before any work
        except aws_wql.WQLError as e:
            raise ValueError(f"query is not valid WQL: {e}") from e

        accounts = self._ws_accounts(workspace_id, visible, onboarding_status="active")
        truncated = len(accounts) > max_accounts
        matches, per_account = [], []
        for a in accounts[:max_accounts]:
            gd = self.get_graph(a["account_id"])
            if gd is None:
                continue
            g = self._graph_with_runtime(a["account_id"], gd)
            try:
                rows = aws_wql.evaluate(query, g)
            except aws_wql.WQLError:
                continue
            if rows:
                per_account.append({"account": a["account_id"], "count": len(rows)})
                matches.extend({"account": a["account_id"], **r} for r in rows[:20])
        return {
            "total": sum(p["count"] for p in per_account),
            "accounts_matched": len(per_account),
            "accounts_scanned": min(len(accounts), max_accounts),
            "accounts_total": len(accounts),
            "truncated": truncated,
            "per_account": per_account,
            "sample": matches[:100],
        }

    def _all_controls(self, workspace_id: Optional[str]) -> List[dict]:
        """Config-file controls PLUS this workspace's authored ones.

        Config controls came from an env var, which has no tenant, so they apply
        everywhere; authored controls are scoped to the workspace that owns them and must
        never leak across that boundary. A store read that fails degrades to the config
        list rather than emptying the catalog -- the same fail-safe posture the per-control
        evaluation already takes."""
        base = list(self.controls or [])
        if self.custom_controls is None:
            return base
        try:
            authored = self.custom_controls.list(workspace_id, enabled_only=True)
        except Exception:
            return base
        # An authored control whose stored query failed to decode is inert, not fatal.
        return base + [c for c in authored if c.get("query") is not None]

    def _controls_for_workspace_of(self, account_id: str) -> List[dict]:
        """Controls in scope for ONE account, resolved through its workspace."""
        if getattr(self, "workspaces", None) is None:
            return self._all_controls(None)            # single-tenant: there is one tenant
        # `_all_controls(None)` reads EVERY workspace's authored controls. A non-AWS scope
        # (no accounts-table row) and an unbound AWS account both resolved to None here, so
        # another tenant's control (its name, description and remediation text) was applied
        # to and returned with their findings, and any tenant could plant a CRITICAL-labelled
        # row in everybody else's (adversarial review 2026-11-22). The workspace is resolved
        # as the workflow resolves it; with none, only the config controls apply.
        try:
            ws = self._workflow_ws(account_id)
        except Exception:
            ws = None
        if ws is None:
            return list(self.controls or [])
        return self._all_controls(ws)

    def list_controls(self, *, workspace_id: Optional[str] = None, visible=None) -> List[dict]:
        """All configured controls with an org-wide roll-up: how many nodes each matches and in
        which active accounts. ``status`` is WARN when a control matches anything, else PASS (the
        control is satisfied). Empty when no controls are configured. Read-only; scoped to a tenant."""
        controls = self._all_controls(workspace_id)
        if not controls:
            return []
        from engine import aws_controls
        from engine import aws_wql
        agg = {str(c.get("id")): {"count": 0, "accounts": []} for c in controls}
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            gd = self.get_graph(a["account_id"])
            if gd is None:
                continue
            g = self._graph_with_runtime(a["account_id"], gd)
            for ctrl in controls:
                try:
                    rows = aws_wql.evaluate(ctrl.get("query"), g)
                except aws_wql.WQLError:
                    continue
                if rows:
                    slot = agg[str(ctrl.get("id"))]
                    slot["count"] += len(rows)
                    slot["accounts"].append(a["account_id"])
        out: List[dict] = []
        # Every control rolled up above, the workspace's authored ones included. This loop
        # read ``self.controls`` (the config file's alone), so a control created through
        # POST /controls was evaluated and then never listed: an author could not read back
        # what they had just written (found by overwatchctl's `rules list --kind controls`).
        for ctrl in controls:
            slot = agg[str(ctrl.get("id"))]
            out.append({**aws_controls.control_meta(ctrl),
                        "match_count": slot["count"], "accounts_matched": slot["accounts"],
                        "status": "WARN" if slot["count"] else "PASS"})
        return out

    # ── custom compliance frameworks (per-workspace builder; P2 #4c) ────────────
    # A user-authored framework is a NEW, read-time artifact: its controls reference
    # existing checks / saved controls, and it is scored against the account's findings.
    # It never enters COMPLIANCE_MAP / crosswalk.json / the frozen NIST universe, so no
    # native or derived framework number moves.
    def _failing_check_ids(self, account_id: str) -> set:
        """check_ids of the account's findings that are currently FAIL or WARN (including the
        read-time control / EDR / DSPM / SAST / policy overlays). A custom-framework control
        that references any of these is failing."""
        cat = self.get_finding_catalog(account_id)
        return {str(e.get("check_id")) for e in cat
                if e.get("check_id") and str(e.get("status") or "").upper() in ("FAIL", "WARN")}

    def _evaluated_check_ids(self, account_id: str) -> set:
        """check_ids of the account's findings that were actually ASSESSED (status
        PASS, FAIL or WARN). A custom-framework control whose check ids are all absent
        from this set was NOT evaluated and must not be scored as passed."""
        cat = self.get_finding_catalog(account_id)
        out = {str(e.get("check_id")) for e in cat
               if e.get("check_id")
               and str(e.get("status") or "").upper() in ("PASS", "FAIL", "WARN")}
        # The catalogue holds FAIL and WARN only, so read alone it made "evaluated"
        # equal "failing" and no control could pass. The scan's own rows say what
        # passed (quality review 2026-11-20, #27). A NOT EVALUATED row evaluates nothing.
        payload = self.results.get_latest(account_id) or {}
        for r in payload.get("results") or []:
            if not isinstance(r, dict) or not r.get("check_id"):
                continue
            if str(r.get("status") or "").upper() in ("PASS", "FAIL", "WARN") \
                    and not aws_state.is_not_evaluated(r):
                out.add(str(r["check_id"]))
        return out

    def _known_check_ids(self) -> set:
        try:
            from engine.aws_live_scanner import CHECK_SEVERITY
            return set(CHECK_SEVERITY)
        except Exception:
            return set()

    def _framework_warnings(self, fw: dict, workspace_id: Optional[str]) -> List[str]:
        known_controls = {str(c.get("id")) for c in self._all_controls(workspace_id)}
        return aws_customframework.warnings(fw, self._known_check_ids(), known_controls)

    def list_custom_frameworks(self, *, workspace_id: Optional[str]) -> List[dict]:
        """The workspace's authored framework definitions, each with non-fatal authoring
        warnings (controls that reference an unknown check/control). Read-only."""
        if self.custom_frameworks is None:
            return []
        return [{**fw, "warnings": self._framework_warnings(fw, workspace_id)}
                for fw in self.custom_frameworks.list(workspace_id)]

    def get_custom_framework(self, workspace_id: Optional[str], framework_id: str) -> Optional[dict]:
        if self.custom_frameworks is None:
            return None
        fw = self.custom_frameworks.get(workspace_id, framework_id)
        return {**fw, "warnings": self._framework_warnings(fw, workspace_id)} if fw else None

    def create_custom_framework(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        if self.custom_frameworks is None:
            raise RuntimeError("the custom-framework builder is not enabled on this deployment")
        fw = self.custom_frameworks.create(workspace_id, body, created_by=created_by)
        return {**fw, "warnings": self._framework_warnings(fw, workspace_id)}

    def update_custom_framework(self, workspace_id: str, framework_id: str, body: dict) -> Optional[dict]:
        if self.custom_frameworks is None:
            raise RuntimeError("the custom-framework builder is not enabled on this deployment")
        fw = self.custom_frameworks.update(workspace_id, framework_id, body)
        return {**fw, "warnings": self._framework_warnings(fw, workspace_id)} if fw else None

    def delete_custom_framework(self, workspace_id: str, framework_id: str) -> bool:
        return bool(self.custom_frameworks and self.custom_frameworks.delete(workspace_id, framework_id))

    def custom_framework_compliance(self, account_id: str, *, workspace_id: Optional[str] = None) -> dict:
        """Score every custom framework in the account's workspace against the account's
        current findings. Read-time + fail-safe; emitted under its own key (never merged into
        the native/derived compliance payload)."""
        ws = workspace_id
        if ws is None and getattr(self, "workspaces", None) is not None:
            try:
                ws = self.workspaces.workspace_of_account(account_id)
            except Exception:
                ws = None
        frameworks = self.custom_frameworks.list(ws) if self.custom_frameworks is not None else []
        failing = self._failing_check_ids(account_id) if frameworks else set()
        evaluated = self._evaluated_check_ids(account_id) if frameworks else set()
        return {"account": account_id,
                "frameworks": [aws_customframework.evaluate(fw, failing,
                                                            evaluated_check_ids=evaluated)
                               for fw in frameworks]}

    def org_custom_framework_compliance(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org roll-up: each custom framework scored against the UNION of failing checks over
        the workspace's active accounts (a control fails for the org if it fails anywhere)."""
        frameworks = self.custom_frameworks.list(workspace_id) if self.custom_frameworks is not None else []
        if not frameworks:
            return {"frameworks": []}
        failing: set = set()
        evaluated: set = set()
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            failing |= self._failing_check_ids(a["account_id"])
            evaluated |= self._evaluated_check_ids(a["account_id"])
        return {"frameworks": [aws_customframework.evaluate(fw, failing,
                                                            evaluated_check_ids=evaluated)
                               for fw in frameworks]}

    # ── Policies (policy-as-code; read-only, display-only) ──────────────────────
    def _policies_for_account(self, account_id: str) -> List[dict]:
        """Synthetic WARN POLICY-xx entries for every configured policy that FIRES for this account.
        A policy combines a graph condition (WQL over the runtime/DSPM-overlaid graph) and/or a
        finding-catalog condition (compliance-as-code) over the account's REAL scan findings (the
        stored catalog, not the overlays). The graph is rehydrated ONCE and only when some policy
        needs it. Read-time + display-only. Fail-safe per policy (a malformed rule is inert)."""
        if not self.policies:
            return []
        p = self.results.get_latest(account_id)
        if not p:
            return []
        catalog = p.get("finding_catalog", [])
        g = None
        gd = p.get("graph_full")
        if gd is not None and any(aws_policy.needs_graph(pol) for pol in self.policies):
            g = self._graph_with_runtime(account_id, gd)
        out: List[dict] = []
        for pol in self.policies:
            try:
                aws_policy.parse(pol)
                matched = aws_policy.evaluate(pol, g, catalog)
            except aws_policy.PolicyError:
                continue                                    # inert policy (never crashes findings)
            if matched:
                out.append(aws_policy.policy_finding(pol, account_id, matched))
        return out

    def list_policies(self, *, workspace_id: Optional[str] = None, visible=None) -> List[dict]:
        """All configured policies with an org-wide roll-up: how many items each matches and in
        which active accounts. ``status`` is WARN when a policy fires anywhere, else PASS (the
        policy holds). Empty when no policies are configured. Read-only; scoped to a tenant."""
        if not self.policies:
            return []
        agg = {str(pol.get("id")): {"count": 0, "accounts": []} for pol in self.policies}
        need_graph = any(aws_policy.needs_graph(pol) for pol in self.policies)
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            p = self.results.get_latest(a["account_id"])
            if not p:
                continue
            catalog = p.get("finding_catalog", [])
            g = None
            gd = p.get("graph_full")
            if need_graph and gd is not None:
                g = self._graph_with_runtime(a["account_id"], gd)
            for pol in self.policies:
                try:
                    aws_policy.parse(pol)
                    matched = aws_policy.evaluate(pol, g, catalog)
                except aws_policy.PolicyError:
                    continue
                if matched:
                    slot = agg[str(pol.get("id"))]
                    slot["count"] += len(matched["nodes"]) + len(matched["findings"])
                    slot["accounts"].append(a["account_id"])
        out: List[dict] = []
        for pol in self.policies:
            slot = agg[str(pol.get("id"))]
            out.append({**aws_policy.policy_meta(pol),
                        "match_count": slot["count"], "accounts_matched": slot["accounts"],
                        "status": "WARN" if slot["count"] else "PASS"})
        return out

    # ── external-vuln ingest plane (SARIF/CycloneDX/SPDX) ───────────────────────
    def _require_state(self):
        if self.state is None:
            raise RuntimeError("ingest requires a state store, and none is configured")
        return self.state

    # ── vuln signature-DB refresh (opt-in live fetch of CISA KEV / EPSS / OSV) ──────
    def vulndb_status(self) -> dict:
        """Current signature-DB state for the Vulnerabilities screen. A dormant status when
        live-fetch is not enabled, so the UI can explain how to turn it on."""
        from hub import cnapp_vulndb_refresh
        if self._vulndb_refresher is None:
            return cnapp_vulndb_refresh.dormant_status()
        return self._vulndb_refresher.status()

    def vulndb_refresh(self, *, triggered_by: str = "", feed: Optional[str] = None) -> dict:
        """Fetch the latest public feeds and hot-swap the signature DB. ``feed`` (one of
        "kev"/"epss"/"osv") refreshes just that feed and merges it onto the current bundle;
        omitted, all three are refreshed. Raises RuntimeError when live-fetch is not enabled
        (the API turns that into a 409 with guidance)."""
        if self._vulndb_refresher is None:
            raise RuntimeError(
                "live vuln-signature fetch is disabled. Set CNAPP_VULNDB_LIVE_FETCH=1 to "
                "enable it, or load a signed offline bundle with CNAPP_VULN_DB")
        only = {feed} if feed else None
        before = self._held_kev()
        status = self._vulndb_refresher.refresh(triggered_by=triggered_by, only=only)
        # The tables built over the feed held before the refresh are keyed on that feed.
        # They are rebuilt at the next read; dropped here so they do not keep it in memory.
        self._osv_feed_cache = None
        self._osv_by_cve_cache = None
        # attack surface feature 9: a CVE that just joined KEV, on something a stored
        # scan already proved internet-reachable, is news now, not at the next scan
        try:
            recheck = self.kev_exposure_recheck(before)
        except Exception as e:                        # noqa: BLE001
            recheck = {"compared": False, "why": f"the re-check failed ({type(e).__name__})"}
        return {**status, "kev_exposure": recheck}

    def _held_kev(self) -> Optional[set]:
        """The KEV list the signature DB holds now, or None when it holds no bundle."""
        b = self._vulndb_refresher.bundle_callable() if self._vulndb_refresher else None
        if not b:
            return None
        return {str(c).upper() for c in b.get("kev") or ()}

    #: How many newly known-exploited rows one re-check lists per account; the count
    #: beside the list is over all of them.
    KEV_RECHECK_CAP = 200

    def kev_exposure_recheck(self, before: Optional[set]) -> dict:
        """Compare the KEV list held before a refresh with the one held after it, and
        find every stored vulnerability whose CVE just joined it on a resource the
        latest scan proved reachable from the internet.

        Never a false clean (rule 2): when the refresh brought no usable KEV list, or
        none was held before, nothing is compared and the answer says so. It covers the
        vulnerabilities the hub holds (uploaded scanner and SBOM results); a CVE on a
        resource nothing was uploaded for cannot be flagged, and ``limits`` says that.

        Each account's hits are kept in the surface history (``record_kev``) and sent
        through the workspace's digest connectors."""
        limits = ["Covers the vulnerabilities the hub holds for each account. A resource "
                  "with no uploaded scanner or SBOM result carries no CVE to match."]
        applied = (self._vulndb_refresher.last_applied()
                   if self._vulndb_refresher is not None else set())
        after = self._held_kev()
        if "kev" not in applied or after is None:
            return {"compared": False, "limits": limits,
                    "why": "this refresh brought no usable KEV list (not requested, "
                           "failed or empty), so nothing was compared"}
        if not before:
            return {"compared": False, "baseline": True, "limits": limits,
                    "why": "no KEV list was held before this refresh, so there is "
                           "nothing to compare against"}
        added = after - before
        out = {"compared": True, "kev_added": len(added), "accounts": [], "limits": limits,
               "exposed_total": 0, "held_not_exposed_total": 0}
        if not added or self.state is None:
            if self.state is None:
                out.update(compared=False, why="no state store is configured, so no "
                                               "stored vulnerability could be read")
            return out
        now = int(self.clock())
        refresh_id = f"kev-{now}"
        for a in self.registry.list_accounts(onboarding_status="active"):
            acct = a["account_id"]
            rows = [r for r in self.state.account_ingested_rows(acct)
                    if str(r.get("cve") or "").upper() in added and not r.get("suppressed")]
            if not rows:
                continue
            hits = sorted(({"node_id": r["node_id"], "node_kind": r.get("node_kind") or "",
                            "cve": str(r["cve"]).upper(), "severity": r.get("severity") or ""}
                           for r in rows if r.get("reachable_from_internet")),
                          key=lambda x: (x["node_id"], x["cve"]))
            out["exposed_total"] += len(hits)
            out["held_not_exposed_total"] += len(rows) - len(hits)
            entry = {"account": acct, "exposed_total": len(hits),
                     "exposed": hits[:self.KEV_RECHECK_CAP],
                     "exposed_truncated": len(hits) > self.KEV_RECHECK_CAP,
                     "held_not_exposed": len(rows) - len(hits)}
            if hits:
                try:
                    self.surface_history.record_kev(acct, refresh_id=refresh_id, at=now,
                                                    items=hits)
                except Exception:                     # noqa: BLE001
                    entry["recorded"] = False
                try:
                    drift = {**(self._latest_drift(acct) or {}), "posture_delta": None}
                    entry["notified"] = self.notify_digest(
                        acct, drift, scan_id=refresh_id, scan_epoch=now,
                        became_reachable=[{**h, "kev": True} for h in hits])
                except Exception as e:                # noqa: BLE001
                    entry["notified"] = {"digested": 0, "error": type(e).__name__}
            out["accounts"].append(entry)
        return out

    def _vuln_bundle(self) -> dict:
        b = self._vuln_bundle_data
        if callable(b):
            b = b()
        if not b:
            return {"records": [], "epss": {}, "kev": set(), "exploits": set(),
                    "nvd": {}, "cwe": {}}
        return {"records": b.get("records") or b.get("osv") or [],
                "epss": b.get("epss") or {}, "kev": set(b.get("kev") or ()),
                "exploits": set(b.get("exploits") or ()),
                # Enrichment feeds: NVD (cve -> cvss/cwe/description) fills a missing CVSS on a
                # matched CVE; CWE (id -> name) resolves the weakness names SAST findings carry.
                "nvd": b.get("nvd") or {}, "cwe": b.get("cwe") or {}}

    def _osv_feed(self, bundle: dict):
        # Key the cache on the records-list identity so a refreshed bundle (vuln_bundle
        # may be a callable returning a new records list) rebuilds the feed instead of
        # serving a stale one — the inventory lane tracks refreshes like the findings lane.
        records = bundle["records"]
        if self._osv_feed_cache is None or self._osv_feed_cache[0] is not records:
            self._osv_feed_cache = (records, aws_sidescan.OSVFeed.from_records(records))
        return self._osv_feed_cache[1]

    @staticmethod
    def _row_to_owned(r: dict) -> dict:
        """Rebuild the (node, EnrichedMatch, suppressed) owned item from a stored
        row — the verdict recompute runs off the DURABLE owned facts, so it works
        identically for a fresh doc and a graph-only refresh."""
        m = aws_sidescan.EnrichedMatch(
            cve=r["cve"], osv_id="", package=r.get("package") or "",
            installed_version=r.get("installed_version") or "",
            fixed_version=r.get("fixed_version"), severity=r.get("severity") or "",
            cvss_base=r.get("cvss_base"), epss=r.get("epss"), kev=bool(r.get("kev")),
            exploit_available=r.get("exploit_available"), ecosystem="")
        return {"node_id": r["node_id"], "node_kind": r.get("node_kind") or "Unknown",
                "match": m, "suppressed": bool(r.get("suppressed")),
                "tool": "", "doc_id": r.get("doc_id") or ""}

    def _recompute_account_verdicts(self, account_id: str, graph_dict):
        """Rebuild reachability verdicts for EVERY owned row of an account against
        the latest ``graph_full`` and persist them. Returns the per-CVE deltas
        (became_reachable / became_unreachable), annotated with kev/severity."""
        state = self.state
        rows = state.account_ingested_rows(account_id)
        owned = [self._row_to_owned(r) for r in rows]
        verdicts, _ = aws_ingest.compute_reachability_verdicts(graph_dict, owned)
        for (node, cve), v in verdicts.items():
            state.write_ingested_verdict(account_id, node, cve, v)
        became, gone = aws_ingest.diff_reachability(rows, verdicts)
        by_key = {(r["node_id"], r["cve"]): r for r in rows}

        def _annot(items):
            out = []
            for it in items:
                r = by_key.get((it["node_id"], it["cve"]), {})
                out.append({**it, "kev": bool(r.get("kev")),
                            "severity": r.get("severity")})
            return out
        return _annot(became), _annot(gone)

    def ingest_document(self, account_id: str, *, doc: dict,
                        source_tool: Optional[str] = None,
                        target_resource: Optional[str] = None,
                        source_repo: Optional[str] = None,
                        source_commit: Optional[str] = None,
                        source_ref: Optional[str] = None,
                        capture: Optional[dict] = None) -> dict:
        """Parse an uploaded SARIF/CycloneDX/SPDX doc → own its CVEs against the
        account's graph → enrich from MonitorCloud's own bundle → persist → re-run
        reachability. Read-only on the scanned account (works off the uploaded doc
        + stored graph_full only). Raises ValueError on an unparseable doc or a
        cross-account target ARN (→ 400).

        ``source_repo`` / ``source_commit`` / ``source_ref`` (P1.8) name the code a SAST
        run scanned when its SARIF carries no versionControlProvenance; a value that
        disagrees with the SARIF's own is a ValueError rather than a guess.

        ``capture`` (P1.6): a dict that receives this document's own parse (``parsed``)
        and matched CVEs (``owned``), so an SCM run is decorated from ITS documents and
        never from the account's shared rows, which a later document may overwrite."""
        state = self._require_state()
        now = self.clock()
        # P1.4: snippets, fix text and embedded file contents leave every SARIF document,
        # and a secret scanner's results are rebuilt from an allowlist, BEFORE the content
        # hash: the doc id must not be a hash over a credential either.
        try:
            doc = aws_ingest.redact_sarif_for_ingest(doc)
            parsed = aws_ingest.parse_document(doc)             # ValueError → 400
        except (AttributeError, TypeError, KeyError, IndexError, RecursionError) as e:
            # JSON that parses but is not shaped as its format says (rules as an object,
            # a null where a list belongs). The parsers' contract is ValueError, and the
            # route answers 400 for it; these were a 500 (quality review 2026-11-20, #39).
            raise ValueError("malformed document: a field does not have the shape its "
                             f"format requires ({type(e).__name__}: {e})") from e
        parsed = aws_ingest.apply_vcs_override(parsed, source_repo, source_commit,
                                               source_ref)      # ValueError → 400
        doc_id = aws_ingest.doc_content_id(doc)
        if capture is not None:
            capture["parsed"], capture["owned"] = parsed, []
        if parsed.lane == "apispec":                            # an API description (P6.2)
            return self._ingest_api_spec(account_id, parsed, doc_id, target_resource,
                                         source_tool or parsed.source_tool, now)

        graph_dict = self.get_graph(account_id)
        g = aws_ingest.SecurityGraph.from_dict(graph_dict or {})
        if parsed.lane == "vex":                                # a standalone VEX doc
            return self._ingest_vex(account_id, parsed, doc_id, target_resource, g, graph_dict, now)

        bundle = self._vuln_bundle()
        epss, kev, exploits = bundle["epss"], bundle["kev"], bundle["exploits"]
        node_id, node_kind, mapping_status = aws_ingest.resolve_owner(
            g, account_id, target_resource, parsed.subject_locator)

        owned = []
        if parsed.lane == "findings":
            cve_index = aws_ingest.build_cve_index(bundle["records"])
            for f in parsed.findings:
                m = aws_ingest.enrich_finding(f, cve_index, epss, kev, exploits)
                # P1.9: a SARIF suppression (or baselineState absent) is never open either.
                owned.append((m, aws_ingest.vex_suppressed(f.vex_state) or f.suppressed))
        else:                                                   # inventory lane
            feed = self._osv_feed(bundle)
            for m in aws_sidescan.match_vulns(parsed.packages, feed, epss, kev, exploits,
                                              nvd=bundle.get("nvd")):
                owned.append((m, False))
        if capture is not None:
            capture["owned"] = list(owned)

        tool = source_tool or parsed.source_tool
        with state._be.transaction():
            # an embedded CycloneDX analysis.state=not_affected is recorded into the SAME
            # durable ledger as standalone VEX, so suppression has ONE source of truth and a
            # later standalone doc can't order-dependently clobber it.
            if parsed.lane == "findings":
                for f in parsed.findings:
                    if aws_ingest.vex_suppressed(f.vex_state):
                        state.upsert_vex_statement({
                            "account": account_id, "node_id": node_id, "cve": f.cve,
                            "purl_identity": "*", "status": "not_affected",
                            "justification": f.vex_state, "vex_format": "cyclonedx",
                            "doc_id": doc_id, "last_seen_epoch": now})
            # A run that says it did not finish is recorded as such in the upload ledger:
            # zero results from an engine that failed is a gap, never a clean scan.
            gap_text = aws_ingest.coverage_gap_summary(parsed.coverage_gaps)
            state.upsert_ingest_doc(
                account_id, doc_id, parsed.source_format, tool, target_resource,
                node_id, len(owned),
                "unmapped" if mapping_status == "unmapped" else "ingested", gap_text, now)
            for m, suppressed in owned:
                # a durable VEX that arrived BEFORE this scan suppresses the new row too
                suppressed = suppressed or self._vex_suppresses(account_id, node_id, m.cve)
                state.upsert_ingested_vuln({
                    "account": account_id, "node_id": node_id, "cve": m.cve,
                    "node_kind": node_kind, "package": m.package,
                    "installed_version": m.installed_version, "fixed_version": m.fixed_version,
                    "severity": m.severity, "cvss_base": m.cvss_base, "epss": m.epss,
                    "kev": m.kev, "exploit_available": m.exploit_available,
                    "sources": [f"ingest:{tool}"], "suppressed": suppressed,
                    "mapping_status": mapping_status, "last_seen_epoch": now,
                    "doc_id": doc_id})
            if parsed.lane == "inventory":                      # an SBOM → durable snapshot
                self._persist_sbom_snapshot(state, account_id, node_id, node_kind,
                                            parsed, owned, doc_id, tool, now)
            # SAST lane — either the whole doc (lane == "sast") or results carried on the
            # side of a findings-lane doc. Owned onto the SAME resolved resource.
            sast_count = 0
            if parsed.sast:
                for sf in parsed.sast:
                    # P1.9: what the document says about the result is kept: a suppressed
                    # or baseline-absent result is stored suppressed, never open, and the
                    # band carries how it was reached.
                    state.upsert_sast_finding({
                        "account": account_id, "node_id": node_id,
                        "weakness_id": aws_ingest.sast_weakness_id(sf),
                        "node_kind": node_kind, "rule_id": sf.rule_id,
                        "rule_name": sf.rule_name, "message": sf.message,
                        "severity": sf.severity, "cvss_base": sf.cvss_base, "cwe": sf.cwe,
                        "location": sf.location, "start_line": sf.start_line,
                        "source_tool": sf.source_tool, "sources": [f"ingest:{sf.source_tool}"],
                        "suppressed": sf.suppressed, "status": sf.status,
                        "vendor": {"vendor": sf.vendor, "lane": sf.lane,
                                   "vendor_status": sf.vendor_status,
                                   "vendor_severity": sf.vendor_severity,
                                   "severity_basis": sf.severity_basis},
                        "mapping_status": mapping_status,
                        "code_reachable": sf.code_reachable,
                        "last_seen_epoch": now, "doc_id": doc_id})
                    sast_count += 1
            # P1.8 / P1.10: which repository and commit each SAST run scanned, and at which
            # commit each finding was seen. A clean, complete run is what later verifies a
            # fix; a run that names no repository is recorded nowhere here.
            code_scans = self._record_code_provenance(state, account_id, parsed, doc_id,
                                                      node_id, int(now))
            became, _ = self._recompute_account_verdicts(account_id, graph_dict)
            if parsed.sast:
                self._recompute_sast_verdicts(account_id, graph_dict)

        return {"doc_id": doc_id, "resolved_node": node_id, "node_kind": node_kind,
                "mapping_status": mapping_status, "lane": parsed.lane,
                "finding_count": len(owned), "sast_count": sast_count,
                # P1.9: how many arrived suppressed / resolved by the document itself
                "not_open": {"findings": sum(1 for _m, s in owned if s),
                             "sast": sum(1 for sf in parsed.sast if sf.suppressed)},
                "notes": parsed.notes,
                "complete": not parsed.coverage_gaps,
                "coverage_gaps": parsed.coverage_gaps,
                "code_scans": code_scans,
                "newly_reachable_kev": [x for x in became if x.get("kev")],
                "top": state.list_ingested_vulns(account_id, limit=10)}

    def ingest_document_captured(self, account_id: str, *, doc: dict,
                                 source_tool: Optional[str] = None,
                                 target_resource: Optional[str] = None,
                                 source_repo: Optional[str] = None,
                                 source_commit: Optional[str] = None,
                                 source_ref: Optional[str] = None):
        """``ingest_document``, plus this document's own parse and matched CVEs:
        ``(result, parsed, owned)``. The SCM integration's ingest path (P1.6)."""
        cap: dict = {}
        res = self.ingest_document(account_id, doc=doc, source_tool=source_tool,
                                   target_resource=target_resource, source_repo=source_repo,
                                   source_commit=source_commit, source_ref=source_ref,
                                   capture=cap)
        return res, cap.get("parsed"), cap.get("owned") or []

    # ── SCM integration: GitHub / GitLab / Bitbucket (AccuKnox parity P1.5 / P1.6) ──
    @property
    def scm(self):
        """The SCM integration (hub/cnapp_scm.ScmService) on the registry's database.
        RuntimeError (→ 501) when this hub has no database behind its registry."""
        if getattr(self, "_scm", None) is None:
            be = getattr(self.registry, "_be", None)
            if be is None:
                raise RuntimeError("the SCM integration needs the hub's database, and none is "
                                   "configured on this service")
            from hub import cnapp_scm
            self._scm = cnapp_scm.ScmService(self, cnapp_scm.ScmStore(be))
        return self._scm

    # ── image-assurance CI gate (P1 #5) ─────────────────────────────────────────
    @property
    def image_policy(self) -> dict:
        """The image-assurance gate policy. Defaults to the shipped strict-but-
        shift-left default; an operator may override via ``service._image_policy``
        (settings.yaml). Evaluated on read, like the license policy."""
        return aws_image_assurance.normalize_policy(getattr(self, "_image_policy", None))

    def _license_denies(self, account_id: str) -> List[dict]:
        return [lf for lf in self.list_license_findings(account_id)
                if lf.get("verdict") == "deny"]

    @staticmethod
    def _break_glass_from(bg: Optional[dict]) -> Optional["aws_guardrail.BreakGlass"]:
        """Build a BreakGlass from a request body, all-or-nothing. A malformed or
        partial override raises ValueError (→ 400) rather than silently not applying
        — an override the operator thinks is in effect but isn't is the worst case."""
        if not bg:
            return None
        return aws_guardrail.BreakGlass(
            actor=bg.get("actor") or "", justification=bg.get("justification") or "",
            expires_epoch=int(bg.get("expires_epoch") or 0), ticket=bg.get("ticket") or "")

    def gate_image(self, account_id: str, *, doc: dict, source_tool: Optional[str] = None,
                   target_resource: Optional[str] = None, policy: Optional[dict] = None,
                   environment: str = "production",
                   break_glass: Optional[dict] = None) -> dict:
        """The CI image-assurance gate: ingest the image's SBOM (binds it to the
        ECRImage node, enriches CVEs, applies VEX + license), then decide a pass/fail
        verdict the pipeline can exit on. Reuses ingest_document + aws_guardrail; the
        returned ``exit_code`` is the shell's (0 pass / 1 blocked / 2 unverified).
        Raises ValueError (→400) on a bad doc/policy/override."""
        pol = aws_image_assurance.normalize_policy(policy if policy is not None
                                                   else getattr(self, "_image_policy", None))
        bg = self._break_glass_from(break_glass)
        res = self.ingest_document(account_id, doc=doc, source_tool=source_tool,
                                   target_resource=target_resource)
        node = res.get("resolved_node")
        vulns = (self.state.list_ingested_vulns(account_id, node=node)
                 if (self.state is not None and node) else [])
        denies = self._license_denies(account_id) if pol["block_license_deny"] else []
        image_ref = target_resource or node or res.get("doc_id") or "image"
        verdict = aws_image_assurance.gate(
            pol, environment or "production", image_ref=image_ref, vulns=vulns,
            license_denies=denies, break_glass=bg, now_epoch=int(self.clock()))
        return {"verdict": verdict.audit_record(), "exit_code": verdict.exit_code,
                "image": image_ref, "policy": pol, "ingest": res}

    def image_assurance(self, account_id: str, *, policy: Optional[dict] = None) -> Optional[dict]:
        """Per-image pass/fail posture for the Image Assurance screen: evaluate the
        gate policy over each registry image's CURRENT ingested CVEs (read-only, no
        ingest). None (→404) when the account has no scan."""
        p = self.results.get_latest(account_id)
        if not p:
            return None
        pol = aws_image_assurance.normalize_policy(policy) if policy is not None else self.image_policy
        images = self.list_registry_images(account_id)
        out = []
        for img in images:
            node = img.get("node_id")
            vulns = (self.state.list_ingested_vulns(account_id, node=node)
                     if (self.state is not None and node) else [])
            s = aws_image_assurance.summarize(pol, image_ref=img.get("image_uri") or node or "image",
                                              vulns=vulns)
            out.append({**s, "node_id": node, "repository": img.get("repository"),
                        "digest": img.get("digest"), "deployed": img.get("deployed"),
                        "scan_sources": img.get("scan_sources"),
                        "vuln_count": img.get("vuln_count"), "critical": img.get("critical"),
                        "high": img.get("high")})
        passed = sum(1 for x in out if x["passed"])
        return {"policy": pol, "images": out,
                "counts": {"total": len(out), "passed": passed, "failed": len(out) - passed}}

    def org_image_assurance(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Fleet image-assurance posture: every active account's registry images,
        each tagged with its account. Default policy across the estate."""
        pol = self.image_policy
        images: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            r = self.image_assurance(a["account_id"])
            if not r:
                continue
            for img in r["images"]:
                images.append({**img, "account": a["account_id"]})
        passed = sum(1 for x in images if x["passed"])
        return {"policy": pol, "images": images,
                "counts": {"total": len(images), "passed": passed,
                           "failed": len(images) - passed}}

    def _recompute_sast_verdicts(self, account_id: str, graph_dict) -> None:
        """Re-rank every owned SAST finding of an account against the latest graph_full.
        Read-only; derives each finding's rank from its owning node's reachability."""
        state = self.state
        rows = state.account_sast_rows(account_id)
        owned = [{"node_id": r["node_id"], "weakness_id": r["weakness_id"],
                  "finding": aws_ingest.SastFinding(
                      rule_id=r.get("rule_id") or "", rule_name=r.get("rule_name") or "",
                      message=r.get("message") or "", severity=r.get("severity") or "",
                      cvss_base=r.get("cvss_base"), location=r.get("location") or "",
                      start_line=r.get("start_line"), cwe=r.get("cwe"),
                      source_tool=r.get("source_tool") or "",
                      code_reachable=r.get("code_reachable"))}
                 for r in rows]
        verdicts = aws_ingest.compute_sast_verdicts(graph_dict, owned)
        for (node, wid), v in verdicts.items():
            state.write_sast_verdict(account_id, node, wid, v)

    # ── supply chain: SBOM snapshot persistence + license verdicts (Phase 4 S4) ──
    @property
    def license_policy(self) -> dict:
        """The license policy (allow/review/deny by category). Defaults to the strict
        shipped policy; an operator may override via ``service._license_policy`` (from
        settings.yaml). Verdicts are computed ON READ so a change needs no re-ingest."""
        return getattr(self, "_license_policy", None) or aws_license.DEFAULT_POLICY

    def _persist_sbom_snapshot(self, state, account_id: str, node_id: str, node_kind: str,
                               parsed, owned, doc_id: str, tool: str, now: int) -> None:
        """Persist an inventory-lane SBOM as a durable, diffable snapshot: header + FULL
        component set (with normalized license) + this scan's immutable CVE set. Called
        inside the ingest transaction; read-only (derived from the uploaded doc only)."""
        policy = self.license_policy
        # One row per component the document states. The storage key is the version-
        # stripped purl identity, so two versions of one package used to share it: the
        # second was dropped, and its CVEs were pinned to the first, which the export then
        # called affected at a version past the fix (review 2026-11-22 follow-up, SB-1).
        # A further version of a package already held is keyed with its version; the
        # first keeps the plain identity, so a snapshot diff reads as before.
        comps: dict = {}
        details: dict = {}
        key_of: dict = {}                        # (name, version) -> the row's storage key
        for c in parsed.components:
            key = c.purl_identity
            if key in comps and comps[key]["version"] != c.version:
                key = f"{c.purl_identity}@{c.version}"
            if key in comps:
                key_of.setdefault((c.name, c.version), key)
                continue                          # the same component stated twice
            key_of[(c.name, c.version)] = key
            if getattr(c, "detail", None):
                details[key] = c.detail
            a = aws_license.assess(c.license_raw, policy)
            comps[key] = {"purl_identity": key, "name": c.name, "version": c.version,
                                      "ecosystem": c.ecosystem, "origin": c.origin, "purl": c.purl,
                                      "license_raw": c.license_raw, "license_spdx": a["spdx_id"],
                                      "license_category": a["category"]}
        comp_list = list(comps.values())
        # attribute each matched CVE to a component identity (name+version → name → '*')
        by_nv = key_of
        by_name: dict = {}
        for c in parsed.components:
            by_name.setdefault(c.name, key_of.get((c.name, c.version), c.purl_identity))
        cves, seen = [], set()
        for m, _sup in owned:
            pid = by_nv.get((m.package, m.installed_version)) or by_name.get(m.package) or "*"
            if (m.cve, pid) in seen:
                continue
            seen.add((m.cve, pid))
            cves.append({"cve": m.cve, "purl_identity": pid, "fixed_version": m.fixed_version})
        # account-scope the snapshot identity so two tenants uploading the same SBOM content
        # never collide on the content-hash primary key.
        snap_id = f"{account_id}:{doc_id}"
        state.record_sbom_snapshot({
            "snapshot_id": snap_id, "account": account_id, "node_id": node_id,
            "subject_key": aws_ingest.subject_key(node_id, node_kind),
            "source_format": parsed.source_format, "source_tool": tool,
            "component_count": len(comp_list), "ingested_epoch": now})
        state.insert_sbom_components(snap_id, comp_list)
        # what the document states beyond those columns: kept as stated, or not at all
        state.put_sbom_document(snap_id, getattr(parsed, "sbom_meta", None), details)
        state.insert_snapshot_cves(snap_id, cves)

    def list_license_findings(self, account_id: str) -> List[dict]:
        """Read-time license verdicts over the account's LATEST SBOM components: every
        deny/review row per the (overridable) policy. Fail-open (no state / no SBOM = [])."""
        if self.state is None:
            return []
        policy = self.license_policy
        out = []
        for c in self.state.list_components(account_id):
            cat = c.get("license_category") or "unknown"
            spdx = c.get("license_spdx") or "UNKNOWN"
            verdict = aws_license.evaluate_license(spdx, cat, policy)
            if verdict == "allow":
                continue
            deny = verdict == "deny"
            out.append({
                "purl_identity": c.get("purl_identity"), "name": c.get("name"),
                "version": c.get("version"), "purl": c.get("purl"), "license_spdx": spdx,
                "license_category": cat, "verdict": verdict,
                "check_id": "LIC-DENY" if deny else "LIC-REVIEW",
                "severity": "HIGH" if deny else "MEDIUM",
                # display-only chips (NOT the crosswalk scorecard) — in the frozen 38-control
                # universe: CM-7 (least functionality / unauthorized software) for a deny,
                # CM-8 (component inventory) for a review.
                "compliance": {"NIST 800-53": "CM-7" if deny else "CM-8"},
            })
        return out

    # ── supply chain: SBOM subjects / snapshots / diff / components (read) ───────
    def list_sbom_subjects(self, account_id: str) -> List[dict]:
        return [] if self.state is None else self.state.list_sbom_subjects(account_id)

    def list_sbom_snapshots(self, account_id: str, subject: Optional[str] = None) -> List[dict]:
        return [] if self.state is None else self.state.list_sbom_snapshots(account_id, subject_key=subject)

    def list_sbom_components(self, account_id: str, snapshot: Optional[str] = None,
                            license: Optional[str] = None) -> List[dict]:
        return ([] if self.state is None
                else self.state.list_components(account_id, snapshot_id=snapshot, license_category=license))

    # ── one SBOM document: what it states, and the same as a CycloneDX file ──────
    #: How many components and CVE rows one document view lists. The counts beside the
    #: lists are over all of them, and each list says when it is cut (``capped``).
    SBOM_DOCUMENT_COMPONENTS_CAP = 5000
    SBOM_DOCUMENT_VULNS_CAP = 2000

    def _sbom_parts(self, account_id: str, snapshot_id: str) -> Optional[dict]:
        """A snapshot of THIS account with everything stored against it, or None. The
        account predicate is the tenancy boundary: a snapshot id from another account
        reads as not found."""
        if self.state is None or not snapshot_id:
            return None
        snap = self.state.get_sbom_snapshot(snapshot_id)
        if not snap or str(snap.get("account")) != str(account_id):
            return None
        details = self.state.get_component_details(snapshot_id)
        comps = self.state.get_snapshot_components(snapshot_id)
        for c in comps:
            c["detail"] = details.get(c["purl_identity"])
        return {"snapshot": snap, "components": comps,
                "meta": self.state.get_sbom_meta(snapshot_id),
                "cves": self.state.get_snapshot_cves(snapshot_id),
                "vex": self.state.list_vex_statements(account_id, node_id=snap.get("node_id"))}

    def sbom_document(self, account_id: str, snapshot_id: str) -> Optional[dict]:
        """One stored SBOM, read as a document: what its source says about itself, how
        many components carry each field, the components with everything kept for them,
        and the CVEs matched to it. None for a snapshot this account does not have.

        ``meta`` is None when the source stated nothing about itself or the snapshot
        predates v46: the console says "not stated", it does not draw empty fields."""
        from engine import cnapp_cyclonedx
        p = self._sbom_parts(account_id, snapshot_id)
        if p is None:
            return None
        comps, meta = p["components"], p["meta"]
        vex_by = {(v.get("cve"), v.get("purl_identity") or "*"): v.get("status")
                  for v in p["vex"]}
        vulns = [{"cve": r.get("cve"), "purl_identity": r.get("purl_identity"),
                  "fixed_version": r.get("fixed_version"),
                  "vex_status": (vex_by.get((r.get("cve"), r.get("purl_identity") or "*"))
                                 or vex_by.get((r.get("cve"), "*")))}
                 for r in sorted(p["cves"], key=lambda r: (str(r.get("cve")),
                                                           str(r.get("purl_identity"))))]
        categories: Dict[str, int] = {}
        ecosystems: Dict[str, int] = {}
        for c in comps:
            cat = c.get("license_category") or "unknown"
            categories[cat] = categories.get(cat, 0) + 1
            eco = c.get("ecosystem") or c.get("origin") or ""
            ecosystems[eco] = ecosystems.get(eco, 0) + 1
        deps = (meta or {}).get("dependencies")
        return {
            "snapshot": p["snapshot"],
            "meta": ({k: v for k, v in meta.items() if k != "dependencies"}
                     if meta is not None else None),
            "coverage": cnapp_cyclonedx.field_coverage(comps),
            "license_categories": dict(sorted(categories.items())),
            "ecosystems": dict(sorted(ecosystems.items())),
            # None: the source declared no dependency graph. An empty graph is a statement
            # ("nothing depends on anything"); an absent one is not.
            "dependencies": (None if deps is None else {
                "entries": len(deps),
                "edges": sum(len(d.get("depends_on") or []) for d in deps)}),
            "cve_count": len({v["cve"] for v in vulns}),
            **capped(vulns, self.SBOM_DOCUMENT_VULNS_CAP, "vulnerabilities"),
            **capped(comps, self.SBOM_DOCUMENT_COMPONENTS_CAP, "components"),
        }

    def sbom_cyclonedx(self, account_id: str, snapshot_id: str) -> Optional[dict]:
        """The stored snapshot as a CycloneDX 1.6 document (``cnapp_cyclonedx.export``):
        every component, never a capped list. None for a snapshot this account does not
        have."""
        from engine import aws_live_scanner
        from engine import cnapp_cyclonedx
        p = self._sbom_parts(account_id, snapshot_id)
        if p is None:
            return None
        return cnapp_cyclonedx.export(
            p["snapshot"], p["meta"], p["components"], p["cves"], p["vex"],
            now_epoch=self.clock(), producer_version=aws_live_scanner.VERSION)

    # ── estate-wide SBOM detection coverage (Detected/Estate tab) ────────────────
    def _account_node_kinds(self, account_id: str) -> dict:
        """kind -> count from the account's latest stored scan graph summary ({} if none)."""
        p = self.results.get_latest(account_id) or {}
        return (p.get("graph") or {}).get("node_kinds") or {}

    def sbom_estate(self, account_id: str) -> dict:
        """Per-AWS-service SBOM detection coverage for one account: which running workloads
        MonitorCloud has detected an SBOM for, and which services are managed gaps (no SBOM
        possible). Read-only — joins the stored graph node_kinds with persisted snapshots."""
        if self.state is None:
            return aws_sbom_coverage.build_estate({}, [])
        snaps = self.state.list_sbom_snapshots(account_id, limit=100000)
        return aws_sbom_coverage.build_estate(self._account_node_kinds(account_id), snaps)

    def org_sbom_estate(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org-wide SBOM detection coverage: node_kinds summed and snapshots unioned across
        active accounts, then rolled up once (same shape as the per-account view)."""
        if self.state is None:
            return aws_sbom_coverage.build_estate({}, [])
        kinds: List[dict] = []
        snaps: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            kinds.append(self._account_node_kinds(a["account_id"]))
            snaps.extend(self.state.list_sbom_snapshots(a["account_id"], limit=100000))
        return aws_sbom_coverage.build_estate(aws_sbom_coverage.merge_node_kinds(kinds), snaps)

    # ── Slice-5: agentless ECR registry views (derived from the persisted scan) ──
    def list_registry_images(self, account_id: str, repo: Optional[str] = None) -> List[dict]:
        """ECR registry images from the latest scan graph — each with its repo, digest, the
        scan_source(s) that found its CVEs (ecr-native-scan / ecr-sidescan / ingest:<tool>), a
        **deployed** vs **registry-only** flag (an inbound RUNS_IMAGE edge marks a deployed
        image), CVE counts, and its ``subject_key`` for deep-linking into the SBOM diff /
        components / VEX tabs. Read-only — works purely off the persisted ``graph_full``."""
        g = self.get_graph(account_id) or {}
        runners: set = set()
        vulns: dict = {}
        for e in g.get("edges", []):
            k = e.get("kind")
            if k == "RUNS_IMAGE":
                runners.add(e.get("target"))
            elif k == "HAS_VULN":
                v = vulns.setdefault(e.get("source"),
                                     {"sources": set(), "count": 0, "critical": 0, "high": 0})
                if e.get("scan_source"):
                    v["sources"].add(e["scan_source"])
                v["count"] += 1
                sev = (e.get("severity") or "").upper()
                if sev == "CRITICAL":
                    v["critical"] += 1
                elif sev == "HIGH":
                    v["high"] += 1
        out = []
        for n in g.get("nodes", []):
            if n.get("kind") != "ECRImage":
                continue
            if not (n.get("digest") or ""):
                continue                              # skip tag-only placeholder nodes (dedupe)
            nid = n.get("id") or ""
            rname, ruri = n.get("repository") or "", n.get("image_uri") or ""
            if repo and repo not in (rname, ruri):
                continue
            v = vulns.get(nid, {})
            out.append({
                "node_id": nid, "repository": rname, "image_uri": ruri,
                "digest": n.get("digest") or "",
                "subject_key": aws_ingest.subject_key(nid, "ECRImage"),
                "deployed": nid in runners,
                "scan_sources": sorted(v.get("sources", set())),
                "vuln_count": v.get("count", 0),
                "critical": v.get("critical", 0), "high": v.get("high", 0),
            })
        out.sort(key=lambda x: (x["repository"], x["digest"]))
        return out

    # per-repo posture checks (NOT CNT-02, which is a per-CVE finding, and NOT the
    # registry-wide CNT-06 whose resource is 'registry'/'ecr').
    _REPO_POSTURE = ("CNT-01", "CNT-03", "CNT-04", "CNT-05")

    def list_registry_repos(self, account_id: str) -> List[dict]:
        """ECR repositories with image count, deployed/registry-only split, aggregate CVE
        counts, and per-repo posture findings (CNT-01/03/04/05). A repo with a bad posture
        but no CVE-enriched image node still surfaces (seeded from the posture keys), so the
        worst-misconfigured repos are never hidden. Read-only."""
        imgs = self.list_registry_images(account_id)
        p = self.results.get_latest(account_id) or {}
        posture: dict = {}
        for r in p.get("results", []):
            if (r.get("check_id") or "") not in self._REPO_POSTURE or r.get("status") not in ("FAIL", "WARN"):
                continue
            rn = (r.get("resource") or "").split(":")[0]
            if rn in ("", "registry", "ecr"):         # registry-wide, not attributable to one repo
                continue
            posture.setdefault(rn, []).append(
                {"check_id": r["check_id"], "status": r["status"],
                 "severity": r.get("severity"), "message": r.get("message")})
        repos: dict = {}
        for im in imgs:
            rn = im["repository"]
            d = repos.setdefault(rn, {"repository": rn, "image_uri": im["image_uri"],
                                      "images": 0, "deployed": 0,
                                      "critical": 0, "high": 0, "vuln_count": 0})
            d["images"] += 1
            d["deployed"] += 1 if im["deployed"] else 0
            d["critical"] += im["critical"]
            d["high"] += im["high"]
            d["vuln_count"] += im["vuln_count"]
        for rn in posture:                            # posture-only repos (no image node) still surface
            repos.setdefault(rn, {"repository": rn, "image_uri": "", "images": 0,
                                  "deployed": 0, "critical": 0, "high": 0, "vuln_count": 0})
        out = []
        for rn, d in sorted(repos.items()):
            d["findings"] = posture.get(rn, [])
            out.append(d)
        return out

    # ── Batch 6: non-AWS registry connectors (org-level, config-driven, no schema) ──
    # v57 (hub/cnapp_registries.py): registries added in the console sit beside the
    # hub-config ones (CNAPP_REGISTRIES), parsed by the same parse_connector, and every
    # registry's latest scan is stored, so "last scan" survives a restart.
    @property
    def registry_admin(self):
        """The v57 store, or None on a hub whose account registry has no database."""
        if getattr(self, "_registry_admin", None) is None:
            be = getattr(self.registry, "_be", None)
            if be is None:
                return None
            from hub.cnapp_registries import RegistryAdminStore
            self._registry_admin = RegistryAdminStore(be)
        return self._registry_admin

    def _console_registries(self):
        """(connectors, rejections, rows by id) for the registries added in the console. A
        stored definition the parser now refuses is listed as not scanning, with why."""
        store = self.registry_admin
        if store is None:
            return [], [], {}
        rows = {r["connector_id"]: r for r in store.connections()}
        hub_ids = ({rc.connector_id for rc in self.registry_connectors}
                   | {r["connector_id"] for r in self.registry_connector_rejections})
        defs = [{**r["definition"], "connector_id": cid, "workspace_id": r["workspace_id"],
                 "secret_ref": r["secret_ref"]}
                for cid, r in rows.items() if cid not in hub_ids]
        rejected: List[dict] = []
        live = aws_registry_connectors.load_connectors(defs, rejected=rejected)
        return live, rejected, rows

    def _all_registries(self):
        """Every registry the hub knows: (live connectors, rejected entries, console rows)."""
        live, rejected, rows = self._console_registries()
        return (list(self.registry_connectors) + live,
                list(self.registry_connector_rejections) + rejected, rows)

    def _get_registry_connector(self, connector_id: str):
        for rc in self._all_registries()[0]:
            if rc.connector_id == connector_id:
                return rc
        return None

    @property
    def registry_request(self):
        """The Registry v2 control seam (token/manifest). Lazily bound to aws_layer_fetch (the sole
        allowlisted egress file) so offline tests inject a fake and never import it."""
        if self._registry_request is None:
            from engine import aws_layer_fetch
            self._registry_request = aws_layer_fetch.registry_request
        return self._registry_request

    @property
    def registry_blob_get(self):
        """The Registry v2 layer-blob seam. Lazily bound to aws_layer_fetch (SSRF-guarded redirect)."""
        if self._registry_blob_get is None:
            from engine import aws_layer_fetch
            self._registry_blob_get = aws_layer_fetch.registry_blob_get
        return self._registry_blob_get

    @staticmethod
    def _registry_ws(rc) -> str:
        """The workspace a registry connector belongs to; an unbound (legacy) entry counts as
        ws-default — the same rule ``connector_in_scope`` applies to delivery connectors."""
        return rc.workspace_id or DEFAULT_WORKSPACE

    def _registry_connectors_in_scope(self, workspace_id: Optional[str]) -> List:
        """The registry connectors a caller scoped to ``workspace_id`` may see (review R-28).
        Single-tenant (no WorkspaceStore) and the superadmin's all-workspaces view see all."""
        ws = self._scoped_ws(workspace_id)
        return [rc for rc in self._all_registries()[0]
                if ws is None or self._registry_ws(rc) == ws]

    def registry_connector_in_scope(self, connector_id: str, *,
                                    workspace_id: Optional[str] = None,
                                    is_superadmin: bool = False) -> bool:
        """Tenant-isolation gate for a registry connector (the registry twin of
        ``connector_in_scope``). An id no configuration declares is False for EVERY caller,
        so the API answers an unknown and another tenant's connector with the same 404 and a
        tenant cannot probe which registry ids exist. A console registry whose stored
        definition is now refused is still in scope for its own workspace, so it can be
        fixed or removed."""
        rc = self._get_registry_connector(connector_id)
        if rc is not None:
            ws = self._registry_ws(rc)
        else:
            store = self.registry_admin
            row = store.connection(connector_id) if store is not None else None
            if row is None:
                return False
            ws = row["workspace_id"]
        if is_superadmin or workspace_id is None or self.workspaces is None:
            return True
        return ws == workspace_id

    def _registry_last_scan(self, connector_id: str) -> Optional[dict]:
        """The latest scan of a registry: the stored one (v57), else this process's cache."""
        store = self.registry_admin
        got = store.scan(connector_id) if store is not None else None
        if got is None:
            cached = self._registry_scan_cache.get(connector_id)
            if cached:
                from hub.cnapp_registries import scan_status
                got = {**cached, "status": scan_status(cached), "trigger": "manual"}
        return got

    def list_registry_connectors(self, *, workspace_id: Optional[str] = None,
                                 label: Optional[str] = None) -> List[dict]:
        """The caller's workspace's non-AWS registries (SECRET-MASKED): the hub-config ones
        and the ones added in the console, each with its source, description, labels and
        last-scan summary. ``label`` keeps the registries that carry it. Read-only: no
        network, no scan."""
        live, rejected, rows = self._all_registries()
        hub_ids = {rc.connector_id for rc in self.registry_connectors}

        def meta(row: dict, cid: str) -> dict:
            r = rows.get(cid)
            row["source"] = "console" if r is not None else "hub-config"
            row["description"] = r["description"] if r else ""
            row["labels"] = list(r["labels"]) if r else []
            row["jfrog_cloud"] = (r["definition"].get("jfrog_cloud") if r else None)
            if r:
                row["updated_by"], row["updated_at"] = r["updated_by"], r["updated_at"]
            return row

        out = []
        for rc in self._registry_connectors_in_scope(workspace_id):
            row = meta(aws_registry_connectors.mask_connector(rc), rc.connector_id)
            last = self._registry_last_scan(rc.connector_id)
            row["last_scan"] = (
                {"scanned_epoch": last["scanned_epoch"], "status": last["status"],
                 "trigger": last.get("trigger", "manual"), "images": len(last["images"]),
                 "ok": sum(1 for im in last["images"] if im["ok"]),
                 "critical": sum(im["critical"] for im in last["images"]),
                 "high": sum(im["high"] for im in last["images"]),
                 "gaps": len(last.get("gaps", [])),
                 "running": sum(1 for im in self._annotate_running(
                     [dict(i) for i in last["images"]], workspace_id)
                     if (im.get("running") or {}).get("state") == "running"),
                 **capped(last["notes"], 20, "notes")}
                if last else None)
            out.append(row)
        # A connector the configuration rejected (a bad regex, an unknown kind, a host the kind
        # refuses) is listed disabled WITH its error, so the operator learns why it is not
        # scanning instead of watching it vanish. Scoped like a live connector; a malformed
        # workspace binding is shown only to an unscoped view, never widened to a tenant.
        ws = self._scoped_ws(workspace_id)
        listed = {rc.connector_id for rc in live}
        for r in rejected:
            row = aws_registry_connectors.mask_rejection(r)
            if row["connector_id"] in listed:
                continue                              # a twin of a live id is never a second row
            if ws is not None and (not r["binding_ok"]
                                   or (r["workspace_id"] or DEFAULT_WORKSPACE) != ws):
                continue
            listed.add(row["connector_id"])
            row = meta(row, row["connector_id"] if row["connector_id"] not in hub_ids else "")
            if row["source"] == "console":
                row["name"] = (rows[row["connector_id"]]["definition"].get("name")
                               or row["connector_id"])
            row["last_scan"] = None
            out.append(row)
        if label:
            out = [r for r in out if label in r.get("labels", [])]
        return out

    def scan_registry_connector(self, connector_id: str, *, request=None, blob_get=None,
                                trigger: str = "manual") -> dict:
        """Agentlessly pull + side-scan every image an ENABLED connector declares/enumerates,
        reusing the shared SBOM/OSV engine. The only impure registry entrypoint: it binds the real
        egress seams (or injected fakes) + the existing secret_reader + the same vuln bundle the
        native side-scan uses. The result is stored as the registry's latest scan (v57, with
        its status) and returned as source-agnostic image rows. NEVER touches posture/attack-path
        (aws_correlate stays frozen). A disabled/unknown connector returns an empty result
        rather than an error (safe-by-default), and is not stored as a scan."""
        rc = self._get_registry_connector(connector_id)
        if rc is None or not rc.enabled:
            why = "connector disabled"
            if rc is None:
                rej = next((r for r in self._all_registries()[1]
                            if r["connector_id"] == connector_id), None)
                why = (f"connector rejected by its configuration: {rej['error']}" if rej
                       else "unknown connector")
            return {"connector_id": connector_id, "images": [], "notes": [why], "gaps": [],
                    "complete": False, "scanned_epoch": self.clock()}
        bundle = self._vuln_bundle()
        feed = self._osv_feed(bundle)
        notes: List[str] = []
        gaps: List[dict] = []
        enumeration: dict = {}
        index_digests: Dict[str, str] = {}
        results = aws_registry_connectors.scan_connector(
            rc, request=(request or self.registry_request),
            blob_get=(blob_get or self.registry_blob_get),
            secret_reader=self.secret_reader, feed=feed, epss=bundle["epss"],
            kev=bundle["kev"], exploits=bundle["exploits"], notes=notes, gaps=gaps,
            stats=enumeration, index_digests=index_digests)
        images = [aws_registry_connectors.registry_image_view(
                      rc, ref, res, index_digest=index_digests.get(res.node_id))
                  for ref, res in results]
        # ``complete`` is False whenever enumeration fell short (a refused or empty catalog, a
        # failed tag listing, an unreadable credential): an empty ``images`` with a gap is "we
        # could not look", never "there is nothing there".
        now = int(self.clock())
        entry = {"connector_id": connector_id, "images": images, "notes": notes,
                 "gaps": gaps, "complete": not gaps, "enumeration": enumeration,
                 "scanned_epoch": now}
        self._registry_scan_cache[connector_id] = entry
        from hub.cnapp_registries import scan_status
        status = scan_status(entry)
        store = self.registry_admin
        if store is not None:
            status = store.put_scan(connector_id, self._registry_ws(rc), entry,
                                    trigger=trigger, now=now)
        return {**entry, "status": status, "trigger": trigger,
                "images": self._annotate_running([dict(i) for i in images],
                                                 self._registry_ws(rc))}

    def list_registry_connector_images(self, connector_id: Optional[str] = None, *,
                                       workspace_id: Optional[str] = None) -> List[dict]:
        """The image rows of the latest scan of the caller's workspace's registries (stored,
        v57), each saying whether a pod in a scanned cluster runs it (``running``).
        Read-only — returns [] until a scan has run (never blocks on a live pull), and [] for
        a connector id that is unknown or another tenant's."""
        mine = [rc.connector_id for rc in self._registry_connectors_in_scope(workspace_id)]
        cids = [c for c in mine if c == connector_id] if connector_id else mine
        out: List[dict] = []
        for cid in cids:
            last = self._registry_last_scan(cid)
            if last:
                out.extend(dict(im) for im in last["images"])
        return self._annotate_running(out, workspace_id)

    def _running_image_index(self, workspace_id: Optional[str]):
        """(digest -> [where it runs], clusters whose running images are stored, clusters
        scanned without them) over the workspace's scanned Kubernetes clusters."""
        idx: Dict[str, List[dict]] = {}
        read = unread = 0
        for uid, prov, p in self._summed_scope_payloads(workspace_id, None):
            if prov != "kubernetes":
                continue
            ri = (p.get("cluster_inventory") or {}).get("running_images")
            if not isinstance(ri, dict):
                unread += 1
                continue
            read += 1
            for img in ri.get("images") or ():
                idx.setdefault(img.get("digest"), []).append(
                    {"scope_uid": uid, "ref": img.get("ref"), "pods": img.get("pods") or [],
                     "pods_total": img.get("pods_total") or 0})
        return idx, read, unread

    def _annotate_running(self, rows: List[dict], workspace_id: Optional[str]) -> List[dict]:
        """Mark each registry image row ``running`` (and ``deployed``) only on a digest match
        with a pod a cluster scan read; otherwise say what is known and why, never "not
        deployed" from an absence the hub cannot vouch for."""
        if not rows:
            return rows
        idx, read, unread = self._running_image_index(workspace_id)
        for im in rows:
            keys = [d for d in (im.get("digest"), im.get("index_digest"))
                    if isinstance(d, str) and d.startswith("sha256:")]
            hits, seen = [], set()
            for k in keys:
                for h in idx.get(k, ()):
                    if (h["scope_uid"], h["ref"]) not in seen:
                        seen.add((h["scope_uid"], h["ref"]))
                        hits.append(h)
            if hits:
                im["deployed"] = True
                im["running"] = {"state": "running",
                                 "clusters": len({h["scope_uid"] for h in hits}),
                                 "pods": sum(h["pods_total"] for h in hits),
                                 **capped(hits, 20, "where")}
            elif not read:
                im["running"] = {"state": "unknown",
                                 "why": "no cluster scan holds the images its pods run, so "
                                        "whether this image runs is not known"}
            elif "index_digest" not in im:
                im["running"] = {"state": "unknown",
                                 "why": "this image was scanned before its index digest was "
                                        "kept, so a multi-platform image cannot be matched: "
                                        "scan the registry again"}
            else:
                im["running"] = {"state": "not_seen", "clusters_read": read,
                                 "why": (f"no pod in the {read} scanned cluster(s) whose pods "
                                         f"were read runs this digest"
                                         + (f"; {unread} cluster(s) were scanned without the "
                                            f"list of running images" if unread else ""))}
        return rows

    def _scope_registries(self, scope_uid: str) -> list:
        ws = None
        if self.scopes is not None and callable(getattr(self.scopes, "workspace_of_scope", None)):
            ws = self.scopes.workspace_of_scope(scope_uid)
        return self._registry_connectors_in_scope(ws)

    def image_coverage(self, scope_uid: str, inv) -> dict:
        """For every image the cluster's pods run (the stored scan's ``running_images``),
        whether its CVEs were read: by the in-cluster runner (a scanned report from a node
        the cluster vouches for, the rule ``engine/k8s_image_vulns`` draws paths by), by a
        registry scan in the workspace (a scanned image with that digest or manifest-list
        digest), by both, or by neither. An image neither read is unknown, so a path with no
        vulnerable image is never mistaken for one whose images were all read."""
        ri = (inv or {}).get("running_images") if isinstance(inv, dict) else None
        if not isinstance(ri, dict):
            return {"read": False,
                    "why": "this scan holds no list of running images: scan the cluster again"
                    if isinstance(inv, dict) else "scanned before the inventory was stored"}
        try:
            facts = self.k8s_runner_facts(scope_uid)
        except Exception:                                 # noqa: BLE001
            facts = None
        vouched = ({n for n, v in facts.nodes.items() if v.report is not None}
                   if facts is not None and facts.state == "read" else set())
        reg = set()
        for rc in self._scope_registries(scope_uid):
            for im in (self._registry_last_scan(rc.connector_id) or {}).get("images") or ():
                if im.get("ok"):
                    reg |= {d for d in (im.get("digest"), im.get("index_digest"))
                            if isinstance(d, str) and d.startswith("sha256:")}
        counts = {"runner": 0, "registry": 0, "both": 0, "unknown": 0}
        unknown = []
        for img in ri.get("images") or ():
            d = img.get("digest")
            rep = facts.image(d) if facts is not None and facts.state == "read" else None
            by_runner = bool(rep is not None and rep.facts.get("node") in vouched
                             and rep.facts.get("state") == "scanned")
            by_reg = d in reg
            key = ("both" if by_runner and by_reg else "runner" if by_runner
                   else "registry" if by_reg else "unknown")
            counts[key] += 1
            if key == "unknown":
                unknown.append(img.get("ref"))
        listed = len(ri.get("images") or [])
        return {"read": True, "images": listed, "images_total": ri.get("images_total", listed),
                "images_truncated": bool(ri.get("images_truncated")),
                "by_runner": counts["runner"], "by_registry": counts["registry"],
                "by_both": counts["both"], "unknown": counts["unknown"],
                "no_digest": int(ri.get("no_digest") or 0),
                "runner_state": facts.state if facts is not None else "unread",
                **capped(sorted(unknown), 20, "unknown_images")}

    def registry_image_vulns(self, scope_uid: str) -> dict:
        """digest -> {"sources", "vulns"} from the latest scans of the registries in the
        scope's workspace (each image under its platform digest and, when it was resolved
        from a manifest list, that list's digest), for a cluster scan's attack paths
        (engine/k8s_image_vulns). A row scanned before its vulnerabilities were kept adds
        nothing."""
        ws = None
        if self.scopes is not None and callable(getattr(self.scopes, "workspace_of_scope", None)):
            ws = self.scopes.workspace_of_scope(scope_uid)
        out: Dict[str, dict] = {}
        for rc in self._registry_connectors_in_scope(ws):
            last = self._registry_last_scan(rc.connector_id)
            for im in (last or {}).get("images") or ():
                vulns = im.get("top_vulns")
                if not im.get("ok") or not vulns:
                    continue
                for d in (im.get("digest"), im.get("index_digest")):
                    if isinstance(d, str) and d.startswith("sha256:"):
                        e = out.setdefault(d, {"sources": [], "vulns": []})
                        src = f"registry:{rc.connector_id}"
                        if src not in e["sources"]:
                            e["sources"].append(src)
                        known = {v.get("id") for v in e["vulns"]}
                        e["vulns"] += [dict(v) for v in vulns if v.get("id") not in known]
        return out

    # ── running images with known vulnerabilities ────────────────────────────
    def org_running_vulnerable_images(self, *, workspace_id: Optional[str] = None,
                                      top: int = 50) -> dict:
        """Registry images a pod in a scanned cluster runs (``_annotate_running``: a digest
        match) that carry a critical or high CVE, a known-exploited CVE (CISA KEV) or one
        with a public exploit, ranked: known exploited first, then a pod on one of the
        cluster's stored attack paths, then critical, high and pod counts.

        A view over stored data, not a check: it adds no finding to a scan and does not
        change a posture score. An image whose running state is unknown is counted apart,
        never as not running."""
        rows, unknown, scanned = [], 0, 0
        paths = {}
        for uid, prov, p in self._summed_scope_payloads(workspace_id, None):
            if prov == "kubernetes":
                paths[uid] = {n for ap in (p.get("attack_paths") or ())
                              for n in (ap.get("nodes") or ())}
        for rc in self._registry_connectors_in_scope(workspace_id):
            last = self._registry_last_scan(rc.connector_id)
            if not last:
                continue
            scanned += 1
            for im in self._annotate_running([dict(i) for i in last["images"]], workspace_id):
                run = im.get("running") or {}
                if run.get("state") == "unknown":
                    unknown += 1
                if run.get("state") != "running" or not im.get("ok"):
                    continue
                kev, crit, high = (int(im.get("kev") or 0), int(im.get("critical") or 0),
                                   int(im.get("high") or 0))
                expl = int(im.get("exploit_available") or 0)
                if not (kev or crit or high or expl):
                    continue
                on_path = []
                for w in run.get("where") or ():
                    native = w["scope_uid"].split("k8s.cluster.", 1)[-1]
                    for pod in w.get("pods") or ():
                        ns, _, name = pod.partition("/")
                        if f"k8s:{native}:{ns}:Pod:{name}" in paths.get(w["scope_uid"], ()):
                            on_path.append(f"{w['scope_uid']}/{pod}")
                rows.append({"connector_id": rc.connector_id, "registry": rc.name,
                             "repository": im.get("repository"),
                             "tag": (im.get("tags") or [None])[0], "digest": im.get("digest"),
                             "kev": kev, "exploit_available": expl, "critical": crit,
                             "high": high, "pods": run.get("pods", 0),
                             "clusters": run.get("clusters", 0), "where": run.get("where"),
                             "on_attack_path": sorted(on_path),
                             "kev_known": "kev" in im,
                             # what fixes it (item 5): absent on a row scanned before
                             # fixes were kept, which the console says
                             "fixes": im.get("fixes"), "fixes_total": im.get("fixes_total"),
                             "fixes_truncated": im.get("fixes_truncated")})
        rows.sort(key=lambda r: (-r["kev"], -len(r["on_attack_path"]), -r["critical"],
                                 -r["high"], -r["exploit_available"], -r["pods"],
                                 str(r["repository"])))
        return {"computed_at": self.clock(), "registries_scanned": scanned,
                "running_unknown": unknown,
                "why_unknown": ("their running state is unknown: no cluster scan holds the "
                                "images its pods run, or the image was scanned before its "
                                "index digest was kept") if unknown else None,
                **capped(rows, top, "images")}

    # ── registries managed in the console (v57) ──────────────────────────────
    def _registry_store_or_refuse(self):
        from hub.cnapp_registries import RegistryAdminError
        store = self.registry_admin
        if store is None:
            raise RegistryAdminError("this hub has no database, so registries are declared "
                                     "in CNAPP_REGISTRIES only")
        return store

    def _save_registry(self, connector_id: str, body: dict, *, row: Optional[dict],
                       workspace_id: str, actor: str) -> dict:
        """Validate a console request in full BEFORE any credential is written, then store
        the credential (only its reference is kept) and the definition."""
        from hub import cnapp_registries as RA
        definition = RA.definition_from(body, previous=row["definition"] if row else None)
        definition.setdefault("auth", "anonymous")
        definition.setdefault("scan_interval_hours", 24)
        description = RA.check_description(body["description"] if "description" in body
                                           else (row["description"] if row else ""))
        labels = RA.check_labels(body["labels"] if "labels" in body
                                 else (row["labels"] if row else []))
        secret = body.get("secret")
        if secret is not None and not isinstance(secret, str):
            raise RA.RegistryAdminError("secret must be text")
        auth = str(definition.get("auth") or "anonymous").lower()
        old_ref = row["secret_ref"] if row else None
        if auth == "anonymous":
            if secret:
                raise RA.RegistryAdminError("an anonymous registry takes no password or token")
            check_ref = None
        else:
            check_ref = "secretsmanager://pending-check" if secret else old_ref
            if not check_ref:
                raise RA.RegistryAdminError(
                    "a password is required for basic auth (a token for token auth)")
        try:
            aws_registry_connectors.parse_connector(
                {**definition, "connector_id": connector_id, "workspace_id": workspace_id,
                 "secret_ref": check_ref})
        except aws_registry_connectors.RegistryConnectorError as e:
            raise RA.RegistryAdminError(str(e)) from None
        ref = None
        if auth != "anonymous":
            ref = old_ref
            if secret:
                try:
                    ref = cc.store_secret(f"registry-{connector_id}", secret,
                                          secret_writer=self.secret_writer)
                except ValueError as e:
                    raise RA.RegistryAdminError(f"the credential was not stored: {e}") from None
        self.registry_admin.put_connection(
            connector_id, workspace_id, definition, secret_ref=ref, description=description,
            labels=labels, actor=actor, now=int(self.clock()))
        return next(r for r in self.list_registry_connectors()
                    if r["connector_id"] == connector_id)

    def create_registry(self, body: dict, *, workspace_id: Optional[str],
                        actor: str = "") -> dict:
        self._registry_store_or_refuse()
        connector_id = "reg-" + secrets.token_hex(6)
        return self._save_registry(connector_id, body, row=None,
                                   workspace_id=workspace_id or DEFAULT_WORKSPACE, actor=actor)

    def _console_registry_row(self, connector_id: str) -> dict:
        from hub.cnapp_registries import RegistryReadOnly
        row = self._registry_store_or_refuse().connection(connector_id)
        if row is None:
            raise RegistryReadOnly("this registry is declared in the hub's configuration "
                                   "(CNAPP_REGISTRIES): change it there")
        return row

    def update_registry(self, connector_id: str, body: dict, *, actor: str = "") -> dict:
        row = self._console_registry_row(connector_id)
        return self._save_registry(connector_id, body, row=row,
                                   workspace_id=row["workspace_id"], actor=actor)

    def delete_registry(self, connector_id: str) -> dict:
        row = self._console_registry_row(connector_id)
        self.registry_admin.delete_connection(connector_id)
        self._registry_scan_cache.pop(connector_id, None)
        return {"connector_id": connector_id, "deleted": True,
                "credential": ("the reference to the stored credential is removed; the secret "
                               "itself stays in your secret store until you delete it there")
                if row["secret_ref"] else None}

    @staticmethod
    def test_registry_patterns(body) -> dict:
        """Which patterns keep or drop one ``repository[:tag]``. Pure: nothing is read."""
        from hub import aws_registry_kinds as K
        from hub.cnapp_registries import RegistryAdminError
        if not isinstance(body, dict):
            raise RegistryAdminError("the request body must be an object")
        try:
            patterns = K.compile_patterns({k: body.get(k) for k in ("include", "exclude")})
            return K.explain(patterns, body.get("name"))
        except K.KindConfigError as e:
            raise RegistryAdminError(str(e)) from None

    def scan_due_registries(self, *, limit: int = 1, log=None) -> List[dict]:
        """Scan up to ``limit`` enabled registries whose interval has passed since their last
        stored scan (the worker calls it every tick). A registry with interval 0 is scanned
        only when someone asks."""
        from hub.cnapp_registries import is_due
        store = self.registry_admin
        if store is None:
            return []
        last = store.scanned_at()
        now = int(self.clock())
        due = [rc for rc in self._all_registries()[0]
               if rc.enabled and is_due(last.get(rc.connector_id), rc.scan_interval_hours, now)]
        due.sort(key=lambda rc: (last.get(rc.connector_id) or 0, rc.connector_id))
        out = []
        for rc in due[:max(0, limit)]:
            r = self.scan_registry_connector(rc.connector_id, trigger="scheduled")
            out.append({"connector_id": rc.connector_id, "status": r.get("status"),
                        "images": len(r.get("images") or [])})
            if log:
                log("registry %s scanned on schedule: %s, %d image(s)"
                    % (rc.connector_id, r.get("status"), len(r.get("images") or [])))
        return out

    def sbom_diff(self, account_id: str, from_id: Optional[str] = None,
                  to_id: Optional[str] = None, subject: Optional[str] = None) -> Optional[dict]:
        """Diff two SBOM snapshots (A=from/older, B=to/newer). Explicit ids win; else the
        latest two of ``subject`` (or of the account's most-recent subject). Account-scoped:
        a snapshot id from another account never diffs (→ None → 404). Fail-open: < 2
        snapshots → None."""
        if self.state is None:
            return None
        if not (from_id and to_id):
            if not subject:
                recent = self.state.list_sbom_snapshots(account_id, limit=1)
                if not recent:
                    return None
                subject = recent[0]["subject_key"]
            snaps = self.state.list_sbom_snapshots(account_id, subject_key=subject)
            if len(snaps) < 2:
                return None
            to_id = to_id or snaps[0]["snapshot_id"]        # newest-first
            from_id = from_id or snaps[1]["snapshot_id"]
        a = self.state.get_sbom_snapshot(from_id)
        b = self.state.get_sbom_snapshot(to_id)
        if not a or not b or a["account"] != account_id or b["account"] != account_id:
            return None                                     # cross-account / missing → isolate
        d = aws_sbom_diff.diff_snapshots(
            self.state.get_snapshot_components(from_id), self.state.get_snapshot_cves(from_id),
            self.state.get_snapshot_components(to_id), self.state.get_snapshot_cves(to_id),
            account=account_id, subject_key=b.get("subject_key", ""),
            from_snapshot=from_id, to_snapshot=to_id,
            from_epoch=a.get("ingested_epoch", 0), to_epoch=b.get("ingested_epoch", 0))
        return aws_sbom_diff.to_dict(d)

    # ── standalone VEX (OpenVEX / CSAF) — durable, bidirectional suppression ─────
    def _vex_for(self, account_id: str, node_id: str, cve: str) -> Optional[dict]:
        """The governing VEX statement for an owned (node, cve) row. ingested_vulns is keyed
        (account,node,cve) with NO purl dimension, so ONLY a PRODUCT-WIDE ('*') statement
        auto-suppresses — a subcomponent-scoped statement is recorded + shown but never
        over-suppresses an unrelated finding on the same node. Among product-wide statements,
        a suppressing one (not_affected/fixed) wins, so the verdict is order-independent."""
        stmts = [s for s in self.state.list_vex_statements(account_id, node_id, cve)
                 if s.get("purl_identity") == "*"]
        supp = [s for s in stmts if s["status"] in aws_vex.SUPPRESSING]
        return supp[0] if supp else (stmts[0] if stmts else None)

    def _vex_suppresses(self, account_id: str, node_id: str, cve: str) -> bool:
        gov = self._vex_for(account_id, node_id, cve)
        return bool(gov and gov["status"] in aws_vex.SUPPRESSING)

    def _ingest_vex(self, account_id: str, parsed, doc_id: str,
                    target_resource: Optional[str], g, graph_dict, now: int) -> dict:
        """Own a standalone VEX doc: resolve each statement's product to an owned node,
        persist the durable statement, then RE-APPLY suppression to any already-ingested
        (node, cve) rows and re-run reachability. Read-only on the scanned account."""
        state = self._require_state()
        affected = set()
        with state._be.transaction():
            for st in parsed.vex_statements:
                node_id, _kind, _ms = aws_ingest.resolve_owner(
                    g, account_id, target_resource, st.product)
                pid = aws_ingest.purl_identity(st.purl) if st.purl else "*"
                state.upsert_vex_statement({
                    "account": account_id, "node_id": node_id, "cve": st.cve,
                    "purl_identity": pid, "status": st.status, "justification": st.justification,
                    "vex_format": parsed.source_format, "doc_id": doc_id, "last_seen_epoch": now})
                affected.add((node_id, st.cve))
            suppressed = 0
            for node_id, cve in affected:
                supp = self._vex_suppresses(account_id, node_id, cve)
                state.set_ingested_suppressed(account_id, node_id, cve, supp)   # bidirectional
                suppressed += int(supp)
            self._recompute_account_verdicts(account_id, graph_dict)
        return {"doc_id": doc_id, "resolved_node": None, "node_kind": "vex",
                "mapping_status": "resolved", "lane": "vex", "finding_count": len(parsed.vex_statements),
                "vex_applied": len(parsed.vex_statements), "vex_suppressed": suppressed,
                "notes": parsed.notes, "newly_reachable_kev": [], "top": []}

    def list_vex_statements(self, account_id: str) -> List[dict]:
        return [] if self.state is None else self.state.list_vex_statements(account_id)

    def _threat_feed(self) -> dict:
        """The loaded, normalized threat-intel feed (cached). A dict is normalized; a
        path is loaded (optionally Ed25519-verified); None → the curated default pack."""
        if self._threat_intel_base is None:
            src = self._threat_intel_data
            if callable(src):
                src = src()
            if isinstance(src, dict):
                self._threat_intel_base = aws_threatintel.normalize_feed(
                    src, source=aws_threatintel.OPERATOR_FEED)
            else:
                self._threat_intel_base = aws_threatintel.load_feed(
                    src, self._threat_intel_pubkey)
        # What the live sources hold is laid over the pack, and re-laid whenever a refresh
        # changes it (the refresher's digest says when), so a screen never needs a restart
        # to see new intelligence.
        ref = self._threatintel_refresher
        sha = ref.feed_sha() if ref is not None else None
        if self._threat_intel_cache is None or sha != self._threat_intel_live_sha:
            live = ref.feed() if ref is not None else None
            self._threat_intel_cache = aws_threatintel.merge_feeds(
                self._threat_intel_base,
                aws_threatintel.normalize_feed(live) if live else None)
            self._threat_intel_live_sha = sha
        return self._threat_intel_cache

    def threat_intel_status(self) -> dict:
        """Where the threat intelligence comes from and how fresh it is. A hub that did not
        opt into live sources says so (``enabled: false``) and still names the pack it has."""
        from hub import cnapp_threatintel_refresh
        ref = self._threatintel_refresher
        out = ref.status() if ref is not None else cnapp_threatintel_refresh.dormant_status()
        feed = self._threat_feed()
        base = self._threat_intel_base or {}
        return {**out,
                "pack": {"name": (aws_threatintel.OPERATOR_FEED if self._threat_intel_data
                                  else aws_threatintel.CURATED_PACK),
                         "curated_through": base.get("curated_through"),
                         "cves": len(base.get("cve") or {}),
                         "indicators": (len(base.get("domains") or ()) + len(base.get("hashes") or ())
                                        + len(base.get("cidrs") or ()))},
                "total": {"cves": len(feed.get("cve") or {}),
                          "indicators": (len(feed.get("domains") or ()) + len(feed.get("hashes") or ())
                                         + len(feed.get("cidrs") or ()))}}

    def threat_intel_refresh(self, *, triggered_by: str = "") -> dict:
        """Ask the live sources again. RuntimeError when the hub has none configured (the
        API answers 409 with how to configure them)."""
        if self._threatintel_refresher is None:
            raise RuntimeError(
                "live threat intelligence is not enabled on this hub. Set "
                "CNAPP_THREATINTEL_LIVE_FETCH=1 and at least one source "
                "(CNAPP_THREATINTEL_MISP_FEEDS or CNAPP_THREATINTEL_OPENCTI_URL)")
        self._threatintel_refresher.refresh(triggered_by=triggered_by)
        return self.threat_intel_status()

    def list_vulns(self, account_id: str, **filters) -> List[dict]:
        # Reads fail OPEN: no state store yet = nothing ingested (empty), never a 500.
        # Threat-intel is stamped as a read-time overlay (actor/campaign/ransomware +
        # actively_exploited), mirroring the license-verdict overlay — no re-ingest.
        if self.state is None:
            return []
        feed = self._threat_feed()
        return [aws_reachability.stamp_code_to_cloud(aws_threatintel.enrich_vuln(feed, r))
                for r in self.state.list_ingested_vulns(account_id, **filters)]

    def get_vuln(self, account_id: str, cve: str) -> List[dict]:
        if self.state is None:
            return []
        feed = self._threat_feed()
        return [aws_reachability.stamp_code_to_cloud(aws_threatintel.enrich_vuln(feed, r))
                for r in self.state.get_ingested_cve(account_id, cve)]

    def list_ingest_docs(self, account_id: str, limit: int = 200) -> List[dict]:
        return [] if self.state is None else self.state.list_ingest_docs(account_id, limit)

    def refresh_vuln_reachability(self, account_id: str) -> dict:
        """Force a verdict re-run against the latest graph_full (no new doc) — the
        cadence hook after a native scan lands a fresh graph. Returns the deltas."""
        state = self._require_state()
        graph_dict = self.get_graph(account_id)
        with state._be.transaction():
            became, gone = self._recompute_account_verdicts(account_id, graph_dict)
        return {"became_reachable": became, "became_unreachable": gone}

    def org_vulns(self, *, workspace_id: Optional[str] = None, visible=None, **filters) -> List[dict]:
        """Org-wide ranked owned inventory, each row account-tagged."""
        if self.state is None:
            return []
        feed = self._threat_feed()
        out: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            for r in self.state.list_ingested_vulns(a["account_id"], **filters):
                r = aws_reachability.stamp_code_to_cloud(aws_threatintel.enrich_vuln(feed, r))
                r["account"] = a["account_id"]
                out.append(r)
        out.sort(key=lambda r: -(r.get("priority_score") or 0))
        return out

    # ── threat-intel screen (P1 #6) ─────────────────────────────────────────────
    # ── one CVE: what the signature database, the threat feed and the estate hold ──
    #: How many rows each list of one CVE answer carries. The counts beside them are over
    #: all of them, and each list says when it is cut (``capped``).
    CVE_AFFECTED_CAP = 500
    CVE_ADVISORIES_CAP = 10
    CVE_PACKAGES_CAP = 50
    CVE_REFERENCES_CAP = 30
    #: An advisory's long text is cut at this many characters, and flagged.
    CVE_DETAILS_CHARS = 4000
    _CVE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,79}$")

    def _osv_by_cve(self, bundle: dict) -> Dict[str, List[dict]]:
        """{vulnerability id or alias, upper-cased: the OSV records that name it}. Built
        once per signature database (keyed on the records list, like ``_osv_feed``)."""
        records = bundle["records"]
        cache = getattr(self, "_osv_by_cve_cache", None)
        stored = getattr(records, "alias_index", None)
        if callable(stored) and (cache is None or cache[0] is not records):
            # Records held in the on-disk index (engine/cnapp_vulnstore) answer this table
            # themselves: the same records in the same order, read per CVE.
            cache = (records, stored())
            self._osv_by_cve_cache = cache
        if cache is None or cache[0] is not records:
            idx: Dict[str, List[dict]] = {}
            for rec in records:
                if not isinstance(rec, dict):
                    continue
                for key in [rec.get("id")] + list(rec.get("aliases") or []):
                    if isinstance(key, str) and key:
                        idx.setdefault(key.upper(), []).append(rec)
            cache = (records, idx)
            self._osv_by_cve_cache = cache
        return cache[1]

    def cve_detail(self, cve: str, *, workspace_id: Optional[str] = None,
                   visible=None) -> Optional[dict]:
        """Everything held about one CVE: what the signature database says it is (NVD
        description, CVSS, weaknesses, OSV advisories with the packages and fixed
        versions they name, EPSS, KEV), who the threat feed says exploits it, and every
        resource in the caller's accounts that carries it, with its reachability verdict.

        Nothing is written here that one of those three does not hold. ``held`` says
        which signature feeds the hub has at all, so "NVD has no entry for this CVE" can
        be told from "this hub holds no NVD data". None (a 404) when the id is malformed
        or nothing anywhere knows it."""
        cid = str(cve or "").strip().upper()
        if not self._CVE_ID.match(cid):
            return None
        bundle = self._vuln_bundle()
        nvd = (bundle.get("nvd") or {}).get(cid)
        cwe_names = bundle.get("cwe") or {}
        epss = bundle.get("epss") or {}
        recs = self._osv_by_cve(bundle).get(cid, [])
        intel = aws_threatintel.cve_intel(self._threat_feed(), cid)

        affected: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            for r in self.get_vuln(a["account_id"], cid):
                affected.append({
                    "account": a["account_id"], "node_id": r.get("node_id"),
                    "node_kind": r.get("node_kind"), "package": r.get("package"),
                    "installed_version": r.get("installed_version"),
                    "fixed_version": r.get("fixed_version"),
                    "severity": r.get("severity"), "cvss_base": r.get("cvss_base"),
                    "reachable_from_internet": bool(r.get("reachable_from_internet")),
                    "on_attack_path": bool(r.get("on_attack_path")),
                    "reaches_crown": bool(r.get("reaches_crown")),
                    "priority_score": r.get("priority_score"),
                    "priority_band": r.get("priority_band"),
                    "suppressed": bool(r.get("suppressed")),
                    "sources": list(r.get("sources") or []),
                    "last_seen_epoch": r.get("last_seen_epoch")})
        if nvd is None and not recs and intel is None and not affected:
            return None
        affected.sort(key=lambda r: (r["suppressed"], -(r["priority_score"] or 0),
                                     str(r["account"]), str(r["node_id"])))
        live = [r for r in affected if not r["suppressed"]]

        advisories: List[dict] = []
        packages: Dict[tuple, dict] = {}
        references: Dict[str, dict] = {}
        for rec in sorted(recs, key=lambda r: str(r.get("id"))):
            details = rec.get("details") if isinstance(rec.get("details"), str) else ""
            advisories.append({
                "id": rec.get("id"),
                "summary": rec.get("summary") if isinstance(rec.get("summary"), str) else None,
                "details": details[:self.CVE_DETAILS_CHARS] or None,
                "details_truncated": len(details) > self.CVE_DETAILS_CHARS,
                "published": rec.get("published"), "modified": rec.get("modified"),
                "aliases": [a for a in (rec.get("aliases") or []) if isinstance(a, str)],
                "severity": [{"type": s.get("type"), "score": s.get("score")}
                             for s in (rec.get("severity") or []) if isinstance(s, dict)]})
            for aff in rec.get("affected") or []:
                pkg = (aff or {}).get("package") or {}
                name, eco = pkg.get("name"), pkg.get("ecosystem")
                if not name:
                    continue
                row = packages.setdefault((eco, name), {
                    "ecosystem": eco, "name": name, "introduced": [], "fixed": []})
                for rng in aff.get("ranges") or []:
                    for ev in (rng or {}).get("events") or []:
                        for k in ("introduced", "fixed"):
                            v = (ev or {}).get(k)
                            if isinstance(v, str) and v and v not in row[k]:
                                row[k].append(v)
            for ref in rec.get("references") or []:
                url = (ref or {}).get("url")
                if isinstance(url, str) and url and url not in references:
                    references[url] = {"type": ref.get("type"), "url": url}

        row_cvss = [r["cvss_base"] for r in affected if isinstance(r["cvss_base"], (int, float))]
        if nvd is not None and nvd.get("cvss_base") is not None:
            cvss = {"value": nvd["cvss_base"], "source": "NVD"}
        elif row_cvss:
            cvss = {"value": max(row_cvss), "source": "the scan or document that reported it"}
        else:
            cvss = None
        return {
            "cve": cid,
            "name": (intel or {}).get("name") or None,
            "description": (nvd or {}).get("description") or None,
            "cvss": cvss,
            "cwe": [{"id": c, "name": cwe_names.get(c)} for c in (nvd or {}).get("cwe") or []],
            "epss": epss.get(cid),
            "kev": cid in bundle.get("kev", set()),
            "exploit_available": cid in bundle.get("exploits", set()),
            "held": {"nvd": bool(bundle.get("nvd")), "epss": bool(epss),
                     "kev": bool(bundle.get("kev")), "advisories": bool(bundle.get("records"))},
            "threat_intel": intel,
            "summary": {
                "resources": len(live), "suppressed": len(affected) - len(live),
                "accounts": len({r["account"] for r in live}),
                "reachable_from_internet": sum(1 for r in live if r["reachable_from_internet"]),
                "on_attack_path": sum(1 for r in live if r["on_attack_path"]),
                "reaches_crown": sum(1 for r in live if r["reaches_crown"]),
                "with_fix": sum(1 for r in live if r["fixed_version"])},
            **capped(advisories, self.CVE_ADVISORIES_CAP, "advisories"),
            **capped(sorted(packages.values(), key=lambda p: (str(p["ecosystem"]), p["name"])),
                     self.CVE_PACKAGES_CAP, "packages"),
            **capped(list(references.values()), self.CVE_REFERENCES_CAP, "references"),
            **capped(affected, self.CVE_AFFECTED_CAP, "affected"),
        }

    def threat_intel(self, account_id: str) -> Optional[dict]:
        """The adversary-context view for one account: the estate's CVEs that carry
        threat intel (actor/campaign/ransomware/actively-exploited), the IOC matches
        over the stored graph (flagged domains / image digests), and a roll-up of the
        most-named actors and ransomware. Read-only overlay; None (→404) when the
        account has no scan."""
        p = self.results.get_latest(account_id)
        if not p:
            return None
        feed = self._threat_feed()
        rows = self.list_vulns(account_id)
        cves = sorted(
            [r for r in rows if r.get("threat_intel")],
            key=lambda r: (not r.get("ti_actively_exploited"), -(r.get("priority_score") or 0),
                           r.get("cve") or ""))
        ioc = self._ioc_hits(feed, p.get("graph_full") or {})
        summ = aws_threatintel.summarize(feed, rows)
        summ["ioc_matches"] = len(ioc)
        return {"summary": summ, "cves": cves, "ioc_hits": ioc,
                "counts": {"enriched": summ["enriched"],
                           "actively_exploited": summ["actively_exploited"],
                           "ioc_matches": len(ioc)}}

    @staticmethod
    def _ioc_hits(feed: dict, graph_dict: dict) -> List[dict]:
        """Match the feed's IOC domains / hashes against identifiers already in the
        graph (a CloudFront/ELB domain, a Route53 record, an ECRImage digest). No new
        data is collected — this reads node props the scan already stored."""
        hits: List[dict] = []
        for n in (graph_dict.get("nodes") or []):
            nid, kind = n.get("id"), n.get("kind")
            for key in ("domain", "dns", "DomainName", "name", "fqdn"):
                dm = aws_threatintel.match_domain(feed, n.get(key))
                if dm:
                    hits.append({"kind": "domain", "indicator": dm, "node": nid, "node_kind": kind,
                                 "sources": aws_threatintel.ioc_sources(feed, dm)})
                    break
            dg = n.get("digest") or n.get("sha256")
            if dg:
                h = str(dg).split(":")[-1]
                if aws_threatintel.match_hash(feed, h):
                    hits.append({"kind": "hash", "indicator": h, "node": nid, "node_kind": kind,
                                 "sources": aws_threatintel.ioc_sources(feed, h)})
        return hits

    def org_threat_intel(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Fleet adversary-context roll-up across every active account."""
        feed = self._threat_feed()
        cves: List[dict] = []
        ioc: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            r = self.threat_intel(a["account_id"])
            if not r:
                continue
            for c in r["cves"]:
                cves.append({**c, "account": a["account_id"]})
            for h in r["ioc_hits"]:
                ioc.append({**h, "account": a["account_id"]})
        summ = aws_threatintel.summarize(feed, cves)
        summ["ioc_matches"] = len(ioc)
        return {"summary": summ, "cves": cves, "ioc_hits": ioc,
                "counts": {"enriched": summ["enriched"],
                           "actively_exploited": summ["actively_exploited"],
                           "ioc_matches": len(ioc)}}

    # ── CDR-lite: streaming detection ingest (GuardDuty / ASFF / CloudTrail) ─────
    # The runtime-sensor (EDR/CWPP) normalizers register alongside the cloud ones, so a
    # runtime detection flows through the IDENTICAL fold->reachability->incident path.
    _CDR_NORMALIZERS = {"guardduty": aws_cdr.normalize_guardduty,
                        "securityhub": aws_cdr.normalize_asff,
                        "cloudtrail": aws_cdr.normalize_cloudtrail_anomaly,
                        "scc": gcp_cdr.normalize_scc,
                        **aws_edr.NORMALIZERS, **aws_malware.NORMALIZERS,
                        **aws_sensor.NORMALIZERS}

    def ingest_detection(self, account_id: str, *, events, source: str) -> dict:
        """Fold live detection events onto the account's stored ``graph_full`` as
        THREAT_ON annotations and rank each by ACTUAL attack-path reachability. A
        detection ON an internet→crown/admin path or directly on a crown store is
        escalated to an incident. PUSH-only and read-only on the scanned account
        (works off the uploaded events + stored graph). ``source`` picks the
        normalizer. A malformed event is noted, never crashes. Raises ValueError on
        a cross-account detection ARN (→ 400)."""
        state = self._require_state()
        now = self.clock()
        norm = self._CDR_NORMALIZERS.get(source)
        if norm is None:
            from hub import cnapp_audit_feed
            if source in cnapp_audit_feed.ALL_SOURCES:
                raise ValueError(f"{source!r} records are an audit-log feed: post them in "
                                 f"windowed batches to /scopes/<uid>/cloud-audit")
            raise ValueError(f"unknown detection source {source!r}")
        # A detection source belongs to a cloud (cnapp_signals.SOURCES): GuardDuty findings
        # posted to a GCP scope, or Security Command Center findings to an AWS account, would
        # resolve onto nothing and read as unmapped noise rather than as the mistake they are.
        provider = self._scope_provider(account_id)
        owner = cnapp_signals.SOURCES.get(source)
        if owner not in (None, getattr(cnapp_signals, "SHARED", "shared"), provider):
            raise ValueError(f"detection source {source!r} is a {owner} signal, but {account_id} is a "
                             f"{provider} scope")
        raw = events if isinstance(events, list) else [events]
        detections, notes = [], []
        if source == "cloudtrail":
            # The CloudTrail control-plane RULE PACK (ATT&CK-mapped signatures + per-principal
            # bursts). One event can trip several rules, so it is a batch engine, not a
            # per-event normalizer. Internally per-row resilient. The legacy single-event
            # anomaly normalizer stays available (unit-tested) but the rule pack is the depth.
            try:
                detections = aws_cdr_rules.run(raw)
            except Exception as e:                       # whole-batch failure -> note, never crash
                notes.append(f"cloudtrail rule pack failed: {e}")
        else:
            for ev in raw:
                try:
                    d = norm(ev)
                except gcp_cdr.MalformedEnvelope as e:
                    # A Pub/Sub push delivery that does not decode: refuse the batch (400) so
                    # Pub/Sub retries or dead-letters it. A 200 with nothing normalised would
                    # make Pub/Sub acknowledge, and lose, the finding.
                    raise ValueError(f"undecodable {source} push delivery: {e}") from e
                except Exception as e:                   # malformed row -> note, never crash
                    notes.append(f"skipped malformed {source} event: {e}")
                    continue
                if d is not None:
                    detections.append(d)
            if source == "owned-sensor":
                # ALSO run MonitorCloud's OWN runtime rule pack over the raw telemetry: the
                # normalizer only folds events that already carry a vendor verdict, so raw
                # process/file/network events need our behavioral rules to become detections.
                # Dedup by id against the normalizer output.
                try:
                    seen = {d.id for d in detections}
                    for d in aws_runtime_rules.run(raw):
                        if d.id not in seen:
                            detections.append(d)
                            seen.add(d.id)
                except Exception as e:                   # noqa: BLE001 — never fail the batch
                    notes.append(f"runtime rule pack failed: {e}")
        # cross-account ARN -> ValueError -> 400 (one account can't fold onto another's node)
        verdicts, incidents, _ = self._detection_verdicts(account_id, detections)
        closed = []
        if source == "scc":
            closed = sorted({c for c in (gcp_cdr.closed_scc_id(ev) for ev in raw
                                         if isinstance(ev, dict)) if c})
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(account_id, v, now)
            n_closed = sum(1 for c in closed if state.archive_cdr_detection(account_id, c, now))
        if closed:
            notes.append(f"{len(closed)} finding(s) reported INACTIVE or MUTED. "
                         f"{n_closed} stored detection(s) closed")
        return {"accepted": len(raw), "normalized": len(detections),
                "mapped": sum(1 for v in verdicts.values()
                              if v["mapping_status"] == "resolved"),
                "incident_count": len(incidents),
                **capped(incidents, 20, "incidents"),
                **self._reachability_summary(verdicts),
                "notes": notes, "top": state.list_cdr_detections(account_id, limit=10)}

    @staticmethod
    def _reachability_summary(verdicts: Dict[str, dict]) -> dict:
        """How many verdicts the bounded path search could not settle, from an engine
        that says so (``reachability_complete``, gcp_cdr). Absent for an engine that
        does not report it: a count of zero there would be a claim nobody checked."""
        if not any("reachability_complete" in v for v in verdicts.values()):
            return {}
        open_ = sorted(v["id"] for v in verdicts.values()
                       if v.get("reachability_complete") is False)
        return {"reachability": {"complete": not open_, **capped(open_, 20, "unsettled")}}

    def ingest_malware(self, account_id: str, *, source: str, events) -> dict:
        """Ingest a malware-scan finding batch (GuardDuty Malware Protection / ClamAV / YARA) →
        fold as THREAT_ON → reachability-rank → escalate a malware hit on a reachable/crown-bound
        resource to an incident (MAL-xx). PUSH-only + read-only; reuses the shared detection
        verdict path. Raises ValueError (→400) on an unknown malware source / cross-account ARN."""
        if source not in aws_malware.MALWARE_SOURCES:
            raise ValueError(f"unknown malware source {source!r} "
                             f"(known: {sorted(aws_malware.MALWARE_SOURCES)})")
        return self.ingest_detection(account_id, events=events, source=source)

    def ingest_behavior(self, account_id: str, *, cloudtrail=None, flow=None,
                        split_epoch: Optional[int] = None) -> dict:
        """UEBA-lite: baseline the supplied CloudTrail + VPC flow-log window, flag behavioural
        deviations (new region/service/source-IP, off-hours, access-denied enumeration, new
        external peer / fan-out), and fold each as a ``ueba`` detection onto the stored graph —
        reachability-ranked into an incident exactly like a GuardDuty/runtime detection, with
        ATT&CK + timeline + containment for free. PUSH-only + read-only; requires a state store."""
        if self.state is None:
            raise RuntimeError("behavioral analysis requires a state store")
        from engine import aws_ueba
        anomalies = aws_ueba.analyze(cloudtrail or [], flow or [], split_epoch=split_epoch)
        detections = [aws_ueba.normalize(a) for a in anomalies]
        now = self.clock()
        graph_dict = self.get_graph(account_id)
        verdicts, incidents, _ = aws_cdr.compute_detection_verdicts(
            graph_dict, detections, account=account_id)
        state = self.state
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(account_id, v, now)
        return {"analyzed": {"cloudtrail": len(cloudtrail or []), "flow": len(flow or [])},
                "anomalies": len(anomalies),
                "anomaly_types": sorted({a.anomaly_type for a in anomalies}),
                "incident_count": len(incidents),
                **capped(incidents, 20, "incidents")}

    @staticmethod
    def _scope_provider(account_id: str) -> str:
        """The cloud an account or scope id belongs to; anything that is not a scope uid is
        an AWS account (the only kind there was before the plugin contract)."""
        try:
            return cnapp_ref.provider_of_scope(account_id)
        except ValueError:
            return "aws"

    def _detection_verdicts(self, account_id: str, detections):
        """Fold detections onto the stored graph and rank them by reachability, with the
        engine the scope's graph was drawn for: the frozen AWS enumerator for an AWS
        account, the shared engine with the GCP vocabulary (every project admin a
        terminal) for a GCP scope, and with the Azure vocabulary (every subscription
        admin a terminal) for an Azure scope (P7.1; an Azure scope's detections used to
        fall through to the AWS enumerator, which joins by ARN and found nothing)."""
        graph_dict = self.get_graph(account_id)
        provider = self._scope_provider(account_id)
        if provider == "gcp":
            return gcp_cdr.compute_verdicts(graph_dict, detections)
        if provider == "azure":
            return azure_cdr.compute_verdicts(graph_dict, detections)
        return aws_cdr.compute_detection_verdicts(graph_dict, detections, account=account_id)

    def list_detections(self, account_id: str, **filters) -> List[dict]:
        # Reads fail OPEN: no state store yet = nothing streamed (empty), never a 500.
        return [] if self.state is None else self.state.list_cdr_detections(account_id, **filters)

    def list_incidents(self, account_id: str, limit: int = 200) -> List[dict]:
        if self.state is None:
            return []
        # Label each row with its ATT&CK technique(s) (cheap; no timeline/runbook).
        return aws_cdr_incident.attach_attack(
            self.state.list_cdr_detections(account_id, incidents_only=True, limit=limit))

    def org_incidents(self, limit: int = 200, *, workspace_id: Optional[str] = None,
                      visible=None) -> List[dict]:
        """Org-wide ranked incidents, each row account-tagged + ATT&CK-labelled (SOC view).

        Every cloud's (review R-77): the active AWS accounts AND the workspace's non-AWS
        scopes, whose detections are stored under the scope uid. A scope is listed by
        ``ScopeStore.list_scopes``, which decides membership by the nearest bound
        ancestor exactly as ``scope_in_scope`` gates ``/scopes/{uid}/incidents``, so a
        caller never sees another workspace's scope here either. A scope the operator
        excluded, or that is gone, is left out, as an inactive account is."""
        if self.state is None:
            return []
        ws = self._scoped_ws(workspace_id)
        owners = [(a["account_id"], "aws") for a in
                  self._ws_accounts(ws, visible, onboarding_status="active")]
        if self.scopes is not None:
            owners += [(s["scope_uid"], s["provider"]) for s in self._ws_scopes(ws, visible)
                       if s.get("lifecycle") not in ("excluded", "gone")]
        out: List[dict] = []
        for owner, provider in owners:
            for r in self.state.list_cdr_detections(owner, incidents_only=True, limit=limit):
                r["account"] = owner
                r["provider"] = provider
                out.append(r)
        out.sort(key=lambda r: -(r.get("priority_score") or 0))
        return aws_cdr_incident.attach_attack(out[:limit])

    # ── SIEM correlation lane (per-workspace rules -> correlated cases; P2 #4d) ──
    # A correlation rule stitches several detections sharing an entity within a window into
    # one case. Read-time over list_cdr_detections; display-only (surfaces cases, never moves
    # the posture score); never touches the byte-frozen attack-path enumerator.
    def list_correlation_rules(self, *, workspace_id: Optional[str]) -> List[dict]:
        if self.correlation_rules is None:
            return []
        return self.correlation_rules.list(workspace_id)

    def get_correlation_rule(self, workspace_id: Optional[str], rule_id: str) -> Optional[dict]:
        return self.correlation_rules.get(workspace_id, rule_id) if self.correlation_rules else None

    def create_correlation_rule(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        if self.correlation_rules is None:
            raise RuntimeError("the correlation lane is not enabled on this deployment")
        return self.correlation_rules.create(workspace_id, body, created_by=created_by)

    def update_correlation_rule(self, workspace_id: str, rule_id: str, body: dict) -> Optional[dict]:
        if self.correlation_rules is None:
            raise RuntimeError("the correlation lane is not enabled on this deployment")
        return self.correlation_rules.update(workspace_id, rule_id, body)

    def delete_correlation_rule(self, workspace_id: str, rule_id: str) -> bool:
        return bool(self.correlation_rules and self.correlation_rules.delete(workspace_id, rule_id))

    def _enabled_correlation_rules(self, workspace_id: Optional[str]) -> List[dict]:
        if self.correlation_rules is None:
            return []
        try:
            return self.correlation_rules.list(workspace_id, enabled_only=True)
        except Exception:
            return []

    def correlated_cases(self, account_id: str, *, workspace_id: Optional[str] = None) -> dict:
        """Run the workspace's enabled correlation rules over the account's detection store and
        return the correlated cases (hottest first). Read-time + fail-safe per rule."""
        ws = workspace_id
        if ws is None and getattr(self, "workspaces", None) is not None:
            try:
                ws = self.workspaces.workspace_of_account(account_id)
            except Exception:
                ws = None
        rules = self._enabled_correlation_rules(ws)
        dets = self.state.list_cdr_detections(account_id) if self.state is not None else []
        cases: List[dict] = []
        for rule in rules:
            try:
                cases += aws_siem_correlate.evaluate(rule, dets)
            except Exception:
                continue                       # a malformed rule is inert, never fatal
        cases.sort(key=lambda c: (-c.get("sources_count", 0), -c.get("detection_count", 0),
                                  -c.get("last_epoch", 0)))
        return {"account": account_id, "cases": cases,
                "rules_evaluated": len(rules), "case_count": len(cases)}

    def org_correlated_cases(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org roll-up: each active account's correlated cases, account-tagged (SOC view)."""
        rules = self._enabled_correlation_rules(workspace_id)
        if not rules or self.state is None:
            return {"cases": [], "rules_evaluated": len(rules), "case_count": 0}
        cases: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            dets = self.state.list_cdr_detections(a["account_id"])
            for rule in rules:
                try:
                    for c in aws_siem_correlate.evaluate(rule, dets):
                        c["account"] = a["account_id"]
                        cases.append(c)
                except Exception:
                    continue
        cases.sort(key=lambda c: (-c.get("sources_count", 0), -c.get("detection_count", 0),
                                  -c.get("last_epoch", 0)))
        return {"cases": cases, "rules_evaluated": len(rules), "case_count": len(cases)}

    # ── finding workflow (parity plan P0.5): rules, custom statuses, annotations ──
    # Everything below writes ONLY through hub/cnapp_workflow_store (the five v34 tables)
    # and delivers only through cnapp_connectors.dispatch. It never touches the lifecycle
    # store, the waivers, the connector ledgers, the stored scan payload or the finding
    # catalog, so a rule or a custom status cannot close, resolve, suppress, re-score or
    # waive a finding (tests/test_workflow_invariants.py). The preview and the run are the
    # same evaluation (_workflow_plan); the run applies the entries it marks `apply`.
    def _require_workflow(self):
        if self.workflow is None:
            raise ValueError("the finding workflow is not enabled on this deployment")
        return self.workflow

    def _workflow_ws(self, account_id: str) -> Optional[str]:
        """The workspace that OWNS an account's (or another cloud's scope's) workflow: its
        rules act on the account and its annotations are keyed by it. Single-tenant: the
        default workspace. A non-AWS scope no workspace has connected belongs to nobody, and
        then no rule acts on it and nothing can be annotated."""
        if self.workspaces is None:
            return DEFAULT_WORKSPACE
        if (cnapp_ref.is_scope_uid(account_id)
                and cnapp_ref.provider_of_scope(account_id) != "aws"):
            return self.scopes.workspace_of_scope(account_id) if self.scopes is not None else None
        return self.workspaces.workspace_of_account(account_id) or DEFAULT_WORKSPACE

    def _workflow_connectors(self, workspace_id: Optional[str]) -> Dict[str, tuple]:
        """The workspace's OWN connectors, id -> (type, enabled). A rule can name nothing
        else, and the run re-checks the binding before it sends."""
        if self.connectors is None or workspace_id is None:
            return {}
        return {c.connector_id: (c.type, bool(c.enabled))
                for c in self.connectors.list_connectors(workspace_id=self._scoped_ws(workspace_id))}

    def list_workflow_statuses(self, *, workspace_id: Optional[str]) -> List[dict]:
        return self._require_workflow().list_statuses(workspace_id)

    def get_workflow_status(self, workspace_id: Optional[str], status_id: str) -> Optional[dict]:
        return self._require_workflow().get_status(workspace_id, status_id)

    def create_workflow_status(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        return self._require_workflow().create_status(workspace_id, body, created_by=created_by)

    def update_workflow_status(self, workspace_id: str, status_id: str, body: dict) -> Optional[dict]:
        return self._require_workflow().update_status(workspace_id, status_id, body)

    def delete_workflow_status(self, workspace_id: str, status_id: str) -> bool:
        """A status a rule names, or a finding carries, is not deleted: that would rewrite
        triage history and silently disarm the rule."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        if store.get_status(workspace_id, status_id) is None:
            return False
        rules, findings = store.status_in_use(workspace_id, status_id)
        if rules or findings:
            parts = ([f"rule(s) {', '.join(sorted(rules))}"] if rules else []) + (
                [f"{findings} finding(s)"] if findings else [])
            raise W.WorkflowInUse(f"the status is in use by {' and '.join(parts)}. "
                                  f"Change those first")
        return store.delete_status(workspace_id, status_id)

    def list_workflow_rules(self, *, workspace_id: Optional[str]) -> List[dict]:
        return self._require_workflow().list_rules(workspace_id)

    def get_workflow_rule(self, workspace_id: Optional[str], rule_id: str) -> Optional[dict]:
        return self._require_workflow().get_rule(workspace_id, rule_id)

    def _validate_workflow_rule(self, workspace_id: str, body: dict, *,
                                rule_id: Optional[str] = None,
                                trusted_actions: Optional[list] = None) -> dict:
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        conns = {cid: t for cid, (t, _on) in self._workflow_connectors(workspace_id).items()}
        return W.validate_rule(body, statuses=store.status_names(workspace_id),
                               connectors=conns, now_epoch=self.clock(), rule_id=rule_id,
                               trusted_actions=trusted_actions)

    def create_workflow_rule(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        rule = self._validate_workflow_rule(workspace_id, body)
        return self._require_workflow().create_rule(workspace_id, rule, created_by=created_by)

    def update_workflow_rule(self, workspace_id: str, rule_id: str, body: dict) -> Optional[dict]:
        """A partial update. Actions not resent are kept as stored rather than re-validated,
        so disabling a rule whose snooze date has since passed does not fail."""
        store = self._require_workflow()
        cur = store.get_rule(workspace_id, rule_id)
        if cur is None:
            return None
        body = {k: v for k, v in (body or {}).items() if v is not None}
        merged = {**cur, **body}
        rule = self._validate_workflow_rule(
            workspace_id, merged, rule_id=rule_id,
            trusted_actions=None if "actions" in body else cur["actions"])
        return store.update_rule(workspace_id, rule_id, rule)

    def delete_workflow_rule(self, workspace_id: str, rule_id: str) -> bool:
        return self._require_workflow().delete_rule(workspace_id, rule_id)

    def _workflow_entries(self, account_id: str) -> Dict[str, dict]:
        """The account's finding-catalog entries by check id (the catalog is one entry per
        check per account; a duplicate id keeps its first entry). READ ONLY: nothing here
        writes the catalog or the stored payload."""
        out: Dict[str, dict] = {}
        for e in self.get_finding_catalog(account_id):
            cid = str(e.get("check_id") or "")
            if cid and cid not in out:
                out[cid] = e
        return out

    def _workflow_views(self, account_id: str, workspace_id: str,
                        entries: Dict[str, dict]) -> List[dict]:
        """The predicate input per finding: scan facts + the annotation SNAPSHOT + the
        applications it is attributed to (explicit pin or whole-account ownership; the tag
        tier needs resource tags the catalog does not carry, and an AMBIGUOUS resource
        attributes to nobody rather than to a guess)."""
        from engine import aws_ownership
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        payload = self.results.get_latest(account_id) or {}
        onpath = {str(df).split(":")[0] for ap in payload.get("attack_paths", []) or []
                  for df in ap.get("driving_findings", []) or []}
        anns = {a["check_id"]: a for a in store.annotations(workspace_id, account_id)}
        apps = (self.applications.applications(self._scoped_ws(workspace_id))
                if self.applications is not None else [])
        views = []
        for cid, e in entries.items():
            ids, owners = set(), set()
            for res in (list(e.get("affected") or []) or [""]):
                att = aws_ownership.attribute(str(res), None, account_id, apps)
                if att.attributed:
                    ids.add(att.app_id)
                    owner = aws_ownership.owner_of(att.app_id, apps)
                    if owner:
                        owners.add(owner)
            views.append(W.finding_view(
                e, account_id, on_attack_path=bool(e.get("on_attack_path")) or cid in onpath,
                annotation=anns.get(cid), apps=ids, owners=owners))
        return views

    def _workflow_delivered(self, workspace_id: str):
        """Whether a finding was already delivered to a connector, read from the
        connector ledger: by a routing rule, or by a workflow ticket, which claims a
        ledger row of its own (``_claim_ticket_ledger``). One ticket per finding per
        tracker, whichever path files it first."""
        if self.connectors is None:
            return lambda cid, acct, check: False
        snap = self.connectors.ledger_snapshot(list(self._workflow_connectors(workspace_id)))

        def delivered(cid: str, acct: str, check: str) -> bool:
            row = snap.get(cc.dedup_key(cid, f"{acct}|{check}"))
            return bool(row and row.state == "open" and row.status == "sent")
        return delivered

    def _workflow_plan(self, account_id: str, *, draft: Optional[dict] = None):
        """THE evaluation. Returns (workspace_id, planned, entries). The preview returns
        ``planned``; the run applies its ``apply`` entries; nothing else differs."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        if ws is None:
            return None, [], {}
        entries = self._workflow_entries(account_id)
        views = self._workflow_views(account_id, ws, entries)
        rules = [draft] if draft is not None else store.list_rules(ws, enabled_only=True)
        done = store.done_keys(ws, account_id) if draft is None else set()
        planned = W.plan(rules, views, is_done=lambda r, k, a, c: (r, k, a, c) in done,
                         now_epoch=self.clock(), statuses=store.status_names(ws),
                         connectors=self._workflow_connectors(ws),
                         delivered=self._workflow_delivered(ws))
        return ws, planned, entries

    def preview_workflow(self, account_id: str, *, draft: Optional[dict] = None) -> dict:
        """Dry run: what the workspace's enabled rules (or one unsaved ``draft`` rule) WOULD
        do to the account's findings now. Zero writes, zero outbound HTTP. The same
        ``_workflow_plan`` the run uses, so what it shows as ``apply`` is what a run with
        the same state applies."""
        from hub import cnapp_workflow as W
        rule = None
        if draft is not None:
            ws = self._workflow_ws(account_id)
            if ws is None:
                raise W.WorkflowError("the account belongs to no workspace")
            rule = self._validate_workflow_rule(ws, draft, rule_id="draft")
        _ws, planned, entries = self._workflow_plan(account_id, draft=rule)
        return {"account": account_id, "dry_run": True, "draft": rule is not None,
                "findings_evaluated": len(entries), "evaluated_at": self.clock(),
                "counts": W.summarize(planned), "actions": [p.to_dict() for p in planned],
                "note": W.ANNOTATION_NOTE}

    def run_workflow(self, account_id: str, *, scan_id: Optional[str] = None) -> dict:
        """Apply the workspace's enabled rules to the account's latest findings (after each
        scan, and on demand). Idempotent: each (rule, action, finding) acts at most once,
        so re-running the same scan applies nothing."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws, planned, entries = self._workflow_plan(account_id)
        applied: List[dict] = []
        counts = {"applied": 0, "recorded": 0, "sent": 0, "failed": 0, "skipped": 0}
        for p in planned:
            if p.outcome in ("noop", "superseded"):
                if store.record(ws, p, scan_id=scan_id):
                    counts["recorded"] += 1
                continue
            if p.outcome != "apply":
                if p.outcome == "skip":
                    counts["skipped"] += 1
                continue
            if p.action_type in ("ticket", "notify"):
                result = self._workflow_deliver(ws, p, entries.get(p.check_id) or {}, scan_id)
                if result in ("sent", "failed"):
                    counts[result] += 1
                    applied.append({**p.to_dict(), "result": result})
                else:
                    counts["skipped"] += 1
            elif store.apply_annotation_action(ws, p, scan_id=scan_id):
                counts["applied"] += 1
                applied.append({**p.to_dict(), "result": "applied"})
        return {"account": account_id, "dry_run": False, "scan_id": scan_id,
                "findings_evaluated": len(entries), "evaluated_at": self.clock(),
                "counts": counts, "plan_counts": W.summarize(planned), "applied": applied,
                "note": W.ANNOTATION_NOTE}

    def _workflow_deliver(self, workspace_id: str, p, entry: dict,
                          scan_id: Optional[str]) -> str:
        """File a ticket / send a notification through the connector's own delivery entry
        point (cnapp_connectors.dispatch: SSRF guard, transient secret, scrubbed errors).
        The connector must still belong to the rule's workspace and be enabled; the ledger
        row is claimed BEFORE the send, so two runs cannot both send it."""
        import hashlib
        store = self._require_workflow()
        cid = p.effect.get("connector_id")
        c = self.connectors.get_connector(cid) if (self.connectors is not None and cid) else None
        if (c is None or not c.enabled
                or not self.connector_in_scope(cid, workspace_id=self._scoped_ws(workspace_id))):
            return "skipped"
        nid = store.claim_delivery(workspace_id, p, scan_id=scan_id)
        if nid is None:
            return "already"
        finding = cc.to_finding(entry, p.account, bool(entry.get("on_attack_path")))
        # A TICKET is also a row of the connector's own delivery ledger, claimed before the
        # send under the key a connector routing rule uses for the same finding and
        # destination. Without it a routing rule matching later files a second ticket, and
        # ticket status sync and /accounts/{id}/tickets never see this one.
        ledger_id = None
        if p.action_type == "ticket":
            ledger_id, held = self._claim_ticket_ledger(cid, p, finding)
            if ledger_id is None:
                store.mark_delivery_noop(
                    nid, external_ref=(held or {}).get("external_ref"),
                    detail="this finding is already in the connector's delivery ledger "
                           "(status %s). A ticket is not filed twice"
                           % ((held or {}).get("status") or "unknown"))
                return "noop"
        # the full digest: an event id the receiver dedups on, never a truncated list
        evt = "ow_wf_" + hashlib.sha1("|".join(
            (workspace_id, p.rule_id, p.action_key, p.account, p.check_id)).encode()).hexdigest()
        res = cc.dispatch(c, finding, http_post=self.http_post, secret_reader=self.secret_reader,
                          now_epoch=self.clock(), event_id=evt, hub_base=self.hub_base)
        if ledger_id is not None:
            (self.connectors.mark_sent if res.ok else self.connectors.mark_failed)(
                ledger_id, res, self.clock())
        store.mark_delivery(nid, ok=res.ok, detail=(res.error or res.detail or ""),
                            external_ref=res.external_ref)
        return "sent" if res.ok else "failed"

    def _claim_ticket_ledger(self, connector_id: str, p, finding):
        """(row id, None) when this workflow ticket owns the connector-ledger row for its
        finding: a fresh claim, or a take-over of a FAILED row for a retry. (None, row)
        when the ledger already holds the finding otherwise (sent, or pending in another
        delivery), so nothing is sent."""
        ident = f"{p.account}|{p.check_id}"
        dk = cc.dedup_key(connector_id, ident)
        now = int(self.clock())
        fp = cc.fingerprint(finding)
        up = cc.LedgerUpsert(
            action=cc.ConnectorAction(
                connector_id=connector_id, rule_id=None, account=p.account,
                check_id=p.check_id, identity=ident, dedup_key=dk, fingerprint=fp,
                severity=finding.severity, kind="new", finding=finding),
            is_new=True, state="open", kind="new", fingerprint=fp, notify_epoch=now,
            notify_count=1)
        fkey = cc.finding_key(p.check_id, finding.affected[0] if finding.affected else "")
        rid = self.connectors.claim_notification(up, now_epoch=now, finding_key_str=fkey)
        if rid is None:
            rid = self.connectors.take_failed_notification(connector_id, dk)
        if rid is not None:
            return rid, None
        return None, self.connectors.notification(connector_id, dk)

    def _annotation_view(self, a: dict, statuses: Dict[str, str], now: int,
                         present: Optional[set] = None) -> dict:
        """One annotation as the API shows it. The custom status is ``custom_status`` and
        never ``status``: the finding's ``status`` stays its scan-verified FAIL/WARN."""
        from hub import cnapp_workflow as W
        sid = a.get("status_id")
        until = a.get("snoozed_until")
        return {"account": a["account"], "check_id": a["check_id"], "annotation": True,
                "assignee": a.get("assignee"), "assignee_kind": W.assignee_kind(a.get("assignee")),
                "labels": list(a.get("labels") or []),
                "custom_status": ({"id": sid, "name": statuses.get(sid, "(deleted status)")}
                                  if sid else None),
                "snoozed_until": until, "snoozed": W.is_snoozed(a, now_epoch=now),
                "snooze_expired": bool(until) and not W.is_snoozed(a, now_epoch=now),
                "finding_present": None if present is None else a["check_id"] in present,
                "updated_by": a.get("updated_by"), "updated_at": a.get("updated_at")}

    def workflow_annotations(self, account_id: str) -> dict:
        """Every annotation on the account's findings, with the counts that stay honest: a
        snoozed finding is in ``findings`` like any other, and ``snoozed`` only says how
        many a default view hides."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        now = self.clock()
        present = set(self._workflow_entries(account_id))
        statuses = store.status_names(ws) if ws else {}
        rows = [self._annotation_view(a, statuses, now, present)
                for a in (store.annotations(ws, account_id) if ws else [])]
        live = [r for r in rows if r["finding_present"]]
        return {"account": account_id, "evaluated_at": now, "annotations": rows,
                "statuses": store.list_statuses(ws) if ws else [],
                "counts": {"findings": len(present),
                           "snoozed": sum(1 for r in live if r["snoozed"]),
                           "assigned": sum(1 for r in live if r["assignee"]),
                           "with_status": sum(1 for r in live if r["custom_status"]),
                           "labelled": sum(1 for r in live if r["labels"])},
                "note": W.ANNOTATION_NOTE}

    def org_workflow_annotations(self, *, workspace_id: Optional[str] = None,
                                 visible=None) -> dict:
        """The annotations of every active account in the caller's workspace that the
        caller may see (P0.4); the counts are over the same accounts."""
        from hub import cnapp_workflow as W
        out: List[dict] = []
        counts = {"findings": 0, "snoozed": 0, "assigned": 0, "with_status": 0, "labelled": 0}
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            view = self.workflow_annotations(a["account_id"])
            out.extend(view["annotations"])
            for k in counts:
                counts[k] += view["counts"][k]
        return {"evaluated_at": self.clock(), "annotations": out, "counts": counts,
                "statuses": self._require_workflow().list_statuses(workspace_id),
                "note": W.ANNOTATION_NOTE}

    def finding_workflow(self, account_id: str, check_id: str) -> dict:
        """One finding's annotation, its audit trail and what rules did to it."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        now = self.clock()
        statuses = store.status_names(ws) if ws else {}
        a = store.annotation(ws, account_id, check_id) if ws else None
        a = a or {"account": account_id, "check_id": check_id, "assignee": None, "labels": [],
                  "status_id": None, "snoozed_until": None, "updated_by": None,
                  "updated_at": None}
        present = check_id in self._workflow_entries(account_id)
        return {"account": account_id, "check_id": check_id, "finding_present": present,
                "annotation": self._annotation_view(a, statuses, now),
                "events": store.events(ws, account_id, check_id) if ws else [],
                "rule_actions": store.actions(ws, account_id, check_id) if ws else [],
                "statuses": store.list_statuses(ws) if ws else [],
                "note": W.ANNOTATION_NOTE}

    def annotate_finding(self, account_id: str, check_id: str, body: dict, *,
                         actor: str) -> Optional[dict]:
        """A person's change to one finding's assignee / labels / custom status / snooze.
        None when the finding is not in the account's latest catalog (nothing to annotate).
        A status or snooze change carries a reason into the audit trail."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        if ws is None or check_id not in self._workflow_entries(account_id):
            return None
        cur = store.annotation(ws, account_id, check_id) or {}
        changes, reason = W.validate_annotation_change(
            body, statuses=store.status_names(ws), current=cur, now_epoch=self.clock())
        events = store.change_annotation(ws, account_id, check_id, changes,
                                         actor=actor or "unknown", reason=reason)
        out = self.finding_workflow(account_id, check_id)
        out["changed"] = [e["field"] for e in events]
        return out

    def workflow_actions(self, account_id: str) -> List[dict]:
        """The rule ledger for an account: what each rule did, to which finding, when."""
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        return store.actions(ws, account_id) if ws else []

    def incident_detail(self, account_id: str, incident_id: str) -> Optional[dict]:
        """One incident, enriched to detection-and-response parity: ATT&CK technique(s),
        an incident timeline (route in + detection + correlated CloudTrail activity +
        related findings), and an advise-only Contain/Eradicate/Recover runbook. The
        CloudTrail activity uses the same read-only ``_trail_reader`` seam as the
        forensics view (fail-open: no seam/no node ARN → the narrative is still complete
        from path + detection + findings). None (→404) if the detection is not stored."""
        if self.state is None:
            return None
        row = next((r for r in self.state.list_cdr_detections(account_id, limit=100000)
                    if r.get("detection_id") == incident_id or r.get("id") == incident_id), None)
        if row is None:
            return None
        events = None
        node = row.get("node_id")
        if self._trail_reader is not None and str(node or "").startswith("arn:"):
            try:
                events = self._trail_reader(account_id, node, None, None, 200)
            except Exception:
                events = None
        return aws_cdr_incident.enrich_incident(
            row, graph_dict=self.get_graph(account_id),
            catalog=self.get_finding_catalog(account_id), trail_events=events)

    def refresh_detection_escalation(self, account_id: str) -> dict:
        """Re-run detection reachability against the latest ``graph_full`` (after a
        native scan lands a fresh graph) — re-escalates / de-escalates stored
        detections without re-POSTing events. Fail-open on no state / no detections."""
        if self.state is None:
            return {"reevaluated": 0}
        state = self.state
        # A detection its source closed (archived) stays closed: re-ranking it would make
        # a resolved threat an incident again.
        rows = [r for r in state.list_cdr_detections(account_id, limit=100000)
                if not r.get("archived")]
        if not rows:
            return {"reevaluated": 0}
        dets = [aws_cdr.NormalizedDetection(
                    id=r["detection_id"], source=r["source"], type=r.get("type") or "",
                    title=r.get("title") or "", severity=r.get("severity") or 0.0,
                    band=r.get("band") or "Unknown", node_kind=r.get("node_kind"),
                    # restored so unmapped GuardDuty/EC2/IAM detections, and SCC findings (whose
                    # node_key is the resource's CAI name), re-map once the graph grows
                    node_key=r.get("node_key"),
                    resource_arn=(r["node_id"]
                                  if str(r.get("node_id") or "").startswith(
                                      ("arn:", "//", "ow:", "/subscriptions/"))
                                  else None))
                for r in rows]
        # A firewall / proxy detection maps through the scope's address index, which the
        # latest scan rebuilt: an unmapped recent one may map now (_remap_netlog).
        self._remap_netlog(account_id, [d for d in dets if d.source in _NETLOG_SOURCES],
                           {r["detection_id"]: r for r in rows})
        verdicts, incidents, _ = self._detection_verdicts(account_id, dets)
        now = self.clock()
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(account_id, v, now)
        return {"reevaluated": len(verdicts), "incident_count": len(incidents),
                **self._reachability_summary(verdicts)}

    def _detection_finding_entries(self, account_id: str) -> List[dict]:
        """Two synthetic finding_catalog entries from the account's escalated CDR
        incidents — ``THREAT-ING-KEV`` (CRITICAL) / ``THREAT-ING`` (HIGH) — so live
        detections route through the existing on_attack_path connector rules + the
        Findings UI. Check-level (per-detection detail rides ``affected``); the
        ``NIST 800-53`` compliance key is intentionally OUTSIDE COMPLIANCE_MAP, so it
        is exempt from the frozen-universe test (like the vuln-ingest entries)."""
        if self.state is None:
            return []
        incidents = self.state.list_cdr_detections(account_id, incidents_only=True, limit=5000)
        if not incidents:
            return []
        # segment by source class so each is labeled honestly: MALWARE (aws_malware) → MAL-xx
        # "Malware" section, RUNTIME (aws_edr) → EDR-02 "Runtime", the rest → THREAT-ING cloud.
        malware = [r for r in incidents if r.get("source") in aws_malware.MALWARE_SOURCES]
        runtime = [r for r in incidents if r.get("source") in aws_edr.RUNTIME_SOURCES]
        cloud = [r for r in incidents if r.get("source") not in aws_malware.MALWARE_SOURCES
                 and r.get("source") not in aws_edr.RUNTIME_SOURCES]
        crit = [r for r in cloud if (r.get("priority_band") or "").upper() == "CRITICAL"]
        rest = [r for r in cloud if (r.get("priority_band") or "").upper() != "CRITICAL"]
        buckets = (("THREAT-ING-KEV", "CRITICAL", crit,
                    "on a critical attack path from the internet to the most sensitive data"),
                   ("THREAT-ING", "HIGH", rest, "on an attack path or on a store of the most sensitive data"))
        out: List[dict] = []
        if malware:
            # MAL-03 (malware IN a crown/sensitive store — the malware∩DSPM win) > MAL-01
            # (malware on a critical-path workload) > MAL-02 (malware on a reachable workload).
            mal_crown = [r for r in malware if r.get("hits_crown")]
            mal_crit = [r for r in malware if not r.get("hits_crown")
                        and (r.get("priority_band") or "").upper() == "CRITICAL"]
            mal_rest = [r for r in malware if not r.get("hits_crown")
                        and (r.get("priority_band") or "").upper() != "CRITICAL"]
            for check_id, band, rows, blurb in (
                    ("MAL-03", "CRITICAL", mal_crown,
                     "a malicious object detected IN a store of the most sensitive data or of sensitive data"),
                    ("MAL-01", "CRITICAL", mal_crit,
                     "malware on a workload on a critical attack path from the internet to the most "
                     "sensitive data or to admin access"),
                    ("MAL-02", "HIGH", mal_rest, "confirmed malware on a reachable workload")):
                if not rows:
                    continue
                out.append({
                    "check_id": check_id, "section": "Malware", "severity": band, "status": "FAIL",
                    "compliance": {"NIST 800-53": "SI-3"},
                    "remediation_cmd": ("Isolate or quarantine the affected resource. Take a snapshot of it for "
                                        "forensics. Remove the malicious file and rotate any "
                                        "credentials it held. Scan again to confirm."),
                    "risk": (f"{len(rows)} confirmed malware detection(s) {blurb}. An attacker "
                             f"already runs code on an important resource. The detection is placed on "
                             f"the attack-path graph by what an attacker can reach."),
                    "impact": "Confirmed malware on a reachable resource that leads to the most sensitive "
                              "data is an active compromise, not a theoretical misconfiguration.",
                    "steps": [f"Open /accounts/{account_id}/incidents (malware rows, ranked by reachability).",
                              "Isolate the resource and take a snapshot of it for forensics.",
                              "Remove the malware, rotate credentials, and re-scan to confirm."],
                    **capped([f"{r['source']}:{str(r.get('node_id') or '').split('/')[-1]}"
                              for r in rows], 200, "affected"),
                    "count": len(rows), "distinct": len(rows),
                })
        if runtime:
            r_crit = any((r.get("priority_band") or "").upper() == "CRITICAL" for r in runtime)
            out.append({
                "check_id": "EDR-02", "section": "Runtime",
                "severity": "CRITICAL" if r_crit else "HIGH", "status": "FAIL",
                "compliance": {"NIST 800-53": "SI-4"},
                "remediation_cmd": ("Triage the runtime detection on the affected workload, "
                                    "contain or isolate the host, and rotate any credentials it "
                                    "held. Scan again to confirm the attack path is cut."),
                "risk": (f"{len(runtime)} live runtime detection(s) from your endpoint sensor "
                         f"are on a reachable workload that is on an attack path. This is an incident in "
                         f"progress on a host that an attacker can use to move to other resources."),
                "impact": "A runtime alert on an internet-reachable workload that leads to the most sensitive "
                          "data is an active incident. It is matched to the attack-path graph by what an "
                          "attacker can reach.",
                "steps": [f"Open /accounts/{account_id}/incidents (runtime rows, ranked by reachability).",
                          "Contain the affected workload and rotate its credentials.",
                          "Scan again to confirm the attack path is cut."],
                **capped([f"{r['source']}:{str(r.get('node_id') or '').split('/')[-1]}"
                          for r in runtime], 200, "affected"),
                "count": len(runtime), "distinct": len(runtime),
            })
        for check_id, band, rows, blurb in buckets:
            if not rows:
                continue
            out.append({
                "check_id": check_id, "section": "Threats", "severity": band,
                "status": "FAIL", "compliance": {"NIST 800-53": "SI-4"},
                "remediation_cmd": ("Triage the live detection, contain the affected resource, "
                                    "and rotate any credentials it held. Run the scan again to "
                                    "confirm the path is cut."),
                "risk": (f"{len(rows)} live detection(s) {blurb}. This is a sign of an active attacker, "
                         f"placed on the attack-path graph. Triage it now."),
                "impact": "A live detection on a reachable resource that leads to the most sensitive data is "
                          "an incident in progress, not a theoretical misconfiguration.",
                "steps": [f"Open /accounts/{account_id}/incidents (ranked by reachability).",
                          "Contain the affected resource and rotate its credentials.",
                          "Scan again to confirm the attack path is cut."],
                **capped([f"{r['source']}:{str(r.get('node_id') or '').split('/')[-1]}"
                          for r in rows], 200, "affected"),
                "count": len(rows), "distinct": len(rows),
            })
        return out

    # ── EDR / runtime-sensor ingest + coverage ──────────────────────────────────
    _EDR_FRESH_SECONDS = 7 * 24 * 3600     # a sensor not re-reported within 7d is treated as gone

    @staticmethod
    def _sensor_key(s: dict) -> Optional[str]:
        """A stable per-workload identity key for the coverage row (strongest first)."""
        ns, pod = s.get("pod_namespace"), s.get("pod_name")
        return (s.get("instance_id") or s.get("ecs_task_arn") or s.get("resource_arn")
                or (f"{ns}/{pod}" if pod else None) or s.get("hostname") or s.get("sensor_id"))

    def _edr_sensor_records(self, account_id: str) -> List:
        """Fresh sensor inventory as aws_edr.SensorRecord[] (freshness-gated so a fleet that
        stopped reporting ages out of coverage)."""
        if self.state is None:
            return []
        fresh_since = self.clock() - self._EDR_FRESH_SECONDS
        return [aws_edr.SensorRecord(
                    vendor=r.get("vendor", ""), instance_id=r.get("instance_id"),
                    resource_arn=r.get("resource_arn"), ecs_task_arn=r.get("ecs_task_arn"),
                    pod_name=r.get("pod_name"), pod_namespace=r.get("pod_namespace"),
                    hostname=r.get("hostname"), sensor_id=r.get("sensor_id"),
                    status=r.get("status"), last_seen=r.get("reported_last_seen"))
                for r in self.state.list_edr_sensors(account_id, fresh_since_epoch=fresh_since)]

    def ingest_edr(self, account_id: str, *, vendor: str, sensors=None, detections=None) -> dict:
        """Ingest a runtime-sensor push: ``sensors`` (inventory → coverage / runtime_monitored)
        and/or ``detections`` (threats → THREAT_ON → ranked incidents, via the SHARED CDR verdict
        path). PUSH-only + read-only on the scanned account. ``vendor`` must be a known runtime
        source. Raises ValueError (→400) on an unknown vendor or a cross-account detection ARN."""
        state = self._require_state()
        if vendor not in aws_edr.RUNTIME_SOURCES:
            raise ValueError(f"unknown runtime vendor {vendor!r} "
                             f"(known: {sorted(aws_edr.RUNTIME_SOURCES)})")
        now = self.clock()
        upserted = 0
        with state._be.transaction():
            for s in (sensors or []):
                if not isinstance(s, dict):
                    continue
                key = self._sensor_key(s)
                if not key:
                    continue                                # a sensor row with no identity is dropped
                state.upsert_edr_sensor(account_id, str(key), vendor, s, now)
                upserted += 1
        det = (self.ingest_detection(account_id, events=detections, source=vendor)
               if detections else {"accepted": 0, "normalized": 0, "mapped": 0, "incident_count": 0})
        cov = self.edr_coverage(account_id) or {}
        return {"vendor": vendor, "sensors_upserted": upserted,
                "detections": {k: det.get(k) for k in ("accepted", "normalized", "mapped", "incident_count")},
                "coverage": cov.get("overall")}

    # ── owned eBPF runtime sensor (opt-in SKU, v20) ─────────────────────────────
    def owned_sensor_entitled(self, workspace_id: Optional[str]) -> bool:
        """True only when the workspace has the owned-sensor SKU enabled (off by default).
        Fail-closed: no workspace store, or an un-enabled workspace, reads False."""
        return bool(self.workspaces and self.workspaces.owned_sensor_enabled(workspace_id))

    def set_owned_sensor_entitlement(self, workspace_id: str, enabled: bool) -> dict:
        """Admin: turn the owned-sensor SKU on/off for a workspace."""
        if self.workspaces is None:
            raise RuntimeError("workspace store not configured")
        ws = self.workspaces.set_owned_sensor_enabled(workspace_id, enabled, now_epoch=self.clock())
        return {"workspace_id": workspace_id, "owned_sensor_enabled": bool(ws and ws.get("owned_sensor_enabled"))}

    def _ensure_owned_sensor(self, workspace_id: Optional[str]) -> None:
        if not self.owned_sensor_entitled(workspace_id):
            raise PermissionError(
                "the owned eBPF runtime-sensor SKU is not enabled for this workspace. "
                "A workspace admin must enable it (it is opt-in and off by default)")

    def enroll_sensor(self, account_id: str, *, workspace_id: Optional[str], enroll: dict) -> dict:
        """Enroll an owned sensor against an account (SKU-gated). Returns the sensor's
        durable identity; the raw enrollment token is hashed to a fingerprint and never
        stored. Idempotent on sensor_id."""
        self._ensure_owned_sensor(workspace_id)
        state = self._require_state()
        now = self.clock()
        sid = str(enroll.get("sensor_id") or ("sensor-" + secrets.token_hex(8)))
        fields = aws_sensor.enrollment_fields(enroll, workspace_id=workspace_id, epoch=now)
        state.upsert_owned_sensor(account_id, sid, fields, now)
        return {"sensor_id": sid, "account": account_id, "enrolled_epoch": now,
                "platform": fields["platform"], "status": fields["status"],
                "node_key": fields["node_key"], "token_fingerprint": fields["token_fingerprint"]}

    def ingest_owned_sensor(self, account_id: str, *, workspace_id: Optional[str],
                            sensors=None, detections=None) -> dict:
        """Owned-sensor telemetry push (SKU-gated): ``sensors`` (heartbeat/inventory →
        the owned_sensors fleet) and/or ``detections`` (runtime events → THREAT_ON →
        ranked incidents, via the SHARED CDR path, source 'owned-sensor'). PUSH-only,
        read-only on the scanned account."""
        self._ensure_owned_sensor(workspace_id)
        state = self._require_state()
        now = self.clock()
        upserted = 0
        with state._be.transaction():
            for s in (sensors or []):
                if not isinstance(s, dict) or not s.get("sensor_id"):
                    continue
                fields = aws_sensor.enrollment_fields(s, workspace_id=workspace_id, epoch=now)
                state.upsert_owned_sensor(account_id, str(s["sensor_id"]), fields, now)
                upserted += 1
        det = (self.ingest_detection(account_id, events=detections,
                                     source=aws_sensor.OWNED_SENSOR_SOURCE)
               if detections else {"accepted": 0, "normalized": 0, "mapped": 0, "incident_count": 0})
        return {"sensors_upserted": upserted,
                "detections": {k: det.get(k) for k in ("accepted", "normalized", "mapped", "incident_count")}}

    def list_sensors(self, account_id: str) -> dict:
        """Enrolled owned sensors for an account + a health roll-up (read-only; auditor).
        Not SKU-gated on read — an account that never enabled it simply shows an empty
        fleet, which is the honest state."""
        now = self.clock()
        rows = self.state.list_owned_sensors(account_id) if self.state is not None else []
        return {"sensors": aws_sensor.decorate(rows, now_epoch=now),
                "summary": aws_sensor.summarize(rows, now_epoch=now)}

    def org_sensors(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        now = self.clock()
        rows: List[dict] = []
        if self.state is not None:
            for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
                for r in self.state.list_owned_sensors(a["account_id"]):
                    rows.append({**r, "account": a["account_id"]})
        return {"sensors": aws_sensor.decorate(rows, now_epoch=now),
                "summary": aws_sensor.summarize(rows, now_epoch=now)}

    # ── remediation WRITE-MODE (opt-in, dry-run-first, approval-gated, audited; P2 #2) ──
    def remediation_write_entitled(self, workspace_id: Optional[str]) -> bool:
        return bool(self.workspaces and self.workspaces.remediation_write_enabled(workspace_id))

    def set_remediation_write_entitlement(self, workspace_id: str, enabled: bool) -> dict:
        if self.workspaces is None:
            raise RuntimeError("workspace store not configured")
        ws = self.workspaces.set_remediation_write_enabled(workspace_id, enabled, now_epoch=self.clock())
        return {"workspace_id": workspace_id,
                "remediation_write_enabled": bool(ws and ws.get("remediation_write_enabled"))}

    def _ensure_remediation_write(self, workspace_id: Optional[str]) -> None:
        if not self.remediation_write_entitled(workspace_id):
            raise PermissionError(
                "remediation write-mode is not enabled for this workspace. It goes outside the "
                "read-only charter and is opt-in and off by default (a workspace admin enables it)")

    def propose_remediations(self, account_id: str, *, workspace_id: Optional[str] = None) -> Optional[dict]:
        """Dry-run: build the applyable, REVERSIBLE remediation candidates from the account's
        latest finding catalog and record each as 'proposed' in the ledger. Read-only — no
        cloud write. None (→404) when the account has no scan. Proposing is advisory (not
        entitlement-gated); approve/apply are."""
        p = self.results.get_latest(account_id)
        if not p:
            return None
        state = self._require_state()
        now = self.clock()
        cands = aws_remediate_apply.propose(self.get_finding_catalog(account_id))
        created = 0
        for c in cands:
            rid = aws_remediate_apply.remediation_id(account_id, c["check_id"], c["resource"])
            dry = {"would_run": c["cli"], "reversible": c["reversible"],
                   "blast_radius": c["blast_radius"]}
            if state.insert_remediation(account_id, rid, {
                    "workspace_id": workspace_id, "check_id": c["check_id"],
                    "resource": c["resource"], "action_type": c["action_type"],
                    "fix_key": c["fix_key"], "severity": c["severity"],
                    "plan_json": json.dumps(c), "dry_run_json": json.dumps(dry)}, now):
                created += 1
        return {"proposed": created, "total_candidates": len(cands),
                "remediations": state.list_remediations(account_id)}

    def approve_remediation(self, account_id: str, remediation_id: str, *,
                            workspace_id: Optional[str] = None,
                            break_glass: Optional[dict] = None) -> dict:
        """Attributed, justified, time-boxed approval (proposed → approved), audited into
        the ledger. Requires the write-mode entitlement. Modeled on aws_guardrail.BreakGlass."""
        self._ensure_remediation_write(workspace_id)
        state = self._require_state()
        rem = state.get_remediation(account_id, remediation_id)
        if not rem:
            raise KeyError("no such remediation")
        if rem["status"] != "proposed":
            raise ValueError(f"remediation is '{rem['status']}', not 'proposed'")
        bg = self._break_glass_from(break_glass)
        if bg is None:
            raise ValueError("approval requires a sign-off that names the actor, has a "
                             "justification (>=20 chars) and has an end time: {actor, justification, expires_epoch, ticket}")
        now = self.clock()
        # Enforce the time-box, not just record it: an approval whose window is already in the
        # past must be rejected so "time-boxed" is a real control, not a cosmetic field.
        if not bg.valid_at(now):
            raise ValueError("the approval window (expires_epoch) is already in the past. "
                             "Set expires_epoch to a future time")
        audit = {"approved_by": bg.actor, "justification": bg.justification,
                 "expires_epoch": bg.expires_epoch, "ticket": bg.ticket, "approved_epoch": now}
        state.update_remediation(account_id, remediation_id, status="approved",
                                 approver=bg.actor, justification=bg.justification,
                                 approved_epoch=now, result_json=json.dumps({"approval": audit}))
        return state.get_remediation(account_id, remediation_id)

    def apply_remediation(self, account_id: str, remediation_id: str, *,
                          workspace_id: Optional[str] = None) -> dict:
        """Apply an APPROVED remediation via the injected executor (approved → applied|failed).
        Requires the entitlement, an 'approved' status, and a wired executor (else 503 — an
        approved action is HELD, never silently reported as applied). The executor dry-runs
        then writes via the SEPARATE scoped role and returns a revert spec, all audited."""
        self._ensure_remediation_write(workspace_id)
        state = self._require_state()
        rem = state.get_remediation(account_id, remediation_id)
        if not rem:
            raise KeyError("no such remediation")
        if rem["status"] != "approved":
            raise ValueError(f"remediation is '{rem['status']}', not 'approved'")
        now = self.clock()
        # Re-check the approval's time-box at apply: a write must not run after the window
        # the approver signed off on has elapsed — re-approval is required.
        try:
            expires = int(((json.loads(rem.get("result_json") or "{}")).get("approval") or {}).get("expires_epoch") or 0)
        except (TypeError, ValueError):
            expires = 0
        if expires and now >= expires:
            raise ValueError("the approval window has expired. Approve again before applying")
        if self.remediation_executor is None:
            raise RuntimeError("remediation write-mode is entitled and approved, but NO executor "
                               "is configured on this hub. The action is held, not applied")
        spec = aws_remediate_apply.apply_spec(json.loads(rem.get("plan_json") or "{}"))
        spec["account"] = account_id
        try:
            dr = self.remediation_executor(spec, dry_run=True) or {}
            if not dr.get("ok", False):
                state.update_remediation(account_id, remediation_id, status="failed",
                                         applied_epoch=now, result_json=json.dumps({"dry_run": dr}))
                return state.get_remediation(account_id, remediation_id)
            res = self.remediation_executor(spec, dry_run=False) or {}
        except Exception as e:                           # executor blew up -> failed, audited
            state.update_remediation(account_id, remediation_id, status="failed",
                                     applied_epoch=now, result_json=json.dumps({"error": str(e)}))
            return state.get_remediation(account_id, remediation_id)
        ok = bool(res.get("ok"))
        state.update_remediation(
            account_id, remediation_id, status=("applied" if ok else "failed"),
            applied_epoch=now, result_json=json.dumps({"dry_run": dr, "apply": res}),
            revert_json=(json.dumps(res.get("revert")) if ok and res.get("revert") else None))
        return state.get_remediation(account_id, remediation_id)

    def revert_remediation(self, account_id: str, remediation_id: str, *,
                           workspace_id: Optional[str] = None) -> dict:
        """Undo an applied remediation via the executor (applied → reverted), using the
        revert spec captured at apply time."""
        self._ensure_remediation_write(workspace_id)
        state = self._require_state()
        rem = state.get_remediation(account_id, remediation_id)
        if not rem:
            raise KeyError("no such remediation")
        if rem["status"] != "applied":
            raise ValueError(f"remediation is '{rem['status']}', not 'applied'")
        if self.remediation_executor is None:
            raise RuntimeError("no executor is configured to revert")
        now = self.clock()
        res = self.remediation_executor(
            {"revert": json.loads(rem.get("revert_json") or "null"), "account": account_id,
             "fix_key": rem.get("fix_key"), "resource": rem.get("resource")}, dry_run=False) or {}
        state.update_remediation(account_id, remediation_id, status="reverted",
                                 reverted_epoch=now, result_json=json.dumps({"revert_result": res}))
        return state.get_remediation(account_id, remediation_id)

    def list_remediations(self, account_id: str, *, status: Optional[str] = None) -> dict:
        rows = self.state.list_remediations(account_id, status=status) if self.state is not None else []
        return {"remediations": rows, "write_executor_wired": self.remediation_executor is not None}

    # ── closed-loop code-to-cloud remediation (PR against the provisioning repo) ──
    # Bridges the IaC-source matcher (aws_codetocloud) + the applyable-fix gate
    # (aws_remediate_apply) into a per-finding pull-request proposal, and opens the
    # PR through an opt-in seam. Read-only / advisory until a deployment both enables
    # the write entitlement AND wires a VCS opener; the charter is preserved.
    def connect_iac_source(self, account_id: str, *, repo: str, ref: str = "main",
                           files: Optional[dict] = None) -> Optional[dict]:
        """Attach the provisioning repo's IaC to an account so code-remediation can
        locate and patch source. ``files`` maps repo-relative path -> file text. None
        when there is no scan for the account (→404). Stored on the scan payload (one
        row per account); a fresh scan clears it, so the repo is re-connected then —
        a first-slice limitation, not a silent data path."""
        p = self.results.get_latest(account_id)
        if p is None:
            return None
        def _safe_key(k: str) -> bool:
            # SECURITY (C1 defence-in-depth): never store a key that could escape
            # the temp dir when the IaC is later materialised by
            # aws_pr_remediation._index_from_files. Reject absolute, drive-qualified
            # and ``..`` keys; the write site drops them too, but the repo should
            # not carry them in the first place.
            kk = str(k).replace("\\", "/")
            return bool(kk) and not kk.startswith("/") \
                and ".." not in kk.split("/") \
                and not (len(kk) >= 2 and kk[1] == ":")
        files = {str(k): str(v) for k, v in (files or {}).items() if _safe_key(k)}
        p["iac_source"] = {"repo": str(repo or ""), "ref": str(ref or "main"), "files": files}
        self.results.put(account_id, p)
        return {"account": account_id, "repo": repo, "ref": ref or "main",
                "files": sorted(files.keys()), "file_count": len(files)}

    def code_remediations(self, account_id: str) -> Optional[dict]:
        """Per-finding code-to-cloud PR proposals for an account: each applyable FAIL
        finding mapped to its IaC source (file:line + confidence), with a synthesized
        source diff and a ready-to-open pull request — worst first, with counts. None
        when there is no scan (→404). With no repo connected, every applyable finding is
        still listed (deliverable=False, 'connect a repo') so the UI shows what COULD be
        auto-fixed. Read-only; opens nothing."""
        p = self.results.get_latest(account_id)
        if p is None:
            return None
        src = p.get("iac_source") or {}
        if cnapp_ref.is_scope_uid(account_id) and \
                cnapp_ref.provider_of_scope(account_id) != "aws":
            # Another cloud's scope (P1.3): its findings name ARM resource ids or Cloud
            # Asset Inventory names, which cnapp_codetocloud maps to azurerm_* / google_*
            # blocks and ARM resources. Advisory only: no source patch is synthesised for
            # these clouds yet, so a proposal names the file and line, never a guessed diff.
            out = cnapp_codetocloud.plan(
                list(p.get("finding_catalog", [])), src.get("files") or {},
                {"repo": src.get("repo"), "ref": src.get("ref")}, scope=account_id)
            out["vcs_opener_wired"] = self.vcs_pr_opener is not None
            return out
        out = aws_pr_remediation.plan(
            self.get_finding_catalog(account_id), src.get("files") or {},
            {"repo": src.get("repo"), "ref": src.get("ref")}, account=account_id)
        out["vcs_opener_wired"] = self.vcs_pr_opener is not None
        return out

    def open_code_remediation_pr(self, account_id: str, proposal_id: str, *,
                                 workspace_id: Optional[str] = None) -> dict:
        """Open the pull request for one deliverable proposal. OPT-IN + OFF BY DEFAULT:
        requires the remediation-write entitlement (raises PermissionError→403). When no
        VCS opener is wired, returns the would-open PR payload (never a phantom success);
        otherwise delegates to the injected opener. Raises KeyError (→404) for an unknown
        proposal and ValueError (→400) for a non-deliverable one."""
        self._ensure_remediation_write(workspace_id)
        view = self.code_remediations(account_id)
        if view is None:
            raise KeyError("no scan results for account")
        proposal = next((p for p in view["proposals"] if p["proposal_id"] == proposal_id), None)
        if proposal is None:
            raise KeyError(f"no such code-remediation proposal {proposal_id}")
        if not proposal["deliverable"]:
            raise ValueError(f"proposal {proposal_id} is not deliverable: {proposal.get('reason','')}")
        pr = proposal["pr"]
        repo = (proposal.get("provenance") or {}).get("repo") or view.get("repo") or ""
        if self.vcs_pr_opener is None:
            return {"status": "would_open", "opener_wired": False, "repo": repo, "pr": pr,
                    "patch": proposal.get("patch"),
                    "detail": "No VCS opener is configured. This is the exact pull request MonitorCloud "
                              "would open. Configure a scoped VCS client to open it automatically."}
        res = self.vcs_pr_opener(pr, repo=repo, secret_ref=None) or {}
        return {"status": "opened" if res.get("ok") else "failed", "opener_wired": True,
                "repo": repo, "url": res.get("url"), "number": res.get("number"),
                "error": res.get("error"), "pr": pr}

    # ── K8s admission webhook (opt-in in-cluster component, P2 #3) ───────────────
    @property
    def admission_policy(self) -> dict:
        return aws_admission.normalize_policy(getattr(self, "_admission_policy", None))

    def admission_webhook_entitled(self, workspace_id: Optional[str]) -> bool:
        return bool(self.workspaces and self.workspaces.admission_webhook_enabled(workspace_id))

    def set_admission_webhook_entitlement(self, workspace_id: str, enabled: bool) -> dict:
        if self.workspaces is None:
            raise RuntimeError("workspace store not configured")
        ws = self.workspaces.set_admission_webhook_enabled(workspace_id, enabled, now_epoch=self.clock())
        return {"workspace_id": workspace_id,
                "admission_webhook_enabled": bool(ws and ws.get("admission_webhook_enabled"))}

    def _ensure_admission_webhook(self, workspace_id: Optional[str]) -> None:
        if not self.admission_webhook_entitled(workspace_id):
            raise PermissionError(
                "the K8s admission webhook is not enabled for this workspace. It is an opt-in "
                "in-cluster component, off by default (a workspace admin enables it)")

    def review_admission(self, cluster: str, review: dict, *,
                         workspace_id: Optional[str] = None, policy: Optional[dict] = None) -> dict:
        """Decide a K8s AdmissionReview (SKU-gated) and audit a DENY/WARN to the ledger.
        Returns the AdmissionReview RESPONSE the webhook returns to the API server. Pure
        decision (engine) + a durable record; no cluster call.

        ``cluster`` is the label the in-cluster webhook was deployed with (its ``cluster_id``),
        not a registered object: the webhook is independent of the read-only connector, and an
        EKS cluster is no scope at all. So the ledger is NAMESPACED by workspace (review R-29):
        a decision is keyed by (workspace_id, cluster), the workspace is the one the caller was
        authorised in, and a tenant that names another tenant's cluster writes into its own
        namespace only. No workspace, no record: the entitlement check refuses first."""
        self._ensure_admission_webhook(workspace_id)
        pol = aws_admission.normalize_policy(policy) if policy is not None else self.admission_policy
        resp = aws_admission.admission_response(review, pol)
        d = resp.pop("_decision", {})
        decision = "deny" if d.get("denials") else ("warn" if d.get("warnings") else "allow")
        if decision != "allow" and self.state is not None:
            self.state.record_admission_decision({
                "workspace_id": workspace_id, "cluster": cluster, "namespace": d.get("namespace"),
                "kind": d.get("kind"), "name": d.get("name"), "decision": decision,
                "policy_mode": d.get("mode"),
                "reasons": (d.get("denials") or []) + (d.get("warnings") or [])}, self.clock())
        return resp

    def admission_decisions(self, *, cluster: Optional[str] = None,
                            workspace_id: Optional[str] = None) -> dict:
        """Recent DENY/WARN admission decisions + a roll-up, for the console (auditor).
        Scoped to the caller's workspace so one tenant never reads another's clusters.

        A cluster is (workspace_id, cluster): two tenants may both run a "prod". Within one
        workspace the roll-up lists bare names; a view spanning workspaces (the superadmin's,
        with no workspace selected) lists ``<workspace_id>/<cluster>``, so two tenants'
        same-named clusters stay two entries rather than merging into one."""
        ws = self._scoped_ws(workspace_id)
        rows = (self.state.list_admission_decisions(cluster=cluster, workspace_id=ws)
                if self.state is not None else [])
        summ = {"deny": 0, "warn": 0}
        for r in rows:
            if r["decision"] in summ:
                summ[r["decision"]] += 1
        spans = ws is None and len({r.get("workspace_id") for r in rows}) > 1
        clusters = sorted({(f"{r.get('workspace_id')}/{r['cluster']}" if spans else r["cluster"])
                           for r in rows if r.get("cluster")})
        return {"decisions": rows, "summary": {"total": len(rows), **summ},
                "policy": self.admission_policy, "clusters": clusters}

    def _edr_coverage_findings(self, account_id: str) -> List[dict]:
        """A synthetic WARN finding (EDR-01) for the expected-runtime workloads with no sensor
        coverage — DISPLAY-ONLY (never touches the FAIL-only posture score). Only surfaced once
        the customer has actually pushed a sensor feed (else EVERY workload is 'uncovered' — noise,
        not signal). Empty when no scan / no sensors / full coverage."""
        if self.state is None:
            return []
        if not self.state.list_edr_sensors(account_id, limit=1):
            return []                                        # no sensor feed wired -> not a finding
        cov = self.edr_coverage(account_id)
        gaps = (cov or {}).get("gaps") or []
        if not gaps:
            return []
        exposed = sum(1 for g in gaps if g.get("exposure_rank"))
        return [{
            "check_id": "EDR-01", "section": "Runtime", "severity": "MEDIUM", "status": "WARN",
            "compliance": {"NIST 800-53": "SI-4"},
            "remediation_cmd": ("Deploy your runtime/endpoint sensor to the workloads that have no sensor "
                                "(or exclude from the baseline the workloads that have no sensor on purpose)."),
            "risk": (f"{len(gaps)} runtime-hostable workload(s) have no endpoint/runtime sensor "
                     f"reporting ({exposed} of them internet-reachable or leading to the most "
                     f"sensitive data). Your EDR would not see an attacker's actions there."),
            "impact": "An unmonitored workload that is internet-reachable and on a path to the most "
                      "sensitive data is a place that runtime monitoring does not see, on your most "
                      "exposed asset.",
            "steps": ["Open /accounts/" + account_id + "/runtime for the ranked coverage gaps.",
                      "Deploy the sensor first to the exposed workloads that lead to the most sensitive data.",
                      "Push the sensor inventory again to confirm coverage."],
            **capped([g["node_id"] for g in gaps], 500, "affected"),
            "count": len(gaps), "distinct": len(gaps), "account": account_id,
        }]

    def edr_coverage(self, account_id: str) -> Optional[dict]:
        """Runtime sensor-coverage for an account: overall + per-kind monitored/total/pct + the
        UNMONITORED workloads ranked by attack-path exposure. None when there is no scan (→404).
        Read-only; reuses aws_correlate reachability UNCHANGED."""
        gd = self.get_graph(account_id)
        if gd is None:
            return None
        g = aws_graph.SecurityGraph.from_dict(gd)
        return aws_edr.compute_coverage(g, self._edr_sensor_records(account_id), account=account_id)

    def org_edr_coverage(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org-wide runtime coverage roll-up, each account tagged (portfolio view)."""
        mon = tot = 0
        accounts: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            cov = self.edr_coverage(a["account_id"])
            if cov is None:
                continue
            o = cov["overall"]
            mon += o["monitored"]; tot += o["total"]
            accounts.append({"account": a["account_id"], **o, "gap_count": len(cov["gaps"])})
        return {"overall": {"monitored": mon, "total": tot,
                            "pct": round(100.0 * mon / tot, 1) if tot else None},
                "accounts": accounts}

    # ── DSPM: data inventory + classification coverage (read-time over the stored graph) ──
    def data_inventory(self, account_id: str) -> Optional[dict]:
        """The crown-jewel data inventory for an account: each sensitive datastore with its
        normalized data_types / tier / encryption / public / reader-count / attack-path exposure,
        a per-type + per-tier roll-up, and the classification-gap list. None when there is no scan
        (→404). Read-only over the stored graph; reuses aws_correlate reachability UNCHANGED."""
        gd = self.get_graph(account_id)
        if gd is None:
            return None
        g = aws_graph.SecurityGraph.from_dict(gd)
        inv = aws_dspm.compute_inventory(g, account=account_id)
        # Opt-in deep-content DSPM: overlay any stored content classifications (the scoped
        # sampler's byte-level result, pushed inbound). No rows → the tag/Macie inventory is
        # returned unchanged, so the default agentless view is untouched.
        rows = self.state.list_dspm_content(account_id) if self.state is not None else []
        if rows:
            inv = aws_dspm_content.overlay_inventory(inv, rows)
        return inv

    def org_data_inventory(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org-wide sensitive-data roll-up, each account tagged."""
        tot = exposed = unenc = unknown = 0
        by_type: dict = {}
        accounts: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            inv = self.data_inventory(a["account_id"])
            if inv is None:
                continue
            tot += inv["total"]; exposed += inv["exposed"]; unenc += inv["unencrypted"]
            # stores whose record does not state encryption (review 2026-11-22, C-18):
            # counted beside "unencrypted", never inside it and never as encrypted
            unknown += inv.get("encryption_unknown", 0)
            for t, c in inv["by_type"].items():
                by_type[t] = by_type.get(t, 0) + c
            accounts.append({"account": a["account_id"], "total": inv["total"],
                             "exposed": inv["exposed"], "unencrypted": inv["unencrypted"],
                             "encryption_unknown": inv.get("encryption_unknown", 0),
                             "gap_count": len(inv["classification_gaps"])})
        return {"overall": {"total": tot, "exposed": exposed, "unencrypted": unenc,
                            "encryption_unknown": unknown},
                "by_type": by_type, "accounts": accounts}

    # ── CIEM: effective permissions + right-sizing (read-time over the stored graph) ──
    def ciem(self, account_id: str) -> Optional[dict]:
        """Per-principal effective-permissions CIEM for an account: each IAM principal with
        its escalation / crown-data-read / assume signals, an over-privilege score, the
        findings, and a right-sizing recommendation — worst first, with estate counts. None
        when there is no scan (→404). Read-only over the stored graph (the escalation / assume
        / CAN_READ_DATA edges the scanner already ceiling-refined via aws_effperm); reuses
        aws_correlate.crown_nodes UNCHANGED. The graph carries no raw policy statements, so
        records are tagged basis='graph' — the statement-level action set + concrete
        least-privilege policy is produced by aws_ciem.summarize in sample / deep mode."""
        gd = self.get_graph(account_id)
        if gd is None:
            return None
        g = aws_graph.SecurityGraph.from_dict(gd)
        return aws_ciem.summarize_graph(g, account=account_id)

    def org_ciem(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org-wide CIEM roll-up: over-privileged principals across every active account,
        each tagged, worst first, with estate counts (the portfolio least-privilege view)."""
        principals: List[dict] = []
        n_priv = 0
        accounts: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            c = self.ciem(a["account_id"])
            if c is None:
                continue
            for p in c["principals"]:
                principals.append({**p, "account": a["account_id"]})
            n_priv += c["counts"]["privesc"]
            accounts.append({"account": a["account_id"], **c["counts"]})
        principals.sort(key=lambda p: (-p["risk_score"], str(p.get("name") or "")))
        return {
            "principals": principals, "accounts": accounts,
            "counts": {
                "principals": len(principals),
                "privesc": n_priv,
                "over_privileged": sum(1 for p in principals if p["risk_score"] >= 40),
            },
            "basis": "graph",
        }

    # ── DSPM sharing exposure: cross-account + public sensitive-data access ──────
    def data_sharing(self, account_id: str) -> Optional[dict]:
        """How each sensitive datastore's READ access is shared — same-account vs cross-account
        vs public — plus the cross-account data-access flows. None when there is no scan (→404).
        Read-only over the stored graph (CAN_READ_DATA edges + crown props)."""
        gd = self.get_graph(account_id)
        if gd is None:
            return None
        g = aws_graph.SecurityGraph.from_dict(gd)
        return aws_dspm_sharing.sharing_exposure(g, account=account_id)

    def org_data_sharing(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org-wide sensitive-data sharing exposure, each store + flow account-tagged (the SOC
        view of data leaving a trust boundary)."""
        stores: List[dict] = []
        flows: List[dict] = []
        accounts: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            sh = self.data_sharing(a["account_id"])
            if sh is None:
                continue
            for s in sh["stores"]:
                stores.append({**s, "account": a["account_id"]})
            for f in sh["flows"]:
                flows.append({**f, "account": a["account_id"]})
            accounts.append({"account": a["account_id"], **sh["totals"]})
        stores.sort(key=lambda s: (-s["exposure_rank"], s["node_id"]))
        all_foreign = sorted({x for s in stores for x in s["foreign_accounts"]})
        return {
            "stores": stores, "flows": flows, "accounts": accounts,
            "totals": {
                "sensitive_stores": len(stores),
                "shared_public": sum(1 for s in stores if s["shared_public"]),
                "shared_cross_account": sum(1 for s in stores if s["shared_cross_account"]),
                "foreign_accounts": len(all_foreign),
                "foreign_account_ids": all_foreign,
                "cross_account_flows": len(flows),
            },
        }

    # ── DSPM data-MOVEMENT lineage: sensitive data moving between stores/accounts ──
    def data_movement(self, account_id: str) -> Optional[dict]:
        """The data-movement lineage for an account: ``DATA_FLOWS_TO`` edges (S3 replication /
        Firehose / RDS export / DynamoDB streams) with sensitivity + cross-account flags. None
        when there is no scan (→404). Read-only over the stored graph."""
        gd = self.get_graph(account_id)
        if gd is None:
            return None
        g = aws_graph.SecurityGraph.from_dict(gd)
        return aws_dataflow.movement_flows(g)

    def org_data_movement(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org-wide data-movement lineage, each flow account-tagged."""
        flows: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            mv = self.data_movement(a["account_id"])
            if mv is None:
                continue
            for f in mv["flows"]:
                flows.append({**f, "account": a["account_id"]})
        flows.sort(key=lambda f: (not (f["sensitive"] and f["cross_account"]),
                                  not f["sensitive"], not f["cross_account"], f["src"]))
        return {
            "flows": flows,
            "totals": {
                "flows": len(flows),
                "sensitive_flows": sum(1 for f in flows if f["sensitive"]),
                "cross_account_flows": sum(1 for f in flows if f["cross_account"]),
                "sensitive_cross_account": sum(1 for f in flows if f["sensitive"] and f["cross_account"]),
                "by_via": aws_dataflow._count_by(flows, "via"),
            },
        }

    # ── deep-content DSPM (opt-in scoped sampler, P2 #4a) ────────────────────────
    def deep_dspm_entitled(self, workspace_id: Optional[str]) -> bool:
        """True only when the workspace has deep-content DSPM enabled (off by default).
        Fail-closed: no workspace store, or an un-enabled workspace, reads False."""
        return bool(self.workspaces and self.workspaces.deep_dspm_enabled(workspace_id))

    def set_deep_dspm_entitlement(self, workspace_id: str, enabled: bool) -> dict:
        """Admin: turn deep-content DSPM on/off for a workspace."""
        if self.workspaces is None:
            raise RuntimeError("workspace store not configured")
        ws = self.workspaces.set_deep_dspm_enabled(workspace_id, enabled, now_epoch=self.clock())
        return {"workspace_id": workspace_id, "deep_dspm_enabled": bool(ws and ws.get("deep_dspm_enabled"))}

    def _ensure_deep_dspm(self, workspace_id: Optional[str]) -> None:
        if not self.deep_dspm_entitled(workspace_id):
            raise PermissionError(
                "deep-content DSPM is not enabled for this workspace. A scoped sampler reads "
                "object bytes, which goes outside the read-only charter, so it is opt-in and off by "
                "default (a workspace admin must enable it)")

    def ingest_dspm_content(self, account_id: str, *, workspace_id: Optional[str],
                            classifications=None) -> dict:
        """Deep-content DSPM push (SKU-gated): the scoped sampler read object bytes, classified
        them LOCALLY, and pushes per-datastore CLASSIFICATIONS here — never raw content. Each
        item is sanitized (data types filtered to the known vocabulary, examples re-redacted)
        before storage, so the hub can never retain a matched value. PUSH-only, read-only on
        the scanned account; the classifications overlay the tag/Macie inventory."""
        self._ensure_deep_dspm(workspace_id)
        state = self._require_state()
        now = self.clock()
        stored = 0
        with state._be.transaction():
            for item in (classifications or []):
                clean = aws_dspm_content.sanitize_push(item)
                if clean is None:
                    continue
                state.upsert_dspm_content(account_id, clean["resource"],
                                          {"workspace_id": workspace_id, **clean}, now)
                stored += 1
        return {"classified": stored}

    def list_dspm_content(self, account_id: str) -> dict:
        """Stored content classifications for an account (read-only; auditor). Not SKU-gated on
        read — an account that never enabled it simply shows an empty list."""
        rows = self.state.list_dspm_content(account_id) if self.state is not None else []
        return {"content": rows, "count": len(rows)}

    # ── AI-runtime-detection VERDICT lane (opt-in, content-blind; P2 #4b) ────────
    def aidr_entitled(self, workspace_id: Optional[str]) -> bool:
        """True only when the workspace has the AI-detection verdict lane enabled (off by
        default). Fail-closed: no workspace store, or an un-enabled workspace, reads False."""
        return bool(self.workspaces and self.workspaces.aidr_ingest_enabled(workspace_id))

    def set_aidr_entitlement(self, workspace_id: str, enabled: bool) -> dict:
        """Admin: turn the AI-detection verdict lane on/off for a workspace."""
        if self.workspaces is None:
            raise RuntimeError("workspace store not configured")
        ws = self.workspaces.set_aidr_ingest_enabled(workspace_id, enabled, now_epoch=self.clock())
        return {"workspace_id": workspace_id,
                "aidr_ingest_enabled": bool(ws and ws.get("aidr_ingest_enabled"))}

    def _ensure_aidr(self, workspace_id: Optional[str]) -> None:
        if not self.aidr_entitled(workspace_id):
            raise PermissionError(
                "the AI-runtime-detection verdict lane is not enabled for this workspace. It is "
                "opt-in and off by default (a workspace admin must enable it)")

    def ingest_ai_detections(self, account_id: str, *, workspace_id: Optional[str],
                             doc: Optional[dict] = None) -> dict:
        """AI-runtime-detection verdict push (SKU-gated). A sibling runtime detector pushes the
        vendor-neutral ``overwatch.ai-detection/v1`` document; MonitorCloud reads ONLY the verdict
        fields (aws_ingest_aidr, which refuses every content field) and records each verdict to
        the ledger. CONTENT-BLIND — no prompt or matched string is read or stored, and the count
        of content fields the emitter sent is returned so the operator sees they were left alone.
        PUSH-only, read-only on the scanned account."""
        self._ensure_aidr(workspace_id)
        state = self._require_state()
        now = self.clock()
        parsed = aws_ingest_aidr.parse(doc)
        if parsed.get("error"):
            raise ValueError(parsed["error"])
        stored = 0
        with state._be.transaction():
            for det in parsed["detections"]:
                fields = aws_aidr_lane.project(det)
                fields["workspace_id"] = workspace_id
                state.upsert_aidr_decision(account_id, fields, now)
                stored += 1
        # D39: the control's request counts, when it sent any (counts only)
        traffic = state.upsert_aidr_traffic(account_id, parsed.get("traffic") or [], now) \
            if parsed.get("traffic") else 0
        return {"recorded": stored, "malformed": parsed.get("malformed", 0),
                "traffic_windows": traffic,
                "traffic_malformed": parsed.get("traffic_malformed", 0),
                "skipped_content_fields": parsed.get("skipped_content_fields", 0),
                "contents_not_read": aws_ingest_aidr.CONTENTS_NOT_READ}

    def ai_detections(self, account_id: str) -> dict:
        """The AI-runtime-detection verdict stream + roll-up for an account (read-only; auditor).
        Not SKU-gated on read — an account that never enabled it shows an empty stream."""
        rows = self.state.list_aidr_decisions(account_id) if self.state is not None else []
        return {"decisions": rows, "summary": aws_aidr_lane.summarize(rows)}

    def org_ai_detections(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org-wide AI-runtime-detection roll-up, each account tagged (portfolio view)."""
        accounts: List[dict] = []
        tot = reached = blocked = 0
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            rows = self.state.list_aidr_decisions(a["account_id"]) if self.state is not None else []
            if not rows:
                continue
            s = aws_aidr_lane.summarize(rows)
            tot += s["total"]; reached += s["reached_model"]; blocked += s["blocked"]
            accounts.append({"account": a["account_id"], "total": s["total"],
                             "reached_model": s["reached_model"], "blocked": s["blocked"],
                             "block_rate": s["block_rate"]})
        denom = blocked + reached
        return {"overall": {"total": tot, "reached_model": reached, "blocked": blocked,
                            "block_rate": round(100.0 * blocked / denom, 1) if denom else None},
                "accounts": accounts}

    # ── the AI security dashboard (hub/cnapp_ai_dashboard.py) ─────────────────
    def org_ai_posture(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """AI assets across every scanned scope (the AI nodes of each stored graph, and the
        inference servers in-cluster runners reported) and the AI findings of every cloud.
        Read-only: nothing is scanned."""
        from hub import cnapp_ai_dashboard as AI
        estate = self._scanned_estate(workspace_id, visible)
        clusters = []
        for uid, provider in self._ws_scope_uids(workspace_id, visible):
            if provider != "kubernetes" or not uid.startswith("k8s.cluster."):
                continue
            facts = self.k8s_runner_facts(uid)
            clusters.append((uid, facts.state, list(facts.ai.get("servers") or [])))
        return {"computed_at": self.clock(), "scopes_scanned": len(estate),
                "assets": AI.ai_assets(estate, clusters), "findings": AI.ai_findings(estate),
                "inventory": AI.ai_inventory(estate),
                "check_prefixes": {p: list(v) for p, v in AI.AI_CHECK_PREFIXES.items()}}

    def org_ai_runtime(self, *, days: int, workspace_id: Optional[str] = None,
                       visible=None) -> dict:
        """Roll-ups of the AI-runtime verdict ledger over the last ``days`` (7, 30 or 60):
        rules, targets and principals by detections, severity, and a daily trend. The ledger
        holds detections only, so the request count is returned as not recorded."""
        from hub import cnapp_ai_dashboard as AI
        if days not in AI.WINDOWS:
            raise ValueError(f"days must be one of {', '.join(str(d) for d in AI.WINDOWS)}")
        rows: List[dict] = []
        traffic: List[dict] = []
        reporting = 0
        now = int(self.clock())
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            got = self.state.list_aidr_decisions(a["account_id"]) if self.state is not None else []
            reporting += int(bool(got))
            rows += [{**r, "account": a["account_id"]} for r in got]
            if self.state is not None:
                traffic += [{**t, "account": a["account_id"]} for t in
                            self.state.list_aidr_traffic(a["account_id"],
                                                         since=now - int(days) * 86400)]
        out = AI.runtime_rollup(rows, days=days, now=now, traffic=traffic)
        out.update(accounts_reporting=reporting, entitled=self.aidr_entitled(workspace_id),
                   computed_at=self.clock())
        return out

    def _dspm_coverage_findings(self, account_id: str) -> List[dict]:
        """A synthetic WARN finding (DSPM-GAP) for crown-jewel stores whose data TYPE is unknown
        (Macie-scored-but-untyped, or unclassified) — the honest 'enable Macie sensitive-data
        discovery / tag the store' signal in place of a byte-level content scan (which stays gated
        on the deferred EBS filesystem parse). Display-only (never touches the FAIL-only posture
        score). Empty when no scan / no crown stores / every store is typed."""
        inv = self.data_inventory(account_id)
        if inv is None:
            return []
        gaps = inv.get("classification_gaps") or []
        if not gaps:
            return []
        n = len(gaps)
        exposed = sum(1 for g in gaps if g.get("reachable_from_internet") or g.get("public"))
        stores = f"{n} crown-jewel data store{'' if n == 1 else 's'}"
        # The text follows what was read. It said "internet-reachable" and "the exposed stores
        # first" with no exposed store at all.
        if exposed:
            where = (f"{exposed} of them {'is' if exposed == 1 else 'are'} public or reachable "
                     f"from the internet")
            impact = ("A store anyone can reach holds sensitive data of a type nobody has "
                      "recorded, so it is not known whether a breach of it would be a "
                      "regulated one (PII, PCI, PHI). The exposure is known; what it exposes "
                      "is not.")
            first = ("Enable Amazon Macie sensitive-data discovery, or tag the store with its "
                     "data classification, on the public or internet-reachable "
                     f"store{'' if exposed == 1 else 's'} first.")
        else:
            where = ("none of them is public or reachable from the internet"
                     if n > 1 else "it is not public or reachable from the internet")
            impact = ("This is a gap in what is known, not an exposure. Until the data type is "
                      "recorded, a store that holds regulated data (PII, PCI, PHI) cannot be "
                      "told apart from one that does not, so neither can be protected first.")
            first = ("Enable Amazon Macie sensitive-data discovery on "
                     f"{'this store' if n == 1 else 'these stores'}, or tag "
                     f"{'it' if n == 1 else 'each'} with its data classification.")
        return [{
            "check_id": "DSPM-GAP", "section": "Data", "severity": "MEDIUM", "status": "WARN",
            "compliance": {"NIST 800-53": "RA-2"},
            # advice, not a command: the console shows it as text (lib/dataFinding.isCommand)
            "remediation_cmd": ("Enable Amazon Macie sensitive-data discovery on these stores, or "
                                "apply a data-classification tag, so their data type is known. "
                                "The opt-in deep-content sampler can also confirm the data "
                                "classes from the objects themselves."),
            "risk": (f"{stores} {'holds' if n == 1 else 'hold'} sensitive data of a type that is "
                     f"not recorded; {where}. Without the type, what to protect first cannot be "
                     f"decided."),
            "impact": impact,
            "steps": ["Open Data Security in the console: each store's classification, exposure, "
                      "encryption and readers are listed there.",
                      first,
                      "Rescan, and check that each store's data type is now recorded."],
            **capped([g["node_id"] for g in gaps], 500, "affected"),
            "count": len(gaps), "distinct": len(gaps), "account": account_id,
        }]

    # ── multi-tenancy control plane (Phase-4 Slice-1) ───────────────────────────
    def _require_workspaces(self):
        if self.workspaces is None:
            raise RuntimeError("workspace management requires a WorkspaceStore, and none is configured")
        return self.workspaces

    def create_workspace(self, workspace_id: str, *, name: str = "", slug: Optional[str] = None,
                         plan: Optional[str] = None) -> dict:
        return self._require_workspaces().create_workspace(
            workspace_id, name=name, slug=slug, plan=plan, now_epoch=self.clock())

    def list_workspaces(self) -> List[dict]:
        return [] if self.workspaces is None else self.workspaces.list_workspaces()

    def get_workspace(self, workspace_id: str) -> Optional[dict]:
        return None if self.workspaces is None else self.workspaces.get_workspace(workspace_id)

    def update_workspace(self, workspace_id: str, **fields) -> dict:
        return self._require_workspaces().update_workspace(
            workspace_id, now_epoch=self.clock(), **fields)

    def delete_workspace(self, workspace_id: str) -> None:
        self._require_workspaces().delete_workspace(workspace_id)

    def list_members(self, workspace_id: str) -> List[dict]:
        return [] if self.workspaces is None else self.workspaces.list_members(workspace_id)

    def add_member(self, workspace_id: str, principal: str, *,
                   role: str = cnapp_workspace.AUDITOR, added_by: str = "") -> dict:
        return self._require_workspaces().add_member(
            workspace_id, principal, role=role, added_by=added_by, now_epoch=self.clock())

    def remove_member(self, workspace_id: str, principal: str) -> None:
        self._require_workspaces().remove_member(workspace_id, principal)

    def list_platform_admins(self) -> List[str]:
        return [] if self.workspaces is None else self.workspaces.list_platform_admins()

    def add_platform_admin(self, principal: str) -> None:
        self._require_workspaces().add_platform_admin(principal, now_epoch=self.clock())

    def remove_platform_admin(self, principal: str) -> None:
        self._require_workspaces().remove_platform_admin(principal)

    # ── usage metering (billable = accounts under management) ───────────────────
    def _meter(self, metric: str, *, event_key: str, account_id: Optional[str] = None,
               workspace_id: Optional[str] = None, quantity: int = 1,
               meta: Optional[dict] = None) -> None:
        """Record one usage event, fail-open + no-op when no MeteringStore is wired.
        Resolves the billing workspace from the account when not supplied."""
        if self.metering is None:
            return
        ws = workspace_id
        if ws is None and account_id and self.workspaces is not None:
            ws = self.workspaces.workspace_of_account(account_id)
        self.metering.record(ws or DEFAULT_WORKSPACE, metric, event_key=event_key,
                             now_epoch=self.clock(), account_id=account_id,
                             quantity=quantity, meta=meta)

    def meter_scan_completed(self, account_id: str, job_id: str, *, findings: int = 0,
                             resources: int = 0) -> None:
        """Metering hook the worker calls after a 'done' scan (fail-open): the billable
        ``account.active`` gauge (this account was under management this period) plus a
        ``scan.completed`` observability event."""
        if self.metering is None:
            return
        period = aws_state.make_scan_ts(self.clock()).iso[:7]
        self._meter("scan.completed", event_key=job_id, account_id=account_id,
                    meta={"findings": findings, "resources": resources})
        self._meter("account.active", event_key=f"{account_id}:{period}", account_id=account_id)

    def meter_scope_completed(self, scope_uid: str, job_id: str) -> None:
        """Metering hook the worker calls after a 'done' scope scan (fail-open): the
        billable ``scope.active`` gauge — an Azure subscription, a Google Cloud project or a
        cluster was under management this period — in the scope's own workspace, plus a
        ``scope.scan_completed`` observability event.

        The marketplace quantity counts accounts AND scopes. Before P0.8 it counted only
        AWS accounts, so a hub billing through Azure or Google Cloud Marketplace for the
        subscriptions and projects it scanned would have billed none of them. An AWS scope
        is never metered here: AWS accounts are scanned and metered (``account.active``)
        by the AWS path, and counting one twice would bill it twice."""
        if self.metering is None or not cnapp_ref.is_scope_uid(scope_uid) \
                or cnapp_ref.provider_of_scope(scope_uid) == "aws":
            return
        ws = None
        scopes = getattr(self, "scopes", None)
        if scopes is not None:
            ws = scopes.workspace_of_scope(scope_uid)
        # The billing month, YYYY-MM in UTC: the same period MeteringStore.record files
        # the event under, and the one account.active keys carry.
        period = time.strftime("%Y-%m", time.gmtime(int(self.clock())))
        self._meter("scope.scan_completed", event_key=job_id, account_id=scope_uid,
                    workspace_id=ws)
        self._meter("scope.active", event_key=f"{scope_uid}:{period}", account_id=scope_uid,
                    workspace_id=ws)

    def usage_summary(self, workspace_id: str, *, period: Optional[str] = None) -> List[dict]:
        return [] if self.metering is None else self.metering.usage_summary(
            workspace_id, period=period)

    def usage_history(self, workspace_id: str, *, from_period=None, to_period=None) -> List[dict]:
        return [] if self.metering is None else self.metering.usage_history(
            workspace_id, from_period=from_period, to_period=to_period)

    def usage_rollup_all(self, *, period: Optional[str] = None) -> List[dict]:
        return [] if self.metering is None else self.metering.usage_rollup_all(period=period)

    def reconcile_usage(self) -> dict:
        """Re-derive billable events from durable tables (revenue integrity under
        fail-open). No-op when metering/workspaces aren't wired."""
        if self.metering is None:
            return {"reconciled": False}
        from hub import cnapp_metering
        return cnapp_metering.reconcile(self.metering, self.registry, self.workspaces,
                                        now_epoch=self.clock())

    # ── cloud-forensics timeline (read-only CloudTrail, correlated) ─────────────
    def forensics_timeline(self, account_id: str, resource_arn: str, *,
                           start=None, end=None, limit: int = 200) -> dict:
        """Reconstruct the who-did-what-when timeline around ``resource_arn`` from
        read-only CloudTrail management events and correlate it with the account's
        attack-path graph, findings, and live CDR detections. Fail-open: no seam
        wired / seam error → a FORENSIC-00 'unavailable' result (never a phantom
        clean timeline). Read-only of config + management-event lookup only."""
        events = None
        if self._trail_reader is not None:
            try:
                events = self._trail_reader(account_id, resource_arn, start, end, limit)
            except Exception:
                events = None
        return aws_forensics.build_timeline(
            events, resource_arn=resource_arn, graph_dict=self.get_graph(account_id),
            catalog=self.get_finding_catalog(account_id),
            detections=self.list_detections(account_id))

    # ── connector framework (Phase-2 workflow plane) ────────────────────────────
    def _require_connectors(self):
        if self.connectors is None:
            raise RuntimeError("connector store not configured on this service")
        return self.connectors

    def create_connector(self, *, type: str, name: str, config: dict,
                         secret: Optional[str] = None, created_by: str = "",
                         workspace_id: Optional[str] = None,
                         seed_baseline: bool = True) -> dict:
        """Create a connector. The one-time plaintext ``secret`` is handed to the
        injected secret_writer and only the returned ref is persisted; the response
        is masked (secret_configured bool). enabled defaults to 0 (safe by default).
        In a multi-tenant hub the connector is BOUND to the caller's workspace in the
        same transaction (single-tenant / no WorkspaceStore ⇒ unbound, global)."""
        store = self._require_connectors()
        # Validate BEFORE the secret is written: a config that cannot work must not leave
        # an orphaned credential in the secret store (P0.1/P0.2 types are checked in full).
        cc.validate_config(type, config or {})
        if type in cc.INBOUND_TYPES:
            # the workspace the connector is about to be bound to (below): a None here on a
            # multi-tenant hub would read as "unscoped" and admit any account
            self._check_scanner_bindings(
                config or {}, (workspace_id or DEFAULT_WORKSPACE)
                if self.workspaces is not None else None)
        if cc.requires_secret(type) and not secret:
            raise ValueError(f"a {type} connector needs its secret to deliver anything. "
                             "Supply it when you create the connector")
        now = self.clock()
        cid = self.connector_id_gen()
        ref = cc.store_secret(cid, secret, secret_writer=self.secret_writer) if secret else None
        try:
            with store._be.transaction():
                store.upsert_connector(
                    cid, now_epoch=now, type=type, name=name, config=config or {},
                    secret_ref=ref, enabled=False, created_by=created_by,
                    # v59: the name is checked against this workspace's connectors only
                    workspace_id=((workspace_id or DEFAULT_WORKSPACE)
                                  if self.workspaces is not None else None))
                if self.workspaces is not None:
                    self.workspaces.bind_connector(cid, workspace_id or DEFAULT_WORKSPACE, now)
                if seed_baseline:
                    # OW2-AR-002: the baseline rules "shall ship enabled". They are
                    # seeded ENABLED here -- and nothing fires, because the connector
                    # itself defaults to disabled two lines above. Both properties
                    # hold at once: the rules exist and are on, and turning the
                    # connector on is still a deliberate act.
                    for rule in cc.baseline_rules_for(type):
                        store.upsert_rule(
                            cid, now_epoch=now,
                            spec=cc.baseline_rule_spec(rule, created_by="baseline"))
        except Exception as e:
            # A connector's name is unique inside its workspace (schema v59, review
            # 2026-11-22 A-8). It was unique across the hub, so this answer told one
            # tenant that another held the name. A collision is now always with one of
            # the caller's own connectors: a clean 400, never an opaque 500.
            if cc._is_unique_violation(e):
                raise ValueError("connector name already in use")
            raise
        out = cc.ConnectorStore._mask_connector(store.get_connector(cid))
        # What was armed travels back with the object: a rule the operator cannot
        # see is a rule they cannot disable, and two of the five carry a stated gap
        # between what AR-002 asks for and what the connector plane can do.
        out["baseline_rules"] = [
            {"srs": r["srs"], "name": r["name"], "gap": r["gap"] or None}
            for r in (cc.baseline_rules_for(type) if seed_baseline else [])]
        return out

    def list_connectors(self, *, workspace_id: Optional[str] = None) -> List[dict]:
        store = self._require_connectors()
        return [cc.ConnectorStore._mask_connector(c)
                for c in store.list_connectors(workspace_id=self._scoped_ws(workspace_id))]

    def get_connector(self, connector_id: str) -> Optional[dict]:
        c = self._require_connectors().get_connector(connector_id)
        return cc.ConnectorStore._mask_connector(c) if c else None

    def update_connector(self, connector_id: str, *, name: Optional[str] = None,
                        config: Optional[dict] = None) -> dict:
        """Partial update of NON-secret fields only. Never accepts/rotates the secret."""
        store = self._require_connectors()
        existing = store.get_connector(connector_id)
        if not existing:
            raise KeyError(f"connector {connector_id} not found")
        if config is not None:
            cc.validate_config(existing.type, config)
            if existing.type in cc.INBOUND_TYPES:
                self._check_scanner_bindings(config, self._connector_ws(connector_id))
        try:
            # In a transaction, so a refused rename is rolled back and the connection is
            # left clean for the next write.
            with store._be.transaction():
                store.upsert_connector(connector_id, now_epoch=self.clock(), name=name,
                                       config=config)
        except Exception as e:
            # A rename onto a name the same workspace already uses. Before v59 this was
            # an unhandled error, and it fired on another tenant's name too.
            if name is not None and cc._is_unique_violation(e):
                raise ValueError("connector name already in use") from None
            raise
        return cc.ConnectorStore._mask_connector(store.get_connector(connector_id))

    # ── P1.9: inbound code-scanner connectors (SonarQube, Snyk) ─────────────────
    def _connector_ws(self, connector_id: str) -> Optional[str]:
        """The workspace a connector belongs to: None on a single-tenant hub."""
        if self.workspaces is None:
            return None
        return self.workspaces.workspace_of_connector(connector_id) or DEFAULT_WORKSPACE

    def _scanner_binding_refusal(self, account: str, workspace_id: Optional[str]
                                 ) -> Optional[str]:
        """Why findings from a connector of ``workspace_id`` may NOT land on ``account``,
        or None. The same gate an ingest token passes (``account_accepts_ingest``): the
        account must be an onboarded, active account (or a scope) of that workspace."""
        if self.account_accepts_ingest(account, workspace_id=workspace_id):
            return None
        return (f"account {account} is not an active account or scope of this connector's "
                "workspace")

    def _check_scanner_bindings(self, config: dict, workspace_id: Optional[str]) -> None:
        bad = [r for r in (self._scanner_binding_refusal(b.get("account", ""), workspace_id)
                           for b in (config.get("bindings") or []) if isinstance(b, dict))
               if r]
        if bad:
            raise ValueError("; ".join(sorted(set(bad))))

    def set_connector_enabled(self, connector_id: str, enabled: bool) -> dict:
        store = self._require_connectors()
        if not store.get_connector(connector_id):
            raise KeyError(f"connector {connector_id} not found")
        store.set_enabled(connector_id, enabled, self.clock())
        return cc.ConnectorStore._mask_connector(store.get_connector(connector_id))

    def rotate_connector_secret(self, connector_id: str, secret: str) -> dict:
        store = self._require_connectors()
        if not store.get_connector(connector_id):
            raise KeyError(f"connector {connector_id} not found")
        ref = cc.store_secret(connector_id, secret, secret_writer=self.secret_writer)
        store.rotate_secret(connector_id, ref, self.clock())
        return cc.ConnectorStore._mask_connector(store.get_connector(connector_id))

    def delete_connector(self, connector_id: str) -> None:
        """Delete a connector, unless a report schedule still delivers through it: deleting
        it would silently cancel those reports, so the operator repoints or removes them
        first (the API's 409)."""
        users = self.report_schedules.list(connector_id=connector_id)
        if users:
            raise ValueError("connector is used by %d report schedule(s) (%s). Delete them or "
                             "point them at another connector first" % (len(users), ", ".join(
                                 s.name for s in users)))
        self._require_connectors().delete_connector(connector_id)

    # ── Kubernetes audit activity pushed by a forwarder (P0.11 follow-up) ───────
    @property
    def k8s_audit(self):
        """The audit-activity store, on the registry's backend (one database)."""
        if getattr(self, "_k8s_audit", None) is None:
            from hub import cnapp_k8s_audit
            self._k8s_audit = cnapp_k8s_audit.K8sAuditStore(self.registry._be)
        return self._k8s_audit

    @staticmethod
    def _k8s_cluster_uid(scope_uid: str) -> str:
        from engine import cnapp_ref
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        if ref.provider != "kubernetes":
            raise ValueError("audit activity is for Kubernetes cluster scopes only")
        return ref.native_id

    def ingest_k8s_audit(self, scope_uid: str, *, events, start: int, end: int,
                         complete: bool) -> dict:
        """Reduce one pushed batch of audit.k8s.io/v1 events to activity facts and keep
        those, never the events (they can carry Secret data). ``complete`` is the
        forwarder's word that the batch holds every request in [start, end]."""
        from hub import cnapp_k8s_audit
        cluster = self._k8s_cluster_uid(scope_uid)
        activity = cnapp_k8s_audit.reduce_batch(cluster, events, start=start, end=end,
                                                complete=complete)
        out = self.k8s_audit.record(scope_uid, activity, complete=complete,
                                    received_at=self.clock())
        return {"scope_uid": scope_uid, "events": len(events), **out}

    def k8s_audit_activity(self, scope_uid: str):
        """The assembled AuditActivity a scan of this cluster reads (``unread`` when no
        forwarder has pushed anything, which leaves the checks exactly as before)."""
        return self.k8s_audit.activity(scope_uid, self._k8s_cluster_uid(scope_uid))

    def k8s_audit_coverage(self, scope_uid: str) -> dict:
        from engine import cnapp_ref
        if cnapp_ref.provider_of_scope(scope_uid) != "kubernetes":
            return {"scope_uid": scope_uid, "state": "not_applicable",
                    "reason": "an API-server audit feed applies to Kubernetes cluster scopes"}
        a = self.k8s_audit_activity(scope_uid)
        return {"scope_uid": scope_uid, "state": a.state, "start": a.start, "end": a.end,
                "reason": a.reason, "service_accounts_seen": len(a.service_accounts),
                "bindings_seen": len(a.bindings), "source": a.source}

    # ── Azure / Google Cloud audit logs pushed by a forwarder (AccuKnox parity P7.1) ─
    @property
    def audit_feed(self):
        """The declared-window ledger of the cloud audit feeds, on the registry's backend
        (the Kubernetes audit feed's table; hub/cnapp_audit_feed)."""
        if getattr(self, "_audit_feed", None) is None:
            from hub import cnapp_audit_feed
            self._audit_feed = cnapp_audit_feed.CloudAuditStore(self.registry._be)
        return self._audit_feed

    def _azure_root(self, scope_uid: str) -> Tuple[bool, Optional[str], str]:
        """(is the connection's root scope, the root scope uid, the tenant id lowercased).
        Tenant-level records (Entra; Activity Log records with no subscription) belong to
        the root scope alone, the one whose scan reads the directory."""
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        conn = None
        if self.scopes is not None:
            s = self.scopes.get_scope(scope_uid)
            if s:
                conn = self.scopes.get_connection(None, s["connection_id"])
        if conn:
            tenant = str((conn.get("trust_binding") or {}).get("tenant_id") or "").lower()
            root_uid = conn.get("root_scope_uid")
            return root_uid == scope_uid, root_uid, tenant or (
                ref.native_id.lower() if ref.kind == "tenant" else "")
        return ref.kind == "tenant", None, ref.native_id.lower() if ref.kind == "tenant" else ""

    def _azure_audit_scope(self, scope_uid: str, g):
        """What the Azure rule pack places a record against: the scope's subscriptions (its
        own for a subscription scope; those its last scan drew for a tenant or management
        group, None before a scan), whether it is the root, and the tenant."""
        from engine import azure_cdr_rules
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        root, _root_uid, tenant = self._azure_root(scope_uid)
        if ref.kind == "sub":
            subs, exact = frozenset({ref.native_id.lower()}), True
        else:
            prefix = "ow:azure:admin:azure.sub."
            found = {n["id"][len(prefix):].lower() for n in g.nodes("AdminCapability")
                     if n["id"].startswith(prefix)}
            subs, exact = (frozenset(found) if found else None), False
        return azure_cdr_rules.AzureScope(subscriptions=subs, root=root, tenant=tenant,
                                          exact=exact)

    def _gcp_audit_scope(self, scope_uid: str, g):
        """The GCP scope as the rule pack places an entry against it: its kind and native
        id, and the projects (ids and numbers) its last scan drew. An audit log names a
        project by its ID; a graph that predates the project id on its admin nodes can
        place nothing, so it is None ("rescan"), never a guess."""
        from engine import gcp_cdr_rules
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        prefix = "ow:gcp:admin:gcp.project."
        numbers, ids, folders = set(), set(), set()
        for n in g.nodes("AdminCapability"):
            if n["id"].startswith(prefix):
                numbers.add(n["id"][len(prefix):].lower())
                props = n.get("props") or {}
                if props.get("project_id"):
                    ids.add(str(props["project_id"]).lower())
                folders.update(str(f).lower() for f in props.get("folders") or [])
        return gcp_cdr_rules.GcpScope(kind=ref.kind, native=ref.native_id.lower(),
                                      projects=frozenset(numbers | ids) if ids else None,
                                      folders=frozenset(folders))

    def _admins_without_mfa(self, scope_uid: str) -> Optional[frozenset]:
        """The administrators the scope's last scan found with no MFA method registered
        (AZ-ENT-09 FAIL rows, by user object id); None when AZ-ENT-09 was not evaluated,
        so the sign-in rule says it could not judge rather than calling nobody an admin."""
        p = self.results.get_latest(scope_uid) or {}
        rows = [r for r in p.get("results") or [] if r.get("check_id") == "AZ-ENT-09"]
        judged = [r for r in rows if not str(r.get("message") or "").startswith("NOT EVALUATED")
                  or r.get("status") == "WARN"]
        if not judged:
            return None
        return frozenset(str(r.get("resource") or "").lower() for r in rows
                         if r.get("status") == "FAIL" and r.get("resource"))

    def _audit_coverage_view(self, scope_uid: str, source: str) -> dict:
        from hub import cnapp_audit_feed
        segs, total = self.audit_feed.segments(scope_uid, source)
        a = cnapp_audit_feed.assess(source, segs)
        gaps = [{"start": s, "end": e} for s, e in a.pop("gaps")]
        partial = [{"start": s, "end": e} for s, e in a.pop("partial_windows")]
        return {**a, **capped(gaps, 50, "gaps"), **capped(partial, 50, "partial_windows"),
                "batches_total": total, "older_batches_not_assessed": total - len(segs)}

    def ingest_cloud_audit(self, scope_uid: str, *, source: str, events, start: int,
                           end: int, complete: bool) -> dict:
        """Run one pushed batch of Azure Activity Log / Entra / Cloud Audit Logs records
        through its cloud's rule pack, fold the detections onto the scope's graph with
        that cloud's engine, keep the verdict rows and the batch's window, and never the
        records. ``complete`` is the forwarder's word that the batch holds every record
        of [start, end]; the hub records it as complete only when it could also read and
        place every record (a malformed or unplaceable record may have been this scope's).
        Raises ValueError (-> 400) on a source of another cloud, a bad window, an oversized
        batch or a delivery that does not decode; RuntimeError (-> 503) with no state."""
        from engine import azure_cdr_rules, gcp_cdr_rules
        from engine import cnapp_cloud_audit as CA
        from hub import cnapp_audit_feed as F
        provider = self._scope_provider(scope_uid)
        F.check_source(provider, source)
        F.check_window(start, end, self.clock())
        if not isinstance(events, list):
            raise F.CloudAuditError("events must be a list of audit records")
        if len(events) > CA.MAX_EVENTS_PER_BATCH:
            raise F.CloudAuditError(f"a batch holds at most {CA.MAX_EVENTS_PER_BATCH} "
                                    f"records. Split it")
        state = self._require_state()
        g = aws_graph.SecurityGraph.from_dict(self.get_graph(scope_uid) or {})
        window = (int(start), int(end))
        if provider == "azure":
            scope = self._azure_audit_scope(scope_uid, g)
            if source == azure_cdr_rules.SOURCE_ENTRA and not scope.root:
                _root, root_uid, _t = self._azure_root(scope_uid)
                raise F.CloudAuditError(
                    f"Entra logs belong to the tenant: post them to the connection's root "
                    f"scope{' ' + root_uid if root_uid else ''}")
            admins = (self._admins_without_mfa(scope_uid)
                      if source == azure_cdr_rules.SOURCE_ENTRA else None)
            batch = azure_cdr_rules.run(source, events, scope=scope, window=window,
                                        known=azure_cdr.known(g), admins_without_mfa=admins)
        else:
            batch = gcp_cdr_rules.run(events, scope=self._gcp_audit_scope(scope_uid, g),
                                      window=window, known=gcp_cdr_rules.known(g))
        # A re-posted record keeps its detection id; a later copy must not LOWER what an
        # earlier one recorded (the rule P7.4 set for every pushed source).
        self._fold_stored(scope_uid, batch.detections)
        verdicts, incidents, _ = self._detection_verdicts(scope_uid, batch.detections)
        now = self.clock()
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(scope_uid, v, now)
        st = batch.stats
        unread = st.malformed + st.unverified + st.rule_errors
        recorded = bool(complete) and unread == 0
        self.audit_feed.record(scope_uid, source, start=window[0], end=window[1],
                               complete=recorded, received_at=now)
        stats = st.to_dict()
        homes = [{"home": h, "records": n} for h, n in sorted(stats.pop("foreign_homes").items())]
        return {"scope_uid": scope_uid, "source": source,
                "window": {"start": window[0], "end": window[1],
                           "complete_declared": bool(complete), "complete_recorded": recorded,
                           "why_not_complete": (None if recorded or not complete else
                                                f"{unread} record(s) could not be read or "
                                                f"placed against this scope")},
                **stats, **capped(homes, 20, "foreign_homes"),
                "detections": len(batch.detections),
                "mapped": sum(1 for v in verdicts.values() if v["mapping_status"] == "resolved"),
                "incident_count": len(incidents), **capped(incidents, 20, "incidents"),
                **self._reachability_summary(verdicts),
                "coverage": self._audit_coverage_view(scope_uid, source)}

    def cloud_audit_coverage(self, scope_uid: str) -> dict:
        """What the pushed audit feeds have established for a scope, source by source: a
        window no batch covered is a gap, never "no detections"."""
        from hub import cnapp_audit_feed as F
        provider = self._scope_provider(scope_uid)
        sources = F.SOURCES_BY_PROVIDER.get(provider)
        if not sources:
            return {"scope_uid": scope_uid, "provider": provider, "state": "not_applicable",
                    "reason": "cloud audit-log feeds apply to Azure and Google Cloud scopes"}
        feeds = []
        for source in sources:
            if source == "entra":
                root, root_uid, _t = self._azure_root(scope_uid)
                if not root:
                    feeds.append({"source": source, "state": "not_applicable",
                                  "reason": "Entra logs belong to the tenant. They are read "
                                            "on the connection's root scope"
                                            + (f" ({root_uid})" if root_uid else "")})
                    continue
            feeds.append(self._audit_coverage_view(scope_uid, source))
        return {"scope_uid": scope_uid, "provider": provider, "feeds": feeds}
    # ── firewall and proxy logs as detection sources (AccuKnox parity P7.4) ─────
    # A customer-side forwarder pushes FortiGate / PAN-OS / Squid lines; engine/cnapp_netlog
    # keeps the few with a security verdict and drops every line. The detections join the
    # scope's others in cdr_detections and are ranked by the same verdict path; the
    # windows the batches covered go to netlog_coverage (hub/cnapp_netlog_feed).
    @property
    def netlog_feed(self):
        """The feed-coverage ledger, on the registry's backend (one database)."""
        if getattr(self, "_netlog_feed", None) is None:
            from hub import cnapp_netlog_feed
            self._netlog_feed = cnapp_netlog_feed.NetlogFeedStore(self.registry._be)
        return self._netlog_feed

    def _netlog_provider(self, scope_uid: str) -> str:
        """A firewall's logs attach to the cloud scope whose network it protects: one whose
        scan indexes its workloads' addresses. Anything else is refused, never accepted
        into a scope where no address could ever map."""
        provider = self._scope_provider(scope_uid)
        if provider not in cnapp_netlog.PROVIDERS:
            raise ValueError(
                f"firewall and proxy logs attach to the cloud scope whose network the "
                f"device protects (an AWS account, an Azure subscription, a Google Cloud "
                f"project), but {scope_uid} is a {provider} scope")
        return provider

    def _address_index(self, scope_uid: str):
        """(the scope's address index or None, its graph) from its latest scan."""
        payload = self.results.get_latest(scope_uid) or {}
        return (cnapp_netlog.AddressIndex.from_block(payload.get("net_index")),
                payload.get("graph_full"))

    def _map_netlog(self, scope_uid: str, dets) -> Dict[str, int]:
        """Point firewall / proxy detections at their workload's node through THIS scope's
        index and graph, or leave them unmapped; returns why each unmapped one is."""
        if not dets:
            return {}
        index, graph_dict = self._address_index(scope_uid)
        g = aws_graph.SecurityGraph.from_dict(graph_dict or {})
        return cnapp_netlog.resolve_detections(dets, index, lambda nid: g.node(nid) is not None)

    def _remap_netlog(self, scope_uid: str, dets, rows: Dict[str, dict]) -> None:
        """A refresh. A firewall / proxy detection that resolved STAYS on the node it
        resolved to: addresses are reused, and the next scan giving its address to another
        workload must not move an old attack onto that one. An unmapped one is mapped again
        through the latest index while it is recent (``cnapp_netlog.REMAP_SECONDS``), so a
        hit posted before the first scan maps once the scan lands; an older one stays
        unmapped rather than landing on whoever holds the address now."""
        now = self.clock()
        fresh = []
        for d in dets:
            row = rows.get(d.id) or {}
            d.node_kind = None
            if row.get("mapping_status") == "resolved" and row.get("node_id"):
                d.resource_arn = row["node_id"]
            elif now - int(row.get("last_seen_epoch") or 0) <= cnapp_netlog.REMAP_SECONDS:
                fresh.append(d)
            else:
                d.resource_arn = None
        self._map_netlog(scope_uid, fresh)

    def _fold_stored(self, scope_uid: str, dets) -> None:
        """A detection id is one signature on one workload on one day, and the store keeps
        one row for it that each batch overwrites. A later batch of the same day must not
        LOWER what an earlier one recorded: a blocked retry, or one forged low-severity
        copy, would erase the record that the exploit got through. So the row keeps the
        worst severity seen and the "not blocked" mark once set."""
        be = self.state._be
        for d in dets:
            row = be.query_one("SELECT severity, band, title FROM cdr_detections "
                               "WHERE account=? AND detection_id=?", (scope_uid, d.id))
            if row is None:
                continue
            row = dict(row)
            if float(row.get("severity") or 0.0) > float(d.severity):
                d.severity, d.band = float(row["severity"]), row.get("band") or d.band
            mark = cnapp_netlog.NOT_BLOCKED
            if str(row.get("title") or "").endswith(mark) and not d.title.endswith(mark):
                d.title += mark

    def _ioc_matcher(self):
        """host -> the indicator it matches in the hub's threat-intel feed, or None; None
        when the feed holds no domain or network indicator (a Squid line is then skipped
        and the response says why)."""
        try:
            feed = self._threat_feed()
        except Exception:                            # noqa: BLE001 — an unreadable feed
            return None
        if not (feed.get("domains") or feed.get("cidrs")):
            return None
        seen: Dict[str, Optional[str]] = {}

        def match(host: str) -> Optional[str]:
            if host not in seen:
                seen[host] = (aws_threatintel.match_cidr(feed, host)
                              if cnapp_netlog.norm_ip(host) else
                              aws_threatintel.match_domain(feed, host))
            return seen[host]
        return match

    def ingest_netlog(self, scope_uid: str, *, fmt: str, feed: str, lines, start: int,
                      end: int, complete: bool) -> dict:
        """Reduce one pushed batch of firewall / proxy lines to detections, rank them with
        the scope's other detections, and record the window. The lines are never kept.
        Raises ValueError (a 400) for a scope no firewall log can attach to or a batch the
        adapter will not take; RuntimeError (a 503) with no detection store."""
        self._netlog_provider(scope_uid)
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", str(feed or "")):
            raise ValueError("feed must be 1-64 characters of [A-Za-z0-9._-]")
        now = self.clock()
        cnapp_netlog.check_batch(fmt, lines, start, end, now)
        state = self._require_state()
        index, _ = self._address_index(scope_uid)
        red = cnapp_netlog.reduce(fmt, lines, start=start, end=end, complete=complete,
                                  known=index.knows if index is not None else None,
                                  ioc=self._ioc_matcher() if fmt == "squid" else None,
                                  now=now)
        dets = cnapp_netlog.detections(red)
        unmapped = self._map_netlog(scope_uid, dets)
        self._fold_stored(scope_uid, dets)
        verdicts: Dict[str, dict] = {}
        incidents: List[dict] = []
        if dets:
            verdicts, incidents, _ = self._detection_verdicts(scope_uid, dets)
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(scope_uid, v, now)
        self.netlog_feed.record(scope_uid, fmt, feed, start=start, end=end,
                                complete=red.complete, lines=red.lines,
                                unread=sum(red.unread.values()), detections=len(dets),
                                received_at=now)
        return {"scope_uid": scope_uid, "format": fmt, "feed": feed,
                "window": {"start": start, "end": end, "declared_complete": bool(complete),
                           "complete": red.complete, "why_partial": red.why_partial()},
                "accepted": red.lines, "read": red.read,
                "unread": dict(sorted(red.unread.items())),
                "not_security_relevant": dict(sorted(red.skipped.items())),
                "outside_window": red.outside_window, "undated": red.undated,
                "normalized": len(dets), "withheld": red.withheld,
                "mapped": sum(1 for v in verdicts.values()
                              if v["mapping_status"] == "resolved"),
                "unmapped": dict(sorted(unmapped.items())),
                "address_index": index is not None,
                "incident_count": len(incidents), **capped(incidents, 20, "incidents"),
                **self._reachability_summary(verdicts)}

    def netlog_coverage(self, scope_uid: str) -> dict:
        """How far the scope's firewall / proxy log feed reaches, and whether its latest
        scan carries the address index the detections map through."""
        provider = self._scope_provider(scope_uid)
        if provider not in cnapp_netlog.PROVIDERS:
            return {"scope_uid": scope_uid, "provider": provider, "state": "not_applicable",
                    "reason": "firewall and proxy logs attach to an AWS, Azure or Google "
                              "Cloud scope"}
        from hub import cnapp_netlog_feed
        feeds = self.netlog_feed.coverage(scope_uid, now=self.clock())
        state, reason = cnapp_netlog_feed.overall(feeds)
        block = (self.results.get_latest(scope_uid) or {}).get("net_index")
        if isinstance(block, dict):
            index = {"present": True, "addresses": block.get("addresses_total"),
                     "truncated": bool(block.get("addresses_truncated")),
                     "gaps": list(block.get("gaps") or [])}
        else:
            index = {"present": False,
                     "reason": "the scope's latest scan carries no address index (there is no scan "
                               "yet, or the scan was made before the index existed). Firewall detections stay "
                               "unmapped, and so never become incidents, until the next scan"}
        return {"scope_uid": scope_uid, "provider": provider, "state": state,
                "reason": reason, "formats": list(cnapp_netlog.FORMATS), "feeds": feeds,
                "address_index": index}
    # ── outside-in observations (attack surface feature 5) ───────────────────
    @property
    def outside_in(self):
        """The outside-in observations customers uploaded (hub/cnapp_outside_in)."""
        if getattr(self, "_outside_in", None) is None:
            from hub import cnapp_outside_in
            self._outside_in = cnapp_outside_in.OutsideInStore(self.registry._be)
        return self._outside_in

    #: the tool each structured format comes from; a CSV must name its own
    _OI_TOOL = {"nmap_xml": "nmap", "nuclei_jsonl": "nuclei", "httpx_jsonl": "httpx"}

    def ingest_outside_in(self, scope_uid: str, *, fmt: str, content: str,
                          tool: Optional[str] = None) -> dict:
        """Keep an outside-in scan the customer ran (nmap, Nuclei, httpx or CSV) and
        judge it against the scope's surface. ValueError (the API's 400) when the file
        cannot be read; nothing is stored then."""
        from engine import cnapp_outside_in as OI
        name = (tool or "").strip() or self._OI_TOOL.get(fmt, "")
        if not name:
            raise OI.OutsideInError("a CSV upload must name the tool that produced it")
        if len(name) > 64:
            # refused, not cut: a shortened name would misname the evidence
            raise OI.OutsideInError("the tool name is longer than 64 characters")
        obs = OI.parse(fmt, content)
        kept = self.outside_in.record(scope_uid, fmt=fmt, tool=name, observations=obs,
                                      received_at=self.clock())
        view = self.outside_in_view(scope_uid)
        return {"scope_uid": scope_uid, "format": fmt, "tool": name, **kept,
                "counts": view["counts"]}

    def outside_in_view(self, scope_uid: str) -> dict:
        """Every endpoint's latest outside-in observation, judged against the scope's
        configuration-proven surface (engine/cnapp_outside_in.judge)."""
        from engine import cnapp_outside_in as OI
        p = self.results.get_latest(scope_uid) or {}
        rows = self.outside_in.latest(scope_uid)
        surf = self._plain_surface(scope_uid) or {"assets": []}
        j = OI.judge(rows, surf, net_index=p.get("net_index"), graph=p.get("graph_full"))
        return {"scope_uid": scope_uid, "scanned": bool(p), "observations": len(rows),
                **capped(j["rows"], 2000, "rows"), "counts": j["counts"],
                "per_asset": j["per_asset"],
                "rule": ("An outside scan supports configuration and never overrides "
                         "it. A port seen closed where configuration says open is "
                         "not_observed, never a pass.")}

    def _plain_surface(self, scope_uid: str) -> Optional[dict]:
        """The scope's surface without the history and outside-in annotations."""
        p = self.results.get_latest(scope_uid)
        if not p or p.get("graph_full") is None:
            return None
        provider = (cnapp_ref.provider_of_scope(scope_uid)
                    if cnapp_ref.is_scope_uid(scope_uid) else "aws")
        return aws_easm.build_surface(aws_graph.SecurityGraph.from_dict(p["graph_full"]),
                                      p.get("attack_paths") or [], provider)

    # ── surface history (attack surface feature 4) ───────────────────────────
    @property
    def surface_history(self):
        """Each scope's internet-facing assets across scans (hub/cnapp_surface_history)."""
        if getattr(self, "_surface_history", None) is None:
            from hub import cnapp_surface_history
            self._surface_history = cnapp_surface_history.SurfaceHistory(self.registry._be)
        return self._surface_history

    # ── trusted ranges (attack surface feature 8, second part) ───────────────────
    @property
    def trusted_ranges(self):
        """Each workspace's trusted ranges (hub/cnapp_trusted_ranges), on the registry's
        database like the surface history."""
        if getattr(self, "_trusted_ranges", None) is None:
            from hub import cnapp_trusted_ranges
            self._trusted_ranges = cnapp_trusted_ranges.TrustedRangeStore(self.registry._be)
        return self._trusted_ranges

    def list_trusted_ranges(self, *, workspace_id: Optional[str]) -> list:
        return self.trusted_ranges.list(workspace_id)

    def add_trusted_range(self, *, workspace_id: Optional[str], cidr: str, label: str,
                          created_by: str) -> dict:
        """ValueError says why a range is refused."""
        return self.trusted_ranges.add(workspace_id, cidr, label, created_by=created_by,
                                       now=int(self.clock()))

    def delete_trusted_range(self, range_id: str, *, workspace_id: Optional[str]) -> bool:
        return self.trusted_ranges.remove(workspace_id, range_id)

    def record_address_history(self, scope_uid: str) -> Optional[dict]:
        """Fold the public addresses the scope's latest AWS, Azure, Google Cloud or Oracle
        Cloud scan holds into the held-address history (attack surface feature 6). None for a scope with no
        stored scan or of another provider."""
        from engine import cnapp_outward
        p = self.results.get_latest(scope_uid)
        provider = (cnapp_ref.provider_of_scope(scope_uid)
                    if cnapp_ref.is_scope_uid(scope_uid) else "aws")
        if not p or provider not in ("aws", "azure", "gcp", "oracle"):
            return None
        addresses, whole = cnapp_outward.public_addresses(p)
        return self.surface_history.update_addresses(
            scope_uid, at=self.clock(), addresses=addresses, complete=whole)

    def record_surface_history(self, scope_uid: str, *, scan_id: str) -> Optional[dict]:
        """Fold the scope's latest stored scan into its surface history and return what
        changed. The worker calls it after storing a scan."""
        self.record_address_history(scope_uid)
        surf = self.get_external_surface(scope_uid)
        if surf is None:
            return None
        return self.surface_history.update(scope_uid, scan_id=scan_id, at=self.clock(),
                                           surface=surf)

    # ── the in-cluster runner (AccuKnox parity P2.4, with P5.7) ────────────────
    @property
    def k8s_runner(self):
        """The runner-report store, on the registry's backend (one database)."""
        if getattr(self, "_k8s_runner", None) is None:
            from hub import cnapp_k8s_runner
            self._k8s_runner = cnapp_k8s_runner.K8sRunnerStore(self.registry._be)
        return self._k8s_runner

    def ingest_k8s_runner(self, scope_uid: str, body) -> dict:
        """Reduce one batch the cluster's runner pushed and keep it as that subject's latest
        report. ValueError (the API's 400) when the scope is not a cluster or the batch is
        refused (``engine.k8s_runner.reduce_batch`` says why); nothing is stored then."""
        from engine import k8s_runner
        report = k8s_runner.reduce_batch(self._runner_cluster_uid(scope_uid), body)
        out = self.k8s_runner.record(scope_uid, report, received_at=self.clock())
        return {"scope_uid": scope_uid, **out}

    @staticmethod
    def _runner_cluster_uid(scope_uid: str) -> str:
        from engine import cnapp_ref
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        if ref.provider != "kubernetes":
            raise ValueError("in-cluster runner reports are for Kubernetes cluster scopes only")
        return ref.native_id

    def k8s_runner_facts(self, scope_uid: str):
        """What a scan of this cluster reads (``engine.k8s_runner.RunnerFacts``), current as
        of the hub's clock; ``unread`` when no runner has reported."""
        self._runner_cluster_uid(scope_uid)
        return self.k8s_runner.facts(scope_uid, self.clock())

    def k8s_runner_coverage(self, scope_uid: str) -> dict:
        """What the hub holds from the cluster's runner: whether the cluster runner is
        current, and per node whether its node scan is."""
        from engine import cnapp_ref, k8s_runner
        if cnapp_ref.provider_of_scope(scope_uid) != "kubernetes":
            return {"scope_uid": scope_uid, "state": "not_applicable",
                    "reason": "the in-cluster runner applies to Kubernetes cluster scopes"}
        summary = k8s_runner.reports_summary(self.k8s_runner_facts(scope_uid))
        nodes = summary.pop("nodes")
        return {"scope_uid": scope_uid, **summary, **capped(nodes, 500, "nodes"),
                "chart": k8s_runner.RUNNER_CHART}

    def k8s_runner_images(self, scope_uid: str, digest: Optional[str] = None) -> dict:
        """The running images a node read, by manifest digest; with ``digest``, that image's
        components as a CycloneDX document (the running-image SBOM). KeyError when the
        digest is not one the hub holds for this cluster."""
        from engine import aws_sidescan, cnapp_ref, k8s_runner
        if cnapp_ref.provider_of_scope(scope_uid) != "kubernetes":
            return {"scope_uid": scope_uid, "state": "not_applicable",
                    "reason": "the in-cluster runner applies to Kubernetes cluster scopes"}
        facts = self.k8s_runner_facts(scope_uid)
        reports = {id(r): r for r in facts.images.values()}.values()
        if digest is None:
            rows = [{"digest": r.subject, "aliases": r.facts.get("aliases") or [],
                     "state": r.facts.get("state"), "node": r.facts.get("node") or "",
                     "components": int((r.facts.get("components") or {}).get("items_total") or 0),
                     "received_at": r.received_at}
                    for r in sorted(reports, key=lambda r: r.subject)]
            return {"scope_uid": scope_uid, "state": facts.state, **capped(rows, 1000, "images")}
        report = facts.image(digest)
        if report is None:
            raise KeyError(digest)
        comps = report.facts.get("components") or {}
        doc = aws_sidescan.sbom_cyclonedx(k8s_runner.packages_of(comps.get("items") or []))
        doc.setdefault("metadata", {})["component"] = {
            "type": "container", "name": report.subject, "bom-ref": report.subject}
        doc["metadata"]["properties"] = [
            {"name": "overwatch:source", "value": "in-cluster runner, node content store"},
            {"name": "overwatch:components_total", "value": str(comps.get("items_total") or 0)},
            {"name": "overwatch:components_truncated",
             "value": str(bool(comps.get("items_truncated"))).lower()}]
        return doc

    # ── scheduled report delivery (AccuKnox parity P0.6) ────────────────────────
    @property
    def report_schedules(self):
        """The schedule store, on the connector store's backend (one database)."""
        store = self._require_connectors()
        if getattr(self, "_report_schedules", None) is None:
            from hub import cnapp_report_schedule
            self._report_schedules = cnapp_report_schedule.ReportScheduleStore(store._be)
        return self._report_schedules

    def _schedule_in_scope(self, schedule_id: str, workspace_id: Optional[str]):
        """The schedule, or None when it does not exist or belongs to another workspace
        (the API's 404 either way: existence is not disclosed across tenants)."""
        s = self.report_schedules.get(schedule_id)
        if s is None:
            return None
        ws = self._scoped_ws(workspace_id)
        if ws is not None and s.workspace_id != ws:
            return None
        return s

    def create_report_schedule(self, *, name: str, template: str, fmt: str, cadence: str,
                               connector_id: str, account_id: Optional[str] = None,
                               created_by: str = "", workspace_id: Optional[str] = None,
                               is_superadmin: bool = False) -> dict:
        """Validate everything before writing: the template and format, the cadence, a
        connector in the caller's workspace that can CARRY a file, and an account the caller
        may see. Anything else is a 400 rather than a schedule that fails every window."""
        from engine import cnapp_report
        from hub import cnapp_report_schedule as rs
        import secrets as _secrets
        try:
            cnapp_report.check(template, fmt)
        except Exception as e:                        # noqa: BLE001 - ReportError -> 400
            raise ValueError(str(e))
        if account_id and template in cnapp_report.ORG_ONLY:
            raise ValueError("the %s report is organization-wide: schedule it without an "
                             "account" % template)
        if cadence not in rs.CADENCES:
            raise ValueError("cadence must be one of %s" % ", ".join(rs.CADENCES))
        if not (name or "").strip() or len(name) > 120:
            raise ValueError("name is required (at most 120 characters)")
        visible = {c.connector_id: c for c in self._require_connectors().list_connectors(
            workspace_id=self._scoped_ws(workspace_id))}
        conn = visible.get(connector_id)
        if conn is None:
            raise ValueError("connector not found")
        if conn.type not in cc.REPORT_CARRIERS:
            raise ValueError("a %s connector cannot carry a report file. Use an email "
                             "connector" % conn.type)
        if account_id is not None and not self.account_in_scope(
                account_id, workspace_id=workspace_id, is_superadmin=is_superadmin):
            raise ValueError("account not found")
        # The schedule, its connector and its account are ONE workspace's. A platform
        # administrator with no workspace selected sees every connector and every account,
        # and could file a standing delivery of one tenant's report through another
        # tenant's mailbox under ws-default, visible to neither (adversarial review
        # 2026-11-22).
        if self.workspaces is not None:
            sched_ws = workspace_id or DEFAULT_WORKSPACE
            conn_ws = self.workspaces.workspace_of_connector(connector_id) or DEFAULT_WORKSPACE
            if conn_ws != sched_ws:
                raise ValueError("select the connector's workspace before scheduling a "
                                 "report through it")
            if account_id is not None and self._workflow_ws(account_id) != sched_ws:
                raise ValueError("the account and the connector belong to different "
                                 "workspaces")
        now = self.clock()
        sched = rs.ReportSchedule(
            schedule_id="rsch-" + _secrets.token_hex(6),
            workspace_id=workspace_id or DEFAULT_WORKSPACE, name=name.strip(),
            template=template, fmt=fmt, account_id=account_id, connector_id=connector_id,
            cadence=cadence, enabled=True, created_by=created_by, created_at=now,
            updated_at=now)
        return self.report_schedules.create(sched).view()

    def list_report_schedules(self, *, workspace_id: Optional[str] = None) -> List[dict]:
        return [s.view() for s in self.report_schedules.list(
            workspace_id=self._scoped_ws(workspace_id))]

    def delete_report_schedule(self, schedule_id: str, *,
                               workspace_id: Optional[str] = None) -> bool:
        if self._schedule_in_scope(schedule_id, workspace_id) is None:
            return False
        self.report_schedules.delete(schedule_id)
        return True

    def set_report_schedule_enabled(self, schedule_id: str, enabled: bool, *,
                                    workspace_id: Optional[str] = None) -> Optional[dict]:
        if self._schedule_in_scope(schedule_id, workspace_id) is None:
            return None
        self.report_schedules.set_enabled(schedule_id, enabled, self.clock())
        return self.report_schedules.get(schedule_id).view()

    def _deliver_schedule(self, sched, *, event_id: str) -> dict:
        """Render and send one schedule's report; return the outcome (not yet recorded).
        A disabled connector is a skip, not a failure: nothing went wrong, the operator
        turned delivery off. It carries ``retry`` so the caller gives the window back and
        enabling the connector later in the same window still sends that window's report."""
        conn = self._require_connectors().get_connector(sched.connector_id)
        if conn is None:
            return {"status": "failed", "detail": "the connector no longer exists"}
        if not conn.enabled:
            return {"status": "skipped", "retry": True,
                    "detail": "the connector is disabled, so nothing was sent; enable it to "
                              "resume delivery"}
        report = self.build_report(sched.template, sched.fmt, account_id=sched.account_id,
                                   workspace_id=sched.workspace_id)
        if report is None:
            return {"status": "skipped",
                    "detail": "the account has no stored scan, so nothing was sent instead "
                              "of an empty report"}
        res = cc.deliver_report(
            conn, report, secret_reader=self.secret_reader, smtp_send=self.smtp_send,
            now_epoch=self.clock(), event_id=event_id,
            scope_label=self._report_scope_label(sched.account_id, sched.workspace_id),
            template=sched.template)
        return ({"status": "sent", "detail": "%s · %s" % (report["filename"], res.detail)}
                if res.ok else {"status": "failed", "detail": res.error or res.detail})

    def send_report_now(self, schedule_id: str, *,
                        workspace_id: Optional[str] = None) -> Optional[dict]:
        """Deliver a schedule's report immediately, outside its window (the window is left
        alone, so the scheduled send still happens)."""
        sched = self._schedule_in_scope(schedule_id, workspace_id)
        if sched is None:
            return None
        now = self.clock()
        out = self._deliver_schedule(sched, event_id="ow_rpt_%s_now%d" % (sched.schedule_id, now))
        out.pop("retry", None)
        self.report_schedules.record(sched.schedule_id, status=out["status"],
                                     detail=out["detail"], now_epoch=now)
        return {"schedule_id": schedule_id, **out}

    def run_report_schedules(self) -> dict:
        """The worker's hourly pass: claim each enabled schedule's current window, deliver,
        record. A failed delivery gives the window back so the next pass retries it."""
        from hub import cnapp_report_schedule as rs
        now = self.clock()
        results = []
        for sched in self.report_schedules.list():
            if not sched.enabled:
                continue
            window = rs.window_id(sched.cadence, now)
            previous = sched.last_window
            if not self.report_schedules.claim(sched, window, now):
                continue
            try:
                out = self._deliver_schedule(
                    sched, event_id="ow_rpt_%s_%s" % (sched.schedule_id, window))
            except Exception as e:                    # noqa: BLE001 - recorded, retried
                out = {"status": "failed", "detail": "%s: %s" % (type(e).__name__, e)}
            if out.pop("retry", False) or out["status"] == "failed":
                self.report_schedules.record(sched.schedule_id, status=out["status"],
                                             detail=out["detail"], now_epoch=now,
                                             release_window_to=previous)
            else:
                self.report_schedules.record(sched.schedule_id, status=out["status"],
                                             detail=out["detail"], now_epoch=now)
            results.append({"schedule_id": sched.schedule_id, **out})
        return rs.summary(results)

    def test_connector(self, connector_id: str) -> dict:
        """Send the one harmless test through the injected http_post; record the
        outcome. Surfaces the raw operator error (invalid_auth/channel_not_found/…)
        but never a secret."""
        store = self._require_connectors()
        c = store.get_connector(connector_id)
        if not c:
            raise KeyError(f"connector {connector_id} not found")
        now = self.clock()
        res = cc.test_ping(c, http_post=self.http_post, secret_reader=self.secret_reader,
                           now_epoch=now, smtp_send=self.smtp_send,
                           syslog_send=self.syslog_send)
        store.record_test(connector_id, "ok" if res.ok else "failed",
                          res.detail or res.error or "", now)
        return {"ok": res.ok, "http_status": res.http_status, "detail": res.detail,
                "error": res.error, "external_ref": res.external_ref}

    # ── rules ───────────────────────────────────────────────────────────────────
    def list_rules(self, connector_id: str) -> List[dict]:
        return [_rule_dict(r) for r in self._require_connectors().list_rules(connector_id)]

    def create_rule(self, connector_id: str, spec: dict, *, created_by: str = "") -> dict:
        store = self._require_connectors()
        c = store.get_connector(connector_id)
        if not c:
            raise KeyError(f"connector {connector_id} not found")
        if c.type in cc.INBOUND_TYPES:
            raise ValueError(f"a {c.type} connector reads findings and delivers nothing. A "
                             "delivery rule cannot be attached to it")
        spec = dict(spec or {}); spec["created_by"] = created_by
        rid = store.upsert_rule(connector_id, now_epoch=self.clock(), spec=spec)
        return _rule_dict(store.get_rule(rid))

    def update_rule(self, connector_id: str, rule_id: int, spec: dict) -> dict:
        store = self._require_connectors()
        rule = store.get_rule(rule_id)
        # the rule MUST belong to this connector — else the scoped UPDATE below matches 0 rows
        # yet the trailing get_rule would return the OTHER connector's rule body (a cross-read).
        if not rule or rule.connector_id != connector_id:
            raise KeyError(f"rule {rule_id} not found")
        store.upsert_rule(connector_id, now_epoch=self.clock(), rule_id=rule_id, spec=spec or {})
        return _rule_dict(store.get_rule(rule_id))

    def delete_rule(self, connector_id: str, rule_id: int) -> None:
        self._require_connectors().delete_rule(connector_id, rule_id)

    # ── notify + preview + deliveries ───────────────────────────────────────────
    def _enriched_findings(self, account_id: str):
        """Latest catalog → EnrichedFinding[], plus real scan coverage (every check
        that emitted any result) and the on-attack-path check-id overlay."""
        p = self.results.get_latest(account_id) or {}
        onpath = set()
        for ap in p.get("attack_paths", []):
            for df in ap.get("driving_findings", []):
                onpath.add(str(df).split(":")[0])
        findings = [cc.to_finding(e, account_id, e.get("check_id") in onpath)
                    for e in p.get("finding_catalog", [])]
        # Append the ingest plane's reachable survivors as two CHECK-LEVEL aggregates
        # (VULN-ING-KEV / VULN-ING) so they route through the existing VULN-* +
        # on_attack_path rules — SEPARATE check_ids so ingested/native never mix.
        for e in self._ingested_finding_entries(account_id):
            findings.append(cc.to_finding(e, account_id, True))
        # CDR-lite: escalated live detections ride the same on_attack_path rule engine
        for e in self._detection_finding_entries(account_id):
            findings.append(cc.to_finding(e, account_id, True))
        # The same exclusions the lifecycle fold applies (aws_state.coverage_exclusions):
        # a check the scan could not evaluate must not auto-resolve its ticket.
        results = p.get("results", []) or []
        unevaluated = aws_state.coverage_exclusions(
            results, (p.get("coverage") or {}).get("not_evaluated") or {})
        coverage = {(account_id, r.get("check_id")) for r in results
                    if r.get("check_id") and r.get("check_id") not in unevaluated}
        coverage |= {(account_id, f.check_id) for f in findings
                     if f.check_id not in unevaluated}
        # The ingest and detection planes are EVALUATED whenever the state store is wired:
        # the two reads above ran (an error would have raised out of here). Their
        # synthetic checks used to count as covered only while PRESENT, so once the last
        # reachable CVE was patched or the last incident cleared, the check was "not
        # inspected" forever and its ticket could never auto-resolve (a false-open).
        if self.state is not None:
            coverage |= {(account_id, cid) for cid in _SYNTHETIC_PLANE_CHECKS
                         if cid not in unevaluated}
        return findings, coverage

    def _ingested_finding_entries(self, account_id: str) -> List[dict]:
        """Two synthetic finding_catalog entries from the account's REACHABLE,
        non-suppressed ingested survivors: ``VULN-ING-KEV`` (CRITICAL, reachable KEV)
        and ``VULN-ING`` (HIGH, reachable non-KEV). Per-CVE detail rides ``affected``;
        per-CVE notifications are deliberately not sent (the plane is check-level)."""
        if self.state is None:
            return []
        survivors = self.state.list_ingested_vulns(
            account_id, on_path=True, include_suppressed=False, limit=5000)
        buckets = (("VULN-ING-KEV", "CRITICAL", [r for r in survivors if r.get("kev")],
                    "known-exploited (KEV)"),
                   ("VULN-ING", "HIGH", [r for r in survivors if not r.get("kev")],
                    "exploitable"))
        out: List[dict] = []
        for check_id, band, rows, blurb in buckets:
            if not rows:
                continue
            out.append({
                "check_id": check_id, "section": "Vulnerabilities", "severity": band,
                "status": "FAIL", "compliance": {"NIST 800-53": "RA-5", "CIS": "7.x"},
                "remediation_cmd": ("Upgrade the affected package to its fixed version and "
                                    "rebuild and redeploy the image. Scan again to confirm the path "
                                    "is cut."),
                "risk": (f"{len(rows)} externally-reported {blurb} CVE(s) on internet-reachable "
                         f"resources with a path to the most sensitive data."),
                "impact": "Reachable, exploitable vulnerability on an attack path to sensitive data.",
                "steps": [f"Open /accounts/{account_id}/vulns (ranked by reachability).",
                          "Patch to fixed_version. Scan again to confirm the path is cut."],
                **capped([f"{r['cve']}@{str(r['node_id']).split('/')[-1]}"
                          for r in rows], 200, "affected"),
                "count": len(rows), "distinct": len(rows),
            })
        return out

    def preview_rules(self, account_id: str) -> List[dict]:
        """Dry-run: which findings WOULD fire which connectors — zero outbound HTTP,
        zero AWS contact. The safe way to author rules. SCOPED to the account's workspace
        exactly like the real send path (run_rules) — else the dry-run would leak another
        tenant's connector ids/names + rule ids."""
        store = self._require_connectors()
        ws = self._account_ws(account_id)
        connectors = {c.connector_id: c for c in store.list_connectors(workspace_id=ws)}
        rules = store.list_rules(enabled_only=True, workspace_id=ws)
        findings, _ = self._enriched_findings(account_id)
        out = []
        for f in findings:
            for a in cc.match_finding(rules, f, connectors):
                c = connectors.get(a.connector_id)
                out.append({"connector_id": a.connector_id,
                            "connector_name": c.name if c else a.connector_id,
                            "rule_id": a.rule_id, "check_id": a.check_id,
                            "account": a.account, "severity": a.severity})
        return out

    def notify_account(self, account_id: str) -> dict:
        """Fire the rule engine over the account's latest scan → real outbound sends
        to the operator's tools (admin). Idempotent per (connector, finding)."""
        store = self._require_connectors()
        findings, coverage = self._enriched_findings(account_id)
        res = cc.run_rules(store, findings, coverage, http_post=self.http_post,
                           secret_reader=self.secret_reader, now_epoch=self.clock(),
                           hub_base=self.hub_base, workspace_id=self._account_ws(account_id),
                           smtp_send=self.smtp_send, syslog_send=self.syslog_send)
        return {"sent": res.sent, "suppressed": res.suppressed, "resolved": res.resolved,
                "failed": res.failed, "digested": res.digested}

    # ── ticket status read-back (P0.1) — annotates, never resolves ──────────────
    def sync_ticket_status(self, *, workspace_id: Optional[str] = None,
                           limit: int = 200) -> dict:
        """Read back the state of delivered tickets for every opted-in ticketing
        connector (``config.status_sync``) in the workspace. Read-only toward the
        tracker; writes only ticket_status."""
        store = self._require_connectors()
        return cc.sync_ticket_status(store, http_post=self.http_post,
                                     secret_reader=self.secret_reader, now_epoch=self.clock(),
                                     workspace_id=self._scoped_ws(workspace_id), limit=limit)

    # ── P1.9: pull findings from the operators' code scanners ───────────────────
    def pull_scanner_connectors(self, *, workspace_id: Optional[str] = None,
                                connector_id: Optional[str] = None, force: bool = False,
                                full: bool = False) -> dict:
        """Pull every DUE binding of every enabled inbound connector (SonarQube, Snyk) in
        the workspace, or of one connector (``connector_id``; ``force`` ignores the
        interval, ``full`` forces a full re-sync). Read-only toward the scanner; writes the
        SAST store and the pull ledger. A binding whose account is not an active account
        of the CONNECTOR's workspace imports nothing, checked at every pull because an
        account can move after the connector was saved."""
        store = self._require_connectors()
        if self.state is None:
            raise RuntimeError("scanner pulls need a state store")
        now = int(self.clock())
        out = {"connectors": 0, "bindings": 0, "complete": 0, "partial": 0, "failed": 0,
               "not_due": 0, "imported": 0, "resolved": 0, "results": []}
        for c in store.list_connectors(workspace_id=self._scoped_ws(workspace_id)):
            if connector_id and c.connector_id != connector_id:
                continue
            if c.type not in cc.INBOUND_TYPES:
                continue
            if not c.enabled:
                if connector_id:
                    raise ValueError("enable the connector before pulling")
                continue
            out["connectors"] += 1
            ws = self._connector_ws(c.connector_id)
            secret, secret_error = None, None
            try:
                secret = cc._resolve_secret(c, self.secret_reader)
            except Exception as e:                      # noqa: BLE001
                secret_error = f"secret unavailable: {type(e).__name__}"
            if not secret and not secret_error:
                secret_error = "no secret configured"
            for b in [x for x in (c.config or {}).get("bindings") or [] if isinstance(x, dict)]:
                account = str(b.get("account") or "")
                project = cnapp_scanner_pull.binding_project(c, b)
                prev = store.pull_state(c.connector_id, account, project)
                if not force and not cnapp_scanner_pull.is_due(c, prev, now_epoch=now):
                    out["not_due"] += 1
                    continue
                out["bindings"] += 1
                mode, since = cnapp_scanner_pull.pull_mode(c, prev, now_epoch=now,
                                                           force_full=full)
                refusal = self._scanner_binding_refusal(account, ws) or secret_error
                if refusal:
                    res = cnapp_scanner_pull.PullResult(mode=mode, failed=True,
                                                        gap=refusal + "; nothing imported")
                else:
                    try:
                        res = cnapp_scanner_pull.pull_binding(
                            c, b, http_post=self.http_post, secret=secret, mode=mode,
                            since_epoch=since)
                    except Exception as e:              # noqa: BLE001 — fail open, per binding
                        res = cnapp_scanner_pull.PullResult(
                            mode=mode, failed=True,
                            gap=cc._scrub(f"{type(e).__name__}: {e}", secret) or "pull failed")
                row = self._persist_scanner_pull(c, b, account, project, res, now)
                out[row["status"]] += 1
                out["imported"] += row["imported"]
                out["resolved"] += row["resolved"]
                out["results"].append(row)
        return out

    def _persist_scanner_pull(self, c, binding: dict, account: str, project: str,
                              res, now: int) -> dict:
        """Write one binding's pull: every issue read is upserted with the vendor's status
        (a resolved, closed, won't-fix, false-positive or ignored issue is stored
        suppressed, never open); then, ONLY after a complete FULL pull, the rows this
        connector imported for this project that the vendor no longer reports are resolved.
        A delta, partial or failed pull resolves nothing. The ledger row records what was
        and was not read."""
        state, store = self.state, self.connectors
        imported = resolved = 0
        gap = res.gap
        failed = res.failed
        if not failed:
            graph_dict = self.get_graph(account)
            g = aws_ingest.SecurityGraph.from_dict(graph_dict or {})
            try:
                node_id, node_kind, mapping_status = aws_ingest.resolve_owner(
                    g, account, binding.get("target_resource"), f"{c.type}:{project}")
            except ValueError as e:                     # a target ARN of another account
                failed, gap = True, f"{e}; nothing imported"
        if not failed:
            origin = f"{c.connector_id}:{project}"
            seen = set()
            with state._be.transaction():
                for i in res.issues:
                    wid = aws_ingest.pulled_weakness_id(i, origin)
                    seen.add((node_id, wid))
                    state.upsert_sast_finding({
                        "account": account, "node_id": node_id, "weakness_id": wid,
                        "node_kind": node_kind, "rule_id": i.rule_id,
                        "rule_name": i.rule_name, "message": i.message,
                        "severity": i.severity, "cvss_base": None, "cwe": i.cwe,
                        "location": i.location, "start_line": i.start_line,
                        "source_tool": i.vendor, "sources": [f"pull:{i.vendor}"],
                        "suppressed": not i.is_open, "status": i.status,
                        "vendor": {"vendor": i.vendor, "lane": i.lane,
                                   "issue_key": i.issue_key, "project": project,
                                   "connector_id": c.connector_id,
                                   "vendor_status": i.vendor_status,
                                   "vendor_severity": i.vendor_severity,
                                   "severity_basis": i.severity_basis},
                        "mapping_status": mapping_status, "code_reachable": None,
                        "last_seen_epoch": now, "doc_id": f"pull:{c.connector_id}"})
                    imported += 1
                if res.complete and res.mode == "full":
                    stale = [(r["node_id"], r["weakness_id"])
                             for r in state.account_sast_rows(account)
                             if (r.get("vendor") or {}).get("connector_id") == c.connector_id
                             and (r.get("vendor") or {}).get("project") == project
                             and (r["node_id"], r["weakness_id"]) not in seen
                             and r.get("status") not in ("resolved", "closed")]
                    resolved = state.resolve_pulled_sast(
                        account, stale, epoch=now,
                        vendor_status=f"no longer reported by {c.type} (full re-sync)")
                self._recompute_sast_verdicts(account, graph_dict)
        status = "failed" if failed else ("complete" if res.complete else "partial")
        counts = cnapp_scanner_ingest.summarize(res.issues)
        if resolved:
            counts["no_longer_reported"] = resolved
        store.record_pull(
            c.connector_id, account, project, now_epoch=now, mode=res.mode, status=status,
            gap=gap or None, pages=res.pages, items=len(res.issues), counts=counts,
            watermark_epoch=(now if status == "complete" else None),
            full_epoch=(now if status == "complete" and res.mode == "full" else None))
        return {"connector_id": c.connector_id, "account": account, "project": project,
                "mode": res.mode, "status": status, "gap": gap or None, "pages": res.pages,
                "items": len(res.issues), "imported": imported, "resolved": resolved,
                "counts": counts, "unread_records": res.unread_records,
                **capped(res.notes, 20, "notes")}

    def connector_pulls(self, connector_id: str) -> List[dict]:
        """The pull ledger of one inbound connector: per binding, the last attempt, its
        mode and outcome, what it did not read, and the watermark a delta starts from."""
        return self._require_connectors().list_pulls(connector_id)

    def account_tickets(self, account_id: str) -> dict:
        """The tickets MonitorCloud filed for an account, each beside its finding.

        ``finding_present`` is read from the latest scan's catalog; ``discrepancy`` names
        a disagreement between the tracker and the scan. Nothing here changes a finding:
        a closed ticket on a present finding is reported, not obeyed."""
        store = self._require_connectors()
        ws = self._account_ws(account_id)
        conns = {c.connector_id: c for c in store.list_connectors(workspace_id=ws)}
        p = self.results.get_latest(account_id) or {}
        present = {e.get("check_id") for e in p.get("finding_catalog", []) or []}
        rows = []
        for r in store.list_ticket_status(account=account_id, workspace_id=ws):
            c = conns.get(r["connector_id"])
            if c is None:
                continue
            fp = r.get("check_id") in present
            rows.append({"connector_id": r["connector_id"], "connector_name": c.name,
                         "connector_type": c.type, "check_id": r.get("check_id"),
                         "external_ref": r.get("external_ref"), "state": r.get("state"),
                         "raw_status": r.get("raw_status"), "synced_at": r.get("synced_at"),
                         "error": r.get("error"), "finding_present": fp,
                         "discrepancy": cc.ticket_discrepancy(r.get("state") or "", fp)})
        return {"account": account_id, "scanned": bool(p), "tickets": rows,
                "discrepancies": sum(1 for x in rows if x["discrepancy"])}

    def list_deliveries(self, connector_id: Optional[str] = None, *,
                       account: Optional[str] = None, status: Optional[str] = None,
                       workspace_id: Optional[str] = None) -> List[dict]:
        return self._require_connectors().list_deliveries(
            connector_id, account=account, status=status,
            workspace_id=self._scoped_ws(workspace_id))

    # ── drift digests ───────────────────────────────────────────────────────────
    def _build_digest(self, account_id: str, drift: dict, *, scan_id: str, scan_epoch: int,
                     prev_payload: Optional[dict] = None, frequency: str = "per_scan",
                     became_reachable: Optional[List[dict]] = None) -> dict:
        """Assemble the pure drift-digest inputs from the stored payload + the state
        store (trend/mttr) + the crosswalk-native compliance delta. Pure builder call.
        ``became_reachable`` (from the ingest reachability re-run) is shaped into the
        digest's ``newly_on_path`` per-CVE signal."""
        p = self.results.get_latest(account_id) or {}
        onpath = {str(df).split(":")[0] for ap in p.get("attack_paths", [])
                  for df in ap.get("driving_findings", [])}
        mttr = (self.state.mttr(account_id, by_severity=True, sla_days=SLA_DAYS,
                                now_epoch=scan_epoch) if self.state is not None else {})
        trend = self.state.trend(account_id) if self.state is not None else []
        return cc.build_drift_digest(
            account=account_id, scan_id=scan_id, scan_epoch=scan_epoch, drift=drift,
            trend=trend, mttr=mttr,
            catalog_by_check={e.get("check_id"): e for e in p.get("finding_catalog", [])},
            onpath=onpath,
            compliance_delta=cc.compliance_delta((prev_payload or {}).get("compliance_scorecard"),
                                                 p.get("compliance_scorecard")),
            extra_newly_on_path=_ingest_digest_items(became_reachable or []),
            surface_changes=self._surface_changes(account_id, scan_id),
            window_id=cc.digest_window(frequency, scan_id, scan_epoch), hub_base=self.hub_base)

    def _surface_changes(self, scope_uid: str, scan_id: str) -> Optional[dict]:
        """What this scan changed on the scope's surface (feature 4), for the digest.
        None when no history is recorded for it."""
        try:
            ev = self.surface_history.events(scope_uid, scan_id)
        except Exception:                             # noqa: BLE001
            return None
        return ev if any(ev.values()) else None

    def notify_digest(self, account_id: str, drift: dict, *, scan_id: str, scan_epoch: int,
                     prev_payload: Optional[dict] = None, frequency: str = "per_scan",
                     became_reachable: Optional[List[dict]] = None) -> dict:
        """Deliver ONE drift digest per (account, window) through the opted-in connectors
        (real outbound). Idempotent per window. A no-op when no connectors/state wired."""
        if self.connectors is None or self.state is None:
            return {"digested": 0}
        digest = self._build_digest(account_id, drift, scan_id=scan_id, scan_epoch=scan_epoch,
                                    prev_payload=prev_payload, frequency=frequency,
                                    became_reachable=became_reachable)
        res = cc.run_digest(self.connectors, digest, http_post=self.http_post,
                            secret_reader=self.secret_reader, now_epoch=self.clock(),
                            hub_base=self.hub_base, workspace_id=self._account_ws(account_id),
                            smtp_send=self.smtp_send, syslog_send=self.syslog_send)
        return {"digested": res.digested, "failed": res.failed}

    def preview_digest(self, account_id: str) -> Optional[dict]:
        """Build (do NOT send) the drift digest from the account's latest persisted
        drift — the safe way to see what a digest would say. None if no scan/state."""
        if self.state is None:
            return None
        drift = self._latest_drift(account_id)
        if drift is None:
            return None
        return self._build_digest(account_id, drift, scan_id="preview", scan_epoch=self.clock())

    def _latest_drift(self, account_id: str) -> Optional[dict]:
        """Reconstruct the classify_and_diff-shaped drift for the latest scan from the
        stored scan-row counters + open findings (preview only)."""
        rows = self.state.trend(account_id)
        if not rows:
            return None
        r = rows[-1]
        return {"new": [], "resolved": [], "reopened": [], "mutated": [],
                "still_open": r.get("total_open", 0), "suppressed_count": r.get("suppressed_count", 0),
                "posture_delta": r.get("delta")}

    def list_digests(self, connector_id: Optional[str] = None, *,
                    account: Optional[str] = None, status: Optional[str] = None,
                    workspace_id: Optional[str] = None) -> List[dict]:
        return self._require_connectors().list_digests(
            connector_id, account=account, status=status,
            workspace_id=self._scoped_ws(workspace_id))

    # ── signed evidence bundle (console export) ─────────────────────────────────
    def build_evidence_bundle(self, account_id: str, *, generated_at: str,
                              seed: Optional[bytes] = None) -> Optional[dict]:
        """Assemble -- and, if a key is configured, sign -- an evidence bundle for one
        account's latest scan. None when the account has no scan.

        SIGNING HAPPENS HERE, NOT IN THE BROWSER. The Reports screen builds every other
        export client-side from data it already holds, which is fine for a JSON dump and
        catastrophic for a signature: it would put the private key in a web page. The
        console asks for a bundle; the key never leaves this process.

        A NOTE ON WHAT THIS BUNDLE CANNOT CARRY. The scanner's coverage manifest -- which
        checks were skipped, which regions went unread, which reads were denied -- is
        produced at scan time and is not persisted in the stored payload. So a
        console-built bundle records that the manifest is ABSENT rather than emitting an
        empty one, because an empty coverage section reads as "nothing was missed". The
        complete artifact is the scanner's own `ai_compliance_evidence.json`; this is the
        same pack assembled from what the hub kept.
        """
        from engine import aws_evidence
        from engine import aws_evidence_bundle

        payload = self.results.get_latest(account_id)
        if not payload:
            return None
        xw, frameworks, digest = self._get_crosswalk()
        meta = list(frameworks.values()) if isinstance(frameworks, dict) else frameworks
        try:
            from engine import aws_live_scanner
            compliance_map = aws_live_scanner.COMPLIANCE_MAP
        except Exception:                       # pragma: no cover - import guard
            compliance_map = {}

        pack = aws_evidence.build_pack(
            xw, compliance_map, payload.get("results") or payload.get("finding_catalog"),
            coverage=payload.get("coverage"), framework_meta=meta)
        pack["account"] = account_id
        pack["crosswalk_digest"] = digest

        return aws_evidence_bundle.build_bundle(
            pack,
            coverage=payload.get("coverage"),
            scope={"account": account_id,
                   "scan_id": payload.get("scan_id"),
                   "crosswalk_digest": digest},
            producer={"tool": "MonitorCloud console",
                      "source": "stored scan payload",
                      "bundle_version": aws_evidence_bundle.BUNDLE_VERSION},
            generated_at=generated_at,
            seed=seed,
        )

    # ── formatted reports (P0.6): DOCX / PDF over what the JSON routes serve ───────
    #: The row limit for the store reads a report makes. A read that reaches it is named
    #: in the report as a lower bound (``truncated_reads``), never passed off as a total.
    REPORT_READ_LIMIT = 100_000

    _NO_STATE = ("this hub has no state store configured, so it keeps no ingested CVEs, "
                 "SBOMs, licence verdicts, VEX statements or SAST results")

    def _report_scope_label(self, account_id: Optional[str],
                            workspace_id: Optional[str], visible=None) -> str:
        if account_id is None:
            label = ("Organisation: workspace %s" % workspace_id if workspace_id
                     else "Organisation: every workspace")
            if visible is not None:
                # The cover states the subset: an org report over a member's visibility
                # groups must never read as the whole workspace (P0.4).
                names = [g["name"] for g in visible.describe()["groups"]]
                label += ", restricted to visibility group%s %s" % (
                    "" if len(names) == 1 else "s", ", ".join(names) or "(none)")
            return label
        aws = len(account_id) == 12 and account_id.isdigit()
        alias = ((self.registry.get_account(account_id) or {}).get("alias")
                 if aws else None)
        return "%s %s%s" % ("AWS account" if aws else "Scope", account_id,
                            (" (%s)" % alias) if alias else "")

    def _report_reads(self, inputs: dict, key: str, accounts: List[str],
                      read: Callable[[str], Iterable[dict]]) -> List[dict]:
        """``read(account)`` for every account, each row tagged with its account at org
        scope. An account whose read reached REPORT_READ_LIMIT is recorded in
        ``truncated_reads``, so the report states its figures as lower bounds."""
        out: List[dict] = []
        for acct in accounts:
            rows = list(read(acct) or [])
            if len(rows) >= self.REPORT_READ_LIMIT:
                inputs.setdefault("truncated_reads", {}).setdefault(key, []).append(acct)
            if inputs["scope"] == "org":
                rows = [dict(r, account=r.get("account") or acct) for r in rows]
            out.extend(rows)
        return out

    def report_inputs(self, template: str, *, account_id: Optional[str] = None,
                      workspace_id: Optional[str] = None, visible=None) -> Optional[dict]:
        """Everything ``cnapp_report.build_document`` needs for one report, gathered from
        the same service methods the JSON routes serve. ``account_id=None`` is the
        organisation report over ``workspace_id``'s active accounts, narrowed to
        ``visible`` for a member restricted to visibility groups (P0.4); such a report
        carries a ``visibility`` input naming the groups, so it says it is a subset.

        None for an account with no stored scan (the route's 404, like its siblings).
        An input the hub cannot supply is named in ``unavailable`` with its reason rather
        than passed as an empty list, because an empty list reads as a clean result."""
        from engine import aws_live_scanner as als
        from engine import cnapp_report
        if template not in cnapp_report.TEMPLATES:
            raise cnapp_report.ReportError("unknown report template %r" % (template,))
        if account_id is not None and template in cnapp_report.ORG_ONLY:
            raise cnapp_report.ReportError(
                "the %s report is organization-wide: request it without an account"
                % template)
        org = account_id is None
        if org:
            active = [a["account_id"] for a in self._ws_accounts(
                workspace_id, visible, onboarding_status="active")]
            scanned = [a for a in active if self.results.get_latest(a)]
        else:
            if not self.results.get_latest(account_id):
                return None
            active = scanned = [account_id]
        unavailable: Dict[str, str] = {}
        # `scanned` and `accounts_without_scan` travel with every report, so an org report
        # names the accounts it does not describe instead of reading as their clean bill.
        inputs: dict = {"scope": "org" if org else "account", "unavailable": unavailable,
                        "read_limit": self.REPORT_READ_LIMIT, "scanned": list(scanned),
                        "accounts_without_scan": [a for a in active if a not in scanned]}
        if org and visible is not None:
            inputs["visibility"] = visible.describe()
        limit = self.REPORT_READ_LIMIT

        if template == "posture":
            if org:
                ov = self.org_overview(workspace_id=workspace_id, visible=visible)
                inputs["overview"] = ov
                inputs["accounts"] = [{"account": a, "summary": self.get_account_summary(a)}
                                      for a in scanned]
                if ov.get("org_posture_score") is not None:
                    inputs["org_grade"] = als.score_to_grade(ov["org_posture_score"])
                inputs["catalog"] = self.org_findings(workspace_id=workspace_id, visible=visible)
                # The /scorecards route answers 501 for the same ValueError; a report
                # states the reason in the section instead of failing the whole document.
                try:
                    inputs["scorecards"] = self.scorecards(workspace_id=workspace_id, visible=visible)
                except (ValueError, RuntimeError) as e:
                    unavailable["scorecards"] = str(e)
            else:
                inputs["summary"] = self.get_account_summary(account_id)
                inputs["catalog"] = self.get_finding_catalog(account_id)

        elif template == "vulnerability-summary":
            inputs["catalog"] = (self.org_findings(workspace_id=workspace_id, visible=visible)
                                 if org
                                 else self.get_finding_catalog(account_id))
            if self.state is None:
                unavailable["vulns"] = self._NO_STATE
            else:
                inputs["vulns"] = self._report_reads(
                    inputs, "vulns", scanned, lambda a: self.list_vulns(a, limit=limit))

        elif template == "compliance-mapping":
            inputs["compliance"] = (self.org_compliance(workspace_id=workspace_id, visible=visible)
                                    if org
                                    else self.get_account_compliance(account_id))
            inputs["frameworks"] = self.list_compliance_frameworks().get("frameworks") or []

        elif template == "pipeline-security":
            inputs["image_assurance"] = (self.org_image_assurance(workspace_id=workspace_id,
                                                               visible=visible)
                                         if org else self.image_assurance(account_id))
            if self.state is None:
                for k in ("ingest_docs", "sast", "sbom_estate", "sbom_subjects",
                          "license_findings", "vex"):
                    unavailable[k] = self._NO_STATE
            else:
                inputs["sbom_estate"] = (self.org_sbom_estate(workspace_id=workspace_id,
                                                           visible=visible)
                                         if org else self.sbom_estate(account_id))
                inputs["ingest_docs"] = self._report_reads(
                    inputs, "ingest_docs", scanned,
                    lambda a: self.state.list_ingest_docs(a, limit))
                inputs["sast"] = self._report_reads(
                    inputs, "sast", scanned,
                    lambda a: self.state.list_sast_findings(a, limit=limit))
                inputs["sbom_subjects"] = self._report_reads(
                    inputs, "sbom_subjects", scanned, self.list_sbom_subjects)
                inputs["license_findings"] = self._report_reads(
                    inputs, "license_findings", scanned, self.list_license_findings)
                inputs["vex"] = self._report_reads(inputs, "vex", scanned,
                                                   self.list_vex_statements)

        elif template == "dashboard-summary":
            # The organization dashboard, every cloud: org scope only. Its "scanned" is
            # every scanned scope of every cloud, so an estate with no AWS account is not
            # reported as having nothing scanned.
            inputs["scanned"] = [uid for uid, _, _ in self._scanned_estate(workspace_id,
                                                                           visible)]
            inputs["coverage"] = self.org_coverage(workspace_id=workspace_id, visible=visible)
            inputs["compliance_frameworks"] = self.org_compliance_frameworks(
                workspace_id=workspace_id, visible=visible)
            inputs["trends"] = self.org_trends(workspace_id=workspace_id, visible=visible,
                                               days=7)
            inputs["ai_posture"] = self.org_ai_posture(workspace_id=workspace_id,
                                                       visible=visible)
            inputs["ai_runtime"] = self.org_ai_runtime(days=30, workspace_id=workspace_id,
                                                       visible=visible)
            if visible is not None:
                unavailable["running_images"] = ("registries are workspace-wide, and this "
                                                 "report is limited to visibility groups")
            else:
                inputs["running_images"] = self.org_running_vulnerable_images(
                    workspace_id=workspace_id)

        elif template == "aspm":
            # P1.8 / P1.10: over the SAME accounts every other section of an org report
            # describes (the scanned ones, inside the caller's visibility), so the code ->
            # runtime join never reaches an account the report says it does not cover.
            if self.state is None:
                unavailable["aspm"] = self._NO_STATE
            else:
                inputs["aspm"] = self._aspm_view(list(scanned),
                                                 scope="org" if org else "account")
        return inputs

    def build_report(self, template: str, fmt: str, *, account_id: Optional[str] = None,
                     workspace_id: Optional[str] = None, visible=None,
                     generated_at: Optional[str] = None) -> Optional[dict]:
        """A rendered report: ``{content, media_type, filename, generated_at}``, or None
        when the account has no stored scan. Raises ``cnapp_report.ReportError`` for an
        unknown template or format, before anything is read.

        ``generated_at`` defaults to the service clock; a scheduler that wants a
        reproducible artefact passes its own and gets identical bytes. The rendering
        itself is ``cnapp_report.render_report``, which a scheduler may also call
        directly with ``report_inputs``' result."""
        from engine import cnapp_report
        cnapp_report.check(template, fmt)
        inputs = self.report_inputs(template, account_id=account_id, workspace_id=workspace_id,
                                    visible=visible)
        if inputs is None:
            return None
        when = generated_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock()))
        content = cnapp_report.render_report(
            template, fmt, inputs,
            scope_label=self._report_scope_label(account_id, workspace_id, visible),
            generated_at=when)
        return {"content": content, "media_type": cnapp_report.FORMATS[fmt],
                "generated_at": when,
                "filename": cnapp_report.filename(template, fmt,
                                                  scope_slug=account_id or "org",
                                                  generated_at=when)}

    # ── compliance breadth (crosswalk from the NIST 800-53 spine) ───────────────
    def _get_crosswalk(self):
        """(CROSSWALK, FRAMEWORKS, digest). Injected for tests, else the memoized
        bundled reference data (fail-open to empty)."""
        if getattr(self, "_crosswalk", None) is not None:
            return self._crosswalk
        from engine import compliance_crosswalk
        return compliance_crosswalk.get_crosswalk()

    def list_compliance_frameworks(self) -> dict:
        """The framework catalog (5 native + 30+ crosswalk-derived) with authority,
        family, version, sources, and the crosswalk_version stamp. Reference data."""
        _xw, frameworks, digest = self._get_crosswalk()
        fams = sorted(frameworks.values(),
                      key=lambda m: (not m.get("native"), m.get("family", ""), m.get("id", "")))
        return {"crosswalk_version": digest, "spine": "NIST-800-53-Rev5", "frameworks": fams}

    def get_crosswalk(self, framework: Optional[str] = None) -> List[dict]:
        """The resolved crosswalk edges ({nist, framework, targets, confidence, note,
        sources}), optionally filtered to one framework — the 'show your work' surface."""
        crosswalk, _fw, _d = self._get_crosswalk()
        rows: List[dict] = []
        for _nist, fwmap in crosswalk.items():
            for fid, edge in fwmap.items():
                if framework and fid != framework:
                    continue
                rows.append(edge)
        rows.sort(key=lambda e: (e["framework"], e["nist"]))
        return rows

    def get_account_compliance(self, account_id: str, *, min_confidence: Optional[str] = None,
                              frameworks: Optional[List[str]] = None) -> Optional[dict]:
        """Native (5 hand-tagged) + derived (30+ crosswalked) scorecards for an
        account's latest scan. ``min_confidence`` RE-DERIVES the crosswalk at that
        tier (dropping lower-confidence mappings from the universe, failures, and
        pass_rate) — precise, not a lossy post-filter. The native card comes from the
        stored payload; the crosswalk fold is pure + cheap so it re-runs per call."""
        from engine import aws_live_scanner as als
        p = self.results.get_latest(account_id)
        if not p:
            return None
        native = p.get("compliance_scorecard", {})
        crosswalk, fw, digest = self._get_crosswalk()
        # ValueError on an unknown tier or framework id: the API answers 400. Either one
        # used to return 200 with the wrong content.
        min_confidence = als.normalize_min_confidence(min_confidence)
        if frameworks:
            known = set(fw) if isinstance(fw, dict) else {m.get("id") for m in (fw or [])}
            unknown = sorted(set(frameworks) - known)
            if unknown:
                raise ValueError("unknown framework id(s): " + ", ".join(unknown))
        derived = als.crosswalk_scorecard(native, crosswalk, fw, min_confidence=min_confidence,
                                          with_passed=True)
        if frameworks:
            keep = set(frameworks)
            derived = {k: v for k, v in derived.items() if k in keep}
        return {"account": account_id, "native": native, "derived": derived,
                "crosswalk_version": digest, "generated_from": "NIST-800-53-Rev5",
                "min_confidence": min_confidence}

    def org_compliance(self, *, min_confidence: Optional[str] = None,
                       workspace_id: Optional[str] = None, visible=None) -> dict:
        """Portfolio roll-up of native + derived scorecards across active accounts
        (a SUM of controls, mirroring the console's existing org merge — read org
        numbers as portfolio totals, not a dedup)."""
        from engine import aws_live_scanner as als
        min_confidence = als.normalize_min_confidence(min_confidence)
        merged_native: Dict[str, dict] = {}
        merged_derived: Dict[str, dict] = {}
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            comp = self.get_account_compliance(a["account_id"], min_confidence=min_confidence)
            if not comp:
                continue
            _merge_scorecard(merged_native, comp["native"])
            _merge_scorecard(merged_derived, comp["derived"])
        _xw, _fw, digest = self._get_crosswalk()
        return {"native": merged_native, "derived": merged_derived,
                "crosswalk_version": digest, "min_confidence": min_confidence}


def _merge_scorecard(acc: Dict[str, dict], card: Dict[str, dict]) -> None:
    """Portfolio SUM of a per-framework scorecard into an accumulator (in place) —
    mirrors the console's mergeScorecards, incl. the derived-only confidence_mix +
    control_provenance so org numbers carry the same provenance as per-account ones."""
    for fw, c in (card or {}).items():
        cur = acc.setdefault(fw, {"controls_total": 0, "controls_passed": 0,
                                  "controls_failed": 0, "controls_not_evaluated": 0,
                                  "failed_controls": [], "not_evaluated_controls": []})
        cur["controls_total"] += c.get("controls_total", 0)
        cur["controls_passed"] += c.get("controls_passed", 0)
        cur["controls_failed"] += c.get("controls_failed", 0)
        cur["controls_not_evaluated"] += c.get("controls_not_evaluated", 0)
        cur["failed_controls"] = sorted(set(cur["failed_controls"]) | set(c.get("failed_controls", [])))
        cur["not_evaluated_controls"] = sorted(
            set(cur["not_evaluated_controls"]) | set(c.get("not_evaluated_controls", [])))
        for k in ("derived", "via", "min_confidence"):
            if k in c:
                cur[k] = c[k]
        if c.get("confidence_mix"):
            mix = cur.setdefault("confidence_mix", {"high": 0, "medium": 0, "low": 0})
            for tier in ("high", "medium", "low"):
                mix[tier] += c["confidence_mix"].get(tier, 0)
        if c.get("control_provenance"):
            cur.setdefault("control_provenance", {}).update(c["control_provenance"])
        assessed = cur["controls_passed"] + cur["controls_failed"]
        cur["pass_rate"] = round(100 * cur["controls_passed"] / assessed, 1) if assessed else 0.0


def _ingest_digest_items(became_reachable: List[dict]) -> List[dict]:
    """Shape ingest ``became_reachable`` deltas into digest ``newly_on_path`` items —
    ``{check_id: "VULN-ING[-KEV]:<cve>", severity, on_attack_path: True}`` — so a
    newly-REACHABLE KEV renders in every digest with zero new renderer code."""
    out = []
    for it in became_reachable or []:
        kev = bool(it.get("kev"))
        out.append({
            "check_id": f"{'VULN-ING-KEV' if kev else 'VULN-ING'}:{it.get('cve', '')}",
            "severity": "CRITICAL" if kev else (it.get("severity") or "HIGH"),
            "resource": str(it.get("node_id", "")).split("/")[-1],
            "on_attack_path": True,
        })
    return out


def _rule_dict(r) -> dict:
    """Serialize a ConnectorRule for the API (no secrets involved — rules are config)."""
    if r is None:
        return {}
    return {
        "id": r.id, "connector_id": r.connector_id, "name": r.name, "enabled": r.enabled,
        "priority": r.priority, "min_severity": r.min_severity, "severities": r.severities,
        "sections": r.sections, "check_globs": r.check_globs, "not_check_globs": r.not_check_globs,
        "account_globs": r.account_globs, "on_attack_path": r.on_attack_path,
        "statuses": r.statuses, "frameworks": r.frameworks, "controls": r.controls,
        "min_count": r.min_count, "min_distinct": r.min_distinct, "dedup_mode": r.dedup_mode,
        "throttle_seconds": r.throttle_seconds, "renotify_on_escalation": r.renotify_on_escalation,
        "notify_on_resolve": r.notify_on_resolve, "stop_on_match": r.stop_on_match,
        "connector_ids": r.connector_ids, "tags": r.tags, "message_template": r.message_template,
        "severity_override": r.severity_override, "created_by": r.created_by,
    }


def org_grade_qualification(ov: dict, unscanned: List[str]) -> dict:
    """The organisation's letter grade, or the reason it is withheld — the SAME rule the
    org posture report applies (engine/cnapp_report), so the console and the report can
    never disagree about whether the organisation has a grade.

    A mean score is a fact; a LETTER for the organisation claims every account was graded.
    So the letter is withheld when any scanned account's own grade was withheld (or it has
    none), or when an active account has never completed a scan."""
    score = ov.get("org_posture_score")
    if score is None:
        return {"org_posture_grade": None,
                "org_posture_grade_reason": ov.get("org_posture_reason")
                or "there is no organisation score"}
    rows = ov.get("accounts") or []
    unqualified = [a for a in rows if not a.get("posture_grade")]
    bits = []
    if unqualified:
        bits.append("%d of %d scanned account(s) %s no qualified grade (withheld or unscored)"
                    % (len(unqualified), len(rows), "has" if len(unqualified) == 1 else "have"))
    if unscanned:
        bits.append("%d active account(s) %s never completed a scan"
                    % (len(unscanned), "has" if len(unscanned) == 1 else "have"))
    if bits:
        return {"org_posture_grade": None,
                "org_posture_grade_reason": " and ".join(bits) + ", so a letter for the "
                "organisation would claim more than its scans established"}
    from engine import aws_live_scanner as als
    return {"org_posture_grade": als.score_to_grade(score), "org_posture_grade_reason": None}


def aggregate_overview(payloads: List[dict]) -> dict:
    """Pure fold over per-account serialized scans -> org dashboard numbers."""
    totals = {"PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0}
    accounts, all_paths, all_chokes = [], [], []
    crown_terminals = set()
    for p in payloads:
        s = p.get("summary", {})
        for k in totals:
            totals[k] += int(s.get(k, 0) or 0)
        accounts.append({"account": p.get("account"), "region": p.get("region"),
                         "posture_score": p.get("posture_score"),
                         # None when the account's own grade was withheld (or it has none)
                         "posture_grade": p.get("posture_grade"),
                         "critical_paths": sum(1 for ap in p.get("attack_paths", [])
                                               if ap.get("severity") == "CRITICAL")})
        for ap in p.get("attack_paths", []):
            tagged = dict(ap); tagged["account"] = p.get("account")
            all_paths.append(tagged)
            if ap.get("terminal_kind") == "data":
                crown_terminals.add(ap.get("terminal"))
        for c in p.get("choke_points", []):
            tagged = dict(c); tagged["account"] = p.get("account")
            all_chokes.append(tagged)
    all_paths.sort(key=lambda x: (-int(x.get("score", 0)), str(x.get("terminal", ""))))
    all_chokes.sort(key=lambda x: -float(x.get("weighted_score", 0)))
    n_critical = sum(1 for ap in all_paths if ap.get("severity") == "CRITICAL")
    scores = [a["posture_score"] for a in accounts if a["posture_score"] is not None]
    # No scored account means no posture, not a perfect one. This used to be 100.0, which
    # the console drew as grade A for an organisation nobody had scanned yet (R-36). The
    # withheld figure travels with its reason, so a reader is told why there is no number
    # rather than shown a blank they could read as zero.
    if scores:
        org_score, org_reason = round(sum(scores) / len(scores), 1), None
    elif not payloads:
        org_score, org_reason = None, "no account has a completed scan"
    else:
        org_score, org_reason = None, "no scanned account carries a posture score"
    return {
        "accounts_scanned": len(payloads),
        "summary": totals,
        "org_posture_score": org_score,
        "critical_attack_paths": n_critical,
        "crown_jewels_at_risk": len(crown_terminals),
        "accounts": sorted(accounts, key=lambda a: -(a["critical_paths"] or 0)),
        **capped(all_paths, 10, "top_attack_paths"),
        **capped(all_chokes, 10, "top_choke_points"),
        "org_posture_reason": org_reason,
    }


def _mask_account(a: dict) -> dict:
    """Never leak the secret ref over the API; expose only that one is set."""
    d = dict(a)
    ref = d.pop("external_id_ref", None)
    d["external_id_configured"] = bool(ref)
    return d


def _cross_cloud_ids(res) -> set:
    """Every node id the cross-cloud view names, so each can be given its kind and cloud."""
    ids = set()
    for p in res.paths or ():
        ids.update(p.nodes)
    for e in res.edges or ():
        ids.update((e.source, e.target))
    for e in res.wi_edges or ():
        ids.update((e.service_account, e.managed_identity))
    for b in res.boundaries or ():
        ids.add(b.target)
    for c in res.chokes or ():
        ids.add(c.node_id)
    for row in res.clusters or ():
        ids.add(row.get("cloud_node"))
    for row in list(res.subjects or ()) + list(res.groups or ()):
        ids.add(row.get("node"))
        for k in ("trusted_by", "granted_in", "reaches_admin", "reaches_admin_conditioned"):
            ids.update(row.get(k) or ())
    return ids


#: A service account's address. The project part is a project id, or one of Google's own
#: domains for its agents; either way it ends in gserviceaccount.com.
_GCP_SERVICE_ACCOUNT = re.compile(r"^[a-z0-9][a-z0-9.-]{2,62}@[a-z0-9.-]+\.gserviceaccount\.com$")
_GCP_WORKSPACE_CUSTOMER = re.compile(r"^(my_customer|C[0-9a-z]{4,16})$")


def gcp_scope_problem(kind: str, native: str) -> str:
    """Why this is not a Google Cloud scope the hub can root a connection at, or ''.
    An organization and a folder are numbers; a project is its id or its number, the two
    forms Cloud Asset Inventory takes as a parent."""
    if kind not in ("org", "folder", "project"):
        return "root_scope_kind must be org, folder or project"
    if kind == "project":
        if not re.fullmatch(r"\d{6,20}|[a-z][a-z0-9-]{4,28}[a-z0-9]", native or ""):
            return "the project is named by its project id or its project number"
    elif not re.fullmatch(r"\d{6,20}", native or ""):
        return f"the {kind} is named by its number (digits only)"
    return ""
