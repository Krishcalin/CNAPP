#!/usr/bin/env python3
"""cnapp_server.py — the ASGI entrypoint for the hosted MonitorCloud hub.

    uvicorn cnapp_server:create_app_from_env --factory --host 0.0.0.0 --port 8080

serves the JSON API under ``/api`` and (if built) the React SPA at ``/``. The
``PlatformService`` is wired from environment variables, so the SAME image runs a
single-node sqlite hub or a Postgres HA hub with no code change. Air-gap friendly by
default: no build-time or run-time internet fetch — AWS via VPC endpoints, the vuln bundle
from disk, the SPA from the prebuilt ``frontend/dist``. The one opt-in exception is the live
vuln-signature fetch (CNAPP_VULNDB_LIVE_FETCH, off by default) — public-feed INGRESS only.

Environment:
  CNAPP_DB_URL           state backend URL (default ``sqlite:///data/overwatch.db``;
                         ``postgres://…`` selects Postgres — see aws_state_dialect.parse_state_url).
  CNAPP_STATIC_DIR       built SPA path (default ``frontend/dist``; served only if present).
  CNAPP_HUB_ROLE_ARN     hub role ARN stamped into onboarding launch URLs.
  CNAPP_CFN_TEMPLATE_URL scanner-role CFN template URL for the quick-create link.
  CNAPP_VULN_DB          OSV/EPSS/KEV bundle path (mounted read-only; optional). The JSON
                         scripts/overwatch_vulndb.py builds. With CNAPP_VULNDB_PUBKEY set it
                         loads only if <path>.sig verifies. Without this file and without
                         live fetch the hub holds no signature and matches no CVE, and the
                         Signatures screen and every registry scan say so. Not read when
                         CNAPP_VULNDB_LIVE_FETCH is on.
  CNAPP_VULNDB_LIVE_FETCH  "1" opts INTO a live "update signatures" button that fetches CISA
                         KEV / FIRST.org EPSS / OSV over HTTPS (public INGRESS; off by default;
                         superadmin-gated). Unset keeps the offline signed-bundle-only path.
                         Optional mirrors: CNAPP_VULNDB_OSV_BASE / _EPSS_URL / _KEV_URL; persist
                         the refreshed DB with CNAPP_VULNDB_OUT (+ sign via CNAPP_VULNDB_SIGN_KEY;
                         pin the public key with CNAPP_VULNDB_PUBKEY, and a signed feed that
                         fails to verify is not loaded at start).
  CNAPP_THREAT_INTEL     Threat-intel feed path (CVE->actor/campaign/ransomware + IOC;
                         mounted read-only; optional; Ed25519 via CNAPP_THREAT_INTEL_PUBKEY).
  CNAPP_THREATINTEL_LIVE_FETCH  "1" opts INTO pulling threat intelligence from the sources
                         named below, over HTTPS (INGRESS from the operator's own choice of
                         hosts; off by default; refresh is superadmin-gated; D33). Sources:
                         CNAPP_THREATINTEL_MISP_FEEDS (MISP feed directory URLs, optionally
                         name=url, comma or space separated; _MISP_MAX_EVENTS newest events
                         each, default 50) and CNAPP_THREATINTEL_OPENCTI_URL with
                         CNAPP_THREATINTEL_OPENCTI_TOKEN. Keep the pulls across a restart
                         with CNAPP_THREATINTEL_OUT; refresh on a timer with
                         CNAPP_THREATINTEL_REFRESH_MINUTES (at least 15).
                         Unset uses the curated default pack in engine/.
  CNAPP_PROJECTS         Projects (LBI/MBI/HBI business-impact groupings) as a JSON list, or a
                         path to a JSON file — read-only, config-driven, optional. Shape:
                         [{id,name,tier,workspace_id?,match:{accounts,resource_globs}}]. A
                         project is shown only to its workspace_id (absent = ws-default).
                         Fail-safe (bad → none).
  CNAPP_CONTROLS         Controls (saved-WQL-query-as-Control) as a JSON list, or a path to a
                         JSON file — read-only, config-driven, optional. Shape:
                         [{id,name,query,severity?,section?,description?}]. Fail-safe (bad → none).
  CNAPP_POLICIES         Policies (policy-as-code custom rules) as a JSON list, or a path to a
                         JSON file — read-only, config-driven, optional. Shape:
                         [{id,name,match:{op?,graph?,finding?},severity?,pack?}]. Fail-safe (bad → none).
  CNAPP_REGISTRIES       Non-AWS registry connectors (GHCR/Docker Hub/Harbor/ACR/GAR/Quay/
                         Artifactory/Nexus/MSR-DTR/generic) to agentlessly pull + side-scan, as a
                         JSON list or a path to a JSON file — config-driven, optional,
                         disabled-by-default. Shape: [{connector_id,type,host?,auth?,username?,
                         secret_ref?,images?,repositories?,discover?,max_repositories?,include?,
                         exclude?,config?,workspace_id?}]. Only a member of its workspace_id
                         (absent = ws-default) may list or scan a registry. Fail-safe per entry: a
                         bad entry never pulls and is listed disabled with its config_error; a
                         secret is a secretsmanager://|ssm:// REF, never plaintext.
  CNAPP_ATTESTATION_TRUST  the keys in-toto / SLSA build attestations are verified against
                         (P1.8), as JSON or a path to a JSON file: {"keys": [{name,
                         public_key_pem, keyid?, repos?, builders?, rsa_padding?}]}. Never
                         fetched. Unset: every attestation is recorded and shown UNVERIFIED.
                         Fail-loud: a malformed key stops the hub at start-up.
  CNAPP_SCANNER_ROLE_NAME  spoke role the worker assumes per account (default
                         ``CnappScannerRole``); must match the onboarding template.
  AWS_REGION             region for the AssumeRole call the scan executor makes
                         (falls back to ``AWS_DEFAULT_REGION``, then ``us-east-1``). An
                         account in another partition is assumed in its own home region.
  CNAPP_HUB_PARTITION    AWS partition of the hub's own ambient credentials (default
                         ``aws``; ``aws-us-gov`` for a hub running in GovCloud).
  CNAPP_AWS_PARTITIONS   JSON, the hub's identity in each further partition it serves
                         (P0.9, D16): {"aws-us-gov": {"hub_role_arn", "cfn_template_url",
                         "profile"}}. A partition with no entry is refused at onboarding,
                         never assumed with another partition's credentials.
  CNAPP_MARKETPLACE*     marketplace billing, OFF unless exactly one marketplace's identity is
                         set (hub/cnapp_marketplace_metering.ENV): AWS ``_PRODUCT_CODE``;
                         Azure ``_AZURE_RESOURCE_ID`` + ``_AZURE_PLAN_ID`` + ``_AZURE_CLIENT_ID``;
                         Google ``_GCP_SERVICE_NAME`` + ``_GCP_SECRET_DIR``. The chart
                         deploy/helm/overwatch-hub sets them on the worker only.
  MONITORCLOUD_AIRGAP    "1" documents the sealed posture — no behavioural branch (all
                         optional seams already default off); the runbook enforces it.
  MONITORCLOUD_CLAIM_TTL_HOURS  how long a PENDING onboarding claim (an account id or a
                         root scope uid a workspace named and has not validated yet)
                         lasts before it expires. Whole hours, 1 to 2160; default 168
                         (seven days). An expired claim is renewed by onboarding again
                         (hub/cnapp_claims.py; review 2026-11-22, A-6).

AUTH IS FAIL-CLOSED. A production deployment MUST pass a ``current_principal`` dependency
that maps the authenticated caller (IdP/JWT claims) to a ``cnapp_api.Principal``. Left
unset here, every route returns 403 until real auth is wired — a forgotten auth wiring can
never silently grant access. NEVER ship with a permissive hook.
"""
from __future__ import annotations

import os


def _secret_unconfigured(*_a, **_k):
    # Fail loud (not silent, not plaintext): a real deployment injects a Secrets Manager /
    # SSM Parameter Store resolver. Onboarding refuses until then; reads still serve.
    raise RuntimeError(
        "configure a secret store. Connect secret_writer/secret_reader in build_service() to "
        "your SSM Parameter Store / Secrets Manager. Secrets are stored ONLY as "
        "secretsmanager://|ssm:// refs, never as plaintext.")


def _secret_seams():
    """``(secret_writer, secret_reader)`` for this deployment.

    Configured => AWS Secrets Manager. Unconfigured => the pair above, which
    raises with instructions. Resolved ONCE per build_service() call so a
    misconfiguration surfaces at startup rather than on the first onboarding.
    """
    from hub import cnapp_secrets

    seams = cnapp_secrets.build_from_env()
    if seams is None:
        return _secret_unconfigured, _secret_unconfigured
    return seams


def _load_projects():
    """Load read-only Project defs (LBI/MBI/HBI business-impact groupings) from CNAPP_PROJECTS
    — either a JSON list, or a path to a JSON file. Fail-SAFE: any error → no projects (the
    feature is simply absent, never a server crash). Local env/file read only — no network, so
    the zero-telemetry boundary is untouched. Shape:
    [{id,name,tier,workspace_id?,match:{accounts,resource_globs}}] (workspace_id absent = ws-default)."""
    import json
    raw = os.environ.get("CNAPP_PROJECTS", "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw) if raw.startswith("[") else json.load(open(raw, encoding="utf-8"))
        return [p for p in data if isinstance(p, dict) and p.get("id")]
    except Exception:
        return []


def _load_controls():
    """Load read-only Control defs (saved-WQL-query-as-Control) from CNAPP_CONTROLS — either a
    JSON list, or a path to a JSON file. Fail-SAFE (mirror _load_projects): any error → no
    controls. Local env/file read only. Shape: [{id,name,query,severity?,section?,description?}].
    A def must carry an id AND a dict query to be admitted; the query itself is validated (and
    fail-safe) later by the WQL compiler at read time."""
    import json
    raw = os.environ.get("CNAPP_CONTROLS", "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw) if raw.startswith("[") else json.load(open(raw, encoding="utf-8"))
        return [c for c in data if isinstance(c, dict) and c.get("id") and isinstance(c.get("query"), dict)]
    except Exception:
        return []


def _load_policies():
    """Load read-only Policy defs (policy-as-code custom rules) from CNAPP_POLICIES — a JSON list
    or a path to a JSON file. Fail-SAFE (mirror _load_controls): any error → no policies. Local
    env/file read only. Shape: [{id,name,match:{op?,graph?,finding?},severity?,section?,pack?}].
    A def must carry an id AND a dict match; the rule is fully validated (fail-safe) by the policy
    compiler at read time."""
    import json
    raw = os.environ.get("CNAPP_POLICIES", "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw) if raw.startswith("[") else json.load(open(raw, encoding="utf-8"))
        return [p for p in data if isinstance(p, dict) and p.get("id") and isinstance(p.get("match"), dict)]
    except Exception:
        return []


def _load_registry_connectors():
    """Load non-AWS registry connector defs (Batch 6) from CNAPP_REGISTRIES — a JSON list or a path
    to a JSON file. Fail-SAFE (mirror _load_policies): any error → no connectors. Local env/file
    read only. Shape: [{connector_id,type,host?,auth?,username?,secret_ref?,images?,repositories?}].
    Each entry is fully validated (and fail-safe per-entry) by aws_registry_connectors.parse at
    service init; a malformed entry is simply dropped and never pulls."""
    import json
    raw = os.environ.get("CNAPP_REGISTRIES", "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw) if raw.startswith("[") else json.load(open(raw, encoding="utf-8"))
        return [c for c in data if isinstance(c, dict)]
    except Exception:
        return []


def _load_attestation_trust(env=None):
    """The attestation trust root (P1.8) from ``CNAPP_ATTESTATION_TRUST``: a JSON object
    ``{"keys": [...]}`` or list, or a path to a JSON file. Each key: ``name``,
    ``public_key_pem``, optional ``keyid``, ``repos`` / ``builders`` globs and
    ``rsa_padding``. Unset: no trust root, and every attestation is recorded UNVERIFIED.

    FAIL-LOUD, unlike the display-only loaders above: a trust root that silently dropped a
    malformed key would leave an operator believing attestations are being verified. A
    local env/file read only; no key is ever fetched."""
    import json
    from engine import cnapp_attest
    env = os.environ if env is None else env
    raw = (env.get("CNAPP_ATTESTATION_TRUST") or "").strip()
    if not raw:
        return cnapp_attest.TrustRoot(())
    try:
        data = json.loads(raw) if raw[0] in "[{" else json.loads(_read_text(raw))
    except (OSError, ValueError) as e:
        raise ValueError(f"CNAPP_ATTESTATION_TRUST is neither JSON nor a readable JSON "
                         f"file: {type(e).__name__}") from None
    return cnapp_attest.TrustRoot.from_config(data)


def _read_text(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def _threatintel_refresher():
    """The live threat-intelligence refresher, with its timer started when the environment
    asks for one; None when the hub did not opt in (cnapp_threatintel_refresh.from_env)."""
    from hub import cnapp_threatintel_refresh
    ref = cnapp_threatintel_refresh.from_env()
    if ref is not None:
        ref.start_auto()
    return ref


def _marketplace_settings():
    """Which ONE marketplace this hub bills, decided from the environment by
    ``cnapp_marketplace_metering.settings_from_env``. Unset everywhere is the default and
    bills nothing; two marketplaces, or an incomplete identity, also bills nothing and
    carries a ``problem`` the worker logs."""
    from hub import cnapp_marketplace_metering as mm
    return mm.settings_from_env(os.environ, read_text=_read_text)


def _marketplace_client_factory(settings=None):
    """A lazy client for the ONE configured marketplace, or None when this is not a
    metered listing.

    Returns None — and therefore imports no boto3 and no Azure or Google SDK — unless
    the marketplace's billing identity is complete and unambiguous, so the decision to
    be a metered listing is made once, in one place, and the "off" case cannot
    construct a client by accident.

      * AWS: ``marketplacemetering``, in the region the container runs in (AWS_REGION,
        the same source every other seam here uses).
      * Azure: ``providers.azure_client.MarketplaceMeteringClient`` — a token for the
        application's own managed identity, then the Marketplace Metering Service.
      * Google Cloud: ``providers.gcp_client.MarketplaceReporter`` over the reporting
        secret Google Cloud Marketplace mounts (read when the client is built, and
        never kept on the service).
    """
    st = settings if settings is not None else _marketplace_settings()
    if not st.enabled:
        return None
    if st.marketplace == "aws":
        region = (os.environ.get("AWS_REGION")
                  or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1")

        def factory():
            import boto3                                    # noqa: WPS433
            return boto3.client("marketplacemetering", region_name=region)
        return factory
    if st.marketplace == "azure":
        client_id = st.billing["client_id"]

        def factory():
            from providers import azure_client
            return azure_client.MarketplaceMeteringClient(client_id)
        return factory
    if st.marketplace == "gcp":
        secret_dir = st.billing["secret_dir"]

        def factory():
            from providers import gcp_client
            return gcp_client.MarketplaceReporter.from_secret_dir(secret_dir)
        return factory
    return None


def _validation_seams(base_sessions=None, ambient_partition: str = "aws",
                      client_for_creds=None):
    """``assume_role_fn`` / ``client_factory`` for ``PlatformService.validate_account``, in
    ``cnapp_validate``'s boto3-free contract.

    THE DEFECT THESE CLOSE. ``build_service`` never passed either, so every
    ``POST /accounts/{id}/validate`` called ``None(...)`` inside ``validate_connection``,
    whose deliberately broad ``except`` read the TypeError as a refusal: the verdict was
    UNAUTHORIZED and ``validate_account`` marked the account ``denied``. The onboarding
    wizard's Validate step denied the account it was onboarding. Found while fixing review
    R-54; the same shape as the ``session_factory`` gap below.

    Read-only apart from ``sts:AssumeRole`` itself, the same calls the scan's session
    factory makes. boto3 is imported per call, so building the service imports nothing.

    PER-CONNECTION SOVEREIGNTY (P0.9, D16). The role ARN's partition picks the hub
    identity: the ambient credentials for ``ambient_partition``, ``base_sessions[p]``
    (a session, or a zero-argument factory returning a fresh one) for any other, and a
    ``PartitionNotConfigured`` refusal — raised before any call — when there is none.
    Outside commercial, STS is pinned to the region's own regional endpoint.
    ``client_for_creds(creds, service, region, endpoint_url)`` replaces the boto3 client
    built from assumed credentials, for tests that drive this through tests/_fake_aws."""
    from engine import aws_partition
    from hub.cnapp_worker import PartitionNotConfigured
    sessions = dict(base_sessions or {})

    def _base(partition):
        base = sessions.get(partition)
        if base is None:
            if partition != ambient_partition:
                raise PartitionNotConfigured(
                    f"no hub identity is configured for AWS partition {partition}")
            import boto3                                # noqa: WPS433
            return boto3
        return base() if callable(base) and not hasattr(base, "client") else base

    def _endpoint(service, region):
        if service == "sts" and aws_partition.partition_for_region(region) \
                != aws_partition.COMMERCIAL:
            return {"endpoint_url": aws_partition.sts_endpoint(region)}
        return {}

    def assume_role_fn(role_arn, external_id, session_name, region):
        kwargs = {"RoleArn": role_arn, "RoleSessionName": session_name}
        if external_id:
            kwargs["ExternalId"] = external_id
        base = _base(aws_partition.partition_of_arn(role_arn))
        return base.client("sts", region_name=region, **_endpoint("sts", region)) \
            .assume_role(**kwargs)["Credentials"]

    def client_factory(creds, service, region):
        if creds is None:                               # the hub's own identity
            return _base(aws_partition.partition_for_region(region)).client(
                service, region_name=region, **_endpoint(service, region))
        if client_for_creds is not None:
            return client_for_creds(creds, service, region,
                                    _endpoint(service, region).get("endpoint_url"))
        import boto3                                    # noqa: WPS433
        return boto3.client(service, region_name=region,
                            aws_access_key_id=creds["AccessKeyId"],
                            aws_secret_access_key=creds["SecretAccessKey"],
                            aws_session_token=creds["SessionToken"],
                            **_endpoint(service, region))
    return assume_role_fn, client_factory


def _aws_partitions_from_env(env=None):
    """``CNAPP_AWS_PARTITIONS`` -> ({partition: {hub_role_arn, cfn_template_url}},
    {partition: base-session factory}), and ``CNAPP_HUB_PARTITION`` (default ``aws``), the
    partition of the hub's own ambient credentials.

    The variable is a JSON object, one entry per partition the hub serves beyond its own:

        {"aws-us-gov": {"hub_role_arn": "arn:aws-us-gov:iam::<HUB>:role/CnappHubRole",
                        "cfn_template_url": "<the template's URL in a GovCloud S3 bucket>",
                        "profile": "overwatch-govcloud"}}

    ``profile`` names the AWS shared-config profile holding the hub's credentials IN THAT
    partition. FAIL-LOUD: an entry missing any of the three, an unknown partition, or a hub
    role from another partition stops the hub at start-up, because a half-configured
    partition is discovered otherwise only when a customer's first scan fails. Each scan
    gets a fresh ``boto3.Session``; no credential is cached across scans or partitions."""
    import json
    from engine import aws_partition
    env = os.environ if env is None else env
    ambient = env.get("CNAPP_HUB_PARTITION") or aws_partition.COMMERCIAL
    aws_partition.get(ambient)
    raw = (env.get("CNAPP_AWS_PARTITIONS") or "").strip()
    config, sessions = {}, {}
    if not raw:
        return config, sessions, ambient
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise ValueError(f"CNAPP_AWS_PARTITIONS is not JSON: {e}") from None
    if not isinstance(doc, dict):
        raise ValueError("CNAPP_AWS_PARTITIONS must be a JSON object keyed by partition")
    for partition, entry in doc.items():
        aws_partition.get(partition)
        entry = entry if isinstance(entry, dict) else {}
        missing = [k for k in ("hub_role_arn", "cfn_template_url", "profile")
                   if not str(entry.get(k) or "").strip()]
        if missing:
            raise ValueError(f"CNAPP_AWS_PARTITIONS[{partition}] is missing {missing}")
        if aws_partition.partition_of_arn(entry["hub_role_arn"]) != partition:
            raise ValueError(f"CNAPP_AWS_PARTITIONS[{partition}].hub_role_arn is not a "
                             f"{partition} ARN")
        config[partition] = {"hub_role_arn": entry["hub_role_arn"],
                             "cfn_template_url": entry["cfn_template_url"]}

        def factory(profile=entry["profile"]):
            import boto3                                # noqa: WPS433
            return boto3.Session(profile_name=profile)
        sessions[partition] = factory
    return config, sessions, ambient


def federation_facts_enabled(raw) -> bool:
    """Whether the hub's AWS scans record each role's federation trusts. On unless
    CNAPP_AWS_FEDERATION_FACTS says off: unset, empty or any other value keeps it on,
    because the failure this guards is a cross-cloud view that is quietly incomplete."""
    return str(raw or "").strip().lower() not in ("0", "false", "no", "off")


def identity_center_enabled(raw) -> bool:
    """Whether the hub's AWS scans read IAM Identity Center's groups and assignments. On
    unless CNAPP_AWS_IDENTITY_CENTER says off, as federation facts are (contract v2)."""
    return federation_facts_enabled(raw)


def build_service():
    """Construct the PlatformService from env. Multi-tenant + metered; fail-closed auth
    is applied at the API layer, not here."""
    from store import aws_state
    from store import cnapp_backend
    from hub import cnapp_connectors
    from hub import cnapp_application
    from hub import cnapp_customcontrol
    from hub import cnapp_customframework
    from hub import cnapp_correlationrule
    from hub import cnapp_metering
    from hub import cnapp_registry
    from hub import cnapp_consent
    from hub import cnapp_federation
    from hub import cnapp_scopes
    from hub import cnapp_secrets
    from hub import cnapp_service
    from hub import cnapp_vulndb_refresh
    from hub import cnapp_worker
    from hub import cnapp_workspace
    from hub import cnapp_workflow_store

    db_url = os.environ.get("CNAPP_DB_URL", "sqlite:///data/overwatch.db")
    # check_same_thread=False: FastAPI serves sync routes from a threadpool; the backend's
    # reentrant lock serializes every access (mirrors AccountRegistry.open).
    be = cnapp_backend.backend_for(db_url, check_same_thread=False)   # connect + migrate + seed
    reg = cnapp_registry.AccountRegistry(be)
    # Resolved ONCE, which is what _secret_seams' docstring already promised: it was
    # called twice below, so build_from_env ran twice per build.
    secret_writer, secret_reader = _secret_seams()
    # P0.9 / D16: the hub's identity in each AWS partition beyond its own (GovCloud,
    # China). Fail-loud on a half-configured entry, so it is found at start-up.
    aws_partitions, partition_sessions, ambient = _aws_partitions_from_env()
    assume_role_fn, client_factory = _validation_seams(partition_sessions, ambient)
    marketplace = _marketplace_settings()
    # The static signature bundle (CNAPP_VULN_DB). A file that does not load is no bundle,
    # with the reason kept for the Signatures screen.
    offline_bundle, offline_source = cnapp_vulndb_refresh.offline_bundle_from_env()
    svc = cnapp_service.PlatformService(
        registry=reg,
        # Persisted, so a hub restart no longer blanks every screen that renders a
        # scan. The in-memory store is still the right thing in tests and the
        # sample-mode generators, which build a service per process.
        results=cnapp_service.BackendResultStore(be),
        hub_role_arn=os.environ.get("CNAPP_HUB_ROLE_ARN", ""),
        cfn_template_url=os.environ.get("CNAPP_CFN_TEMPLATE_URL", ""),
        # AWS Secrets Manager when CNAPP_SECRETS_BACKEND says so, otherwise the
        # fail-loud placeholders below. Unconfigured stays a REFUSAL rather than a
        # fallback: a hub that quietly kept plaintext, or silently dropped the
        # write, would be worse than one that will not onboard.
        secret_writer=secret_writer,
        secret_reader=secret_reader,
        # THE SEAM THE SCAN EXECUTOR RUNS ON. `session_factory` is Optional and
        # defaulted to None here, so every queued job died on `'NoneType' object is
        # not callable` — and, until the guard in cnapp_worker.run_scan_job, took
        # the customer's account to 'denied' with it. cnapp_worker.make_session_factory
        # says in its own docstring that it is "imported by the API wiring"; this is
        # that wiring, and nothing imported it before.
        session_factory=cnapp_worker.make_session_factory(
            reg, secret_reader,
            role_name=os.environ.get("CNAPP_SCANNER_ROLE_NAME", "CnappScannerRole"),
            region=(os.environ.get("AWS_REGION")
                    or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"),
            base_sessions=partition_sessions, ambient_partition=ambient),
        aws_partitions=aws_partitions,
        # THE SEAMS VALIDATION RUNS ON (POST /accounts/{id}/validate). Left None, every
        # Validate read the TypeError as a refusal and denied the account (_validation_seams).
        assume_role_fn=assume_role_fn,
        client_factory=client_factory,
        state=aws_state.StateStore(be),
        # Threat-intel feed: CNAPP_THREAT_INTEL points at an operator feed (optionally
        # Ed25519-signed via CNAPP_THREAT_INTEL_PUBKEY, mounted read-only); unset uses
        # the curated default pack shipped in engine/. No egress either way.
        threat_intel=os.environ.get("CNAPP_THREAT_INTEL") or None,
        threat_intel_pubkey=os.environ.get("CNAPP_THREAT_INTEL_PUBKEY") or None,
        # Opt-in LIVE vuln-signature fetch (CISA KEV / EPSS / OSV). None unless the
        # deployment sets CNAPP_VULNDB_LIVE_FETCH=1 — air-gapped/offline hubs leave it unset
        # and keep the signed-bundle-only path (CNAPP_VULN_DB). See engine/aws_vulnfeed_fetch.
        vulndb_refresher=cnapp_vulndb_refresh.from_env(),
        vuln_bundle=offline_bundle, vuln_bundle_source=offline_source,
        # Opt-in LIVE threat intelligence from operator-configured MISP feeds and an OpenCTI
        # platform (D33). None unless CNAPP_THREATINTEL_LIVE_FETCH=1 names a source; the
        # curated pack above is then all there is, with no egress.
        threatintel_refresher=_threatintel_refresher(),
        # AWS scans record each role's OIDC federation trusts on the graph, so the
        # cross-cloud view matches a role to an Azure, Google Cloud or Kubernetes identity
        # exactly. ON by default (the hub since the owner's delegation of 2026-11-17, the
        # scanner and CLI since contract v2): without it the view can only call itself
        # incomplete. It is one additive prop on role nodes and changes no finding, score
        # or report. CNAPP_AWS_FEDERATION_FACTS=0 turns it off.
        aws_federation_facts=federation_facts_enabled(
            os.environ.get("CNAPP_AWS_FEDERATION_FACTS")),
        # AWS scans read IAM Identity Center's groups and account assignments (in the
        # management or delegated-administrator account), so the cross-cloud view can
        # follow an Entra group into the roles Identity Center provisions for it. ON since
        # contract v2 (decision #7); CNAPP_AWS_IDENTITY_CENTER=0 turns it off. A scanner
        # role deployed from an older template lacks the three explicit grants
        # (SecurityAudit carries them); the scan records that refusal as a gap.
        aws_identity_center=identity_center_enabled(
            os.environ.get("CNAPP_AWS_IDENTITY_CENTER")),
        workspaces=cnapp_workspace.WorkspaceStore(be),
        # A-6: how long a pending onboarding claim lasts before it expires
        # (MONITORCLOUD_CLAIM_TTL_HOURS, default 168). A bad value stops the hub here.
        claim_ttl_seconds=cnapp_backend.claim_ttl_seconds(os.environ),
        metering=cnapp_metering.MeteringStore(be),
        connectors=cnapp_connectors.ConnectorStore(be),
        projects=_load_projects(),
        controls=_load_controls(),
        # Authored controls (v16) share the SAME backend as every other store, so a
        # deployment gets one connection pool rather than a second one per feature.
        custom_controls=cnapp_customcontrol.CustomControlStore(be),
        custom_frameworks=cnapp_customframework.CustomFrameworkStore(be),
        correlation_rules=cnapp_correlationrule.CorrelationRuleStore(be),
        # v34 (parity plan P0.5): finding workflow rules, custom statuses and annotations.
        workflow=cnapp_workflow_store.WorkflowStore(be),
        applications=cnapp_application.ApplicationStore(be),
        # v27: non-AWS cloud connections + scopes (AWS accounts stay in the registry).
        # A connection's credential_ref must be one this deployment's backend resolves.
        scopes=cnapp_scopes.ScopeStore(
            be, resolvable_schemes=cnapp_secrets.resolvable_schemes()),
        # Azure onboarding (Phase 1, Azure slice 3): one MonitorCloud app registration per
        # cloud, the console URL Microsoft redirects back to, and how the hub signs in as
        # the app: keyless through AWS outbound federation (the default), or a certificate
        # behind a secret ref. Nothing here calls AWS or Entra until a session is opened.
        consents=cnapp_consent.ConsentStore(be),
        azure_apps={env: os.environ[f"CNAPP_AZURE_CLIENT_ID_{env.upper()}"]
                    for env in ("public", "usgov", "china")
                    if os.environ.get(f"CNAPP_AZURE_CLIENT_ID_{env.upper()}")},
        azure_consent_redirect=os.environ.get("CNAPP_AZURE_CONSENT_REDIRECT_URI", ""),
        azure_auth=({"method": "certificate",
                     "credential_ref": os.environ.get("CNAPP_AZURE_CERT_REF") or None}
                    if os.environ.get("CNAPP_AZURE_CREDENTIAL") == "certificate"
                    else {"method": "federated_credential"}),
        azure_assertion=(None if os.environ.get("CNAPP_AZURE_CREDENTIAL") == "certificate"
                         else cnapp_federation.AwsWebIdentityAssertion(
                             cnapp_federation.default_sts_factory(
                                 os.environ.get("AWS_REGION") or None))),
        # The same AWS-signed token, minted per pool provider, is the hub's keyless way
        # into Google Cloud. CNAPP_GCP_KEYLESS=0 turns it off for a hub that is not in AWS.
        gcp_assertion=(None if os.environ.get("CNAPP_GCP_KEYLESS", "1").strip().lower()
                       in ("0", "false", "no", "off")
                       else cnapp_federation.GcpAssertions(
                           cnapp_federation.default_sts_factory(
                               os.environ.get("AWS_REGION") or None))),
        policies=_load_policies(),
        registry_connectors=_load_registry_connectors(),
        # P1.8: the keys build attestations are verified against. Configuration only.
        attestation_trust=_load_attestation_trust(),
        # ── Marketplace metering (AWS, Azure or Google Cloud): OPT-IN, exactly one ──
        # Only a METERED listing carries a marketplace billing identity (an AWS product
        # code; the Azure extension's resource id, plan id and identity; the Google
        # service name and reporting secret). None — the default, and what an
        # air-gapped, contract, private-offer or OpenShift deployment leaves it as —
        # keeps the emitter dormant and makes the client factory unreachable, so no
        # marketplace client is ever constructed. Two at once also keeps it dormant.
        marketplace_product_code=(marketplace.billing.get("product_code", "")
                                  if marketplace.marketplace == "aws" else ""),
        marketplace_settings=marketplace,
        marketplace_client=_marketplace_client_factory(marketplace),
    )
    # The one Backend this service was built on. Exposed so an auth provider (or any
    # other add-on store) shares this connection/pool instead of opening a second one
    # against the same database — two pools would double the connection count and,
    # on sqlite, contend for the same file lock.
    svc.backend = be
    return svc


def create_app_from_env(*, service=None, current_principal=None):
    """Build the hosted ASGI app. ``uvicorn cnapp_server:create_app_from_env --factory``.
    ``current_principal`` defaults to None ⇒ fail-closed (every route 403) until a real
    IdP dependency is injected."""
    from hub import cnapp_api
    svc = service if service is not None else build_service()
    static_dir = os.environ.get("CNAPP_STATIC_DIR", os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend", "dist"))
    return cnapp_api.create_hosted_app(svc, static_dir=static_dir,
                                       current_principal=current_principal)


def create_app(*, service=None):
    """The image's entry point: pick the auth provider from ``CNAPP_AUTH_MODE``.

        local  -> create_app_with_local_auth  (built-in users; self-hosted)
        idp    -> create_app_from_env         (fail-closed until a principal is
                                               injected by your own factory)

    WHY THIS EXISTS. The image used to default to ``create_app_from_env``, whose
    ``current_principal`` is None => EVERY ROUTE 403. That is safe, but it is
    silent: a fresh deployment looks like a broken permissions setup rather than
    an unconfigured one, and the only way to find out is to read the source. An
    unset mode now stops the process with a message naming the choice.

    Both factories above keep their exact previous behaviour; this only chooses.
    """
    mode = (os.environ.get("CNAPP_AUTH_MODE") or "").strip().lower()
    if mode == "local":
        return create_app_with_local_auth(service=service)
    if mode == "idp":
        return create_app_from_env(service=service)
    raise SystemExit(
        "CNAPP_AUTH_MODE is not set. Choose how this hub authenticates:\n"
        "  CNAPP_AUTH_MODE=local  built-in users; bootstrap the first admin with\n"
        "                         OVERWATCH_BOOTSTRAP_USER / _PASSWORD\n"
        "  CNAPP_AUTH_MODE=idp    you inject current_principal from your own IdP\n"
        "                         (uvicorn hub.cnapp_server:create_app_from_env)\n"
        "The hub will not start, because it would otherwise answer 403 on every route.")


def create_app_with_local_auth(*, service=None):
    """The hosted app with the BUILT-IN local authentication provider wired in.

    `create_app_from_env` above stays fail-closed and unchanged. This is a second,
    explicit entrypoint for a self-hosted install with no IdP in front of it:

        uvicorn cnapp_server:create_app_with_local_auth --factory

    It is not a "permissive hook" in the sense the module docstring warns about —
    every request must present a valid session cookie, and an unauthenticated one
    still resolves to an empty Principal, which is deny-all. What it adds is a way
    to OBTAIN that session. An operator who authenticates at their own edge keeps
    using `create_app_from_env` and injects their IdP dependency instead.

    The first administrator comes from MONITORCLOUD_BOOTSTRAP_USER /
    MONITORCLOUD_BOOTSTRAP_PASSWORD, applied once against an empty user table. There is
    no default credential and nothing is printed — see cnapp_authn.bootstrap_admin.
    """
    from hub import cnapp_api
    from hub import cnapp_authn
    from hub import cnapp_authn_api
    from hub import cnapp_sso
    from hub import cnapp_sso_api
    from hub import cnapp_workspace

    svc = service if service is not None else build_service()
    backend = getattr(svc, "backend", None)
    if backend is None:                       # a caller-supplied service (tests)
        raise RuntimeError("service was built without an exposed backend; "
                           "pass one built by build_service()")
    store = cnapp_authn.UserStore(backend)
    workspaces = svc.workspaces if getattr(svc, "workspaces", None) is not None         else cnapp_workspace.WorkspaceStore(backend)
    cnapp_authn.bootstrap_admin(store, workspaces)
    # Single sign-on (P0.3) rides on the same sessions and the same directory. It is
    # inert until a superadmin configures and enables an identity provider; the client
    # secret goes through the deployment's secret store like every other secret here.
    sso = cnapp_sso.SsoService(
        cnapp_sso.SsoStore(backend), store, workspaces,
        secret_reader=getattr(svc, "secret_reader", None),
        secret_writer=getattr(svc, "secret_writer", None))

    def configure(api):
        cnapp_authn_api.add_auth_routes(
            api, store, workspaces, password_login_allowed=sso.password_login_allowed,
            sso_policy=sso.get_policy)
        cnapp_sso_api.add_sso_routes(api, store, workspaces, sso)

    static_dir = os.environ.get("CNAPP_STATIC_DIR", os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend", "dist"))
    return cnapp_api.create_hosted_app(
        svc, static_dir=static_dir,
        current_principal=cnapp_authn_api.session_principal_dependency(store, workspaces),
        configure_api=configure,
    )


if __name__ == "__main__":                                 # pragma: no cover - manual run
    import uvicorn
    uvicorn.run(create_app_from_env(), host=os.environ.get("HOST", "0.0.0.0"),
                port=int(os.environ.get("PORT", "8080")))
