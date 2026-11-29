#!/usr/bin/env python3
"""cnapp_service_onboarding.py: connecting a cloud that is not AWS to the hub.

Mixed into ``cnapp_service.PlatformService``. One method per provider, each checking
what it was given before anything is stored:

  * ``connect_gcp``: a service account, keyless where the hub can be;
  * ``connect_oracle``: an API key;
  * ``connect_kubernetes``: a registered token;
  * ``start_azure_consent`` / ``complete_azure_consent``: admin consent, bound by the
    state nonce.

``gcp_scope_problem`` and the two Google Cloud patterns moved here with their only user;
``cnapp_service`` re-exports them. The console reads the patterns from this file
(``frontend/src/lib/gcpOnboarding.test.ts``).

AWS onboarding (``onboard_account``), ``validate_connection`` and the scope scan and
schedule methods stay in ``cnapp_service``: they are the core scan path.
"""
from __future__ import annotations

import json
import re

from engine import cnapp_ref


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


class CloudOnboardingService:
    """The Google Cloud, Oracle, Kubernetes and Azure onboarding methods of PlatformService.

    Expects these attributes from the class it is mixed into: ``azure_apps``,
    ``azure_auth``, ``azure_consent_redirect``, ``consents``, ``gcp_assertion``,
    ``k8s_transport_factory``, ``scopes``, ``secret_writer``.
    """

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
        # A-6: ScopeConflict here, before the key is stored, when the scope cannot be
        # claimed; a suffix when another workspace holds it without having validated, so
        # this key never overwrites the holder's (``claim_secret_suffix``).
        suffix = self.claim_secret_suffix(root, workspace_id)
        if method == "service_account_key":
            try:
                ref = self.secret_writer(f"gcp-{kind}-{native}{suffix}", raw)
            except Exception as e:                            # noqa: BLE001
                # The writers never put the value in their messages (hub/cnapp_secrets).
                raise ValueError(f"the key could not be stored: {e}") from None
        return self.claim_connection(workspace_id, {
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
        suffix = self.claim_secret_suffix(root, workspace_id)         # A-6, as connect_gcp
        try:
            ref = self.secret_writer(f"oracle-tenancy-{tenancy}{suffix}", key)
        except Exception as e:                                # noqa: BLE001
            # The writers never put the value in their messages (hub/cnapp_secrets).
            raise ValueError(f"the key could not be stored: {e}") from None
        return self.claim_connection(workspace_id, {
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
        suffix = self.claim_secret_suffix(root, workspace_id)         # A-6, as connect_gcp
        try:
            ref = self.secret_writer(f"k8s-{cluster.uid}{suffix}",
                                     json.dumps({"token": token, "ca_pem": pem}))
        except Exception as e:                            # noqa: BLE001
            # The writers never put the value in their messages (hub/cnapp_secrets).
            raise ValueError(f"the token could not be stored: {e}") from None
        return self.claim_connection(workspace_id, {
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
        # A-6: the redirect's tenant is what the caller posted, so consent is a claim like
        # any other: pending until the hub reads the tenant, and a claim without a
        # connection when another workspace holds the tenant's record unvalidated.
        conn = self.claim_connection(workspace_id, {
            "provider": "azure", "environment": rec["environment"],
            "root_scope_kind": "tenant", "root_scope_native_id": tenant,
            "auth_method": self.azure_auth.get("method") or "federated_credential",
            "credential_ref": self.azure_auth.get("credential_ref"),
            "trust_binding": {"tenant_id": tenant, "client_id": client_id},
            "display_name": f"Azure tenant {tenant}"}, created_by=created_by)
        if conn.get("connection_id"):
            self.consents.bind(state, conn["connection_id"])
        return conn
