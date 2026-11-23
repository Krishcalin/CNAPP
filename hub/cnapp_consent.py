#!/usr/bin/env python3
"""cnapp_consent.py — admin-consent requests, the only way a tenant is bound to a workspace
(Phase 1, Azure slice 3, of docs/MULTICLOUD_ROADMAP.md; §6.1 "Onboarding").

MonitorCloud reaches an Azure tenant as a multi-tenant Entra app, one registration per cloud
(Public, US Government, China). A customer's Global Administrator grants it read access by
ADMIN CONSENT: the hub hands the console a consent link, Microsoft asks the administrator,
and the browser comes back to the console with the tenant's id and the ``state`` the hub
put in the link. The console then asks the hub to complete the request.

THE STATE IS THE BINDING. A multi-tenant app can obtain tokens for every tenant that ever
consented to it, so "the redirect says tenant X" proves only that someone consented in X.
What ties X to THIS workspace is the state: a random nonce issued to one workspace,
usable once, that expires (``TTL_SECONDS``). Taking it is a compare-and-set, so two
completions racing with one state cannot both win, and a state issued to another
workspace answers exactly as an unknown one does.

What it does not prove, and what bounds it: the redirect is not signed by Microsoft, so a
workspace holding a fresh state could name a tenant that consented for someone else. A
tenant can be connected once only (``cloud_connections.root_scope_uid`` is unique), and the
first scan's token must be for that tenant. Checking the consent event in the tenant's own
audit log, after the state was issued, would close it; that needs a real tenant to build
against, so it is recorded in the roadmap rather than guessed.
"""
from __future__ import annotations

import re
import secrets
from typing import Optional
from urllib.parse import quote, urlencode

from engine import cnapp_endpoints

TTL_SECONDS = 900
#: The Azure roles a customer grants MonitorCloud's service principal after consent (consent
#: grants Graph permissions only): Reader, which Resource Graph needs (deploy/azure).
AZURE_ARM_ROLES = ("Reader",)
_GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
_COLS = ("state", "workspace_id", "provider", "environment", "created_by", "created_at",
         "expires_at", "used_at", "connection_id")


class ConsentError(ValueError):
    """A consent request that cannot be completed. ``status`` is the HTTP status the API
    answers with: 404 unknown (or another workspace's), 409 used, 410 expired, 400 refused."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def is_tenant_id(value: str) -> bool:
    return bool(_GUID.match(str(value or "")))


def azure_consent_url(environment: str, client_id: str, redirect_uri: str, state: str) -> str:
    """The admin-consent link for the MonitorCloud app in ``environment``: that cloud's own
    login host, consenting to the app's Microsoft Graph permissions (``.default``)."""
    env = cnapp_endpoints.get("azure", environment)
    query = urlencode({"client_id": client_id,
                       "scope": f"https://{env.directory[0]}/.default",
                       "redirect_uri": redirect_uri, "state": state}, quote_via=quote)
    return f"https://{env.token[0]}/organizations/v2.0/adminconsent?{query}"


class ConsentStore:
    def __init__(self, backend, *, now=None):
        import time
        self._be = backend
        self._now = now or (lambda: int(time.time()))

    def create(self, workspace_id: str, provider: str, environment: str, *,
               created_by: str = "", ttl: int = TTL_SECONDS) -> dict:
        ts = int(self._now())
        state = secrets.token_urlsafe(32)
        self._be.execute(
            "INSERT INTO consent_requests(state, workspace_id, provider, environment, "
            "created_by, created_at, expires_at) VALUES(?,?,?,?,?,?,?)",
            (state, workspace_id, provider, environment, created_by or None, ts, ts + int(ttl)))
        return self.get(state)

    def get(self, state: str) -> Optional[dict]:
        r = self._be.query_one("SELECT %s FROM consent_requests WHERE state = ?"
                               % ", ".join(_COLS), (state,))
        return dict(r) if r else None

    def take(self, state: str, workspace_id: str, *, provider: str) -> dict:
        """Use ``state`` once, for ``workspace_id`` and ``provider``, before it expires;
        ConsentError otherwise. A request that is not the caller's is not consumed."""
        rec = self.get(state)
        if rec is None or rec["workspace_id"] != workspace_id or rec["provider"] != provider:
            raise ConsentError(404, "unknown consent request")
        now = int(self._now())
        if rec["used_at"] is not None:
            raise ConsentError(409, "this consent request has already been used")
        if now > rec["expires_at"]:
            raise ConsentError(410, "this consent request has expired; start again")
        res = self._be.execute("UPDATE consent_requests SET used_at = ? WHERE state = ? "
                               "AND used_at IS NULL", (now, state))
        if res.rowcount != 1:
            raise ConsentError(409, "this consent request has already been used")
        return self.get(state)

    def bind(self, state: str, connection_id: str) -> None:
        self._be.execute("UPDATE consent_requests SET connection_id = ? WHERE state = ?",
                         (connection_id, state))
