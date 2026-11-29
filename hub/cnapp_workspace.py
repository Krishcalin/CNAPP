#!/usr/bin/env python3
"""cnapp_workspace.py — multi-tenancy control plane store (Phase-4 Slice-1).

A ``WorkspaceStore`` over the shared ``cnapp_backend.Backend`` (sqlite | Postgres),
parallel to ``AccountRegistry`` / ``ConnectorStore``. Owns the ``workspaces`` /
``workspace_members`` / ``platform_admins`` tables plus the read helpers the RBAC
isolation gate needs (``workspace_of_account`` / ``principal_memberships`` /
``is_platform_admin``). The account<->workspace binding (``workspace_accounts``) is
WRITTEN by ``AccountRegistry.bind_account`` (so onboarding binds in the same txn as the
account upsert) and READ here for isolation.

It is NOT the request-time RBAC authority — the injected ``current_principal`` hook (IdP
claims) is. This store backs member management, the workspace registry, and a DB
fallback. Pure + dual-dialect + offline-testable over an injected Backend.
"""
from __future__ import annotations

from typing import Dict, List, Optional

# ── roles ────────────────────────────────────────────────────────────────────
# FOUR TIERS, STRICTLY ORDERED. Each is a superset of the one below, which is
# what makes a single rank comparison a sound authorisation test — a role that
# could do something a lower role cannot NOT do would need a capability set
# instead, and every check in cnapp_api.py would have to change shape.
#
#   auditor   read-only. Sees everything in the workspace, changes nothing.
#   ingest    auditor + POST an SBOM/scan document. A CI/CD MACHINE tier, so a
#             leaked pipeline token cannot onboard or scan.
#   analyst   ingest + operate the product: run scans, refresh vulns and
#             detections, preview digests. Cannot change what the product is
#             POINTED AT or where its findings are SENT.
#   admin     analyst + configuration and outbound: onboard/validate accounts,
#             set schedules, create delivery connectors, send notifications,
#             and grant roles — including admin.
#
# `viewer` is the ORIGINAL name for auditor and is still accepted and still
# stored, because rows written before this exist and rewriting a live
# authorisation column is not a migration worth risking. `normalise_role` maps
# it; `ROLE_RANK` ranks both identically.
AUDITOR, INGEST, ANALYST, ADMIN = "auditor", "ingest", "analyst", "admin"
LEGACY_VIEWER = "viewer"

#: Accepted on write. `viewer` is kept for compatibility, not offered.
#: PUBLIC because the API layer must derive its request validation from it — a
#: second, hand-written copy of this tuple is how `auditor` and `analyst` came
#: to be unreachable through POST /workspaces/{id}/members while both were
#: perfectly valid here and offered by GET /roles.
ACCEPTED_ROLES = (AUDITOR, LEGACY_VIEWER, INGEST, ANALYST, ADMIN)

#: What an operator may CHOOSE. `viewer` is deliberately absent: it is an alias
#: nobody should be creating new rows with.
ASSIGNABLE_ROLES = (AUDITOR, INGEST, ANALYST, ADMIN)

ROLE_RANK = {AUDITOR: 1, LEGACY_VIEWER: 1, INGEST: 2, ANALYST: 3, ADMIN: 4}

ROLE_DESCRIPTIONS = {
    AUDITOR: "Read-only. Sees every finding, path and report. Changes nothing.",
    INGEST: ("Machine tier for CI/CD. Reads, and may POST an SBOM or scan "
             "document. Cannot onboard accounts or start scans."),
    ANALYST: ("Operates the product: runs scans, refreshes vulnerabilities and "
              "detections. Cannot change what is scanned or where findings go."),
    ADMIN: ("Full control of the workspace, including granting roles and "
            "creating other admins."),
}


def normalise_role(role: str) -> str:
    """`viewer` -> `auditor`; everything else unchanged.

    Applied on READ so the console and the API speak one vocabulary, while the
    database keeps whatever was written to it.
    """
    return AUDITOR if role == LEGACY_VIEWER else role
_WS_STATUS = ("active", "suspended", "archived")
_MEMBER_STATUS = ("active", "invited", "disabled")

# ── workspace status (review 2026-11-22, A-3; decided 2026-11-29) ────────────
# The status was stored and enforced nowhere. What each one means now:
#
#   suspended  the workspace stays READABLE. Every write and every scan is refused:
#              mutating routes, on-demand scans, the scheduler, the worker, and every
#              outbound delivery (connectors, report schedules, ticket sync, pulls).
#   archived   everything is refused, reads included. Only the platform administrator's
#              workspace management routes still answer, because that is how it is
#              restored.
#
# A platform administrator is not exempt inside the workspace: they restore it first.
ACTIVE, SUSPENDED, ARCHIVED = _WS_STATUS

#: The sentence every refusal carries. It starts with ``workspace <status>`` so a client
#: can tell the two apart from a role refusal without parsing more than that.
STATUS_REASONS = {
    SUSPENDED: ("workspace suspended: it can still be read, and every change, scan and "
                "delivery is refused until a platform administrator restores it"),
    ARCHIVED: ("workspace archived: nothing in it can be read or changed until a platform "
               "administrator restores it"),
}


def status_refusal(status: Optional[str], *, write: bool) -> Optional[str]:
    """Why a request is refused in a workspace of this status, or None when it may go on.
    ``write`` is True for anything that changes the workspace, scans for it or sends
    from it. An unknown status refuses everything: the CHECK constraint admits three, so
    a fourth is a value this code was not written for."""
    if status in (None, ACTIVE):
        return None
    if status == SUSPENDED:
        return STATUS_REASONS[SUSPENDED] if write else None
    return STATUS_REASONS.get(status, f"workspace {status}: it is not active")


class WorkspaceInactive(Exception):
    """A write, a scan or a delivery was asked of a workspace that is suspended or
    archived. Carries the sentence for the caller and the status for the API's header."""

    def __init__(self, workspace_id: str, status: str, reason: str):
        super().__init__(reason)
        self.workspace_id, self.status, self.reason = workspace_id, status, reason


class WorkspaceStore:
    def __init__(self, backend):
        self._be = backend

    # ── workspaces ────────────────────────────────────────────────────────────
    def _slug_taken(self, slug: Optional[str], *, exclude_ws: Optional[str] = None) -> bool:
        """Is ``slug`` already used by a DIFFERENT workspace? Pre-checks the UNIQUE(slug)
        index so a duplicate raises a clean ValueError instead of a dialect-specific
        IntegrityError (a 500) at the DB layer."""
        if not slug:
            return False
        r = self._be.query_one("SELECT workspace_id FROM workspaces WHERE slug=?", (slug,))
        return r is not None and dict(r)["workspace_id"] != exclude_ws

    def create_workspace(self, workspace_id: str, *, name: str = "", slug: Optional[str] = None,
                         plan: Optional[str] = None, now_epoch: int) -> Optional[Dict]:
        """Create a workspace (create-once: ON CONFLICT DO NOTHING). Use
        ``update_workspace`` to change an existing one."""
        if not workspace_id:
            raise ValueError("workspace_id required")
        if self._slug_taken(slug):
            raise ValueError(f"slug {slug!r} already in use")
        self._be.upsert(
            "workspaces",
            ["workspace_id", "name", "slug", "status", "plan", "created_at", "updated_at"],
            ["workspace_id"], [],       # empty update_cols -> ON CONFLICT DO NOTHING
            (workspace_id, name or "", slug, "active", plan, int(now_epoch), int(now_epoch)))
        return self.get_workspace(workspace_id)

    def get_workspace(self, workspace_id: str) -> Optional[Dict]:
        r = self._be.query_one("SELECT * FROM workspaces WHERE workspace_id=?", (workspace_id,))
        return dict(r) if r else None

    def status_of(self, workspace_id: Optional[str]) -> Optional[str]:
        """The workspace's status, or None when no such workspace is stored (a workspace
        named only in an identity provider's claims has no row and is not suspended)."""
        if not workspace_id:
            return None
        r = self._be.query_one("SELECT status FROM workspaces WHERE workspace_id=?",
                               (workspace_id,))
        return dict(r)["status"] if r else None

    def inactive_workspaces(self) -> Dict[str, str]:
        """{workspace_id: status} for every workspace that is not active. One read for a
        scheduler or a list that has to leave them out."""
        return {dict(r)["workspace_id"]: dict(r)["status"] for r in self._be.query_all(
            "SELECT workspace_id, status FROM workspaces WHERE status <> ?", (ACTIVE,))}

    def list_workspaces(self) -> List[Dict]:
        return [dict(r) for r in
                self._be.query_all("SELECT * FROM workspaces ORDER BY workspace_id")]

    def update_workspace(self, workspace_id: str, *, name: Optional[str] = None,
                        slug: Optional[str] = None, status: Optional[str] = None,
                        plan: Optional[str] = None, now_epoch: int) -> Optional[Dict]:
        if slug is not None and self._slug_taken(slug, exclude_ws=workspace_id):
            raise ValueError(f"slug {slug!r} already in use")
        sets, params = [], []
        if name is not None:
            sets.append("name=?"); params.append(name)
        if slug is not None:
            sets.append("slug=?"); params.append(slug)
        if status is not None:
            if status not in _WS_STATUS:
                raise ValueError(f"invalid workspace status {status!r}")
            sets.append("status=?"); params.append(status)
        if plan is not None:
            sets.append("plan=?"); params.append(plan)
        sets.append("updated_at=?"); params.append(int(now_epoch))
        params.append(workspace_id)
        self._be.execute(f"UPDATE workspaces SET {', '.join(sets)} WHERE workspace_id=?", params)
        return self.get_workspace(workspace_id)

    # ── per-workspace SKU entitlement (v20): opt-in owned eBPF sensor ────────────
    def set_owned_sensor_enabled(self, workspace_id: str, enabled: bool, *,
                                 now_epoch: int) -> Optional[Dict]:
        """Turn the owned-sensor SKU on/off for a workspace. Off (0) is the default, so
        the agent stays dormant until a workspace admin deliberately enables it."""
        self._be.execute(
            "UPDATE workspaces SET owned_sensor_enabled=?, updated_at=? WHERE workspace_id=?",
            (1 if enabled else 0, int(now_epoch), workspace_id))
        return self.get_workspace(workspace_id)

    def owned_sensor_enabled(self, workspace_id: Optional[str]) -> bool:
        """True only when this workspace has the owned-sensor SKU enabled. A missing
        workspace or column reads False (fail-closed — the SKU is off unless proven on)."""
        if not workspace_id:
            return False
        ws = self.get_workspace(workspace_id)
        return bool(ws and ws.get("owned_sensor_enabled"))

    def set_remediation_write_enabled(self, workspace_id: str, enabled: bool, *,
                                      now_epoch: int) -> Optional[Dict]:
        """Turn remediation WRITE-MODE on/off for a workspace. Off (0) is the default —
        write-mode crosses the read-only charter, so it stays off until a workspace admin
        deliberately enables it."""
        self._be.execute(
            "UPDATE workspaces SET remediation_write_enabled=?, updated_at=? WHERE workspace_id=?",
            (1 if enabled else 0, int(now_epoch), workspace_id))
        return self.get_workspace(workspace_id)

    def remediation_write_enabled(self, workspace_id: Optional[str]) -> bool:
        """True only when this workspace has remediation write-mode enabled (fail-closed)."""
        if not workspace_id:
            return False
        ws = self.get_workspace(workspace_id)
        return bool(ws and ws.get("remediation_write_enabled"))

    def set_admission_webhook_enabled(self, workspace_id: str, enabled: bool, *,
                                      now_epoch: int) -> Optional[Dict]:
        """Turn the K8s admission webhook on/off for a workspace (off by default — it is an
        in-cluster component a team opts into)."""
        self._be.execute(
            "UPDATE workspaces SET admission_webhook_enabled=?, updated_at=? WHERE workspace_id=?",
            (1 if enabled else 0, int(now_epoch), workspace_id))
        return self.get_workspace(workspace_id)

    def admission_webhook_enabled(self, workspace_id: Optional[str]) -> bool:
        """True only when this workspace has the admission webhook enabled (fail-closed)."""
        if not workspace_id:
            return False
        ws = self.get_workspace(workspace_id)
        return bool(ws and ws.get("admission_webhook_enabled"))

    def set_deep_dspm_enabled(self, workspace_id: str, enabled: bool, *,
                              now_epoch: int) -> Optional[Dict]:
        """Turn deep-content DSPM on/off for a workspace (off by default — a scoped sampler
        reads object bytes, which crosses the read-only charter, so it stays off until a
        workspace admin deliberately enables it)."""
        self._be.execute(
            "UPDATE workspaces SET deep_dspm_enabled=?, updated_at=? WHERE workspace_id=?",
            (1 if enabled else 0, int(now_epoch), workspace_id))
        return self.get_workspace(workspace_id)

    def deep_dspm_enabled(self, workspace_id: Optional[str]) -> bool:
        """True only when this workspace has deep-content DSPM enabled (fail-closed)."""
        if not workspace_id:
            return False
        ws = self.get_workspace(workspace_id)
        return bool(ws and ws.get("deep_dspm_enabled"))

    def set_aidr_ingest_enabled(self, workspace_id: str, enabled: bool, *,
                                now_epoch: int) -> Optional[Dict]:
        """Turn the AI-runtime-detection VERDICT lane on/off for a workspace (off by default —
        it accepts an inbound feed from a runtime detector, which a team opts into)."""
        self._be.execute(
            "UPDATE workspaces SET aidr_ingest_enabled=?, updated_at=? WHERE workspace_id=?",
            (1 if enabled else 0, int(now_epoch), workspace_id))
        return self.get_workspace(workspace_id)

    def aidr_ingest_enabled(self, workspace_id: Optional[str]) -> bool:
        """True only when this workspace has the AI-detection verdict lane enabled (fail-closed)."""
        if not workspace_id:
            return False
        ws = self.get_workspace(workspace_id)
        return bool(ws and ws.get("aidr_ingest_enabled"))

    def delete_workspace(self, workspace_id: str) -> None:
        """Refuse to delete a workspace that still owns accounts (isolation integrity —
        an orphaned account would be unreachable). Reassign/offboard its accounts first."""
        if workspace_id == "ws-default":
            raise ValueError("the default workspace cannot be deleted")
        n = dict(self._be.query_one(
            "SELECT COUNT(*) c FROM workspace_accounts WHERE workspace_id=?", (workspace_id,)))["c"]
        if n:
            raise ValueError(f"workspace {workspace_id} still has {n} account(s); "
                             "reassign or offboard them first")
        # connectors bind to a workspace independently of accounts; the connector_workspace FK
        # is RESTRICT, so deleting a workspace with bound connectors would raise an opaque
        # IntegrityError (500) and leave the workspace undeletable. Guard it the same way.
        nc = dict(self._be.query_one(
            "SELECT COUNT(*) c FROM connector_workspace WHERE workspace_id=?", (workspace_id,)))["c"]
        if nc:
            raise ValueError(f"workspace {workspace_id} still has {nc} connector(s); "
                             "delete them first")
        # Single sign-on mappings name the workspace too (REFERENCES, v34): the same
        # opaque IntegrityError, and the same answer.
        ns = dict(self._be.query_one(
            "SELECT COUNT(*) c FROM sso_group_mapping WHERE workspace_id=?", (workspace_id,)))["c"]
        if ns:
            raise ValueError(f"workspace {workspace_id} is the target of {ns} single sign-on "
                             "mapping(s); delete them first")
        with self._be.transaction():
            # v36: the workspace's visibility groups and restrictions go with it (their
            # REFERENCES would otherwise make the delete an opaque IntegrityError).
            self.visibility.purge_workspace(workspace_id)
            self._be.execute("DELETE FROM workspace_members WHERE workspace_id=?", (workspace_id,))
            self._be.execute("DELETE FROM workspaces WHERE workspace_id=?", (workspace_id,))

    # ── visibility groups (v36, hub/cnapp_visibility.py) ──────────────────────
    @property
    def visibility(self):
        """The visibility-group store on the same backend. A property rather than a
        constructor argument so every holder of a WorkspaceStore (the platform service,
        single sign-on) reaches the same tables without new wiring."""
        from hub import cnapp_visibility
        return cnapp_visibility.VisibilityStore(self._be)

    # ── members ───────────────────────────────────────────────────────────────
    def add_member(self, workspace_id: str, principal: str, *, role: str = AUDITOR,
                   status: str = "active", added_by: Optional[str] = None,
                   now_epoch: int) -> Optional[Dict]:
        if role not in ACCEPTED_ROLES:
            raise ValueError(f"invalid role {role!r}")
        if status not in _MEMBER_STATUS:
            raise ValueError(f"invalid member status {status!r}")
        self._be.upsert(
            "workspace_members",
            ["workspace_id", "principal", "role", "status", "added_by", "created_at", "updated_at"],
            ["workspace_id", "principal"],
            ["role", "status", "added_by", "updated_at"],
            (workspace_id, principal, role, status, added_by, int(now_epoch), int(now_epoch)))
        return self.member(workspace_id, principal)

    def remove_member(self, workspace_id: str, principal: str) -> None:
        self._be.execute("DELETE FROM workspace_members WHERE workspace_id=? AND principal=?",
                         (workspace_id, principal))

    def member(self, workspace_id: str, principal: str) -> Optional[Dict]:
        r = self._be.query_one(
            "SELECT * FROM workspace_members WHERE workspace_id=? AND principal=?",
            (workspace_id, principal))
        return dict(r) if r else None

    def list_members(self, workspace_id: str) -> List[Dict]:
        return [dict(r) for r in self._be.query_all(
            "SELECT * FROM workspace_members WHERE workspace_id=? ORDER BY principal", (workspace_id,))]

    def member_role(self, workspace_id: str, principal: str) -> Optional[str]:
        m = self.member(workspace_id, principal)
        return m["role"] if m and m.get("status") == "active" else None

    def member_rows_of(self, principal: str) -> List[Dict]:
        """Every membership row of one principal, whatever its status (single sign-on
        reads ``added_by`` to tell the roles it granted from the ones granted by hand)."""
        return [dict(r) for r in self._be.query_all(
            "SELECT * FROM workspace_members WHERE principal=? ORDER BY workspace_id",
            (principal,))]

    def members_added_by(self, added_by: str) -> List[Dict]:
        return [dict(r) for r in self._be.query_all(
            "SELECT * FROM workspace_members WHERE added_by=? ORDER BY workspace_id, principal",
            (added_by,))]

    def principal_memberships(self, principal: str) -> Dict[str, str]:
        """{workspace_id: role} for every ACTIVE membership of a principal — the DB-side
        auth fallback / directory (production RBAC comes from the injected hook)."""
        return {dict(r)["workspace_id"]: dict(r)["role"] for r in self._be.query_all(
            "SELECT workspace_id, role FROM workspace_members "
            "WHERE principal=? AND status='active'", (principal,))}

    # ── platform admins (MSSP operators; transcend tenants) ───────────────────
    def add_platform_admin(self, principal: str, *, now_epoch: int) -> None:
        self._be.upsert("platform_admins", ["principal", "created_at"], ["principal"], [],
                        (principal, int(now_epoch)))

    def remove_platform_admin(self, principal: str) -> None:
        self._be.execute("DELETE FROM platform_admins WHERE principal=?", (principal,))

    def is_platform_admin(self, principal: str) -> bool:
        return self._be.query_one("SELECT 1 FROM platform_admins WHERE principal=?",
                                  (principal,)) is not None

    def list_platform_admins(self) -> List[str]:
        return [dict(r)["principal"] for r in
                self._be.query_all("SELECT principal FROM platform_admins ORDER BY principal")]

    # ── account<->workspace binding (READ; writes via AccountRegistry.bind_account) ──
    def workspace_of_account(self, account_id: str) -> Optional[str]:
        r = self._be.query_one("SELECT workspace_id FROM workspace_accounts WHERE account_id=?",
                               (account_id,))
        return dict(r)["workspace_id"] if r else None

    def accounts_in_workspace(self, workspace_id: str) -> List[str]:
        return [dict(r)["account_id"] for r in self._be.query_all(
            "SELECT account_id FROM workspace_accounts WHERE workspace_id=? ORDER BY account_id",
            (workspace_id,))]

    # ── connector<->workspace binding (multi-tenancy) ────────────────────────────
    def workspace_of_connector(self, connector_id: str) -> Optional[str]:
        r = self._be.query_one(
            "SELECT workspace_id FROM connector_workspace WHERE connector_id=?", (connector_id,))
        return dict(r)["workspace_id"] if r else None

    def bind_connector(self, connector_id: str, workspace_id: str, now_epoch: int) -> None:
        """Bind a connector to a workspace (connector_id PK => exactly one workspace). A
        re-bind to a DIFFERENT workspace is refused — a connector must never be silently
        moved across tenants (the isolation invariant); re-binding to the SAME workspace is
        an idempotent no-op. Callers wrap this in the same txn as upsert_connector.

        The binding is also written to ``connectors.workspace_id`` (schema v59), which is
        what makes a connector's name unique inside its workspace and not across the hub.
        So a bind into a workspace that already holds that name raises the store's
        unique violation, and the caller's transaction rolls the connector back."""
        existing = self.workspace_of_connector(connector_id)
        if existing is not None and existing != workspace_id:
            # Never name the other workspace: the caller is, by definition, not in it.
            raise ValueError(
                f"connector {connector_id} is already bound to another workspace")
        self._be.execute(
            "UPDATE connectors SET workspace_id=? WHERE connector_id=? AND "
            "(workspace_id IS NULL OR workspace_id <> ?)",
            (workspace_id, connector_id, workspace_id))
        if existing is not None:
            return
        self._be.execute(
            "INSERT INTO connector_workspace(connector_id, workspace_id, created_at) "
            "VALUES(?,?,?) ON CONFLICT (connector_id) DO NOTHING",
            (connector_id, workspace_id, int(now_epoch)))
